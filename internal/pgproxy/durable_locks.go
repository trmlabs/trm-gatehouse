package pgproxy

import (
	"context"
	"sync"
	"time"
)

// keyedLocks is one lock per key whose entry exists only while someone holds or waits for it.
type keyedLocks struct {
	mu      sync.Mutex
	entries map[string]*keyedLock
}

type keyedLock struct {
	held chan struct{} // holds one token while the key is locked
	refs int           // holders and waiters; the entry is dropped at zero
}

func (k *keyedLocks) ref(key string) *keyedLock {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.entries == nil {
		k.entries = map[string]*keyedLock{}
	}
	e := k.entries[key]
	if e == nil {
		e = &keyedLock{held: make(chan struct{}, 1)}
		k.entries[key] = e
	}
	e.refs++
	return e
}

func (k *keyedLocks) unref(key string, e *keyedLock) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if e.refs--; e.refs == 0 {
		delete(k.entries, key)
	}
}

// lock waits for key until ctx ends and returns its unlock.
func (k *keyedLocks) lock(ctx context.Context, key string) (func(), error) {
	e := k.ref(key)
	select {
	case e.held <- struct{}{}:
	case <-ctx.Done():
		k.unref(key, e)
		return nil, ctx.Err()
	}
	return sync.OnceFunc(func() { <-e.held; k.unref(key, e) }), nil
}

// tryLock returns false at once when key is locked.
func (k *keyedLocks) tryLock(key string) (func(), bool) {
	e := k.ref(key)
	select {
	case e.held <- struct{}{}:
		return sync.OnceFunc(func() { <-e.held; k.unref(key, e) }), true
	default:
		k.unref(key, e)
		return nil, false
	}
}

func (k *keyedLocks) size() int {
	k.mu.Lock()
	defer k.mu.Unlock()
	return len(k.entries)
}

// lockGate takes the gate's shared side, polling so ctx can end the wait.
func lockGate(ctx context.Context, try func() bool) error {
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		if try() {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

// workGate is shared by per-database work and exclusive for Close; a waiting exclusive caller holds off new shared takers.
type workGate struct {
	mu      sync.Mutex
	readers int
	writer  bool
	waiting int
	changed chan struct{}
}

// broadcast wakes every waiter; the caller holds mu.
func (g *workGate) broadcast() {
	if g.changed != nil {
		close(g.changed)
	}
	g.changed = make(chan struct{})
}

func (g *workGate) tryRLock() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.writer || g.waiting > 0 {
		return false
	}
	g.readers++
	return true
}

func (g *workGate) rUnlock() {
	g.mu.Lock()
	g.readers--
	g.broadcast()
	g.mu.Unlock()
}

// lock waits for all shared holders to leave until ctx ends.
func (g *workGate) lock(ctx context.Context) error {
	g.mu.Lock()
	g.waiting++
	for {
		if g.readers == 0 && !g.writer {
			g.waiting--
			g.writer = true
			g.mu.Unlock()
			return nil
		}
		if g.changed == nil {
			g.changed = make(chan struct{})
		}
		ch := g.changed
		g.mu.Unlock()
		select {
		case <-ch:
			g.mu.Lock()
		case <-ctx.Done():
			g.mu.Lock()
			g.waiting--
			g.broadcast()
			g.mu.Unlock()
			return ctx.Err()
		}
	}
}

func (g *workGate) unlock() {
	g.mu.Lock()
	g.writer = false
	g.broadcast()
	g.mu.Unlock()
}
