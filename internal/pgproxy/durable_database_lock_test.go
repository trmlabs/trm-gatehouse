package pgproxy

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Infisical/agent-vault/internal/runtimestatus"
	"github.com/Infisical/agent-vault/internal/store"
)

// A slow Vault read for one database must not hold up a session to another.
func TestDurableLeaseSlowDatabaseDoesNotBlockAnother(t *testing.T) {
	client, st, f := durableFixture(t)
	m := newDurableForTest(t, client, st)
	f.mu.Lock()
	f.slowRole, f.slowStarted, f.slowRelease = "slow", make(chan struct{}, 1), make(chan struct{})
	f.mu.Unlock()
	slow := &DatabaseService{Name: "slow-db", Mount: "database", Role: "slow"}
	fast := &DatabaseService{Name: "fast-db", Mount: "database", Role: "fast"}

	slowDone := make(chan error, 1)
	go func() {
		_, err := m.Mint(context.Background(), AgentScope{VaultID: "vault"}, slow)
		slowDone <- err
	}()
	select {
	case <-f.slowStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("slow mint never reached Vault")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, err := m.Mint(ctx, AgentScope{VaultID: "vault"}, fast); err != nil {
		t.Fatalf("a mint for another database waited on the slow one: %v", err)
	}

	close(f.slowRelease)
	if err := <-slowDone; err != nil {
		t.Fatalf("slow mint: %v", err)
	}
}

// A second mint for the same database still waits its turn.
func TestDurableLeaseSameDatabaseStillSerializes(t *testing.T) {
	client, st, f := durableFixture(t)
	m := newDurableForTest(t, client, st)
	f.mu.Lock()
	f.slowRole, f.slowStarted, f.slowRelease = "slow", make(chan struct{}, 1), make(chan struct{})
	f.mu.Unlock()
	svc := &DatabaseService{Name: "slow-db", Mount: "database", Role: "slow"}

	first := make(chan error, 1)
	go func() {
		_, err := m.Mint(context.Background(), AgentScope{VaultID: "vault"}, svc)
		first <- err
	}()
	select {
	case <-f.slowStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("first mint never reached Vault")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := m.Mint(ctx, AgentScope{VaultID: "vault"}, svc)
	if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > 2*time.Second {
		t.Fatalf("second mint should end at the caller deadline while waiting for the lock, got %v after %v", err, time.Since(start))
	}
	select {
	case <-f.slowStarted:
		t.Fatal("second mint reached Vault beside the first")
	default:
	}
	close(f.slowRelease)
	if err := <-first; err != nil {
		t.Fatal(err)
	}
}

// The lock table holds an entry only while a database has work in flight.
func TestDurableLeaseLockTableHoldsNoIdleDatabase(t *testing.T) {
	client, st, _ := durableFixture(t)
	m := newDurableForTest(t, client, st)
	var ids []string
	for _, name := range []string{"a", "b", "c"} {
		lease, err := m.Mint(context.Background(), AgentScope{VaultID: "vault"}, &DatabaseService{Name: name, Mount: "database", Role: "r"})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, lease.ID)
	}
	for _, id := range ids {
		if err := m.Revoke(context.Background(), id); err != nil {
			t.Fatal(err)
		}
	}
	if n := m.keys.size(); n != 0 {
		t.Fatalf("lock table kept %d entries for idle databases", n)
	}
}

// Continuous work on several databases must not starve the exclusive gate that cleanup and Close need.
func TestDurableLeaseExclusiveGateProgressesUnderOverlappingWork(t *testing.T) {
	client, st, _ := durableFixture(t)
	m := newDurableForTest(t, client, st)
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(binding string) {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				unlock, err := m.lockDatabase(context.Background(), binding)
				if err != nil {
					return
				}
				time.Sleep(2 * time.Millisecond)
				unlock()
			}
		}("vault/db-" + string(rune('a'+i%3)))
	}
	defer func() { close(stop); wg.Wait() }()
	time.Sleep(50 * time.Millisecond)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	start := time.Now()
	unlock, err := m.lockAll(ctx)
	if err != nil {
		t.Fatalf("exclusive gate starved by per-database work: %v", err)
	}
	unlock()
	if d := time.Since(start); d > time.Second {
		t.Fatalf("exclusive gate took %v under per-database traffic", d)
	}
}

// A caller that gives up on the exclusive gate must stop holding off work on other databases.
func TestDurableLeaseAbandonedExclusiveWaitDoesNotBlockOtherDatabases(t *testing.T) {
	client, st, f := durableFixture(t)
	m := newDurableForTest(t, client, st)
	f.mu.Lock()
	f.slowRole, f.slowStarted, f.slowRelease = "slow", make(chan struct{}, 1), make(chan struct{})
	f.mu.Unlock()
	slow := &DatabaseService{Name: "slow-db", Mount: "database", Role: "slow"}
	fast := &DatabaseService{Name: "fast-db", Mount: "database", Role: "fast"}
	slowDone := make(chan error, 1)
	go func() {
		_, err := m.Mint(context.Background(), AgentScope{VaultID: "vault"}, slow)
		slowDone <- err
	}()
	select {
	case <-f.slowStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("slow mint never reached Vault")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, err := m.lockAll(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("lockAll should give up while the slow mint holds the gate, got %v", err)
	}
	mintCtx, mintCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer mintCancel()
	if _, err := m.Mint(mintCtx, AgentScope{VaultID: "vault"}, fast); err != nil {
		t.Fatalf("an abandoned exclusive wait still blocked another database: %v", err)
	}
	close(f.slowRelease)
	if err := <-slowDone; err != nil {
		t.Fatal(err)
	}
}

// The status snapshot waits only for its own deadline for database work and never holds other databases off.
func TestCleanupSnapshotDoesNotWaitForDatabaseWork(t *testing.T) {
	client, st, f := durableFixture(t)
	m := newDurableForTest(t, client, st)
	b := New("127.0.0.1:0", Options{Leases: m})
	b.isListening.Store(true)
	snapshot := CleanupSnapshot(b, m)
	f.mu.Lock()
	f.slowRole, f.slowStarted, f.slowRelease = "slow", make(chan struct{}, 1), make(chan struct{})
	f.mu.Unlock()
	slow := &DatabaseService{Name: "slow-db", Mount: "database", Role: "slow"}
	fast := &DatabaseService{Name: "fast-db", Mount: "database", Role: "fast"}
	slowDone := make(chan error, 1)
	go func() {
		_, err := m.Mint(context.Background(), AgentScope{VaultID: "vault"}, slow)
		slowDone <- err
	}()
	select {
	case <-f.slowStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("slow mint never reached Vault")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	snapCtx, snapCancel := context.WithTimeout(ctx, time.Second)
	defer snapCancel()
	type result struct {
		got  runtimestatus.Observation
		err  error
		took time.Duration
	}
	snapDone := make(chan result, 1)
	start := time.Now()
	go func() {
		got, err := snapshot(snapCtx)
		snapDone <- result{got, err, time.Since(start)}
	}()
	time.Sleep(100 * time.Millisecond)
	select {
	case r := <-snapDone:
		t.Fatalf("snapshot returned while database work ran: %+v %v after %v", r.got, r.err, r.took)
	default:
	}
	if _, err := m.Mint(ctx, AgentScope{VaultID: "vault"}, fast); err != nil {
		t.Fatalf("a waiting snapshot held another database off: %v", err)
	}
	minted := time.Since(start)
	r := <-snapDone
	if (r.err == nil && r.got.Consistent) || r.took > 3*time.Second {
		t.Fatalf("snapshot during database work: %+v %v after %v", r.got, r.err, r.took)
	}
	if r.took <= minted {
		t.Fatalf("the mint for another database finished only after the snapshot gave up (%v, snapshot %v)", minted, r.took)
	}
	close(f.slowRelease)
	if err := <-slowDone; err != nil {
		t.Fatal(err)
	}
	if got, err := snapshot(context.Background()); err != nil || !got.Consistent {
		t.Fatalf("snapshot after database work: %+v %v", got, err)
	}
}

// A caller queued behind a busy database holds no share of the gate, so the exclusive gate need not wait for it.
func TestDurableLeaseQueuedCallerDoesNotHoldGate(t *testing.T) {
	client, st, _ := durableFixture(t)
	m := newDurableForTest(t, client, st)
	held, err := m.keys.lock(context.Background(), "vault/db")
	if err != nil {
		t.Fatal(err)
	}
	queuedCtx, cancel := context.WithCancel(context.Background())
	queued := make(chan error, 1)
	go func() {
		_, err := m.lockDatabase(queuedCtx, "vault/db")
		queued <- err
	}()
	time.Sleep(50 * time.Millisecond)
	ctx, cancelAll := context.WithTimeout(context.Background(), time.Second)
	defer cancelAll()
	unlock, err := m.lockAll(ctx)
	if err != nil {
		t.Fatalf("exclusive gate waited on a caller queued for a key: %v", err)
	}
	unlock()
	cancel()
	if err := <-queued; !errors.Is(err, context.Canceled) {
		t.Fatalf("queued caller: %v", err)
	}
	held()
}

// Only work on the same database since a pass listed its records makes it re-read them, and old entries are forgotten.
func TestDurableLeaseEndedSinceIsPerDatabase(t *testing.T) {
	client, st, _ := durableFixture(t)
	m := newDurableForTest(t, client, st)
	listed := m.workGen.Load()
	unlock, err := m.lockDatabase(context.Background(), "vault/a")
	if err != nil {
		t.Fatal(err)
	}
	unlock()
	if m.endedSince("vault/b", listed) {
		t.Fatal("work on another database counted as work on this one")
	}
	if !m.endedSince("vault/a", listed) {
		t.Fatal("work on this database since the list was not seen")
	}
	if m.endedSince("vault/a", m.workGen.Load()) {
		t.Fatal("work before the list counted as work since it")
	}
	m.endedMu.Lock()
	n := len(m.ended)
	m.endedMu.Unlock()
	if n != 0 {
		t.Fatalf("kept %d entries already covered by a list", n)
	}
	// A pass with no records to reconcile still forgets work its list covers.
	unlock, err = m.lockDatabase(context.Background(), "vault/c")
	if err != nil {
		t.Fatal(err)
	}
	unlock()
	if err := m.reconcileDatabases(context.Background(), func(string) (func(), bool) { return func() {}, true }); err != nil {
		t.Fatal(err)
	}
	m.endedMu.Lock()
	n = len(m.ended)
	m.endedMu.Unlock()
	if n != 0 {
		t.Fatalf("an empty pass kept %d entries", n)
	}
}

// relistJournal counts owned-record lists and can fail the ones after the first.
type relistJournal struct {
	*store.SQLStore
	lists    atomic.Int64
	failMore atomic.Bool
}

func (j *relistJournal) ListOwnedDatabaseCleanup(ctx context.Context, owner string) ([]store.DatabaseCleanup, error) {
	if j.lists.Add(1) > 1 && j.failMore.Load() {
		return nil, errors.New("journal unavailable")
	}
	return j.SQLStore.ListOwnedDatabaseCleanup(ctx, owner)
}

// A pass re-reads its records at most once, leaves a later busy database to the next pass, and a failed re-read skips only that database.
func TestDurableLeaseReconcileRereadsAtMostOncePerPass(t *testing.T) {
	for _, failReread := range []bool{false, true} {
		client, st, f := durableFixture(t)
		journal := &relistJournal{SQLStore: st}
		m, err := NewDurableLeaseMinter(context.Background(), client, journal, DurableLeaseOptions{RetryInterval: time.Hour})
		if err != nil {
			t.Fatal(err)
		}
		ctx := context.Background()
		leases := map[string]string{}
		for _, name := range []string{"a", "b", "c"} {
			lease, err := m.Mint(ctx, AgentScope{VaultID: "vault"}, &DatabaseService{Name: name, Mount: "database", Role: "r"})
			if err != nil {
				t.Fatal(err)
			}
			leases["vault/"+name] = lease.ID
		}
		// The c session ends without its revoke, so its record is the pass's to clean up.
		m.activeMu.Lock()
		delete(m.active, leases["vault/c"])
		m.activeMu.Unlock()
		f.mu.Lock()
		before := f.leaseRevokes
		f.mu.Unlock()
		journal.lists.Store(0)
		journal.failMore.Store(failReread)
		if !m.gate.tryRLock() {
			t.Fatal("gate unavailable")
		}
		var seen []string
		passErr := m.reconcileDatabases(ctx, func(binding string) (func(), bool) {
			seen = append(seen, binding)
			if binding != "vault/c" {
				if err := m.Revoke(ctx, leases[binding]); err != nil {
					t.Fatalf("Revoke %s: %v", binding, err)
				}
			}
			return m.keys.tryLock(binding)
		})
		m.gate.rUnlock()
		if (passErr != nil) != failReread {
			t.Fatalf("failed re-read %v: pass error %v", failReread, passErr)
		}
		if n := journal.lists.Load(); n != 2 {
			t.Fatalf("failed re-read %v: pass listed records %d times, want 2", failReread, n)
		}
		f.mu.Lock()
		revokes := f.leaseRevokes - before
		f.mu.Unlock()
		if len(seen) != 3 || revokes != 3 {
			t.Fatalf("failed re-read %v: visited %v with %d lease revokes, want 3 and 3 (two sessions and the c record once)", failReread, seen, revokes)
		}
		closeCtx, cancel := context.WithTimeout(context.Background(), time.Second)
		_ = m.Close(closeCtx)
		cancel()
	}
}
