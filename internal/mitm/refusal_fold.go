package mitm

import (
	"sync"
	"time"

	"github.com/trmlabs/trm-gatehouse/internal/auditchain"
)

// DefaultRefusalFoldWindow is how long identical refusals fold into the first one's row before a denied_repeats row counts them.
const DefaultRefusalFoldWindow = time.Minute

// DefaultRefusalFoldEntries bounds the shapes folded at once; past it, a new shape gets its own row each time.
const DefaultRefusalFoldEntries = 50000

// foldOutcomes are the lasting catalog refusals that fold: the same request is refused the same way until the catalog changes.
var foldOutcomes = map[string]bool{"unlisted": true, "pool": true, "method": true, "expired": true, "path_shape": true, "denied_path": true, "read_only_path": true, "query": true, "socket_channel": true}

type foldEntry struct {
	event       auditchain.Event // the first row's event, which holds its session
	first, last time.Time
	repeats     int64
}

// refusalFolder folds a refusal whose row would match a recent one in every field but session and time into that row, and counts it.
type refusalFolder struct {
	window time.Duration
	max    int
	now    func() time.Time

	// record writes counts whose window closed with no refusal to carry them; nil leaves them to the next refusal or flush.
	record func([]auditchain.Event)

	mu        sync.Mutex
	entries   map[auditchain.Event]*foldEntry
	lastSweep time.Time
	timer     *time.Timer
	stopped   bool
}

func newRefusalFolder(window time.Duration, max int) *refusalFolder {
	if max <= 0 {
		max = DefaultRefusalFoldEntries
	}
	return &refusalFolder{window: window, max: max, now: time.Now, entries: map[auditchain.Event]*foldEntry{}}
}

func foldable(e auditchain.Event) bool {
	return e.Event == auditchain.EventDenied && e.Pool != "" && e.Agent != "" && foldOutcomes[e.Outcome]
}

func foldKey(e auditchain.Event) auditchain.Event {
	e.Session = ""
	return e
}

// fold returns the session of the row a repeat folds into, or "" when e needs a row of its own, plus denied_repeats events now due.
// A repeat counts only once admit passes; otherwise fold returns admit's error. After a "" answer the caller records e and calls opened only if the row was written.
func (f *refusalFolder) fold(e auditchain.Event, admit func() error) (string, []auditchain.Event, error) {
	if f == nil || !foldable(e) {
		return "", nil, nil
	}
	now := f.now()
	f.mu.Lock()
	defer f.mu.Unlock()
	var due []auditchain.Event
	if now.Sub(f.lastSweep) >= f.window {
		due = f.sweepLocked(now, false)
	}
	key := foldKey(e)
	if entry, ok := f.entries[key]; ok {
		if now.Sub(entry.first) < f.window {
			if err := admit(); err != nil {
				return "", due, err
			}
			entry.repeats++
			entry.last = now
			return entry.event.Session, due, nil
		}
		due = appendRepeats(due, entry)
		delete(f.entries, key)
	}
	return "", due, nil
}

// opened starts a window for e, whose row was just written; a full table leaves the next one unfolded too.
func (f *refusalFolder) opened(e auditchain.Event) {
	if f == nil || !foldable(e) || e.Session == "" {
		return
	}
	now := f.now()
	f.mu.Lock()
	defer f.mu.Unlock()
	key := foldKey(e)
	if _, ok := f.entries[key]; ok || f.stopped || len(f.entries) >= f.max {
		return
	}
	f.entries[key] = &foldEntry{event: e, first: now, last: now}
	f.armLocked(f.window)
}

// armLocked schedules tick after d unless one is pending, so a count is written within a window of closing even with no traffic.
func (f *refusalFolder) armLocked(d time.Duration) {
	if f.record == nil || f.timer != nil || f.stopped || len(f.entries) == 0 {
		return
	}
	f.timer = time.AfterFunc(max(d, 0), f.tick)
}

// tick writes the windows that have closed and schedules the next for the earliest still open.
func (f *refusalFolder) tick() {
	f.mu.Lock()
	f.timer = nil
	if f.stopped {
		f.mu.Unlock()
		return
	}
	now := f.now()
	due := f.sweepLocked(now, false)
	next := f.window
	for _, entry := range f.entries {
		next = min(next, entry.first.Add(f.window).Sub(now))
	}
	f.armLocked(next)
	f.mu.Unlock()
	f.record(due)
}

// flush returns denied_repeats events for every window with repeats, closing them all; refusals after it are not folded.
func (f *refusalFolder) flush() []auditchain.Event {
	if f == nil {
		return nil
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.stopped = true
	if f.timer != nil {
		f.timer.Stop()
		f.timer = nil
	}
	return f.sweepLocked(f.now(), true)
}

// sweepLocked closes the windows past their end, or every window when all is set.
func (f *refusalFolder) sweepLocked(now time.Time, all bool) []auditchain.Event {
	f.lastSweep = now
	var due []auditchain.Event
	for key, entry := range f.entries {
		if all || now.Sub(entry.first) >= f.window {
			due = appendRepeats(due, entry)
			delete(f.entries, key)
		}
	}
	return due
}

func appendRepeats(due []auditchain.Event, entry *foldEntry) []auditchain.Event {
	if entry.repeats == 0 {
		return due
	}
	e := entry.event
	e.Event, e.Repeats = auditchain.EventDeniedRepeats, entry.repeats
	e.FirstSeen = entry.first.UTC().Format(time.RFC3339Nano)
	e.LastSeen = entry.last.UTC().Format(time.RFC3339Nano)
	return append(due, e)
}
