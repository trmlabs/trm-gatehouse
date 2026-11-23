package mitm

import (
	"net/http"
	"strconv"
	"sync"
	"time"
)

// GitHubBudget keeps each GitHub App installation's remaining GraphQL points from GitHub's rate-limit headers and refuses a request once fewer than Floor are left.
// A nil *GitHubBudget admits everything and records nothing.
type GitHubBudget struct {
	Floor    int
	now      func() time.Time
	mu       sync.Mutex
	installs map[int64]*budgetWindow
}

// budgetWindow is the last answer GitHub gave for one installation; inflight counts the points of admitted requests whose answer has not arrived.
type budgetWindow struct {
	remaining int
	reset     time.Time
	skew      time.Duration // this clock minus GitHub's, from its Date header
	inflight  int
}

// BudgetTicket is one admitted request; Observe or Release gives its points back, once.
type BudgetTicket struct {
	b            *GitHubBudget
	installation int64
	cost         int  // points still held, under b.mu
	done         bool // under b.mu
}

// unknownWindowInflight caps the points in flight for an installation whose count GitHub has not yet reported.
const unknownWindowInflight = 64

// NewGitHubBudget returns a budget that refuses when fewer than floor points remain.
func NewGitHubBudget(floor int) *GitHubBudget {
	return &GitHubBudget{Floor: floor, now: time.Now, installs: map[int64]*budgetWindow{}}
}

func (b *GitHubBudget) clock() time.Time {
	if b.now != nil {
		return b.now()
	}
	return time.Now()
}

// Admit lets a request costing cost points through unless the installation's remaining points, less those in flight and this request's extra points, are below the floor; a refusal says how long until GitHub resets the window.
func (b *GitHubBudget) Admit(installation int64, cost int) (*BudgetTicket, time.Duration, bool) {
	if b == nil {
		return nil, 0, true
	}
	cost = max(cost, 1)
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.clock()
	w := b.installs[installation]
	if w != nil {
		now = now.Add(-w.skew) // GitHub's time
	}
	if w != nil && !w.reset.IsZero() && !w.reset.After(now) {
		w.remaining, w.reset = 0, time.Time{} // the window is over: GitHub's next answer starts a new one
	}
	switch {
	case w != nil && !w.reset.IsZero() && w.remaining-w.inflight-(cost-1) < b.Floor:
		return nil, w.reset.Sub(now), false
	case w != nil && w.reset.IsZero() && w.inflight+cost > unknownWindowInflight:
		return nil, time.Second, false
	}
	if w == nil {
		w = &budgetWindow{}
		b.installs[installation] = w
	}
	w.inflight += cost
	return &BudgetTicket{b: b, installation: installation, cost: cost}, 0, true
}

// Observe records GitHub's rate-limit headers and gives the ticket's points back.
func (t *BudgetTicket) Observe(h http.Header) {
	if t == nil {
		return
	}
	t.b.mu.Lock()
	defer t.b.mu.Unlock()
	if t.done {
		return
	}
	t.done = true
	t.b.release(t.installation, t.cost)
	t.b.record(t.installation, h)
}

// ObserveLookup records the answer to the request's own node lookup; once that answer is counted, its point is given back.
func (t *BudgetTicket) ObserveLookup(h http.Header) {
	if t == nil {
		return
	}
	t.b.mu.Lock()
	defer t.b.mu.Unlock()
	if t.b.record(t.installation, h) && !t.done && t.cost > 1 {
		t.b.release(t.installation, 1)
		t.cost--
	}
}

// Release gives the ticket's points back without an answer from GitHub.
func (t *BudgetTicket) Release() {
	if t == nil {
		return
	}
	t.b.mu.Lock()
	defer t.b.mu.Unlock()
	if t.done {
		return
	}
	t.done = true
	t.b.release(t.installation, t.cost)
}

// Observe records the headers of an answer the broker itself asked GitHub for.
func (b *GitHubBudget) Observe(installation int64, h http.Header) {
	if b == nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.record(installation, h)
}

func (b *GitHubBudget) release(installation int64, cost int) {
	if w := b.installs[installation]; w != nil {
		w.inflight = max(w.inflight-cost, 0)
	}
}

// record keeps the lowest remaining count seen for the newest reset time and reports whether it counted the answer; one from an older window is dropped.
func (b *GitHubBudget) record(installation int64, h http.Header) bool {
	remaining, reset, ok := parseGraphQLRateLimit(h)
	var skew time.Duration
	if date, err := http.ParseTime(h.Get("Date")); err == nil {
		skew = b.clock().Sub(date)
	}
	if !ok || !reset.After(b.clock().Add(-skew)) {
		return false
	}
	w := b.installs[installation]
	if w == nil {
		w = &budgetWindow{}
		b.installs[installation] = w
	}
	switch {
	case w.reset.IsZero() || reset.After(w.reset):
		w.remaining, w.reset, w.skew = remaining, reset, skew
	case reset.Equal(w.reset):
		w.remaining, w.skew = min(w.remaining, remaining), skew
	default:
		return false
	}
	return true
}

// parseGraphQLRateLimit reads the remaining points and reset time from GitHub's headers, and reports false for a missing, malformed or non-GraphQL answer.
func parseGraphQLRateLimit(h http.Header) (int, time.Time, bool) {
	if res := h.Get("X-RateLimit-Resource"); res != "" && res != "graphql" {
		return 0, time.Time{}, false
	}
	remaining, err := strconv.Atoi(h.Get("X-RateLimit-Remaining"))
	if err != nil || remaining < 0 {
		return 0, time.Time{}, false
	}
	epoch, err := strconv.ParseInt(h.Get("X-RateLimit-Reset"), 10, 64)
	if err != nil || epoch <= 0 {
		return 0, time.Time{}, false
	}
	return remaining, time.Unix(epoch, 0), true
}
