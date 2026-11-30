package mitm

import (
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/trmlabs/trm-gatehouse/internal/auditchain"
	"github.com/trmlabs/trm-gatehouse/internal/httpcatalog"
)

func rateHeaders(remaining int, reset time.Time, resource string) http.Header {
	h := http.Header{}
	h.Set("X-RateLimit-Remaining", strconv.Itoa(remaining))
	h.Set("X-RateLimit-Reset", strconv.FormatInt(reset.Unix(), 10))
	if resource != "" {
		h.Set("X-RateLimit-Resource", resource)
	}
	return h
}

func TestParseGraphQLRateLimit(t *testing.T) {
	reset := time.Unix(1900000000, 0)
	for _, tc := range []struct {
		name      string
		h         http.Header
		remaining int
		ok        bool
	}{
		{"graphql", rateHeaders(4200, reset, "graphql"), 4200, true},
		{"no resource header", rateHeaders(10, reset, ""), 10, true},
		{"zero left", rateHeaders(0, reset, "graphql"), 0, true},
		{"core resource", rateHeaders(10, reset, "core"), 0, false},
		{"no headers", http.Header{}, 0, false},
		{"not a number", http.Header{"X-Ratelimit-Remaining": {"many"}, "X-Ratelimit-Reset": {"1900000000"}}, 0, false},
		{"negative", rateHeaders(-1, reset, "graphql"), 0, false},
		{"no reset", http.Header{"X-Ratelimit-Remaining": {"10"}}, 0, false},
		{"bad reset", http.Header{"X-Ratelimit-Remaining": {"10"}, "X-Ratelimit-Reset": {"soon"}}, 0, false},
	} {
		remaining, got, ok := parseGraphQLRateLimit(tc.h)
		if ok != tc.ok || remaining != tc.remaining || ok && !got.Equal(reset) {
			t.Errorf("%s: got %d %v %v, want %d %v", tc.name, remaining, got, ok, tc.remaining, tc.ok)
		}
	}
}

func budgetAt(floor int, clock *atomic.Int64) *GitHubBudget {
	b := NewGitHubBudget(floor)
	b.now = func() time.Time { return time.Unix(clock.Load(), 0) }
	return b
}

func TestGitHubBudgetRefusesNearTheFloorAndRecovers(t *testing.T) {
	var clock atomic.Int64
	clock.Store(1000)
	b := budgetAt(100, &clock)
	reset := time.Unix(1600, 0)
	ticket, _, ok := b.Admit(42, 1)
	if !ok {
		t.Fatal("refused before GitHub has answered")
	}
	ticket.Observe(rateHeaders(150, reset, "graphql"))
	ticket, _, ok = b.Admit(42, 1)
	if !ok {
		t.Fatal("refused above the floor")
	}
	ticket.Observe(rateHeaders(99, reset, "graphql"))
	if _, wait, ok := b.Admit(42, 1); ok || wait != 600*time.Second {
		t.Fatalf("below the floor: admitted %v, wait %v", ok, wait)
	}
	if _, _, ok := b.Admit(43, 1); !ok {
		t.Fatal("another installation was refused")
	}
	// An older window's answer and a REST answer change nothing.
	b.Observe(42, rateHeaders(5000, time.Unix(1200, 0), "graphql"))
	b.Observe(42, rateHeaders(5000, reset, "core"))
	if _, _, ok := b.Admit(42, 1); ok {
		t.Fatal("admitted on an old window or a REST answer")
	}
	// Another answer in the same window never raises the count.
	b.Observe(42, rateHeaders(300, reset, "graphql"))
	if _, _, ok := b.Admit(42, 1); ok {
		t.Fatal("admitted after a higher count in the same window")
	}
	clock.Store(1600)
	if ticket, _, ok = b.Admit(42, 1); !ok {
		t.Fatal("still refused at the reset time")
	}
	ticket.Observe(rateHeaders(5000, time.Unix(5200, 0), "graphql"))
	if _, _, ok := b.Admit(42, 1); !ok {
		t.Fatal("refused in the new window")
	}
}

func TestGitHubBudgetAtTheFloorAdmitsOne(t *testing.T) {
	var clock atomic.Int64
	clock.Store(1000)
	b := budgetAt(100, &clock)
	b.Observe(42, rateHeaders(100, time.Unix(1600, 0), "graphql"))
	first, _, ok := b.Admit(42, 1)
	if !ok {
		t.Fatal("refused at exactly the floor")
	}
	if _, _, ok := b.Admit(42, 1); ok {
		t.Fatal("a second request in flight at the floor was admitted")
	}
	first.Release()
	first.Release()
	if _, _, ok := b.Admit(42, 1); !ok {
		t.Fatal("refused after the slot was released")
	}
}

func TestGitHubBudgetConcurrentRequestsShareTheHeadroom(t *testing.T) {
	var clock atomic.Int64
	clock.Store(1000)
	b := budgetAt(100, &clock)
	b.Observe(42, rateHeaders(102, time.Unix(1600, 0), "graphql"))
	var admitted atomic.Int32
	var wg sync.WaitGroup
	tickets := make(chan *BudgetTicket, 60)
	for range 60 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if ticket, _, ok := b.Admit(42, 1); ok {
				admitted.Add(1)
				tickets <- ticket
			}
			b.Observe(43, rateHeaders(5000, time.Unix(1600, 0), "graphql"))
		}()
	}
	wg.Wait()
	if got := admitted.Load(); got != 3 {
		t.Fatalf("admitted %d of 60 with 2 points over the floor, want 3", got)
	}
	close(tickets)
	for ticket := range tickets {
		ticket.Observe(rateHeaders(90, time.Unix(1600, 0), "graphql"))
	}
	if _, _, ok := b.Admit(42, 1); ok {
		t.Fatal("admitted below the floor after the answers arrived")
	}
}

func TestGitHubBudgetCapsRequestsWhileTheCountIsUnknown(t *testing.T) {
	var clock atomic.Int64
	clock.Store(1000)
	b := budgetAt(100, &clock)
	var tickets []*BudgetTicket
	for range unknownWindowInflight {
		ticket, _, ok := b.Admit(42, 1)
		if !ok {
			t.Fatal("refused under the cap")
		}
		tickets = append(tickets, ticket)
	}
	if _, wait, ok := b.Admit(42, 1); ok || wait != time.Second {
		t.Fatalf("admitted past the cap with no count: %v %v", ok, wait)
	}
	tickets[0].Observe(rateHeaders(5000, time.Unix(1600, 0), "graphql"))
	if _, _, ok := b.Admit(42, 1); !ok {
		t.Fatal("refused once the count is known and above the floor")
	}
}

func TestGitHubBudgetFollowsGitHubsClockNotTheReplicas(t *testing.T) {
	var clock atomic.Int64
	clock.Store(1000)
	b := budgetAt(100, &clock)
	h := rateHeaders(10, time.Unix(1600, 0), "graphql")
	h.Set("Date", time.Unix(900, 0).UTC().Format(http.TimeFormat)) // this replica runs 100 seconds ahead
	b.Observe(42, h)
	if _, wait, ok := b.Admit(42, 1); ok || wait != 700*time.Second {
		t.Fatalf("ahead replica: admitted %v, wait %v, want 700s", ok, wait)
	}
	clock.Store(1600)
	if _, _, ok := b.Admit(42, 1); ok {
		t.Fatal("window ended on the replica's clock while GitHub's had 100 seconds left")
	}
	clock.Store(1700)
	if _, _, ok := b.Admit(42, 1); !ok {
		t.Fatal("still refused after GitHub's reset")
	}
}

func TestNilGitHubBudgetAdmitsEverything(t *testing.T) {
	var b *GitHubBudget
	ticket, wait, ok := b.Admit(42, 1)
	if !ok || wait != 0 {
		t.Fatalf("nil budget refused: %v %v", ok, wait)
	}
	ticket.Observe(rateHeaders(0, time.Now().Add(time.Hour), "graphql"))
	ticket.Release()
	b.Observe(42, rateHeaders(0, time.Now().Add(time.Hour), "graphql"))
}

const budgetRead = `{"query":"query { repository(owner: \"example-org\", name: \"example-repo\") { pullRequest(number: 12) { title } } }"}`

func (f *graphqlFixture) answerWith(remaining int, reset time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.replyHeaders = map[string]string{"X-RateLimit-Resource": "graphql", "X-RateLimit-Remaining": strconv.Itoa(remaining), "X-RateLimit-Reset": strconv.FormatInt(reset.Unix(), 10)}
}

func TestGitHubGraphQLBudgetRefusesNearTheFloorAndRecovers(t *testing.T) {
	f := newGraphQLFixture(t)
	var offset atomic.Int64
	budget := NewGitHubBudget(100)
	budget.now = func() time.Time { return time.Now().Add(time.Duration(offset.Load())) }
	f.proxy.adapter.GitHubBudget = budget
	f.answerWith(4000, time.Now().Add(time.Hour))
	if code, _ := f.send(t, http.MethodPost, "/graphql", nil, budgetRead); code != http.StatusOK {
		t.Fatalf("first read: %d %q", code, f.audit.last().Outcome)
	}
	f.answerWith(60, time.Now().Add(time.Hour))
	if code, _ := f.send(t, http.MethodPost, "/graphql", nil, budgetRead); code != http.StatusOK {
		t.Fatalf("read that brought the budget under the floor: %d", code)
	}
	f.mu.Lock()
	minted, relayed := len(f.mintedFor), len(f.received)
	f.mu.Unlock()

	r, _ := http.NewRequest(http.MethodPost, "https://example.com:"+strconv.Itoa(f.port)+"/graphql", strings.NewReader(budgetRead))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Authorization", "token "+githubTokenPlaceholder)
	resp, err := f.client.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	retry, _ := strconv.Atoi(resp.Header.Get("Retry-After"))
	last := f.audit.last()
	if resp.StatusCode != http.StatusServiceUnavailable || resp.Header.Get(RefusalHeader) != "graphql_budget" || retry < 3500 || retry > 3600 ||
		last.Outcome != "graphql_budget" || last.Event != auditchain.EventDenied || last.Status != http.StatusServiceUnavailable {
		t.Fatalf("under the floor: %d code %q Retry-After %q, row %q %q %d", resp.StatusCode, resp.Header.Get(RefusalHeader), resp.Header.Get("Retry-After"), last.Event, last.Outcome, last.Status)
	}
	f.mu.Lock()
	if len(f.mintedFor) != minted || len(f.received) != relayed {
		t.Fatalf("a refused request minted %d tokens and relayed %d requests", len(f.mintedFor)-minted, len(f.received)-relayed)
	}
	f.mu.Unlock()

	offset.Store(int64(2 * time.Hour))
	f.answerWith(4900, time.Now().Add(3*time.Hour))
	if code, _ := f.send(t, http.MethodPost, "/graphql", nil, budgetRead); code != http.StatusOK || f.audit.last().Outcome != "completed" {
		t.Fatalf("after the reset: %d %q", code, f.audit.last().Outcome)
	}
}

// With the budget off, GitHub saying no points are left changes nothing: every answer and audit row is the one the broker always gave.
func TestGitHubGraphQLBudgetOffChangesNothing(t *testing.T) {
	f := newGraphQLFixture(t)
	if f.proxy.adapter.GitHubBudget != nil {
		t.Fatal("the budget is on by default")
	}
	const reply = `{"data":{"repository":{"pullRequest":{"title":"t"}}}}`
	f.mu.Lock()
	f.reply = reply
	f.mu.Unlock()
	f.answerWith(0, time.Now().Add(time.Hour))
	for i := range 4 {
		code, body := f.send(t, http.MethodPost, "/graphql", nil, budgetRead)
		if code != http.StatusOK || body != reply {
			t.Fatalf("request %d: %d %q", i, code, body)
		}
	}
	for _, e := range f.audit.all() {
		if e.Outcome == "graphql_budget" || e.Event == auditchain.EventDenied {
			t.Fatalf("a refusal row with the budget off: %q %q", e.Event, e.Outcome)
		}
	}
	if got := f.relayed(); len(got) != 4 {
		t.Fatalf("relayed %d of 4 requests", len(got))
	}
}

// A request whose node IDs the broker must look up first holds two points until it is answered.
func TestGitHubBudgetChargesANodeLookupAsTwoPoints(t *testing.T) {
	var clock atomic.Int64
	clock.Store(1000)
	b := budgetAt(100, &clock)
	b.Observe(42, rateHeaders(102, time.Unix(1600, 0), "graphql"))
	write, _, ok := b.Admit(42, 2)
	if !ok {
		t.Fatal("a two-point request refused with two points over the floor")
	}
	if _, _, ok := b.Admit(42, 2); ok {
		t.Fatal("a second two-point request admitted on the same headroom")
	}
	read, _, ok := b.Admit(42, 1)
	if !ok {
		t.Fatal("a one-point request refused at the floor")
	}
	write.Release()
	read.Release()
	if _, _, ok := b.Admit(42, 2); !ok {
		t.Fatal("two points were not given back")
	}
	if _, _, ok := b.Admit(42, 0); !ok {
		t.Fatal("a zero cost was not read as one point")
	}
	b.Observe(42, rateHeaders(100, time.Unix(1600, 0), "graphql"))
	if _, _, ok := b.Admit(43, 1); !ok {
		t.Fatal("another installation was refused")
	}

	var admitted atomic.Int32
	var wg sync.WaitGroup
	burst := budgetAt(100, &clock)
	burst.Observe(7, rateHeaders(104, time.Unix(1600, 0), "graphql"))
	for range 40 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, _, ok := burst.Admit(7, 2); ok {
				admitted.Add(1)
			}
		}()
	}
	wg.Wait()
	if got := admitted.Load(); got != 2 {
		t.Fatalf("admitted %d two-point requests with 4 points over the floor, want 2", got)
	}

	unknown := budgetAt(100, &clock)
	for range unknownWindowInflight / 2 {
		if _, _, ok := unknown.Admit(9, 2); !ok {
			t.Fatal("refused under the unknown-window cap")
		}
	}
	if _, _, ok := unknown.Admit(9, 1); ok {
		t.Fatal("admitted past the unknown-window cap in points")
	}
}

func TestCachedNodesSplitsKnownFromMissing(t *testing.T) {
	p := &Proxy{}
	targets := []httpcatalog.GraphQLTarget{{ID: "PR_a", Kind: httpcatalog.TargetPullRequestWrite}, {ID: "LA_b", Kind: httpcatalog.TargetLabel}, {ID: "PR_a", Kind: httpcatalog.TargetPullRequest}}
	if facts, missing := p.cachedNodes("api.github.com", nil); len(facts) != 0 || len(missing) != 0 {
		t.Fatalf("no targets: %v %v", facts, missing)
	}
	if _, missing := p.cachedNodes("api.github.com", targets); len(missing) != 2 {
		t.Fatalf("uncached targets: missing %v, want each ID once", missing)
	}
	p.graphql.storeNode("api.github.com", "PR_a", nodeFact{Type: "PullRequest", Repo: "example-org/example-repo"})
	if facts, missing := p.cachedNodes("api.github.com", targets); len(missing) != 1 || missing[0] != "LA_b" || facts["PR_a"].Type != "PullRequest" {
		t.Fatalf("one target cached: %v %v", facts, missing)
	}
	if _, missing := p.cachedNodes("other.example", targets); len(missing) != 2 {
		t.Fatalf("another host's cache was read: %v", missing)
	}
}

// The node lookup's own answer gives its point back once GitHub's count includes it, so the lookup is not counted twice.
func TestGitHubBudgetLookupAnswerGivesItsPointBack(t *testing.T) {
	var clock atomic.Int64
	clock.Store(1000)
	b := budgetAt(100, &clock)
	reset := time.Unix(1600, 0)
	b.Observe(42, rateHeaders(102, reset, "graphql"))
	write, _, ok := b.Admit(42, 2)
	if !ok {
		t.Fatal("refused with headroom")
	}
	write.ObserveLookup(http.Header{})
	if _, _, ok := b.Admit(42, 2); ok {
		t.Fatal("a lookup answer without a count gave a point back")
	}
	write.ObserveLookup(rateHeaders(101, reset, "graphql"))
	if _, _, ok := b.Admit(42, 1); !ok {
		t.Fatal("the lookup's point is still held after GitHub counted it")
	}
	write.ObserveLookup(rateHeaders(101, reset, "graphql"))
	write.Observe(rateHeaders(100, reset, "graphql"))
	write.Observe(rateHeaders(100, reset, "graphql"))
	write.ObserveLookup(rateHeaders(100, reset, "graphql"))
	b.mu.Lock()
	inflight := b.installs[42].inflight
	b.mu.Unlock()
	if inflight != 1 {
		t.Fatalf("in flight %d after the write settled, want the one read still held", inflight)
	}
}

// Through the proxy, a write naming an uncached node is charged two points: refused at the floor where a read still passes.
func TestGitHubGraphQLBudgetChargesTheNodeLookup(t *testing.T) {
	f := newGraphQLFixture(t)
	budget := NewGitHubBudget(100)
	f.proxy.adapter.GitHubBudget = budget
	budget.Observe(42, rateHeaders(100, time.Now().Add(time.Hour), "graphql"))
	write := graphqlMutation("addComment", "AddCommentInput", map[string]any{"subjectId": ownPR, "body": "x"})
	if code, _ := f.send(t, http.MethodPost, "/graphql", nil, write); code != http.StatusServiceUnavailable || f.audit.last().Outcome != "graphql_budget" {
		t.Fatalf("write needing a lookup at the floor: %d %q", code, f.audit.last().Outcome)
	}
	f.mu.Lock()
	lookups := f.lookups
	f.mu.Unlock()
	if lookups != 0 {
		t.Fatalf("a refused write sent %d node lookups", lookups)
	}
	if code, _ := f.send(t, http.MethodPost, "/graphql", nil, budgetRead); code != http.StatusOK {
		t.Fatalf("read at the floor: %d %q", code, f.audit.last().Outcome)
	}
	budget.Observe(42, rateHeaders(101, time.Now().Add(2*time.Hour), "graphql"))
	if code, _ := f.send(t, http.MethodPost, "/graphql", nil, write); code != http.StatusOK {
		t.Fatalf("write with two points of headroom: %d %q", code, f.audit.last().Outcome)
	}
	f.mu.Lock()
	lookups = f.lookups
	f.mu.Unlock()
	if lookups != 1 {
		t.Fatalf("node lookups %d, want 1", lookups)
	}
}
