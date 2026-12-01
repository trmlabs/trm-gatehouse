package mitm

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/trmlabs/trm-gatehouse/internal/auditchain"
	"github.com/trmlabs/trm-gatehouse/internal/decoy"
	"github.com/trmlabs/trm-gatehouse/internal/httpcatalog"
)

type foldClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *foldClock) Now() time.Time          { c.mu.Lock(); defer c.mu.Unlock(); return c.now }
func (c *foldClock) advance(d time.Duration) { c.mu.Lock(); c.now = c.now.Add(d); c.mu.Unlock() }

func foldingProxy(audit *adapterAudit, max int) (*Proxy, *foldClock) {
	clock := &foldClock{now: time.Date(2026, 11, 28, 3, 0, 0, 0, time.UTC)}
	folds := newRefusalFolder(time.Minute, max)
	folds.now = clock.Now
	return &Proxy{adapter: &HeaderAdapter{Audit: audit}, folds: folds}, clock
}

func unlistedEvent(path string) auditchain.Event {
	return auditchain.Event{Pool: "cursor", Agent: "agent-1", PodUID: "pod-1", Method: http.MethodPost, Path: shapePath(path, nil)}
}

func eventsOf(a *adapterAudit, kind string) []auditchain.Event {
	var out []auditchain.Event
	for _, e := range a.all() {
		if e.Event == kind {
			out = append(out, e)
		}
	}
	return out
}

// Identical refusals from many connections write one denied row now and one denied_repeats row with the count and window once it closes.
func TestRefusalsFoldIntoOneRowWithACount(t *testing.T) {
	audit := &adapterAudit{}
	p, clock := foldingProxy(audit, 0)
	var refs []string
	for i := 0; i < 50; i++ {
		rec := httptest.NewRecorder()
		p.adapterDeny(rec, unlistedEvent("/aiserver.v1.AiService/StreamChat"), "api2.example.com:443", http.StatusForbidden, "unlisted")
		if rec.Code != http.StatusForbidden || rec.Header().Get(RefusalHeader) != "unlisted" {
			t.Fatalf("refusal %d: %d %q", i, rec.Code, rec.Header().Get(RefusalHeader))
		}
		refs = append(refs, rec.Header().Get(RefusalRefHeader))
		clock.advance(time.Second)
	}
	denied := eventsOf(audit, auditchain.EventDenied)
	if len(denied) != 1 || len(audit.all()) != 1 {
		t.Fatalf("rows within the window: %d, denied %d", len(audit.all()), len(denied))
	}
	for i, ref := range refs {
		if ref == "" || ref != denied[0].Session {
			t.Fatalf("refusal %d names row %q, want the denied row's %q", i, ref, denied[0].Session)
		}
	}
	// The next refusal of any shape after the window writes the count.
	clock.advance(time.Minute)
	p.adapterDeny(httptest.NewRecorder(), unlistedEvent("/v1/other"), "api2.example.com:443", http.StatusForbidden, "unlisted")
	repeats := eventsOf(audit, auditchain.EventDeniedRepeats)
	if len(repeats) != 1 {
		t.Fatalf("denied_repeats rows: %d", len(repeats))
	}
	r := repeats[0]
	if r.Repeats != 49 || r.Session != denied[0].Session || r.FirstSeen != "2026-11-28T03:00:00Z" || r.LastSeen != "2026-11-28T03:00:49Z" ||
		r.Outcome != "unlisted" || r.Path != "/{id}/StreamChat" || r.Target != "api2.example.com:443" || r.Pool != "cursor" {
		t.Fatalf("denied_repeats row %+v", r)
	}
}

// A refusal that differs in any recorded field, such as the Pod, path or outcome, gets its own row; only a lasting catalog refusal folds.
func TestRefusalsFoldOnlyWhenEveryFieldMatches(t *testing.T) {
	audit := &adapterAudit{}
	p, _ := foldingProxy(audit, 0)
	deny := func(e auditchain.Event, outcome string) {
		p.adapterDeny(httptest.NewRecorder(), e, "api2.example.com:443", http.StatusForbidden, outcome)
	}
	base := unlistedEvent("/v1/a")
	otherPod := base
	otherPod.PodUID = "pod-2"
	unidentified := base
	unidentified.Pool = ""
	for i := 0; i < 2; i++ {
		deny(base, "unlisted")
		deny(otherPod, "unlisted")
		deny(unlistedEvent("/v1/b"), "unlisted")
		deny(base, "not_entitled")
		deny(base, outcomeDecoy)
		deny(unidentified, "unlisted")
	}
	if got := len(eventsOf(audit, auditchain.EventDenied)); got != 3+3*2 {
		t.Fatalf("denied rows %d, want 3 folded shapes once and 3 unfolded refusals twice", got)
	}
	for _, e := range p.folds.flush() {
		if e.Repeats != 1 {
			t.Fatalf("flushed %+v", e)
		}
	}
}

// A folded repeat writes no row now, so it is refused as audit_unavailable when the trail is not recording.
func TestFoldedRepeatNeedsARecordingTrail(t *testing.T) {
	audit := &adapterAudit{}
	p, _ := foldingProxy(audit, 0)
	p.adapterDeny(httptest.NewRecorder(), unlistedEvent("/v1/a"), "api2.example.com:443", http.StatusForbidden, "unlisted")
	audit.mu.Lock()
	audit.admitErr = errors.New("chain failed")
	audit.mu.Unlock()
	rec := httptest.NewRecorder()
	p.adapterDeny(rec, unlistedEvent("/v1/a"), "api2.example.com:443", http.StatusForbidden, "unlisted")
	if rec.Code != http.StatusServiceUnavailable || rec.Header().Get(RefusalHeader) != "audit_unavailable" || rec.Header().Get(RefusalRefHeader) != "" {
		t.Fatalf("repeat with a failed trail: %d %q ref %q", rec.Code, rec.Header().Get(RefusalHeader), rec.Header().Get(RefusalRefHeader))
	}
	// The repeat answered audit_unavailable is not counted as the catalog refusal.
	if due := p.folds.flush(); len(due) != 0 {
		t.Fatalf("flushed %+v, want no count for a repeat refused as audit_unavailable", due)
	}
}

// With no further refusals, a window's count is still written once it closes.
func TestFoldedCountWrittenWithoutTraffic(t *testing.T) {
	audit := &adapterAudit{}
	p := &Proxy{adapter: &HeaderAdapter{Audit: audit}, folds: newRefusalFolder(20*time.Millisecond, 0)}
	p.folds.record = p.recordRepeats
	defer p.folds.flush()
	for i := 0; i < 3; i++ {
		p.adapterDeny(httptest.NewRecorder(), unlistedEvent("/v1/a"), "api2.example.com:443", http.StatusForbidden, "unlisted")
	}
	deadline := time.Now().Add(5 * time.Second)
	for len(eventsOf(audit, auditchain.EventDeniedRepeats)) == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if repeats := eventsOf(audit, auditchain.EventDeniedRepeats); len(repeats) != 1 || repeats[0].Repeats != 2 {
		t.Fatalf("denied_repeats with no traffic: %+v", repeats)
	}
	p.folds.mu.Lock()
	open, timer := len(p.folds.entries), p.folds.timer
	p.folds.mu.Unlock()
	if open != 0 || timer != nil {
		t.Fatalf("after the window: %d open, timer %v", open, timer)
	}
}

// A decoy row records no path, but its body names the shape as any refusal's does.
func TestDecoyRefusalBodyNamesTheShape(t *testing.T) {
	audit := &adapterAudit{}
	p, _ := foldingProxy(audit, 0)
	rec := httptest.NewRecorder()
	p.refuseDecoy(rec, unlistedEvent("/v1/a"), "api2.example.com:443", decoy.Match{Label: "cursor/planted", Surface: decoy.SurfaceHeader})
	e := audit.last()
	if e.Outcome != outcomeDecoy || e.Path != "" {
		t.Fatalf("decoy row outcome %q path %q", e.Outcome, e.Path)
	}
	if want := " Refused: POST api2.example.com:443 /v1/a. Reference: " + e.Session + ".\n"; !strings.HasSuffix(rec.Body.String(), want) {
		t.Fatalf("decoy body %q, want suffix %q", rec.Body.String(), want)
	}
}

// Past the table's bound a new shape is recorded every time, never dropped.
func TestFoldTableFullRecordsEveryRefusal(t *testing.T) {
	audit := &adapterAudit{}
	p, _ := foldingProxy(audit, 2)
	for i := 0; i < 3; i++ {
		for _, path := range []string{"/v1/a", "/v1/b", "/v1/c"} {
			p.adapterDeny(httptest.NewRecorder(), unlistedEvent(path), "api2.example.com:443", http.StatusForbidden, "unlisted")
		}
	}
	if got := len(eventsOf(audit, auditchain.EventDenied)); got != 2+3 {
		t.Fatalf("denied rows %d, want two folded shapes once and the third every time", got)
	}
}

// Shutdown writes the counts still open.
func TestShutdownFlushesFoldedCounts(t *testing.T) {
	audit := &adapterAudit{}
	p, _ := foldingProxy(audit, 0)
	p.adapter.Catalog, p.adapter.Keys = &swapCatalog{}, &adapterKeys{}
	p.upstream = &http.Transport{}
	p.httpServer = &http.Server{ReadHeaderTimeout: time.Second}
	for i := 0; i < 4; i++ {
		p.adapterDeny(httptest.NewRecorder(), unlistedEvent("/v1/a"), "api2.example.com:443", http.StatusForbidden, "unlisted")
	}
	if err := p.Shutdown(t.Context()); err != nil {
		t.Fatal(err)
	}
	if repeats := eventsOf(audit, auditchain.EventDeniedRepeats); len(repeats) != 1 || repeats[0].Repeats != 3 {
		t.Fatalf("denied_repeats after shutdown: %+v", repeats)
	}
	// A refusal on a connection still open after that final write gets its own row.
	before := len(eventsOf(audit, auditchain.EventDenied))
	for i := 0; i < 2; i++ {
		p.adapterDeny(httptest.NewRecorder(), unlistedEvent("/v1/a"), "api2.example.com:443", http.StatusForbidden, "unlisted")
	}
	if got := len(eventsOf(audit, auditchain.EventDenied)) - before; got != 2 {
		t.Fatalf("denied rows after shutdown: %d, want 2", got)
	}
}

// The refusal names the request's method, host and shaped path and its row, and neither the body nor any row holds the query or a token.
func TestRefusalBodyNamesShapeAndReference(t *testing.T) {
	audit := &adapterAudit{}
	p, _ := foldingProxy(audit, 0)
	raw := "/v1/runs/0b9e6f3a-1c2d-4e5f-8a9b-0c1d2e3f4a5b/bot123456:SECRET-TOKEN/send"
	rec := httptest.NewRecorder()
	p.adapterDeny(rec, unlistedEvent(raw+"?key=sk-live-QUERYSECRET"), "api2.example.com:443", http.StatusForbidden, "unlisted")
	ref := rec.Header().Get(RefusalRefHeader)
	body := rec.Body.String()
	want := "unlisted: " + refusals["unlisted"].next + " Refused: POST api2.example.com:443 /v1/runs/{uuid}/{id}/send. Reference: " + ref + ".\n"
	if ref == "" || body != want {
		t.Fatalf("body %q, want %q", body, want)
	}
	for _, e := range audit.all() {
		for _, secret := range []string{"SECRET", "QUERYSECRET", "key=", "0b9e6f3a"} {
			if strings.Contains(e.Path, secret) || strings.Contains(body, secret) {
				t.Fatalf("%q reached the row path %q or body", secret, e.Path)
			}
		}
	}
	if len(ref) != 24 || strconv.Quote(ref) != `"`+ref+`"` {
		t.Fatalf("reference %q", ref)
	}
}

// Through the proxy, an identified caller's unlisted path is recorded and answered by its shape, never "unmatched", the raw ID or the query.
func TestAdapterUnlistedPathRecordsItsShape(t *testing.T) {
	f := newAdapterFixture(t)
	code, body, err := f.do(t, "POST", "/v1/admin/0b9e6f3a-1c2d-4e5f-8a9b-0c1d2e3f4a5b/ListUsers?token=query-secret", "", nil)
	if err != nil || code != http.StatusForbidden {
		t.Fatalf("unlisted path: %d %v", code, err)
	}
	e := f.audit.last()
	if e.Outcome != "unlisted" || e.Path != "/v1/admin/{uuid}/ListUsers" {
		t.Fatalf("row outcome %q path %q", e.Outcome, e.Path)
	}
	want := " Refused: POST example.com:" + strconv.Itoa(f.port) + " /v1/admin/{uuid}/ListUsers. Reference: " + e.Session + ".\n"
	if !strings.HasPrefix(body, "unlisted: ") || !strings.HasSuffix(body, want) || strings.Contains(body, "query-secret") || strings.Contains(body, "0b9e6f3a") {
		t.Fatalf("body %q, want suffix %q", body, want)
	}
}

// Through the proxy, a long segment the host's catalog lists stays in the row and the body; an unlisted one beside it is masked.
func TestAdapterRefusalKeepsListedSegments(t *testing.T) {
	f := newAdapterFixture(t, func(o *Options) {
		port := o.HeaderAdapter.Catalog.Current().Entries()[0].Port
		catalog, err := httpcatalog.Parse([]byte(fmt.Sprintf(`{"entries":[{
			"name":"llm","host":"example.com","port":%d,"pathPrefixes":["/aiserver.v1.DashboardService/GetTeams"],"methods":["POST"],
			"header":"Authorization","scheme":"Bearer","placeholder":"__vault_LLM_KEY__",
			"key":{"mount":"gatehouse","path":"vendors/llm","field":"key"},"pools":["pool-agent"]}]}`, port)))
		if err != nil {
			t.Fatal(err)
		}
		o.HeaderAdapter.Catalog = catalog
	})
	code, body, err := f.do(t, "POST", "/aiserver.v1.DashboardService/qwhzkxmvbtrlpdnfgsjcvb?x=1", "", nil)
	if err != nil || code != http.StatusForbidden {
		t.Fatalf("unlisted method: %d %v", code, err)
	}
	if e := f.audit.last(); e.Outcome != "unlisted" || e.Path != "/aiserver.v1.DashboardService/{id}" {
		t.Fatalf("row outcome %q path %q", e.Outcome, e.Path)
	}
	if !strings.Contains(body, " /aiserver.v1.DashboardService/{id}. Reference: ") || strings.Contains(body, "qwhzkx") {
		t.Fatalf("body %q", body)
	}
}
