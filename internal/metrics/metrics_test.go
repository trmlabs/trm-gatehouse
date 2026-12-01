package metrics

import (
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/trmlabs/trm-gatehouse/internal/auditchain"
)

func scrape(t *testing.T, r *Registry) string {
	t.Helper()
	rec := httptest.NewRecorder()
	r.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d", rec.Code)
	}
	return rec.Body.String()
}

func TestServedRefusedAndDuration(t *testing.T) {
	r := New()
	r.Observe(auditchain.Event{Event: auditchain.EventHTTPResponse, Pool: "agents", Binding: "github/some-repo", Method: "GET", Status: 200, Duration: 40})
	r.Observe(auditchain.Event{Event: auditchain.EventHTTPResponse, Pool: "agents", Binding: "github/other-repo", Method: "GET", Status: 200, Duration: 3000})
	r.Observe(auditchain.Event{Event: auditchain.EventDenied, Pool: "agents", Binding: "slack", Method: "POST", Outcome: "pool", Status: 403})
	r.Observe(auditchain.Event{Event: auditchain.EventSessionOpen, Pool: "agents", Binding: "vault1/orders", Outcome: "admitted"})
	r.Observe(auditchain.Event{Event: auditchain.EventTransaction, Pool: "agents", Binding: "vault1/orders", Duration: 7})
	r.Observe(auditchain.Event{Event: auditchain.EventCheckpoint})
	out := scrape(t, r)
	for _, want := range []string{
		`gatehouse_calls_served_total{surface="http",platform="agents",system="github",code="2xx"} 2`,
		`gatehouse_calls_refused_total{surface="http",platform="agents",system="slack",reason="pool"} 1`,
		`gatehouse_calls_served_total{surface="database",platform="agents",system="orders"} 1`,
		`gatehouse_call_duration_seconds_bucket{surface="http",platform="agents",le="0.05"} 1`,
		`gatehouse_call_duration_seconds_bucket{surface="http",platform="agents",le="5"} 2`,
		`gatehouse_call_duration_seconds_bucket{surface="http",platform="agents",le="+Inf"} 2`,
		`gatehouse_call_duration_seconds_count{surface="http",platform="agents"} 2`,
		`gatehouse_call_duration_seconds_count{surface="database",platform="agents"} 1`,
	} {
		if !strings.Contains(out, want+"\n") {
			t.Errorf("missing line %q in:\n%s", want, out)
		}
	}
}

func TestLabelsNeverCarrySensitiveFields(t *testing.T) {
	r := New()
	r.Observe(auditchain.Event{
		Event: auditchain.EventHTTPResponse, Pool: "agents", Binding: "github/secret-repo", Method: "GET", Status: 200, Duration: 1,
		Path: "/repos/secret-path", Requester: "someone@example.com", User: "user-1", Agent: "agent-1", Session: "sess-1", TokenSHA256: "tokenhash",
		Route: "route-1", Branch: "feature-x", PodUID: "pod-uid-1", Target: "api.example.com", UpstreamMessage: "echoed text",
	})
	out := scrape(t, r)
	for _, leak := range []string{"/repos", "someone", "user-1", "agent-1", "sess-1", "tokenhash", "route-1", "feature-x", "pod-uid-1", "api.example.com", "echoed", "secret-repo"} {
		if strings.Contains(out, leak) {
			t.Errorf("output leaks %q:\n%s", leak, out)
		}
	}
}

func TestCardinalityIsBounded(t *testing.T) {
	r := New()
	for i := 0; i < 500; i++ {
		r.Observe(auditchain.Event{Event: auditchain.EventDenied, Pool: fmt.Sprintf("p%d", i), Binding: fmt.Sprintf("s%d", i), Outcome: fmt.Sprintf("o%d", i), Method: "GET"})
	}
	out := scrape(t, r)
	var series int
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "gatehouse_calls_refused_total{") {
			series++
		}
	}
	if max := (maxPlatforms + 1) * (maxSystems + 1) * (maxReasons + 1); series > max || series == 0 {
		t.Fatalf("%d refused series, want 1..%d", series, max)
	}
	for _, want := range []string{`platform="other"`, `system="other"`, `reason="other"`} {
		if !strings.Contains(out, want) {
			t.Errorf("overflow label %s missing", want)
		}
	}
	if strings.Contains(out, `platform="p499"`) {
		t.Error("a value past the cap was kept")
	}
}

func TestSeriesCapHoldsWithManyCombinations(t *testing.T) {
	r := New()
	for i := 0; i < maxPlatforms; i++ {
		for j := 0; j < maxSystems; j++ {
			for k := 0; k < maxReasons; k++ {
				r.Observe(auditchain.Event{Event: auditchain.EventDenied, Pool: fmt.Sprint("p", i), Binding: fmt.Sprint("s", j), Outcome: fmt.Sprint("o", k), Method: "GET"})
			}
		}
	}
	if len(r.refused) > maxSeries+1 {
		t.Fatalf("%d refused series, want at most %d", len(r.refused), maxSeries+1)
	}
}

func TestDecoyRefusalsShareSeriesWithOrdinaryRefusals(t *testing.T) {
	ordinary := New()
	withDecoys := New()
	// Refusals an identified caller and a login before authentication really produce.
	for _, r := range []*Registry{ordinary, withDecoys} {
		r.Observe(auditchain.Event{Event: auditchain.EventDenied, Pool: "agents", Method: "GET", Outcome: "unlisted", Status: 403})
		r.Observe(auditchain.Event{Event: auditchain.EventDenied, Outcome: "authentication", Operation: "pg.session"})
		r.Observe(auditchain.Event{Event: auditchain.EventDenied, Method: "CONNECT", Outcome: "refused", Status: 407})
	}
	withDecoys.Observe(auditchain.Event{Event: auditchain.EventDenied, Binding: "decoy/pool-a/name-4", Method: "CONNECT", Outcome: "decoy_credential", Status: 407})
	// A method outside the audited list leaves Method empty, so these rows have no method at all.
	for _, r := range []*Registry{ordinary, withDecoys} {
		r.Observe(auditchain.Event{Event: auditchain.EventDenied, Pool: "agents", Outcome: "unlisted", Status: 403})
		r.Observe(auditchain.Event{Event: auditchain.EventDenied, Outcome: "refused", Status: 403})
	}
	withDecoys.Observe(auditchain.Event{Event: auditchain.EventDenied, Pool: "agents", Binding: "decoy/pool-a/name-5", Outcome: "decoy_credential", Status: 403})
	withDecoys.Observe(auditchain.Event{Event: auditchain.EventDenied, Binding: "decoy/pool-a/name-6", Outcome: "decoy_credential", Status: 403})
	withDecoys.Observe(auditchain.Event{Event: auditchain.EventDenied, Pool: "agents", Binding: "decoy/pool-a/name-1", Method: "GET", Outcome: "decoy_credential", Status: 403})
	withDecoys.Observe(auditchain.Event{Event: auditchain.EventDenied, Binding: "decoy/pool-b/name-2", Outcome: "decoy_credential", Database: "orders", Operation: "pg.session"})
	withDecoys.Observe(auditchain.Event{Event: auditchain.EventDenied, Binding: "decoy/pool-b/name-3", Outcome: "decoy_credential", Operation: "pg.session"})
	out, base := scrape(t, withDecoys), scrape(t, ordinary)
	if strings.Contains(out, "decoy") {
		t.Fatalf("a decoy refusal is visible:\n%s", out)
	}
	for _, want := range []string{
		`gatehouse_calls_refused_total{surface="http",platform="agents",system="none",reason="unlisted"} 2`,
		`gatehouse_calls_refused_total{surface="database",platform="none",system="none",reason="authentication"} 3`,
		`gatehouse_calls_refused_total{surface="http",platform="none",system="none",reason="refused"} 2`,
	} {
		if !strings.Contains(out, want+"\n") {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Count(out, "gatehouse_calls_refused_total{") != strings.Count(base, "gatehouse_calls_refused_total{") {
		t.Errorf("a decoy added a series real refusals do not fill:\n%s", out)
	}
}

func TestServedHTTPCarriesStatusClass(t *testing.T) {
	r := New()
	for _, status := range []int{200, 204, 404, 502, 0} {
		r.Observe(auditchain.Event{Event: auditchain.EventHTTPResponse, Pool: "agents", Binding: "github/x", Method: "GET", Status: status})
	}
	r.Observe(auditchain.Event{Event: auditchain.EventHTTPResponse, Pool: "agents", Binding: "github/x", Method: "POST", Status: 200, GRPCStatus: "14"})
	r.Observe(auditchain.Event{Event: auditchain.EventHTTPResponse, Pool: "agents", Binding: "github/x", Method: "POST", Status: 200, GRPCStatus: "0"})
	r.Observe(auditchain.Event{Event: auditchain.EventHTTPResponse, Pool: "agents", Binding: "github/x", Method: "GET", Status: 200, Outcome: "response_too_large"})
	r.Observe(auditchain.Event{Event: auditchain.EventHTTPResponse, Pool: "agents", Binding: "github/x", Method: "GET", Status: 200, Outcome: "completed"})
	r.Observe(auditchain.Event{Event: auditchain.EventHTTPResponse, Pool: "agents", Binding: "github/x", Method: "POST", Status: 200, Outcome: "answered"})
	r.Observe(auditchain.Event{Event: auditchain.EventHTTPResponse, Pool: "agents", Binding: "github/x", Method: "POST", Status: 200, Outcome: "subagent_registered"})
	out := scrape(t, r)
	for _, want := range []string{
		`gatehouse_calls_served_total{surface="http",platform="agents",system="github",code="2xx"} 6`,
		`gatehouse_calls_served_total{surface="http",platform="agents",system="github",code="failed"} 2`,
		`gatehouse_calls_served_total{surface="http",platform="agents",system="github",code="4xx"} 1`,
		`gatehouse_calls_served_total{surface="http",platform="agents",system="github",code="5xx"} 1`,
		`gatehouse_calls_served_total{surface="http",platform="agents",system="github",code="unknown"} 1`,
	} {
		if !strings.Contains(out, want+"\n") {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
}

func TestPreAuthenticationDatabaseRefusalIsADatabaseCall(t *testing.T) {
	r := New()
	r.Observe(auditchain.Event{Event: auditchain.EventDenied, Outcome: "authentication", Operation: "pg.session"})
	if out := scrape(t, r); !strings.Contains(out, `surface="database"`) || strings.Contains(out, `surface="other"`) {
		t.Fatalf("pre-authentication database refusal mislabelled:\n%s", out)
	}
}

func TestScrapeOrderIsStableAndConcurrentWithObserve(t *testing.T) {
	r := New()
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 500; i++ {
			r.Observe(auditchain.Event{Event: auditchain.EventHTTPResponse, Pool: fmt.Sprint("p", i%8), Binding: fmt.Sprint("s", i%20), Method: "GET", Status: 200, Duration: int64(i)})
		}
	}()
	for i := 0; i < 20; i++ {
		scrape(t, r)
	}
	<-done
	if a, b := scrape(t, r), scrape(t, r); a != b {
		t.Fatal("two scrapes of the same state differ")
	}
}

func TestDatabaseRefusalWithoutDatabaseField(t *testing.T) {
	r := New()
	r.Observe(auditchain.Event{Event: auditchain.EventDenied, Pool: "agents", Binding: "vault1/orders", Outcome: "read_only"})
	out := scrape(t, r)
	if !strings.Contains(out, `gatehouse_calls_refused_total{surface="database",platform="agents",system="orders",reason="read_only"} 1`) {
		t.Fatalf("database refusal mislabelled:\n%s", out)
	}
}

func TestRevocationRowsAreNotCalls(t *testing.T) {
	r := New()
	r.Observe(auditchain.Event{Event: auditchain.EventHTTPResponse, Pool: "agents", Binding: "github/revoke", Method: "POST", Status: 200, Duration: 5})
	if out := scrape(t, r); strings.Contains(out, "github") {
		t.Fatalf("revoke row counted:\n%s", out)
	}
}

func TestServeRefusesNonLoopbackUnlessAllowed(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	if _, err := Serve("0.0.0.0:0", false, New(), logger); err == nil {
		t.Fatal("non-loopback address accepted")
	}
	if _, err := Serve("example.invalid:9464", false, New(), logger); err == nil {
		t.Fatal("hostname accepted")
	}
	stop, err := Serve("0.0.0.0:0", true, New(), logger)
	if err != nil {
		t.Fatal(err)
	}
	stop()
}

func TestHandlerRejectsWrites(t *testing.T) {
	rec := httptest.NewRecorder()
	New().Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/metrics", strings.NewReader("x")))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST answered %d", rec.Code)
	}
}

func TestServeIsOffWithoutAddress(t *testing.T) {
	stop, err := Serve("", false, New(), slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	stop()
}

func TestServeAnswersMetricsOnly(t *testing.T) {
	r := New()
	r.Observe(auditchain.Event{Event: auditchain.EventDenied, Pool: "agents", Binding: "slack", Method: "GET", Outcome: "pool"})
	srv := httptest.NewServer(nil)
	addr := strings.TrimPrefix(srv.URL, "http://")
	srv.Close()
	stop, err := Serve(addr, false, r, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	resp, err := http.Get("http://" + addr + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(string(body), `reason="pool"`) {
		t.Fatalf("scrape: %d %s", resp.StatusCode, body)
	}
	other, err := http.Get("http://" + addr + "/")
	if err != nil {
		t.Fatal(err)
	}
	other.Body.Close()
	if other.StatusCode != http.StatusNotFound {
		t.Fatalf("/ answered %d", other.StatusCode)
	}
}

// Refusals count by pool, host and reason, folded repeats included, and never by path; a caller not yet identified names no host.
func TestRefusalsByHost(t *testing.T) {
	r := New()
	r.Observe(auditchain.Event{Event: auditchain.EventDenied, Pool: "cursor", Target: "api2.example.com:443", Method: "POST", Path: "/v1/secret-shape", Outcome: "unlisted", Status: 403})
	r.Observe(auditchain.Event{Event: auditchain.EventDeniedRepeats, Pool: "cursor", Target: "api2.example.com:443", Method: "POST", Path: "/v1/secret-shape", Outcome: "unlisted", Status: 403, Repeats: 41})
	r.Observe(auditchain.Event{Event: auditchain.EventDenied, Target: "attacker-chosen.example:443", Method: "CONNECT", Outcome: "refused", Status: 407})
	out := scrape(t, r)
	for _, want := range []string{
		`gatehouse_refusals_by_host_total{platform="cursor",host="api2.example.com:443",reason="unlisted"} 42`,
		`gatehouse_refusals_by_host_total{platform="none",host="none",reason="refused"} 1`,
		`gatehouse_calls_refused_total{surface="http",platform="cursor",system="none",reason="unlisted"} 42`,
	} {
		if !strings.Contains(out, want+"\n") {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	for _, leak := range []string{"secret-shape", "attacker-chosen"} {
		if strings.Contains(out, leak) {
			t.Errorf("output leaks %q", leak)
		}
	}
}

// Hosts past the cap fold into "other", and the host series stay within the series cap.
func TestRefusalHostsAreBounded(t *testing.T) {
	r := New()
	for i := 0; i < 3*maxHosts; i++ {
		r.Observe(auditchain.Event{Event: auditchain.EventDenied, Pool: "cursor", Target: fmt.Sprintf("h%d.example.com:443", i), Method: "GET", Outcome: "unlisted"})
	}
	out := scrape(t, r)
	if !strings.Contains(out, `host="other"`) || strings.Contains(out, fmt.Sprintf(`host="h%d.example.com:443"`, 3*maxHosts-1)) {
		t.Fatalf("hosts past the cap were kept:\n%s", out)
	}
	if n := strings.Count(out, "gatehouse_refusals_by_host_total{"); n > maxHosts+1 {
		t.Fatalf("%d host series, want at most %d", n, maxHosts+1)
	}
}
