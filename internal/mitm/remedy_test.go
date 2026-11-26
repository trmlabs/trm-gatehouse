package mitm

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Infisical/agent-vault/internal/auditchain"
	"github.com/Infisical/agent-vault/internal/authorize"
	"github.com/Infisical/agent-vault/internal/authorize/authorizetest"
	"github.com/Infisical/agent-vault/internal/httpcatalog"
	"github.com/Infisical/agent-vault/internal/runnerid"
)

type recordingAudit struct{ rows []auditchain.Event }

func (*recordingAudit) Admit() error { return nil }
func (a *recordingAudit) Record(e auditchain.Event) error {
	a.rows = append(a.rows, e)
	return nil
}

// teamRun verifies one Cursor token, a team service account's run.
type teamRun struct{}

func (teamRun) Verify(context.Context, string) (runnerid.Session, error) {
	return runnerid.Session{}, runnerid.ErrUnverifiable
}

func (teamRun) VerifyCursor(context.Context, string) (runnerid.Session, error) {
	return runnerid.Session{Kind: runnerid.KindAgent, Subject: "service_account:9", Owner: "service_account:9", Run: "bc-1",
		Source: "SLACK", Unnamed: runnerid.UnnamedServiceAccount, TokenSHA256: "sha"}, nil
}

// A team service account's run is still refused no_person, and the agent is told how its person can get going.
func TestNoPersonRefusalCarriesThePlatformsNextStep(t *testing.T) {
	pool := httpcatalog.Pool{Name: "people", Identity: "cursor-session"}
	who, outcome := authorize.Resolve(context.Background(), pool, "token", authorize.Claims{Pod: "pod-a", ClaimedRun: "bc-1"}, teamRun{}, &authorizetest.MemBinder{})
	if outcome != "no_person" {
		t.Fatalf("outcome %q", outcome)
	}
	audit := &recordingAudit{}
	p := &Proxy{adapter: &HeaderAdapter{Audit: audit}}
	rec := httptest.NewRecorder()
	p.adapterDenyFor(rec, auditchain.Event{}, "api.vendor.example:443", http.StatusForbidden, outcome, who)
	body := rec.Body.String()
	if rec.Code != http.StatusForbidden || rec.Header().Get(RefusalHeader) != "no_person" || !strings.HasPrefix(body, "no_person: "+noPersonLead) ||
		!strings.Contains(body, "cursor.com/agents") || strings.Contains(body, "run it as yourself") {
		t.Fatalf("got %d %q %q", rec.Code, rec.Header().Get(RefusalHeader), body)
	}
	if len(audit.rows) != 1 || audit.rows[0].Outcome != "no_person" {
		t.Fatalf("rows %+v", audit.rows)
	}
	// Another refusal, or a requester with no remedy, keeps the table's text.
	rec = httptest.NewRecorder()
	p.adapterDenyFor(rec, auditchain.Event{}, "api.vendor.example:443", http.StatusForbidden, "not_entitled", who)
	if !strings.Contains(rec.Body.String(), refusals["not_entitled"].next) {
		t.Fatalf("not_entitled: %q", rec.Body.String())
	}
	rec = httptest.NewRecorder()
	p.adapterDenyFor(rec, auditchain.Event{}, "api.vendor.example:443", http.StatusForbidden, "no_person", authorize.Requester{})
	if !strings.Contains(rec.Body.String(), refusals["no_person"].next) {
		t.Fatalf("no remedy: %q", rec.Body.String())
	}
}
