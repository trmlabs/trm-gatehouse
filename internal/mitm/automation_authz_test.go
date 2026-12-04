package mitm

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/trmlabs/trm-gatehouse/internal/auditchain"
	"github.com/trmlabs/trm-gatehouse/internal/authorize"
	"github.com/trmlabs/trm-gatehouse/internal/authorize/authorizetest"
	"github.com/trmlabs/trm-gatehouse/internal/brokercore"
	"github.com/trmlabs/trm-gatehouse/internal/entitlement"
	"github.com/trmlabs/trm-gatehouse/internal/httpcatalog"
	"github.com/trmlabs/trm-gatehouse/internal/runnerid"
)

type cursorRunner map[string]runnerid.Session

func (cursorRunner) Verify(context.Context, string) (runnerid.Session, error) {
	return runnerid.Session{}, runnerid.ErrUnverifiable
}

func (c cursorRunner) VerifyCursor(_ context.Context, token string) (runnerid.Session, error) {
	s, ok := c[token]
	if !ok {
		return runnerid.Session{}, runnerid.ErrInvalid
	}
	s.TokenSHA256, s.Expires = "sha-"+token, time.Now().Add(5*time.Minute)
	return s, nil
}

// Every audit row from an automation pool names the Automation and its owning team; the requester decides nothing.
func TestAutomationAuditRowsNameTheAutomation(t *testing.T) {
	catalog, err := httpcatalog.Parse([]byte(`{"pools":[{"name":"automations","namespace":"n","serviceAccount":"worker","identity":"cursor-automation"}],
	 "entries":[{"name":"open","host":"api.vendor.example","pathPrefixes":["/open/"],"methods":["GET"],"header":"Authorization","placeholder":"__vault_KEY__","key":{"mount":"gatehouse","path":"vendors/p","field":"f"},"pools":["automations"]},
	  {"name":"other","host":"api.other.example","pathPrefixes":["/"],"methods":["GET"],"header":"Authorization","placeholder":"__vault_KEY__","key":{"mount":"gatehouse","path":"vendors/q","field":"f"},"pools":["automations"]}],
	 "automations":[{"id":"auto-1","name":"explorer","owner":"platform-team","entries":["open"]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	runner := cursorRunner{
		"listed":   {Kind: runnerid.KindPerson, Subject: "owner@example.com", Owner: "user:1", Run: "bc-1", Source: "AUTOMATIONS", Automation: "auto-1"},
		"unlisted": {Kind: runnerid.KindPerson, Subject: "owner@example.com", Owner: "user:1", Run: "bc-2", Source: "AUTOMATIONS", Automation: "auto-9"},
		"runner":   {Kind: runnerid.KindPerson, Subject: "bob@example.com", Owner: "user:2", Run: "bc-3", Source: "AUTOMATIONS", Automation: "auto-1"},
		"svc":      {Kind: runnerid.KindAgent, Subject: "service_account:4", Owner: "service_account:4", Run: "bc-4", Source: "AUTOMATIONS", Automation: "auto-1"},
	}
	p := &Proxy{adapter: &HeaderAdapter{Catalog: catalog, Runner: runner, Sessions: &authorizetest.MemBinder{},
		Entitlements: &entitlement.Cache{Source: directory{}}}}
	open, _ := catalog.Match("api.vendor.example", 443, "GET", "/open/x", "automations")
	other, _ := catalog.Match("api.other.example", 443, "GET", "/x", "automations")
	// A {requester} push prefix names the Automation, never the run's person.
	for _, c := range []struct {
		token                                              string
		entry                                              *httpcatalog.Entry
		refusal, decision, name, owner, requester, segment string
	}{
		{"listed", open, "", "t0", "explorer", "platform-team", "owner@example.com", "automation-auto-1"},
		{"runner", open, "", "t0", "explorer", "platform-team", "bob@example.com", "automation-auto-1"},
		{"svc", open, "", "t0", "explorer", "platform-team", "", "automation-auto-1"},
		{"svc", other, "automation_not_granted", "automation_not_granted", "explorer", "platform-team", "", "automation-auto-1"},
		{"unlisted", open, "automation_unlisted", "", "", "", "", ""},
	} {
		event := auditchain.Event{Event: auditchain.EventHTTPRequest}
		run := runner[c.token].Run
		who, got := p.authorize(withSessionToken(context.Background(), c.token), &brokercore.ProxyScope{Pool: "automations", AgentID: "a", WorkloadID: "pod-" + c.token, ClaimedRun: run}, catalog, c.entry, &event)
		if got != c.refusal || event.Decision != c.decision || event.Source != "AUTOMATIONS" || event.Automation != runner[c.token].Automation ||
			event.AutomationName != c.name || event.AutomationOwner != c.owner || event.Requester != c.requester || event.TokenSHA256 != "sha-"+c.token ||
			event.RequesterOID != "" || event.Groups != "" || event.RequesterDepartment != "" || who.BranchSegment() != c.segment {
			t.Errorf("%s on %s: %q %+v, branch segment %q", c.token, c.entry.Name, got, event, who.BranchSegment())
		}
		wantAgent := runner[c.token].Automation
		if event.User != c.requester || event.AgentIdentity != wantAgent {
			t.Errorf("%s on %s: user %q agent %q, want %q and %q", c.token, c.entry.Name, event.User, event.AgentIdentity, c.requester, wantAgent)
		}
		if err := event.Validate(); err != nil {
			t.Errorf("%s: audit row refused: %v", c.token, err)
		}
	}
}

// A refusal before any entry is authorized still names the run's Automation when its token verifies, and names nothing otherwise.
func TestAutomationUnlistedRefusalsNameTheAutomation(t *testing.T) {
	catalog, err := httpcatalog.Parse([]byte(`{"pools":[{"name":"automations","namespace":"n","serviceAccount":"worker","identity":"cursor-automation"}],
	 "entries":[{"name":"open","host":"api.vendor.example","pathPrefixes":["/open/"],"methods":["GET"],"header":"Authorization","placeholder":"__vault_KEY__","key":{"mount":"gatehouse","path":"vendors/p","field":"f"},"pools":["automations"]}],
	 "automations":[{"id":"auto-1","name":"explorer","owner":"platform-team","entries":["open"]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	runner := cursorRunner{
		"listed":   {Kind: runnerid.KindPerson, Subject: "owner@example.com", Owner: "user:1", Run: "bc-1", Source: "AUTOMATIONS", Automation: "auto-1"},
		"unlisted": {Kind: runnerid.KindPerson, Subject: "owner@example.com", Owner: "user:1", Run: "bc-2", Source: "AUTOMATIONS", Automation: "auto-9"},
		"session":  {Kind: runnerid.KindPerson, Subject: "owner@example.com", Owner: "user:1", Run: "bc-3", Source: "WEBSITE"},
	}
	for _, c := range []struct {
		token, source, id, name, owner string
	}{
		{"listed", "AUTOMATIONS", "auto-1", "explorer", "platform-team"},
		{"unlisted", "AUTOMATIONS", "auto-9", "", ""},
		{"session", "WEBSITE", "", "", ""},
		{"forged", "", "", "", ""},
		{"", "", "", "", ""},
	} {
		audit := &adapterAudit{}
		p := &Proxy{adapter: &HeaderAdapter{Catalog: catalog, Runner: runner, Audit: audit, Sessions: &authorizetest.MemBinder{}}}
		r := httptest.NewRequest(http.MethodGet, "/nowhere/x", nil).WithContext(withSessionToken(context.Background(), c.token))
		scope := &brokercore.ProxyScope{Pool: "automations", AgentID: "a", WorkloadID: "pod-1"}
		p.forwardCatalog(httptest.NewRecorder(), r, "api.vendor.example:443", "api.vendor.example", 443, true, scope)
		row := audit.last()
		if row.Event != auditchain.EventDenied || row.Outcome != "unlisted" {
			t.Fatalf("%q: row %+v, want a denied unlisted row", c.token, row)
		}
		if row.Source != c.source || row.Automation != c.id || row.AutomationName != c.name || row.AutomationOwner != c.owner {
			t.Errorf("%q: source %q automation %q name %q owner %q, want %q %q %q %q", c.token,
				row.Source, row.Automation, row.AutomationName, row.AutomationOwner, c.source, c.id, c.name, c.owner)
		}
	}
}

// An early refusal names the Automation and person a verified run token names.
func TestAttributeNamesListedRunTokenAutomations(t *testing.T) {
	catalog, err := httpcatalog.Parse([]byte(`{"pools":[{"name":"automations","namespace":"n","serviceAccount":"worker","identity":"cursor-automation"}],"entries":[{"name":"open","host":"api.vendor.example","pathPrefixes":["/open/"],"methods":["GET"],"header":"Authorization","placeholder":"__vault_KEY__","key":{"mount":"gatehouse","path":"vendors/p","field":"f"},"pools":["automations"]}],"automations":[{"id":"auto-1","name":"explorer","owner":"platform-team","entries":["open"]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	runner := cursorRunner{"listed": {Kind: runnerid.KindPerson, Subject: "owner@example.com", Owner: "user:1", Run: "bc-1", Source: "AUTOMATIONS", Automation: "auto-1"}}
	p := &Proxy{adapter: &HeaderAdapter{Catalog: catalog, Runner: runner}}
	var event auditchain.Event
	p.attribute(withSessionToken(context.Background(), "listed"), &brokercore.ProxyScope{Pool: "automations"}, &event)
	if event.Automation != "auto-1" || event.AgentIdentity != "auto-1" || event.User != "owner@example.com" {
		t.Fatalf("attributed row %+v", event)
	}
	runner["unlisted"] = runnerid.Session{Kind: runnerid.KindPerson, Subject: "owner@example.com", Owner: "user:1", Run: "bc-2", Source: "AUTOMATIONS", Automation: "auto-9"}
	event = auditchain.Event{}
	p.attribute(withSessionToken(context.Background(), "unlisted"), &brokercore.ProxyScope{Pool: "automations"}, &event)
	if event.AgentIdentity != "auto-9" || event.AutomationName != "" {
		t.Fatalf("unlisted Automation attributed: %+v", event)
	}
}

// An early refusal for a listed token agent names the agent and its person.
func TestAttributeNamesAListedTokenAgent(t *testing.T) {
	catalog, err := httpcatalog.Parse([]byte(`{"harnesses":[{"name":"token-agents","identity":{"kind":"static-token"},"path":{"kind":"direct"},
	  "authorization":{"mode":"automation","poolName":"automations"},"client":{"proxyEnv":"EXAMPLE_PROXY","caFileEnv":"EXAMPLE_CA_FILE"}}],
	 "pools":[{"name":"automations","namespace":"n","serviceAccount":"worker","identity":"cursor-automation"}],
	 "entries":[{"name":"open","host":"api.vendor.example","pathPrefixes":["/open/"],"methods":["GET"],"header":"Authorization","placeholder":"__vault_KEY__","key":{"mount":"gatehouse","path":"vendors/p","field":"f"},"pools":["automations"]}],
	 "automations":[{"id":"agent-1","name":"agent-one","owner":"platform-team","entries":["open"],"tokenSHA256":["` + strings.Repeat("a", 64) + `"],"expires":"` + time.Now().Add(24*time.Hour).UTC().Format(time.RFC3339) + `"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	p := &Proxy{adapter: &HeaderAdapter{Catalog: catalog}}
	scope := &brokercore.ProxyScope{Pool: "automations", IdentityKind: brokercore.KindStaticToken, Automation: "agent-1", TokenSource: authorize.SourceSignedToken, TokenRun: "run-1", TokenActor: "alice@example.com"}
	var event auditchain.Event
	p.attribute(context.Background(), scope, &event)
	if event.Automation != "agent-1" || event.AgentIdentity != "agent-1" || event.User != "alice@example.com" || event.Run != "run-1" {
		t.Fatalf("attributed row %+v", event)
	}
	gumloop := *scope
	gumloop.TokenSource, gumloop.TokenRun, gumloop.TokenActor, gumloop.TokenOwner = authorize.SourceGumloopOIDC, "", "", "owner-1"
	event = auditchain.Event{}
	p.attribute(context.Background(), &gumloop, &event)
	if event.AgentIdentity != "agent-1" || event.User != "owner-1" || event.Requester != "" {
		t.Fatalf("Gumloop token agent: %+v", event)
	}
	unlisted := *scope
	unlisted.Automation = "agent-9"
	event = auditchain.Event{}
	p.attribute(context.Background(), &unlisted, &event)
	if event.AgentIdentity != "" || event.User != "" {
		t.Fatalf("unlisted token agent attributed: %+v", event)
	}
}
