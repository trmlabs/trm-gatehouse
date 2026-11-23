package mitm

import (
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/Infisical/agent-vault/internal/auditchain"
	"github.com/Infisical/agent-vault/internal/authorize/authorizetest"
	"github.com/Infisical/agent-vault/internal/brokercore"
	"github.com/Infisical/agent-vault/internal/httpcatalog"
	"github.com/Infisical/agent-vault/internal/runnerid"
)

// settingsCatalog has an Automation pool with two Automations, one with
// settings and one without, and a workload pool that names no requester.
const settingsCatalog = `{"pools":[{"name":"automations","namespace":"n","serviceAccount":"worker","identity":"cursor-automation"},
  {"name":"plain","namespace":"m","serviceAccount":"worker","identity":"workload"}],
 "entries":[{"name":"open","host":"api.vendor.example","pathPrefixes":["/"],"methods":["GET"],"header":"Authorization","placeholder":"__vault_KEY__","key":{"mount":"gatehouse","path":"vendors/p","field":"f"},"pools":["automations","plain"]}],
 "automations":[
  {"id":"auto-1","name":"explorer","owner":"platform-team","entries":["open"],"settings":{"API_BASE":"https://api.example.com/v1","AGENT_USER_IDS":"agent-1"}},
  {"id":"auto-2","name":"auditor","owner":"platform-team","entries":["open"]}]}`

// settingsRuns are Cursor run tokens for the listed, person, unlisted and wrong-Pod cases.
var settingsRuns = cursorRunner{
	"run-1":     {Kind: runnerid.KindPerson, Subject: "owner@example.com", Owner: "user:1", Run: "bc-1", Source: "AUTOMATIONS", Automation: "auto-1"},
	"run-2":     {Kind: runnerid.KindAgent, Subject: "service_account:4", Owner: "service_account:4", Run: "bc-2", Source: "AUTOMATIONS", Automation: "auto-2"},
	"web":       {Kind: runnerid.KindPerson, Subject: "owner@example.com", Owner: "user:1", Run: "bc-3", Source: "WEBSITE"},
	"unlisted":  {Kind: runnerid.KindPerson, Subject: "owner@example.com", Owner: "user:1", Run: "bc-4", Source: "AUTOMATIONS", Automation: "auto-9"},
	"other-pod": {Kind: runnerid.KindPerson, Subject: "owner@example.com", Owner: "user:1", Run: "bc-elsewhere", Source: "AUTOMATIONS", Automation: "auto-1"},
}

type settingsFixture struct {
	proxy *url.URL
	audit *adapterAudit
}

// newSettingsFixture serves the settings route to a worker that proves its Pod as <pool>/<pod>/<claimed run>.
func newSettingsFixture(t *testing.T) *settingsFixture {
	t.Helper()
	catalog, err := httpcatalog.Parse([]byte(settingsCatalog))
	if err != nil {
		t.Fatal(err)
	}
	f := &settingsFixture{audit: &adapterAudit{}}
	pods := &fakeSessionResolver{resolve: func(token, _ string) (*brokercore.ProxyScope, error) {
		if token == "store-down" {
			return nil, brokercore.Unavailable("store_unavailable")
		}
		if token == "image-refused" {
			return nil, brokercore.WithDenialContext(brokercore.Denied("image_not_allowed"),
				brokercore.DenialContext{Pool: "pool-a", Namespace: "agents", PodName: "runner-1", PodUID: "pod-uid", ClaimedAccount: "acct-1", ClaimedSession: "session_01"})
		}
		parts := strings.Split(token, "/")
		if len(parts) != 3 {
			return nil, brokercore.ErrInvalidSession
		}
		return &brokercore.ProxyScope{VaultID: "vault-1", AgentID: "agent-" + parts[1], Pool: parts[0], WorkloadID: parts[1], ClaimedRun: parts[2]}, nil
	}}
	f.proxy, _, _ = setupProxy(t, pods, &fakeCredProvider{}, func(o *Options) {
		o.StrictCredentialProxy = true
		o.HeaderAdapter = &HeaderAdapter{Catalog: catalog, Keys: &adapterKeys{}, Audit: f.audit, Runner: settingsRuns, Sessions: &authorizetest.MemBinder{}}
	})
	return f
}

// get asks for settings as a sidecar does: the Pod's proof and, when given,
// the run's token. It returns the status, the body and the refusal header.
func (f *settingsFixture) get(t *testing.T, method, path, proof, run string) (int, string, string) {
	t.Helper()
	r, err := http.NewRequest(method, "http://"+f.proxy.Host+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	if proof != "" {
		r.Header.Set("Proxy-Authorization", "Bearer "+proof)
	}
	if run != "" {
		r.Header.Set(SessionHeader, run)
	}
	resp, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body), resp.Header.Get(RefusalHeader)
}

// A run's sidecar gets exactly its own Automation's settings, other cases get an empty set, and audit rows never hold a value.
func TestSettingsServedForTheRunsOwnAutomation(t *testing.T) {
	f := newSettingsFixture(t)
	for _, c := range []struct {
		name, proof, run, body, names, automation string
	}{
		{"automation with settings", "automations/pod-1/bc-1", "run-1", `{"settings":{"AGENT_USER_IDS":"agent-1","API_BASE":"https://api.example.com/v1"}}`, "AGENT_USER_IDS,API_BASE", "auto-1"},
		{"automation without settings", "automations/pod-2/bc-2", "run-2", `{"settings":{}}`, "", "auto-2"},
		{"pool that names no automation", "plain/pod-3/", "", `{"settings":{}}`, "", ""},
	} {
		status, body, _ := f.get(t, http.MethodGet, httpcatalog.SettingsPath, c.proof, c.run)
		if status != http.StatusOK || body != c.body {
			t.Errorf("%s: %d %s", c.name, status, body)
			continue
		}
		row := f.audit.last()
		if row.Event != auditchain.EventSettings || row.Outcome != "served" || row.Settings != c.names || row.Automation != c.automation || row.AgentIdentity != c.automation || row.Path != httpcatalog.SettingsPath {
			t.Errorf("%s: row %+v", c.name, row)
		}
		if strings.Contains(strings.Join([]string{row.Settings, row.Decision, row.Target, row.Path}, " "), "api.example.com") {
			t.Errorf("%s: a value reached the row: %+v", c.name, row)
		}
	}
	if row := f.audit.all()[0]; row.AutomationName != "explorer" || row.AutomationOwner != "platform-team" || row.Requester != "owner@example.com" || row.Pool != "automations" || row.PodUID != "pod-1" || row.Run != "bc-1" {
		t.Errorf("first row %+v", row)
	}
}

// Every settings refusal is a bare 403 with no body or code, and its audit row names why.
func TestSettingsRefusalsAreBare(t *testing.T) {
	f := newSettingsFixture(t)
	for _, c := range []struct {
		name, proof, run, decision string
	}{
		{"another pod's run", "automations/pod-1/bc-1", "other-pod", "session_run"},
		{"a person's run", "automations/pod-3/bc-3", "web", "not_automation"},
		{"unlisted automation", "automations/pod-4/bc-4", "unlisted", "automation_unlisted"},
		{"no run token", "automations/pod-1/bc-1", "", "session_missing"},
		{"run token on a workload pool", "plain/pod-5/bc-1", "run-1", "session_unexpected"},
		{"pod not admitted", "not-a-pod", "run-1", ""},
		{"no pod proof", "", "run-1", ""},
	} {
		status, body, refusal := f.get(t, http.MethodGet, httpcatalog.SettingsPath, c.proof, c.run)
		if status != http.StatusForbidden || body != "" || refusal != "" {
			t.Errorf("%s: %d %q %q", c.name, status, body, refusal)
		}
		row := f.audit.last()
		if row.Event != auditchain.EventDenied || row.Decision != c.decision || row.Outcome != "refused" || row.Operation != "automation.settings" || row.Settings != "" {
			t.Errorf("%s: row %+v", c.name, row)
		}
		if c.name == "unlisted automation" && row.AgentIdentity != "auto-9" {
			t.Errorf("%s: agent identity %q", c.name, row.AgentIdentity)
		}
	}
}

// A Pod check the broker could not complete is a 503 with Retry-After, which the sidecar retries, and its row says the broker was unavailable.
func TestSettingsUnfinishedIdentityCheckIsRetryable(t *testing.T) {
	f := newSettingsFixture(t)
	r, err := http.NewRequest(http.MethodGet, "http://"+f.proxy.Host+httpcatalog.SettingsPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Proxy-Authorization", "Bearer store-down")
	resp, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusServiceUnavailable || resp.Header.Get("Retry-After") != "20" {
		t.Fatalf("sidecar saw %d Retry-After %q", resp.StatusCode, resp.Header.Get("Retry-After"))
	}
	if row := f.audit.last(); row.Event != auditchain.EventDenied || row.Outcome != "broker_unavailable" || row.Decision != "identity_store_unavailable" || row.Status != 503 {
		t.Fatalf("row %+v", row)
	}
}

// A refused settings request's row carries the context the refusal knew, and no requester.
func TestSettingsRefusalRowCarriesKnownContext(t *testing.T) {
	f := newSettingsFixture(t)
	r, err := http.NewRequest(http.MethodGet, "http://"+f.proxy.Host+httpcatalog.SettingsPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Proxy-Authorization", "Bearer image-refused")
	resp, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	e := f.audit.last()
	if e.Event != auditchain.EventDenied || e.Decision != "identity_image_not_allowed" || e.Pool != "pool-a" || e.PodUID != "pod-uid" || e.PodNamespace != "agents" ||
		e.PodName != "runner-1" || e.ClaimedAccount != "acct-1" || e.ClaimedSession != "session_01" {
		t.Fatalf("row %+v", e)
	}
	if e.Requester != "" || e.RequesterKind != "" || e.RequesterOID != "" || e.User != "" {
		t.Fatalf("a claim reached a requester field: %+v", e)
	}
}

// Only a plain GET of the route itself is served: another method, a query or
// a body is a bad request, answered before any identity check.
func TestSettingsRouteIsAPlainGet(t *testing.T) {
	f := newSettingsFixture(t)
	for _, c := range []struct{ method, path string }{
		{http.MethodPost, httpcatalog.SettingsPath},
		{http.MethodGet, httpcatalog.SettingsPath + "?automation=auto-2"},
		{http.MethodDelete, httpcatalog.SettingsPath},
	} {
		if status, body, _ := f.get(t, c.method, c.path, "automations/pod-1/bc-1", "run-1"); status != http.StatusBadRequest || body != "" {
			t.Errorf("%s %s: %d %q", c.method, c.path, status, body)
		}
	}
	if n := len(f.audit.all()); n != 0 {
		t.Fatalf("%d rows for bad requests", n)
	}
}

// Nothing is served that cannot be recorded.
func TestSettingsNeedTheAuditTrail(t *testing.T) {
	f := newSettingsFixture(t)
	f.audit.admitErr = errors.New("checkpoint overdue")
	if status, body, _ := f.get(t, http.MethodGet, httpcatalog.SettingsPath, "automations/pod-1/bc-1", "run-1"); status != http.StatusServiceUnavailable || body != "" {
		t.Fatalf("%d %q", status, body)
	}
}
