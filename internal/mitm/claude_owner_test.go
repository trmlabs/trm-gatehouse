package mitm

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/trmlabs/trm-gatehouse/internal/auditchain"
	"github.com/trmlabs/trm-gatehouse/internal/authorize/authorizetest"
	"github.com/trmlabs/trm-gatehouse/internal/brokercore"
	"github.com/trmlabs/trm-gatehouse/internal/httpcatalog"
	"github.com/trmlabs/trm-gatehouse/internal/runnerid"
)

// claudeOwnerCatalog is an automation pool with a Claude harness alone and alice's block.
const claudeOwnerCatalog = `{"harnesses":[{"name":"claude-automations","trustDomain":{"issuer":"https://kubernetes.default.svc.cluster.local","keys":"in-cluster","audience":"gatehouse"},
  "identity":{"kind":"session-jwt","ownerKind":"ServiceAccount","namespaces":["n"],"imageDigests":["sha256:1111111111111111111111111111111111111111111111111111111111111111"],"requester":{"kind":"session-jwt"}},
  "path":{"kind":"sidecar"},"authorization":{"mode":"automation","poolName":"automations"},"client":{"proxyEnv":"GATEHOUSE_HTTPS_PROXY","caFileEnv":"GATEHOUSE_CA_FILE"}}],
 "pools":[{"name":"automations","namespace":"n","serviceAccount":"worker","identity":"cursor-automation","ccpoolID":"ccpool_abc"}],
 "entries":[{"name":"open","host":"api.vendor.example","pathPrefixes":["/open/"],"methods":["GET"],"header":"Authorization","placeholder":"__vault_KEY__","key":{"mount":"gatehouse","path":"vendors/p","field":"f"},"pools":["automations"]}],
 "automations":[{"id":"routine-alice","name":"alerts","owner":"security-team","entries":["open"],"claudeOwner":"alice@example.com","settings":{"API_BASE":"https://api.example.com/v1"}}]}`

func claudeOwnerRunner() fakeRunner {
	expires := time.Now().Add(time.Hour)
	return fakeRunner{
		"alice": {Kind: runnerid.KindPerson, Subject: "alice@example.com", Owner: "user:u1", Account: "user_u1", Run: "cse_1", Pools: []string{"ccpool_abc"}, TokenSHA256: "sha-alice", Expires: expires},
		"bob":   {Kind: runnerid.KindPerson, Subject: "bob@example.com", Owner: "user:u2", Account: "user_u2", Run: "cse_2", Pools: []string{"ccpool_abc"}, TokenSHA256: "sha-bob", Expires: expires},
	}
}

// A refusal before any entry is authorized names the Claude owner's block and the owner, and only for the Pod's own account.
func TestUnlistedRefusalNamesClaudeOwnerBlock(t *testing.T) {
	catalog, err := httpcatalog.Parse([]byte(claudeOwnerCatalog))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		token, account, source, id, name, owner, person string
	}{
		{"alice", "user_u1", "CLAUDE_OWNER", "routine-alice", "alerts", "security-team", "alice@example.com"},
		{"alice", "user_u2", "", "", "", "", ""},
		{"bob", "user_u2", "", "", "", "", ""},
		{"forged", "user_u1", "", "", "", "", ""},
	} {
		audit := &adapterAudit{}
		p := &Proxy{adapter: &HeaderAdapter{Catalog: catalog, Runner: claudeOwnerRunner(), Audit: audit, Sessions: &authorizetest.MemBinder{}}}
		r := httptest.NewRequest(http.MethodGet, "/nowhere/x", nil).WithContext(withSessionToken(context.Background(), c.token))
		scope := &brokercore.ProxyScope{Pool: "automations", AgentID: "a", WorkloadID: "pod-1", ClaimedAccount: c.account}
		p.forwardCatalog(httptest.NewRecorder(), r, "api.vendor.example:443", "api.vendor.example", 443, true, scope)
		row := audit.last()
		if row.Event != auditchain.EventDenied || row.Outcome != "unlisted" {
			t.Fatalf("%s/%s: row %+v, want a denied unlisted row", c.token, c.account, row)
		}
		if row.Source != c.source || row.Automation != c.id || row.AutomationName != c.name || row.AutomationOwner != c.owner || row.Requester != c.person || row.User != c.person {
			t.Errorf("%s/%s: row %+v", c.token, c.account, row)
		}
	}
}

// A Claude runner's sidecar is served its owner's block's settings, and a person no block names gets a bare 403.
func TestSettingsServedForClaudeOwner(t *testing.T) {
	catalog, err := httpcatalog.Parse([]byte(claudeOwnerCatalog))
	if err != nil {
		t.Fatal(err)
	}
	f := &settingsFixture{audit: &adapterAudit{}}
	pods := &fakeSessionResolver{resolve: func(token, _ string) (*brokercore.ProxyScope, error) {
		parts := strings.Split(token, "/")
		if len(parts) != 3 {
			return nil, brokercore.ErrInvalidSession
		}
		return &brokercore.ProxyScope{VaultID: "vault-1", AgentID: "agent-" + parts[1], Pool: parts[0], WorkloadID: parts[1], ClaimedAccount: parts[2]}, nil
	}}
	f.proxy, _, _ = setupProxy(t, pods, &fakeCredProvider{}, func(o *Options) {
		o.StrictCredentialProxy = true
		o.HeaderAdapter = &HeaderAdapter{Catalog: catalog, Keys: &adapterKeys{}, Audit: f.audit, Runner: claudeOwnerRunner(), Sessions: &authorizetest.MemBinder{}}
	})
	status, body, _ := f.get(t, http.MethodGet, httpcatalog.SettingsPath, "automations/pod-1/user_u1", "alice")
	if status != http.StatusOK || body != `{"settings":{"API_BASE":"https://api.example.com/v1"}}` {
		t.Fatalf("alice: %d %s", status, body)
	}
	if row := f.audit.last(); row.Event != auditchain.EventSettings || row.Source != "CLAUDE_OWNER" || row.Automation != "routine-alice" ||
		row.AutomationName != "alerts" || row.Requester != "alice@example.com" || row.Settings != "API_BASE" {
		t.Errorf("alice row %+v", row)
	}
	status, body, _ = f.get(t, http.MethodGet, httpcatalog.SettingsPath, "automations/pod-2/user_u2", "bob")
	if status != http.StatusForbidden || body != "" {
		t.Fatalf("bob: %d %s", status, body)
	}
	if row := f.audit.last(); row.Decision != "claude_owner_unlisted" {
		t.Errorf("bob row %+v", row)
	}
}
