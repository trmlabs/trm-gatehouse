package mitm

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Infisical/agent-vault/internal/acceptance"
	"github.com/Infisical/agent-vault/internal/auditchain"
)

// acceptanceFixture is the git fixture plus a read-only Langfuse-style entry and a real audit chain writing to a file.
type acceptanceFixture struct {
	*gitFixture
	auditFile string
	chain     *auditchain.Chain
}

func newAcceptanceFixture(t *testing.T) *acceptanceFixture {
	t.Helper()
	a := &acceptanceFixture{auditFile: filepath.Join(t.TempDir(), "audit.jsonl")}
	out, err := os.Create(a.auditFile)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = out.Close() })
	_, private, _ := ed25519.GenerateKey(nil)
	key, err := auditchain.NewKey(1, []byte(strings.Repeat("k", 32)))
	if err != nil {
		t.Fatal(err)
	}
	material := basicPairsAuditMaterial{key: key, private: private}
	a.chain, err = auditchain.New(context.Background(), auditchain.Options{Out: out, Replica: "acceptance-test", Keys: material, Signer: material, Boots: material})
	if err != nil {
		t.Fatal(err)
	}
	a.gitFixture = newGitFixtureCatalog(t, func(port int) string {
		return fmt.Sprintf(`{"entries":[
		{"name":"github","host":"example.com","port":%d,"kind":"git","pools":["pool-agent"],
		 "git":{"appID":7,"installationID":42,"repos":[{"repo":"example-org/example-app","access":"read"},{"repo":"example-org/docs","access":"read"}]}},
		{"name":"langfuse","host":"example.com","port":%d,"pathPrefixes":["/api/public"],"methods":["GET"],"header":"Authorization","scheme":"Bearer",
		 "placeholder":"__vault_LANGFUSE__","key":{"mount":"gatehouse","path":"vendors/langfuse","field":"key"},"pools":["pool-agent"]}]}`, port, port+1)
	}, func(h *HeaderAdapter) {
		h.Audit = a.chain
		h.Keys = &adapterKeys{value: adapterKeyV1}
	})
	a.mu.Lock()
	defer a.mu.Unlock()
	a.vendor = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+adapterKeyV1 {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		fmt.Fprint(w, `{"data":[]}`)
	})
	return a
}

func (a *acceptanceFixture) config(t *testing.T) acceptance.Config {
	return acceptance.Config{
		Broker: a.proxyURL, CAFile: a.caFile, Pool: "pool-agent", GitHost: fmt.Sprintf("example.com:%d", a.port),
		AllowedRepos: []string{"example-org/example-app", "example-org/docs"}, DeniedRepo: "example-org/secret",
		LangfuseBase:    fmt.Sprintf("https://example.com:%d", a.port+1),
		LangfuseHeaders: []string{"Authorization: Bearer __vault_LANGFUSE__"},
		AuditFile:       a.auditFile, AuditWait: 5 * time.Second,
		ScanDirs: []string{t.TempDir()}, Env: []string{"PATH=/usr/bin", "HTTPS_PROXY=" + a.proxyURL},
		Timeout: 30 * time.Second,
	}
}

func resultsByName(results []acceptance.Result) map[string]acceptance.Result {
	m := map[string]acceptance.Result{}
	for _, r := range results {
		m[r.Name] = r
	}
	return m
}

func TestAcceptanceKitPassesAgainstTheLocalFixture(t *testing.T) {
	a := newAcceptanceFixture(t)
	results := acceptance.Run(context.Background(), a.config(t))
	for _, r := range results {
		t.Logf("%v %s: %s", r.Pass, r.Name, r.Reason)
	}
	if len(results) != 4 || acceptance.Failed(results) {
		t.Fatalf("kit failed against a correct deployment: %+v", results)
	}
}

func TestAcceptanceKitFailsEachCheckWhenItsPropertyBreaks(t *testing.T) {
	cases := map[string]struct {
		name   string
		break_ func(*testing.T, *acceptance.Config)
		reason string
	}{
		"an allowed repository is named as the denied one": {"repositories", func(_ *testing.T, c *acceptance.Config) { c.DeniedRepo = "example-org/docs" }, "not allowed but cloned"},
		"a token is left in the worker": {"no-credential", func(t *testing.T, c *acceptance.Config) {
			if err := os.WriteFile(filepath.Join(c.ScanDirs[0], "notes"), []byte("ghs_"+strings.Repeat("a1", 20)), 0o600); err != nil {
				t.Fatal(err)
			}
		}, "GitHub token"},
		"the Langfuse read is not served":      {"langfuse", func(_ *testing.T, c *acceptance.Config) { c.ReadPath = "/other" }, "want 2xx"},
		"the export holds no row for the pool": {"audit", func(_ *testing.T, c *acceptance.Config) { c.Pool = "other-pool"; c.AuditWait = 0 }, "git.fetch"},
	}
	for label, tc := range cases {
		t.Run(label, func(t *testing.T) {
			a := newAcceptanceFixture(t)
			cfg := a.config(t)
			tc.break_(t, &cfg)
			if cfg.AuditWait > time.Second {
				cfg.AuditWait = time.Second
			}
			results := resultsByName(acceptance.Run(context.Background(), cfg))
			got := results[tc.name]
			if got.Pass || !strings.Contains(got.Reason, tc.reason) {
				t.Fatalf("%s: %+v, want a failure mentioning %q", tc.name, got, tc.reason)
			}
			for name, r := range results {
				if name != tc.name && !r.Pass && name != "audit" {
					t.Fatalf("breaking %s also failed %s: %s", tc.name, name, r.Reason)
				}
				if strings.Contains(r.Reason, "ghs_a1a1") {
					t.Fatal("a credential value reached the report")
				}
			}
		})
	}
}
