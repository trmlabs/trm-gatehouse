package mitm

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/trmlabs/trm-gatehouse/internal/authorize/authorizetest"
	"github.com/trmlabs/trm-gatehouse/internal/brokercore"
	"github.com/trmlabs/trm-gatehouse/internal/entitlement"
	"github.com/trmlabs/trm-gatehouse/internal/githubapp"
	"github.com/trmlabs/trm-gatehouse/internal/httpcatalog"
	"github.com/trmlabs/trm-gatehouse/internal/runnerid"
)

// automationRunsFor names five Automations on one Pod; each token is one Automation's run.
var automationRunsFor = cursorRunner{
	"reader":   automationWriteRun("auto-reader"),
	"writer":   automationWriteRun("auto-writer"),
	"api-only": automationWriteRun("auto-api"),
	"git-only": automationWriteRun("auto-git"),
	"unkeyed":  automationWriteRun("auto-unkeyed"),
}

func automationWriteRun(automation string) runnerid.Session {
	return runnerid.Session{Kind: runnerid.KindPerson, Subject: "owner@example.com", Owner: "user:1", Run: "bc-1", Source: "AUTOMATIONS", Automation: automation}
}

// writeGrantCatalogFor is one pool with a git and a github-api entry; five Automations differ only in their write list.
const writeGrantCatalogFor = `{"pools":[{"name":"pool-agent","namespace":"n","serviceAccount":"worker","identity":"cursor-automation"}],
 "entries":[
  {"name":"github-api","host":"api.example.com","kind":"github-api","pools":["pool-agent"],"git":{"appID":7,"installationID":42,"repos":[
   {"repo":"example-org/example-repo","access":"write","operations":["pr.open","pr.read","pr.list","pr.comment","pr.update_branch"],
    "poolOperations":{"pool-agent":["pr.open","pr.read","pr.list","pr.comment","pr.update_branch"]}}]}},
  {"name":"github","host":"example.com","kind":"git","pools":["pool-agent"],"git":{"appID":7,"installationID":42,"repos":[
   {"repo":"example-org/example-repo","access":"write","refPrefixes":["refs/heads/factory/"]}]}}],
 "automations":[
  {"id":"auto-reader","name":"reader","owner":"platform-team","entries":["github","github-api"],"write":[]},
  {"id":"auto-writer","name":"writer","owner":"platform-team","entries":["github","github-api"],"write":["github","github-api"]},
  {"id":"auto-api","name":"api-only","owner":"platform-team","entries":["github","github-api"],"write":["github-api"]},
  {"id":"auto-git","name":"git-only","owner":"platform-team","entries":["github","github-api"],"write":["github"]},
  {"id":"auto-unkeyed","name":"unkeyed","owner":"platform-team","entries":["github","github-api"]}]}`

type automationWriteFixture struct {
	proxyURL    *url.URL
	roots       *x509.CertPool
	audit       *adapterAudit
	mu          sync.Mutex
	minted      int // tokens the broker minted
	permissions []map[string]string
	received    []string // every request GitHub received, but the broker's reads of pull request 12 and its token mints
}

func newAutomationWriteFixture(t *testing.T) *automationWriteFixture {
	t.Helper()
	return newAutomationWriteFixtureWith(t, func(doc string) string { return doc })
}

func newAutomationWriteFixtureWith(t *testing.T, change func(string) string) *automationWriteFixture {
	t.Helper()
	f := &automationWriteFixture{audit: &adapterAudit{}}
	github := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/app/installations/42/access_tokens" {
			var body struct {
				Repositories []string          `json:"repositories"`
				Permissions  map[string]string `json:"permissions"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			f.mu.Lock()
			f.minted++
			f.permissions = append(f.permissions, body.Permissions)
			token := fmt.Sprintf("ghs_syntheticwritegranttoken%06d", f.minted)
			f.mu.Unlock()
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"token": token, "expires_at": time.Now().Add(time.Hour).Format(time.RFC3339),
				"permissions": body.Permissions, "repositories": []map[string]string{{"full_name": "example-org/" + body.Repositories[0]}}})
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet && r.URL.Path == "/repos/example-org/example-repo/pulls/12" {
			_, _ = io.WriteString(w, `{"number":12,"node_id":"PR_twelve","head":{"ref":"factory/x","repo":{"full_name":"example-org/example-repo"}}}`)
			return
		}
		_, _ = io.Copy(io.Discard, r.Body)
		f.mu.Lock()
		f.received = append(f.received, r.Method+" "+r.URL.RequestURI())
		f.mu.Unlock()
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	t.Cleanup(github.Close)
	catalog, err := httpcatalog.Parse([]byte(change(writeGrantCatalogFor)))
	if err != nil {
		t.Fatal(err)
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	scope := &brokercore.ProxyScope{VaultID: "vault-1", AgentID: "agent-uuid-1", Pool: "pool-agent", WorkloadID: "pod-uid-1", ClaimedRun: "bc-1"}
	var p *Proxy
	f.proxyURL, f.roots, p = setupProxy(t, validTokenResolver("workload-token", scope), &fakeCredProvider{}, func(o *Options) {
		o.StrictCredentialProxy = true
		o.HeaderAdapter = &HeaderAdapter{Catalog: catalog, Keys: &adapterKeys{}, Audit: f.audit, Runner: automationRunsFor, Sessions: &authorizetest.MemBinder{},
			Entitlements: &entitlement.Cache{Source: directory{}},
			GitTokens:    &githubapp.Minter{Signer: rsaSigner{key}, API: github.URL, Client: github.Client()}}
	})
	p.upstream.TLSClientConfig.RootCAs = github.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	p.upstream.TLSClientConfig.ServerName = "example.com" // the test server's certificate name
	addr := strings.TrimPrefix(github.URL, "https://")
	p.upstream.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}
	return f
}

func (f *automationWriteFixture) send(t *testing.T, automation, method, host, path, body string) (int, string) {
	t.Helper()
	client := newTrustingClient(f.proxyURL, url.User("workload-token"), f.roots)
	defer client.CloseIdleConnections()
	client.Transport.(*http.Transport).ProxyConnectHeader = http.Header{SessionHeader: {automation}}
	r, _ := http.NewRequest(method, "https://"+host+path, strings.NewReader(body))
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	resp, err := client.Do(r)
	if err != nil {
		t.Fatalf("%s %s %s: %v", automation, method, path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode, resp.Header.Get(RefusalHeader)
}

func (f *automationWriteFixture) counts() (minted, received int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.minted, len(f.received)
}

// Write access follows the Automation's own block, not the pool's, and a CI restart needs both entries.
// A refused request mints no token, never reaches GitHub, and its audit row names the Automation and entry.
func TestAutomationWriteGrantDecidesGitHubWrites(t *testing.T) {
	f := newAutomationWriteFixture(t)
	const (
		api = "api.example.com"
		git = "example.com"
		app = "/repos/example-org/example-repo"
	)
	type request struct {
		name, host, method, path, body string
		binding                        string // the entry its refusal names
	}
	reads := []request{
		{"read a pull request", api, "GET", app + "/pulls/12", "", ""},
		{"list pull requests", api, "GET", app + "/pulls?state=open", "", ""},
		{"fetch", git, "GET", "/example-org/example-repo.git/info/refs?service=git-upload-pack", "", ""},
	}
	open := request{"open a pull request", api, "POST", app + "/pulls", `{"head":"factory/new","base":"main","title":"t"}`, "github-api"}
	comment := request{"comment", api, "POST", app + "/issues/12/comments", `{"body":"x"}`, "github-api"}
	pushAdvert := request{"push advertisement", git, "GET", "/example-org/example-repo.git/info/refs?service=git-receive-pack", "", "github"}
	push := request{"push", git, "POST", "/example-org/example-repo.git/git-receive-pack", "0000", "github"}
	restart := request{"update a branch", api, "PUT", app + "/pulls/12/update-branch", "", "github-api"}
	// allowed lists the requests each Automation may make; a push is tried only where refused, since an allowed one needs a real pack.
	allowed := map[string][]request{
		"reader":   nil,
		"writer":   {open, comment, pushAdvert, push, restart},
		"api-only": {open, comment},
		"git-only": {pushAdvert, push},
		"unkeyed":  {open, comment, pushAdvert, push, restart},
	}
	ids := map[string]string{"reader": "auto-reader", "writer": "auto-writer", "api-only": "auto-api", "git-only": "auto-git", "unkeyed": "auto-unkeyed"}
	for _, automation := range []string{"reader", "writer", "api-only", "git-only", "unkeyed"} {
		for _, r := range reads {
			if code, refusal := f.send(t, automation, r.method, r.host, r.path, r.body); code != http.StatusOK || refusal != "" {
				t.Errorf("%s: %s: %d %q, want it served", automation, r.name, code, refusal)
			}
		}
		for _, r := range []request{open, comment, pushAdvert, push, restart} {
			may := false
			for _, a := range allowed[automation] {
				may = may || a.name == r.name
			}
			if r.name == "push" && may {
				continue
			}
			mintedBefore, receivedBefore := f.counts()
			code, refusal := f.send(t, automation, r.method, r.host, r.path, r.body)
			minted, received := f.counts()
			last := f.audit.last()
			if may {
				if refusal != "" || code >= 300 || received != receivedBefore+1 {
					t.Errorf("%s: %s: %d %q, received %d new, want it served", automation, r.name, code, refusal, received-receivedBefore)
				}
				continue
			}
			if code != http.StatusForbidden || refusal != "automation_read_only" || last.Outcome != "automation_read_only" {
				t.Errorf("%s: %s: %d %q (audit %q), want refused as automation_read_only", automation, r.name, code, refusal, last.Outcome)
			}
			if minted != mintedBefore || received != receivedBefore {
				t.Errorf("%s: %s: a token was minted (%d) or GitHub was asked (%d) for a refused request", automation, r.name, minted-mintedBefore, received-receivedBefore)
			}
			if last.Automation != ids[automation] || last.RequesterKind != "automation" || !strings.HasPrefix(last.Binding, r.binding+"/") {
				t.Errorf("%s: %s: audit row names %q as %q on %q", automation, r.name, last.Automation, last.RequesterKind, last.Binding)
			}
		}
		if automation == "reader" {
			// The empty-write Automation changed nothing: GitHub saw only its list and fetch.
			f.mu.Lock()
			received := append([]string(nil), f.received...)
			f.mu.Unlock()
			if len(received) != 2 {
				t.Errorf("GitHub received %v for the reader, want its list and its fetch", received)
			}
			for _, line := range received {
				if !strings.HasPrefix(line, "GET ") || strings.Contains(line, "receive-pack") {
					t.Errorf("GitHub received a change from the reader: %s", line)
				}
			}
		}
	}
}

// Over GraphQL, an Automation without the github-api write entry gets read-only gh commands and is refused at the first mutation, before any lookup or token.
func TestAutomationWriteGrantDecidesGitHubGraphQL(t *testing.T) {
	f := newGraphQLFixture(t)
	ops := append([]string{"graphql"}, allPullRequestOps...)
	repo, err := json.Marshal(map[string]any{"repo": "example-org/example-repo", "access": "write", "operations": ops,
		"labels": []string{"preview"}, "pullRequestPrefixes": []string{"factory/"}, "poolOperations": map[string]any{"pool-agent": ops}})
	if err != nil {
		t.Fatal(err)
	}
	f.useRaw(t, `{"pools":[{"name":"pool-agent","namespace":"n","serviceAccount":"worker","identity":"cursor-automation"}],
	 "entries":[{"name":"github-api","host":"example.com","port":%[1]d,"kind":"github-api","pools":["pool-agent"],"git":{"appID":7,"installationID":42,"repos":[`+string(repo)+`]}},
	  {"name":"github","host":"git.example.com","kind":"git","pools":["pool-agent"],"git":{"appID":7,"installationID":42,
	   "repos":[{"repo":"example-org/example-repo","access":"write","refPrefixes":["refs/heads/cursor/pool-agent/"]}]}}],
	 "automations":[
	  {"id":"auto-reader","name":"reader","owner":"platform-team","entries":["github","github-api"],"write":[]},
	  {"id":"auto-writer","name":"writer","owner":"platform-team","entries":["github","github-api"],"write":["github-api"]},
	  {"id":"auto-unkeyed","name":"unkeyed","owner":"platform-team","entries":["github","github-api"]}]}`)
	f.proxy.sessions = validTokenResolver("workload-token", &brokercore.ProxyScope{VaultID: "vault-1", AgentID: "agent-uuid-1", Pool: "pool-agent", WorkloadID: "pod-uid-1", ClaimedRun: "bc-1"})
	f.proxy.adapter.Runner = automationRunsFor
	f.proxy.adapter.Entitlements = &entitlement.Cache{Source: directory{}}

	f.as(t, "reader")
	// A refused write is answered before any token or repository lookup; this is the first request, so nothing is cached.
	f.mu.Lock()
	mintedBefore, lookupsBefore := len(f.mintedFor), f.lookups
	f.mu.Unlock()
	comment := graphqlMutation("addComment", "AddCommentInput", map[string]any{"subjectId": ownPR, "body": "x"})
	code, _ := f.send(t, http.MethodPost, "/graphql", nil, comment)
	f.mu.Lock()
	mintedAfter, lookupsAfter := len(f.mintedFor), f.lookups
	f.mu.Unlock()
	if code != http.StatusForbidden || f.audit.last().Outcome != "automation_read_only" || mintedAfter != mintedBefore || lookupsAfter != lookupsBefore {
		t.Errorf("a comment by the reader: %d %q, %d tokens and %d lookups for it", code, f.audit.last().Outcome, mintedAfter-mintedBefore, lookupsAfter-lookupsBefore)
	}

	var refused int
	for _, c := range ghCommands {
		want := ""
		if slices.ContainsFunc(c.needs, httpcatalog.GitHubOperationWrites) {
			want = "automation_read_only"
			refused++
		}
		if got := f.replay(t, c.fixture); got != want {
			t.Errorf("%s as the reader (needs %v): outcome %q, want %q", c.fixture, c.needs, got, want)
		}
	}
	if refused == 0 || refused == len(ghCommands) {
		t.Fatalf("%d of %d recorded commands write: the test no longer tells reads from writes", refused, len(ghCommands))
	}
	for _, body := range f.relayed() {
		if strings.Contains(body, "mutation") {
			t.Errorf("GitHub received a mutation from the reader: %s", body)
		}
	}
	if len(f.relayed()) == 0 {
		t.Error("the reader's reads never reached GitHub")
	}

	mutations := func() (n int) {
		for _, body := range f.relayed() {
			if strings.Contains(body, "mutation") {
				n++
			}
		}
		return n
	}
	for _, who := range []string{"writer", "unkeyed"} {
		before := mutations()
		f.as(t, who)
		for _, c := range ghCommands {
			if got := f.replay(t, c.fixture); got != "" {
				t.Errorf("%s as the %s: refused %q", c.fixture, who, got)
			}
		}
		if mutations() == before {
			t.Errorf("the %s's mutations never reached GitHub", who)
		}
	}
}

// The write grant is the chosen entry's, not any entry's: a mutation in the second entry's repository is refused once the entry is chosen.
func TestAutomationWriteGrantIsThatOfTheEntryTheGraphQLRequestReaches(t *testing.T) {
	const ops = `["graphql","pr.read","pr.comment"]`
	repoA := `{"repo":"example-org/example-repo","access":"write","operations":` + ops + `,"pullRequestPrefixes":["factory/"],"poolOperations":{"pool-agent":` + ops + `}}`
	repoB := `{"repo":"example-org/read-repo","access":"write","operations":` + ops + `,"pullRequestPrefixes":["factory/"],"poolOperations":{"pool-agent":` + ops + `}}`
	f := newGraphQLFixture(t)
	f.useRaw(t, `{"pools":[{"name":"pool-agent","namespace":"n","serviceAccount":"worker","identity":"cursor-automation"}],
	 "entries":[
	  {"name":"github-api","host":"example.com","port":%[1]d,"kind":"github-api","pools":["pool-agent"],"git":{"appID":7,"installationID":42,"repos":[`+repoA+`]}},
	  {"name":"github-api-b","host":"example.com","port":%[1]d,"kind":"github-api","pools":["pool-agent"],"git":{"appID":7,"installationID":42,"repos":[`+repoB+`]}},
	  {"name":"github","host":"git.example.com","kind":"git","pools":["pool-agent"],"git":{"appID":7,"installationID":42,
	   "repos":[{"repo":"example-org/example-repo","access":"write","refPrefixes":["refs/heads/cursor/pool-agent/"]},
	   {"repo":"example-org/read-repo","access":"write","refPrefixes":["refs/heads/cursor/pool-agent/"]}]}}],
	 "automations":[{"id":"auto-writer","name":"writer","owner":"platform-team","entries":["github","github-api","github-api-b"],"write":["github-api"]}]}`)
	f.proxy.sessions = validTokenResolver("workload-token", &brokercore.ProxyScope{VaultID: "vault-1", AgentID: "agent-uuid-1", Pool: "pool-agent", WorkloadID: "pod-uid-1", ClaimedRun: "bc-1"})
	f.proxy.adapter.Runner = automationRunsFor
	f.proxy.adapter.Entitlements = &entitlement.Cache{Source: directory{}}
	f.as(t, "writer")

	comment := func(subject string) (int, string) {
		code, _ := f.send(t, http.MethodPost, "/graphql", nil, graphqlMutation("addComment", "AddCommentInput", map[string]any{"subjectId": subject, "body": "x"}))
		return code, f.audit.last().Outcome
	}
	if code, outcome := comment(ownPR); code != http.StatusOK || outcome != "completed" {
		t.Errorf("the named entry: %d %q, want it served", code, outcome)
	}
	if code, outcome := comment(readPR); code != http.StatusForbidden || outcome != "automation_read_only" {
		t.Errorf("the unnamed entry: %d %q, want automation_read_only", code, outcome)
	}
	mutations := 0
	for _, body := range f.relayed() {
		if strings.Contains(body, "mutation") {
			mutations++
		}
	}
	if mutations != 1 {
		t.Errorf("GitHub received %d mutations, want 1", mutations)
	}
}
