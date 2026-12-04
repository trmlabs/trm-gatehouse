package mitm

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/cgi" // #nosec G504 -- runs git http-backend in tests; the advisory applies to Go before 1.6.3
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/trmlabs/trm-gatehouse/internal/auditchain"
	"github.com/trmlabs/trm-gatehouse/internal/brokercore"
	"github.com/trmlabs/trm-gatehouse/internal/decoy"
	"github.com/trmlabs/trm-gatehouse/internal/githubapp"
	"github.com/trmlabs/trm-gatehouse/internal/httpcatalog"
)

type rsaSigner struct{ key *rsa.PrivateKey }

func (s rsaSigner) SignRS256(_ context.Context, input []byte) ([]byte, error) {
	digest := sha256.Sum256(input)
	return rsa.SignPKCS1v15(rand.Reader, s.key, crypto.SHA256, digest[:])
}

// gitFixture runs real git through the broker against a fake GitHub that mints synthetic installation tokens and records requests.
type gitFixture struct {
	root, work, home, caFile, proxyURL string
	port                               int
	audit                              *adapterAudit
	mu                                 sync.Mutex
	minted                             map[string]string // token -> "repo:contents"
	requests                           []string          // contents permission per mint
	gitCalls                           []string          // METHOD repo:service seen with a valid token
	receivePacks                       int               // POSTs to git-receive-pack that reached GitHub at all
	decoys                             *decoy.Source     // empty until a test plants decoys
	vendor                             http.Handler      // when set, serves /api/public paths in place of the git backend
	public                             map[string]bool   // repositories served with no credential, as GitHub serves a public one
	publicWithAuth                     int               // requests to a public repository that carried an Authorization header
}

func runGit(t *testing.T, dir string, env []string, args ...string) (string, error) {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func newGitFixture(t *testing.T) *gitFixture {
	t.Helper()
	return newGitFixtureFor(t, `["pool-agent"]`, `"refPrefixes":["refs/heads/cursor/"]`)
}

func newGitFixtureFor(t *testing.T, pools, push string) *gitFixture {
	t.Helper()
	return newGitFixtureCatalog(t, func(port int) string {
		return fmt.Sprintf(`{"entries":[{"name":"github","host":"example.com","port":%d,"kind":"git","pools":%s,
		"git":{"appID":7,"installationID":42,"repos":[
			{"repo":"example-org/example-app","access":"write",%s},
			{"repo":"example-org/docs","access":"read"}]}}]}`, port, pools, push)
	}, nil)
}

// newGitFixtureCatalog serves the catalog catalogFor builds, with configure adding to the broker's adapter.
func newGitFixtureCatalog(t *testing.T, catalogFor func(port int) string, configure func(*HeaderAdapter)) *gitFixture {
	t.Helper()
	backend := filepath.Join(strings.TrimSpace(mustOutput(t, "git", "--exec-path")), "git-http-backend")
	if _, err := os.Stat(backend); err != nil {
		t.Skip("git http-backend not available")
	}
	f := &gitFixture{root: t.TempDir(), work: t.TempDir(), home: t.TempDir(), audit: &adapterAudit{}, minted: map[string]string{}, decoys: decoy.NewSource(nil)}
	env := f.env()
	for _, repo := range []string{"example-org/example-app", "example-org/docs", "example-org/secret", "other-org/tool"} {
		bare := filepath.Join(f.root, repo+".git")
		if out, err := runGit(t, f.root, env, "init", "--bare", "--initial-branch=main", bare); err != nil {
			t.Fatal(out)
		}
		_, _ = runGit(t, bare, env, "config", "http.receivepack", "true")
		seed := t.TempDir()
		for _, args := range [][]string{{"init", "--initial-branch=main"}, {"commit", "--allow-empty", "-m", "seed"}, {"push", bare, "main"}} {
			if out, err := runGit(t, seed, env, args...); err != nil {
				t.Fatal(args, out)
			}
		}
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	cgiHandler := &cgi.Handler{Path: backend, Env: []string{"GIT_PROJECT_ROOT=" + f.root, "GIT_HTTP_EXPORT_ALL=1"}}
	var seq int
	github := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/app/installations/42/access_tokens") {
			var body struct {
				Repositories []string          `json:"repositories"`
				Permissions  map[string]string `json:"permissions"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			f.mu.Lock()
			seq++
			token := fmt.Sprintf("ghs_syntheticgittoken%06d", seq)
			f.minted[token] = "example-org/" + body.Repositories[0] + ":" + body.Permissions["contents"]
			f.requests = append(f.requests, body.Permissions["contents"])
			f.mu.Unlock()
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"token": token, "expires_at": time.Now().Add(time.Hour).Format(time.RFC3339),
				"permissions": body.Permissions, "repositories": []map[string]string{{"full_name": "example-org/" + body.Repositories[0]}}})
			return
		}
		f.mu.Lock()
		vendor := f.vendor
		f.mu.Unlock()
		if vendor != nil && strings.HasPrefix(r.URL.Path, "/api/public") {
			vendor.ServeHTTP(w, r)
			return
		}
		user, token, ok := r.BasicAuth()
		f.mu.Lock()
		scope, known := f.minted[token]
		f.mu.Unlock()
		repo, service := gitRequestScope(r)
		if r.Method == http.MethodPost && service == "git-receive-pack" {
			f.mu.Lock()
			f.receivePacks++
			f.mu.Unlock()
		}
		f.mu.Lock()
		isPublic := f.public[repo]
		f.mu.Unlock()
		if isPublic {
			f.mu.Lock()
			if r.Header.Get("Authorization") != "" {
				f.publicWithAuth++
			}
			f.gitCalls = append(f.gitCalls, r.Method+" "+repo+":"+service)
			f.mu.Unlock()
			cgiHandler.ServeHTTP(w, r)
			return
		}
		// Like GitHub: the token must name this repository, and a push needs write.
		if !ok || user != "x-access-token" || !known || !strings.HasPrefix(scope, repo+":") || (service == "git-receive-pack" && !strings.HasSuffix(scope, ":write")) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		f.mu.Lock()
		f.gitCalls = append(f.gitCalls, r.Method+" "+repo+":"+service)
		f.mu.Unlock()
		cgiHandler.ServeHTTP(w, r)
	}))
	t.Cleanup(github.Close)
	_, portText, _ := net.SplitHostPort(strings.TrimPrefix(github.URL, "https://"))
	f.port, _ = strconv.Atoi(portText)
	catalog, err := httpcatalog.Parse([]byte(catalogFor(f.port)))
	if err != nil {
		t.Fatal(err)
	}
	minter := &githubapp.Minter{Signer: rsaSigner{key}, API: github.URL, Client: github.Client()}
	scope := &brokercore.ProxyScope{VaultID: "vault-1", AgentID: "agent-uuid-1", Pool: "pool-agent", WorkloadID: "pod-uid-1"}
	proxyURL, _, p := setupProxy(t, validTokenResolver("workload-token", scope), &fakeCredProvider{}, func(o *Options) {
		o.StrictCredentialProxy = true
		o.HeaderAdapter = &HeaderAdapter{Catalog: catalog, Keys: &adapterKeys{}, Audit: f.audit, GitTokens: minter, Decoys: f.decoys}
		if configure != nil {
			configure(o.HeaderAdapter)
		}
	})
	p.upstream.TLSClientConfig.RootCAs = github.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	githubAddr := strings.TrimPrefix(github.URL, "https://")
	p.upstream.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, githubAddr)
	}
	f.caFile = filepath.Join(f.home, "broker-ca.pem")
	if err := os.WriteFile(f.caFile, p.RootPEM(), 0o600); err != nil {
		t.Fatal(err)
	}
	u := *proxyURL
	u.User = url.UserPassword("workload-token", "")
	f.proxyURL = u.String()
	return f
}

func mustOutput(t *testing.T, name string, args ...string) string {
	t.Helper()
	out, err := exec.Command(name, args...).Output()
	if err != nil {
		t.Skip(name + " not available")
	}
	return string(out)
}

func gitRequestScope(r *http.Request) (repo, service string) {
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/"), "/")
	if len(parts) < 3 {
		return "", ""
	}
	repo = parts[0] + "/" + strings.TrimSuffix(parts[1], ".git")
	service = r.URL.Query().Get("service")
	if service == "" {
		service = parts[len(parts)-1]
	}
	return repo, service
}

// env isolates git from the developer's configuration and credentials.
func (f *gitFixture) env() []string {
	return []string{"HOME=" + f.home, "GIT_CONFIG_NOSYSTEM=1", "GIT_TERMINAL_PROMPT=0", "PATH=" + os.Getenv("PATH"),
		"GIT_AUTHOR_NAME=worker", "GIT_AUTHOR_EMAIL=worker@example.invalid", "GIT_COMMITTER_NAME=worker", "GIT_COMMITTER_EMAIL=worker@example.invalid"}
}

func (f *gitFixture) git(t *testing.T, dir string, args ...string) (string, error) {
	t.Helper()
	full := append([]string{"-c", "http.proxy=" + f.proxyURL, "-c", "http.proxyAuthMethod=basic", "-c", "http.sslCAInfo=" + f.caFile,
		"-c", "credential.helper=", "-c", "protocol.version=2"}, args...)
	return runGit(t, dir, f.env(), full...)
}

func (f *gitFixture) remote(repo string) string {
	return fmt.Sprintf("https://example.com:%d/%s.git", f.port, repo)
}

func (f *gitFixture) bareRef(t *testing.T, repo, ref string) string {
	out, _ := runGit(t, filepath.Join(f.root, repo+".git"), f.env(), "rev-parse", "--verify", "-q", ref)
	return strings.TrimSpace(out)
}

func (f *gitFixture) tokens() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for token := range f.minted {
		out = append(out, token)
	}
	return out
}

func TestGitCloneAndPushThroughBrokerWithoutAToken(t *testing.T) {
	f := newGitFixture(t)
	clone := filepath.Join(f.work, "example-app")
	out, err := f.git(t, f.work, "clone", f.remote("example-org/example-app"), clone)
	if err != nil {
		t.Fatalf("clone: %s", out)
	}
	f.mu.Lock()
	fetchPermissions := append([]string(nil), f.requests...)
	f.mu.Unlock()
	if len(fetchPermissions) == 0 {
		t.Fatal("clone minted no token")
	}
	for _, permission := range fetchPermissions {
		if permission != "read" {
			t.Fatalf("clone minted %v, want read only", fetchPermissions)
		}
	}
	if _, err := f.git(t, clone, "checkout", "-b", "cursor/feature"); err != nil {
		t.Fatal("branch")
	}
	if out, err := f.git(t, clone, "commit", "--allow-empty", "-m", "agent change"); err != nil {
		t.Fatal(out)
	}
	if out, err := f.git(t, clone, "push", "origin", "cursor/feature"); err != nil {
		t.Fatalf("push to an allowed prefix: %s", out)
	}
	if f.bareRef(t, "example-org/example-app", "refs/heads/cursor/feature") == "" {
		t.Fatal("pushed branch missing upstream")
	}
	f.mu.Lock()
	sawWrite := strings.Contains(strings.Join(f.requests, ","), "write")
	f.mu.Unlock()
	if !sawWrite {
		t.Fatal("push did not mint a write token")
	}
	// The worker's clone, its config and git's output never hold a token.
	config, _ := os.ReadFile(filepath.Join(clone, ".git", "config"))
	for _, token := range f.tokens() {
		if strings.Contains(out, token) || strings.Contains(string(config), token) {
			t.Fatal("token reached the worker")
		}
		for _, e := range f.audit.all() {
			if strings.Contains(fmt.Sprint(e), token) {
				t.Fatal("token in an audit row")
			}
		}
	}
	completed := 0
	operations := map[string]int{}
	for _, e := range f.audit.all() {
		if e.Event == auditchain.EventHTTPResponse && e.Binding == "github/example-org/example-app" && e.Outcome == "completed" && e.PodUID == "pod-uid-1" {
			completed++
			operations[e.Operation]++
		}
	}
	if completed < 4 {
		t.Fatalf("audit recorded %d completed git calls", completed)
	}
	if operations["git.fetch"] == 0 || operations["git.push"] == 0 || len(operations) != 2 {
		t.Fatalf("operations %v, want git.fetch and git.push only", operations)
	}
}

func TestGitPushesOutsideTheBindingAreRefused(t *testing.T) {
	f := newGitFixture(t)
	clone := filepath.Join(f.work, "example-app")
	if out, err := f.git(t, f.work, "clone", f.remote("example-org/example-app"), clone); err != nil {
		t.Fatal(out)
	}
	before := f.bareRef(t, "example-org/example-app", "refs/heads/main")
	if out, err := f.git(t, clone, "commit", "--allow-empty", "-m", "direct to main"); err != nil {
		t.Fatal(out)
	}
	f.mu.Lock()
	packsBefore := f.receivePacks
	f.mu.Unlock()
	if out, err := f.git(t, clone, "push", "origin", "main"); err == nil {
		t.Fatalf("push to main accepted: %s", out)
	}
	// The broker refused the pack itself: GitHub never received the push.
	f.mu.Lock()
	reached := f.receivePacks - packsBefore
	f.mu.Unlock()
	if reached != 0 || f.bareRef(t, "example-org/example-app", "refs/heads/main") != before || f.audit.last().Outcome != "ref_outside_binding" {
		t.Fatalf("push to main reached GitHub %d times, or main changed: %+v", reached, f.audit.last())
	}
	if out, err := f.git(t, clone, "push", "origin", "HEAD:refs/tags/v9"); err == nil {
		t.Fatalf("tag push accepted: %s", out)
	}

	docs := filepath.Join(f.work, "docs")
	if out, err := f.git(t, f.work, "clone", f.remote("example-org/docs"), docs); err != nil {
		t.Fatalf("read-only clone: %s", out)
	}
	_, _ = f.git(t, docs, "checkout", "-b", "cursor/x")
	_, _ = f.git(t, docs, "commit", "--allow-empty", "-m", "x")
	if out, err := f.git(t, docs, "push", "origin", "cursor/x"); err == nil || f.audit.last().Outcome != "read_only" {
		t.Fatalf("push to a read-only binding: %s %+v", out, f.audit.last())
	}
	f.mu.Lock()
	if strings.Contains(strings.Join(f.gitCalls, ","), "POST example-org/docs:git-receive-pack") {
		t.Error("a push to the read-only repository reached GitHub")
	}
	f.mu.Unlock()

	if out, err := f.git(t, f.work, "clone", f.remote("example-org/secret"), filepath.Join(f.work, "secret")); err == nil || f.audit.last().Outcome != "unlisted" {
		t.Fatalf("unlisted repository cloned: %s", out)
	}
}

// One entry serves several pools, each pushing only under its own prefixes; a pool with no prefixes may clone and never push.
func TestGitPushesStayOnThePoolsOwnPrefixes(t *testing.T) {
	f := newGitFixtureFor(t, `["pool-agent","pool-other"]`,
		`"poolRefPrefixes":{"pool-agent":["refs/heads/cursor/pool-agent/"],"pool-other":["refs/heads/cursor/pool-other/"]}`)
	clone := filepath.Join(f.work, "example-app")
	if out, err := f.git(t, f.work, "clone", f.remote("example-org/example-app"), clone); err != nil {
		t.Fatal(out)
	}
	if out, err := f.git(t, clone, "commit", "--allow-empty", "-m", "agent change"); err != nil {
		t.Fatal(out)
	}
	if out, err := f.git(t, clone, "push", "origin", "HEAD:refs/heads/cursor/pool-agent/x"); err != nil {
		t.Fatalf("push to the pool's own prefix: %s", out)
	}
	f.mu.Lock()
	packsBefore := f.receivePacks
	f.mu.Unlock()
	if out, err := f.git(t, clone, "push", "origin", "HEAD:refs/heads/cursor/pool-other/x"); err == nil || f.audit.last().Outcome != "ref_outside_binding" {
		t.Fatalf("push to another pool's prefix: %s %+v", out, f.audit.last())
	}
	f.mu.Lock()
	reached := f.receivePacks - packsBefore
	f.mu.Unlock()
	if reached != 0 || f.bareRef(t, "example-org/example-app", "refs/heads/cursor/pool-other/x") != "" {
		t.Fatalf("another pool's branch reached GitHub %d times", reached)
	}

	f = newGitFixtureFor(t, `["pool-agent","pool-other"]`, `"poolRefPrefixes":{"pool-other":["refs/heads/cursor/pool-other/"]}`)
	clone = filepath.Join(f.work, "example-app")
	if out, err := f.git(t, f.work, "clone", f.remote("example-org/example-app"), clone); err != nil {
		t.Fatalf("clone without push prefixes: %s", out)
	}
	if out, err := f.git(t, clone, "push", "origin", "HEAD:refs/heads/cursor/pool-agent/x"); err == nil || f.audit.last().Outcome != "read_only" {
		t.Fatalf("push with no prefixes for the pool: %s %+v", out, f.audit.last())
	}
}

func TestGitRequestsCarryingACredentialAreRefused(t *testing.T) {
	f := newGitFixture(t)
	out, err := f.git(t, f.work, "-c", "http.extraHeader=Authorization: Basic d29ya2VyOnRva2Vu", "ls-remote", f.remote("example-org/example-app"))
	if err == nil || f.audit.last().Outcome != "credential_header" {
		t.Fatalf("worker credential forwarded: %s %+v", out, f.audit.last())
	}
}

func TestReceivePackCommandParsing(t *testing.T) {
	zero, one := strings.Repeat("0", 40), strings.Repeat("a", 40)
	pkt := func(s string) string { return fmt.Sprintf("%04x%s", len(s)+4, s) }
	body := pkt("shallow "+one+"\n") + pkt(zero+" "+one+" refs/heads/cursor/a\x00report-status side-band-64k\n") + pkt(one+" "+zero+" refs/heads/cursor/b\n") + "0000PACK..."
	consumed, refs, capabilities, err := readReceivePackCommands(strings.NewReader(body), httpcatalog.DefaultMaxPushCommandBytes)
	if err != nil || strings.Join(refs, ",") != "refs/heads/cursor/a,refs/heads/cursor/b" || string(consumed)+"PACK..." != body ||
		strings.Join(capabilities, " ") != "report-status side-band-64k" {
		t.Fatalf("parse: %v %v %v", refs, capabilities, err)
	}
	for name, bad := range map[string]string{
		"push certificate": pkt("push-cert\x00caps\n") + "0000",
		"no commands":      "0000",
		"bad object":       pkt("zz "+one+" refs/heads/x\n") + "0000",
		"bad length":       "00zz",
		"truncated":        pkt(zero + " " + one + " refs/heads/x\n")[:10],
	} {
		if _, _, _, err := readReceivePackCommands(strings.NewReader(bad), httpcatalog.DefaultMaxPushCommandBytes); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	// The default clears 10,000 refs in one push; a list past the entry's limit is refused.
	var many strings.Builder
	for i := range 10000 {
		many.WriteString(pkt(zero + " " + one + " refs/heads/cursor/pool-a/alice@example.com/branch-" + strconv.Itoa(i) + "\n"))
	}
	many.WriteString("0000")
	if _, refs, _, err := readReceivePackCommands(strings.NewReader(many.String()), httpcatalog.DefaultMaxPushCommandBytes); err != nil || len(refs) != 10000 {
		t.Errorf("10,000 refs: %d %v", len(refs), err)
	}
	if _, _, _, err := readReceivePackCommands(strings.NewReader(many.String()), 1<<20); err == nil {
		t.Error("a command list over the limit was accepted")
	}
}

func newPublicGitFixture(t *testing.T) *gitFixture {
	t.Helper()
	f := newGitFixtureCatalog(t, func(port int) string {
		return fmt.Sprintf(`{"entries":[{"name":"github","host":"example.com","port":%d,"kind":"git","pools":["pool-agent"],
		"git":{"appID":7,"installationID":42,"repos":[
			{"repo":"example-org/example-app","access":"read"},
			{"repo":"other-org/tool","access":"read","public":true}]}}]}`, port)
	}, nil)
	f.mu.Lock()
	f.public = map[string]bool{"other-org/tool": true}
	f.mu.Unlock()
	return f
}

func TestPublicGitFetchCarriesNoToken(t *testing.T) {
	f := newPublicGitFixture(t)
	if out, err := f.git(t, f.work, "clone", f.remote("other-org/tool"), filepath.Join(f.work, "tool")); err != nil {
		t.Fatalf("clone: %s", out)
	}
	f.mu.Lock()
	withAuth := f.publicWithAuth
	f.mu.Unlock()
	if len(f.tokens()) != 0 || withAuth != 0 {
		t.Fatalf("a public fetch minted %v or sent a credential (%d)", f.tokens(), withAuth)
	}
	var seen bool
	for _, e := range f.audit.all() {
		if e.Event == auditchain.EventHTTPResponse && e.Binding == "github/other-org/tool" && e.Outcome == "completed" {
			seen = true
			if e.Operation != "git.fetch" || e.Route != "public" {
				t.Fatalf("audit row %+v", e)
			}
		}
	}
	if !seen {
		t.Fatal("no completed audit row for the public repository")
	}
	// A repository that is not public still mints a read token.
	if out, err := f.git(t, f.work, "clone", f.remote("example-org/example-app"), filepath.Join(f.work, "app")); err != nil || len(f.tokens()) == 0 {
		t.Fatalf("non-public clone: %v %s", err, out)
	}
}

func TestPublicGitFetchCarryingACredentialIsRefused(t *testing.T) {
	f := newPublicGitFixture(t)
	for _, header := range []string{"Authorization: Basic d29ya2VyOnRva2Vu", "Cookie: session=worker"} {
		out, err := f.git(t, f.work, "-c", "http.extraHeader="+header, "ls-remote", f.remote("other-org/tool"))
		if last := f.audit.last(); err == nil || last.Outcome != "credential_header" || last.Binding != "github/other-org/tool" {
			t.Fatalf("%s: %s %+v", header, out, last)
		}
		f.mu.Lock()
		calls, withAuth, minted := slices.Clone(f.gitCalls), f.publicWithAuth, len(f.minted)
		f.mu.Unlock()
		if len(calls) != 0 || withAuth != 0 || minted != 0 {
			t.Fatalf("%s: a refused public fetch reached GitHub %v, with a credential (%d), or minted %d", header, calls, withAuth, minted)
		}
	}
}

func TestPublicGitPushIsRefused(t *testing.T) {
	f := newPublicGitFixture(t)
	clone := filepath.Join(f.work, "tool")
	if out, err := f.git(t, f.work, "clone", f.remote("other-org/tool"), clone); err != nil {
		t.Fatal(out)
	}
	if out, err := f.git(t, clone, "commit", "--allow-empty", "-m", "x"); err != nil {
		t.Fatal(out)
	}
	if out, err := f.git(t, clone, "push", "origin", "HEAD:refs/heads/cursor/x"); err == nil {
		t.Fatalf("push to a public repository succeeded: %s", out)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.receivePacks != 0 || len(f.minted) != 0 || f.audit.last().Outcome != "read_only" {
		t.Fatalf("push reached GitHub or minted: %d %v %+v", f.receivePacks, f.minted, f.audit.last())
	}
}
