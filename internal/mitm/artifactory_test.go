package mitm

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/trmlabs/trm-gatehouse/internal/authorize/authorizetest"
	"github.com/trmlabs/trm-gatehouse/internal/brokercore"
	"github.com/trmlabs/trm-gatehouse/internal/entitlement"
	"github.com/trmlabs/trm-gatehouse/internal/httpcatalog"
	"github.com/trmlabs/trm-gatehouse/internal/runnerid"
)

const jfrogHost = "artifactory.example.com"

// jfrogFake plays IAM Credentials (the ID token) and an Artifactory host: the OIDC exchange and a read-only npm repository.
type jfrogFake struct {
	google    *gcpFake
	exchanges atomic.Int32
	exchange  atomic.Int32 // status the exchange answers with
	reject    atomic.Bool  // the repository answers 401 once
	mu        sync.Mutex
	seen      []string // method, path and Authorization of every repository request
	tokens    map[string]bool
	dialed    map[string]int // address each connection was opened to
	ranges    atomic.Int32   // repository requests that carried Range or If-Range
	clock     atomic.Int64   // seconds added to the broker's clock
}

func (f *jfrogFake) handler(w http.ResponseWriter, r *http.Request) {
	host, _, err := net.SplitHostPort(r.Host)
	if err != nil {
		host = r.Host
	}
	if host != jfrogHost {
		f.google.handler(w, r)
		return
	}
	if r.URL.Path == "/access/api/v1/oidc/token" {
		var body map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		f.google.mu.Lock()
		_, known := f.google.identities[body["subject_token"]]
		f.google.mu.Unlock()
		if r.Method != http.MethodPost || !known || body["provider_name"] != "gatehouse" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if s := int(f.exchange.Load()); s != 0 && s != http.StatusOK {
			w.WriteHeader(s)
			return
		}
		token := fmt.Sprintf("jfrog-synthetic-%d", f.exchanges.Add(1))
		f.mu.Lock()
		f.tokens[token] = true
		f.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": token, "expires_in": 3600, "token_type": "Bearer"})
		return
	}
	auth := r.Header.Get("Authorization")
	if r.Header.Get("Range") != "" || r.Header.Get("If-Range") != "" {
		f.ranges.Add(1)
	}
	f.mu.Lock()
	f.seen = append(f.seen, r.Method+" "+r.URL.Path+" "+auth)
	valid := f.tokens[strings.TrimPrefix(auth, "Bearer ")]
	f.mu.Unlock()
	if !valid || f.reject.Swap(false) {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if _, user, ok := strings.Cut(r.URL.Path, "/npm-virtual/echo-"); ok {
		// npm's auth endpoint answers a base64 user:token pair as _auth.
		pair := base64.StdEncoding.EncodeToString([]byte(user + ":" + strings.TrimPrefix(auth, "Bearer ")))
		fmt.Fprintf(w, "_auth = %s\nalways-auth = true\nemail = %s@example.com\n", pair, user) // #nosec G705 -- test fake
		return
	}
	if strings.HasSuffix(r.URL.Path, "/echo") {
		fmt.Fprintf(w, `{"authorization":%q}`, auth) // #nosec G705 -- test fake; JSON response
		return
	}
	fmt.Fprintf(w, `{"package":%q}`, r.URL.Path) // #nosec G705 -- test fake; JSON response
}

func (f *jfrogFake) repositoryRequests() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.seen...)
}

type jfrogFixture struct {
	fake     *jfrogFake
	proxyURL *url.URL
	roots    *x509.CertPool
	audit    *adapterAudit
	sessions *scopeResolver
}

func newJFrogFixture(t *testing.T, entryPools string) *jfrogFixture {
	t.Helper()
	return newJFrogFixtureWith(t, entryPools, jfrogOptions{exchange: true})
}

type jfrogOptions struct {
	exchange  bool   // wire the token exchange; off, as a broker with no minter has it
	address   string // the entry's dial address
	wrongCert bool   // the endpoint's certificate does not name the entry's host
}

func newJFrogFixtureWith(t *testing.T, entryPools string, opt jfrogOptions) *jfrogFixture {
	t.Helper()
	exchange := opt.exchange
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	certHost := jfrogHost
	if opt.wrongCert {
		certHost = "other.example.com"
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: "artifactory"},
		DNSNames:  []string{"iamcredentials.googleapis.com", certHost},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, _ := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	cert, _ := x509.ParseCertificate(der)
	upstreamRoots := x509.NewCertPool()
	upstreamRoots.AddCert(cert)
	fake := &jfrogFake{google: &gcpFake{boundary: map[string]string{}, accounts: map[string]string{}, identities: map[string]string{}}, tokens: map[string]bool{}}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(fake.handler))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	addr := srv.Listener.Addr().String()
	fake.dialed = map[string]int{}
	dial := func(ctx context.Context, network, want string) (net.Conn, error) {
		fake.mu.Lock()
		fake.dialed[httpcatalog.DialAddress(ctx, want)]++
		fake.mu.Unlock()
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}
	address := ""
	if opt.address != "" {
		address = `,"address":"` + opt.address + `"`
	}
	catalog, err := httpcatalog.Parse([]byte(`{"pools":[
	  {"name":"cursor","namespace":"n","serviceAccount":"cursor"},
	  {"name":"claude","namespace":"n","serviceAccount":"claude","identity":"claude-session","ccpoolID":"ccpool_abc","ceiling":"T1"}],
	 "entries":[
	  {"name":"npm-read","kind":"artifactory","host":"` + jfrogHost + `","tier":"T0","placeholder":"__vault_ARTIFACTORY__","pools":` + entryPools + `,
	   "pathPrefixes":["/artifactory/api/npm/npm-virtual/"],
	   "artifactory":{"serviceAccount":"gatehouse-broker@example-project.iam.gserviceaccount.com","audience":"https://` + jfrogHost + `","providerName":"gatehouse"` + address + `}}]}`))
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: &http.Transport{DialContext: dial, TLSClientConfig: &tls.Config{RootCAs: upstreamRoots}}}
	f := &jfrogFixture{fake: fake, audit: &adapterAudit{}}
	f.sessions = &scopeResolver{scope: &brokercore.ProxyScope{VaultID: "vault-1", AgentID: "pool-agent", Pool: "claude", WorkloadID: "pod-uid-1", VaultRole: "proxy"}}
	runner := fakeRunner{"alice": {Kind: runnerid.KindPerson, Subject: "sso|alice", Pools: []string{"ccpool_abc"}, TokenSHA256: "aa"}}
	google := &httpcatalog.GCPTokens{Root: gcpRoot{}, Client: client, IAMCredentialsURL: "https://iamcredentials.googleapis.com"}
	proxyURL, roots, p := setupProxy(t, f.sessions, &fakeCredProvider{}, func(o *Options) {
		o.StrictCredentialProxy = true
		o.HeaderAdapter = &HeaderAdapter{Catalog: catalog, Keys: &adapterKeys{value: "unused"}, Audit: f.audit, Runner: runner,
			Sessions:     &authorizetest.MemBinder{},
			Entitlements: &entitlement.Cache{Source: directory{"sso|alice": {authzGroup}}}}
		if exchange {
			o.HeaderAdapter.ArtifactoryTokens = &httpcatalog.ArtifactoryTokens{Google: google, Client: client, BaseURL: "https://" + jfrogHost,
				Now: func() time.Time { return time.Now().Add(time.Duration(fake.clock.Load()) * time.Second) }}
		}
	})
	p.upstream.TLSClientConfig.RootCAs = upstreamRoots
	p.upstream.DialContext = dial
	f.proxyURL, f.roots = proxyURL, roots
	return f
}

func (f *jfrogFixture) do(t *testing.T, session, method, rawURL string, header http.Header) (int, string) {
	t.Helper()
	client := newTrustingClient(f.proxyURL, url.User("workload-token"), f.roots)
	defer client.CloseIdleConnections()
	if session != "" {
		client.Transport.(*http.Transport).ProxyConnectHeader = http.Header{SessionHeader: {session}}
	}
	r, _ := http.NewRequest(method, rawURL, nil)
	r.Header.Set("Authorization", "Bearer __vault_ARTIFACTORY__")
	for k, v := range header {
		r.Header[k] = v
	}
	resp, err := client.Do(r)
	if err != nil {
		return 0, err.Error()
	}
	defer func() { _ = resp.Body.Close() }()
	data, _ := io.ReadAll(resp.Body)
	if strings.Contains(string(data), "synthetic-") || strings.Contains(fmt.Sprint(resp.Header), "synthetic-") {
		t.Fatal("a token reached the worker")
	}
	return resp.StatusCode, string(data)
}

const npmURL = "https://" + jfrogHost + "/artifactory/api/npm/npm-virtual/left-pad"

// The broker exchanges its Google identity once, reuses the JFrog token, and the worker never sees either token.
func TestArtifactoryReadsWithAnExchangedToken(t *testing.T) {
	f := newJFrogFixture(t, `["claude"]`)
	for i := 0; i < 2; i++ {
		if code, body := f.do(t, "alice", "GET", npmURL, nil); code != 200 || body != `{"package":"/artifactory/api/npm/npm-virtual/left-pad"}` {
			t.Fatalf("GET: %d %s", code, body)
		}
	}
	if code, _ := f.do(t, "alice", "HEAD", npmURL, nil); code != 200 {
		t.Fatalf("HEAD: %d", code)
	}
	if code, body := f.do(t, "alice", "GET", "https://"+jfrogHost+"/artifactory/api/npm/npm-virtual/@scope%2fname", nil); code != 200 || !strings.Contains(body, "@scope/name") {
		t.Fatalf("scoped package: %d %s", code, body)
	}
	if f.fake.exchanges.Load() != 1 || f.fake.google.mints.Load() != 1 {
		t.Fatalf("exchanged %d times, minted %d ID tokens, want one each", f.fake.exchanges.Load(), f.fake.google.mints.Load())
	}
	for _, seen := range f.fake.repositoryRequests() {
		if !strings.HasSuffix(seen, " Bearer jfrog-synthetic-1") {
			t.Fatalf("the repository saw %q", seen)
		}
	}
	row := f.audit.last()
	if row.Binding != "npm-read" || row.Tier != "T0" || row.Requester != "sso|alice" {
		t.Fatalf("audit row: %+v", row)
	}
}

// A T0 entry reaches a pool with no person behind it, which is what package installs need.
func TestArtifactoryServesAPoolWithNoPerson(t *testing.T) {
	f := newJFrogFixture(t, `["claude","cursor"]`)
	f.sessions.set(&brokercore.ProxyScope{VaultID: "vault-1", AgentID: "pool-agent", Pool: "cursor", WorkloadID: "pod-uid-9", VaultRole: "proxy"})
	if code, body := f.do(t, "", "GET", npmURL, nil); code != 200 {
		t.Fatalf("T0 pool: %d %s %+v", code, body, f.audit.last())
	}
	if row := f.audit.last(); row.Tier != "T0" || row.Binding != "npm-read" {
		t.Fatalf("audit row: %+v", row)
	}
}

func TestArtifactoryUnlistedRowNamesOnlyTheRepository(t *testing.T) {
	f := newJFrogFixture(t, `["claude"]`)
	for name, tc := range map[string]struct{ path, want string }{
		"api form":         {"/artifactory/api/npm/trm-npm/left-pad?token=SECRET", "/artifactory/api/npm/trm-npm/"},
		"short form":       {"/artifactory/trm-local/a/b", "/artifactory/trm-local/"},
		"overlong repo":    {"/artifactory/" + strings.Repeat("a", 65) + "/x", "unmatched"},
		"malformed repo":   {"/artifactory/re:po$/x", "unmatched"},
		"system route":     {"/artifactory/api/system/configuration", "unmatched"},
		"not artifactory":  {"/access/api/v1/oidc/token", "unmatched"},
		"listed repo, 405": {"/artifactory/api/npm/npm-virtual/left-pad", "/artifactory/api/npm/npm-virtual/"},
	} {
		method := "GET"
		if name == "listed repo, 405" {
			method = "POST"
		}
		f.do(t, "alice", method, "https://"+jfrogHost+tc.path, nil)
		if row := f.audit.last(); row.Path != tc.want || strings.Contains(row.Path, "SECRET") {
			t.Errorf("%s: path %q want %q (outcome %q)", name, row.Path, tc.want, row.Outcome)
		}
	}
}

func TestArtifactoryRefusesWritesAndOtherPaths(t *testing.T) {
	f := newJFrogFixture(t, `["claude"]`)
	for name, tc := range map[string]struct {
		method, path string
		code         int
		outcome      string
	}{
		"POST":                   {"POST", "/artifactory/api/npm/npm-virtual/left-pad", 405, "method"},
		"PUT":                    {"PUT", "/artifactory/api/npm/npm-virtual/left-pad", 405, "method"},
		"DELETE":                 {"DELETE", "/artifactory/api/npm/npm-virtual/left-pad", 405, "method"},
		"PATCH":                  {"PATCH", "/artifactory/api/npm/npm-virtual/left-pad", 405, "method"},
		"another repository":     {"GET", "/artifactory/api/npm/other-virtual/left-pad", 403, "unlisted"},
		"the system API":         {"GET", "/artifactory/api/system/configuration", 403, "unlisted"},
		"the token endpoint":     {"GET", "/access/api/v1/oidc/token", 403, "unlisted"},
		"a write elsewhere":      {"PUT", "/artifactory/npm-local/left-pad", 403, "unlisted"},
		"an encoded traversal":   {"GET", "/artifactory/api/npm/npm-virtual/..%2f..%2fsystem", 400, "request_shape"},
		"a double-encoded dot":   {"GET", "/artifactory/api/npm/npm-virtual/%252e%252e/system", 400, "request_shape"},
		"an encoded percent":     {"GET", "/artifactory/api/npm/npm-virtual/a%25b", 400, "request_shape"},
		"a path parameter":       {"GET", "/artifactory/api/npm/npm-virtual/..;/x", 400, "request_shape"},
		"a doubled slash":        {"GET", "/artifactory/api/npm/npm-virtual//x", 400, "request_shape"},
		"an encoded auth head":   {"GET", "/artifactory/api/npm/npm-virtual/%61uth", 403, "path_shape"},
		"an encoded login route": {"GET", "/artifactory/api/npm/npm-virtual/-%2fv1%2flogin", 400, "request_shape"},
		"a version write":        {"PUT", "/artifactory/api/npm/npm-virtual/npm/10.8.2", 405, "method"},
		"an encoded version":     {"GET", "/artifactory/api/npm/npm-virtual/npm%2f10.8.2", 400, "request_shape"},
		"a scoped encoded pair":  {"GET", "/artifactory/api/npm/npm-virtual/@scope%2fname%2f1.0.0", 400, "request_shape"},
		"an encoded scope":       {"GET", "/artifactory/api/npm/npm-virtual/%40scope%2fname/1.0.0", 400, "request_shape"},
		"a version extra":        {"GET", "/artifactory/api/npm/npm-virtual/npm/10.8.2/extra", 403, "path_shape"},
		"a version file":         {"GET", "/artifactory/api/npm/npm-virtual/npm/readme.txt", 403, "path_shape"},
		"a login route below":    {"GET", "/artifactory/api/npm/npm-virtual/lodash/auth/-/v1/login", 403, "path_shape"},
		"a deep encoded dot":     {"GET", "/artifactory/api/npm/npm-virtual/lodash/auth/%2e%2e/%2e%2e/auth", 400, "request_shape"},
		"a deep encoded slash":   {"GET", "/artifactory/api/npm/npm-virtual/lodash/auth%2f..%2f..%2fauth", 400, "request_shape"},
		"a deep path parameter":  {"GET", "/artifactory/api/npm/npm-virtual/lodash/auth/..;/x.tgz", 400, "request_shape"},
		"a properties query":     {"GET", "/artifactory/api/npm/npm-virtual/left-pad?properties", 400, "query"},
		"a list query":           {"GET", "/artifactory/api/npm/npm-virtual/left-pad?list", 400, "query"},
		"a bare question mark":   {"GET", "/artifactory/api/npm/npm-virtual/left-pad?", 400, "query"},
		"an encoded question":    {"GET", "/artifactory/api/npm/npm-virtual/left-pad/%3fproperties", 403, "path_shape"},
		"a placeholder in query": {"GET", "/artifactory/api/npm/npm-virtual/x?t=__vault_ARTIFACTORY__", 400, "query"},
	} {
		code, _ := f.do(t, "alice", tc.method, "https://"+jfrogHost+tc.path, nil)
		if code != tc.code || f.audit.last().Outcome != tc.outcome {
			t.Errorf("%s: %d %q", name, code, f.audit.last().Outcome)
		}
	}
	if code, _ := f.do(t, "alice", "GET", npmURL, http.Header{"Authorization": {"Bearer something-else"}}); code != 400 || f.audit.last().Outcome != "credential_header" {
		t.Errorf("another credential: %d %q", code, f.audit.last().Outcome)
	}
	basic := func(pair string) http.Header {
		return http.Header{"Authorization": {"Basic " + base64.StdEncoding.EncodeToString([]byte(pair))}}
	}
	for name, pair := range map[string]string{"a real-looking password": "bob:hunter2", "no password": "bob", "the placeholder as the user": "__vault_ARTIFACTORY__:x"} {
		if code, _ := f.do(t, "alice", "GET", npmURL, basic(pair)); code != 400 || f.audit.last().Outcome != "credential_header" {
			t.Errorf("Basic with %s: %d %q", name, code, f.audit.last().Outcome)
		}
	}
	if code, _ := f.do(t, "alice", "GET", npmURL, http.Header{"Authorization": {"Basic !!notbase64"}}); code != 400 || f.audit.last().Outcome != "credential_header" {
		t.Errorf("malformed Basic: %d %q", code, f.audit.last().Outcome)
	}
	if n := len(f.fake.repositoryRequests()); n != 0 || f.fake.exchanges.Load() != 0 || f.fake.google.mints.Load() != 0 {
		t.Fatalf("refused requests reached the repository (%d) or minted tokens (%d exchanges, %d ID tokens)", n, f.fake.exchanges.Load(), f.fake.google.mints.Load())
	}
}

// When the exchange fails the request is refused; the Google ID token is never sent to the repository.
func TestArtifactoryFailsClosedWhenTheExchangeFails(t *testing.T) {
	f := newJFrogFixture(t, `["claude"]`)
	for _, status := range []int32{http.StatusUnauthorized, http.StatusForbidden, http.StatusInternalServerError} {
		f.fake.exchange.Store(status)
		if code, _ := f.do(t, "alice", "GET", npmURL, nil); code != 503 || f.audit.last().Outcome != "token_unavailable" {
			t.Fatalf("exchange %d: %d %q", status, code, f.audit.last().Outcome)
		}
	}
	if n := len(f.fake.repositoryRequests()); n != 0 {
		t.Fatalf("%d requests reached the repository with no JFrog token: %v", n, f.fake.repositoryRequests())
	}
	f.fake.exchange.Store(0)
	f.fake.clock.Add(11)
	if code, _ := f.do(t, "alice", "GET", npmURL, nil); code != 200 {
		t.Fatalf("no recovery: %d", code)
	}
}

func TestArtifactoryRefusesWithoutAMinter(t *testing.T) {
	f := newJFrogFixtureWith(t, `["claude"]`, jfrogOptions{})
	if code, _ := f.do(t, "alice", "GET", npmURL, nil); code != 503 || f.audit.last().Outcome != "token_unavailable" {
		t.Fatalf("no exchange wired: %d %q", code, f.audit.last().Outcome)
	}
}

// A refused JFrog token (401) is dropped and exchanged again; Artifactory's own 403 is not.
func TestArtifactoryReExchangesOnlyAfterA401(t *testing.T) {
	f := newJFrogFixture(t, `["claude"]`)
	f.do(t, "alice", "GET", npmURL, nil)
	f.fake.clock.Add(31)
	f.fake.reject.Store(true)
	if code, _ := f.do(t, "alice", "GET", npmURL, nil); code != 401 {
		t.Fatalf("refused token: %d", code)
	}
	if code, _ := f.do(t, "alice", "GET", npmURL, nil); code != 200 || f.fake.exchanges.Load() != 2 {
		t.Fatalf("after 401: %d, %d exchanges", code, f.fake.exchanges.Load())
	}
}

// A worker that draws a 401 per request cannot force an exchange per request.
func TestArtifactoryRepeated401sDoNotForceExchanges(t *testing.T) {
	f := newJFrogFixture(t, `["claude"]`)
	f.do(t, "alice", "GET", npmURL, nil)
	for i := 0; i < 5; i++ {
		f.fake.reject.Store(true)
		if code, _ := f.do(t, "alice", "GET", npmURL, nil); code != 401 {
			t.Fatalf("refused token: %d", code)
		}
	}
	if f.fake.exchanges.Load() != 1 {
		t.Fatalf("%d exchanges after repeated 401s, want 1", f.fake.exchanges.Load())
	}
	f.fake.clock.Add(31)
	f.fake.reject.Store(true)
	f.do(t, "alice", "GET", npmURL, nil)
	f.do(t, "alice", "GET", npmURL, nil)
	if f.fake.exchanges.Load() != 2 {
		t.Fatalf("%d exchanges after the interval, want 2", f.fake.exchanges.Load())
	}
}

// npm's auth endpoints answer base64 of user:token, which puts the token at any of three offsets.
func TestArtifactoryScreensNpmAuthResponses(t *testing.T) {
	f := newJFrogFixture(t, `["claude"]`)
	for _, user := range []string{"a", "ab", "abc", "svc-account"} {
		_, body := f.do(t, "alice", "GET", "https://"+jfrogHost+"/artifactory/api/npm/npm-virtual/echo-"+user, nil)
		if f.audit.last().Outcome != "secret_echo" || strings.Contains(body, "_auth") {
			t.Fatalf("user %q: outcome %q, body %q", user, f.audit.last().Outcome, body)
		}
	}
}

func TestBase64AlignmentsMatchEmbeddedToken(t *testing.T) {
	part := func(v string) string { return base64.RawURLEncoding.EncodeToString([]byte(v)) }
	token := part(`{"alg":"RS256"}`) + "." + part(`{"sub":"synthetic"}`) + "." + part("synthetic-signature-synthetic-signature")
	needles := base64Alignments(token)
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.URLEncoding, base64.RawStdEncoding} {
		for _, user := range []string{"", "u", "us", "user", "user-name"} {
			if !containsSecret([]byte("x "+enc.EncodeToString([]byte(user+":"+token+"\n"))+" y"), needles) {
				t.Fatalf("user %q not matched", user)
			}
		}
	}
	if containsSecret([]byte(base64.StdEncoding.EncodeToString([]byte("user:other-value-entirely"))), needles) {
		t.Fatal("unrelated base64 matched")
	}
}

// A repository that echoes the token it was sent is cut off before the worker sees it.
func TestArtifactoryScreensEchoedTokens(t *testing.T) {
	f := newJFrogFixture(t, `["claude"]`)
	f.do(t, "alice", "GET", "https://"+jfrogHost+"/artifactory/api/npm/npm-virtual/echo", nil)
	if f.audit.last().Outcome != "secret_echo" {
		t.Fatalf("echoed token: %q", f.audit.last().Outcome)
	}
}

// An entry with an address connects there, with the hostname still in the Host header and certificate check, for both the exchange and the read.
func TestArtifactoryDialsTheConfiguredAddress(t *testing.T) {
	f := newJFrogFixtureWith(t, `["claude"]`, jfrogOptions{exchange: true, address: "private.example.net"})
	if code, _ := f.do(t, "alice", "GET", npmURL, nil); code != 200 {
		t.Fatalf("GET: %d %+v", code, f.audit.last())
	}
	f.fake.mu.Lock()
	dialed := f.fake.dialed
	f.fake.mu.Unlock()
	if dialed["private.example.net:443"] == 0 || dialed[jfrogHost+":443"] != 0 {
		t.Fatalf("connections opened to %v", dialed)
	}
	if f.fake.exchanges.Load() != 1 {
		t.Fatalf("exchanges: %d", f.fake.exchanges.Load())
	}
}

func TestArtifactoryAddressWithAPort(t *testing.T) {
	f := newJFrogFixtureWith(t, `["claude"]`, jfrogOptions{exchange: true, address: "private.example.net:8443"})
	if code, _ := f.do(t, "alice", "GET", npmURL, nil); code != 200 {
		t.Fatalf("GET: %d", code)
	}
	f.fake.mu.Lock()
	defer f.fake.mu.Unlock()
	if f.fake.dialed["private.example.net:8443"] == 0 {
		t.Fatalf("connections opened to %v", f.fake.dialed)
	}
}

// The certificate is checked against the configured hostname, not the address; a mismatch refuses the request and nothing is sent.
func TestArtifactoryCertificateMismatchFailsClosed(t *testing.T) {
	f := newJFrogFixtureWith(t, `["claude"]`, jfrogOptions{exchange: true, address: "private.example.net", wrongCert: true})
	if code, _ := f.do(t, "alice", "GET", npmURL, nil); code != 503 || f.audit.last().Outcome != "token_unavailable" {
		t.Fatalf("mismatched certificate: %d %q", code, f.audit.last().Outcome)
	}
	if f.fake.exchanges.Load() != 0 || len(f.fake.repositoryRequests()) != 0 {
		t.Fatal("a request went through a connection whose certificate did not name the host")
	}
}

// pip, Go, Maven and Gradle send the placeholder as a Basic password; the repository still sees only the broker's Bearer token.
func TestArtifactoryAcceptsBasicWithThePlaceholder(t *testing.T) {
	f := newJFrogFixture(t, `["claude"]`)
	h := http.Header{"Authorization": {"Basic " + base64.StdEncoding.EncodeToString([]byte("anyone:__vault_ARTIFACTORY__"))}}
	if code, _ := f.do(t, "alice", "GET", npmURL, h); code != 200 {
		t.Fatalf("Basic: %d", code)
	}
	for _, seen := range f.fake.repositoryRequests() {
		if !strings.HasSuffix(seen, " Bearer jfrog-synthetic-1") {
			t.Fatalf("the repository saw %q", seen)
		}
	}
}

// Range is never forwarded, so an auth answer cannot be fetched in slices that each miss the screen.
func TestArtifactoryDoesNotForwardRange(t *testing.T) {
	f := newJFrogFixture(t, `["claude"]`)
	hdr := http.Header{"Range": {"bytes=0-15"}, "If-Range": {"x"}}
	f.do(t, "alice", "GET", "https://"+jfrogHost+"/artifactory/api/npm/npm-virtual/echo-ab", hdr)
	if f.fake.ranges.Load() != 0 || f.audit.last().Outcome != "secret_echo" {
		t.Fatalf("range forwarded %d times, outcome %q", f.fake.ranges.Load(), f.audit.last().Outcome)
	}
}

// A mixed-case CONNECT host still dials the entry's pinned address.
func TestArtifactoryMixedCaseHostUsesTheAddress(t *testing.T) {
	f := newJFrogFixtureWith(t, `["claude"]`, jfrogOptions{exchange: true, address: "private.example.net"})
	if code, _ := f.do(t, "alice", "GET", "https://Artifactory.Example.com/artifactory/api/npm/npm-virtual/left-pad", nil); code != 200 {
		t.Fatalf("mixed-case host: %d %+v", code, f.audit.last())
	}
	f.fake.mu.Lock()
	defer f.fake.mu.Unlock()
	for got := range f.fake.dialed {
		if got != "private.example.net:443" && got != "iamcredentials.googleapis.com:443" {
			t.Fatalf("connections opened to %v", f.fake.dialed)
		}
	}
}

// Only repository reads pass; npm's token, login and auth routes are refused before the broker mints anything.
func TestArtifactoryAllowsRepositoryReadsOnly(t *testing.T) {
	f := newJFrogFixture(t, `["claude"]`)
	base := "https://" + jfrogHost + "/artifactory/api/npm/npm-virtual/"
	for name, path := range map[string]string{
		"npm metadata":        "left-pad",
		"npm scoped metadata": "@scope%2fname",
		"npm version":         "npm/10.8.2",
		"npm dist-tag":        "npm/latest",
		"npm scoped version":  "@scope%2fname/1.0.0-rc.1",
		"npm scoped tag":      "@scope%2Fname/next",
		"npm tarball":         "left-pad/-/left-pad-1.3.0.tgz",
		"npm scoped tarball":  "@scope/name/-/name-1.0.0.tgz",
		"pypi simple index":   "simple/",
		"pypi project page":   "simple/requests/",
		"pypi wheel":          "packages/ab/cd/requests-2.0-py3-none-any.whl",
		"go version info":     "example.com/mod/@v/v1.2.3.info",
		"go list":             "example.com/mod/@v/list",
		"go latest":           "example.com/mod/@latest",
		"maven metadata":      "org/acme/lib/maven-metadata.xml",
		"maven jar":           "org/acme/lib/1.0/lib-1.0.jar",
		"maven checksum":      "org/acme/lib/1.0/lib-1.0.jar.sha1",
	} {
		if code, body := f.do(t, "alice", "GET", base+path, nil); code != 200 {
			t.Errorf("%s: %d %s %q", name, code, body, f.audit.last().Outcome)
		}
	}
	before := f.fake.exchanges.Load()
	for name, path := range map[string]string{
		"npm user login":     "-/user/org.couchdb.user:alice",
		"npm token create":   "-/npm/v1/tokens",
		"npm whoami":         "-/whoami",
		"npm auth":           "auth",
		"npm auth with user": "auth/alice",
		"npm search":         "-/v1/search",
		"npm dist-tags":      "-/package/left-pad/dist-tags",
		"api route":          "api/security/token",
		"unknown file":       "left-pad/readme.txt",
		"hidden segment":     "org/.hidden/x.jar",
		"scope with dash":    "@-x/name",
	} {
		code, _ := f.do(t, "alice", "GET", base+path, nil)
		if code != 403 || f.audit.last().Outcome != "path_shape" {
			t.Errorf("%s: %d %q, want 403 path_shape", name, code, f.audit.last().Outcome)
		}
	}
	if f.fake.exchanges.Load() != before {
		t.Fatal("a refused route minted a token")
	}
}
