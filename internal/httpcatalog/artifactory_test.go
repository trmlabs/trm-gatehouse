package httpcatalog

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/oauth2"
)

const artifactoryEntry = `{"name":"npm-read","kind":"artifactory","host":"artifactory.example.com","tier":"T0","placeholder":"__vault_ARTIFACTORY__",
	"pools":["claude","cursor"],"pathPrefixes":["/artifactory/api/npm/npm-virtual/"],
	"artifactory":{"serviceAccount":"gatehouse-broker@example-project.iam.gserviceaccount.com","audience":"https://artifactory.example.com","providerName":"gatehouse"}}`

func artifactoryCatalog(t *testing.T, entries ...string) Catalog {
	t.Helper()
	c, err := Parse([]byte(`{` + gcpPools + `,"entries":[` + strings.Join(entries, ",") + `]}`))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestArtifactoryEntryAllowedAtT0ForEveryPool(t *testing.T) {
	c := artifactoryCatalog(t, artifactoryEntry)
	for _, pool := range []string{"claude", "cursor"} {
		e, ok, err := c.ArtifactoryMatch("artifactory.example.com", 443, "GET", "/artifactory/api/npm/npm-virtual/left-pad", pool)
		if !ok || err != nil || e.Name != "npm-read" || e.Tier != "T0" || strings.Join(e.Methods, ",") != "GET,HEAD" {
			t.Fatalf("%s: %+v %v %v", pool, e, ok, err)
		}
	}
}

func TestArtifactoryMatchRefusals(t *testing.T) {
	c := artifactoryCatalog(t, artifactoryEntry)
	const ok = "/artifactory/api/npm/npm-virtual/left-pad"
	for name, tc := range map[string]struct {
		host, method, path, pool string
		listed                   bool
		want                     error
	}{
		"GET":                     {"artifactory.example.com", "GET", ok, "claude", true, nil},
		"HEAD":                    {"artifactory.example.com", "HEAD", ok, "claude", true, nil},
		"the prefix itself":       {"artifactory.example.com", "GET", "/artifactory/api/npm/npm-virtual/", "claude", true, nil},
		"POST":                    {"artifactory.example.com", "POST", ok, "claude", true, ErrMethod},
		"PUT":                     {"artifactory.example.com", "PUT", ok, "claude", true, ErrMethod},
		"DELETE":                  {"artifactory.example.com", "DELETE", ok, "claude", true, ErrMethod},
		"PATCH":                   {"artifactory.example.com", "PATCH", ok, "claude", true, ErrMethod},
		"OPTIONS":                 {"artifactory.example.com", "OPTIONS", ok, "claude", true, ErrMethod},
		"lower case get":          {"artifactory.example.com", "get", ok, "claude", true, ErrMethod},
		"another repository":      {"artifactory.example.com", "GET", "/artifactory/api/npm/other-virtual/left-pad", "claude", true, ErrUnlisted},
		"a sibling of the prefix": {"artifactory.example.com", "GET", "/artifactory/api/npm/npm-virtual-extra/x", "claude", true, ErrUnlisted},
		"the system API":          {"artifactory.example.com", "GET", "/artifactory/api/system/configuration", "claude", true, ErrUnlisted},
		"the access API":          {"artifactory.example.com", "GET", "/access/api/v1/tokens", "claude", true, ErrUnlisted},
		"a write with a bad path": {"artifactory.example.com", "PUT", "/artifactory/api/repositories/x", "claude", true, ErrUnlisted},
		"an ungranted pool":       {"artifactory.example.com", "GET", ok, "other", true, ErrPool},
		"another host":            {"other.example.com", "GET", ok, "claude", false, nil},
	} {
		e, listed, err := c.ArtifactoryMatch(tc.host, 443, tc.method, tc.path, tc.pool)
		if listed != tc.listed || !errors.Is(err, tc.want) || (tc.want == nil && listed && e == nil) {
			t.Errorf("%s: listed %v err %v", name, listed, err)
		}
	}
}

func TestArtifactoryEntryRejects(t *testing.T) {
	sub := func(old, new string) string { return strings.Replace(artifactoryEntry, old, new, 1) }
	for name, entry := range map[string]string{
		"prefix root":                    sub(`"/artifactory/api/npm/npm-virtual/"`, `"/"`),
		"prefix artifactory root":        sub(`"/artifactory/api/npm/npm-virtual/"`, `"/artifactory/"`),
		"prefix api root":                sub(`"/artifactory/api/npm/npm-virtual/"`, `"/artifactory/api/"`),
		"prefix npm type without a repo": sub(`"/artifactory/api/npm/npm-virtual/"`, `"/artifactory/api/npm/"`),
		"prefix v1 root":                 sub(`"/artifactory/api/npm/npm-virtual/"`, `"/artifactory/api/v1/"`),
		"prefix security api":            sub(`"/artifactory/api/npm/npm-virtual/"`, `"/artifactory/api/security/"`),
		"prefix inside security api":     sub(`"/artifactory/api/npm/npm-virtual/"`, `"/artifactory/api/security/apiKey/"`),
		"prefix access api":              sub(`"/artifactory/api/npm/npm-virtual/"`, `"/access/"`),
		"prefix inside access api":       sub(`"/artifactory/api/npm/npm-virtual/"`, `"/access/api/v1/"`),
		"prefix system api":              sub(`"/artifactory/api/npm/npm-virtual/"`, `"/artifactory/api/system/"`),
		"prefix v1 system api":           sub(`"/artifactory/api/npm/npm-virtual/"`, `"/artifactory/api/v1/system/"`),
		"prefix repositories api":        sub(`"/artifactory/api/npm/npm-virtual/"`, `"/artifactory/api/repositories/"`),
		"prefix npm auth route":          sub(`"/artifactory/api/npm/npm-virtual/"`, `"/artifactory/api/npm/npm-virtual/auth/"`),
		"prefix v2 security api":         sub(`"/artifactory/api/npm/npm-virtual/"`, `"/artifactory/api/v2/security/"`),
		"prefix plugins api":             sub(`"/artifactory/api/npm/npm-virtual/"`, `"/artifactory/api/plugins/x/"`),
		"prefix xray api":                sub(`"/artifactory/api/npm/npm-virtual/"`, `"/xray/api/v1/"`),
		"prefix ui api":                  sub(`"/artifactory/api/npm/npm-virtual/"`, `"/ui/api/v1/"`),
		"prefix mc":                      sub(`"/artifactory/api/npm/npm-virtual/"`, `"/mc/api/v1/"`),
		"prefix docker type":             sub(`"/artifactory/api/npm/npm-virtual/"`, `"/artifactory/api/docker/docker-virtual/"`),
		"prefix api as repo":             sub(`"/artifactory/api/npm/npm-virtual/"`, `"/artifactory/api/x/"`),
		"prefix npm with a v2 repo":      sub(`"/artifactory/api/npm/npm-virtual/"`, `"/artifactory/api/npm/api/"`),
		"prefix repo is auth":            sub(`"/artifactory/api/npm/npm-virtual/"`, `"/artifactory/auth/"`),
		"prefix list route":              sub(`"/artifactory/api/npm/npm-virtual/"`, `"/artifactory/list/"`),
		"prefix list route repo":         sub(`"/artifactory/api/npm/npm-virtual/"`, `"/artifactory/list/npm-virtual/"`),
		"prefix webapp route":            sub(`"/artifactory/api/npm/npm-virtual/"`, `"/artifactory/webapp/"`),
		"prefix ui route":                sub(`"/artifactory/api/npm/npm-virtual/"`, `"/artifactory/ui/"`),
		"prefix mixed case security":     sub(`"/artifactory/api/npm/npm-virtual/"`, `"/Artifactory/API/Security/"`),
		"a write method":                 sub(`"pathPrefixes"`, `"methods":["GET","POST"],"pathPrefixes"`),
		"DELETE":                         sub(`"pathPrefixes"`, `"methods":["delete"],"pathPrefixes"`),
		"no path prefixes":               sub(`"pathPrefixes":["/artifactory/api/npm/npm-virtual/"],`, ``),
		"prefix without a slash":         sub(`npm-virtual/"`, `npm-virtual"`),
		"prefix with traversal":          sub(`npm/npm-virtual/`, `npm/../npm-virtual/`),
		"prefix with a semicolon":        sub(`npm-virtual/"`, `npm-virtual;x/"`),
		"a Google host":                  sub(`artifactory.example.com","tier`, `storage.googleapis.com","tier`),
		"no artifactory settings":        sub(`"artifactory":{"serviceAccount":"gatehouse-broker@example-project.iam.gserviceaccount.com","audience":"https://artifactory.example.com","providerName":"gatehouse"}`, `"maxResponseBytes":1000`),
		"not a service account":          sub(`gatehouse-broker@example-project.iam.gserviceaccount.com`, `someone@example.com`),
		"empty audience":                 sub(`"audience":"https://artifactory.example.com"`, `"audience":""`),
		"audience on another host":       sub(`"audience":"https://artifactory.example.com"`, `"audience":"https://internal-api.example.com"`),
		"audience not https":             sub(`"audience":"https://artifactory.example.com"`, `"audience":"gatehouse-jfrog"`),
		"audience with a space":          sub(`"audience":"https://artifactory.example.com"`, `"audience":"a b"`),
		"no provider name":               sub(`"providerName":"gatehouse"`, `"providerName":""`),
		"provider name with a /":         sub(`"providerName":"gatehouse"`, `"providerName":"a/b"`),
		"a blank token audience":         sub(`"providerName":"gatehouse"`, `"providerName":"gatehouse","tokenAudience":" "`),
		"a stored key":                   sub(`"pathPrefixes"`, `"header":"Authorization","key":{"mount":"m","path":"p","field":"f"},"pathPrefixes"`),
		"gcp settings":                   sub(`"pathPrefixes"`, `"gcp":{"serviceAccount":"x@example-project.iam.gserviceaccount.com","audience":"a"},"pathPrefixes"`),
		"http2":                          sub(`"pathPrefixes"`, `"http2":true,"pathPrefixes"`),
		"a request body limit":           sub(`"pathPrefixes"`, `"maxRequestBytes":10,"pathPrefixes"`),
		"no placeholder":                 sub(`"placeholder":"__vault_ARTIFACTORY__",`, ``),
		"T1 without groups":              sub(`"tier":"T0"`, `"tier":"T1"`),
		"T0 with groups":                 sub(`"tier":"T0"`, `"tier":"T0","requires":["`+gcpGroup+`"]`),
		"settings on a gcp entry":        strings.Replace(idEntry, `"gcp":{`, `"artifactory":{"serviceAccount":"x@example-project.iam.gserviceaccount.com","audience":"a","providerName":"p"},"gcp":{`, 1),
		"settings on a header one":       strings.Replace(validEntry, `"pools"`, `"artifactory":{},"pools"`, 1),
	} {
		if _, err := Parse([]byte(`{` + gcpPools + `,"entries":[` + entry + `]}`)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	for name, addr := range map[string]string{"an IP": "192.0.2.10", "an IP and port": "192.0.2.10:8443", "an IPv6 address": "2001:db8::10", "a bracketed IPv6 and port": "[2001:db8::10]:8443", "a host": "private.example.net:443"} {
		if _, err := Parse([]byte(`{` + gcpPools + `,"entries":[` + sub(`"providerName":"gatehouse"`, `"providerName":"gatehouse","address":"`+addr+`"`) + `]}`)); err != nil {
			t.Errorf("address %s: %v", name, err)
		}
	}
	for name, addr := range map[string]string{"a URL": "https://192.0.2.10", "a path": "192.0.2.10/x", "port zero": "192.0.2.10:0", "a huge port": "192.0.2.10:70000", "a space": "a b", "no host": ":443"} {
		if _, err := Parse([]byte(`{` + gcpPools + `,"entries":[` + sub(`"providerName":"gatehouse"`, `"providerName":"gatehouse","address":"`+addr+`"`) + `]}`)); err == nil {
			t.Errorf("address %s accepted", name)
		}
	}
	// Forward headers and a response limit are fine; a tokenAudience is optional.
	ok := sub(`"pathPrefixes"`, `"forwardHeaders":["Npm-Auth-Type"],"maxResponseBytes":1000,"pathPrefixes"`)
	ok = strings.Replace(ok, `"providerName":"gatehouse"`, `"providerName":"gatehouse","tokenAudience":"jfrt@*"`, 1)
	if _, err := Parse([]byte(`{` + gcpPools + `,"entries":[` + ok + `]}`)); err != nil {
		t.Errorf("valid entry refused: %v", err)
	}
	for _, prefix := range []string{"/artifactory/api/npm/npm-virtual/", "/artifactory/api/pypi/pypi-virtual/", "/artifactory/api/go/go-virtual/", "/artifactory/pypi-virtual/", "/artifactory/api/maven/maven-virtual/", "/artifactory/api/gradle/gradle-virtual/"} {
		good := strings.Replace(artifactoryEntry, "/artifactory/api/npm/npm-virtual/", prefix, 1)
		if _, err := Parse([]byte(`{` + gcpPools + `,"entries":[` + good + `]}`)); err != nil {
			t.Errorf("repository prefix %q refused: %v", prefix, err)
		}
	}
}

type fakeIDMinter struct {
	calls atomic.Int32
	fail  atomic.Bool
	got   atomic.Value
}

func (f *fakeIDMinter) Token(_ context.Context, e *Entry) (GCPToken, error) {
	f.calls.Add(1)
	f.got.Store(fmt.Sprintf("%s|%s|%s", e.Name, e.GCP.ServiceAccount, e.GCP.Audience))
	if f.fail.Load() {
		return GCPToken{}, ErrGCPToken
	}
	return GCPToken{value: syntheticJWT(e.GCP.Audience, e.GCP.ServiceAccount, 0, f.calls.Load()), Expires: time.Now().Add(time.Hour)}, nil
}

type jfrogFake struct {
	srv       *httptest.Server
	exchanges atomic.Int32
	status    atomic.Int32
	delay     atomic.Int64
	expiresIn atomic.Int64
	body      atomic.Value
	omitToken atomic.Bool
}

func newJFrogFake(t *testing.T) *jfrogFake {
	t.Helper()
	f := &jfrogFake{}
	f.status.Store(http.StatusOK)
	f.expiresIn.Store(3600)
	f.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/access/api/v1/oidc/token" || r.Header.Get("Authorization") != "" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		var body map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		f.body.Store(body)
		time.Sleep(time.Duration(f.delay.Load()))
		n := f.exchanges.Add(1)
		if s := int(f.status.Load()); s != http.StatusOK {
			http.Error(w, `{"errors":[{"message":"claims echoed here"}]}`, s)
			return
		}
		out := map[string]any{"access_token": fmt.Sprintf("jfrog-synthetic-%d", n), "expires_in": f.expiresIn.Load(), "token_type": "Bearer"}
		if f.omitToken.Load() {
			delete(out, "access_token")
		}
		_ = json.NewEncoder(w).Encode(out)
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func artifactoryFixture(t *testing.T) (*ArtifactoryTokens, *fakeIDMinter, *jfrogFake, *Entry, *time.Time) {
	t.Helper()
	jfrog, google := newJFrogFake(t), &fakeIDMinter{}
	now := time.Now().Truncate(time.Second)
	tokens := &ArtifactoryTokens{Google: google, Client: jfrog.srv.Client(), BaseURL: jfrog.srv.URL, Now: func() time.Time { return now }}
	e := artifactoryCatalog(t, artifactoryEntry).Entries()[0]
	return tokens, google, jfrog, &e, &now
}

func TestArtifactoryTokenExchange(t *testing.T) {
	tokens, google, jfrog, e, _ := artifactoryFixture(t)
	tok, err := tokens.Token(context.Background(), e)
	if err != nil || tok.Value() != "jfrog-synthetic-1" || google.got.Load() != "artifactory/npm-read|gatehouse-broker@example-project.iam.gserviceaccount.com|https://artifactory.example.com" {
		t.Fatalf("exchange: %v %v %v", err, tok, google.got.Load())
	}
	body := jfrog.body.Load().(map[string]string)
	if body["provider_name"] != "gatehouse" || body["grant_type"] != "urn:ietf:params:oauth:grant-type:token-exchange" ||
		body["subject_token_type"] != "urn:ietf:params:oauth:token-type:id_token" || strings.Count(body["subject_token"], ".") != 2 || body["audience"] != "" {
		t.Fatalf("exchange body: %v", body)
	}
	if s := fmt.Sprintf("%v %+v %#v %s", tok, tok, tok, tok); strings.Contains(s, "jfrog-synthetic") {
		t.Fatal("token printed")
	}
	e.Artifactory.TokenAudience = "jfrt@*"
	tokens.Invalidate(e)
	if _, err := tokens.Token(context.Background(), e); err != nil || jfrog.body.Load().(map[string]string)["audience"] != "jfrt@*" {
		t.Fatalf("token audience not sent: %v", err)
	}
}

func TestArtifactoryTokenCacheAndExpiry(t *testing.T) {
	tokens, google, jfrog, e, now := artifactoryFixture(t)
	first, _ := tokens.Token(context.Background(), e)
	for i := 0; i < 3; i++ {
		if again, err := tokens.Token(context.Background(), e); err != nil || again.Value() != first.Value() {
			t.Fatalf("not reused: %v", err)
		}
	}
	if jfrog.exchanges.Load() != 1 || google.calls.Load() != 1 {
		t.Fatalf("exchanged %d times, minted %d ID tokens", jfrog.exchanges.Load(), google.calls.Load())
	}
	*now = now.Add(time.Hour - 90*time.Second) // 90 seconds left: still used
	if again, _ := tokens.Token(context.Background(), e); again.Value() != first.Value() {
		t.Fatal("dropped before the margin")
	}
	*now = now.Add(31 * time.Second) // under a minute left: renewed
	renewed, err := tokens.Token(context.Background(), e)
	if err != nil || renewed.Value() == first.Value() || jfrog.exchanges.Load() != 2 {
		t.Fatalf("not renewed: %v %d", err, jfrog.exchanges.Load())
	}
	tokens.Invalidate(e)
	if _, err := tokens.Token(context.Background(), e); err != nil || jfrog.exchanges.Load() != 3 {
		t.Fatalf("invalidate did not drop it: %v %d", err, jfrog.exchanges.Load())
	}
}

func TestArtifactoryTokenLifeIsBounded(t *testing.T) {
	tokens, _, jfrog, e, now := artifactoryFixture(t)
	jfrog.expiresIn.Store(86400)
	tok, err := tokens.Token(context.Background(), e)
	if err != nil || !tok.Expires.Equal(now.Add(time.Hour)) {
		t.Fatalf("a day-long token was kept: %v %v", err, tok)
	}
}

func TestArtifactoryTokenFailsClosed(t *testing.T) {
	for name, tc := range map[string]func(*fakeIDMinter, *jfrogFake){
		"JFrog answers 401":        func(_ *fakeIDMinter, j *jfrogFake) { j.status.Store(401) },
		"JFrog answers 403":        func(_ *fakeIDMinter, j *jfrogFake) { j.status.Store(403) },
		"JFrog answers 500":        func(_ *fakeIDMinter, j *jfrogFake) { j.status.Store(500) },
		"no access token":          func(_ *fakeIDMinter, j *jfrogFake) { j.omitToken.Store(true) },
		"no expiry":                func(_ *fakeIDMinter, j *jfrogFake) { j.expiresIn.Store(0) },
		"expiry under two minutes": func(_ *fakeIDMinter, j *jfrogFake) { j.expiresIn.Store(90) },
		"Google gives no ID token": func(g *fakeIDMinter, _ *jfrogFake) { g.fail.Store(true) },
		"JFrog unreachable":        func(_ *fakeIDMinter, j *jfrogFake) { j.srv.Close() },
	} {
		tokens, google, jfrog, e, _ := artifactoryFixture(t)
		tc(google, jfrog)
		tok, err := tokens.Token(context.Background(), e)
		if !errors.Is(err, ErrArtifactoryToken) || tok.Value() != "" {
			t.Errorf("%s: %v %v", name, err, tok)
		}
		if name == "Google gives no ID token" && jfrog.exchanges.Load() != 0 {
			t.Errorf("%s: exchanged without an ID token", name)
		}
		if strings.Contains(fmt.Sprint(err), "claims echoed") {
			t.Errorf("%s: JFrog's error text leaked: %v", name, err)
		}
	}
	tokens := &ArtifactoryTokens{}
	if _, err := tokens.Token(context.Background(), nil); !errors.Is(err, ErrArtifactoryToken) {
		t.Fatalf("no entry: %v", err)
	}
	e := artifactoryCatalog(t, artifactoryEntry).Entries()[0]
	if _, err := tokens.Token(context.Background(), &e); !errors.Is(err, ErrArtifactoryToken) {
		t.Fatalf("no minter: %v", err)
	}
}

func TestArtifactoryFailureIsCachedBriefly(t *testing.T) {
	tokens, _, jfrog, e, now := artifactoryFixture(t)
	jfrog.status.Store(500)
	for i := 0; i < 5; i++ {
		if _, err := tokens.Token(context.Background(), e); !errors.Is(err, ErrArtifactoryToken) {
			t.Fatalf("failure accepted: %v", err)
		}
	}
	if jfrog.exchanges.Load() != 1 {
		t.Fatalf("%d exchanges inside the window, want 1", jfrog.exchanges.Load())
	}
	jfrog.status.Store(200)
	*now = now.Add(artifactoryFailureTTL)
	if tok, err := tokens.Token(context.Background(), e); err != nil || tok.Value() == "" || jfrog.exchanges.Load() != 2 {
		t.Fatalf("no recovery: %v", err)
	}
}

func TestGCPMinterFollowsArtifactoryEntries(t *testing.T) {
	var builds atomic.Int32
	m := &GCPMinter{Build: func() *GCPTokens {
		builds.Add(1)
		return &GCPTokens{Root: staticRoot{&oauth2.Token{AccessToken: "root", Expiry: time.Now().Add(time.Hour)}}, Client: &http.Client{}}
	}}
	m.Follow(artifactoryCatalog(t, validEntryForPool()))
	if builds.Load() != 0 {
		t.Fatal("built for a catalog without google entries")
	}
	m.Follow(artifactoryCatalog(t, artifactoryEntry))
	if builds.Load() != 1 || m.cur.Load() == nil {
		t.Fatalf("an artifactory entry did not build the minter: %d", builds.Load())
	}
}

func validEntryForPool() string {
	return strings.Replace(validEntry, `"pool-a"`, `"claude"`, 1)
}

func TestDialAddressOverridesOnlyTheNamedConnection(t *testing.T) {
	ctx := WithDialAddress(context.Background(), "artifactory.example.com:443", "private.example.net:443")
	if DialAddress(ctx, "artifactory.example.com:443") != "private.example.net:443" || DialAddress(ctx, "other.example.com:443") != "other.example.com:443" ||
		DialAddress(context.Background(), "artifactory.example.com:443") != "artifactory.example.com:443" {
		t.Fatal("override applied to the wrong connection")
	}
}

// A redirect from the exchange endpoint is never followed, so the ID token goes nowhere else.
func TestArtifactoryExchangeDoesNotFollowRedirects(t *testing.T) {
	var elsewhere atomic.Int32
	other := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { elsewhere.Add(1) }))
	defer other.Close()
	for _, status := range []int{http.StatusTemporaryRedirect, http.StatusPermanentRedirect, http.StatusFound} {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, other.URL+"/access/api/v1/oidc/token", status)
		}))
		tokens := &ArtifactoryTokens{Google: &fakeIDMinter{}, Client: srv.Client(), BaseURL: srv.URL}
		e := artifactoryCatalog(t, artifactoryEntry).Entries()[0]
		if _, err := tokens.Token(context.Background(), &e); !errors.Is(err, ErrArtifactoryToken) {
			t.Errorf("%d: %v", status, err)
		}
		srv.Close()
	}
	if elsewhere.Load() != 0 {
		t.Fatalf("the redirect target received %d requests", elsewhere.Load())
	}
}

func TestArtifactoryInvalidateIfKeepsANewerToken(t *testing.T) {
	tokens, _, jfrog, e, now := artifactoryFixture(t)
	old, _ := tokens.Token(context.Background(), e)
	*now = now.Add(time.Hour - 30*time.Second)
	newer, _ := tokens.Token(context.Background(), e)
	tokens.InvalidateIf(e, old) // a late 401 for the old token
	if again, _ := tokens.Token(context.Background(), e); again.Value() != newer.Value() || jfrog.exchanges.Load() != 2 {
		t.Fatalf("a late 401 evicted the newer token: %d exchanges", jfrog.exchanges.Load())
	}
	*now = now.Add(artifactoryMinReexchange)
	tokens.InvalidateIf(e, newer)
	if _, _ = tokens.Token(context.Background(), e); jfrog.exchanges.Load() != 3 {
		t.Fatalf("the rejected token was kept: %d exchanges", jfrog.exchanges.Load())
	}
}

func TestArtifactoryInvalidateIfWaitsForTheMinimumInterval(t *testing.T) {
	tokens, _, jfrog, e, now := artifactoryFixture(t)
	tok, _ := tokens.Token(context.Background(), e)
	for i := 0; i < 5; i++ {
		tokens.InvalidateIf(e, tok)
		if _, err := tokens.Token(context.Background(), e); err != nil {
			t.Fatal(err)
		}
	}
	if jfrog.exchanges.Load() != 1 {
		t.Fatalf("%d exchanges inside the interval, want 1", jfrog.exchanges.Load())
	}
	*now = now.Add(artifactoryMinReexchange)
	tokens.InvalidateIf(e, tok)
	if _, err := tokens.Token(context.Background(), e); err != nil || jfrog.exchanges.Load() != 2 {
		t.Fatalf("after the interval: %v %d", err, jfrog.exchanges.Load())
	}
}

func TestArtifactoryExchangeFailureIsLoggedWithoutTokens(t *testing.T) {
	tokens, google, jfrog, e, _ := artifactoryFixture(t)
	var buf strings.Builder
	tokens.Logger = slog.New(slog.NewTextHandler(&buf, nil))
	jfrog.status.Store(403)
	_, _ = tokens.Token(context.Background(), e)
	google.fail.Store(true)
	tokens.Invalidate(e)
	_, _ = tokens.Token(context.Background(), e)
	out := buf.String()
	if !strings.Contains(out, "answered 403") || !strings.Contains(out, "Google ID token could not be minted") || !strings.Contains(out, "npm-read") ||
		strings.Contains(out, "jfrog-synthetic") || strings.Contains(out, "claims echoed") {
		t.Fatalf("log: %s", out)
	}
}

func TestArtifactoryEntriesOnOneHostShareAnAddress(t *testing.T) {
	second := strings.Replace(strings.Replace(artifactoryEntry, `"name":"npm-read"`, `"name":"pypi-read"`, 1), `npm/npm-virtual/`, `pypi/pypi-virtual/`, 1)
	withAddress := func(entry, addr string) string {
		return strings.Replace(entry, `"providerName":"gatehouse"`, `"providerName":"gatehouse","address":"`+addr+`"`, 1)
	}
	for name, tc := range map[string]struct {
		a, b string
		ok   bool
	}{
		"same address":       {withAddress(artifactoryEntry, "private.example.net"), withAddress(second, "private.example.net"), true},
		"no addresses":       {artifactoryEntry, second, true},
		"different address":  {withAddress(artifactoryEntry, "private.example.net"), withAddress(second, "other.example.net"), false},
		"one without":        {withAddress(artifactoryEntry, "private.example.net"), second, false},
		"same, default port": {withAddress(artifactoryEntry, "private.example.net"), withAddress(second, "private.example.net:443"), true},
	} {
		_, err := Parse([]byte(`{` + gcpPools + `,"entries":[` + tc.a + `,` + tc.b + `]}`))
		if (err == nil) != tc.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A failed exchange is shared with the callers waiting on it, so they do not each run their own.
func TestArtifactoryFailureIsSharedByConcurrentCallers(t *testing.T) {
	tokens, _, jfrog, e, _ := artifactoryFixture(t)
	jfrog.status.Store(http.StatusInternalServerError)
	jfrog.delay.Store(int64(300 * time.Millisecond))
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := tokens.Token(context.Background(), e); !errors.Is(err, ErrArtifactoryToken) {
				t.Errorf("err = %v", err)
			}
		}()
	}
	wg.Wait()
	if n := jfrog.exchanges.Load(); n != 1 {
		t.Fatalf("%d exchanges for 8 concurrent callers", n)
	}
}

func TestArtifactoryPruneDropsRemovedEntries(t *testing.T) {
	tokens, _, jfrog, e, _ := artifactoryFixture(t)
	jfrog.status.Store(500)
	_, _ = tokens.Token(context.Background(), e)
	jfrog.status.Store(200)
	other := *e
	other.Name = "other"
	other.Artifactory = &ArtifactoryBinding{ServiceAccount: e.Artifactory.ServiceAccount, Audience: e.Artifactory.Audience, ProviderName: e.Artifactory.ProviderName}
	tokens.mu.Lock()
	if tokens.cache == nil {
		tokens.cache = map[string]ArtifactoryToken{}
	}
	tokens.cache[artifactoryCacheKey(&other)] = ArtifactoryToken{value: "x", Expires: time.Now().Add(time.Hour)}
	tokens.mu.Unlock()
	tokens.Prune(artifactoryCatalog(t, artifactoryEntry))
	tokens.mu.Lock()
	if _, ok := tokens.cache[artifactoryCacheKey(&other)]; ok {
		t.Fatal("a removed entry's token was kept")
	}
	if len(tokens.failed) != 1 {
		t.Fatalf("a current entry's failure mark was dropped: %d", len(tokens.failed))
	}
	tokens.mu.Unlock()
	tokens.Prune(Catalog{})
	tokens.mu.Lock()
	defer tokens.mu.Unlock()
	if len(tokens.failed) != 0 || len(tokens.cache) != 0 {
		t.Fatal("an empty catalog left entries behind")
	}
}

func TestArtifactoryAllowsPathUnderABroadPrefix(t *testing.T) {
	e := &Entry{PathPrefixes: []string{"/artifactory/"}}
	for path, want := range map[string]bool{
		"/artifactory/api/security/@v/list":                           false,
		"/artifactory/api/x/@latest":                                  false,
		"/artifactory/auth/@latest":                                   false,
		"/artifactory/auth/@v/list":                                   false,
		"/artifactory/-/x/@v/list":                                    false,
		"/artifactory/_x/@v/v1.0.0.info":                              false,
		"/artifactory/.hidden/@v/v1.0.0.zip":                          false,
		"/artifactory/api/npm/npm-virtual/-/npm/v1/tokens":            false,
		"/artifactory/go-virtual/github.com/foo/bar/@v/v1.2.3.info":   true,
		"/artifactory/go-virtual/github.com/foo/bar/@v/list":          true,
		"/artifactory/go-virtual/github.com/foo/bar/@latest":          true,
		"/artifactory/go-virtual/github.com/!azure/sdk/@v/v1.0.0.mod": true,
		"/artifactory/go-virtual/example.com/m/@v/v1.0.0.zip":         true,
		"/artifactory/go-virtual/example.com/m/@v/v1.0.0.exe":         false,
		"/artifactory/maven/org/acme/lib/1.0/lib-1.0.jar":             true,
		"/artifactory/maven/org/acme/lib/maven-metadata.xml":          true,
	} {
		if got := e.ArtifactoryAllowsPath(path); got != want {
			t.Errorf("%s: allowed=%v, want %v", path, got, want)
		}
	}
}

func TestArtifactoryAllowsGoChecksumDatabaseReads(t *testing.T) {
	e := &Entry{PathPrefixes: []string{"/artifactory/golang-sumdb-remote/"}}
	for path, want := range map[string]bool{
		"/artifactory/golang-sumdb-remote/latest":                                        true,
		"/artifactory/golang-sumdb-remote/latest/extra":                                  false,
		"/artifactory/golang-sumdb-remote/lookup/github.com/!azure/sdk@v1.2.3":           true,
		"/artifactory/golang-sumdb-remote/lookup/example.com/m@v0.0.0-2020+incompatible": true,
		"/artifactory/golang-sumdb-remote/lookup/example.com@v1.0.0":                     true,
		"/artifactory/golang-sumdb-remote/lookup/":                                       false,
		"/artifactory/golang-sumdb-remote/lookup":                                        false,
		"/artifactory/golang-sumdb-remote/lookup/example.com/m":                          false,
		"/artifactory/golang-sumdb-remote/lookup/example.com/m@":                         false,
		"/artifactory/golang-sumdb-remote/lookup/example.com/m@1.0.0":                    false,
		"/artifactory/golang-sumdb-remote/lookup/../x@v1.0.0":                            false,
		"/artifactory/golang-sumdb-remote/lookup/../x":                                   false,
		"/artifactory/golang-sumdb-remote/lookup/.hidden/m@v1.0.0":                       false,
		"/artifactory/golang-sumdb-remote/lookup/auth/m@v1.0.0":                          false,
		"/artifactory/golang-sumdb-remote/lookup/example.com/m@v1@v2":                    false,
		"/artifactory/golang-sumdb-remote/lookup/example.com/m%40v1.0.0":                 false,
		"/artifactory/golang-sumdb-remote/tile/8/0/000":                                  true,
		"/artifactory/golang-sumdb-remote/tile/8/0/x001/234":                             true,
		"/artifactory/golang-sumdb-remote/tile/8/1/x001/x234/567":                        true,
		"/artifactory/golang-sumdb-remote/tile/8/data/x001/234":                          true,
		"/artifactory/golang-sumdb-remote/tile/8/data/012.p/3":                           true,
		"/artifactory/golang-sumdb-remote/tile/8/2/012.p/255":                            true,
		"/artifactory/golang-sumdb-remote/tile/8/2/012.p/256":                            false,
		"/artifactory/golang-sumdb-remote/tile/8/2/012.p/0":                              false,
		"/artifactory/golang-sumdb-remote/tile/8/0/x":                                    false,
		"/artifactory/golang-sumdb-remote/tile/8/0/x000/001":                             false,
		"/artifactory/golang-sumdb-remote/tile/8/0/12":                                   false,
		"/artifactory/golang-sumdb-remote/tile/8/0/001/002":                              false,
		"/artifactory/golang-sumdb-remote/tile/8/x/001":                                  false,
		"/artifactory/golang-sumdb-remote/tile/0/0/001":                                  false,
		"/artifactory/golang-sumdb-remote/tile/8/0/":                                     false,
		"/artifactory/golang-sumdb-remote/tile/8/0/../001":                               false,
		"/artifactory/golang-sumdb-remote/tile/8/0/001/":                                 false,
		"/artifactory/golang-sumdb-remote/tile/8/0/001.p/":                               false,
		"/artifactory/golang-sumdb-remote/api/latest":                                    false,
		"/artifactory/golang-sumdb-remote/auth/latest":                                   false,
	} {
		if got := e.ArtifactoryAllowsPath(path); got != want {
			t.Errorf("%s: allowed=%v, want %v", path, got, want)
		}
	}
	broad := &Entry{PathPrefixes: []string{"/artifactory/"}}
	if !broad.ArtifactoryAllowsPath("/artifactory/golang-sumdb-remote/latest") || broad.ArtifactoryAllowsPath("/artifactory/latest") {
		t.Error("under a broad prefix the checksum routes follow the repository key")
	}
}

func TestArtifactoryNpmMetadataOnlyUnderTheNpmAPI(t *testing.T) {
	for prefix, want := range map[string]bool{
		"/artifactory/api/npm/npm-virtual/": true,
		"/artifactory/pypi-virtual/":        false,
		"/artifactory/api/pypi/pypi-virt/":  false,
		"/artifactory/api/go/go-virtual/":   false,
		"/artifactory/api/maven/mvn/":       false,
	} {
		e := &Entry{PathPrefixes: []string{prefix}}
		if got := e.ArtifactoryAllowsPath(prefix + "left-pad"); got != want {
			t.Errorf("%s: metadata allowed=%v, want %v", prefix, got, want)
		}
		if got := e.ArtifactoryAllowsPath(prefix + "@scope/pkg"); got != want {
			t.Errorf("%s: scoped metadata allowed=%v, want %v", prefix, got, want)
		}
	}
}

// packageRoutesEntry holds one prefix per package manager: npm, Go proxy, Go checksum database and PyPI.
func packageRoutesEntry() *Entry {
	return &Entry{PathPrefixes: []string{
		"/artifactory/api/npm/npm-virtual/",
		"/artifactory/api/go/go-virtual/",
		"/artifactory/golang-sumdb-remote/",
		"/artifactory/api/pypi/pypi-virtual/",
	}}
}

func TestArtifactoryPathRuleAllowsPackageManagerShapes(t *testing.T) {
	e := packageRoutesEntry()
	for _, path := range []string{
		"/artifactory/api/npm/npm-virtual/@opentelemetry/api",
		"/artifactory/api/npm/npm-virtual/@opentelemetry/api/-/api-1.9.0.tgz",
		"/artifactory/api/npm/npm-virtual/@acme/gadget-kit/-/@acme/gadget-kit-3.1.0-next.8.2.tgz",
		"/artifactory/api/npm/npm-virtual/download/@acme/gadget-kit/2.0.0-next.19956.12/5a96568509e8e616d021401733257ded38d3816a",
		"/artifactory/api/go/go-virtual/google.golang.org/api/@v/list",
		"/artifactory/api/go/go-virtual/k8s.io/api/@v/v0.31.0.mod",
		"/artifactory/api/go/go-virtual/cloud.google.com/go/auth/@v/v0.9.0.zip",
		"/artifactory/api/go/go-virtual/github.com/hashicorp/vault/api/@v/list",
		"/artifactory/golang-sumdb-remote/lookup/google.golang.org/api@v0.200.0",
		"/artifactory/golang-sumdb-remote/lookup/cloud.google.com/go/auth@v0.9.0",
		"/artifactory/api/pypi/pypi-virtual/packages/packages/d9/5a/e7c3/six-1.16.0-py2.py3-none-any.whl.metadata",
		"/artifactory/api/pypi/pypi-virtual/simple/api/",
		"/artifactory/api/pypi/pypi-virtual/simple/auth/",
	} {
		if !e.ArtifactoryAllowsPath(path) {
			t.Errorf("%s: refused, want allowed", path)
		}
	}
}

func TestArtifactoryPathRuleAllowsNpmPathShapes(t *testing.T) {
	const prefix = "/artifactory/api/npm/npm-virtual/"
	raw, err := os.ReadFile("testdata/npm-path-shapes.txt")
	if err != nil {
		t.Fatal(err)
	}
	e := &Entry{PathPrefixes: []string{prefix}}
	checked := 0
	for _, line := range strings.Split(string(raw), "\n") {
		if line == "" {
			continue
		}
		checked++
		if !strings.HasPrefix(line, prefix) || !e.ArtifactoryAllowsPath(line) {
			t.Errorf("%s: refused, want allowed", line)
		}
	}
	if checked == 0 {
		t.Fatal("the shape fixture has no paths")
	}
}

func TestArtifactoryPathRuleRefusesTokenRoutesAndMalformedShapes(t *testing.T) {
	e := packageRoutesEntry()
	for _, path := range []string{
		"/artifactory/api/npm/npm-virtual/auth",
		"/artifactory/api/npm/npm-virtual/auth/@acme",
		"/artifactory/api/npm/npm-virtual/api",
		"/artifactory/api/npm/npm-virtual/-/v1/login",
		"/artifactory/api/npm/npm-virtual/-/npm/v1/security/advisories/bulk",
		"/artifactory/api/npm/npm-virtual/.npmrc",
		"/artifactory/api/npm/npm-virtual/lodash/-rev/1",
		"/artifactory/api/npm/npm-virtual/@acme/gadget-kit/-/@other/x-1.0.0.tgz",
		"/artifactory/api/npm/npm-virtual/@acme/gadget-kit/-/@acme/other-1.0.0.tgz",
		"/artifactory/api/npm/npm-virtual/download/@acme/gadget-kit/1.0.0/5a96568509e8e616d021401733257ded38d3816a/x",
		"/artifactory/api/npm/npm-virtual/download/@acme/gadget-kit/1.0.0/notahash",
		"/artifactory/api/npm/npm-virtual/download/@acme/-x/1.0.0/5a96568509e8e616d021401733257ded38d3816a",
		"/artifactory/api/npm/npm-virtual/download/@acme/gadget-kit/.1/5a96568509e8e616d021401733257ded38d3816a",
		"/artifactory/api/npm/npm-virtual/download/gadget-kit/1.0.0/5a96568509e8e616d021401733257ded38d3816a",
		"/artifactory/api/npm/npm-virtual/download/@acme/gadget-kit/1.0.0/5A96568509E8E616D021401733257DED38D3816A",
		"/artifactory/api/go/go-virtual/download/@acme/gadget-kit/1.0.0/5a96568509e8e616d021401733257ded38d3816a",
		"/artifactory/api/pypi/pypi-virtual/download/@acme/gadget-kit/1.0.0/5a96568509e8e616d021401733257ded38d3816a",
		"/artifactory/golang-sumdb-remote/download/@acme/gadget-kit/1.0.0/5a96568509e8e616d021401733257ded38d3816a",
		"/artifactory/api/go/go-virtual/api/@v/list",
		"/artifactory/api/go/go-virtual/google.golang.org/api/.git/@v/list",
		"/artifactory/api/go/go-virtual/sumdb/sum.golang.org/supported",
		"/artifactory/api/npm/npm-virtual/lodash/-/lodash-4.17.21.tgz.metadata",
		"/artifactory/api/go/go-virtual/x.io/m/@v/v1.0.0.whl.metadata",
		"/artifactory/api/pypi/pypi-virtual/simple/.hidden/",
		"/artifactory/api/pypi/pypi-virtual/simple/auth/extra/",
		"/artifactory/api/pypi/pypi-virtual/api/",
	} {
		if e.ArtifactoryAllowsPath(path) {
			t.Errorf("%s: allowed, want refused", path)
		}
	}
}

func TestArtifactoryPathRuleKeepsHeadSegmentsStrictAtEveryEntryPrefix(t *testing.T) {
	e := packageRoutesEntry()
	for path, want := range map[string]bool{
		"/artifactory/api/npm/npm-virtual/api/-/api-1.0.0.tgz":                                false,
		"/artifactory/api/npm/npm-virtual/auth/-/auth-1.0.0.tgz":                              false,
		"/artifactory/api/npm/npm-virtual/@acme/api/-/api-1.0.0.tgz":                          true,
		"/artifactory/api/npm/npm-virtual/@acme/auth/-/@acme/auth-1.0.0.tgz":                  true,
		"/artifactory/api/npm/npm-virtual/@acme/-x/-/@acme/-x-1.0.0.tgz":                      false,
		"/artifactory/api/npm/npm-virtual/@acme/api/-/@acme/api-1.0.0.tgz/extra":              false,
		"/artifactory/api/npm/npm-virtual/@acme/api/-/@acme/api-1.0.0.tgz/":                   false,
		"/artifactory/api/npm/npm-virtual/@/api/-/@/api-1.0.0.tgz":                            false,
		"/artifactory/api/npm/npm-virtual/@acme/api/-/@acme/api-1.0.0.zip":                    false,
		"/artifactory/api/go/go-virtual/auth/@v/list":                                         false,
		"/artifactory/api/go/go-virtual/example.com/auth/@v/v1.0.0.info":                      true,
		"/artifactory/api/go/go-virtual/example.com/-x/@v/v1.0.0.info":                        false,
		"/artifactory/api/go/go-virtual/example.com/_x/@v/v1.0.0.info":                        false,
		"/artifactory/api/go/go-virtual/example.com/api/@latest":                              true,
		"/artifactory/golang-sumdb-remote/lookup/api/m@v1.0.0":                                false,
		"/artifactory/golang-sumdb-remote/lookup/api@v1.0.0":                                  false,
		"/artifactory/golang-sumdb-remote/lookup/example.com/auth@v1.0.0":                     true,
		"/artifactory/golang-sumdb-remote/lookup/example.com/api/auth@v1.0.0":                 true,
		"/artifactory/golang-sumdb-remote/lookup/example.com/.hidden@v1.0.0":                  false,
		"/artifactory/golang-sumdb-remote/lookup/example.com/-x/m@v1.0.0":                     false,
		"/artifactory/golang-sumdb-remote/lookup/example.com/_x@v1.0.0":                       false,
		"/artifactory/golang-sumdb-remote/lookup/example.com/api%40v1.0.0":                    false,
		"/artifactory/golang-sumdb-remote/supported":                                          false,
		"/artifactory/api/pypi/pypi-virtual/simple/six/":                                      true,
		"/artifactory/api/pypi/pypi-virtual/simple/auth/":                                     true,
		"/artifactory/api/pypi/pypi-virtual/api/six-1.16.0-py2.py3-none-any.whl.metadata":     false,
		"/artifactory/api/pypi/pypi-virtual/auth/six-1.16.0-py2.py3-none-any.whl.metadata":    false,
		"/artifactory/api/pypi/pypi-virtual/packages/api/six-1.0-py3-none-any.whl.metadata":   true,
		"/artifactory/api/pypi/pypi-virtual/packages/.x/six-1.0-py3-none-any.whl.metadata":    false,
		"/artifactory/api/pypi/pypi-virtual/packages/x/.whl.metadata":                         false,
		"/artifactory/api/pypi/pypi-virtual/packages/x/six-1.0-py3-none-any.whl.metadata/":    false,
		"/artifactory/api/pypi/pypi-virtual/packages/x/six-1.0-py3-none-any.whl.metadata.sig": false,
		"/artifactory/api/pypi/pypi-virtual/packages/x/six-1.0.tar.gz.metadata":               false,
	} {
		if got := e.ArtifactoryAllowsPath(path); got != want {
			t.Errorf("%s: allowed=%v, want %v", path, got, want)
		}
	}
}

func TestArtifactoryPathRuleAllowsArchivesWithAPIAndAuthBelowTheHead(t *testing.T) {
	e := packageRoutesEntry()
	for path, want := range map[string]bool{
		"/artifactory/api/npm/npm-virtual/lodash/auth/x.tgz":                        true,
		"/artifactory/api/npm/npm-virtual/lodash/api/x.tgz":                         true,
		"/artifactory/api/npm/npm-virtual/lodash/api/auth/x.tgz":                    true,
		"/artifactory/api/go/go-virtual/example.com/api/@v/v1.0.0.zip":              true,
		"/artifactory/api/pypi/pypi-virtual/packages/auth/six-1.0-py3-none-any.whl": true,
		"/artifactory/api/npm/npm-virtual/auth/x.tgz":                               false,
		"/artifactory/api/npm/npm-virtual/api/x.tgz":                                false,
		"/artifactory/api/go/go-virtual/api/@v/v1.0.0.zip":                          false,
		"/artifactory/api/pypi/pypi-virtual/auth/six-1.0-py3-none-any.whl":          false,
		"/artifactory/api/npm/npm-virtual/lodash/auth/.x.tgz":                       false,
		"/artifactory/api/npm/npm-virtual/lodash/auth/-/v1/login":                   false,
		"/artifactory/api/npm/npm-virtual/lodash/auth/x.tgz/":                       false,
		"/artifactory/api/npm/npm-virtual/lodash/auth/x.json":                       false,
		"/artifactory/api/npm/npm-virtual/lodash/auth":                              false,
	} {
		if got := e.ArtifactoryAllowsPath(path); got != want {
			t.Errorf("%s: allowed=%v, want %v", path, got, want)
		}
	}
}

func TestArtifactoryPathRuleRefusesHiddenTarballFileNames(t *testing.T) {
	e := packageRoutesEntry()
	for _, path := range []string{
		"/artifactory/api/npm/npm-virtual/lodash/-/.x.tgz",
		"/artifactory/api/npm/npm-virtual/lodash/-/_x.tgz",
		"/artifactory/api/npm/npm-virtual/lodash/-/-x.tgz",
		"/artifactory/api/npm/npm-virtual/@acme/gadget-kit/-/.x.tgz",
		"/artifactory/api/npm/npm-virtual/@acme/gadget-kit/-/_x.tgz",
		"/artifactory/api/npm/npm-virtual/@acme/gadget-kit/-/@acme/.x-1.0.0.tgz",
		"/artifactory/api/npm/npm-virtual/@acme/gadget-kit/-/@acme/-x-1.0.0.tgz",
		"/artifactory/api/npm/npm-virtual/-/_x.tgz",
	} {
		if e.ArtifactoryAllowsPath(path) {
			t.Errorf("%s: allowed, want refused", path)
		}
	}
}

func TestArtifactoryPathRuleWheelMetadataOnlyUnderPyPIPrefixes(t *testing.T) {
	const wheel = "six-1.16.0-py2.py3-none-any.whl.metadata"
	for prefix, want := range map[string]bool{
		"/artifactory/api/pypi/pypi-virtual/":   true,
		"/artifactory/pypi-virtual/":            false,
		"/artifactory/api/npm/npm-virtual/":     false,
		"/artifactory/api/go/go-virtual/":       false,
		"/artifactory/api/maven/maven-virtual/": false,
	} {
		e := &Entry{PathPrefixes: []string{prefix}}
		if got := e.ArtifactoryAllowsPath(prefix + "packages/x/" + wheel); got != want {
			t.Errorf("%s: wheel metadata allowed=%v, want %v", prefix, got, want)
		}
	}
}

func TestArtifactoryPathRuleUnderABroadPrefixKeepsTheRepositoryKeyAndFirstSegmentStrict(t *testing.T) {
	e := &Entry{PathPrefixes: []string{"/artifactory/"}}
	for path, want := range map[string]bool{
		"/artifactory/@acme/api/-/@acme/api-1.0.0.tgz":                    false,
		"/artifactory/@acme/pkg/-/@acme/pkg-1.0.0.tgz":                    true,
		"/artifactory/go-virtual/api/@v/list":                             false,
		"/artifactory/go-virtual/auth/@latest":                            false,
		"/artifactory/go-virtual/example.com/api/@v/v1.0.0.mod":           true,
		"/artifactory/golang-sumdb-remote/lookup/api@v1.0.0":              false,
		"/artifactory/golang-sumdb-remote/lookup/example.com/api@v1.0.0":  true,
		"/artifactory/golang-sumdb-remote/lookup/example.com/auth@v1.0.0": true,
	} {
		if got := e.ArtifactoryAllowsPath(path); got != want {
			t.Errorf("%s: allowed=%v, want %v", path, got, want)
		}
	}
}

func TestArtifactoryRepoPrefix(t *testing.T) {
	c := artifactoryCatalog(t, artifactoryEntry)
	const h = "artifactory.example.com"
	for name, tc := range map[string]struct{ host, path, want string }{
		"api form":           {h, "/artifactory/api/npm/trm-npm/left-pad/-/left-pad-1.0.0.tgz", "/artifactory/api/npm/trm-npm/"},
		"api form, repo end": {h, "/artifactory/api/pypi/trm-pypi", "/artifactory/api/pypi/trm-pypi/"},
		"short form":         {h, "/artifactory/trm-local/a/b", "/artifactory/trm-local/"},
		"a query stays out":  {h, "/artifactory/trm-local?token=SECRET", ""},
		"empty repo":         {h, "/artifactory/api/npm/", ""},
		"hidden repo":        {h, "/artifactory/.hidden/x", ""},
		"dash repo":          {h, "/artifactory/-x/x", ""},
		"token-like key":     {h, "/artifactory/" + strings.Repeat("a1", 32) + "/x", ""},
		"long named key":     {h, "/artifactory/" + strings.Repeat("a", 40) + "-npm/x", "/artifactory/" + strings.Repeat("a", 40) + "-npm/"},
		"unknown type":       {h, "/artifactory/api/system/ping", ""},
		"api alone":          {h, "/artifactory/api/npm", ""},
		"api as repo":        {h, "/artifactory/api/", ""},
		"ui route":           {h, "/artifactory/ui/x", ""},
		"overlong repo":      {h, "/artifactory/" + strings.Repeat("a", 65) + "/x", ""},
		"odd charset":        {h, "/artifactory/re:po/x", ""},
		"dot dot":            {h, "/artifactory/../x", ""},
		"not artifactory":    {h, "/access/api/v1/tokens", ""},
		"another host":       {"other.example.com", "/artifactory/trm-local/x", ""},
	} {
		if got := c.ArtifactoryRepoPrefix(tc.host, 443, tc.path); got != tc.want {
			t.Errorf("%s: got %q want %q", name, got, tc.want)
		}
	}
}

func TestArtifactoryNpmVersionMetadata(t *testing.T) {
	e := packageRoutesEntry()
	const npm = "/artifactory/api/npm/npm-virtual/"
	for path, want := range map[string]bool{
		npm + "npm/10.8.2":                             true,
		npm + "npm/latest":                             true,
		npm + "typescript/5.0.0-beta.1":                true,
		npm + "left-pad/1.3.0+build.7":                 true,
		npm + "react/next":                             true,
		npm + "@types/node/22.10.2":                    true,
		npm + "@acme/gadget-kit/3.1.0-next.8.2":        true,
		npm + "@acme/gadget-kit/v10-lts":               true,
		npm + "@acme/api/latest":                       true,
		npm + "npm/10.8.2/":                            false,
		npm + "npm/10.8.2/extra":                       false,
		npm + "npm/01.8.2":                             false,
		npm + "npm/1.2":                                false,
		npm + "npm/readme.txt":                         false,
		npm + "npm/-rev":                               false,
		npm + "npm/auth":                               false,
		npm + "npm/api":                                false,
		npm + "npm/.hidden":                            false,
		npm + "npm/" + strings.Repeat("a", 65):         false,
		npm + "auth/1.0.0":                             false,
		npm + "api/latest":                             false,
		npm + "-/1.0.0":                                false,
		npm + "-/whoami":                               false,
		npm + "-/v1/search":                            false,
		npm + "-/user/org.couchdb.user:alice":          false,
		npm + "-/npm/v1/tokens":                        false,
		npm + "-/v1/login":                             false,
		npm + "-/package/npm/dist-tags":                false,
		npm + "-/package/npm/dist-tags/latest":         false,
		npm + "@acme/gadget-kit/1.0.0/extra":           false,
		npm + "@acme/-x/1.0.0":                         false,
		npm + "@-x/kit/1.0.0":                          false,
		npm + "@acme/gadget-kit/kit/1.0.0":             false,
		npm + "lodash/4.17.21/-/lodash-4.17.21.tgz":    false,
		"/artifactory/api/go/go-virtual/npm/10.8.2":    false,
		"/artifactory/api/pypi/pypi-virtual/npm/1.0.0": false,
		"/artifactory/golang-sumdb-remote/npm/latest":  false,
	} {
		if got := e.ArtifactoryAllowsPath(path); got != want {
			t.Errorf("%s: allowed=%v, want %v", path, got, want)
		}
	}
}
