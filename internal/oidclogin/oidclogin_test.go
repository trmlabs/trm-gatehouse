package oidclogin

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/trmlabs/trm-gatehouse/internal/oidclogin/oidctest"
)

func newTestProvider(t *testing.T, idp *oidctest.IdP, mutate func(*Config)) *Provider {
	t.Helper()
	cfg := Config{Issuer: idp.Issuer(), ClientID: oidctest.ClientID, ClientSecret: "client-secret-placeholder",
		RedirectURL: "https://broker.example.internal/v1/auth/oidc/callback", OwnerGroups: []string{"g-owners"},
		MemberGroups: []string{"g-members"}, NoAccessGroups: []string{"g-readers"}, Client: idp.Client()}
	if mutate != nil {
		mutate(&cfg)
	}
	p, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func reasonOf(t *testing.T, err error) *Error {
	t.Helper()
	var e *Error
	if !errors.As(err, &e) {
		t.Fatalf("not a sign-in error: %v", err)
	}
	return e
}

func TestSignInRoundTrip(t *testing.T) {
	idp := oidctest.New(t)
	p := newTestProvider(t, idp, nil)
	authURL, flow, err := p.Begin(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(authURL)
	q := u.Query()
	if !strings.HasPrefix(authURL, idp.Issuer()+"/authorize?") || q.Get("client_id") != oidctest.ClientID || q.Get("state") != flow.State ||
		q.Get("nonce") != flow.Nonce || q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" ||
		q.Get("scope") != "openid email profile" || q.Get("response_type") != "code" {
		t.Fatalf("authorization URL: %s", authURL)
	}
	if flow.Verifier == "" || flow.State == flow.Nonce {
		t.Fatalf("flow: %+v", flow)
	}
	code := idp.Authorize(q, "alice@example.com", []string{"g-members"})
	id, err := p.Finish(context.Background(), code, flow)
	if err != nil || id.Email != "alice@example.com" || id.Role != RoleMember || id.Subject == "" {
		t.Fatalf("%+v %v", id, err)
	}
	if got := idp.LastTokenForm(); got.Get("code_verifier") != flow.Verifier || got.Get("client_secret") != "client-secret-placeholder" {
		t.Fatalf("token request: %v", got)
	}
}

func TestRoleMapping(t *testing.T) {
	p := newTestProvider(t, oidctest.New(t), nil)
	for groups, want := range map[string]string{
		"g-owners,g-members": RoleOwner, "g-members,g-readers": RoleMember, "g-readers": RoleNoAccess, "g-other": "", "": "",
	} {
		if got := p.Role(strings.Split(groups, ",")); got != want {
			t.Errorf("%q: %q, want %q", groups, got, want)
		}
	}
}

func TestFinishRefusals(t *testing.T) {
	idp := oidctest.New(t)
	p := newTestProvider(t, idp, nil)
	begin := func() (url.Values, Flow) {
		authURL, flow, err := p.Begin(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		u, _ := url.Parse(authURL)
		return u.Query(), flow
	}

	q, flow := begin()
	code := idp.Authorize(q, "bob@example.com", []string{"g-other"})
	if e := reasonOf(t, func() error { _, err := p.Finish(context.Background(), code, flow); return err }()); e.Reason != "no_role" {
		t.Fatalf("no role: %v", e)
	}

	q, flow = begin()
	code = idp.Authorize(q, "bob@example.com", []string{"g-owners"})
	other := flow
	other.Nonce = "another-nonce"
	if e := reasonOf(t, func() error { _, err := p.Finish(context.Background(), code, other); return err }()); e.Reason != "oidc_nonce" {
		t.Fatalf("nonce: %v", e)
	}

	q, flow = begin()
	code = idp.Authorize(q, "bob@example.com", []string{"g-owners"})
	other = flow
	other.Verifier = "wrong-verifier"
	if e := reasonOf(t, func() error { _, err := p.Finish(context.Background(), code, other); return err }()); e.Reason != "code_refused" || e.Unavailable {
		t.Fatalf("pkce: %v", e)
	}
	if _, err := p.Finish(context.Background(), code, flow); reasonOf(t, err).Reason != "code_refused" {
		t.Fatalf("a code works once: %v", err)
	}

	if e := reasonOf(t, func() error { _, err := p.Finish(context.Background(), "", flow); return err }()); e.Reason != "flow_invalid" {
		t.Fatalf("empty code: %v", e)
	}

	q, flow = begin()
	idp.SetIssuerInToken("https://evil.example.com")
	code = idp.Authorize(q, "bob@example.com", []string{"g-owners"})
	if e := reasonOf(t, func() error { _, err := p.Finish(context.Background(), code, flow); return err }()); e.Reason != "oidc_issuer" {
		t.Fatalf("issuer: %v", e)
	}
}

func TestDiscoveryChecks(t *testing.T) {
	idp := oidctest.New(t)
	idp.SetDiscoveryIssuer("https://someone-else.example.com")
	p := newTestProvider(t, idp, nil)
	if _, _, err := p.Begin(context.Background()); reasonOf(t, err).Reason != "discovery_issuer_mismatch" {
		t.Fatalf("issuer mismatch: %v", err)
	}

	down := oidctest.New(t)
	down.SetDiscoveryDown(true)
	now := time.Now()
	p = newTestProvider(t, down, func(c *Config) { c.Now = func() time.Time { return now } })
	if _, _, err := p.Begin(context.Background()); !reasonOf(t, err).Unavailable {
		t.Fatalf("down: %v", err)
	}
	down.SetDiscoveryDown(false)
	if _, _, err := p.Begin(context.Background()); reasonOf(t, err).Reason != "discovery_unavailable" {
		t.Fatalf("backoff: %v", err)
	}
	now = now.Add(discoveryBackoff)
	if _, _, err := p.Begin(context.Background()); err != nil {
		t.Fatalf("after backoff: %v", err)
	}
	fetches := down.DiscoveryFetches()
	if _, _, err := p.Begin(context.Background()); err != nil || down.DiscoveryFetches() != fetches {
		t.Fatalf("cached: %v %d", err, down.DiscoveryFetches())
	}
}

func TestNewRefusesBadConfiguration(t *testing.T) {
	base := Config{Issuer: "https://login.example.com/tenant/v2.0", ClientID: "client", RedirectURL: "https://broker.example.internal/cb", OwnerGroups: []string{"g"}}
	for name, mutate := range map[string]func(*Config){
		"http issuer":       func(c *Config) { c.Issuer = "http://login.example.com" },
		"no client":         func(c *Config) { c.ClientID = "" },
		"client with space": func(c *Config) { c.ClientID = "a b" },
		"http redirect":     func(c *Config) { c.RedirectURL = "http://broker.example.internal/cb" },
		"no groups":         func(c *Config) { c.OwnerGroups = nil },
		"no openid scope":   func(c *Config) { c.Scopes = []string{"email"} },
	} {
		c := base
		mutate(&c)
		if _, err := New(c); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	c := base
	c.RedirectURL = "http://127.0.0.1:14321/v1/auth/oidc/callback"
	if _, err := New(c); err != nil {
		t.Fatalf("loopback redirect: %v", err)
	}
}

func TestProviderFollowsNoRedirect(t *testing.T) {
	var hits atomic.Int32
	idp := oidctest.New(t)
	idp.Handle("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		http.Redirect(w, r, "/elsewhere", http.StatusFound)
	})
	p := newTestProvider(t, idp, nil)
	if _, _, err := p.Begin(context.Background()); err == nil || hits.Load() != 1 {
		t.Fatalf("redirect followed: %v %d", err, hits.Load())
	}
}

func TestTokenEndpointOutageIsUnavailable(t *testing.T) {
	idp := oidctest.New(t)
	p := newTestProvider(t, idp, nil)
	_, flow, err := p.Begin(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	idp.Handle("/token", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusBadGateway) })
	e := reasonOf(t, func() error { _, err := p.Finish(context.Background(), "code", flow); return err }())
	if e.Reason != "token_endpoint_unavailable" || !e.Unavailable {
		t.Fatalf("outage: %v", e)
	}
	idp.Handle("/token", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"a","token_type":"Bearer"}`))
	})
	if e := reasonOf(t, func() error { _, err := p.Finish(context.Background(), "code", flow); return err }()); e.Reason != "id_token_missing" {
		t.Fatalf("no id_token: %v", e)
	}
}

func TestDiscoveryOutlivesACanceledVisitor(t *testing.T) {
	idp := oidctest.New(t)
	p := newTestProvider(t, idp, nil)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := p.Begin(ctx); err != nil {
		t.Fatalf("canceled first visitor: %v", err)
	}
	if _, _, err := p.Begin(context.Background()); err != nil || idp.DiscoveryFetches() != 1 {
		t.Fatalf("next visitor: %v, %d fetches", err, idp.DiscoveryFetches())
	}
}
