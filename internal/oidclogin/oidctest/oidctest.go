// Package oidctest is an in-process OIDC provider for tests: discovery, a token endpoint that checks PKCE, and RS256 ID tokens.
package oidctest

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"sync"
	"testing"
	"time"
)

// ClientID is the client the provider issues tokens to.
const ClientID = "00000000-0000-0000-0000-00000000c11e"

type grant struct {
	nonce, challenge, redirect, email string
	groups                            []string
}

// IdP is a running provider; its URL is the issuer.
type IdP struct {
	t   *testing.T
	srv *httptest.Server
	key *rsa.PrivateKey

	mu              sync.Mutex
	codes           map[string]grant
	lastForm        url.Values
	tokenIssuer     string
	discoveryIssuer string
	discoveryDown   bool
	discoveryHits   int
	groupsClaim     string
	overrides       map[string]http.HandlerFunc
	seq             int
}

// New starts a provider that stops with the test.
func New(t *testing.T) *IdP {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	i := &IdP{t: t, key: key, codes: map[string]grant{}, overrides: map[string]http.HandlerFunc{}}
	i.srv = httptest.NewTLSServer(http.HandlerFunc(i.serve))
	t.Cleanup(i.srv.Close)
	return i
}

// Issuer is the provider's issuer URL.
func (i *IdP) Issuer() string { return i.srv.URL }

// Client trusts the provider's test certificate.
func (i *IdP) Client() *http.Client { return i.srv.Client() }

// Handle replaces the handler for one path.
func (i *IdP) Handle(path string, h http.HandlerFunc) {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.overrides[path] = h
}

// SetIssuerInToken makes later ID tokens name another issuer.
func (i *IdP) SetIssuerInToken(iss string) { i.mu.Lock(); i.tokenIssuer = iss; i.mu.Unlock() }

// SetDiscoveryIssuer makes the discovery document name another issuer.
func (i *IdP) SetDiscoveryIssuer(iss string) { i.mu.Lock(); i.discoveryIssuer = iss; i.mu.Unlock() }

// SetDiscoveryDown makes discovery answer 503.
func (i *IdP) SetDiscoveryDown(down bool) { i.mu.Lock(); i.discoveryDown = down; i.mu.Unlock() }

// SetGroupsClaim makes later ID tokens carry the groups under another claim name.
func (i *IdP) SetGroupsClaim(name string) { i.mu.Lock(); i.groupsClaim = name; i.mu.Unlock() }

// DiscoveryFetches counts discovery requests.
func (i *IdP) DiscoveryFetches() int { i.mu.Lock(); defer i.mu.Unlock(); return i.discoveryHits }

// LastTokenForm is the last form posted to the token endpoint.
func (i *IdP) LastTokenForm() url.Values { i.mu.Lock(); defer i.mu.Unlock(); return i.lastForm }

// Authorize stands in for the person signing in: it takes the authorization request's query and returns a one-time code.
func (i *IdP) Authorize(q url.Values, email string, groups []string) string {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.seq++
	code := "code-" + strconv.Itoa(i.seq)
	i.codes[code] = grant{nonce: q.Get("nonce"), challenge: q.Get("code_challenge"), redirect: q.Get("redirect_uri"), email: email, groups: groups}
	return code
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func (i *IdP) serve(w http.ResponseWriter, r *http.Request) {
	i.mu.Lock()
	h := i.overrides[r.URL.Path]
	i.mu.Unlock()
	if h != nil {
		h(w, r)
		return
	}
	switch r.URL.Path {
	case "/.well-known/openid-configuration":
		i.mu.Lock()
		i.discoveryHits++
		down, iss := i.discoveryDown, i.discoveryIssuer
		i.mu.Unlock()
		if down {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		if iss == "" {
			iss = i.srv.URL
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"issuer": iss, "authorization_endpoint": i.srv.URL + "/authorize",
			"token_endpoint": i.srv.URL + "/token", "jwks_uri": i.srv.URL + "/keys"})
	case "/keys":
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{"kty": "RSA", "kid": "k1", "alg": "RS256", "use": "sig",
			"n": b64(i.key.N.Bytes()), "e": b64(big.NewInt(int64(i.key.E)).Bytes())}}})
	case "/token":
		i.token(w, r)
	default:
		http.NotFound(w, r)
	}
}

func (i *IdP) token(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<16)
	if err := r.ParseForm(); err != nil {
		http.Error(w, `{"error":"invalid_request"}`, http.StatusBadRequest)
		return
	}
	i.mu.Lock()
	i.lastForm = r.PostForm
	g, ok := i.codes[r.PostForm.Get("code")]
	delete(i.codes, r.PostForm.Get("code"))
	iss, groupsClaim := i.tokenIssuer, i.groupsClaim
	i.mu.Unlock()
	sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
	if !ok || r.PostForm.Get("grant_type") != "authorization_code" || r.PostForm.Get("client_id") != ClientID ||
		r.PostForm.Get("redirect_uri") != g.redirect || b64(sum[:]) != g.challenge {
		http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
		return
	}
	if iss == "" {
		iss = i.srv.URL
	}
	now := time.Now()
	claims := map[string]any{"iss": iss, "aud": ClientID, "sub": "sub-" + g.email, "iat": now.Unix(), "nbf": now.Unix(),
		"exp": now.Add(time.Hour).Unix(), "nonce": g.nonce, "email": g.email, "email_verified": true}
	if groupsClaim == "" {
		groupsClaim = "groups"
	}
	claims[groupsClaim] = g.groups
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "access", "token_type": "Bearer", "expires_in": 3600, "id_token": i.sign(claims)})
}

func (i *IdP) sign(claims map[string]any) string {
	header, _ := json.Marshal(map[string]string{"alg": "RS256", "kid": "k1", "typ": "JWT"})
	payload, _ := json.Marshal(claims)
	input := b64(header) + "." + b64(payload)
	digest := sha256.Sum256([]byte(input))
	sig, err := rsa.SignPKCS1v15(rand.Reader, i.key, crypto.SHA256, digest[:])
	if err != nil {
		i.t.Fatal(err)
	}
	return input + "." + b64(sig)
}
