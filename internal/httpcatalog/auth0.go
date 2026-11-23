package httpcatalog

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// BrowserToken is a test user's access token and the non-secret claims of
// their ID token. It prints as its expiry only.
type BrowserToken struct {
	access  string
	life    time.Duration
	Claims  map[string]any // from the ID token; identity, not authority
	Expires time.Time
}

func (t BrowserToken) Value() string { return t.access }
func (t BrowserToken) String() string {
	return "browser-token(expires " + t.Expires.UTC().Format(time.RFC3339) + ")"
}
func (t BrowserToken) GoString() string           { return t.String() }
func (t BrowserToken) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(t.String())) }

// Auth0Tokens logs test users in and caches each access token until a quarter of its life remains.
// Secrets come from Vault on each login and are never cached; the login keeps no refresh token and never follows a redirect.
type Auth0Tokens struct {
	Keys interface {
		Get(context.Context, KeyRef) (Secret, error)
	}
	Client        *http.Client // must dial only the Auth0 domains in the catalog
	AutomatedAuth *http.Client // must dial only the automated-auth services in the catalog
	// Revoked reports each refresh-token revocation after an automated-auth sign-in, for the audit trail.
	Revoked func(binding, outcome string, status int, took time.Duration)
	// SignInFailed reports each failed sign-in with a fixed stage word and the HTTP status (0 when none), never a body, secret or identity.
	SignInFailed func(binding, stage string, status int, took time.Duration)
	Now          func() time.Time

	mu     sync.Mutex
	states map[string]*signIn
}

// signIn is one entry's sign-in state.
type signIn struct {
	token     BrowserToken
	held      bool // token is set
	attempted time.Time
	call      *signInCall
}

// signInCall is a sign-in in progress, shared by every request waiting for it.
type signInCall struct {
	done  chan struct{}
	token BrowserToken
	err   error
}

var ErrBrowserLogin = errors.New("browser test-user login failed")

// Stage words name the step a failed sign-in stopped at; they are the only detail a failure carries.
const (
	StageConfig   = "config"
	StageVault    = "vault"
	StageRequest  = "request"
	StageStatus   = "status"
	StageTooLarge = "too_large"
	StageDecode   = "decode"
	StageIDToken  = "id_token"
	StageOrg      = "org"
	StageAudience = "audience"
	StageExpiry   = "expiry"
	StageTimeout  = "timeout"
)

// transportStage is timeout when the sign-in deadline, client timeout or TLS handshake timeout expired, else request.
func transportStage(err error) string {
	var ne net.Error
	if errors.Is(err, context.DeadlineExceeded) || errors.As(err, &ne) && ne.Timeout() {
		return StageTimeout
	}
	return StageRequest
}

// loginFailure is ErrBrowserLogin tagged with a stage and status; its text is unchanged.
type loginFailure struct {
	stage  string
	status int
}

func (f *loginFailure) Error() string        { return ErrBrowserLogin.Error() }
func (f *loginFailure) Is(target error) bool { return target == ErrBrowserLogin }

func loginFailed(stage string, status int) error { return &loginFailure{stage, status} }

// reloginInterval allows one sign-in attempt per entry per interval, whatever the outcome: each attempt is a real login that mints a refresh token.
const reloginInterval = time.Minute

// ReloginInterval is how long a failed sign-in keeps refusing.
const ReloginInterval = reloginInterval

// signInTimeout bounds a sign-in, which runs detached from the request that started it.
const signInTimeout = 90 * time.Second

func (a *Auth0Tokens) now() time.Time {
	if a.Now != nil {
		return a.Now()
	}
	return time.Now()
}

func (a *Auth0Tokens) fresh(t BrowserToken) bool {
	left := t.Expires.Sub(a.now())
	return left > time.Minute && left > t.life/4
}

// Token returns the current access token for a browser-session entry.
// Concurrent requests share one detached sign-in; within reloginInterval the last token serves while valid.
func (a *Auth0Tokens) Token(ctx context.Context, e *Entry) (BrowserToken, error) {
	if e == nil || e.BrowserSession == nil {
		return BrowserToken{}, ErrBrowserLogin
	}
	key := cacheKey(e)
	a.mu.Lock()
	if a.states == nil {
		a.states = map[string]*signIn{}
	}
	st := a.states[key]
	if st == nil {
		st = &signIn{}
		a.states[key] = st
	}
	now := a.now()
	call := st.call
	switch {
	case st.held && a.fresh(st.token):
		t := st.token
		a.mu.Unlock()
		return t, nil
	case call != nil:
	case !st.attempted.IsZero() && now.Sub(st.attempted) < reloginInterval:
		t, held := st.token, st.held && st.token.Expires.After(now)
		a.mu.Unlock()
		if !held {
			return BrowserToken{}, ErrBrowserLogin
		}
		return t, nil
	default:
		call = &signInCall{done: make(chan struct{})}
		st.call, st.attempted = call, now
		go a.signIn(context.WithoutCancel(ctx), e, st, call)
	}
	a.mu.Unlock()
	select {
	case <-call.done:
		return call.token, call.err
	case <-ctx.Done():
		return BrowserToken{}, ErrBrowserLogin
	}
}

func (a *Auth0Tokens) signIn(ctx context.Context, e *Entry, st *signIn, call *signInCall) {
	ctx, cancel := context.WithTimeout(ctx, signInTimeout)
	defer cancel()
	started := time.Now()
	t, err := a.login(ctx, e)
	var failure *loginFailure
	if errors.As(err, &failure) && a.SignInFailed != nil {
		a.SignInFailed(e.Name, failure.stage, failure.status, time.Since(started))
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	st.call = nil
	if err == nil {
		st.token, st.held = t, true
	} else if st.held && st.token.Expires.After(a.now()) {
		// A failed renewal leaves the last token serving until it expires.
		t, err = st.token, nil
	}
	call.token, call.err = t, err
	close(call.done)
}

// Invalidate drops an entry's token after the API refused it, unless younger than reloginInterval.
func (a *Auth0Tokens) Invalidate(e *Entry) {
	key := cacheKey(e)
	a.mu.Lock()
	defer a.mu.Unlock()
	st := a.states[key]
	if st == nil || !st.held || a.now().Sub(st.token.Expires.Add(-st.token.life)) < reloginInterval {
		return
	}
	st.token, st.held = BrowserToken{}, false
}

// Prune drops the token and sign-in state of every entry the catalog no longer holds, or holds with different sign-in settings.
func (a *Auth0Tokens) Prune(c Catalog) {
	keep := map[string]bool{}
	for i := range c.entries {
		if e := &c.entries[i]; e.BrowserSession != nil {
			keep[cacheKey(e)] = true
		}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	for key := range a.states {
		if !keep[key] {
			delete(a.states, key)
		}
	}
}

func cacheKey(e *Entry) string {
	b := e.BrowserSession
	parts := []string{e.Name, b.Auth0.Domain, b.Auth0.Audience, b.Auth0.Login, b.Auth0.Realm, b.Auth0.TokenClient.Mount, b.Auth0.TokenClient.Path,
		b.User.Mount, b.User.Path}
	if s := b.AutomatedAuth; s != nil {
		parts = append(parts, s.URL, s.Profile, s.OrgID, s.Key.Mount, s.Key.Path)
	}
	return strings.Join(parts, "\x00")
}

func (a *Auth0Tokens) login(ctx context.Context, e *Entry) (BrowserToken, error) {
	b := e.BrowserSession
	if b.Auth0.Login == "automated-auth" {
		return a.automatedAuthLogin(ctx, e)
	}
	if b.AutomatedAuth != nil {
		return BrowserToken{}, loginFailed(StageConfig, 0)
	}
	values := map[string]string{}
	for name, ref := range map[string]KeyRef{
		"username": b.User.Field("email"), "password": b.User.Field("password"),
		"client_id": b.Auth0.TokenClient.Field("client_id"), "client_secret": b.Auth0.TokenClient.Field("client_secret"),
	} {
		s, err := a.Keys.Get(ctx, ref)
		if err != nil || s.Value() == "" {
			return BrowserToken{}, loginFailed(StageVault, 0)
		}
		values[name] = s.Value()
	}
	body, _ := json.Marshal(map[string]string{
		"grant_type": "http://auth0.com/oauth/grant-type/password-realm", "realm": b.Auth0.Realm,
		"audience": b.Auth0.Audience, "scope": loginScope(b.Auth0.Scope),
		"username": values["username"], "password": values["password"],
		"client_id": values["client_id"], "client_secret": values["client_secret"],
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+b.Auth0.Domain+"/oauth/token", bytes.NewReader(body))
	if err != nil {
		return BrowserToken{}, loginFailed(StageRequest, 0)
	}
	req.Header.Set("Content-Type", "application/json")
	if a.Client == nil {
		return BrowserToken{}, loginFailed(StageConfig, 0)
	}
	// A 307 or 308 would re-send the body, secrets included, to wherever it points.
	client := *a.Client
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	issued := a.now()
	resp, err := client.Do(req)
	if err != nil {
		return BrowserToken{}, loginFailed(transportStage(err), 0)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		// Auth0's error text can echo the username; it is not passed on.
		return BrowserToken{}, loginFailed(StageStatus, resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10+1))
	if err != nil {
		return BrowserToken{}, loginFailed(transportStage(err), resp.StatusCode)
	}
	if len(data) > 64<<10 {
		return BrowserToken{}, loginFailed(StageTooLarge, resp.StatusCode)
	}
	var out struct {
		AccessToken string `json:"access_token"`
		IDToken     string `json:"id_token"`
		ExpiresIn   int64  `json:"expires_in"`
		TokenType   string `json:"token_type"`
	}
	if json.Unmarshal(data, &out) != nil || out.AccessToken == "" || out.IDToken == "" ||
		!strings.EqualFold(out.TokenType, "Bearer") {
		return BrowserToken{}, loginFailed(StageDecode, resp.StatusCode)
	}
	if out.ExpiresIn < 120 {
		return BrowserToken{}, loginFailed(StageExpiry, resp.StatusCode)
	}
	claims, err := idTokenClaims(out.IDToken)
	if err != nil {
		return BrowserToken{}, loginFailed(StageIDToken, resp.StatusCode)
	}
	life := time.Duration(out.ExpiresIn) * time.Second
	return BrowserToken{access: out.AccessToken, life: life, Claims: claims, Expires: issued.Add(life)}, nil
}

// loginScope drops offline_access: a refresh token would stay live after the access token is dropped.
func loginScope(scope string) string {
	var kept []string
	for _, s := range strings.Fields(scope) {
		if s != "offline_access" {
			kept = append(kept, s)
		}
	}
	return strings.Join(kept, " ")
}

// Claims a browser seed may carry: who the user is, never what proves it.
var protocolClaims = map[string]bool{"iss": true, "aud": true, "exp": true, "nbf": true, "iat": true, "jti": true, "azp": true,
	"nonce": true, "auth_time": true, "at_hash": true, "c_hash": true, "acr": true, "amr": true, "sid": true, "cnf": true, "sub_jwk": true}

// idTokenClaims reads the ID token's payload; it came straight from Auth0 over verified TLS, so the signature is not checked.
func idTokenClaims(token string) (map[string]any, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, errors.New("malformed ID token")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, err
	}
	var all map[string]any
	if err := json.Unmarshal(payload, &all); err != nil {
		return nil, err
	}
	claims := map[string]any{}
	for k, v := range all {
		if !protocolClaims[k] {
			claims[k] = v
		}
	}
	if s, _ := claims["sub"].(string); s == "" {
		return nil, errors.New("ID token has no subject")
	}
	return claims, nil
}
