package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Infisical/agent-vault/internal/oidclogin"
	"github.com/Infisical/agent-vault/internal/oidclogin/oidctest"
	"github.com/Infisical/agent-vault/internal/store"
)

func oidcServer(t *testing.T, passwordsOff bool) (*Server, *mockStore, *oidctest.IdP) {
	t.Helper()
	idp := oidctest.New(t)
	p, err := oidclogin.New(oidclogin.Config{Issuer: idp.Issuer(), ClientID: oidctest.ClientID, RedirectURL: "http://127.0.0.1:14321/v1/auth/oidc/callback",
		OwnerGroups: []string{"g-owners"}, MemberGroups: []string{"g-members"}, Client: idp.Client()})
	if err != nil {
		t.Fatal(err)
	}
	ms := newMockStore()
	srv := newTestServer(withStore(ms))
	if err := srv.SetPersonSignIn(p, passwordsOff); err != nil {
		t.Fatal(err)
	}
	return srv, ms, idp
}

func serve(srv *Server, req *http.Request) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(rec, req)
	return rec
}

func cookieNamed(rec *httptest.ResponseRecorder, name string) *http.Cookie {
	for _, c := range rec.Result().Cookies() {
		if c.Name == name {
			return c
		}
	}
	return nil
}

// signIn runs the browser's side of a sign-in and returns the callback's response.
func signIn(t *testing.T, srv *Server, idp *oidctest.IdP, email string, groups []string) *httptest.ResponseRecorder {
	t.Helper()
	start := serve(srv, httptest.NewRequest(http.MethodGet, "/v1/auth/oidc/login", nil))
	if start.Code != http.StatusFound {
		t.Fatalf("start: %d %s", start.Code, start.Body)
	}
	flow := cookieNamed(start, oidcFlowCookie)
	if flow == nil || !flow.HttpOnly || flow.SameSite != http.SameSiteLaxMode || flow.Path != oidcFlowPath {
		t.Fatalf("flow cookie: %+v", flow)
	}
	authURL, _ := url.Parse(start.Header().Get("Location"))
	q := authURL.Query()
	code := idp.Authorize(q, email, groups)
	req := httptest.NewRequest(http.MethodGet, "/v1/auth/oidc/callback?code="+url.QueryEscape(code)+"&state="+url.QueryEscape(q.Get("state")), nil)
	req.AddCookie(flow)
	return serve(srv, req)
}

func TestOIDCSignInCreatesTheFirstOwner(t *testing.T) {
	srv, ms, idp := oidcServer(t, true)
	rec := signIn(t, srv, idp, "alice@example.com", []string{"g-owners"})
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/" {
		t.Fatalf("callback: %d %s", rec.Code, rec.Header().Get("Location"))
	}
	session := cookieNamed(rec, "av_session")
	if session == nil || session.Value == "" || session.MaxAge != int(oidcSessionTTL.Seconds()) {
		t.Fatalf("session cookie: %+v", session)
	}
	if c := cookieNamed(rec, oidcFlowCookie); c == nil || c.MaxAge >= 0 {
		t.Fatalf("flow cookie not cleared: %+v", c)
	}
	u := ms.users["alice@example.com"]
	if u == nil || u.Role != "owner" || !u.IsActive || ms.grants[u.ID]["root-ns-id"] != "admin" {
		t.Fatalf("user: %+v", u)
	}
	if s := ms.sessions[session.Value]; s == nil || s.UserID != u.ID {
		t.Fatalf("session: %+v", s)
	}
}

func TestOIDCFirstAccountMustBeAnOwner(t *testing.T) {
	srv, ms, idp := oidcServer(t, true)
	rec := signIn(t, srv, idp, "bob@example.com", []string{"g-members"})
	if rec.Header().Get("Location") != "/login?sso_error=no_role" || len(ms.users) != 0 {
		t.Fatalf("%d %s %d users", rec.Code, rec.Header().Get("Location"), len(ms.users))
	}
}

func TestOIDCSignInSetsTheRoleFromGroups(t *testing.T) {
	srv, ms, idp := oidcServer(t, false)
	ms.users["owner@example.com"] = &store.User{ID: "u-owner", Email: "owner@example.com", Role: "owner", IsActive: true}
	ms.users["bob@example.com"] = &store.User{ID: "u-bob", Email: "bob@example.com", Role: "owner", IsActive: true, PasswordHash: []byte("keep")}
	if rec := signIn(t, srv, idp, "bob@example.com", []string{"g-members"}); rec.Header().Get("Location") != "/" {
		t.Fatalf("existing: %s", rec.Header().Get("Location"))
	}
	if u := ms.users["bob@example.com"]; u.Role != "member" || string(u.PasswordHash) != "keep" {
		t.Fatalf("existing user: %+v", u)
	}
	if rec := signIn(t, srv, idp, "carol@example.com", []string{"g-members"}); rec.Header().Get("Location") != "/" {
		t.Fatalf("new: %s", rec.Header().Get("Location"))
	}
	if u := ms.users["carol@example.com"]; u == nil || u.Role != "member" || !u.IsActive || len(u.PasswordHash) == 0 {
		t.Fatalf("new user: %+v", u)
	}
}

func TestOIDCReplacesAnUnverifiedPassword(t *testing.T) {
	srv, ms, idp := oidcServer(t, false)
	ms.users["owner@example.com"] = &store.User{ID: "u-owner", Email: "owner@example.com", Role: "owner", IsActive: true}
	ms.users["dave@example.com"] = &store.User{ID: "u-dave", Email: "dave@example.com", Role: "member", PasswordHash: []byte("chosen-by-someone")}
	if rec := signIn(t, srv, idp, "dave@example.com", []string{"g-members"}); rec.Header().Get("Location") != "/" {
		t.Fatalf("%s", rec.Header().Get("Location"))
	}
	if u := ms.users["dave@example.com"]; !u.IsActive || string(u.PasswordHash) == "chosen-by-someone" {
		t.Fatalf("user: %+v", u)
	}
}

func TestOIDCRefusals(t *testing.T) {
	srv, ms, idp := oidcServer(t, true)
	ms.users["owner@example.com"] = &store.User{ID: "u-owner", Email: "owner@example.com", Role: "owner", IsActive: true}

	if rec := signIn(t, srv, idp, "erin@example.com", []string{"g-other"}); rec.Header().Get("Location") != "/login?sso_error=no_role" {
		t.Fatalf("no role: %s", rec.Header().Get("Location"))
	}

	ms.settings[settingAllowedDomains] = `["example.org"]`
	if rec := signIn(t, srv, idp, "erin@example.com", []string{"g-members"}); rec.Header().Get("Location") != "/login?sso_error=domain" {
		t.Fatalf("domain: %s", rec.Header().Get("Location"))
	}
	delete(ms.settings, settingAllowedDomains)

	start := serve(srv, httptest.NewRequest(http.MethodGet, "/v1/auth/oidc/login", nil))
	flow := cookieNamed(start, oidcFlowCookie)
	authURL, _ := url.Parse(start.Header().Get("Location"))
	state := authURL.Query().Get("state")
	for name, tc := range map[string]struct {
		query  string
		cookie *http.Cookie
		want   string
	}{
		"no cookie":      {"code=c&state=" + state, nil, "expired"},
		"state mismatch": {"code=c&state=other", flow, "expired"},
		"no state":       {"code=c", flow, "expired"},
		"provider error": {"error=access_denied&state=" + state, flow, "denied"},
		"unknown code":   {"code=nope&state=" + state, flow, "failed"},
		"cookie mangled": {"code=c&state=" + state, &http.Cookie{Name: oidcFlowCookie, Value: state, HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode}, "expired"},
	} {
		req := httptest.NewRequest(http.MethodGet, "/v1/auth/oidc/callback?"+tc.query, nil)
		if tc.cookie != nil {
			req.AddCookie(tc.cookie)
		}
		rec := serve(srv, req)
		if rec.Header().Get("Location") != "/login?sso_error="+tc.want || cookieNamed(rec, "av_session") != nil {
			t.Errorf("%s: %d %s", name, rec.Code, rec.Header().Get("Location"))
		}
	}
	if len(ms.users) != 1 {
		t.Fatalf("users created on refusal: %d", len(ms.users))
	}
}

func TestOIDCUnavailableProvider(t *testing.T) {
	srv, _, idp := oidcServer(t, false)
	idp.SetDiscoveryDown(true)
	rec := serve(srv, httptest.NewRequest(http.MethodGet, "/v1/auth/oidc/login", nil))
	if rec.Header().Get("Location") != "/login?sso_error=unavailable" {
		t.Fatalf("%d %s", rec.Code, rec.Header().Get("Location"))
	}
}

func TestOIDCRoutesAbsentWhenNotConfigured(t *testing.T) {
	srv := newTestServer()
	for _, path := range []string{"/v1/auth/oidc/login", "/v1/auth/oidc/callback?state=a&code=b"} {
		if rec := serve(srv, httptest.NewRequest(http.MethodGet, path, nil)); rec.Code != http.StatusNotFound {
			t.Errorf("%s: %d", path, rec.Code)
		}
	}
	if err := srv.SetPersonSignIn(nil, true); err == nil {
		t.Fatal("passwords off with no provider accepted")
	}
}

func TestPasswordRoutesRefusedWhenOff(t *testing.T) {
	srv, ms, _ := oidcServer(t, true)
	ms.users["owner@example.com"] = &store.User{ID: "u-owner", Email: "owner@example.com", Role: "owner", IsActive: true}
	ms.userInvites["tok"] = &store.UserInvite{Token: "tok", Email: "new@example.com", Role: "member", Status: "pending", ExpiresAt: time.Now().Add(time.Hour)}
	for path, body := range map[string]string{
		"/v1/auth/login":               `{"email":"owner@example.com","password":"password123"}`,
		"/v1/auth/register":            `{"email":"new@example.com","password":"password123"}`,
		"/v1/auth/verify":              `{"email":"new@example.com","code":"123456"}`,
		"/v1/auth/resend-verification": `{"email":"new@example.com"}`,
		"/v1/auth/forgot-password":     `{"email":"owner@example.com"}`,
		"/v1/auth/reset-password":      `{"email":"owner@example.com","code":"123456","new_password":"password123"}`,
		"/v1/users/invites/tok/accept": `{"password":"password123"}`,
	} {
		rec := serve(srv, httptest.NewRequest(http.MethodPost, path, strings.NewReader(body)))
		var resp map[string]string
		_ = json.Unmarshal(rec.Body.Bytes(), &resp)
		if rec.Code != http.StatusForbidden || resp["error"] != "password_sign_in_disabled" {
			t.Errorf("%s: %d %s", path, rec.Code, rec.Body)
		}
	}
	if len(ms.users) != 1 {
		t.Fatalf("a password route created a user")
	}
}

func TestStatusReportsSignInMethods(t *testing.T) {
	for _, tc := range []struct {
		srv            *Server
		oidc, password bool
	}{
		{newTestServer(), false, true},
		{func() *Server { s, _, _ := oidcServer(t, false); return s }(), true, true},
		{func() *Server { s, _, _ := oidcServer(t, true); return s }(), true, false},
	} {
		var resp map[string]any
		_ = json.Unmarshal(serve(tc.srv, httptest.NewRequest(http.MethodGet, "/v1/status", nil)).Body.Bytes(), &resp)
		if resp["oidc_sign_in"] != tc.oidc || resp["password_sign_in"] != tc.password {
			t.Errorf("status: %v", resp)
		}
	}
}

func TestOIDCMatchesAnAccountIgnoringCase(t *testing.T) {
	srv, ms, idp := oidcServer(t, false)
	ms.users["owner@example.com"] = &store.User{ID: "u-owner", Email: "owner@example.com", Role: "owner", IsActive: true}
	ms.users["Bob@Example.com"] = &store.User{ID: "u-bob", Email: "Bob@Example.com", Role: "member", IsActive: true}
	if rec := signIn(t, srv, idp, "bob@example.com", []string{"g-members"}); rec.Header().Get("Location") != "/" {
		t.Fatalf("%s", rec.Header().Get("Location"))
	}
	if len(ms.users) != 2 {
		t.Fatalf("a second account was created: %d", len(ms.users))
	}
	ms.users["BOB@example.com"] = &store.User{ID: "u-bob2", Email: "BOB@example.com", Role: "member", IsActive: true}
	if rec := signIn(t, srv, idp, "bob@example.com", []string{"g-members"}); rec.Header().Get("Location") != "/login?sso_error=duplicate_email" {
		t.Fatalf("ambiguous: %s", rec.Header().Get("Location"))
	}
}

func TestOIDCNoRoleWithdrawsAnExistingAccount(t *testing.T) {
	srv, ms, idp := oidcServer(t, false)
	ms.users["owner@example.com"] = &store.User{ID: "u-owner", Email: "owner@example.com", Role: "owner", IsActive: true}
	ms.users["frank@example.com"] = &store.User{ID: "u-frank", Email: "frank@example.com", Role: "owner", IsActive: true}
	ms.sessions["s-frank"] = &store.Session{ID: "s-frank", UserID: "u-frank"}
	ms.sessions["s-owner"] = &store.Session{ID: "s-owner", UserID: "u-owner"}
	ms.sessions["t-frank"] = &store.Session{ID: "t-frank", VaultRole: "proxy", CreatedByActorID: "u-frank", CreatedByActorType: "user"}
	ms.sessions["t-owner"] = &store.Session{ID: "t-owner", VaultRole: "proxy", CreatedByActorID: "u-owner", CreatedByActorType: "user"}
	if rec := signIn(t, srv, idp, "frank@example.com", []string{"g-other"}); rec.Header().Get("Location") != "/login?sso_error=no_role" {
		t.Fatalf("%s", rec.Header().Get("Location"))
	}
	if u := ms.users["frank@example.com"]; u.Role != "no-access" || ms.sessions["s-frank"] != nil || ms.sessions["t-frank"] != nil ||
		ms.sessions["s-owner"] == nil || ms.sessions["t-owner"] == nil {
		t.Fatalf("not withdrawn: %+v, sessions %v", u, ms.sessions)
	}
}

func TestOIDCKeepsTheLastOwner(t *testing.T) {
	srv, ms, idp := oidcServer(t, false)
	ms.users["owner@example.com"] = &store.User{ID: "u-owner", Email: "owner@example.com", Role: "owner", IsActive: true}
	ms.sessions["s-owner"] = &store.Session{ID: "s-owner", UserID: "u-owner"}
	if rec := signIn(t, srv, idp, "owner@example.com", []string{"g-members"}); rec.Header().Get("Location") != "/" || ms.users["owner@example.com"].Role != "owner" {
		t.Fatalf("demoted: %s %+v", rec.Header().Get("Location"), ms.users["owner@example.com"])
	}
	if rec := signIn(t, srv, idp, "owner@example.com", []string{"g-other"}); rec.Header().Get("Location") != "/login?sso_error=no_role" {
		t.Fatalf("no role: %s", rec.Header().Get("Location"))
	}
	if ms.users["owner@example.com"].Role != "owner" || ms.sessions["s-owner"] == nil {
		t.Fatalf("last owner withdrawn: %+v", ms.users["owner@example.com"])
	}
}

func TestOIDCMissingGroupsClaimWithdrawsNobody(t *testing.T) {
	srv, ms, idp := oidcServer(t, false)
	ms.users["owner@example.com"] = &store.User{ID: "u-owner", Email: "owner@example.com", Role: "owner", IsActive: true}
	ms.users["gina@example.com"] = &store.User{ID: "u-gina", Email: "gina@example.com", Role: "member", IsActive: true}
	ms.sessions["s-gina"] = &store.Session{ID: "s-gina", UserID: "u-gina"}
	idp.SetGroupsClaim("roles")
	if rec := signIn(t, srv, idp, "gina@example.com", []string{"g-members"}); rec.Header().Get("Location") != "/login?sso_error=failed" {
		t.Fatalf("%s", rec.Header().Get("Location"))
	}
	if ms.users["gina@example.com"].Role != "member" || ms.sessions["s-gina"] == nil {
		t.Fatalf("withdrawn on a missing claim: %+v %v", ms.users["gina@example.com"], ms.sessions)
	}
}

func TestOIDCStoreErrorCreatesNoAccount(t *testing.T) {
	srv, ms, idp := oidcServer(t, false)
	ms.users["owner@example.com"] = &store.User{ID: "u-owner", Email: "owner@example.com", Role: "owner", IsActive: true}
	ms.listUsersErr = errors.New("database unavailable")
	if rec := signIn(t, srv, idp, "hank@example.com", []string{"g-members"}); rec.Header().Get("Location") != "/login?sso_error=failed" || len(ms.users) != 1 {
		t.Fatalf("%s, %d users", rec.Header().Get("Location"), len(ms.users))
	}
}

func TestProviderCreatedAccountHasNoUsablePassword(t *testing.T) {
	srv, ms, idp := oidcServer(t, false)
	ms.users["owner@example.com"] = &store.User{ID: "u-owner", Email: "owner@example.com", Role: "owner", IsActive: true}
	if rec := signIn(t, srv, idp, "ivy@example.com", []string{"g-members"}); rec.Header().Get("Location") != "/" {
		t.Fatalf("%s", rec.Header().Get("Location"))
	}
	if u := ms.users["ivy@example.com"]; u == nil || u.KDFAlgorithm != providerOnlyKDF {
		t.Fatalf("user: %+v", u)
	}
	post := func(path, body string) *httptest.ResponseRecorder {
		return serve(srv, httptest.NewRequest(http.MethodPost, path, strings.NewReader(body)))
	}
	if rec := post("/v1/auth/forgot-password", `{"email":"ivy@example.com"}`); rec.Code != http.StatusOK || len(ms.passwordResets) != 0 {
		t.Fatalf("forgot: %d, %d resets", rec.Code, len(ms.passwordResets))
	}
	_, _ = ms.CreatePasswordReset(context.Background(), "ivy@example.com", "123456", time.Now().Add(time.Hour))
	if rec := post("/v1/auth/reset-password", `{"email":"ivy@example.com","code":"123456","new_password":"password123"}`); rec.Code != http.StatusBadRequest ||
		ms.users["ivy@example.com"].KDFAlgorithm != providerOnlyKDF {
		t.Fatalf("reset: %d %s", rec.Code, rec.Body)
	}
	if rec := post("/v1/auth/login", `{"email":"ivy@example.com","password":"password123"}`); rec.Code == http.StatusOK {
		t.Fatalf("login: %d", rec.Code)
	}
}
