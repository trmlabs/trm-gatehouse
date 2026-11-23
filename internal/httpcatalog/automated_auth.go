package httpcatalog

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"time"
)

// maxAutomatedAuthResponse bounds a sign-in answer.
const maxAutomatedAuthResponse = 256 << 10

// revokeBackoff is the wait before the one retry of a failed revocation.
var revokeBackoff = 500 * time.Millisecond

// automatedAuthLogin signs the test user in through an automated-auth service; secrets come from Vault on each sign-in.
// It revokes the returned refresh token and keeps it nowhere; the service's error answer can name the user and is never logged or passed on.
func (a *Auth0Tokens) automatedAuthLogin(ctx context.Context, e *Entry) (BrowserToken, error) {
	b := e.BrowserSession
	s := b.AutomatedAuth
	if a.AutomatedAuth == nil || s == nil || s.OrgID == "" {
		return BrowserToken{}, loginFailed(StageConfig, 0)
	}
	values := map[string]string{}
	for name, ref := range map[string]KeyRef{
		"privateKey": s.Key.Field("private_key"), "email": b.User.Field("email"), "password": b.User.Field("password"),
	} {
		secret, err := a.Keys.Get(ctx, ref)
		if err != nil || secret.Value() == "" {
			return BrowserToken{}, loginFailed(StageVault, 0)
		}
		values[name] = secret.Value()
	}
	body, _ := json.Marshal(map[string]string{
		"privateKey": values["privateKey"], "profile": s.Profile, "orgId": s.OrgID,
		"email": values["email"], "password": values["password"],
	})
	defer clear(body)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.URL+"/v1/auth/login", bytes.NewReader(body))
	if err != nil {
		return BrowserToken{}, loginFailed(StageRequest, 0)
	}
	req.Header.Set("Content-Type", "application/json")
	// An idle connection would keep the answer, refresh token included, in its read buffer.
	req.Close = true
	client := *a.AutomatedAuth
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	issued := a.now()
	resp, err := client.Do(req)
	if err != nil {
		return BrowserToken{}, loginFailed(transportStage(err), 0)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return BrowserToken{}, loginFailed(StageStatus, resp.StatusCode)
	}
	buf := make([]byte, maxAutomatedAuthResponse+1)
	defer clear(buf)
	n, err := io.ReadFull(resp.Body, buf)
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, io.EOF) {
		return BrowserToken{}, loginFailed(transportStage(err), resp.StatusCode)
	}
	if n > maxAutomatedAuthResponse {
		return BrowserToken{}, loginFailed(StageTooLarge, resp.StatusCode)
	}
	// Only top-level fields are read; the browser seed repeats both tokens and is never parsed.
	var out struct {
		AccessToken  string `json:"accessToken"`
		RefreshToken string `json:"refreshToken"`
		IDToken      string `json:"idToken"`
		ExpiresAt    string `json:"expiresAt"`
	}
	err = json.Unmarshal(buf[:n], &out)
	if out.RefreshToken != "" {
		a.revoke(ctx, e, out.RefreshToken)
		out.RefreshToken = ""
	}
	if err != nil || out.AccessToken == "" {
		return BrowserToken{}, loginFailed(StageDecode, resp.StatusCode)
	}
	access, err := accessTokenClaims(out.AccessToken)
	if err != nil || access.Sub == "" {
		return BrowserToken{}, loginFailed(StageDecode, resp.StatusCode)
	}
	// The token must carry the entry's organization and audience; a token for any other is refused.
	if access.OrgID != s.OrgID {
		return BrowserToken{}, loginFailed(StageOrg, resp.StatusCode)
	}
	if !access.hasAudience(b.Auth0.Audience) {
		return BrowserToken{}, loginFailed(StageAudience, resp.StatusCode)
	}
	if access.Exp <= 0 {
		return BrowserToken{}, loginFailed(StageExpiry, resp.StatusCode)
	}
	expires := time.Unix(access.Exp, 0)
	if t, err := time.Parse(time.RFC3339, out.ExpiresAt); err == nil && t.Before(expires) {
		expires = t
	}
	life := expires.Sub(issued)
	if life < 2*time.Minute {
		return BrowserToken{}, loginFailed(StageExpiry, resp.StatusCode)
	}
	// The seed needs sub and org_id, taken from the access token because password sign-in returns no idToken; one, when present, must name the same user and organization.
	claims := map[string]any{"sub": access.Sub, "org_id": access.OrgID}
	if access.Email != "" {
		claims["email"] = access.Email // shown in the app's header
	}
	if out.IDToken != "" {
		id, err := idTokenClaims(out.IDToken)
		if err != nil || id["sub"] != access.Sub {
			return BrowserToken{}, loginFailed(StageIDToken, resp.StatusCode)
		}
		if id["org_id"] != s.OrgID {
			return BrowserToken{}, loginFailed(StageOrg, resp.StatusCode)
		}
		claims = id
	}
	return BrowserToken{access: out.AccessToken, life: life, Claims: claims, Expires: expires}, nil
}

type accessClaims struct {
	Sub   string          `json:"sub"`
	OrgID string          `json:"org_id"`
	Email string          `json:"-"` // read from the EmailClaim claim
	Aud   json.RawMessage `json:"aud"`
	Exp   int64           `json:"exp"`
}

// EmailClaim (AGENT_VAULT_AUTOMATED_AUTH_EMAIL_CLAIM) names the access token claim holding the user's email; unset, "email".
var EmailClaim atomic.Value // string

func emailClaim() string {
	if c, _ := EmailClaim.Load().(string); c != "" {
		return c
	}
	return "email"
}

// hasAudience reports whether aud, a string or a list, names audience.
func (c accessClaims) hasAudience(audience string) bool {
	var one string
	if json.Unmarshal(c.Aud, &one) == nil {
		return one == audience
	}
	var many []string
	if json.Unmarshal(c.Aud, &many) != nil {
		return false
	}
	for _, a := range many {
		if a == audience {
			return true
		}
	}
	return false
}

// accessTokenClaims reads the access token's payload; the API checks its signature.
func accessTokenClaims(token string) (accessClaims, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return accessClaims{}, errors.New("access token is not a JWT")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return accessClaims{}, err
	}
	var c accessClaims
	if err := json.Unmarshal(payload, &c); err != nil {
		return accessClaims{}, err
	}
	var all map[string]json.RawMessage
	if err := json.Unmarshal(payload, &all); err != nil {
		return accessClaims{}, err
	}
	if raw, ok := all[emailClaim()]; ok {
		_ = json.Unmarshal(raw, &c.Email) // a claim that is not a string is left out
	}
	return c, nil
}

// revoke revokes a refresh token at the app's Auth0 tenant with the public client ID, retrying once; a failure is audited, not fatal.
func (a *Auth0Tokens) revoke(ctx context.Context, e *Entry, token string) {
	outcome, status, started := "revoke_failed", 0, time.Now()
	defer func() {
		if a.Revoked != nil {
			a.Revoked(e.Name, outcome, status, time.Since(started))
		}
	}()
	if a.Client == nil {
		return
	}
	body, _ := json.Marshal(map[string]string{"client_id": e.BrowserSession.Auth0.ClientID, "token": token})
	defer clear(body)
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	defer cancel()
	client := *a.Client
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	for attempt := 0; attempt < 2; attempt++ {
		if attempt > 0 {
			select {
			case <-time.After(revokeBackoff):
			case <-ctx.Done():
				return
			}
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+e.BrowserSession.Auth0.Domain+"/oauth/revoke", bytes.NewReader(body))
		if err != nil {
			return
		}
		req.Header.Set("Content-Type", "application/json")
		req.Close = true
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
		_ = resp.Body.Close()
		status = resp.StatusCode
		if status == http.StatusOK {
			outcome = "refresh_revoked"
			return
		}
	}
}
