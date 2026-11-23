package runnerid

import (
	"context"
	"crypto/rsa"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"
)

const (
	personTestIssuer = "https://login.example.com/tenant-one/v2.0"
	personTestClient = "00000000-0000-0000-0000-000000000001"
	personTestNonce  = "n-0123456789abcdef"
)

func personClaimsFor(now time.Time) map[string]any {
	return map[string]any{"iss": personTestIssuer, "aud": personTestClient, "sub": "subject-1", "iat": now.Unix(), "nbf": now.Unix(),
		"exp": now.Unix() + 3600, "nonce": personTestNonce, "email": "Alice@Example.com", "email_verified": true, "groups": []string{"g-owners", "g-other"}}
}

func personSetup(t *testing.T) (*PersonVerifier, *googleKeys, func(map[string]any) string, time.Time) {
	t.Helper()
	key := newRSAKey(t)
	keys := &googleKeys{keys: map[string]*rsa.PrivateKey{"k1": key}}
	srv := httptest.NewServer(keys)
	t.Cleanup(srv.Close)
	now := time.Now()
	v := &PersonVerifier{JWKSURL: srv.URL, Issuer: personTestIssuer, ClientID: personTestClient, Client: srv.Client(), Now: func() time.Time { return now }}
	return v, keys, func(c map[string]any) string { return signRS256(t, key, "k1", c) }, now
}

func TestPersonAdmitsASignedToken(t *testing.T) {
	v, _, signed, now := personSetup(t)
	p, err := v.Verify(context.Background(), signed(personClaimsFor(now)), personTestNonce)
	if err != nil || p.Subject != "subject-1" || p.Email != "alice@example.com" || !slices.Equal(p.Groups, []string{"g-owners", "g-other"}) {
		t.Fatalf("%+v %v", p, err)
	}
	c := personClaimsFor(now)
	c["azp"] = personTestClient
	c["email_verified"] = true
	c["groups"] = []string{}
	if p, err = v.Verify(context.Background(), signed(c), personTestNonce); err != nil || len(p.Groups) != 0 {
		t.Fatalf("empty groups claim: %+v %v", p, err)
	}
}

func TestPersonReadsConfiguredClaims(t *testing.T) {
	v, _, signed, now := personSetup(t)
	v.EmailClaim, v.GroupsClaim = "preferred_username", "roles"
	c := personClaimsFor(now)
	delete(c, "email")
	delete(c, "email_verified")
	c["preferred_username"] = "bob@example.com"
	c["roles"] = []string{"broker-owner"}
	p, err := v.Verify(context.Background(), signed(c), personTestNonce)
	if err != nil || p.Email != "bob@example.com" || !slices.Equal(p.Groups, []string{"broker-owner"}) {
		t.Fatalf("%+v %v", p, err)
	}
}

func TestPersonRefusals(t *testing.T) {
	v, _, signed, now := personSetup(t)
	other := newRSAKey(t)
	mod := func(f func(map[string]any)) string {
		c := personClaimsFor(now)
		f(c)
		return signed(c)
	}
	for name, tc := range map[string]struct{ token, reason string }{
		"wrong issuer":          {mod(func(c map[string]any) { c["iss"] = "https://login.example.com/tenant-two/v2.0" }), "oidc_issuer"},
		"wrong audience":        {mod(func(c map[string]any) { c["aud"] = "another-app" }), "oidc_audience"},
		"two audiences":         {mod(func(c map[string]any) { c["aud"] = []string{personTestClient, "another-app"} }), "oidc_audience"},
		"another party":         {mod(func(c map[string]any) { c["azp"] = "another-app" }), "oidc_audience"},
		"expired":               {mod(func(c map[string]any) { c["exp"] = now.Unix() - 1 }), "oidc_expired"},
		"no expiry":             {mod(func(c map[string]any) { delete(c, "exp") }), "oidc_expired"},
		"too long lived":        {mod(func(c map[string]any) { c["exp"] = now.Add(48 * time.Hour).Unix() }), "oidc_lifetime"},
		"not yet valid":         {mod(func(c map[string]any) { c["nbf"] = now.Add(time.Hour).Unix() }), "oidc_not_yet_valid"},
		"issued in the future":  {mod(func(c map[string]any) { c["iat"] = now.Add(time.Hour).Unix() }), "oidc_not_yet_valid"},
		"wrong nonce":           {mod(func(c map[string]any) { c["nonce"] = "n-other" }), "oidc_nonce"},
		"no nonce":              {mod(func(c map[string]any) { delete(c, "nonce") }), "oidc_nonce"},
		"no sub":                {mod(func(c map[string]any) { delete(c, "sub") }), "oidc_subject_missing"},
		"no email":              {mod(func(c map[string]any) { delete(c, "email") }), "oidc_email_missing"},
		"email not a string":    {mod(func(c map[string]any) { c["email"] = 7 }), "oidc_email_missing"},
		"email two at signs":    {mod(func(c map[string]any) { c["email"] = "a@b@example.com" }), "oidc_email_malformed"},
		"email with a space":    {mod(func(c map[string]any) { c["email"] = "a b@example.com" }), "oidc_email_malformed"},
		"email too long":        {mod(func(c map[string]any) { c["email"] = strings.Repeat("a", 255) + "@example.com" }), "oidc_email_malformed"},
		"email unverified":      {mod(func(c map[string]any) { c["email_verified"] = false }), "oidc_email_unverified"},
		"verdict a string":      {mod(func(c map[string]any) { c["email_verified"] = "true" }), "oidc_malformed"},
		"email with no verdict": {mod(func(c map[string]any) { delete(c, "email_verified") }), "oidc_email_unverified"},
		"groups not a list":     {mod(func(c map[string]any) { c["groups"] = "g-owners" }), "oidc_groups_malformed"},
		"groups claim absent":   {mod(func(c map[string]any) { delete(c, "groups") }), "oidc_groups_missing"},
		"groups overage": {mod(func(c map[string]any) {
			delete(c, "groups")
			c["_claim_names"] = map[string]string{"groups": "src1"}
		}), "oidc_groups_overage"},
		"another key's signature": {signRS256(t, other, "k1", personClaimsFor(now)), "oidc_signature"},
		"unknown kid":             {signRS256(t, other, "k9", personClaimsFor(now)), "oidc_key_unknown"},
		"not a token":             {"abc", "oidc_malformed"},
	} {
		_, err := v.Verify(context.Background(), tc.token, personTestNonce)
		if r := refusalOf(t, err); r.Reason != tc.reason {
			t.Errorf("%s: reason %q, want %q", name, r.Reason, tc.reason)
		}
	}
}

func TestPersonNeedsANonceAndConfiguration(t *testing.T) {
	v, _, signed, now := personSetup(t)
	token := signed(personClaimsFor(now))
	if r := refusalOf(t, func() error { _, err := v.Verify(context.Background(), token, ""); return err }()); r.Reason != "oidc_malformed" {
		t.Fatalf("empty nonce: %q", r.Reason)
	}
	v.ClientID = ""
	if r := refusalOf(t, func() error { _, err := v.Verify(context.Background(), token, personTestNonce); return err }()); r.Reason != "oidc_malformed" {
		t.Fatalf("no client: %q", r.Reason)
	}
}
