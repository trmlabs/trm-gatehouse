package runnerid

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"net/http"
	"strings"
	"time"
)

// personMaxLifetime is the furthest ahead a sign-in ID token may expire.
const personMaxLifetime = 24 * time.Hour

// maxPersonGroups bounds the groups read from one token.
const maxPersonGroups = 1000

// PersonVerifier checks a person's sign-in ID token from one OIDC provider: signature by the issuer's JWKS, issuer, audience, lifetime and nonce.
type PersonVerifier struct {
	JWKSURL  string
	Issuer   string
	ClientID string
	// EmailClaim and GroupsClaim name the claims read; empty means "email" and "groups".
	EmailClaim, GroupsClaim string
	Client                  *http.Client
	Now                     func() time.Time

	cache jwks
}

// Person is a verified sign-in: the provider's subject, the lower-cased email, the group IDs the token lists and its expiry.
type Person struct {
	Subject, Email string
	Groups         []string
	Expires        time.Time
}

type signInClaims struct {
	Issuer   string          `json:"iss"`
	Audience json.RawMessage `json:"aud"`
	Party    *string         `json:"azp"`
	Expires  int64           `json:"exp"`
	Issued   int64           `json:"iat"`
	NotBefor int64           `json:"nbf"`
	Subject  string          `json:"sub"`
	Nonce    string          `json:"nonce"`
}

func (v *PersonVerifier) now() time.Time {
	if v.Now != nil {
		return v.Now()
	}
	return time.Now()
}

func orDefault(s, d string) string {
	if s == "" {
		return d
	}
	return s
}

// Verify returns the person a valid token names; nonce must equal the one sent in the authorization request.
func (v *PersonVerifier) Verify(ctx context.Context, token, nonce string) (Person, error) {
	if v.Issuer == "" || v.ClientID == "" || nonce == "" {
		return Person{}, refuse("oidc_malformed", "")
	}
	payload, kid, err := openToken(ctx, token, nil, &v.cache, v.JWKSURL, v.Client, v.now)
	if err != nil {
		return Person{}, err
	}
	var c signInClaims
	var all map[string]json.RawMessage
	if json.Unmarshal(payload, &c) != nil || json.Unmarshal(payload, &all) != nil {
		return Person{}, refuse("oidc_malformed", kid)
	}
	now := v.now()
	expires := time.Unix(c.Expires, 0)
	switch {
	case c.Issuer != v.Issuer:
		return Person{}, refuse("oidc_issuer", kid)
	case !audienceIs(c.Audience, v.ClientID), c.Party != nil && *c.Party != v.ClientID:
		return Person{}, refuse("oidc_audience", kid)
	case c.Expires <= 0 || !now.Before(expires):
		return Person{}, refuse("oidc_expired", kid)
	case expires.Sub(now) > personMaxLifetime+clockSkew:
		return Person{}, refuse("oidc_lifetime", kid)
	case c.Issued > 0 && time.Unix(c.Issued, 0).After(now.Add(clockSkew)),
		c.NotBefor > 0 && time.Unix(c.NotBefor, 0).After(now.Add(clockSkew)):
		return Person{}, refuse("oidc_not_yet_valid", kid)
	case subtle.ConstantTimeCompare([]byte(c.Nonce), []byte(nonce)) != 1:
		return Person{}, refuse("oidc_nonce", kid)
	case c.Subject == "" || !plainSubject(c.Subject):
		return Person{}, refuse("oidc_subject_missing", kid)
	}
	email, err := personClaimEmail(all, orDefault(v.EmailClaim, "email"), kid)
	if err != nil {
		return Person{}, err
	}
	groups, err := personClaimGroups(all, orDefault(v.GroupsClaim, "groups"), kid)
	if err != nil {
		return Person{}, err
	}
	return Person{Subject: c.Subject, Email: email, Groups: groups, Expires: expires}, nil
}

// personClaimEmail reads one plain address. The standard email claim needs email_verified true; a claim the operator named instead is trusted as set by the provider.
func personClaimEmail(all map[string]json.RawMessage, claim, kid string) (string, error) {
	var email string
	if raw, ok := all[claim]; !ok || json.Unmarshal(raw, &email) != nil || email == "" {
		return "", refuse("oidc_email_missing", kid)
	}
	email = strings.ToLower(email)
	at := strings.IndexByte(email, '@')
	if at < 1 || at != strings.LastIndexByte(email, '@') || at == len(email)-1 || len(email) > 254 || !plainSubject(email) {
		return "", refuse("oidc_email_malformed", kid)
	}
	raw, ok := all["email_verified"]
	var verified bool
	if ok && json.Unmarshal(raw, &verified) != nil {
		return "", refuse("oidc_malformed", kid)
	}
	if (ok || claim == "email") && !verified {
		return "", refuse("oidc_email_unverified", kid)
	}
	return email, nil
}

// personClaimGroups reads a list of group IDs. An absent claim or an overage is refused, never read as no groups, so a setup gap withdraws nobody.
func personClaimGroups(all map[string]json.RawMessage, claim, kid string) ([]string, error) {
	raw, ok := all[claim]
	if !ok {
		var names map[string]json.RawMessage
		if r, has := all["_claim_names"]; has && json.Unmarshal(r, &names) == nil && names[claim] != nil {
			return nil, refuse("oidc_groups_overage", kid)
		}
		return nil, refuse("oidc_groups_missing", kid)
	}
	var groups []string
	if json.Unmarshal(raw, &groups) != nil || len(groups) > maxPersonGroups {
		return nil, refuse("oidc_groups_malformed", kid)
	}
	return groups, nil
}
