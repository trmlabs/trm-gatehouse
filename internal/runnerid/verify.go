// Package runnerid verifies the Claude runner's session token locally and derives who is behind an agent session: act.sub is user:<id> or agent:<id>, and act.email (else account_email) names a person (as an Entra UPN) only in a configured domain; act.attested_by is reserved and not read.
// CursorVerifier does the same for Cursor run tokens (cursor.go). The token is never stored or logged; callers keep only its SHA-256.
package runnerid

import (
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"
)

const (
	maxLifetime = 12 * time.Hour
	clockSkew   = 60 * time.Second
	sessionRole = "session_worker"
	// tokenPrefix marks a self-hosted runner session token; hosted sessions carry another sk-ant- prefix and are refused outright.
	tokenPrefix = "sk-ant-cc-"
)

var ErrInvalid = errors.New("runner session token refused")

// Kind is who stands behind a session.
type Kind string

const (
	KindPerson Kind = "person" // a human, by email in a configured domain (Claude) or by an immutable ID (Cursor)
	KindAgent  Kind = "agent"  // an agent:<id> session (for example a Slack-started one); no person
	KindNone   Kind = "none"   // no verified identity
)

// Session is a verified runner session.
type Session struct {
	Kind        Kind
	Subject     string   // the lower-cased email for a person (an Entra object ID for a mapped Cursor user); the owner for an agent
	Owner       string   // the vendor's stable owner (user:, agent: or service_account:), or ""
	Run         string   // the Cursor run (cloud_agent_id) or the Claude session (ccr:session_id)
	TokenID     string   // Claude: the token's jti, for the audit row; "" for Cursor
	Account     string   // Claude: the account the session runs for (ccr:account_id); "" for Cursor
	Source      string   // Cursor: how the run started, upper-cased (AUTOMATIONS for an Automation); "" for Claude
	Automation  string   // Cursor: the Automation that started the run (automation_id), or ""
	Team        string   // Cursor: the run's team (team_id), one the verifier is configured for; "" for Claude
	Pools       []string // ccpool_ IDs in the audience (Claude)
	Expires     time.Time
	TokenSHA256 string
	// Unnamed is why a verified token names no person, one of the Unnamed codes; "" when it names one.
	Unnamed string
	// Unseen names a claim whose value this broker has not seen before (UnseenSource), or ""; it never changes Kind.
	Unseen string
	// Unrecognized names, sorted, the Claude claims this verifier does not read (act.<name> inside act); values are never kept.
	Unrecognized []string
}

// Why a verified token names no person: fixed codes, safe to log, that tell a platform's change apart from a setup gap.
const (
	UnnamedServiceAccount = "service_account"        // Cursor: sub is service_account:<id>
	UnnamedAgent          = "agent"                  // Claude: act.sub is agent:<id>
	UnnamedSubjectUnknown = "subject_prefix_unknown" // a subject prefix this broker does not know
	UnnamedSubjectMissing = "subject_missing"        // no subject at all
	UnnamedEmailMissing   = "owner_email_missing"    // a user run that names no email
	UnnamedEmailDomain    = "owner_email_domain"     // a user run whose email is outside the configured domains
	UnnamedUserUnmapped   = "user_unmapped"          // Cursor: a user:<id> missing from the People map
)

// UnseenSource is a Cursor source outside the ones this broker knows.
const UnseenSource = "source_unknown"

// InPool reports whether the token was issued for this runner pool.
func (s Session) InPool(ccpool string) bool {
	for _, p := range s.Pools {
		if p == ccpool {
			return true
		}
	}
	return false
}

// Verifier checks ES256 tokens against the issuer's JWKS, cached with rotation.
type Verifier struct {
	JWKSURL string
	Issuer  string
	// PersonDomains are the lower-case email domains whose user sessions name a person; empty means none, so entries above T0 are refused.
	PersonDomains []string
	Client        *http.Client
	Now           func() time.Time

	cache jwks
}

func (v *Verifier) now() time.Time {
	if v.Now != nil {
		return v.Now()
	}
	return time.Now()
}

type claims struct {
	Issuer   string          `json:"iss"`
	Audience json.RawMessage `json:"aud"`
	Expires  int64           `json:"exp"`
	Issued   int64           `json:"iat"`
	NotBefor int64           `json:"nbf"`
	Role     string          `json:"ccr:role"`
	Session  string          `json:"ccr:session_id"`
	Account  string          `json:"ccr:account_id"`
	TokenID  string          `json:"jti"`
	Email    string          `json:"account_email"`
	Act      struct {
		Sub   string `json:"sub"`
		Email string `json:"email"`
	} `json:"act"`
}

// knownClaims and knownActClaims are every Claude claim the verifier reads or deliberately ignores.
var (
	knownClaims    = []string{"iss", "sub", "aud", "exp", "nbf", "iat", "jti", "ccr:role", "ccr:session_id", "ccr:account_id", "account_email", "act"}
	knownActClaims = []string{"sub", "email", "attested_by"}
	claimName      = regexp.MustCompile(`^[A-Za-z0-9:_.-]{1,64}$`)
)

// unrecognized lists the claim names outside the known sets; a name unsafe to log reads as "other".
func unrecognized(payload []byte) []string {
	var top map[string]json.RawMessage
	if json.Unmarshal(payload, &top) != nil {
		return nil
	}
	var act map[string]json.RawMessage
	_ = json.Unmarshal(top["act"], &act)
	var out []string
	add := func(prefix, name string, known []string) {
		if slices.Contains(known, name) {
			return
		}
		if !claimName.MatchString(name) {
			out = append(out, "other")
			return
		}
		out = append(out, prefix+name)
	}
	for name := range top {
		add("", name, knownClaims)
	}
	for name := range act {
		add("act.", name, knownActClaims)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// Verify checks signature, issuer, role, lifetime and audience shape; entitlement is a live per-request lookup elsewhere.
func (v *Verifier) Verify(ctx context.Context, token string) (Session, error) {
	if len(token) == 0 || len(token) > 16384 || strings.ContainsAny(token, " \t\r\n") {
		return Session{}, ErrInvalid
	}
	// The runner's value carries the prefix; any other sk-ant- token (a hosted session's) is not one this broker can verify.
	raw := token
	if strings.HasPrefix(token, tokenPrefix) {
		token = strings.TrimPrefix(token, tokenPrefix)
	} else if strings.HasPrefix(token, "sk-ant-") {
		return Session{}, ErrInvalid
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return Session{}, ErrInvalid
	}
	headerBytes, e1 := base64.RawURLEncoding.DecodeString(parts[0])
	payload, e2 := base64.RawURLEncoding.DecodeString(parts[1])
	signature, e3 := base64.RawURLEncoding.DecodeString(parts[2])
	if e1 != nil || e2 != nil || e3 != nil || len(signature) != 64 {
		return Session{}, ErrInvalid
	}
	var header struct {
		Alg, Kid string
		Crit     []string
	}
	if json.Unmarshal(headerBytes, &header) != nil || header.Alg != "ES256" || header.Kid == "" || len(header.Crit) != 0 {
		return Session{}, ErrInvalid
	}
	key := v.key(ctx, header.Kid)
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	r, s := new(big.Int).SetBytes(signature[:32]), new(big.Int).SetBytes(signature[32:])
	if key == nil || !ecdsa.Verify(key, digest[:], r, s) {
		return Session{}, ErrInvalid
	}
	var c claims
	if json.Unmarshal(payload, &c) != nil {
		return Session{}, ErrInvalid
	}
	now := v.now()
	expires := time.Unix(c.Expires, 0)
	issued := time.Unix(c.Issued, 0)
	if c.Issuer != v.Issuer || c.Role != sessionRole || !now.Before(expires) || c.Issued <= 0 || issued.After(now.Add(clockSkew)) ||
		time.Unix(c.NotBefor, 0).After(now.Add(clockSkew)) || expires.Sub(issued) > maxLifetime {
		return Session{}, ErrInvalid
	}
	pools := audience(c.Audience)
	if len(pools) == 0 {
		return Session{}, ErrInvalid
	}
	sum := sha256.Sum256([]byte(raw))
	session := Session{Kind: KindNone, Pools: pools, Run: c.Session, TokenID: c.TokenID, Account: c.Account, Expires: expires, TokenSHA256: hex.EncodeToString(sum[:]),
		Unrecognized: unrecognized(payload)}
	if strings.HasPrefix(c.Act.Sub, "agent:") || strings.HasPrefix(c.Act.Sub, "user:") {
		session.Owner = c.Act.Sub
	}
	switch {
	case strings.HasPrefix(c.Act.Sub, "agent:"):
		// No person behind it, whatever else the token says.
		session.Kind, session.Subject, session.Unnamed = KindAgent, c.Act.Sub, UnnamedAgent
	case strings.HasPrefix(c.Act.Sub, "user:") && len(c.Act.Sub) > len("user:"):
		// A person only with an email in a configured domain; otherwise no person, which a person pool refuses.
		// account_email names the account's holder, so it stands in only when the session's creator is that account.
		recorded := c.Act.Email
		if recorded == "" && c.Account != "" && c.Act.Sub == "user:"+c.Account {
			recorded = c.Email
		}
		email, ok := personEmail(recorded, v.PersonDomains)
		switch {
		case ok:
			session.Kind, session.Subject = KindPerson, email
		case recorded == "":
			session.Unnamed = UnnamedEmailMissing
		default:
			session.Unnamed = UnnamedEmailDomain
		}
	default:
		session.Unnamed = unknownSubject(c.Act.Sub)
	}
	if !plainSubject(session.Subject) || !plainSubject(session.Owner) || !plainSubject(session.Run) || !plainSubject(session.TokenID) || !plainSubject(session.Account) {
		return Session{}, ErrInvalid
	}
	return session, nil
}

// unknownSubject is why a subject outside the known prefixes names no one.
func unknownSubject(sub string) string {
	if sub == "" {
		return UnnamedSubjectMissing
	}
	return UnnamedSubjectUnknown
}

// plainSubject reports whether a value is short and safe to log and key on.
func plainSubject(s string) bool {
	return len(s) <= 256 && !strings.ContainsAny(s, " \"\\") && !strings.ContainsFunc(s, func(r rune) bool { return r < 0x20 || r == 0x7f })
}

// personEmail is the lower-cased email when it is a single plain address in a configured domain.
func personEmail(email string, domains []string) (string, bool) {
	email = strings.ToLower(email)
	at := strings.LastIndexByte(email, '@')
	if at < 1 || at != strings.IndexByte(email, '@') || len(email) > 254 {
		return "", false
	}
	domain := email[at+1:]
	for _, d := range domains {
		if d != "" && domain == d {
			return email, true
		}
	}
	return "", false
}

// audience keeps only runner pool IDs from a string or list audience.
func audience(raw json.RawMessage) []string {
	var one string
	var many []string
	if json.Unmarshal(raw, &one) == nil {
		many = []string{one}
	} else if json.Unmarshal(raw, &many) != nil {
		return nil
	}
	var pools []string
	for _, a := range many {
		if strings.HasPrefix(a, "ccpool_") && len(a) <= 128 {
			pools = append(pools, a)
		}
	}
	return pools
}

func (v *Verifier) key(ctx context.Context, kid string) *ecdsa.PublicKey {
	k, _ := v.cache.key(ctx, kid, v.JWKSURL, v.Client, v.now).(*ecdsa.PublicKey)
	return k
}

// ClaudeTokenExpiry reads exp from a Claude runner token without verifying it; callers use it only to end something sooner.
func ClaudeTokenExpiry(token string) (time.Time, bool) {
	jwt, ok := strings.CutPrefix(token, tokenPrefix)
	if !ok || len(token) > 16384 {
		return time.Time{}, false
	}
	parts := strings.Split(jwt, ".")
	if len(parts) != 3 {
		return time.Time{}, false
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	var c struct {
		Expires int64 `json:"exp"`
	}
	if err != nil || json.Unmarshal(payload, &c) != nil || c.Expires <= 0 {
		return time.Time{}, false
	}
	return time.Unix(c.Expires, 0), true
}
