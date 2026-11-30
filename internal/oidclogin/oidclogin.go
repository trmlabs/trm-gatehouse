// Package oidclogin signs people in to the broker through one OIDC provider: discovery, an authorization request with state, nonce and PKCE, the code exchange, ID token verification and a group-to-role mapping.
package oidclogin

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/trmlabs/trm-gatehouse/internal/oauth"
	"github.com/trmlabs/trm-gatehouse/internal/runnerid"
)

// Roles a group may map to, highest first.
const (
	RoleOwner    = "owner"
	RoleMember   = "member"
	RoleNoAccess = "no-access"
)

const discoveryBackoff = 30 * time.Second

// Config is one provider. Issuer must equal the issuer its discovery document and ID tokens name.
type Config struct {
	Issuer       string
	ClientID     string
	ClientSecret string
	RedirectURL  string
	Scopes       []string // empty means openid, email and profile
	EmailClaim   string   // empty means email
	GroupsClaim  string   // empty means groups
	// Group IDs per role; a person in none of them is refused.
	OwnerGroups, MemberGroups, NoAccessGroups []string
	Client                                    *http.Client
	Now                                       func() time.Time
}

// Flow is what one authorization request must find again at its callback.
type Flow struct{ State, Nonce, Verifier string }

// Identity is a signed-in person and the role their groups map to.
type Identity struct{ Email, Subject, Role string }

// Error is a refused or failed sign-in; Reason is a fixed code for logs and Unavailable marks a provider that could not be reached.
type Error struct {
	Reason      string
	Unavailable bool
	err         error
}

func (e *Error) Error() string {
	if e.err != nil {
		return "oidc sign-in " + e.Reason + ": " + e.err.Error()
	}
	return "oidc sign-in " + e.Reason
}

func (e *Error) Unwrap() error { return e.err }

// Provider is safe for concurrent use.
type Provider struct {
	cfg Config

	mu       sync.Mutex
	doc      *discovery
	verifier *runnerid.PersonVerifier
	tried    time.Time
}

type discovery struct {
	Issuer                string `json:"issuer"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	JWKSURI               string `json:"jwks_uri"`
}

// New checks the configuration; the provider is contacted on the first sign-in, not here.
func New(cfg Config) (*Provider, error) {
	if !httpsURL(cfg.Issuer) {
		return nil, errors.New("issuer must be an https URL")
	}
	if cfg.ClientID == "" || strings.ContainsAny(cfg.ClientID, " \t\r\n") {
		return nil, errors.New("client ID is required and must have no spaces")
	}
	if !httpsURL(cfg.RedirectURL) && !loopbackHTTP(cfg.RedirectURL) {
		return nil, errors.New("redirect URL must be https, or http on a loopback address")
	}
	if len(cfg.OwnerGroups)+len(cfg.MemberGroups)+len(cfg.NoAccessGroups) == 0 {
		return nil, errors.New("at least one group must map to a role")
	}
	if len(cfg.Scopes) == 0 {
		cfg.Scopes = []string{"openid", "email", "profile"}
	}
	if !slices.Contains(cfg.Scopes, "openid") {
		return nil, errors.New("scopes must include openid")
	}
	if cfg.Client == nil {
		cfg.Client = &http.Client{Timeout: 10 * time.Second}
	}
	client := *cfg.Client
	client.CheckRedirect = runnerid.RefuseRedirects
	cfg.Client = &client
	return &Provider{cfg: cfg}, nil
}

func (p *Provider) now() time.Time {
	if p.cfg.Now != nil {
		return p.cfg.Now()
	}
	return time.Now()
}

func httpsURL(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Scheme == "https" && u.Host != "" && u.User == nil && u.Fragment == ""
}

func loopbackHTTP(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "http" || u.User != nil {
		return false
	}
	h := u.Hostname()
	return h == "localhost" || h == "127.0.0.1" || h == "::1"
}

func randomToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// Begin returns the provider URL to send the browser to and the flow to keep until the callback.
func (p *Provider) Begin(ctx context.Context) (string, Flow, error) {
	doc, _, err := p.discover(ctx)
	if err != nil {
		return "", Flow{}, err
	}
	var f Flow
	for _, dst := range []*string{&f.State, &f.Nonce, &f.Verifier} {
		if *dst, err = randomToken(); err != nil {
			return "", Flow{}, &Error{Reason: "random_unavailable", err: err}
		}
	}
	authURL := oauth.BuildAuthorizationURL(doc.AuthorizationEndpoint, p.cfg.ClientID, p.cfg.RedirectURL, f.State,
		oauth.CodeChallengeS256(f.Verifier), strings.Join(p.cfg.Scopes, " "), " ", false)
	u, err := url.Parse(authURL)
	if err != nil {
		return "", Flow{}, &Error{Reason: "discovery_invalid", err: err}
	}
	q := u.Query()
	q.Set("nonce", f.Nonce)
	q.Set("response_mode", "query")
	u.RawQuery = q.Encode()
	return u.String(), f, nil
}

// Finish exchanges the code, verifies the ID token against the flow's nonce and maps the person's groups to a role.
func (p *Provider) Finish(ctx context.Context, code string, f Flow) (Identity, error) {
	if code == "" || f.Nonce == "" || f.Verifier == "" {
		return Identity{}, &Error{Reason: "flow_invalid"}
	}
	doc, verifier, err := p.discover(ctx)
	if err != nil {
		return Identity{}, err
	}
	tok, err := oauth.Exchange(ctx, oauth.ExchangeConfig{TokenURL: doc.TokenEndpoint, ClientID: p.cfg.ClientID, ClientSecret: p.cfg.ClientSecret,
		Code: code, RedirectURI: p.cfg.RedirectURL, CodeVerifier: f.Verifier, Client: p.cfg.Client})
	if err != nil {
		var te *oauth.TokenError
		if errors.As(err, &te) && te.Permanent {
			// The provider's body can echo request details, so only the status is kept.
			return Identity{}, &Error{Reason: "code_refused", err: fmt.Errorf("token endpoint returned %d", te.StatusCode)}
		}
		return Identity{}, &Error{Reason: "token_endpoint_unavailable", Unavailable: true}
	}
	if tok.IDToken == "" {
		return Identity{}, &Error{Reason: "id_token_missing"}
	}
	person, err := verifier.Verify(ctx, tok.IDToken, f.Nonce)
	if err != nil {
		var r *runnerid.Refusal
		if errors.As(err, &r) {
			return Identity{}, &Error{Reason: r.Reason, Unavailable: r.Reason == runnerid.ReasonKeysUnavailable}
		}
		return Identity{}, &Error{Reason: "id_token_refused", err: err}
	}
	role := p.Role(person.Groups)
	if role == "" {
		return Identity{Email: person.Email, Subject: person.Subject}, &Error{Reason: "no_role"}
	}
	return Identity{Email: person.Email, Subject: person.Subject, Role: role}, nil
}

// Role is the highest role any of the groups maps to, or "" when none does.
func (p *Provider) Role(groups []string) string {
	in := func(list []string) bool {
		return slices.ContainsFunc(list, func(g string) bool { return g != "" && slices.Contains(groups, g) })
	}
	switch {
	case in(p.cfg.OwnerGroups):
		return RoleOwner
	case in(p.cfg.MemberGroups):
		return RoleMember
	case in(p.cfg.NoAccessGroups):
		return RoleNoAccess
	}
	return ""
}

// discover reads the provider's discovery document once, retrying a failure at most every 30 seconds.
func (p *Provider) discover(ctx context.Context) (*discovery, *runnerid.PersonVerifier, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.doc != nil {
		return p.doc, p.verifier, nil
	}
	if now := p.now(); !p.tried.IsZero() && now.Sub(p.tried) < discoveryBackoff {
		return nil, nil, &Error{Reason: "discovery_unavailable", Unavailable: true}
	}
	p.tried = p.now()
	doc, err := p.fetchDiscovery(ctx)
	if err != nil {
		return nil, nil, err
	}
	p.doc = doc
	p.verifier = &runnerid.PersonVerifier{JWKSURL: doc.JWKSURI, Issuer: p.cfg.Issuer, ClientID: p.cfg.ClientID,
		EmailClaim: p.cfg.EmailClaim, GroupsClaim: p.cfg.GroupsClaim, Client: p.cfg.Client, Now: p.cfg.Now}
	return p.doc, p.verifier, nil
}

func (p *Provider) fetchDiscovery(ctx context.Context) (*discovery, error) {
	// Detached from the caller, so a visitor who leaves early does not start the backoff for everyone.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(p.cfg.Issuer, "/")+"/.well-known/openid-configuration", nil)
	if err != nil {
		return nil, &Error{Reason: "discovery_invalid", err: err}
	}
	resp, err := p.cfg.Client.Do(req)
	if err != nil {
		return nil, &Error{Reason: "discovery_unavailable", Unavailable: true, err: err}
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, &Error{Reason: "discovery_unavailable", Unavailable: true, err: fmt.Errorf("status %d", resp.StatusCode)}
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, &Error{Reason: "discovery_unavailable", Unavailable: true, err: err}
	}
	var doc discovery
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, &Error{Reason: "discovery_invalid", err: err}
	}
	if doc.Issuer != p.cfg.Issuer {
		return nil, &Error{Reason: "discovery_issuer_mismatch"}
	}
	if !httpsURL(doc.AuthorizationEndpoint) || !httpsURL(doc.TokenEndpoint) || !httpsURL(doc.JWKSURI) {
		return nil, &Error{Reason: "discovery_invalid", err: errors.New("endpoints must be https")}
	}
	return &doc, nil
}
