package cmd

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/Infisical/agent-vault/internal/netguard"
	"github.com/Infisical/agent-vault/internal/oidclogin"
	"github.com/Infisical/agent-vault/internal/server"
)

// oidcEnv lists every person sign-in variable, so a partial configuration is refused rather than ignored.
var oidcEnv = []string{"AGENT_VAULT_OIDC_ISSUER", "AGENT_VAULT_OIDC_CLIENT_ID", "AGENT_VAULT_OIDC_CLIENT_SECRET", "AGENT_VAULT_OIDC_REDIRECT_URL",
	"AGENT_VAULT_OIDC_SCOPES", "AGENT_VAULT_OIDC_EMAIL_CLAIM", "AGENT_VAULT_OIDC_GROUPS_CLAIM", "AGENT_VAULT_OIDC_OWNER_GROUPS",
	"AGENT_VAULT_OIDC_MEMBER_GROUPS", "AGENT_VAULT_OIDC_NO_ACCESS_GROUPS"}

// listEnv splits scopes on commas or spaces; groups split on commas only, since a group name may hold a space.
func listEnv(raw string, seps string) []string {
	var out []string
	for _, v := range strings.FieldsFunc(raw, func(r rune) bool { return strings.ContainsRune(seps, r) }) {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, v)
		}
	}
	return out
}

// redirectReachesFlowCookie refuses a callback the browser would reach without the host-only flow cookie scoped to /v1/auth/oidc.
func redirectReachesFlowCookie(redirect, baseURL string) error {
	u, err := url.Parse(redirect)
	if err != nil || u.Path != "/v1/auth/oidc/callback" {
		return errors.New("AGENT_VAULT_OIDC_REDIRECT_URL must have the path /v1/auth/oidc/callback, with no proxy prefix")
	}
	if b, err := url.Parse(baseURL); err == nil && b.Scheme == "https" && !strings.EqualFold(b.Host, u.Host) {
		return errors.New("AGENT_VAULT_OIDC_REDIRECT_URL must be on the AGENT_VAULT_ADDR host, where the sign-in starts")
	}
	return nil
}

// personSignIn reads OIDC sign-in and the password setting; a nil provider means OIDC sign-in is off.
func personSignIn(getenv func(string) string, baseURL string) (*oidclogin.Provider, bool, error) {
	passwordsOff := false
	if raw := getenv("AGENT_VAULT_PASSWORD_SIGN_IN"); raw != "" {
		on, err := strconv.ParseBool(raw)
		if err != nil {
			return nil, false, errors.New("AGENT_VAULT_PASSWORD_SIGN_IN must be true or false")
		}
		passwordsOff = !on
	}
	issuer := getenv("AGENT_VAULT_OIDC_ISSUER")
	if issuer == "" {
		for _, k := range oidcEnv {
			if getenv(k) != "" {
				return nil, false, fmt.Errorf("%s needs AGENT_VAULT_OIDC_ISSUER", k)
			}
		}
		if passwordsOff {
			return nil, false, errors.New("AGENT_VAULT_PASSWORD_SIGN_IN=false needs OIDC sign-in configured, or nobody could sign in")
		}
		return nil, false, nil
	}
	redirect := getenv("AGENT_VAULT_OIDC_REDIRECT_URL")
	if redirect == "" {
		redirect = strings.TrimRight(baseURL, "/") + "/v1/auth/oidc/callback"
	}
	if err := redirectReachesFlowCookie(redirect, baseURL); err != nil {
		return nil, false, err
	}
	p, err := oidclogin.New(oidclogin.Config{
		Issuer:         issuer,
		ClientID:       getenv("AGENT_VAULT_OIDC_CLIENT_ID"),
		ClientSecret:   getenv("AGENT_VAULT_OIDC_CLIENT_SECRET"),
		RedirectURL:    redirect,
		Scopes:         listEnv(getenv("AGENT_VAULT_OIDC_SCOPES"), ", "),
		EmailClaim:     getenv("AGENT_VAULT_OIDC_EMAIL_CLAIM"),
		GroupsClaim:    getenv("AGENT_VAULT_OIDC_GROUPS_CLAIM"),
		OwnerGroups:    listEnv(getenv("AGENT_VAULT_OIDC_OWNER_GROUPS"), ","),
		MemberGroups:   listEnv(getenv("AGENT_VAULT_OIDC_MEMBER_GROUPS"), ","),
		NoAccessGroups: listEnv(getenv("AGENT_VAULT_OIDC_NO_ACCESS_GROUPS"), ","),
		Client: &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
			DialContext: netguard.SafeDialContext(netguard.AllowPrivateFromEnv()), TLSHandshakeTimeout: 5 * time.Second}},
	})
	if err != nil {
		return nil, false, fmt.Errorf("AGENT_VAULT_OIDC_*: %w", err)
	}
	return p, passwordsOff, nil
}

// attachPersonSignIn turns on OIDC sign-in and the password setting from the environment.
func attachPersonSignIn(srv *server.Server, getenv func(string) string) error {
	p, passwordsOff, err := personSignIn(getenv, srv.BaseURL())
	_ = os.Unsetenv("AGENT_VAULT_OIDC_CLIENT_SECRET")
	if err != nil || p == nil {
		return err
	}
	return srv.SetPersonSignIn(p, passwordsOff)
}
