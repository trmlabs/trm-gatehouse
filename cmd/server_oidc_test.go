package cmd

import (
	"strings"
	"testing"
)

func TestPersonSignInSettings(t *testing.T) {
	env := func(values map[string]string) func(string) string { return func(k string) string { return values[k] } }
	full := func() map[string]string {
		return map[string]string{"AGENT_VAULT_OIDC_ISSUER": "https://login.example.com/tenant/v2.0", "AGENT_VAULT_OIDC_CLIENT_ID": "client-id",
			"AGENT_VAULT_OIDC_OWNER_GROUPS": "g-owners", "AGENT_VAULT_OIDC_MEMBER_GROUPS": "g-a, g-b"}
	}

	p, off, err := personSignIn(env(nil), "https://broker.example.internal")
	if p != nil || off || err != nil {
		t.Fatalf("unset: %v %v %v", p, off, err)
	}
	p, off, err = personSignIn(env(full()), "https://broker.example.internal")
	if p == nil || off || err != nil || p.Role([]string{"g-b"}) != "member" {
		t.Fatalf("configured: %v %v %v", p, off, err)
	}
	with := full()
	with["AGENT_VAULT_PASSWORD_SIGN_IN"] = "false"
	if p, off, err = personSignIn(env(with), "https://broker.example.internal"); p == nil || !off || err != nil {
		t.Fatalf("passwords off: %v %v %v", p, off, err)
	}

	for name, tc := range map[string]struct {
		values  map[string]string
		baseURL string
		want    string
	}{
		"passwords off without OIDC":  {map[string]string{"AGENT_VAULT_PASSWORD_SIGN_IN": "false"}, "https://broker.example.internal", "needs OIDC sign-in"},
		"password setting not a bool": {map[string]string{"AGENT_VAULT_PASSWORD_SIGN_IN": "off"}, "https://broker.example.internal", "true or false"},
		"client without issuer":       {map[string]string{"AGENT_VAULT_OIDC_CLIENT_ID": "client-id"}, "https://broker.example.internal", "needs AGENT_VAULT_OIDC_ISSUER"},
		"no client":                   {func() map[string]string { m := full(); delete(m, "AGENT_VAULT_OIDC_CLIENT_ID"); return m }(), "https://broker.example.internal", "client ID"},
		"no groups": {func() map[string]string {
			m := full()
			delete(m, "AGENT_VAULT_OIDC_OWNER_GROUPS")
			delete(m, "AGENT_VAULT_OIDC_MEMBER_GROUPS")
			return m
		}(), "https://broker.example.internal", "group"},
		"plain-http base URL": {full(), "http://0.0.0.0:14321", "redirect URL"},
		"redirect behind a path prefix": {func() map[string]string {
			m := full()
			m["AGENT_VAULT_OIDC_REDIRECT_URL"] = "https://broker.example.internal/broker/v1/auth/oidc/callback"
			return m
		}(), "https://broker.example.internal", "/v1/auth/oidc/callback"},
		"redirect on another host": {func() map[string]string {
			m := full()
			m["AGENT_VAULT_OIDC_REDIRECT_URL"] = "https://other.example.internal/v1/auth/oidc/callback"
			return m
		}(), "https://broker.example.internal", "AGENT_VAULT_ADDR host"},
	} {
		if _, _, err := personSignIn(env(tc.values), tc.baseURL); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v", name, err)
		}
	}

	with = full()
	with["AGENT_VAULT_OIDC_OWNER_GROUPS"] = "Vault Owners, Platform Admins"
	if p, _, err := personSignIn(env(with), "https://broker.example.internal"); err != nil || p.Role([]string{"Owners"}) != "" || p.Role([]string{"Platform Admins"}) != "owner" {
		t.Fatalf("group names with spaces: %v", err)
	}

	with = full()
	with["AGENT_VAULT_OIDC_REDIRECT_URL"] = "https://broker.example.internal/v1/auth/oidc/callback"
	if p, _, err := personSignIn(env(with), "http://0.0.0.0:14321"); p == nil || err != nil {
		t.Fatalf("explicit redirect: %v", err)
	}
}
