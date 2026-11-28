package envcompat

import (
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
)

// legacyTable is every AGENT_VAULT_ name that must keep working; the left side is the new name.
var legacyTable = map[string]string{}

func init() {
	for _, n := range strings.Fields(`ADDR ALLOW_PRIVATE_RANGES AUDIT_CHAIN AUDIT_CLOUD_LOGGING AUDIT_CLOUD_LOGGING_CLUSTER
AUDIT_CLOUD_LOGGING_CONTAINER AUDIT_CLOUD_LOGGING_DIAL_ADDRESS AUDIT_CLOUD_LOGGING_LOCATION AUDIT_CLOUD_LOGGING_LOG
AUDIT_CLOUD_LOGGING_NAMESPACE AUDIT_CLOUD_LOGGING_POD AUDIT_CLOUD_LOGGING_PROJECT AUDIT_CRASH_TEST_DB AUDIT_HMAC_FIELD
AUDIT_HMAC_MOUNT AUDIT_HMAC_PATH AUDIT_REPLICA AUDIT_TRANSIT_KEY AUDIT_TRANSIT_MOUNT AUTOMATED_AUTH_EMAIL_CLAIM
BOLT_MAX_MESSAGE_BYTES CATALOG_ENVIRONMENT CATALOG_KEY_PREFIX CATALOG_PLAINTEXT_DATABASES CATALOG_ROLE_PATTERN
CATALOG_SETTINGS_MAX_BYTES CATALOG_VAULT_PATH CATALOG_VAULT_PREFIX CLEANUP_OBSERVER_FILE CLEANUP_OBSERVER_PORT
CREDENTIAL_PROXY CROSS_CLUSTER_MAX_CERT_CONNS CROSS_CLUSTER_MAX_CONNS CROSS_CLUSTER_MAX_PENDING CROSS_CLUSTER_PORT
CURSOR_AUDIENCE CURSOR_ISSUER CURSOR_JWKS_URL CURSOR_PEOPLE_FILE CURSOR_PERSON_DOMAINS CURSOR_TEAM_IDS
DB_ADMISSION_CONCURRENCY DB_ADMISSION_TIMEOUT DB_BROKER DB_DEFAULT_DATABASE_CONNS DB_LEDGER_TIMEOUT DB_MAX_CONNS
DB_MAX_LEASES_PER_ACTOR DB_MAX_LEASES_PER_AGENT DB_MAX_PENDING_CONNS DB_POOLING DB_POOL_BUDGET DB_POOL_QUEUE_FACTOR
DB_POOL_QUEUE_WAIT_MS DB_POOL_REPLICAS DB_PROXY_PROTOCOL DB_RECHECK_GRACE_SECONDS DB_SERVICES DB_SERVICES_FILE
DB_SHARED_ROLE_MAX_TTL DB_TLS_CERT_FILE DB_TLS_KEY_FILE DB_TLS_PORT DECOY_VAULT_PREFIX DETACHED DEV_MODE EGRESS_RANGES
EGRESS_RANGES_FILE ENTITLEMENTS ENTITLEMENT_CACHE_SECONDS ENTITLEMENT_LOOKUPS_PER_MINUTE
ENTITLEMENT_LOOKUPS_PER_MINUTE_MAX GITHUB_API_URL GITHUB_APP_KV_PATH GITHUB_APP_SCOPE GITHUB_APP_TRANSIT_KEY
GITHUB_APP_TRANSIT_MOUNT GITHUB_GRAPHQL_BUDGET GITHUB_GRAPHQL_BUDGET_FLOOR GOOGLE_AUDIENCE GOOGLE_JWKS_URL
GRAPH_CLIENT_ID GRAPH_TENANT_ID GRAPH_TOKEN_FILE GUMLOOP_AUDIENCE GUMLOOP_ISSUER GUMLOOP_JWKS_URL HTTP_CATALOG_FILE
IMAGE_REGISTRY INJECTION_MAX_BYTES INJECTION_QUEUE INJECTION_SCREEN INJECTION_WORKERS ISOLATION KDF_UPGRADE
KMS_BREAK_GLASS KMS_FIPS KV_MOUNT LOGS_MAX_AGE_HOURS LOGS_MAX_ROWS_PER_VAULT LOGS_RETENTION_LOCK LOG_LEVEL
MASTER_KEY_KMS MASTER_PASSWORD MAX_REQUEST_BYTES MAX_RESPONSE_BYTES METRICS_ADDR METRICS_ALLOW_REMOTE
MITM_HTTP2_MAX_STREAMS MITM_IDENTITY_RETRY_SECONDS MITM_MAX_IDLE_UPSTREAM_CONNS MITM_MAX_TUNNELS MITM_PROXY_PROTOCOL
NETWORK_ALLOWLIST NO_FIREWALL OIDC_CLIENT_ID OIDC_CLIENT_SECRET OIDC_EMAIL_CLAIM OIDC_GROUPS_CLAIM OIDC_ISSUER
OIDC_MEMBER_GROUPS OIDC_NO_ACCESS_GROUPS OIDC_OWNER_GROUPS OIDC_REDIRECT_URL OIDC_SCOPES OPENAI_INTEGRATION
OWNER_SESSION PASSWORD_SIGN_IN PBKDF2_ITERATIONS PRIVATE_HOSTS PROXY_ACTIVITY_MAX_ROWS PROXY_ACTIVITY_MAX_STREAMS
PROXY_ACTIVITY_RETENTION PROXY_CERT_BURST PROXY_CERT_NAMES PROXY_CERT_PER_HOUR PROXY_CERT_TTL PROXY_PKI_MOUNT
PROXY_PKI_ROLE RATELIMIT_AUTH_MAX RATELIMIT_LOCK RATELIMIT_PROFILE RATELIMIT_PROXY_BURST REPLICA REQUIRE_FIPS
RUNNER_ISSUER RUNNER_JWKS_URL RUNNER_PERSON_DOMAINS SANDBOX_PERSON_DOMAINS SECRETS_MANAGER_MOUNTS
SECRETS_MANAGER_REGION SERVICE_TOKEN_PORT SHUTDOWN_SECONDS SIGNED_TOKEN_PORT SMTP_FROM SMTP_FROM_NAME
SMTP_HOST SMTP_PASSWORD SMTP_PORT SMTP_TLS_MODE SMTP_TLS_SKIP_VERIFY SMTP_USERNAME STARTUP_RETRY_SECONDS
STATIC_TOKEN_PORT SUBAGENT_WAIT_SECONDS TELEMETRY TOKEN TRUSTED_PROXIES UPSTREAM VAULT WORKLOAD_ATTESTATION
WORKLOAD_IDENTITY_FILE XAI_INTEGRATION`) {
		legacyTable[NewPrefix+n] = OldPrefix + n
	}
}

func resetWarnings(t *testing.T) *[]string {
	t.Helper()
	var mu sync.Mutex
	var got []string
	prev := warn
	warn = func(oldName, _ string) {
		mu.Lock()
		defer mu.Unlock()
		got = append(got, oldName)
	}
	warned.Range(func(k, _ any) bool { warned.Delete(k); return true })
	t.Cleanup(func() { warn = prev })
	return &got
}

func TestLegacyTableResolvesEveryOldName(t *testing.T) {
	for newName, oldName := range legacyTable {
		got, ok := Legacy(newName)
		if !ok || got != oldName {
			t.Errorf("Legacy(%q) = %q, %v; want %q", newName, got, ok, oldName)
		}
	}
}

func TestOldOnlyIsHonouredAndLoggedOnce(t *testing.T) {
	warnings := resetWarnings(t)
	for newName, oldName := range legacyTable {
		t.Setenv(newName, "")
		_ = os.Unsetenv(newName)
		t.Setenv(oldName, "old-value")
		if got := Getenv(newName); got != "old-value" {
			t.Errorf("old-only %s: Getenv(%s) = %q", oldName, newName, got)
		}
		if got := Getenv(newName); got != "old-value" {
			t.Errorf("second read of %s = %q", newName, got)
		}
	}
	if len(*warnings) != len(legacyTable) {
		t.Errorf("want one warning per old name (%d), got %d", len(legacyTable), len(*warnings))
	}
}

func TestNewOnlyIsHonouredWithoutWarning(t *testing.T) {
	warnings := resetWarnings(t)
	t.Setenv("GATEHOUSE_ADDR", "https://new.example")
	if got := Getenv("GATEHOUSE_ADDR"); got != "https://new.example" {
		t.Errorf("Getenv = %q", got)
	}
	if len(*warnings) != 0 {
		t.Errorf("new-only must not warn, got %v", *warnings)
	}
}

func TestBothSetNewWins(t *testing.T) {
	warnings := resetWarnings(t)
	t.Setenv("GATEHOUSE_ADDR", "https://new.example")
	t.Setenv("AGENT_VAULT_ADDR", "https://old.example")
	if got := Getenv("GATEHOUSE_ADDR"); got != "https://new.example" {
		t.Errorf("both set: Getenv = %q, want the new value", got)
	}
	if len(*warnings) != 0 {
		t.Errorf("both set must not warn, got %v", *warnings)
	}
}

func TestEmptyNewWinsOverOld(t *testing.T) {
	warnings := resetWarnings(t)
	t.Setenv("GATEHOUSE_ADDR", "")
	t.Setenv("AGENT_VAULT_ADDR", "https://old.example")
	if got := Getenv("GATEHOUSE_ADDR"); got != "" {
		t.Errorf("a set-but-empty new name must win, got %q", got)
	}
	if len(*warnings) != 0 {
		t.Errorf("unexpected warnings %v", *warnings)
	}
}

func TestUnsetReportsNotFound(t *testing.T) {
	resetWarnings(t)
	t.Setenv("GATEHOUSE_ADDR", "")
	if v, ok := Lookup("GATEHOUSE_ADDR"); v != "" || !ok {
		t.Errorf("set-but-empty Lookup = %q, %v", v, ok)
	}
	_ = os.Unsetenv("GATEHOUSE_ADDR")
	_ = os.Unsetenv("AGENT_VAULT_ADDR")
	if _, ok := Lookup("GATEHOUSE_ADDR"); ok {
		t.Error("unset must report not found")
	}
}

func TestOtherNamesPassThrough(t *testing.T) {
	warnings := resetWarnings(t)
	t.Setenv("DATABASE_URL", "postgres://x")
	t.Setenv("AGENT_VAULT_CA_FILE", "/old")
	t.Setenv("GATEHOUSE_CA_FILE", "")
	if got := Getenv("DATABASE_URL"); got != "postgres://x" {
		t.Errorf("DATABASE_URL = %q", got)
	}
	if got := Getenv("GATEHOUSE_CA_FILE"); got != "" {
		t.Errorf("native GATEHOUSE_CA_FILE must not fall back, got %q", got)
	}
	if len(*warnings) != 0 {
		t.Errorf("unexpected warnings %v", *warnings)
	}
}

func TestDynamicRatelimitNamesFallBack(t *testing.T) {
	resetWarnings(t)
	t.Setenv("AGENT_VAULT_RATELIMIT_AUTH_RATE", "7")
	if got := Getenv("GATEHOUSE_RATELIMIT_AUTH_RATE"); got != "7" {
		t.Errorf("Getenv = %q", got)
	}
}

func TestUnsetenvClearsBothNames(t *testing.T) {
	t.Setenv("GATEHOUSE_MASTER_PASSWORD", "a")
	t.Setenv("AGENT_VAULT_MASTER_PASSWORD", "b")
	if err := Unsetenv("GATEHOUSE_MASTER_PASSWORD"); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"GATEHOUSE_MASTER_PASSWORD", "AGENT_VAULT_MASTER_PASSWORD"} {
		if _, ok := os.LookupEnv(k); ok {
			t.Errorf("%s still set", k)
		}
	}
}

func TestEntriesCarryBothNames(t *testing.T) {
	got := Entries("GATEHOUSE_TOKEN", "tok")
	want := []string{"GATEHOUSE_TOKEN=tok", "AGENT_VAULT_TOKEN=tok"}
	if !slices.Equal(got, want) {
		t.Errorf("Entries = %v, want %v", got, want)
	}
	if got := Entries("GATEHOUSE_CA_FILE", "/ca"); !slices.Equal(got, []string{"GATEHOUSE_CA_FILE=/ca"}) {
		t.Errorf("native name must stay single, got %v", got)
	}
}

func TestKeysIncludeBothNames(t *testing.T) {
	k := Keys("GATEHOUSE_TOKEN")
	if _, ok := k["GATEHOUSE_TOKEN"]; !ok {
		t.Error("missing new name")
	}
	if _, ok := k["AGENT_VAULT_TOKEN"]; !ok {
		t.Error("missing old name")
	}
}
