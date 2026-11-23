package cmd

import (
	"context"
	"errors"
	"testing"

	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"

	"github.com/Infisical/agent-vault/internal/httpcatalog"
	"github.com/Infisical/agent-vault/internal/keywrap"
)

type unusedSM struct{}

func (unusedSM) GetSecretValue(context.Context, *secretsmanager.GetSecretValueInput, ...func(*secretsmanager.Options)) (*secretsmanager.GetSecretValueOutput, error) {
	return nil, errors.New("unused")
}

func TestSecretsManagerSourcesOffUnlessConfigured(t *testing.T) {
	calls := 0
	factory := func(_ context.Context, region string) (httpcatalog.SecretsManagerAPI, error) {
		calls++
		return unusedSM{}, nil
	}
	env := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

	for _, m := range []map[string]string{nil, {"AGENT_VAULT_SECRETS_MANAGER_REGION": "us-east-1"}, {"AGENT_VAULT_SECRETS_MANAGER_MOUNTS": "  "}} {
		if got, err := secretsManagerSources(context.Background(), env(m), factory); got != nil || err != nil || calls != 0 {
			t.Fatalf("unset: %v %v, client built %d times", got, err, calls)
		}
	}
	for name, m := range map[string]map[string]string{
		"no region":            {"AGENT_VAULT_SECRETS_MANAGER_MOUNTS": "aws-keys"},
		"bad mount":            {"AGENT_VAULT_SECRETS_MANAGER_MOUNTS": "aws-keys,../x", "AGENT_VAULT_SECRETS_MANAGER_REGION": "us-east-1"},
		"catalog mount":        {"AGENT_VAULT_SECRETS_MANAGER_MOUNTS": "keys", "AGENT_VAULT_SECRETS_MANAGER_REGION": "us-east-1", "AGENT_VAULT_CATALOG_VAULT_PATH": "keys/catalog"},
		"catalog prefix mount": {"AGENT_VAULT_SECRETS_MANAGER_MOUNTS": "keys", "AGENT_VAULT_SECRETS_MANAGER_REGION": "us-east-1", "AGENT_VAULT_CATALOG_VAULT_PREFIX": "keys/entries"},
		"audit key mount":      {"AGENT_VAULT_SECRETS_MANAGER_MOUNTS": "keys", "AGENT_VAULT_SECRETS_MANAGER_REGION": "us-east-1", "AGENT_VAULT_AUDIT_HMAC_MOUNT": "keys"},
		"default kv mount":     {"AGENT_VAULT_SECRETS_MANAGER_MOUNTS": defaultKVMount, "AGENT_VAULT_SECRETS_MANAGER_REGION": "us-east-1"},
		"configured kv mount":  {"AGENT_VAULT_SECRETS_MANAGER_MOUNTS": "keys", "AGENT_VAULT_SECRETS_MANAGER_REGION": "us-east-1", kvMountEnv: "keys"},
		"empty member":         {"AGENT_VAULT_SECRETS_MANAGER_MOUNTS": "aws-keys,", "AGENT_VAULT_SECRETS_MANAGER_REGION": "us-east-1"},
	} {
		if got, err := secretsManagerSources(context.Background(), env(m), factory); err == nil || got != nil || calls != 0 {
			t.Fatalf("%s: %v %v, client built %d times", name, got, err, calls)
		}
	}

	got, err := secretsManagerSources(context.Background(), env(map[string]string{"AGENT_VAULT_SECRETS_MANAGER_MOUNTS": "aws-keys, other-keys", "AGENT_VAULT_SECRETS_MANAGER_REGION": "us-east-1"}), factory)
	if err != nil || len(got) != 2 || calls != 1 {
		t.Fatalf("configured: %v %v, client built %d times", got, err, calls)
	}
	for _, mount := range []string{"aws-keys", "other-keys"} {
		if _, ok := got[mount].(httpcatalog.SecretsManagerSource); !ok {
			t.Fatalf("mount %s not served by Secrets Manager", mount)
		}
	}
}

func TestSecretsManagerFIPS(t *testing.T) {
	for _, c := range []struct {
		region string
		force  bool
		want   bool
	}{{"us-east-1", false, false}, {"us-east-1", true, true}, {"us-gov-west-1", false, true}} {
		if got := secretsManagerFIPS(c.region, c.force); got != c.want {
			t.Errorf("%s force=%v: got %v, want %v", c.region, c.force, got, c.want)
		}
	}
}

func TestForcedFIPSAcceptsRegionsWithAnEndpoint(t *testing.T) {
	env := func(k string) string {
		if k == keywrap.EnvKMSFIPS {
			return "true"
		}
		return ""
	}
	for region, ok := range map[string]bool{"us-east-1": true, "us-gov-west-1": true, "ca-central-1": true, "eu-west-1": false} {
		if err := checkSecretsManagerFIPSRegion(region, env); (err == nil) != ok {
			t.Errorf("%s: %v", region, err)
		}
	}
	if err := checkSecretsManagerFIPSRegion("eu-west-1", func(string) string { return "" }); err != nil {
		t.Errorf("FIPS not forced: %v", err)
	}
}
