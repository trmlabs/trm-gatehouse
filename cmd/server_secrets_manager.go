package cmd

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"

	"github.com/Infisical/agent-vault/internal/httpcatalog"
	"github.com/Infisical/agent-vault/internal/keywrap"
)

// secretsManagerSources serves the vendor-key mounts listed in AGENT_VAULT_SECRETS_MANAGER_MOUNTS from AWS Secrets Manager, and returns nil (Vault only) when it is unset.
func secretsManagerSources(ctx context.Context, getenv func(string) string, newClient func(context.Context, string) (httpcatalog.SecretsManagerAPI, error)) (map[string]httpcatalog.KeySource, error) {
	list := strings.TrimSpace(getenv("AGENT_VAULT_SECRETS_MANAGER_MOUNTS"))
	if list == "" {
		return nil, nil
	}
	region := strings.TrimSpace(getenv("AGENT_VAULT_SECRETS_MANAGER_REGION"))
	if region == "" {
		return nil, fmt.Errorf("AGENT_VAULT_SECRETS_MANAGER_MOUNTS requires AGENT_VAULT_SECRETS_MANAGER_REGION")
	}
	shared, err := vaultOnlyMounts(getenv)
	if err != nil {
		return nil, err
	}
	sources := map[string]httpcatalog.KeySource{}
	for _, mount := range strings.Split(list, ",") {
		mount = strings.TrimSpace(mount)
		if !httpcatalog.ValidMount(mount) {
			return nil, fmt.Errorf("AGENT_VAULT_SECRETS_MANAGER_MOUNTS has an invalid mount name")
		}
		if shared[mount] {
			return nil, fmt.Errorf("AGENT_VAULT_SECRETS_MANAGER_MOUNTS lists a mount that Vault-only settings also use")
		}
		sources[mount] = nil
	}
	if err := checkSecretsManagerFIPSRegion(region, getenv); err != nil {
		return nil, err
	}
	client, err := newClient(ctx, region)
	if err != nil {
		return nil, err
	}
	for mount := range sources {
		sources[mount] = httpcatalog.SecretsManagerSource{Client: client}
	}
	return sources, nil
}

// vaultOnlyMounts are the mounts set in the environment for the default key store, the audit key and the catalog; mounts a catalog entry names for client certificates or graph logins are not checked.
func vaultOnlyMounts(getenv func(string) string) (map[string]bool, error) {
	kv, err := kvMount(getenv)
	if err != nil {
		return nil, err
	}
	mounts := map[string]bool{kv: true}
	if m := getenv("AGENT_VAULT_AUDIT_HMAC_MOUNT"); m != "" {
		mounts[m] = true
	}
	for _, name := range []string{"AGENT_VAULT_CATALOG_VAULT_PATH", "AGENT_VAULT_CATALOG_VAULT_PREFIX"} {
		if m, _, ok := strings.Cut(getenv(name), "/"); ok {
			mounts[m] = true
		}
	}
	return mounts, nil
}

// secretsManagerFIPS uses the FIPS endpoint in us-gov regions and wherever the KMS FIPS setting asks for it, as the KMS client does.
func secretsManagerFIPS(region string, force bool) bool {
	return force || strings.HasPrefix(region, "us-gov-")
}

// newSecretsManagerClient uses only the default AWS credential chain, so workload identity supplies the credentials.
func newSecretsManagerClient(ctx context.Context, region string) (httpcatalog.SecretsManagerAPI, error) {
	kmsFIPS, err := strictBoolEnv(keywrap.EnvKMSFIPS)
	if err != nil {
		return nil, err
	}
	opts := []func(*config.LoadOptions) error{config.WithRegion(region)}
	if secretsManagerFIPS(region, kmsFIPS) {
		opts = append(opts, config.WithUseFIPSEndpoint(aws.FIPSEndpointStateEnabled))
	}
	cfg, err := config.LoadDefaultConfig(ctx, opts...)
	if err != nil {
		return nil, fmt.Errorf("loading AWS configuration: %w", err)
	}
	return secretsmanager.NewFromConfig(cfg), nil
}

// checkSecretsManagerFIPSRegion refuses a forced FIPS endpoint in a region that has none; Secrets Manager has them in US, Canada and GovCloud regions.
func checkSecretsManagerFIPSRegion(region string, getenv func(string) string) error {
	forced, err := strconv.ParseBool(getenv(keywrap.EnvKMSFIPS))
	if err != nil || !forced {
		return nil
	}
	for _, prefix := range []string{"us-", "ca-"} {
		if strings.HasPrefix(region, prefix) {
			return nil
		}
	}
	return fmt.Errorf("%s is true but AGENT_VAULT_SECRETS_MANAGER_REGION has no FIPS endpoint", keywrap.EnvKMSFIPS)
}
