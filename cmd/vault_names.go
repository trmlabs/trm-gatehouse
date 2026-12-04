package cmd

import (
	"fmt"

	"github.com/spf13/cobra"

	"github.com/trmlabs/trm-gatehouse/internal/envcompat"
	"github.com/trmlabs/trm-gatehouse/internal/httpcatalog"
)

// kvMountEnv names the KV v2 mount for the broker's own documents (audit HMAC key, GitHub App key fallback).
const (
	kvMountEnv     = "GATEHOUSE_KV_MOUNT"
	defaultKVMount = "gatehouse"
)

func kvMount(getenv func(string) string) (string, error) {
	mount := getenv(kvMountEnv)
	if mount == "" {
		return defaultKVMount, nil
	}
	if !httpcatalog.ValidMount(mount) {
		return "", fmt.Errorf("%s must be lower-case segments of letters, digits, _ and - joined by /", kvMountEnv)
	}
	return mount, nil
}

// catalogSettings applies every catalog setting: the environment, the naming rules and the size limits.
func catalogSettings(getenv func(string) string) error {
	if err := catalogEnvironment(getenv); err != nil {
		return err
	}
	if err := httpcatalog.SetKeyPrefix(getenv(httpcatalog.KeyPrefixEnv)); err != nil {
		return err
	}
	if err := httpcatalog.SetPoolKeys(getenv(httpcatalog.PoolKeysEnv)); err != nil {
		return err
	}
	if err := httpcatalog.SetSettingsMaxBytes(getenv(httpcatalog.SettingsMaxBytesEnv)); err != nil {
		return err
	}
	if err := httpcatalog.SetAutomationKeysMax(getenv(httpcatalog.AutomationKeysMaxEnv)); err != nil {
		return err
	}
	return httpcatalog.SetRolePattern(getenv(httpcatalog.RolePatternEnv))
}

// validateSettings reads naming settings from validate's flags, defaulting to the broker's own so validate applies the same rules.
func validateSettings(cmd *cobra.Command) func(string) string {
	flags := map[string]string{
		"GATEHOUSE_CATALOG_ENVIRONMENT":  "environment",
		httpcatalog.KeyPrefixEnv:         "key-prefix",
		httpcatalog.PoolKeysEnv:          "pool-keys",
		httpcatalog.RolePatternEnv:       "role-pattern",
		httpcatalog.SettingsMaxBytesEnv:  "settings-max-bytes",
		httpcatalog.AutomationKeysMaxEnv: "automation-keys-max",
	}
	return func(name string) string {
		value, _ := cmd.Flags().GetString(flags[name])
		return value
	}
}

func init() {
	f := brokerCatalogValidateCmd.Flags()
	f.String("key-prefix", envcompat.Getenv(httpcatalog.KeyPrefixEnv), "KV path every HTTP key must lie under; empty means "+httpcatalog.DefaultKeyPrefix)
	f.String("pool-keys", envcompat.Getenv(httpcatalog.PoolKeysEnv), "exact KV documents, mount:path#field joined by commas, a key may name outside the key prefix; empty allows none")
	f.String("role-pattern", envcompat.Getenv(httpcatalog.RolePatternEnv), "database role naming rule: a regular expression for the role before -readonly or -readwrite, with {environment}; empty means "+httpcatalog.DefaultRolePattern)
	f.String("automation-keys-max", envcompat.Getenv(httpcatalog.AutomationKeysMaxEnv), fmt.Sprintf("private keys (httpKeys and slackBindings) one Automation may list, and channels one Slack binding may list; empty means %d", httpcatalog.DefaultAutomationKeysMax))
	f.String("settings-max-bytes", envcompat.Getenv(httpcatalog.SettingsMaxBytesEnv), fmt.Sprintf("bytes one Automation's settings may hold, names and values together; empty means %d", httpcatalog.DefaultSettingsMaxBytes))
}
