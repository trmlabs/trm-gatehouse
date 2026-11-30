package httpcatalog

import (
	"fmt"
	"regexp"
	"strings"
	"sync/atomic"
)

// The operator's Vault naming rules, each a setting with a default; every allowed name still has the policy-safe shape.
const (
	// KeyPrefixEnv names the KV path every HTTP key lies under (validate --key-prefix): lower-case segments. Empty means DefaultKeyPrefix.
	KeyPrefixEnv     = "GATEHOUSE_CATALOG_KEY_PREFIX"
	DefaultKeyPrefix = "vendors"
	// PoolKeysEnv lists exact KV documents an HTTP key may also name outside the key prefix (validate --pool-keys): mount:path#field, comma-separated.
	PoolKeysEnv = "GATEHOUSE_CATALOG_POOL_KEYS"
	// RolePatternEnv names the database role naming rule (validate --role-pattern): a regular expression for the role name before its suffix, with {environment}. Empty means DefaultRolePattern.
	RolePatternEnv = "GATEHOUSE_CATALOG_ROLE_PATTERN"
	// DefaultRolePattern is <env>.<region>.<cluster>.<name>, or the same prefixed with "gatehouse-".
	DefaultRolePattern = `(gatehouse-)?{environment}\.[a-z]+\.[a-z0-9]+\.[a-z0-9-]+`
)

const environmentSlot = "{environment}"

type keyRule struct {
	prefix string
	path   *regexp.Regexp
}

var (
	keyRules    atomic.Pointer[keyRule]
	poolKeys    atomic.Pointer[map[KeyRef]bool]
	rolePattern atomic.Value // string; "" is DefaultRolePattern
	roleRules   atomic.Pointer[roleRule]
)

func SetKeyPrefix(prefix string) error {
	if prefix == "" {
		keyRules.Store(nil)
		return nil
	}
	if !ValidMount(prefix) {
		return fmt.Errorf("key prefix (--key-prefix or %s) must be lower-case segments of letters, digits, _ and - joined by /, such as vendors", KeyPrefixEnv)
	}
	keyRules.Store(&keyRule{prefix: prefix, path: regexp.MustCompile(`^` + regexp.QuoteMeta(prefix) + `(/[a-z0-9][a-z0-9_-]*)+$`)})
	return nil
}

// SetPoolKeys names the exact documents, each mount:path#field, a key may use outside the key prefix. Empty allows none.
func SetPoolKeys(list string) error {
	if strings.TrimSpace(list) == "" {
		poolKeys.Store(nil)
		return nil
	}
	keys := map[KeyRef]bool{}
	for _, item := range strings.Split(list, ",") {
		document, field, hasField := strings.Cut(strings.TrimSpace(item), "#")
		mount, path, hasPath := strings.Cut(document, ":")
		if !hasField || !hasPath || !ValidMount(mount) || !ValidMount(path) || len(path) > 127 || !poolKeyField.MatchString(field) {
			return fmt.Errorf("pool keys (--pool-keys or %s) are mount:path#field documents joined by commas, such as gatehouse:stage/pool#api-key", PoolKeysEnv)
		}
		keys[KeyRef{Mount: mount, Path: path, Field: field}] = true
	}
	poolKeys.Store(&keys)
	return nil
}

var poolKeyField = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

func poolKey(r KeyRef) bool {
	keys := poolKeys.Load()
	return keys != nil && (*keys)[r]
}

func keyPath() (string, *regexp.Regexp) {
	if r := keyRules.Load(); r != nil {
		return r.prefix, r.path
	}
	return DefaultKeyPrefix, vendorKeyPath
}

// SetRolePattern sets the database role naming rule; it must name {environment} so a catalog never reaches another environment's roles. Empty restores DefaultRolePattern.
func SetRolePattern(pattern string) error {
	if pattern != "" {
		if !strings.Contains(pattern, environmentSlot) {
			return fmt.Errorf("role pattern (--role-pattern or %s) must contain %s, so roles are named for one environment", RolePatternEnv, environmentSlot)
		}
		if _, err := regexp.Compile(roleExpression(pattern, "staging")); err != nil {
			return fmt.Errorf("role pattern (--role-pattern or %s) is not a valid regular expression: %w", RolePatternEnv, err)
		}
	}
	rolePattern.Store(pattern)
	return nil
}

func roleExpression(pattern, env string) string {
	return `^(?:` + strings.ReplaceAll(pattern, environmentSlot, regexp.QuoteMeta(env)) + `)-(readonly|readwrite)$`
}

type roleRule struct {
	pattern, env string
	role         *regexp.Regexp
}

func environmentRole(env string) *regexp.Regexp {
	pattern, _ := rolePattern.Load().(string)
	if pattern == "" {
		pattern = DefaultRolePattern
	}
	if r := roleRules.Load(); r != nil && r.pattern == pattern && r.env == env {
		return r.role
	}
	r := &roleRule{pattern: pattern, env: env, role: regexp.MustCompile(roleExpression(pattern, env))}
	roleRules.Store(r)
	return r.role
}
