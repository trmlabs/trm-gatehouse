// Package envcompat reads GATEHOUSE_* settings and still honours their old AGENT_VAULT_* names.
// A set new name wins, even when empty; an old-only name is logged once.
package envcompat

import (
	"log/slog"
	"os"
	"strings"
	"sync"
)

const (
	NewPrefix = "GATEHOUSE_"
	OldPrefix = "AGENT_VAULT_"
)

// native lists GATEHOUSE_* names that never had an AGENT_VAULT_ twin, so they get no fallback.
var native = map[string]struct{}{
	"GATEHOUSE_CA_FILE":           {},
	"GATEHOUSE_CA_SPKI":           {},
	"GATEHOUSE_HTTPS_PROXY":       {},
	"GATEHOUSE_ROLE":              {},
	"GATEHOUSE_TEMPORAL_CLI":      {},
	"GATEHOUSE_TEMPORAL_DEV_ADDR": {},
	"GATEHOUSE_TEMPORAL_PYTHON":   {},
}

var (
	lookup = os.LookupEnv
	warn   = func(oldName, newName string) {
		slog.Warn("environment variable uses its old name; the old name keeps working",
			"old", oldName, "use", newName)
	}
	warned sync.Map
)

// Legacy returns the AGENT_VAULT_ twin of a GATEHOUSE_ name.
func Legacy(name string) (string, bool) {
	if !strings.HasPrefix(name, NewPrefix) {
		return "", false
	}
	if _, ok := native[name]; ok {
		return "", false
	}
	return OldPrefix + strings.TrimPrefix(name, NewPrefix), true
}

// Lookup reads name, falling back to its AGENT_VAULT_ twin only when the new name is not set at all.
func Lookup(name string) (string, bool) {
	if v, ok := lookup(name); ok {
		return v, true
	}
	old, ok := Legacy(name)
	if !ok {
		return "", false
	}
	v, set := lookup(old)
	if !set {
		return "", false
	}
	if _, seen := warned.LoadOrStore(old, struct{}{}); !seen {
		warn(old, name)
	}
	return v, true
}

// Getenv is os.Getenv with the AGENT_VAULT_ fallback; other names pass straight through.
func Getenv(name string) string {
	v, _ := Lookup(name)
	return v
}

// Unsetenv clears name and its AGENT_VAULT_ twin.
func Unsetenv(name string) error {
	err := os.Unsetenv(name)
	if old, ok := Legacy(name); ok {
		if e := os.Unsetenv(old); err == nil {
			err = e
		}
	}
	return err
}

// Entries returns KEY=VALUE for the new name and, where one exists, the old name too.
func Entries(name, value string) []string {
	out := []string{name + "=" + value}
	if old, ok := Legacy(name); ok {
		out = append(out, old+"="+value)
	}
	return out
}

// Keys returns each name plus its AGENT_VAULT_ twin, as a set for stripping inherited env.
func Keys(names ...string) map[string]struct{} {
	m := make(map[string]struct{}, 2*len(names))
	for _, n := range names {
		m[n] = struct{}{}
		if old, ok := Legacy(n); ok {
			m[old] = struct{}{}
		}
	}
	return m
}
