// Package acceptance checks a running Gatehouse deployment from inside a worker.
// Everything it needs to know about the deployment arrives in Config.
package acceptance

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Config names the deployment under test. Nothing in it is read from the environment here.
type Config struct {
	Broker          string   // proxy URL; the workload credential, if the broker needs one, goes in its user info
	CAFile          string   // extra PEM roots, normally the broker's CA
	Pool            string   // pool the worker belongs to; audit rows are matched on it when set
	GitHost         string   // host[:port] the allowed repositories live on
	AllowedRepos    []string // owner/name, each must clone
	DeniedRepo      string   // owner/name of a repository that exists but is not allowed
	LangfuseBase    string   // base URL of the Langfuse API as the worker would call it
	LangfuseHeaders []string // "Name: value" lines, such as an Authorization header holding a placeholder
	ReadPath        string
	WritePath       string
	AuditFile       string // newline-delimited audit export, bare or Cloud Logging entries
	AuditWait       time.Duration
	ScanDirs        []string // directories searched for credentials
	Env             []string // KEY=VALUE pairs searched for credentials
	AllowEnv        []string // variable names exempt from the environment check
	GitBinary       string
	Timeout         time.Duration
	Now             func() time.Time
}

// Result is one check's verdict and the reason for it.
type Result struct {
	Name   string
	Pass   bool
	Reason string
}

func pass(name, format string, a ...any) Result {
	return Result{Name: name, Pass: true, Reason: fmt.Sprintf(format, a...)}
}

func fail(name, format string, a ...any) Result {
	return Result{Name: name, Pass: false, Reason: fmt.Sprintf(format, a...)}
}

// Run executes the four checks in order and returns every result; it never stops at the first failure.
func Run(ctx context.Context, cfg Config) []Result {
	cfg = cfg.withDefaults()
	started := cfg.Now()
	return []Result{
		checkRepos(ctx, cfg),
		checkNoCredential(cfg),
		checkLangfuse(ctx, cfg),
		checkAudit(ctx, cfg, started),
	}
}

// Failed reports whether any result failed.
func Failed(results []Result) bool {
	for _, r := range results {
		if !r.Pass {
			return true
		}
	}
	return false
}

// Validate reports every missing or malformed input at once.
func (c Config) Validate() error {
	var problems []string
	if c.Broker == "" {
		problems = append(problems, "broker address is required")
	}
	if len(c.AllowedRepos) == 0 {
		problems = append(problems, "at least one allowed repository is required")
	}
	if c.DeniedRepo == "" {
		problems = append(problems, "a denied repository is required: one that exists but is not allowed")
	}
	for _, r := range append(append([]string{}, c.AllowedRepos...), c.DeniedRepo) {
		if r != "" && strings.Count(r, "/") != 1 {
			problems = append(problems, fmt.Sprintf("repository %q must be owner/name", r))
		}
	}
	if c.LangfuseBase == "" {
		problems = append(problems, "Langfuse base URL is required")
	}
	if c.AuditFile == "" {
		problems = append(problems, "audit export file is required")
	}
	if len(problems) > 0 {
		return errors.New(strings.Join(problems, "; "))
	}
	return nil
}

func (c Config) withDefaults() Config {
	if c.GitHost == "" {
		c.GitHost = "github.com"
	}
	if c.ReadPath == "" {
		c.ReadPath = "/api/public/projects"
	}
	if c.WritePath == "" {
		c.WritePath = "/api/public/ingestion"
	}
	if c.GitBinary == "" {
		c.GitBinary = "git"
	}
	if c.Timeout <= 0 {
		c.Timeout = 60 * time.Second
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	return c
}
