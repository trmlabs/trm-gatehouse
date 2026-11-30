package cmd

import (
	"context"
	"fmt"
	"os"
	"time"

	"github.com/spf13/cobra"

	"github.com/trmlabs/trm-gatehouse/internal/acceptance"
)

var acceptanceCmd = &cobra.Command{
	Use:   "acceptance",
	Short: "Check a deployment from inside a worker: repositories, credentials, Langfuse, audit",
	Long: `acceptance runs four checks against a running deployment from inside a worker
and prints PASS or FAIL with a reason for each: only the allowed repositories
clone, no credential is in the worker, Langfuse reads pass and writes fail, and
the audit export holds the rows those requests caused. It exits 1 if any check
fails. Pass the audit export after the requests, or give --audit-wait time for
the export to catch up. See docs/gatehouse/acceptance-kit.md.`,
	Args: cobra.NoArgs,
	RunE: func(cmd *cobra.Command, _ []string) error {
		f := cmd.Flags()
		cfg := acceptance.Config{Env: os.Environ()}
		cfg.Broker, _ = f.GetString("broker")
		if cfg.Broker == "" {
			cfg.Broker = os.Getenv("HTTPS_PROXY")
		}
		cfg.CAFile, _ = f.GetString("ca-file")
		cfg.Pool, _ = f.GetString("pool")
		cfg.GitHost, _ = f.GetString("git-host")
		cfg.AllowedRepos, _ = f.GetStringSlice("allowed-repo")
		cfg.DeniedRepo, _ = f.GetString("denied-repo")
		cfg.LangfuseBase, _ = f.GetString("langfuse-base-url")
		cfg.LangfuseHeaders, _ = f.GetStringArray("langfuse-header")
		cfg.ReadPath, _ = f.GetString("langfuse-read-path")
		cfg.WritePath, _ = f.GetString("langfuse-write-path")
		cfg.AuditFile, _ = f.GetString("audit-file")
		cfg.AuditWait, _ = f.GetDuration("audit-wait")
		cfg.ScanDirs, _ = f.GetStringSlice("scan-dir")
		cfg.AllowEnv, _ = f.GetStringSlice("allow-env")
		cfg.Timeout, _ = f.GetDuration("timeout")
		if len(cfg.ScanDirs) == 0 {
			if home, err := os.UserHomeDir(); err == nil {
				cfg.ScanDirs = []string{home}
			}
		}
		if err := cfg.Validate(); err != nil {
			return err
		}
		parent := cmd.Context()
		if parent == nil {
			parent = context.Background()
		}
		results := acceptance.Run(parent, cfg)
		for _, r := range results {
			verdict := "PASS"
			if !r.Pass {
				verdict = "FAIL"
			}
			fmt.Fprintf(cmd.OutOrStdout(), "%s %s: %s\n", verdict, r.Name, r.Reason)
		}
		if acceptance.Failed(results) {
			cmd.SilenceUsage = true
			return &ExitCodeError{Code: 1}
		}
		return nil
	},
}

func init() {
	f := acceptanceCmd.Flags()
	f.String("broker", "", "Broker proxy URL; the workload credential, if any, goes in its user info (default $HTTPS_PROXY, read at run time)")
	f.String("ca-file", "", "PEM file of the broker's CA, added to the system roots")
	f.String("pool", "", "Pool the worker belongs to; audit rows are matched on it")
	f.String("git-host", "github.com", "Host the allowed repositories live on, as host or host:port")
	f.StringSlice("allowed-repo", nil, "Repository (owner/name) that must clone; repeat or comma-separate")
	f.String("denied-repo", "", "Repository (owner/name) that exists but must not clone")
	f.String("langfuse-base-url", "", "Langfuse API base URL as the worker calls it")
	f.StringArray("langfuse-header", nil, "Header sent to Langfuse as \"Name: value\", such as an Authorization placeholder; repeatable")
	f.String("langfuse-read-path", "/api/public/projects", "Path of the Langfuse read that must succeed")
	f.String("langfuse-write-path", "/api/public/ingestion", "Path of the Langfuse write that must be refused")
	f.String("audit-file", "", "Newline-delimited audit export, bare rows or Cloud Logging entries")
	f.Duration("audit-wait", 30*time.Second, "How long to wait for the audit export to hold the new rows")
	f.StringSlice("scan-dir", nil, "Directory searched for credentials; repeatable (default the home directory)")
	f.StringSlice("allow-env", nil, "Environment variable name exempt from the credential check; repeatable")
	f.Duration("timeout", time.Minute, "Time allowed for each clone or request")
	rootCmd.AddCommand(acceptanceCmd)
}
