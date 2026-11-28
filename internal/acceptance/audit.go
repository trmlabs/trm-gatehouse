package acceptance

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/Infisical/agent-vault/internal/auditchain"
)

const nameAudit = "audit"

// checkAudit looks for the rows the earlier checks must have caused in the retained export.
func checkAudit(ctx context.Context, cfg Config, started time.Time) Result {
	deadline := cfg.Now().Add(cfg.AuditWait)
	for {
		verdict := auditVerdict(cfg, started)
		if verdict.Pass || !cfg.Now().Before(deadline) {
			return verdict
		}
		select {
		case <-ctx.Done():
			return verdict
		case <-time.After(2 * time.Second):
		}
	}
}

func auditVerdict(cfg Config, started time.Time) Result {
	rows, err := readAuditRows(cfg.AuditFile)
	if err != nil {
		return fail(nameAudit, "%v", err)
	}
	since := started.Add(-time.Minute)
	var recent []auditchain.Row
	for _, r := range rows {
		if ts, err := time.Parse(time.RFC3339Nano, r.Time); err == nil && !ts.Before(since) && (cfg.Pool == "" || r.Pool == cfg.Pool || r.Pool == "") {
			recent = append(recent, r)
		}
	}
	seen := map[string]bool{}
	refusals := 0
	pods := fetchPods(recent, cfg)
	for _, r := range recent {
		isRefusal := pods[r.PodUID] && (r.Event == auditchain.EventDenied || (r.Event == auditchain.EventHTTPResponse && r.Outcome != "completed" && r.Outcome != "upstream_error"))
		if !isRefusal && (r.Event != auditchain.EventHTTPResponse || r.Outcome != "completed") {
			continue
		}
		key := fmt.Sprintf("%s/%d/%d", r.Replica, r.Boot, r.Seq)
		switch {
		case r.Seq == 0 || r.MAC == "":
			return fail(nameAudit, "a request row has no sequence number or MAC; the export is not the signed trail")
		case seen[key]:
			return fail(nameAudit, "sequence %d appears twice in one chain", r.Seq)
		}
		seen[key] = true
		if isRefusal {
			refusals++
		}
	}
	for _, repo := range cfg.AllowedRepos {
		if !hasFetch(recent, repo, cfg.Pool) {
			return fail(nameAudit, "no completed git.fetch row for %s among %d rows since the run began", repo, len(recent))
		}
	}
	if refusals < 2 {
		return fail(nameAudit, "found %d refusal rows since the run began, want at least 2 (denied clone, refused write)", refusals)
	}
	return pass(nameAudit, "%d rows since the run began: a completed fetch for each allowed repository and %d refusals, each with sequence and MAC", len(recent), refusals)
}

// fetchPods is the set of pods that fetched every allowed repository; refusals count only from them.
func fetchPods(rows []auditchain.Row, cfg Config) map[string]bool {
	pods := map[string]bool{}
	for _, r := range rows {
		if r.PodUID != "" && r.Operation == "git.fetch" && r.Outcome == "completed" && (cfg.Pool == "" || r.Pool == cfg.Pool) {
			pods[r.PodUID] = true
		}
	}
	return pods
}

func hasFetch(rows []auditchain.Row, repo, pool string) bool {
	for _, r := range rows {
		if r.Event == auditchain.EventHTTPResponse && r.Outcome == "completed" && r.Operation == "git.fetch" && strings.HasSuffix(r.Binding, "/"+repo) && (pool == "" || r.Pool == pool) {
			return true
		}
	}
	return false
}

// readAuditRows reads bare rows or Cloud Logging entries and ignores other lines.
func readAuditRows(path string) ([]auditchain.Row, error) {
	f, err := os.Open(path) // #nosec G304 -- the operator names the export
	if err != nil {
		return nil, fmt.Errorf("audit export unreadable: %v", err)
	}
	defer func() { _ = f.Close() }()
	var rows []auditchain.Row
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 1<<20), 16<<20)
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		var wrapped struct {
			JSONPayload json.RawMessage `json:"jsonPayload"`
		}
		if json.Unmarshal(line, &wrapped) == nil && len(wrapped.JSONPayload) > 0 {
			line = wrapped.JSONPayload
		}
		var row auditchain.Row
		if json.Unmarshal(line, &row) == nil && row.Type == auditchain.RowType {
			rows = append(rows, row)
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("audit export unreadable: %v", err)
	}
	if len(rows) == 0 {
		return nil, fmt.Errorf("audit export holds no %s rows", auditchain.RowType)
	}
	return rows, nil
}
