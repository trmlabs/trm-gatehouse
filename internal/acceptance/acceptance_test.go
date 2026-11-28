package acceptance

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCredentialCheckNamesTheSourceNeverTheValue(t *testing.T) {
	dir := t.TempDir()
	secret := "ghp_" + strings.Repeat("Ab1", 12)
	if err := os.WriteFile(filepath.Join(dir, "notes"), []byte("token "+secret), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".netrc"), []byte("machine x login y password z"), 0o600); err != nil {
		t.Fatal(err)
	}
	r := checkNoCredential(Config{ScanDirs: []string{dir}, Env: []string{"DEPLOY_TOKEN=abcdefgh12345", "OK_TOKEN=__vault_OK__", "PATH=/bin"}})
	if r.Pass {
		t.Fatal("credentials were not found")
	}
	for _, want := range []string{"GitHub token", ".netrc", "DEPLOY_TOKEN"} {
		if !strings.Contains(r.Reason, want) {
			t.Errorf("reason %q lacks %q", r.Reason, want)
		}
	}
	if strings.Contains(r.Reason, secret) || strings.Contains(r.Reason, "abcdefgh12345") || strings.Contains(r.Reason, "OK_TOKEN") {
		t.Fatalf("reason leaks a value or flags a placeholder: %s", r.Reason)
	}
}

func TestCredentialCheckPassesOnACleanWorker(t *testing.T) {
	r := checkNoCredential(Config{ScanDirs: []string{t.TempDir()}, Env: []string{"HTTPS_PROXY=http://broker:1", "SKIPPED_TOKEN=abcdefgh12345"}, AllowEnv: []string{"SKIPPED_TOKEN"}})
	if !r.Pass {
		t.Fatal(r.Reason)
	}
}

func TestAuditRowsReadBareAndWrapped(t *testing.T) {
	path := filepath.Join(t.TempDir(), "export.jsonl")
	bare := `{"type":"gatehouse.audit.v1","event":"denied","seq":2,"mac":"m"}`
	wrapped := `{"jsonPayload":{"type":"gatehouse.audit.v1","event":"denied","seq":3,"mac":"m"}}`
	if err := os.WriteFile(path, []byte(bare+"\nnot json\n"+wrapped+"\n{\"type\":\"other\"}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rows, err := readAuditRows(path)
	if err != nil || len(rows) != 2 {
		t.Fatalf("rows=%d err=%v", len(rows), err)
	}
	if _, err := readAuditRows(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Fatal("a missing export passed")
	}
}

func TestValidateNamesEveryMissingInput(t *testing.T) {
	err := Config{AllowedRepos: []string{"not-a-repo"}}.Validate()
	if err == nil {
		t.Fatal("empty config validated")
	}
	for _, want := range []string{"broker", "denied", "owner/name", "Langfuse", "audit"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("%q lacks %q", err, want)
		}
	}
}

func TestCredentialCheckFailsWhenTheScanCannotRun(t *testing.T) {
	if r := checkNoCredential(Config{ScanDirs: []string{filepath.Join(t.TempDir(), "missing")}}); r.Pass {
		t.Fatal("a missing scan directory passed")
	}
}

func TestMalformedHeaderIsNotEchoed(t *testing.T) {
	_, _, err := send(t.Context(), nil, Config{LangfuseHeaders: []string{"sk-lf-" + strings.Repeat("a", 24)}}, "GET", "https://example.invalid/", "")
	if err == nil || strings.Contains(err.Error(), "sk-lf") {
		t.Fatalf("error %v", err)
	}
}
