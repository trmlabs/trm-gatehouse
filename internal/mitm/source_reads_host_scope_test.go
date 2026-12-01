package mitm

import (
	"encoding/json"
	"net/http"
	"testing"
)

func TestAutomationGitHubLimitOnlyConstrainsPairedGitEntries(t *testing.T) {
	for _, tc := range []struct {
		name, service, reason string
		paired, listed, write bool
		status                int
	}{
		{name: "unpaired fetch", service: "git-upload-pack", listed: true, status: http.StatusOK},
		{name: "unpaired push", service: "git-receive-pack", listed: true, write: true, status: http.StatusOK},
		{name: "unpaired still needs entry", service: "git-upload-pack", status: http.StatusForbidden, reason: "automation_not_granted"},
		{name: "unpaired still needs write", service: "git-receive-pack", listed: true, status: http.StatusForbidden, reason: "automation_read_only"},
		{name: "paired fetch stays scoped", service: "git-upload-pack", paired: true, listed: true, status: http.StatusForbidden, reason: "automation_github_scope"},
		{name: "paired push stays scoped", service: "git-receive-pack", paired: true, listed: true, write: true, status: http.StatusForbidden, reason: "automation_github_scope"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newAutomationWriteFixtureWith(t, func(doc string) string {
				var body map[string]any
				if err := json.Unmarshal([]byte(sourceOnlyCatalog(doc)), &body); err != nil {
					t.Fatal(err)
				}
				entries := append(body["entries"].([]any), map[string]any{
					"name": "other-git", "host": "other.example.net", "kind": "git", "pools": []string{"pool-agent"},
					"git": map[string]any{"appID": 7, "installationID": 42, "repos": []any{
						map[string]any{"repo": "example-org/example-repo", "access": "write", "refPrefixes": []string{"refs/heads/factory/"}},
					}},
				})
				if tc.paired {
					entries = append(entries, map[string]any{
						"name": "other-api", "host": "api.other.example.net", "kind": "github-api", "pools": []string{"pool-agent"},
						"git": map[string]any{"appID": 7, "installationID": 42, "repos": []any{
							map[string]any{"repo": "example-org/example-repo", "access": "write", "operations": []string{"source.read"}},
						}},
					})
				}
				body["entries"] = entries
				for _, raw := range body["automations"].([]any) {
					a := raw.(map[string]any)
					if a["id"] != "auto-reader" {
						continue
					}
					// No Git operation is in this map: only paired GitHub hosts should be restricted by it.
					a["github"] = map[string]any{"example-org/example-repo": []string{"source.read"}}
					if tc.listed {
						a["entries"] = append(a["entries"].([]any), "other-git")
					}
					if tc.write {
						a["write"] = []string{"other-git"}
					}
				}
				out, err := json.Marshal(body)
				if err != nil {
					t.Fatal(err)
				}
				return string(out)
			})
			minted, received := f.counts()
			code, reason := f.send(t, "reader", "GET", "other.example.net", "/example-org/example-repo.git/info/refs?service="+tc.service, "")
			if code != tc.status || reason != tc.reason {
				t.Fatalf("other host: status=%d reason=%s, want status=%d reason=%s", code, reason, tc.status, tc.reason)
			}
			m, r := f.counts()
			if tc.status == http.StatusForbidden && (m != minted || r != received) {
				t.Fatalf("refused other-host request minted=%d upstream=%d", m-minted, r-received)
			}
			if tc.status == http.StatusOK && (m != minted+1 || r != received+1) {
				t.Fatalf("allowed other-host request minted=%d upstream=%d", m-minted, r-received)
			}
			code, reason = f.send(t, "reader", "GET", "example.com", "/example-org/example-repo.git/info/refs?service="+tc.service, "")
			if code != http.StatusForbidden || reason != "automation_github_scope" {
				t.Fatalf("original paired host: status=%d reason=%s", code, reason)
			}
			if afterMint, afterReceive := f.counts(); afterMint != m || afterReceive != r {
				t.Fatal("refused paired-host request reached credential minting or upstream")
			}
		})
	}
}

func TestAutomationGitHubLimitIncludesGitOnlyRepositoriesOnPairedHost(t *testing.T) {
	for _, tc := range []struct {
		name     string
		separate bool
	}{{name: "shared clone entry"}, {name: "separate clone entry", separate: true}} {
		t.Run(tc.name, func(t *testing.T) {
			f := newAutomationWriteFixtureWith(t, func(doc string) string {
				var body map[string]any
				if err := json.Unmarshal([]byte(sourceOnlyCatalog(doc)), &body); err != nil {
					t.Fatal(err)
				}
				entries := body["entries"].([]any)
				var gitOnly map[string]any
				for _, raw := range entries {
					entry := raw.(map[string]any)
					git := entry["git"].(map[string]any)
					kept := []any{}
					for _, repo := range git["repos"].([]any) {
						if repo.(map[string]any)["repo"] == "example-org/other" {
							if entry["kind"] == "github-api" {
								continue
							}
							if tc.separate {
								gitOnly = map[string]any{
									"name": "git-only-repo", "host": "example.com", "kind": "git", "pools": []string{"pool-agent"},
									"git": map[string]any{"appID": 7, "installationID": 42, "repos": []any{repo}},
								}
								continue
							}
						}
						kept = append(kept, repo)
					}
					git["repos"] = kept
				}
				if tc.separate {
					if gitOnly == nil {
						t.Fatal("missing Git-only repository fixture")
					}
					entries = append(entries, gitOnly)
					for _, raw := range body["automations"].([]any) {
						a := raw.(map[string]any)
						if a["id"] == "auto-reader" {
							a["entries"] = append(a["entries"].([]any), "git-only-repo")
						}
					}
				}
				body["entries"] = entries
				out, err := json.Marshal(body)
				if err != nil {
					t.Fatal(err)
				}
				return string(out)
			})
			code, reason := f.send(t, "reader", "GET", "example.com", "/example-org/other.git/info/refs?service=git-upload-pack", "")
			if code != http.StatusForbidden || reason != "automation_github_scope" {
				t.Fatalf("Git-only repository on a paired host: status=%d reason=%s", code, reason)
			}
			if minted, received := f.counts(); minted != 0 || received != 0 {
				t.Fatalf("unlisted Git-only repository minted=%d upstream=%d", minted, received)
			}
		})
	}
}
