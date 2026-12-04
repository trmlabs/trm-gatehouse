package mitm

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

func sourceOnlyCatalog(doc string) string {
	doc = strings.ReplaceAll(doc, `"pr.open","pr.read"`, `"source.read","graphql","pr.open","pr.read"`)
	doc = strings.Replace(doc, `"write":[]`, `"write":[],"github":{"example-org/example-repo":["source.read","git.fetch"]}`, 1)
	var body map[string]any
	if err := json.Unmarshal([]byte(doc), &body); err != nil {
		panic(err)
	}
	for _, raw := range body["entries"].([]any) {
		entry := raw.(map[string]any)
		git := entry["git"].(map[string]any)
		repos := git["repos"].([]any)
		other := map[string]any{}
		for k, v := range repos[0].(map[string]any) {
			other[k] = v
		}
		other["repo"] = "example-org/other"
		git["repos"] = append(repos, other)
	}
	out, err := json.Marshal(body)
	if err != nil {
		panic(err)
	}
	return string(out)
}

func TestAutomationSourceOnlyScopeBeforeTokenMint(t *testing.T) {
	f := newAutomationWriteFixtureWith(t, sourceOnlyCatalog)
	const sha = "0123456789abcdef0123456789abcdef01234567"
	for _, path := range []string{
		"git/ref/heads/staging", "git/commits/" + sha, "git/trees/" + sha + "?recursive=1", "git/blobs/" + sha,
		"commits?sha=" + sha + "&since=2026-11-23T00%3A00%3A00Z&per_page=20&page=1", "commits/" + sha,
	} {
		if code, reason := f.send(t, "reader", "GET", "api.example.com", "/repos/example-org/example-repo/"+path, ""); code != http.StatusOK || reason != "" {
			t.Fatalf("%s: status=%d reason=%s", path, code, reason)
		}
	}
	f.mu.Lock()
	for _, permissions := range f.permissions {
		if len(permissions) != 2 || permissions["contents"] != "read" || permissions["metadata"] != "read" {
			t.Errorf("source token permissions: %v", permissions)
		}
	}
	f.mu.Unlock()
	for _, tc := range []struct{ host, path, method, body string }{
		{"api.example.com", "/repos/example-org/other/git/blobs/" + sha, "GET", ""},
		{"api.example.com", "/repos/example-org/example-repo/pulls/12", "GET", ""},
		{"api.example.com", "/repos/example-org/example-repo/pulls", "POST", `{"head":"factory/new","base":"main","title":"t"}`},
		{"example.com", "/example-org/other.git/info/refs?service=git-upload-pack", "GET", ""},
		{"example.com", "/example-org/example-repo.git/info/refs?service=git-receive-pack", "GET", ""},
		{"api.example.com", "/graphql", "POST", `{"query":"query { repository(owner: \"example-org\", name: \"example-repo\") { name } }"}`},
	} {
		minted, received := f.counts()
		code, reason := f.send(t, "reader", tc.method, tc.host, tc.path, tc.body)
		if code != http.StatusForbidden || reason != "automation_github_scope" {
			t.Errorf("%s %s: status=%d reason=%s", tc.method, tc.path, code, reason)
		}
		m, r := f.counts()
		if m != minted || r != received {
			t.Errorf("refused request minted %d tokens and sent %d upstream requests", m-minted, r-received)
		}
	}
}

func TestSourceReadsStillRequireThePairedGitEntry(t *testing.T) {
	f := newAutomationWriteFixtureWith(t, func(doc string) string {
		return strings.Replace(sourceOnlyCatalog(doc), `"entries":["github","github-api"]`, `"entries":["github-api"]`, 1)
	})
	if code, reason := f.send(t, "reader", "GET", "api.example.com", "/repos/example-org/example-repo/git/ref/heads/main", ""); code != http.StatusForbidden || reason != "automation_not_granted" {
		t.Errorf("status=%d reason=%s", code, reason)
	}
	if m, r := f.counts(); m != 0 || r != 0 {
		t.Errorf("missing clone grant minted=%d upstream=%d", m, r)
	}
}

func TestAutomationGitHubLimitChecksGraphQLSelectedOperations(t *testing.T) {
	f := newAutomationWriteFixtureWith(t, func(doc string) string {
		return strings.Replace(sourceOnlyCatalog(doc), `["source.read","git.fetch"]`, `["graphql"]`, 1)
	})
	body := `{"query":"query { repository(owner: \"example-org\", name: \"example-repo\") { pullRequest(number: 12) { id } } }"}`
	code, reason := f.send(t, "reader", "POST", "api.example.com", "/graphql", body)
	if code != http.StatusForbidden || reason != "automation_github_scope" {
		t.Errorf("status=%d reason=%s", code, reason)
	}
	if m, r := f.counts(); m != 0 || r != 0 {
		t.Errorf("unlisted GraphQL operation minted=%d upstream=%d", m, r)
	}
}

func TestAutomationGitHubLimitChecksFetchSeparately(t *testing.T) {
	for _, allowed := range []bool{true, false} {
		f := newAutomationWriteFixtureWith(t, func(doc string) string {
			doc = sourceOnlyCatalog(doc)
			if !allowed {
				doc = strings.Replace(doc, `["source.read","git.fetch"]`, `["source.read"]`, 1)
			}
			return doc
		})
		code, reason := f.send(t, "reader", "GET", "example.com", "/example-org/example-repo.git/info/refs?service=git-upload-pack", "")
		if allowed && (code != http.StatusOK || reason != "") {
			t.Errorf("listed fetch: status=%d reason=%s", code, reason)
		}
		if !allowed {
			if code != http.StatusForbidden || reason != "automation_github_scope" {
				t.Errorf("unlisted fetch: status=%d reason=%s", code, reason)
			}
			if m, r := f.counts(); m != 0 || r != 0 {
				t.Errorf("unlisted fetch minted=%d upstream=%d", m, r)
			}
		}
	}
}

// The rate limit has no repository in its path, so an Automation limited to one repository is served through the repository its own limit allows.
func TestAutomationRateLimitUsesARepositoryTheLimitAllows(t *testing.T) {
	for _, tc := range []struct {
		name, limit string
		ok          bool
	}{
		{"limited to the second repository", `{"example-org/other":["actions.read"]}`, true},
		{"limited to the first repository", `{"example-org/example-repo":["actions.read"]}`, true},
		{"limited to neither", `{"example-org/elsewhere":["actions.read"]}`, false},
		{"limited to another operation", `{"example-org/other":["source.read"]}`, false},
	} {
		f := newAutomationWriteFixtureWith(t, func(doc string) string {
			doc = strings.ReplaceAll(sourceOnlyCatalog(doc), `"source.read","graphql"`, `"source.read","actions.read","graphql"`)
			return strings.Replace(doc, `"github":{"example-org/example-repo":["source.read","git.fetch"]}`, `"github":`+tc.limit, 1)
		})
		code, reason := f.send(t, "reader", "GET", "api.example.com", "/rate_limit", "")
		switch {
		case tc.ok && (code != http.StatusOK || reason != ""):
			t.Errorf("%s: status=%d reason=%s", tc.name, code, reason)
		case !tc.ok && (code != http.StatusForbidden || reason != "automation_github_scope"):
			t.Errorf("%s: status=%d reason=%s", tc.name, code, reason)
		}
		if m, r := f.counts(); !tc.ok && (m != 0 || r != 0) {
			t.Errorf("%s: refused request minted %d tokens and sent %d upstream requests", tc.name, m, r)
		}
	}
}
