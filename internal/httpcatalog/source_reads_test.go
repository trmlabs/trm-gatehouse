package httpcatalog

import (
	"errors"
	"strings"
	"testing"
)

const sourceObjectSHA = "0123456789abcdef0123456789abcdef01234567"

func TestGitHubSourceReads(t *testing.T) {
	entry := strings.Replace(apiEntry, `"access":"write"`, `"access":"write","operations":["source.read"]`, 1)
	c, err := Parse([]byte(`{"entries":[` + gitEntry + `,` + entry + `]}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{
		"git/ref/heads/staging", "git/ref/heads/main",
		"git/commits/" + sourceObjectSHA, "git/trees/" + sourceObjectSHA, "git/blobs/" + sourceObjectSHA,
		"commits", "commits/" + sourceObjectSHA,
	} {
		query := ""
		if strings.Contains(path, "trees/") {
			query = "recursive=1"
		}
		if path == "commits" {
			query = "sha=" + sourceObjectSHA + "&since=2026-11-23T00%3A00%3A00Z&per_page=20&page=1"
		}
		g, ok, err := c.GitHubAPIMatch("api.github.com", 443, "GET", "/repos/example-org/example-app/"+path, query, "pool-a")
		if !ok || err != nil || g.Operation != "source.read" || g.Permissions != "contents-read" || g.CloneEntry == nil || len(g.WriteEntries()) != 0 {
			t.Errorf("%s: ok=%v err=%v request=%+v", path, ok, err, g)
		}
	}
	for _, tc := range []struct{ method, path, query string }{
		{"POST", "git/blobs/" + sourceObjectSHA, ""},
		{"GET", "git/blobs/0123456", ""},
		{"GET", "git/commits/" + strings.ToUpper(sourceObjectSHA), ""},
		{"GET", "git/refs/heads/main", ""},
		{"GET", "git/ref/tags/v1", ""},
		{"GET", "git/ref/heads/..", ""},
		{"GET", "git/trees/" + sourceObjectSHA, "recursive=2"},
		{"GET", "git/trees/" + sourceObjectSHA, "recursive=1&recursive=1"},
		{"GET", "git/blobs/" + sourceObjectSHA, "ref=main"},
		{"GET", "pulls/1", ""},
		{"GET", "commits", ""},
		{"GET", "commits", "sha=main&since=2026-11-23T00%3A00%3A00Z&per_page=20&page=1"},
		{"GET", "commits", "sha=" + sourceObjectSHA + "&since=invalid&per_page=20&page=1"},
		{"GET", "commits", "sha=" + sourceObjectSHA + "&since=2026-11-23T00%3A00%3A00Z&per_page=21&page=1"},
		{"GET", "commits", "sha=" + sourceObjectSHA + "&since=2026-11-23T00%3A00%3A00Z&per_page=20&page=0"},
		{"GET", "commits", "sha=" + sourceObjectSHA + "&since=2026-11-23T00%3A00%3A00Z&per_page=20&page=10001"},
		{"GET", "commits", "sha=" + sourceObjectSHA + "&since=2026-11-23T00%3A00%3A00Z&per_page=20&page=1&page=2"},
		{"GET", "commits", "sha=" + sourceObjectSHA + "&since=2026-11-23T00%3A00%3A00Z&per_page=20&page=1&author=other"},
		{"GET", "commits/0123456", ""},
		{"GET", "commits/" + sourceObjectSHA, "per_page=20"},
		{"POST", "commits/" + sourceObjectSHA, ""},
	} {
		if _, _, err := c.GitHubAPIMatch("api.github.com", 443, tc.method, "/repos/example-org/example-app/"+tc.path, tc.query, "pool-a"); err == nil {
			t.Errorf("accepted %s %s?%s", tc.method, tc.path, tc.query)
		}
	}
	withoutClone, err := Parse([]byte(`{"entries":[` + entry + `]}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := withoutClone.GitHubAPIMatch("api.github.com", 443, "GET", "/repos/example-org/example-app/git/blobs/"+sourceObjectSHA, "", "pool-a"); !errors.Is(err, ErrUnlisted) {
		t.Errorf("source without clone grant: %v", err)
	}
}

func TestAutomationGitHubLimits(t *testing.T) {
	limited := strings.Replace(readerBlock, `"write":[]`, `"write":[],"github":{"example-org/example-app":["source.read","git.fetch"]}`, 1)
	c, err := Parse([]byte(writeGrantCatalog(limited)))
	if err != nil {
		t.Fatal(err)
	}
	a, _ := c.Automation("auto-reader")
	for _, tc := range []struct {
		repo, op string
		allowed  bool
	}{
		{"example-org/example-app", "source.read", true},
		{"example-org/example-app", "git.fetch", true},
		{"example-org/example-app", "pr.read", false},
		{"example-org/example-app", "graphql", false},
		{"example-org/example-app", "git.push", false},
		{"example-org/other", "source.read", false},
	} {
		if got := a.AllowsGitHub(tc.repo, tc.op); got != tc.allowed {
			t.Errorf("%s %s: %v", tc.repo, tc.op, got)
		}
	}
	for _, field := range []string{`null`, `{}`, `{"example-org/example-app":[]}`, `{"example-org/example-app":["unknown"]}`, `{"example-org/example-app":["source.read","source.read"]}`, `{"Example-Org/example-app":["source.read"]}`, `{"example-org/..":["source.read"]}`, `{"example-org/example-app":["source.read"],"example-org/example-app":["git.push"]}`} {
		doc := writeGrantCatalog(strings.Replace(readerBlock, `"write":[]`, `"write":[],"github":`+field, 1))
		if _, err := Parse([]byte(doc)); err == nil {
			t.Errorf("accepted github=%s", field)
		}
		partial, dropped, err := ParseTolerant([]byte(doc))
		if err != nil || partial.Automations() != 0 || !strings.Contains(droppedNames(dropped), "automation:auto-reader") {
			t.Errorf("tolerant github=%s kept=%d dropped=%s err=%v", field, partial.Automations(), droppedNames(dropped), err)
		}
	}
}
