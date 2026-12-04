package httpcatalog

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

const gitEntry = `{"name":"github","host":"github.com","kind":"git","pools":["pool-a"],
	"git":{"appID":7,"installationID":42,"repos":[
		{"repo":"Example-Org/example-app","access":"write","refPrefixes":["refs/heads/cursor/"]},
		{"repo":"example-org/docs","access":"read"}]}}`

func TestGitEntriesParseAndReject(t *testing.T) {
	c, err := Parse([]byte(`{"entries":[` + gitEntry + `]}`))
	if err != nil {
		t.Fatal(err)
	}
	e := c.Entries()[0]
	if e.Git.Repos[0].Repo != "example-org/example-app" || e.MaxRequestBytes != 1<<30 || e.MaxResponseBytes != 4<<30 || !c.HasHost("github.com", 443) {
		t.Fatalf("normalized: %+v", e)
	}
	for name, doc := range map[string]string{
		"header fields":      strings.Replace(gitEntry, `"kind":"git"`, `"kind":"git","header":"Authorization"`, 1),
		"no app":             strings.Replace(gitEntry, `"appID":7`, `"appID":0`, 1),
		"bad access":         strings.Replace(gitEntry, `"access":"read"`, `"access":"admin"`, 1),
		"read with prefixes": strings.Replace(gitEntry, `"access":"read"`, `"access":"read","refPrefixes":["refs/heads/x/"]`, 1),
		"bad ref prefix":     strings.Replace(gitEntry, `refs/heads/cursor/`, `heads/cursor`, 1),
		"traversal repo":     strings.Replace(gitEntry, `example-org/docs`, `example-org/..`, 1),
		"dot git repo":       strings.Replace(gitEntry, `example-org/docs`, `example-org/docs.git`, 1),
		"duplicate repo":     strings.Replace(gitEntry, `example-org/docs`, `example-org/example-app`, 1),
		"unknown kind":       strings.Replace(gitEntry, `"kind":"git"`, `"kind":"ssh"`, 1),
		"git without kind":   strings.Replace(gitEntry, `"kind":"git",`, ``, 1),
	} {
		if _, err := Parse([]byte(`{"entries":[` + doc + `]}`)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	header := strings.Replace(validEntry, `"serpapi.com"`, `"github.com"`, 1)
	if _, err := Parse([]byte(`{"entries":[` + gitEntry + `,` + header + `]}`)); err == nil {
		t.Error("git and header entries mixed on one host")
	}
	twin := strings.Replace(strings.Replace(gitEntry, `"github"`, `"github-2"`, 1), `example-org/docs`, `example-org/other`, 1)
	if _, err := Parse([]byte(`{"entries":[` + gitEntry + `,` + twin + `]}`)); err == nil {
		t.Error("a repository bound twice")
	}
}

func TestGitMatchEndpointsAndAccess(t *testing.T) {
	c, err := Parse([]byte(`{"entries":[` + gitEntry + `,` + validEntry + `]}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		method, path, query, pool, repo string
		write                           bool
		err                             error
	}{
		{"GET", "/example-org/example-app.git/info/refs", "service=git-upload-pack", "pool-a", "example-org/example-app", false, nil},
		{"POST", "/Example-Org/example-app/git-upload-pack", "", "pool-a", "example-org/example-app", false, nil},
		{"GET", "/example-org/example-app.git/info/refs", "service=git-receive-pack", "pool-a", "example-org/example-app", true, nil},
		{"POST", "/example-org/example-app.git/git-receive-pack", "", "pool-a", "example-org/example-app", true, nil},
		{"POST", "/example-org/docs.git/git-upload-pack", "", "pool-a", "example-org/docs", false, nil},
		{"POST", "/example-org/docs.git/git-receive-pack", "", "pool-a", "example-org/docs", true, ErrReadOnly},
		{"GET", "/example-org/docs.git/info/refs", "service=git-receive-pack", "pool-a", "example-org/docs", true, ErrReadOnly},
		{"POST", "/example-org/example-app.git/git-upload-pack", "", "pool-b", "example-org/example-app", false, ErrPool},
		{"POST", "/example-org/secret.git/git-upload-pack", "", "pool-a", "", false, ErrUnlisted},
		{"GET", "/example-org/example-app.git/info/refs", "service=git-upload-pack&x=1", "pool-a", "", false, ErrUnlisted},
		{"GET", "/example-org/example-app.git/info/lfs/objects/batch", "", "pool-a", "", false, ErrUnlisted},
		{"GET", "/example-org/example-app.git/git-upload-pack", "", "pool-a", "", false, ErrMethod},
		{"GET", "/example-org/example-app", "", "pool-a", "", false, ErrUnlisted},
	} {
		got, ok, err := c.GitMatch("github.com", 443, tc.method, tc.path, tc.query, tc.pool)
		if !ok || !errors.Is(err, tc.err) || (tc.repo != "" && (got.Repo.Repo != tc.repo || got.Write != tc.write)) {
			t.Errorf("%s %s?%s: ok=%v repo=%q write=%v err=%v", tc.method, tc.path, tc.query, ok, got.Repo.Repo, got.Write, err)
		}
	}
	if _, ok, _ := c.GitMatch("serpapi.com", 443, "GET", "/search", "", "pool-a"); ok {
		t.Fatal("header host routed to git")
	}
	if e, err := c.Match("github.com", 443, "POST", "/example-org/example-app.git/git-upload-pack", "pool-a"); e != nil || !errors.Is(err, ErrUnlisted) {
		t.Fatal("git entry matched as a header entry")
	}
}

const apiEntry = `{"name":"github-api","host":"api.github.com","kind":"github-api","pools":["pool-a"],
	"git":{"appID":7,"installationID":42,"repos":[{"repo":"example-org/example-app","access":"write"}]}}`

func TestGitHubReadOnlyAPIEntries(t *testing.T) {
	api := strings.Replace(apiEntry, `"access":"write"`, `"access":"read","operations":["source.read","pr.read","pr.list"]`, 1)
	git := strings.Replace(gitEntry, `"access":"write","refPrefixes":["refs/heads/cursor/"]`, `"access":"read"`, 1)
	doc := []byte(`{"entries":[` + git + `,` + api + `]}`)
	c, err := Parse(doc)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ path, operation string }{
		{"pulls", "pr.list"},
		{"pulls/1", "pr.read"},
		{"git/blobs/" + sourceObjectSHA, "source.read"},
	} {
		g, ok, err := c.GitHubAPIMatch("api.github.com", 443, "GET", "/repos/example-org/example-app/"+tc.path, "", "pool-a")
		if !ok || err != nil || g.Operation != tc.operation || g.Repo.Access != "read" || g.Write {
			t.Errorf("%s: ok=%v err=%v request=%+v", tc.path, ok, err, g)
		}
	}
	for _, tc := range []struct{ method, path string }{
		{"POST", "pulls"}, {"POST", "issues/1/comments"}, {"PATCH", "pulls/1"},
		{"POST", "issues/1/labels"}, {"POST", "pulls/1/ready"}, {"POST", "dispatches"},
		{"PUT", "pulls/1/update-branch"}, {"POST", "actions/runs/1/rerun"},
		{"POST", "actions/runs/1/rerun-failed-jobs"},
	} {
		if _, _, err := c.GitHubAPIMatch("api.github.com", 443, tc.method, "/repos/example-org/example-app/"+tc.path, "", "pool-a"); err == nil {
			t.Errorf("accepted %s %s", tc.method, tc.path)
		}
	}
	if _, _, err := c.GitMatch("github.com", 443, "POST", "/example-org/example-app/git-receive-pack", "", "pool-a"); !errors.Is(err, ErrReadOnly) {
		t.Errorf("push to read-only clone entry: %v", err)
	}
	if _, _, err := c.GitHubAPIMatch("api.github.com", 443, "GET", "/repos/example-org/example-app/pulls/1", "", "pool-b"); !errors.Is(err, ErrPool) {
		t.Errorf("ungranted pool: %v", err)
	}
	withoutClone, err := Parse([]byte(`{"entries":[` + api + `]}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := withoutClone.GitHubAPIMatch("api.github.com", 443, "GET", "/repos/example-org/example-app/git/blobs/"+sourceObjectSHA, "", "pool-a"); !errors.Is(err, ErrUnlisted) {
		t.Errorf("source without clone grant: %v", err)
	}
	partial, dropped, err := ParseTolerant(doc)
	if err != nil || len(dropped) != 0 || len(partial.Entries()) != 2 {
		t.Errorf("tolerant read-only load: entries=%d dropped=%v err=%v", len(partial.Entries()), dropped, err)
	}
}

func TestGitHubReadOnlyAPIRejectsWrites(t *testing.T) {
	for _, op := range []string{"pr.open", "pr.comment", "pr.edit", "pr.label", "pr.ready", "dispatch", "pr.update_branch", "actions.rerun", "actions.rerun_failed"} {
		t.Run(op, func(t *testing.T) {
			fields := `,"operations":["` + op + `"]`
			switch op {
			case "pr.label":
				fields += `,"labels":["preview"]`
			case "dispatch":
				fields += `,"dispatchEvents":["build"]`
			}
			write := strings.Replace(apiEntry, `"access":"write"`, `"access":"write"`+fields, 1)
			if _, err := Parse([]byte(`{"entries":[` + write + `]}`)); err != nil {
				t.Fatalf("write-enabled control: %v", err)
			}
			read := strings.Replace(write, `"access":"write"`, `"access":"read"`, 1)
			if _, err := Parse([]byte(`{"entries":[` + read + `]}`)); err == nil {
				t.Fatalf("read-only entry accepted write operation %s", op)
			}
			partial, dropped, err := ParseTolerant([]byte(`{"entries":[` + validEntry + `,` + read + `]}`))
			if err != nil || len(partial.Entries()) != 1 || len(dropped) != 1 || dropped[0].Name != "github-api" {
				t.Errorf("tolerant write grant: entries=%d dropped=%v err=%v", len(partial.Entries()), dropped, err)
			}
		})
	}
}

func TestGitHubReadOnlyAPIRequiresOperations(t *testing.T) {
	for _, field := range []string{"", `,"operations":null`, `,"operations":[]`} {
		read := strings.Replace(apiEntry, `"access":"write"`, `"access":"read"`+field, 1)
		_, err := Parse([]byte(`{"entries":[` + read + `]}`))
		if err == nil || !strings.Contains(err.Error(), "needs explicit read-only operations") {
			t.Fatalf("operations %q: %v", field, err)
		}
	}
}

func TestGitHubAPIEntries(t *testing.T) {
	c, err := Parse([]byte(`{"entries":[` + gitEntry + `,` + apiEntry + `]}`))
	if err != nil {
		t.Fatal(err)
	}
	if e := c.Entries()[1]; e.MaxRequestBytes != 1<<20 || e.MaxResponseBytes != 4<<30 {
		t.Fatalf("api limits: %d %d", e.MaxRequestBytes, e.MaxResponseBytes)
	}
	for name, doc := range map[string]string{
		"read with defaults":  strings.Replace(apiEntry, `"access":"write"`, `"access":"read"`, 1),
		"read with null":      strings.Replace(apiEntry, `"access":"write"`, `"access":"read","operations":null`, 1),
		"read with empty":     strings.Replace(apiEntry, `"access":"write"`, `"access":"read","operations":[]`, 1),
		"read with mixed ops": strings.Replace(apiEntry, `"access":"write"`, `"access":"read","operations":["pr.read","pr.comment"]`, 1),
		"read with pool write": strings.Replace(apiEntry, `"access":"write"`,
			`"access":"read","operations":["pr.read"],"poolOperations":{"pool-a":["pr.comment"]}`, 1),
		"ref prefixes": strings.Replace(apiEntry, `"access":"write"`, `"access":"write","refPrefixes":["refs/heads/x/"]`, 1),
		"large body":   strings.Replace(apiEntry, `"pools"`, `"maxRequestBytes":33554432,"pools"`, 1),
	} {
		if _, err := Parse([]byte(`{"entries":[` + doc + `]}`)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	for _, tc := range []struct {
		method, path, query, pool string
		err                       error
	}{
		{"POST", "/repos/example-org/example-app/pulls", "", "pool-a", nil},
		{"POST", "/repos/Example-Org/example-app/issues/12/comments", "", "pool-a", nil},
		{"POST", "/repos/example-org/example-app/pulls/12/comments", "", "pool-a", nil},
		{"POST", "/repos/example-org/example-app/pulls/12/comments/99/replies", "", "pool-a", nil},
		{"POST", "/repos/example-org/example-app/pulls/12/reviews", "", "pool-a", ErrMethod},
		{"PUT", "/repos/example-org/example-app/pulls/12/merge", "", "pool-a", ErrUnlisted},
		{"POST", "/repos/example-org/example-app/issues/abc/comments", "", "pool-a", ErrUnlisted},
		{"POST", "/repos/example-org/example-app/git/refs", "", "pool-a", ErrUnlisted},
		{"POST", "/repos/example-org/other/pulls", "", "pool-a", ErrUnlisted},
		{"POST", "/repos/example-org/example-app/pulls", "per_page=1", "pool-a", ErrUnlisted},
		{"GET", "/repos/example-org/example-app/pulls", "", "pool-a", ErrMethod},
		{"DELETE", "/repos/example-org/example-app/pulls", "", "pool-a", ErrMethod},
		{"GET", "/repos/example-org/example-app/pulls/12", "", "pool-a", nil},
		{"PATCH", "/repos/example-org/example-app/pulls/12", "", "pool-a", ErrMethod},
		{"POST", "/repos/example-org/example-app/pulls/12/ready", "", "pool-a", ErrUnlisted},
		{"GET", "/repos/example-org/example-app/issues/12/comments", "", "pool-a", nil},
		{"PATCH", "/repos/example-org/example-app/issues/comments/5", "", "pool-a", ErrMethod},
		{"GET", "/repos/example-org/example-app/issues/comments/5", "", "pool-a", nil},
		{"GET", "/repos/example-org/example-app/issues/12/labels", "", "pool-a", nil},
		{"POST", "/repos/example-org/example-app/issues/12/labels", "", "pool-a", ErrMethod},
		{"POST", "/repos/example-org/example-app/dispatches", "", "pool-a", ErrUnlisted},
		{"GET", "/repos/example-org/example-app/actions/runs", "", "pool-a", ErrUnlisted},
		{"GET", "/repos/example-org/example-app/deployments", "", "pool-a", ErrUnlisted},
		{"PATCH", "/repos/example-org/example-app/issues/12", "", "pool-a", ErrUnlisted},
		{"GET", "/repos/example-org/example-app/pulls/12/files", "", "pool-a", nil},
		{"GET", "/repos/example-org/example-app/compare/main...feature", "", "pool-a", nil},
		{"GET", "/repos/example-org/example-app/commits/abc1234/status", "", "pool-a", ErrUnlisted},
		{"GET", "/repos/example-org/example-app/check-runs/9/annotations", "", "pool-a", ErrUnlisted},
		{"POST", "/repos/example-org/example-app/pulls", "", "pool-b", ErrPool},
		{"POST", "/user/repos", "", "pool-a", ErrUnlisted},
	} {
		if _, ok, err := c.GitHubAPIMatch("api.github.com", 443, tc.method, tc.path, tc.query, tc.pool); !ok || !errors.Is(err, tc.err) {
			t.Errorf("%s %s: ok=%v err=%v", tc.method, tc.path, ok, err)
		}
	}
	if _, ok, _ := c.GitHubAPIMatch("github.com", 443, "POST", "/repos/example-org/example-app/pulls", "", "pool-a"); ok {
		t.Fatal("git host routed to the API")
	}
	if m, _, _ := c.GitHubAPIMatch("api.github.com", 443, "POST", "/repos/example-org/example-app/pulls", "", "pool-a"); !m.OpensPullRequest || fmt.Sprint(m.HeadPrefixes) != "[cursor/]" {
		t.Fatalf("create: %+v", m)
	}
	if m, _, _ := c.GitHubAPIMatch("api.github.com", 443, "POST", "/repos/example-org/example-app/issues/7/comments", "", "pool-a"); m.OpensPullRequest || m.CommentsOn != 7 || fmt.Sprint(m.HeadPrefixes) != "[cursor/]" {
		t.Fatalf("comment: %+v", m)
	}
	if m, _, _ := c.GitHubAPIMatch("api.github.com", 443, "POST", "/repos/example-org/example-app/pulls/8/comments/99/replies", "", "pool-a"); m.CommentsOn != 8 {
		t.Fatalf("reply: %+v", m)
	}
	if _, _, err := c.GitHubAPIMatch("api.github.com", 443, "POST", "/repos/example-org/example-app/issues/007/comments", "", "pool-a"); !errors.Is(err, ErrUnlisted) {
		t.Fatalf("a padded number matched: %v", err)
	}
	if m, _, _ := c.GitHubAPIMatch("api.github.com", 443, "GET", "/repos/example-org/example-app/pulls/1", "", "pool-a"); m.Write {
		t.Fatalf("read marked as a write: %+v", m)
	}
	alone, err := Parse([]byte(`{"entries":[` + apiEntry + `]}`))
	if err != nil {
		t.Fatal(err)
	}
	if m, _, _ := alone.GitHubAPIMatch("api.github.com", 443, "POST", "/repos/example-org/example-app/pulls", "", "pool-a"); !m.OpensPullRequest || len(m.HeadPrefixes) != 0 {
		t.Fatalf("no git entry: %+v", m)
	}
}

func TestGitHubAPIRepositoryGrants(t *testing.T) {
	granted := strings.Replace(apiEntry, `"access":"write"`, `"access":"write","operations":["pr.open","pr.read","pr.list","pr.comment","pr.edit","pr.label","pr.ready","dispatch","actions.read","deployments.read"],"pullRequestPrefixes":["factory/"],"labels":["preview"],"dispatchEvents":["preview-build"]`, 1)
	c, err := Parse([]byte(`{"entries":[` + gitEntry + `,` + granted + `]}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		method, path, query, route, permissions string
		download                                bool
		err                                     error
	}{
		{"GET", "/repos/example-org/example-app/pulls", "head=example-org:factory/x&state=open", "list-pulls", "pull-requests", false, nil},
		{"GET", "/repos/example-org/example-app/pulls", "q=x", "", "", false, ErrUnlisted},
		{"GET", "/repos/example-org/example-app/issues/12/comments", "per_page=100&page=2", "list-comments", "pull-requests", false, nil},
		{"GET", "/repos/example-org/example-app/pulls/12/comments", "per_page=100&sort=created&direction=asc", "list-review-comments", "pull-requests", false, nil},
		{"GET", "/repos/example-org/example-app/pulls/12/comments", "state=open", "", "", false, ErrUnlisted},
		{"GET", "/repos/example-org/example-app/pulls/12/reviews", "per_page=100&page=2", "list-reviews", "pull-requests", false, nil},
		{"GET", "/repos/example-org/example-app/pulls/12/reviews/5/comments", "per_page=100", "list-review-thread-comments", "pull-requests", false, nil},
		{"GET", "/repos/example-org/example-app/pulls/12/reviews/0/comments", "", "", "", false, ErrUnlisted},
		{"POST", "/repos/example-org/example-app/pulls/12/reviews", "", "", "", false, ErrMethod},
		{"DELETE", "/repos/example-org/example-app/pulls/12/reviews/5", "", "", "", false, ErrUnlisted},
		{"PATCH", "/repos/example-org/example-app/pulls/12", "", "edit-pull", "pull-requests", false, nil},
		{"PATCH", "/repos/example-org/example-app/issues/comments/5", "", "edit-comment", "pull-requests", false, nil},
		{"GET", "/repos/example-org/example-app/issues/comments/5", "", "read-comment", "pull-requests", false, nil},
		{"POST", "/repos/example-org/example-app/pulls/12/ready", "", "ready", "update-branch", false, nil},
		{"POST", "/repos/example-org/example-app/issues/12/labels", "", "label", "pull-requests", false, nil},
		{"POST", "/repos/example-org/example-app/dispatches", "", "dispatch", "contents-write", false, nil},
		{"GET", "/repos/example-org/example-app/actions/runs", "head_sha=abc&per_page=5", "actions", "actions", false, nil},
		{"GET", "/repos/example-org/example-app/actions/workflows/eval-replay.yml/runs", "branch=main", "actions", "actions", false, nil},
		{"GET", "/repos/example-org/example-app/actions/workflows/123/runs", "", "actions", "actions", false, nil},
		{"GET", "/repos/example-org/example-app/actions/runs/9/jobs", "", "actions", "actions", false, nil},
		{"GET", "/repos/example-org/example-app/actions/runs/9/artifacts", "name=results", "actions", "actions", false, nil},
		{"GET", "/repos/example-org/example-app/actions/runs/9/logs", "", "actions-download", "actions", true, nil},
		{"GET", "/repos/example-org/example-app/actions/jobs/9/logs", "", "actions-download", "actions", true, nil},
		{"GET", "/repos/example-org/example-app/actions/artifacts/9/zip", "", "actions-download", "actions", true, nil},
		{"GET", "/repos/example-org/example-app/deployments", "environment=preview-1&sha=abc", "deployments", "deployments", false, nil},
		{"GET", "/repos/example-org/example-app/deployments/4/statuses", "", "deployments", "deployments", false, nil},
		{"GET", "/repos/example-org/example-app/actions/runs/9", "exclude_pull_requests=true", "actions", "actions", false, nil},
		{"GET", "/repos/example-org/example-app/actions/workflows/ci.yml", "", "actions", "actions", false, nil},
		{"GET", "/repos/example-org/example-app/actions/workflows/1234", "", "actions", "actions", false, nil},
		{"GET", "/repos/example-org/example-app/commits/0123456789abcdef0123456789abcdef01234567/status", "", "statuses", "statuses", false, nil},
		{"GET", "/repos/example-org/example-app/commits/0123abc/statuses", "per_page=100", "statuses", "statuses", false, nil},
		{"GET", "/repos/example-org/example-app/commits/0123abc/check-runs", "check_name=unit&filter=latest&per_page=100", "check-runs", "checks", false, nil},
		{"GET", "/repos/example-org/example-app/commits/0123abc/check-runs", "check_name=build+%28ubuntu-latest%29", "check-runs", "checks", false, nil},
		{"GET", "/repos/example-org/example-app/check-runs/9", "", "check-run", "checks", false, nil},
		{"GET", "/repos/example-org/example-app/check-runs/9/annotations", "per_page=100", "check-annotations", "checks", false, nil},
		{"GET", "/repos/example-org/example-app/pulls/12/files", "per_page=100&page=2", "pull-files", "pull-requests", false, nil},
		{"GET", "/repos/example-org/example-app/compare/staging...0123abc", "", "compare", "pull-requests", false, nil},
		{"GET", "/repos/example-org/example-app/compare/main...staging", "per_page=1", "compare", "pull-requests", false, nil},
		{"GET", "/repos/example-org/example-app/compare/staging..0123abc", "", "", "", false, ErrUnlisted},
		{"GET", "/repos/example-org/example-app/compare/a....b", "", "", "", false, ErrUnlisted},
		{"GET", "/repos/example-org/example-app/compare/staging...", "", "", "", false, ErrUnlisted},
		{"GET", "/repos/example-org/example-app/commits/main/status", "", "", "", false, ErrUnlisted},
		{"GET", "/repos/example-org/example-app/commits/0123abc", "", "", "", false, ErrUnlisted},
		{"POST", "/repos/example-org/example-app/statuses/0123abc", "", "", "", false, ErrUnlisted},
		{"POST", "/repos/example-org/example-app/check-runs", "", "", "", false, ErrUnlisted},
		{"PATCH", "/repos/example-org/example-app/check-runs/9", "", "", "", false, ErrMethod},
		{"GET", "/repos/example-org/example-app/actions/runs/9", "exclude_pull_requests=true&x=1", "", "", false, ErrUnlisted},
		{"POST", "/repos/example-org/example-app/actions/workflows/ci.yml/dispatches", "", "", "", false, ErrUnlisted},
		{"POST", "/repos/example-org/example-app/actions/runs/9/rerun", "", "", "", false, ErrUnlisted},
		{"GET", "/repos/example-org/example-app/actions/workflows/../runs", "", "", "", false, ErrUnlisted},
		{"GET", "/repos/example-org/example-app/actions/secrets", "", "", "", false, ErrUnlisted},
		{"POST", "/repos/example-org/example-app/deployments", "", "", "", false, ErrMethod},
		{"GET", "/repos/example-org/example-app/actions/runs", "actor=someone", "", "", false, ErrUnlisted},
	} {
		m, ok, err := c.GitHubAPIMatch("api.github.com", 443, tc.method, tc.path, tc.query, "pool-a")
		if !ok || !errors.Is(err, tc.err) || (err == nil && (m.Route != tc.route || m.Permissions != tc.permissions || m.Download != tc.download)) {
			t.Errorf("%s %s?%s: ok=%v err=%v route=%q permissions=%q download=%v", tc.method, tc.path, tc.query, ok, err, m.Route, m.Permissions, m.Download)
		}
	}
	if m, _, _ := c.GitHubAPIMatch("api.github.com", 443, "POST", "/repos/example-org/example-app/pulls", "", "pool-a"); fmt.Sprint(m.HeadPrefixes) != "[cursor/]" {
		t.Errorf("open from a pull request prefix: %+v", m)
	}
	for _, path := range []string{"/repos/example-org/example-app/issues/7/labels", "/repos/example-org/example-app/pulls/7", "/repos/example-org/example-app/pulls/7/ready", "/repos/example-org/example-app/issues/7/comments"} {
		method := map[bool]string{true: "PATCH", false: "POST"}[strings.HasSuffix(path, "/7")]
		if m, _, _ := c.GitHubAPIMatch("api.github.com", 443, method, path, "", "pool-a"); m.Target != 7 || fmt.Sprint(m.HeadPrefixes) != "[cursor/ factory/]" {
			t.Errorf("%s %s: %+v", method, path, m)
		}
	}
	if m, _, _ := c.GitHubAPIMatch("api.github.com", 443, "PATCH", "/repos/example-org/example-app/issues/comments/5", "", "pool-a"); m.CommentID != 5 || m.Target != 0 || fmt.Sprint(m.HeadPrefixes) != "[cursor/ factory/]" {
		t.Errorf("edit comment: %+v", m)
	}
	for _, scope := range []string{"pull-requests", "contents-write", "actions", "deployments", "checks", "statuses"} {
		if !c.GitGranted(42, "example-org/example-app", scope) {
			t.Errorf("GitGranted %s = false", scope)
		}
	}
	if s := c.GitScope(42); len(s.Repos) != 3 || !s.PullRequests || !s.Actions || !s.Deployments || !s.Checks || !s.Statuses {
		t.Errorf("GitScope = %+v", s)
	}
	for name, doc := range map[string]string{
		"operations on a git entry": strings.Replace(gitEntry, `"access":"write"`, `"access":"write","operations":["pr.read"]`, 1),
		"unknown operation":         strings.Replace(apiEntry, `"access":"write"`, `"access":"write","operations":["pr.merge"]`, 1),
		"duplicate operation":       strings.Replace(apiEntry, `"access":"write"`, `"access":"write","operations":["pr.read","pr.read"]`, 1),
		"empty operations":          strings.Replace(apiEntry, `"access":"write"`, `"access":"write","operations":[]`, 1),
		"pr.label without labels":   strings.Replace(apiEntry, `"access":"write"`, `"access":"write","operations":["pr.label"]`, 1),
		"labels without pr.label":   strings.Replace(apiEntry, `"access":"write"`, `"access":"write","labels":["preview"]`, 1),
		"dispatch without events":   strings.Replace(apiEntry, `"access":"write"`, `"access":"write","operations":["dispatch"]`, 1),
		"events without dispatch":   strings.Replace(apiEntry, `"access":"write"`, `"access":"write","dispatchEvents":["x"]`, 1),
		"prefixes with reads only":  strings.Replace(apiEntry, `"access":"write"`, `"access":"write","operations":["pr.read"],"pullRequestPrefixes":["factory/"]`, 1),
		"prefix without a slash":    strings.Replace(apiEntry, `"access":"write"`, `"access":"write","pullRequestPrefixes":["factory"]`, 1),
		"prefix with refs/heads":    strings.Replace(apiEntry, `"access":"write"`, `"access":"write","pullRequestPrefixes":["refs/heads/factory/"]`, 1),
		"prefix escaping":           strings.Replace(apiEntry, `"access":"write"`, `"access":"write","pullRequestPrefixes":["../"]`, 1),
		"duplicate label":           strings.Replace(apiEntry, `"access":"write"`, `"access":"write","operations":["pr.label"],"labels":["a","A"]`, 1),
		"label with a control":      strings.Replace(apiEntry, `"access":"write"`, `"access":"write","operations":["pr.label"],"labels":["a\n"]`, 1),
		"event with a space":        strings.Replace(apiEntry, `"access":"write"`, `"access":"write","operations":["dispatch"],"dispatchEvents":["a b"]`, 1),
	} {
		if _, err := Parse([]byte(`{"entries":[` + doc + `]}`)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestEmptyPoolMatchesNoGrant(t *testing.T) {
	doc := `{"pools":[{"name":"pool-a","namespace":"agents","serviceAccount":"worker"}],"entries":[` + validEntry + `,` + gitEntry + `,` + apiEntry + `,
		{"name":"core","kind":"postgres","host":"p.abc.db.postgresbridge.com","pools":["pool-a"],"postgres":{"database":"core","mount":"database","role":"r-readonly"}}]}`
	c, err := Parse([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Match("serpapi.com", 443, "GET", "/search", ""); !errors.Is(err, ErrPool) {
		t.Errorf("header entry: %v", err)
	}
	if _, _, err := c.GitMatch("github.com", 443, "POST", "/example-org/example-app.git/git-upload-pack", "", ""); !errors.Is(err, ErrPool) {
		t.Errorf("git entry: %v", err)
	}
	if _, _, err := c.GitHubAPIMatch("api.github.com", 443, "POST", "/repos/example-org/example-app/pulls", "", ""); !errors.Is(err, ErrPool) {
		t.Errorf("github-api entry: %v", err)
	}
	if _, err := c.Database("core", ""); !errors.Is(err, ErrPool) {
		t.Errorf("postgres entry: %v", err)
	}
}

func TestGitHubOperationsMapRoutesAndScopes(t *testing.T) {
	samples := []string{
		"POST pulls", "GET pulls", "GET pulls/1", "PATCH pulls/1", "POST pulls/1/ready",
		"POST issues/1/comments", "GET issues/1/comments", "POST pulls/1/comments", "POST pulls/1/comments/2/replies",
		"GET pulls/1/comments", "GET pulls/1/reviews", "GET pulls/1/reviews/2/comments", "PATCH issues/comments/2", "GET issues/comments/2", "POST issues/1/labels", "POST dispatches",
		"GET actions/runs", "GET actions/runs/1", "GET actions/runs/1/jobs", "GET actions/runs/1/artifacts", "GET actions/runs/1/logs",
		"GET actions/runs/1/attempts/2", "GET actions/runs/1/attempts/2/jobs", "GET actions/workflows/ci.yml/runs", "GET actions/jobs/1", "GET actions/jobs/1/logs", "GET actions/artifacts/1", "GET actions/artifacts/1/zip",
		"GET deployments", "GET deployments/1", "GET deployments/1/statuses",
		"GET branches", "GET branches/main", "GET rules/branches/main", "GET rulesets", "GET rulesets/5", "GET pulls/1/commits",
		"GET actions/workflows/ci.yml", "GET pulls/1/files", "GET compare/main...feature", "GET commits/abc1234/status",
		"GET commits/abc1234/statuses", "GET commits/abc1234/check-runs", "GET check-runs/1", "GET check-runs/1/annotations",
		"GET branches/main/protection",
		"PUT pulls/1/update-branch", "POST actions/runs/1/rerun", "POST actions/runs/1/rerun-failed-jobs",
	}
	want := map[string][]string{
		"source.read": nil, // code routes also need a git entry (source_reads_test.go)
		"graphql":     nil, // POST /graphql only (graphql_test.go); no REST route
		"pr.open":     {"POST pulls"},
		"pr.read": {"GET pulls/1", "GET issues/1/comments", "GET pulls/1/comments", "GET pulls/1/reviews", "GET pulls/1/reviews/2/comments", "GET issues/comments/2", "GET branches", "GET branches/main", "GET rules/branches/main", "GET rulesets", "GET rulesets/5",
			"GET pulls/1/commits"}, // files, compare and contents also need a git entry (TestGitHubAPICodeReadsNeedClone)
		"pr.list":    {"GET pulls", "GET issues/1/comments"},
		"pr.comment": {"POST issues/1/comments", "POST pulls/1/comments", "POST pulls/1/comments/2/replies"},
		"pr.edit":    {"PATCH pulls/1", "PATCH issues/comments/2"},
		"pr.label":   {"POST issues/1/labels"},
		"pr.ready":   {"POST pulls/1/ready"},
		"dispatch":   {"POST dispatches"},
		"actions.read": {"GET actions/runs", "GET actions/runs/1", "GET actions/runs/1/jobs", "GET actions/runs/1/artifacts", "GET actions/runs/1/logs",
			"GET actions/runs/1/attempts/2", "GET actions/runs/1/attempts/2/jobs",
			"GET actions/workflows/ci.yml/runs", "GET actions/jobs/1", "GET actions/jobs/1/logs", "GET actions/artifacts/1", "GET actions/artifacts/1/zip",
			"GET actions/workflows/ci.yml", "GET commits/abc1234/status", "GET commits/abc1234/statuses", "GET commits/abc1234/check-runs",
			"GET check-runs/1", "GET check-runs/1/annotations"},
		"deployments.read":     {"GET deployments", "GET deployments/1", "GET deployments/1/statuses"},
		"pr.update_branch":     nil,
		"actions.rerun":        nil,
		"actions.rerun_failed": nil,
	}
	if len(want) != len(githubOperations) {
		t.Fatalf("the vocabulary has %d operations, this test covers %d", len(githubOperations), len(want))
	}
	for op, routes := range want {
		params := ""
		switch op {
		case "pr.label":
			params = `,"labels":["preview"]`
		case "dispatch":
			params = `,"dispatchEvents":["build"]`
		}
		doc := strings.Replace(apiEntry, `"access":"write"`, `"access":"write","operations":["`+op+`"]`+params, 1)
		c, err := Parse([]byte(`{"entries":[` + doc + `]}`))
		if err != nil {
			t.Fatalf("%s: %v", op, err)
		}
		var got []string
		for _, sample := range samples {
			method, rest, _ := strings.Cut(sample, " ")
			m, _, err := c.GitHubAPIMatch("api.github.com", 443, method, "/repos/example-org/example-app/"+rest, "", "pool-a")
			if err != nil {
				continue
			}
			got = append(got, sample)
			scope := githubOperations[op]
			switch {
			case strings.Contains(sample, "check-runs"):
				scope = "checks"
			case strings.HasPrefix(sample, "GET commits/"):
				scope = "statuses"
			}
			if m.Operation != op || m.Permissions != scope {
				t.Errorf("%s %s: operation %q scope %q, want %q", op, sample, m.Operation, m.Permissions, scope)
			}
		}
		if fmt.Sprint(got) != fmt.Sprint(routes) {
			t.Errorf("%s opens %v, want %v", op, got, routes)
		}
		for _, scope := range []string{"pull-requests", "contents-write", "actions", "deployments", "checks", "statuses", "update-branch", "actions-write"} {
			want := githubOperations[op] == scope || contains(githubRouteScopes[op], scope)
			if c.GitGranted(42, "example-org/example-app", scope) != want {
				t.Errorf("%s: GitGranted(%s) = %v", op, scope, !want)
			}
		}
	}
}

func TestGitHubAPICodeReadsNeedClone(t *testing.T) {
	withGit, err := Parse([]byte(`{"entries":[` + gitEntry + `,` + apiEntry + `]}`))
	if err != nil {
		t.Fatal(err)
	}
	alone, err := Parse([]byte(`{"entries":[` + apiEntry + `]}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/repos/example-org/example-app/pulls/12/files", "/repos/example-org/example-app/compare/main...feature"} {
		if m, _, err := withGit.GitHubAPIMatch("api.github.com", 443, "GET", path, "", "pool-a"); err != nil || m.Operation != "pr.read" || m.CloneEntry == nil || m.CloneEntry.Kind != "git" {
			t.Errorf("%s with a git entry: %v %+v", path, err, m)
		}
		if _, _, err := alone.GitHubAPIMatch("api.github.com", 443, "GET", path, "", "pool-a"); !errors.Is(err, ErrUnlisted) {
			t.Errorf("%s without a git entry: %v", path, err)
		}
	}
	if m, _, err := alone.GitHubAPIMatch("api.github.com", 443, "GET", "/repos/example-org/example-app/pulls/12", "", "pool-a"); err != nil || m.CloneEntry != nil {
		t.Errorf("reading a pull request still needs no git entry: %v %+v", err, m)
	}
}

func TestGitHubAPICodeReadsUseTheCloneSelection(t *testing.T) {
	entry := func(name, host, pool string) string {
		return `{"name":"` + name + `","host":"` + host + `","kind":"git","pools":["` + pool + `"],
			"git":{"appID":7,"installationID":42,"repos":[{"repo":"example-org/example-app","access":"read"}]}}`
	}
	match := func(entries ...string) (GitRequest, error) {
		t.Helper()
		c, err := Parse([]byte(`{"entries":[` + strings.Join(append(entries, apiEntry), ",") + `]}`))
		if err != nil {
			t.Fatal(err)
		}
		m, _, err := c.GitHubAPIMatch("api.github.com", 443, "GET", "/repos/example-org/example-app/compare/main...feature", "", "pool-a")
		return m, err
	}
	if m, err := match(entry("elsewhere", "git.example.com", "pool-a"), entry("github", "github.com", "pool-a")); err != nil || m.CloneEntry == nil || m.CloneEntry.Name != "github" {
		t.Errorf("git host entry: %v %+v", err, m.CloneEntry)
	}
	if _, err := match(entry("elsewhere", "git.example.com", "pool-a"), entry("github", "github.com", "pool-b")); !errors.Is(err, ErrUnlisted) {
		t.Errorf("git host entry without the pool: %v", err)
	}
	if _, err := match(entry("elsewhere", "git.example.com", "pool-a")); !errors.Is(err, ErrUnlisted) {
		t.Errorf("git entry on another host only: %v", err)
	}
	altPort := strings.Replace(entry("alt-port", "github.com", "pool-a"), `"host":"github.com"`, `"host":"github.com","port":8443`, 1)
	if m, err := match(altPort, entry("github", "github.com", "pool-a")); err != nil || m.CloneEntry == nil || m.CloneEntry.Name != "github" {
		t.Errorf("alternate port listed first: %v %+v", err, m.CloneEntry)
	}
	if _, err := match(altPort); !errors.Is(err, ErrUnlisted) {
		t.Errorf("only an alternate port lists the repository: %v", err)
	}
}

const poolsGitEntry = `{"name":"github","host":"github.com","kind":"git","pools":["pool-a","pool-b","pool-c"],
	"git":{"appID":7,"installationID":42,"repos":[
		{"repo":"example-org/example-repo","access":"write","poolRefPrefixes":{
			"pool-a":["refs/heads/cursor/pool-a/"],
			"pool-b":["refs/heads/cursor/pool-b/","refs/heads/factory/"]}},
		{"repo":"example-org/docs","access":"read"}]}}`

const poolsAPIEntry = `{"name":"github-api","host":"api.github.com","kind":"github-api","pools":["pool-a","pool-b","pool-c"],
	"git":{"appID":7,"installationID":42,"repos":[{"repo":"example-org/example-repo","access":"write",
		"operations":["pr.open","pr.read","pr.comment","pr.edit","pr.label","pr.ready"],"labels":["preview"],
		"poolPullRequestPrefixes":{"pool-a":["review/"]}}]}}`

func TestPoolPrefixesKeepEachPoolOnItsOwnBranches(t *testing.T) {
	c, err := Parse([]byte(`{"entries":[` + poolsGitEntry + `,` + poolsAPIEntry + `]}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		pool, method, path, query, prefixes string
		err                                 error
	}{
		{"pool-a", "POST", "/example-org/example-repo.git/git-receive-pack", "", "[refs/heads/cursor/pool-a/]", nil},
		{"pool-b", "POST", "/example-org/example-repo.git/git-receive-pack", "", "[refs/heads/cursor/pool-b/ refs/heads/factory/]", nil},
		{"pool-b", "GET", "/example-org/example-repo.git/info/refs", "service=git-receive-pack", "[refs/heads/cursor/pool-b/ refs/heads/factory/]", nil},
		{"pool-c", "POST", "/example-org/example-repo.git/git-upload-pack", "", "[]", nil},
		{"pool-c", "POST", "/example-org/example-repo.git/git-receive-pack", "", "[]", ErrReadOnly},
		{"pool-c", "GET", "/example-org/example-repo.git/info/refs", "service=git-receive-pack", "[]", ErrReadOnly},
		{"pool-d", "POST", "/example-org/example-repo.git/git-upload-pack", "", "[]", ErrPool},
	} {
		m, ok, err := c.GitMatch("github.com", 443, tc.method, tc.path, tc.query, tc.pool)
		if !ok || !errors.Is(err, tc.err) || (err == nil && fmt.Sprint(m.RefPrefixes) != tc.prefixes) {
			t.Errorf("%s %s %s: ok=%v err=%v prefixes=%v", tc.pool, tc.method, tc.path, ok, err, m.RefPrefixes)
		}
	}
	for _, tc := range []struct{ pool, open, target string }{
		{"pool-a", "[cursor/pool-a/]", "[cursor/pool-a/ review/]"},
		{"pool-b", "[cursor/pool-b/ factory/]", "[cursor/pool-b/ factory/]"},
		{"pool-c", "[]", "[]"},
	} {
		m, _, err := c.GitHubAPIMatch("api.github.com", 443, "POST", "/repos/example-org/example-repo/pulls", "", tc.pool)
		if err != nil || !m.OpensPullRequest || fmt.Sprint(m.HeadPrefixes) != tc.open {
			t.Errorf("%s opens from %v (%v), want %s", tc.pool, m.HeadPrefixes, err, tc.open)
		}
		for _, route := range []struct{ method, path string }{
			{"POST", "/repos/example-org/example-repo/issues/7/comments"},
			{"PATCH", "/repos/example-org/example-repo/pulls/7"},
			{"PATCH", "/repos/example-org/example-repo/issues/comments/5"},
			{"POST", "/repos/example-org/example-repo/issues/7/labels"},
			{"POST", "/repos/example-org/example-repo/pulls/7/ready"},
		} {
			m, _, err := c.GitHubAPIMatch("api.github.com", 443, route.method, route.path, "", tc.pool)
			if err != nil || fmt.Sprint(m.HeadPrefixes) != tc.target {
				t.Errorf("%s %s %s reaches %v (%v), want %s", tc.pool, route.method, route.path, m.HeadPrefixes, err, tc.target)
			}
		}
	}
	mixed := strings.Replace(poolsGitEntry, `"access":"write",`, `"access":"write","refPrefixes":["refs/heads/shared/"],`, 1)
	if c, err := Parse([]byte(`{"entries":[` + mixed + `]}`)); err != nil {
		t.Fatal(err)
	} else {
		for pool, want := range map[string]string{"pool-a": "[refs/heads/shared/ refs/heads/cursor/pool-a/]", "pool-c": "[refs/heads/shared/]"} {
			if m, _, err := c.GitMatch("github.com", 443, "POST", "/example-org/example-repo.git/git-receive-pack", "", pool); err != nil || fmt.Sprint(m.RefPrefixes) != want {
				t.Errorf("%s with shared prefixes: %v %v", pool, m.RefPrefixes, err)
			}
		}
	}
	open := strings.Replace(gitEntry, `,"refPrefixes":["refs/heads/cursor/"]`, ``, 1)
	if c, err := Parse([]byte(`{"entries":[` + open + `]}`)); err != nil {
		t.Fatal(err)
	} else if m, _, err := c.GitMatch("github.com", 443, "POST", "/example-org/example-app.git/git-receive-pack", "", "pool-a"); err != nil || len(m.RefPrefixes) != 0 {
		t.Errorf("unlimited repository: %v %v", m.RefPrefixes, err)
	}
}

func TestPoolPrefixesAreValidatedAndDisjoint(t *testing.T) {
	refs := func(m string) string {
		return strings.Replace(poolsGitEntry, `"poolRefPrefixes":{
			"pool-a":["refs/heads/cursor/pool-a/"],
			"pool-b":["refs/heads/cursor/pool-b/","refs/heads/factory/"]}`, `"poolRefPrefixes":`+m, 1)
	}
	heads := func(m string) string {
		return strings.Replace(poolsAPIEntry, `"poolPullRequestPrefixes":{"pool-a":["review/"]}`, `"poolPullRequestPrefixes":`+m, 1)
	}
	if refs(`{}`) == poolsGitEntry || heads(`{}`) == poolsAPIEntry {
		t.Fatal("fixture replacement did not apply")
	}
	for name, doc := range map[string]string{
		"pool the entry does not grant":     refs(`{"pool-x":["refs/heads/cursor/pool-x/"]}`),
		"pool with no prefixes":             refs(`{"pool-a":[]}`),
		"invalid ref prefix":                refs(`{"pool-a":["heads/cursor/pool-a/"]}`),
		"escaping ref prefix":               refs(`{"pool-a":["refs/heads/../main"]}`),
		"duplicate within a pool":           refs(`{"pool-a":["refs/heads/a/","refs/heads/A/"]}`),
		"same prefix for two pools":         refs(`{"pool-a":["refs/heads/factory/"],"pool-b":["refs/heads/factory/"]}`),
		"one pool's prefix starts another":  refs(`{"pool-a":["refs/heads/cursor/"],"pool-b":["refs/heads/cursor/pool-b/"]}`),
		"overlap past a pool's own nesting": refs(`{"pool-a":["refs/heads/a","refs/heads/ab/"],"pool-b":["refs/heads/ac/"]}`),
		"overlap ignoring case":             refs(`{"pool-a":["refs/heads/Factory/"],"pool-b":["refs/heads/factory/x/"]}`),
		"per-pool prefixes on a read repository": strings.Replace(poolsGitEntry, `{"repo":"example-org/docs","access":"read"}`,
			`{"repo":"example-org/docs","access":"read","poolRefPrefixes":{"pool-a":["refs/heads/x/"]}}`, 1),
		"pull request prefixes on a git entry": strings.Replace(poolsGitEntry, `{"repo":"example-org/docs","access":"read"}`,
			`{"repo":"example-org/docs","access":"read","poolPullRequestPrefixes":{"pool-a":["x/"]}}`, 1),
		"ref prefixes on a github-api entry":               strings.Replace(poolsAPIEntry, `"access":"write",`, `"access":"write","poolRefPrefixes":{"pool-a":["refs/heads/x/"]},`, 1),
		"pull request prefix for another pool":             heads(`{"pool-x":["review/"]}`),
		"pull request prefix with refs/heads":              heads(`{"pool-a":["refs/heads/review/"]}`),
		"pull request prefix without a slash":              heads(`{"pool-a":["review"]}`),
		"same pull request prefix for two pools":           heads(`{"pool-a":["review/"],"pool-b":["review/"]}`),
		"nested pull request prefixes":                     heads(`{"pool-a":["review/"],"pool-b":["review/b/"]}`),
		"pull request prefixes with reads only":            strings.Replace(heads(`{"pool-a":["review/"]}`), `"operations":["pr.open","pr.read","pr.comment","pr.edit","pr.label","pr.ready"],"labels":["preview"]`, `"operations":["pr.open","pr.read"]`, 1),
		"empty per-pool ref prefixes":                      refs(`{}`),
		"empty per-pool pull request prefixes":             heads(`{}`),
		"null per-pool ref prefixes":                       refs(`null`),
		"null per-pool pull request prefixes":              heads(`null`),
		"null prefixes for a pool":                         refs(`{"pool-a":null}`),
		"a shared prefix starts a pool's own":              strings.Replace(refs(`{"pool-a":["refs/heads/cursor/pool-a/"]}`), `"access":"write",`, `"access":"write","refPrefixes":["refs/heads/cursor/"],`, 1),
		"a pool's own starts a shared prefix":              strings.Replace(refs(`{"pool-a":["refs/heads/"]}`), `"access":"write",`, `"access":"write","refPrefixes":["refs/heads/shared/"],`, 1),
		"a shared pull request prefix starts a pool's own": strings.Replace(heads(`{"pool-a":["review/a/"]}`), `"access":"write",`, `"access":"write","pullRequestPrefixes":["review/"],`, 1),
		"a pool's own starts a shared pull request prefix": strings.Replace(heads(`{"pool-a":["review/"]}`), `"access":"write",`, `"access":"write","pullRequestPrefixes":["review/shared/"],`, 1),
	} {
		if _, err := Parse([]byte(`{"entries":[` + doc + `]}`)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	for name, doc := range map[string]string{
		"sibling pools":         refs(`{"pool-a":["refs/heads/cursor/pool-a/"],"pool-ab":["refs/heads/cursor/pool-ab/"]}`),
		"same pool nests":       refs(`{"pool-a":["refs/heads/a/","refs/heads/a/b/"]}`),
		"pull request siblings": heads(`{"pool-a":["review/a/"],"pool-b":["review/b/"]}`),
	} {
		doc = strings.Replace(doc, `"pools":["pool-a","pool-b","pool-c"]`, `"pools":["pool-a","pool-ab","pool-b","pool-c"]`, 1)
		if _, err := Parse([]byte(`{"entries":[` + doc + `]}`)); err != nil {
			t.Errorf("%s refused: %v", name, err)
		}
	}
}

func TestPoolPrefixesNullIsRefused(t *testing.T) {
	git := strings.Replace(poolsGitEntry, `"poolRefPrefixes":{
			"pool-a":["refs/heads/cursor/pool-a/"],
			"pool-b":["refs/heads/cursor/pool-b/","refs/heads/factory/"]}`, `"poolRefPrefixes":null`, 1)
	api := strings.Replace(poolsAPIEntry, `"poolPullRequestPrefixes":{"pool-a":["review/"]}`, `"poolPullRequestPrefixes":null`, 1)
	if git == poolsGitEntry || api == poolsAPIEntry {
		t.Fatal("fixture replacement did not apply")
	}
	for name, entry := range map[string]string{"github": git, "github-api": api} {
		if _, err := Parse([]byte(`{"entries":[` + entry + `]}`)); !errors.Is(err, errNullPoolPrefixes) {
			t.Errorf("%s: %v", name, err)
		}
		c, dropped, err := ParseTolerant([]byte(`{"entries":[` + validEntry + `,` + entry + `]}`))
		if err != nil || entryNames(c) != "serpapi" || droppedNames(dropped) != "entry:"+name {
			t.Errorf("%s tolerant: kept %q dropped %q err %v", name, entryNames(c), droppedNames(dropped), err)
		}
	}
}

func TestPoolPrefixesFailingEntryIsDroppedAlone(t *testing.T) {
	bad := strings.Replace(poolsGitEntry, `"pool-b":["refs/heads/cursor/pool-b/","refs/heads/factory/"]`, `"pool-b":["refs/heads/cursor/pool-a/x/"]`, 1)
	if bad == poolsGitEntry {
		t.Fatal("fixture replacement did not apply")
	}
	c, dropped, err := ParseTolerant([]byte(`{"entries":[` + validEntry + `,` + bad + `]}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(dropped) != 1 || dropped[0].Kind != "entry" || dropped[0].Name != "github" || !strings.Contains(dropped[0].Reason, "overlaps") {
		t.Fatalf("dropped %+v", dropped)
	}
	if len(c.Entries()) != 1 || c.Entries()[0].Name != "serpapi" {
		t.Fatalf("kept %+v", c.Entries())
	}
	if _, ok, _ := c.GitMatch("github.com", 443, "POST", "/example-org/example-repo.git/git-receive-pack", "", "pool-a"); ok {
		t.Fatal("the dropped entry still routes")
	}
}

func TestPoolPrefixOverlapKeepsTheAuthorsSpelling(t *testing.T) {
	doc := strings.Replace(poolsGitEntry, `"pool-b":["refs/heads/cursor/pool-b/","refs/heads/factory/"]`, `"pool-b":["refs/heads/Cursor/Pool-A/x/"]`, 1)
	_, err := Parse([]byte(`{"entries":[` + doc + `]}`))
	if err == nil || !strings.Contains(err.Error(), `"refs/heads/Cursor/Pool-A/x/" (pool "pool-b") overlaps "refs/heads/cursor/pool-a/" (pool "pool-a")`) {
		t.Fatalf("overlap error: %v", err)
	}
}

func TestPullRequestPrefixesStayOffOtherPoolsBranches(t *testing.T) {
	heads := func(field, value string) string {
		return strings.Replace(poolsAPIEntry, `"poolPullRequestPrefixes":{"pool-a":["review/"]}`, `"`+field+`":`+value, 1)
	}
	if heads("poolPullRequestPrefixes", `{}`) == poolsAPIEntry {
		t.Fatal("fixture replacement did not apply")
	}
	for name, api := range map[string]string{
		"inside another pool's push prefix":   heads("poolPullRequestPrefixes", `{"pool-b":["cursor/pool-a/x/"]}`),
		"starting another pool's push prefix": heads("poolPullRequestPrefixes", `{"pool-b":["cursor/"]}`),
		"equal to another pool's push prefix": heads("poolPullRequestPrefixes", `{"pool-a":["factory/"]}`),
		"ignoring case":                       heads("poolPullRequestPrefixes", `{"pool-b":["Cursor/Pool-A/"]}`),
		"a shared prefix on one pool's own":   heads("pullRequestPrefixes", `["cursor/pool-a/"]`),
	} {
		for order, doc := range []string{poolsGitEntry + `,` + api, api + `,` + poolsGitEntry} {
			if _, err := Parse([]byte(`{"entries":[` + doc + `]}`)); err == nil || !strings.Contains(err.Error(), "overlaps push prefix") {
				t.Errorf("%s (order %d): %v", name, order, err)
			}
		}
	}
	otherHost := strings.NewReplacer(`"name":"github"`, `"name":"elsewhere"`, `"host":"github.com"`, `"host":"git.example.com"`).Replace(poolsGitEntry)
	if _, err := Parse([]byte(`{"entries":[` + otherHost + `,` + heads("poolPullRequestPrefixes", `{"pool-b":["cursor/pool-a/"]}`) + `]}`)); err == nil || !strings.Contains(err.Error(), "overlaps push prefix") {
		t.Errorf("a git entry on other host: %v", err)
	}
	sharedPush := strings.Replace(poolsGitEntry, `"access":"write",`, `"access":"write","refPrefixes":["refs/heads/shared/"],`, 1)
	for name, doc := range map[string]string{
		"its own push prefix":  poolsGitEntry + `,` + heads("poolPullRequestPrefixes", `{"pool-a":["cursor/pool-a/sub/"]}`),
		"a shared push prefix": sharedPush + `,` + heads("poolPullRequestPrefixes", `{"pool-b":["shared/x/"]}`),
	} {
		if _, err := Parse([]byte(`{"entries":[` + doc + `]}`)); err != nil {
			t.Errorf("%s refused: %v", name, err)
		}
	}
	onlyA := strings.Replace(heads("pullRequestPrefixes", `["cursor/pool-a/"]`), `"pools":["pool-a","pool-b","pool-c"]`, `"pools":["pool-a"]`, 1)
	if _, err := Parse([]byte(`{"entries":[` + poolsGitEntry + `,` + onlyA + `]}`)); err != nil {
		t.Errorf("shared prefix with one pool refused: %v", err)
	}
	crossing := heads("poolPullRequestPrefixes", `{"pool-b":["cursor/pool-a/"]}`)
	c, dropped, err := ParseTolerant([]byte(`{"entries":[` + validEntry + `,` + poolsGitEntry + `,` + crossing + `]}`))
	if err != nil || entryNames(c) != "serpapi" || droppedNames(dropped) != "entry:github,entry:github-api" {
		t.Fatalf("tolerant: kept %q dropped %q err %v", entryNames(c), droppedNames(dropped), err)
	}
	for _, d := range dropped {
		if !strings.Contains(d.Reason, `"cursor/pool-a/" (pool "pool-b") in entry "github-api" overlaps push prefix "refs/heads/cursor/pool-a/" (pool "pool-a") in entry "github"`) {
			t.Errorf("%s reason: %s", d.Name, d.Reason)
		}
	}
	withD := strings.Replace(poolsAPIEntry, `"pools":["pool-a","pool-b","pool-c"]`, `"pools":["pool-a","pool-b","pool-c","pool-d"]`, 1)
	outside := func(field, value string) string {
		return strings.Replace(withD, `"poolPullRequestPrefixes":{"pool-a":["review/"]}`, `"`+field+`":`+value, 1)
	}
	if withD == poolsAPIEntry || outside("pullRequestPrefixes", `[]`) == withD {
		t.Fatal("fixture replacement did not apply")
	}
	sharedOnly := `{"name":"github","host":"github.com","kind":"git","pools":["pool-a","pool-b","pool-c"],"git":{"appID":7,"installationID":42,
		"repos":[{"repo":"example-org/example-repo","access":"write","refPrefixes":["refs/heads/shared/"]}]}}`
	for name, api := range map[string]string{
		"inside a shared push prefix, ignoring case":        outside("poolPullRequestPrefixes", `{"pool-d":["Shared/X/"]}`),
		"equal to a shared push prefix":                     outside("poolPullRequestPrefixes", `{"pool-d":["shared/"]}`),
		"a shared prefix with a pool outside the git entry": outside("pullRequestPrefixes", `["shared/x/"]`),
	} {
		for _, git := range []string{sharedPush, sharedOnly} {
			for order, doc := range []string{git + `,` + api, api + `,` + git} {
				if _, err := Parse([]byte(`{"entries":[` + doc + `]}`)); err == nil || !strings.Contains(err.Error(), "overlaps push prefix") {
					t.Errorf("%s (order %d): %v", name, order, err)
				}
			}
		}
	}
	if _, err := Parse([]byte(`{"entries":[` + sharedPush + `,` + outside("poolPullRequestPrefixes", `{"pool-d":["renovate/"]}`) + `]}`)); err != nil {
		t.Errorf("a pool outside the git entry, off every push prefix, refused: %v", err)
	}
	unlimited := func(pools, access string) string {
		return `{"name":"github","host":"github.com","kind":"git","pools":` + pools + `,"git":{"appID":7,"installationID":42,
		"repos":[{"repo":"example-org/example-repo","access":"` + access + `"}]}}`
	}
	for name, doc := range map[string]string{
		"a pool's own prefix, three git pools": unlimited(`["pool-a","pool-b","pool-c"]`, "write") + `,` + outside("poolPullRequestPrefixes", `{"pool-d":["feature/"]}`),
		"a shared prefix, three git pools":     unlimited(`["pool-a","pool-b","pool-c"]`, "write") + `,` + outside("pullRequestPrefixes", `["feature/"]`),
		"a shared prefix, one git pool":        unlimited(`["pool-a"]`, "write") + `,` + heads("pullRequestPrefixes", `["feature/"]`),
	} {
		if _, err := Parse([]byte(`{"entries":[` + doc + `]}`)); err == nil || !strings.Contains(err.Error(), `overlaps push prefix "refs/heads/" (shared by every pool)`) {
			t.Errorf("unlimited push, %s: %v", name, err)
		}
	}
	for name, doc := range map[string]string{
		"every pool inside the git entry": unlimited(`["pool-a","pool-b","pool-c"]`, "write") + `,` + heads("pullRequestPrefixes", `["feature/"]`),
		"a read-only repository":          unlimited(`["pool-a"]`, "read") + `,` + outside("pullRequestPrefixes", `["feature/"]`),
	} {
		if _, err := Parse([]byte(`{"entries":[` + doc + `]}`)); err != nil {
			t.Errorf("unlimited push, %s refused: %v", name, err)
		}
	}
	c, dropped, err = ParseTolerant([]byte(`{"entries":[` + validEntry + `,` + sharedPush + `,` + outside("poolPullRequestPrefixes", `{"pool-d":["shared/x/"]}`) + `]}`))
	if err != nil || entryNames(c) != "serpapi" || droppedNames(dropped) != "entry:github,entry:github-api" {
		t.Fatalf("tolerant, shared push prefix: kept %q dropped %q err %v", entryNames(c), droppedNames(dropped), err)
	}
	for _, d := range dropped {
		if !strings.Contains(d.Reason, `"shared/x/" (pool "pool-d") in entry "github-api" overlaps push prefix "refs/heads/shared/" (shared by every pool) in entry "github"`) {
			t.Errorf("%s reason: %s", d.Name, d.Reason)
		}
	}
}

func TestGitHubCIRestartsNeedPushPrefixes(t *testing.T) {
	api := `{"name":"github-api","host":"api.github.com","kind":"github-api","pools":["pool-a"],
		"git":{"appID":7,"installationID":42,"repos":[{"repo":"example-org/example-repo","access":"write",
		"operations":["pr.comment","pr.update_branch","actions.rerun","actions.rerun_failed"],"pullRequestPrefixes":["factory/"]}]}}`
	git := func(host, access, prefixes string) string {
		return `{"name":"github","host":"` + host + `","kind":"git","pools":["pool-a"],"git":{"appID":7,"installationID":42,
			"repos":[{"repo":"example-org/example-repo","access":"` + access + `"` + prefixes + `}]}}`
	}
	routes := map[string]struct{ method, op, scope string }{
		"/repos/example-org/example-repo/pulls/12/update-branch":            {"PUT", "pr.update_branch", "update-branch"},
		"/repos/example-org/example-repo/actions/runs/34/rerun":             {"POST", "actions.rerun", "actions-write"},
		"/repos/example-org/example-repo/actions/runs/34/rerun-failed-jobs": {"POST", "actions.rerun_failed", "actions-write"},
	}
	c, err := Parse([]byte(`{"entries":[` + api + `,` + git("github.com", "write", `,"refPrefixes":["refs/heads/agent/","refs/tags/agent/"]`) + `]}`))
	if err != nil {
		t.Fatal(err)
	}
	for path, want := range routes {
		m, _, err := c.GitHubAPIMatch("api.github.com", 443, want.method, path, "", "pool-a")
		if err != nil || m.Operation != want.op || m.Permissions != want.scope || m.RestartOf == 0 || m.Target != 0 ||
			m.CloneEntry == nil || m.CloneEntry.Name != "github" || fmt.Sprint(m.HeadPrefixes) != "[agent/]" {
			t.Errorf("%s: %v %+v", path, err, m)
		}
		if _, _, err := c.GitHubAPIMatch("api.github.com", 443, want.method, path, "", "pool-b"); !errors.Is(err, ErrPool) {
			t.Errorf("%s for another pool: %v", path, err)
		}
	}
	if !c.GitGranted(42, "example-org/example-repo", "update-branch") || !c.GitGranted(42, "example-org/example-repo", "actions-write") ||
		c.GitGranted(42, "example-org/example-repo", "actions") {
		t.Error("GitGranted does not follow the restart operations")
	}
	if s := c.GitScope(42); !s.PullRequests || !s.ActionsWrite || s.Actions {
		t.Errorf("GitScope = %+v", s)
	}
	for op, want := range map[string][2]bool{ // pull requests write, actions write
		"pr.update_branch":     {true, false},
		"actions.rerun":        {false, true},
		"actions.rerun_failed": {false, true},
	} {
		c, err := Parse([]byte(`{"entries":[{"name":"github-api","host":"api.github.com","kind":"github-api","pools":["pool-a"],
			"git":{"appID":7,"installationID":42,"repos":[{"repo":"example-org/example-repo","access":"write","operations":["` + op + `"]}]}}]}`))
		if err != nil {
			t.Fatalf("%s: %v", op, err)
		}
		if s := c.GitScope(42); s.PullRequests != want[0] || s.ActionsWrite != want[1] || s.Actions || s.Deployments || s.Checks || s.Statuses {
			t.Errorf("%s alone: GitScope = %+v", op, s)
		}
	}
	for name, doc := range map[string]string{
		"no git entry":         api,
		"read-only git entry":  api + `,` + git("github.com", "read", ``),
		"push anywhere":        api + `,` + git("github.com", "write", ``),
		"tag prefixes only":    api + `,` + git("github.com", "write", `,"refPrefixes":["refs/tags/agent/"]`),
		"git entry elsewhere":  api + `,` + git("git.example.com", "write", `,"refPrefixes":["refs/heads/agent/"]`),
		"every branch is none": api + `,` + git("github.com", "write", `,"refPrefixes":["refs/heads/"]`),
	} {
		c, err := Parse([]byte(`{"entries":[` + doc + `]}`))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		for path, want := range routes {
			if _, _, err := c.GitHubAPIMatch("api.github.com", 443, want.method, path, "", "pool-a"); !errors.Is(err, ErrUnlisted) {
				t.Errorf("%s: %s: %v", name, path, err)
			}
		}
	}
}

func TestGitHubCIRestartsUseThePoolsOwnPrefixes(t *testing.T) {
	api := strings.Replace(poolsAPIEntry, `"pr.ready"]`, `"pr.ready","pr.update_branch","actions.rerun"]`, 1)
	if api == poolsAPIEntry {
		t.Fatal("fixture replacement did not apply")
	}
	routes := []struct{ method, path string }{
		{"PUT", "/repos/example-org/example-repo/pulls/12/update-branch"},
		{"POST", "/repos/example-org/example-repo/actions/runs/34/rerun"},
	}
	shared := strings.Replace(poolsGitEntry, `"access":"write",`, `"access":"write","refPrefixes":["refs/heads/shared/"],`, 1)
	for git, wants := range map[string]map[string]string{
		poolsGitEntry: {"pool-a": "[cursor/pool-a/]", "pool-b": "[cursor/pool-b/ factory/]"},
		shared:        {"pool-a": "[shared/ cursor/pool-a/]", "pool-b": "[shared/ cursor/pool-b/ factory/]", "pool-c": "[shared/]"},
	} {
		c, err := Parse([]byte(`{"entries":[` + git + `,` + api + `]}`))
		if err != nil {
			t.Fatal(err)
		}
		for _, pool := range []string{"pool-a", "pool-b", "pool-c"} {
			for _, route := range routes {
				m, _, err := c.GitHubAPIMatch("api.github.com", 443, route.method, route.path, "", pool)
				want, ok := wants[pool]
				if !ok {
					if !errors.Is(err, ErrUnlisted) {
						t.Errorf("%s with no push prefix: %s %s: %v %v", pool, route.method, route.path, err, m.HeadPrefixes)
					}
					continue
				}
				if err != nil || m.RestartOf == 0 || fmt.Sprint(m.HeadPrefixes) != want {
					t.Errorf("%s %s %s reaches %v (%v), want %s", pool, route.method, route.path, m.HeadPrefixes, err, want)
				}
			}
		}
	}
}

func TestMaxPushCommandBytes(t *testing.T) {
	entry := func(kind, host, extra string) string {
		return `{"entries":[{"name":"e","host":"` + host + `","kind":"` + kind + `","pools":["p"],` + extra +
			`"git":{"appID":7,"installationID":42,"repos":[{"repo":"example-org/example-repo","access":"write"}]` + `%s}}]}`
	}
	for name, tc := range map[string]struct {
		doc  string
		want int64 // -1: refused
	}{
		"default":                {fmt.Sprintf(entry("git", "github.com", ""), ""), DefaultMaxPushCommandBytes},
		"set":                    {fmt.Sprintf(entry("git", "github.com", ""), `,"maxPushCommandBytes":67108864`), 64 << 20},
		"under a small request":  {fmt.Sprintf(entry("git", "github.com", `"maxRequestBytes":1048576,`), ""), 1 << 20},
		"over the request limit": {fmt.Sprintf(entry("git", "github.com", `"maxRequestBytes":1048576,`), `,"maxPushCommandBytes":2097152`), -1},
		"negative":               {fmt.Sprintf(entry("git", "github.com", ""), `,"maxPushCommandBytes":-1`), -1},
	} {
		c, err := Parse([]byte(tc.doc))
		switch {
		case tc.want < 0 && err == nil:
			t.Errorf("%s accepted", name)
		case tc.want >= 0 && (err != nil || c.entries[0].Git.MaxPushCommandBytes != tc.want):
			t.Errorf("%s: %v %+v", name, err, c.entries)
		}
	}
	api := `{"entries":[{"name":"api","host":"api.github.com","kind":"github-api","pools":["p"],"git":{"appID":7,"installationID":42,"maxPushCommandBytes":1048576,
	  "repos":[{"repo":"example-org/example-repo","access":"write","operations":["pr.read"]}]}}]}`
	if _, err := Parse([]byte(api)); err == nil || !strings.Contains(err.Error(), "maxPushCommandBytes") {
		t.Errorf("github-api: %v", err)
	}
}

func TestGitHubAPIReadsTheRepositoryItself(t *testing.T) {
	read := strings.Replace(apiEntry, `"access":"write"`, `"access":"write","operations":["pr.read"]`, 1)
	c, err := Parse([]byte(`{"entries":[` + read + `]}`))
	if err != nil {
		t.Fatal(err)
	}
	m, _, err := c.GitHubAPIMatch("api.github.com", 443, "GET", "/repos/example-org/example-app", "", "pool-a")
	if err != nil || m.Route != "read-repo" || m.Operation != "pr.read" || m.Write {
		t.Fatalf("GET repository: %+v, %v", m, err)
	}
	for _, tc := range []struct{ method, path string }{
		{"GET", "/repos/example-org/example-app/"},
		{"GET", "/repos/example-org/other"},
		{"GET", "/repos/example-org"},
		{"PATCH", "/repos/example-org/example-app"},
		{"DELETE", "/repos/example-org/example-app"},
	} {
		if _, _, err := c.GitHubAPIMatch("api.github.com", 443, tc.method, tc.path, "", "pool-a"); err == nil {
			t.Errorf("%s %s was allowed", tc.method, tc.path)
		}
	}
	none := strings.Replace(apiEntry, `"access":"write"`, `"access":"write","operations":["pr.list"]`, 1)
	c, err = Parse([]byte(`{"entries":[` + none + `]}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := c.GitHubAPIMatch("api.github.com", 443, "GET", "/repos/example-org/example-app", "", "pool-a"); err == nil {
		t.Error("a pool without pr.read read the repository")
	}
}

func TestGitHubAPIReadsBranchesRulesAndCommits(t *testing.T) {
	c, err := Parse([]byte(`{"entries":[` + strings.Replace(apiEntry, `"access":"write"`, `"access":"write","operations":["pr.read"]`, 1) + `]}`))
	if err != nil {
		t.Fatal(err)
	}
	base := "/repos/example-org/example-app/"
	for _, tc := range []struct{ path, query, route string }{
		{"branches", "per_page=100&page=2", "branches"},
		{"branches/staging", "", "branch"},
		{"rules/branches/staging", "", "branch-rules"},
		{"rulesets", "includes_parents=true", "rulesets"},
		{"rulesets/12", "", "ruleset"},
		{"pulls/12/commits", "per_page=50", "pull-commits"},
	} {
		m, _, err := c.GitHubAPIMatch("api.github.com", 443, "GET", base+tc.path, tc.query, "pool-a")
		if err != nil || m.Route != tc.route || m.Operation != "pr.read" || m.Write || m.CloneEntry != nil {
			t.Errorf("GET %s: %v %+v", tc.path, err, m)
		}
	}
	for _, tc := range []struct{ method, path, query string }{
		// Branch protection needs the Administration permission, which no token here holds.
		{"GET", "branches/staging/protection", ""},
		{"GET", "branches/staging/protection/required_status_checks", ""},
		{"GET", "branches/feature/x", ""},
		{"GET", "branches/..", ""},
		{"GET", "rules/branches/a..b", ""},
		{"GET", "rulesets/0", ""},
		{"GET", "branches", "protected=true"},
		{"GET", "pulls/12/commits", "since=x"},
		{"POST", "branches", ""},
		{"PUT", "rulesets/12", ""},
		{"DELETE", "rulesets/12", ""},
		{"POST", "pulls/12/commits", ""},
	} {
		if _, _, err := c.GitHubAPIMatch("api.github.com", 443, tc.method, base+tc.path, tc.query, "pool-a"); err == nil {
			t.Errorf("%s %s?%s was allowed", tc.method, tc.path, tc.query)
		}
	}
	// The user's own account is no repository route.
	if _, _, err := c.GitHubAPIMatch("api.github.com", 443, "GET", "/user", "", "pool-a"); err == nil {
		t.Error("GET /user was allowed")
	}
	none := strings.Replace(apiEntry, `"access":"write"`, `"access":"write","operations":["pr.list"]`, 1)
	c, err = Parse([]byte(`{"entries":[` + none + `]}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := c.GitHubAPIMatch("api.github.com", 443, "GET", base+"branches", "", "pool-a"); err == nil {
		t.Error("a pool without pr.read listed branches")
	}
}

// A file's contents are code: they open only for a pool whose git entry can
// clone the repository, and only for plain paths.
func TestGitHubAPIContentsAreCodeReads(t *testing.T) {
	read := strings.Replace(apiEntry, `"access":"write"`, `"access":"write","operations":["pr.read"]`, 1)
	withGit, err := Parse([]byte(`{"entries":[` + gitEntry + `,` + read + `]}`))
	if err != nil {
		t.Fatal(err)
	}
	alone, err := Parse([]byte(`{"entries":[` + read + `]}`))
	if err != nil {
		t.Fatal(err)
	}
	base := "/repos/example-org/example-app/contents/"
	for _, path := range []string{"README.md", "agents/cursor/the-surgeon/prompt.mdc", ".claude/skills/the-surgeon/SKILL.md"} {
		m, _, err := withGit.GitHubAPIMatch("api.github.com", 443, "GET", base+path, "ref=feature%2Fx", "pool-a")
		if err != nil || m.Route != "contents" || m.Operation != "pr.read" || m.CloneEntry == nil || m.CloneEntry.Kind != "git" || m.Query != "ref=feature%2Fx" {
			t.Errorf("%s with a git entry: %v %+v", path, err, m)
		}
		if _, _, err := alone.GitHubAPIMatch("api.github.com", 443, "GET", base+path, "", "pool-a"); !errors.Is(err, ErrUnlisted) {
			t.Errorf("%s without a git entry: %v", path, err)
		}
	}
	for _, tc := range []struct{ method, path, query string }{
		{"GET", "a/../b", ""},
		{"GET", "..", ""},
		{"GET", "a/./b", ""},
		{"GET", "a//b", ""},
		{"GET", "a b", ""},
		{"GET", strings.Repeat("a/", 13) + "b", ""},
		{"GET", "README.md", "ref=main&x=1"},
		{"GET", "README.md", "ref=a&ref=b"},
		{"GET", "README.md", "ref=a;b"},
		{"PUT", "README.md", ""},
		{"DELETE", "README.md", ""},
	} {
		if _, _, err := withGit.GitHubAPIMatch("api.github.com", 443, tc.method, base+tc.path, tc.query, "pool-a"); err == nil {
			t.Errorf("%s %s?%s was allowed", tc.method, tc.path, tc.query)
		}
	}
	if _, _, err := withGit.GitHubAPIMatch("api.github.com", 443, "GET", "/repos/example-org/example-app/contents", "", "pool-a"); err == nil {
		t.Error("the repository root listing was allowed")
	}
}

func TestGitHubAPIReadsAWorkflowRunAttempt(t *testing.T) {
	c, err := Parse([]byte(`{"entries":[` + strings.Replace(apiEntry, `"access":"write"`, `"access":"write","operations":["actions.read"]`, 1) + `]}`))
	if err != nil {
		t.Fatal(err)
	}
	base := "/repos/example-org/example-app/actions/runs/9/attempts/"
	for _, tc := range []struct{ method, path, query string }{
		{"GET", "0", ""},
		{"GET", "x", ""},
		{"GET", "2/logs", ""},
		{"GET", "2/jobs", "x=1"},
		{"POST", "2", ""},
		{"POST", "2/jobs", ""},
	} {
		if _, _, err := c.GitHubAPIMatch("api.github.com", 443, tc.method, base+tc.path, tc.query, "pool-a"); err == nil {
			t.Errorf("%s %s?%s was allowed", tc.method, tc.path, tc.query)
		}
	}
}

func TestRequestBranchNamesTheRefAReadRouteCarries(t *testing.T) {
	for _, c := range []struct {
		rest  []string
		query string
		want  string
	}{
		{nil, "", ""},
		{[]string{"branches", "main"}, "", "main"},
		{[]string{"rules", "branches", "release"}, "page=1", "release"},
		{[]string{"compare", "main...feature"}, "", "feature"},
		{[]string{"contents", "a", "b"}, "ref=topic", "topic"},
		{[]string{"actions", "runs"}, "branch=topic&page=2", "topic"},
		{[]string{"pulls", "1"}, "", ""},
	} {
		if got := requestBranch(c.rest, c.query); got != c.want {
			t.Errorf("requestBranch(%v, %q) = %q, want %q", c.rest, c.query, got, c.want)
		}
	}
}

func TestGitHubRateLimitRoute(t *testing.T) {
	parse := func(operations string) Catalog {
		t.Helper()
		doc := `{"name":"github-api","host":"api.github.com","kind":"github-api","pools":["pool-a"],
			"git":{"appID":7,"installationID":42,"repos":[
				{"repo":"example-org/first","access":"write","operations":["pr.read"]},
				{"repo":"example-org/example-app","access":"write","operations":[` + operations + `]}]}}`
		c, err := Parse([]byte(`{"entries":[` + doc + `]}`))
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	granted := parse(`"actions.read"`)
	m, ok, err := granted.GitHubAPIMatch("api.github.com", 443, "GET", "/rate_limit", "", "pool-a")
	if !ok || err != nil {
		t.Fatalf("GET /rate_limit: ok %v err %v", ok, err)
	}
	// The first listed repository lacks actions.read, so the route takes the one that has it.
	if m.Route != "rate-limit" || m.Operation != "actions.read" || m.Permissions != "actions" || m.Write || m.Repo.Repo != "example-org/example-app" {
		t.Errorf("match %+v", m)
	}
	for _, tc := range []struct {
		name        string
		c           Catalog
		method, qry string
		pool, path  string
		want        error
	}{
		{"pool without actions.read", parse(`"pr.read"`), "GET", "", "pool-a", "/rate_limit", ErrPool},
		{"other pool", granted, "GET", "", "pool-b", "/rate_limit", ErrPool},
		{"write method", granted, "POST", "", "pool-a", "/rate_limit", ErrMethod},
		{"query", granted, "GET", "resource=core", "pool-a", "/rate_limit", ErrUnlisted},
		{"longer path", granted, "GET", "", "pool-a", "/rate_limit/core", ErrUnlisted},
	} {
		got, ok, err := tc.c.GitHubAPIMatch("api.github.com", 443, tc.method, tc.path, tc.qry, tc.pool)
		if !ok || !errors.Is(err, tc.want) {
			t.Errorf("%s: ok %v err %v, want %v", tc.name, ok, err, tc.want)
		}
		// A refusal names an entry only when the requesting pool is listed on it.
		if wantEntry := tc.pool == "pool-a" && tc.want != ErrUnlisted; (got.Entry != nil) != wantEntry {
			t.Errorf("%s: refusal entry %v, want one: %v", tc.name, got.Entry, wantEntry)
		}
	}
}

func TestRebindRateLimitFollowsTheRequestersLimit(t *testing.T) {
	doc := `{"name":"github-api","host":"api.github.com","kind":"github-api","pools":["pool-a"],
		"git":{"appID":7,"installationID":42,"repos":[
			{"repo":"example-org/first","access":"write","operations":["actions.read"]},
			{"repo":"example-org/second","access":"write","operations":["actions.read"]},
			{"repo":"example-org/third","access":"write","operations":["pr.read"]}]}}`
	c, err := Parse([]byte(`{"entries":[` + doc + `]}`))
	if err != nil {
		t.Fatal(err)
	}
	m, _, err := c.GitHubAPIMatch("api.github.com", 443, "GET", "/rate_limit", "", "pool-a")
	if err != nil || m.Repo.Repo != "example-org/first" {
		t.Fatalf("match %+v err %v", m, err)
	}
	only := func(repo string) func(string) bool { return func(r string) bool { return r == repo } }
	for _, tc := range []struct {
		name, want string
		allow      func(string) bool
	}{
		{"unrestricted requester keeps the first", "example-org/first", func(string) bool { return true }},
		{"limited to the second", "example-org/second", only("example-org/second")},
		{"limited to a repository without actions.read", "example-org/first", only("example-org/third")},
		{"limited to nothing here", "example-org/first", func(string) bool { return false }},
	} {
		if got := c.RebindRateLimit(m, "pool-a", tc.allow); got.Repo.Repo != tc.want {
			t.Errorf("%s: repo %s, want %s", tc.name, got.Repo.Repo, tc.want)
		}
	}
	// Another route is left alone.
	other := m
	other.Route = "actions"
	if got := c.RebindRateLimit(other, "pool-a", only("example-org/second")); got.Repo.Repo != "example-org/first" {
		t.Errorf("another route rebound to %s", got.Repo.Repo)
	}
}

func TestPublicGitRepositories(t *testing.T) {
	const entry = `{"name":"github","host":"github.com","kind":"git","pools":["pool-a"],"git":{"appID":7,"installationID":42,"repos":[
		{"repo":"example-org/app","access":"write"},{"repo":"%s","access":"%s","public":true}]}}`
	parse := func(repo, access string) (Catalog, error) {
		return Parse([]byte(`{"entries":[` + fmt.Sprintf(entry, repo, access) + `]}`))
	}
	c, err := parse("other-org/tool", "read")
	if err != nil {
		t.Fatal(err)
	}
	if scope := c.GitScope(42); len(scope.Repos) != 1 || scope.Repos[0] != "example-org/app" {
		t.Errorf("scope lists a public repository: %v", scope.Repos)
	}
	for _, tc := range []struct{ method, path, query string }{
		{"GET", "/other-org/tool/info/refs", "service=git-upload-pack"},
		{"GET", "/other-org/tool.git/info/refs", "service=git-upload-pack"},
		{"POST", "/other-org/tool/git-upload-pack", ""},
		{"POST", "/other-org/tool.git/git-upload-pack", ""},
	} {
		if g, _, err := c.GitMatch("github.com", 443, tc.method, tc.path, tc.query, "pool-a"); err != nil || !g.Repo.Public {
			t.Errorf("%s %s: %v", tc.method, tc.path, err)
		}
	}
	for _, tc := range []struct{ method, path, query string }{
		{"GET", "/other-org/tool.git/info/refs", "service=git-receive-pack"},
		{"POST", "/other-org/tool.git/git-receive-pack", ""},
	} {
		if _, _, err := c.GitMatch("github.com", 443, tc.method, tc.path, tc.query, "pool-a"); !errors.Is(err, ErrReadOnly) {
			t.Errorf("%s %s: %v, want read only", tc.method, tc.path, err)
		}
	}
	if _, err := parse("example-org/other", "read"); err == nil {
		t.Error("a public repository in the installation's owner was accepted")
	}
	if _, err := parse("other-org/tool", "write"); err == nil {
		t.Error("a public repository with write access was accepted")
	}
	held := strings.Replace(apiEntry, `"installationID":42`, `"installationID":43`, 1)
	held = strings.Replace(held, "example-org/example-app", "Other-Org/private", 1)
	doc := `{"entries":[` + fmt.Sprintf(entry, "other-org/tool", "read") + "," + held + `]}`
	if _, err := Parse([]byte(doc)); err == nil || !strings.Contains(err.Error(), `entry "github-api"`) {
		t.Errorf("a public repository whose owner holds a token-backed repository on another installation: %v", err)
	}
	api := strings.Replace(fmt.Sprintf(entry, "other-org/tool", "read"), `"kind":"git"`, `"kind":"github-api","host":"api.github.com"`, 1)
	api = strings.Replace(api, `"host":"github.com",`, "", 1)
	if _, err := Parse([]byte(`{"entries":[` + api + `]}`)); err == nil {
		t.Error("public on a github-api entry was accepted")
	}
}
