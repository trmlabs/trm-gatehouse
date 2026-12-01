package httpcatalog

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// GitHubLimits maps repositories to operations; no field keeps the entry's grant, and a present field narrows it.
type GitHubLimits map[string][]string

func (g *GitHubLimits) UnmarshalJSON(data []byte) error {
	fields, err := uniqueObject(data)
	if err != nil {
		return fmt.Errorf("github must be an object with unique repository keys: %w", err)
	}
	decoded := make(GitHubLimits, len(fields))
	for repo, raw := range fields {
		var operations []string
		if err := json.Unmarshal(raw, &operations); err != nil {
			return err
		}
		decoded[repo] = operations
	}
	*g = decoded
	return nil
}

func (g GitHubLimits) validate() error {
	if g == nil {
		return nil
	}
	if len(g) == 0 || len(g) > 100 {
		return errors.New("github lists from one to 100 repositories")
	}
	for repo, ops := range g {
		if !repoPattern.MatchString(repo) || strings.Contains(repo, "..") || strings.HasSuffix(repo, ".git") || len(ops) == 0 {
			return fmt.Errorf("github repository %q must be lower-case owner/name with one or more operations", repo)
		}
		seen := map[string]bool{}
		for _, op := range ops {
			_, api := githubOperations[op]
			if (!api && op != "git.fetch" && op != "git.push") || seen[op] {
				return fmt.Errorf("github repository %q: unknown or repeated operation %q", repo, op)
			}
			seen[op] = true
		}
	}
	return nil
}

// AllowsGitHub applies only the Automation's additional limit; callers still authorize its entries, pool and writes.
func (a Automation) AllowsGitHub(repo, operation string) bool {
	return a.GitHub == nil || slices.Contains(a.GitHub[repo], operation)
}

// ErrAutomationGitHubScope is a repository or operation outside the Automation's GitHub limit.
var ErrAutomationGitHubScope = errors.New("GitHub request is outside the Automation's repository and operation grant")
