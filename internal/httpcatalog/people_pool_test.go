package httpcatalog

import (
	"encoding/json"
	"testing"
)

// peopleCatalog gives the Cursor person pool a ccpool_ ID and a second, Claude runner harness.
func peopleCatalog() map[string]any {
	c := harnessCatalog()
	cursor := harnessAt(c, 0)
	cursor["identity"].(map[string]any)["kind"] = "session-jwt"
	cursor["identity"].(map[string]any)["requester"] = map[string]any{"kind": "cursor-oidc"}
	cursor["authorization"].(map[string]any)["mode"] = "person"
	pool := c["pools"].([]any)[0].(map[string]any)
	pool["identity"], pool["ceiling"], pool["ccpoolID"] = "cursor-session", "T2", "ccpool_people"
	claude := map[string]any{"name": "claude-runners", "trustDomain": cursor["trustDomain"],
		"identity":      map[string]any{"kind": "session-jwt", "ownerKind": "ServiceAccount", "namespaces": []any{"cursor"}, "imageDigests": []any{digestB}, "requester": map[string]any{"kind": "session-jwt"}},
		"path":          map[string]any{"kind": "sidecar"},
		"authorization": map[string]any{"mode": "person", "poolName": "example-workers"},
		"client":        map[string]any{"proxyEnv": "GATEHOUSE_HTTPS_PROXY", "caFileEnv": "GATEHOUSE_CA_FILE"}}
	c["harnesses"] = append(c["harnesses"].([]any), claude)
	return c
}

func TestPeoplePoolCarriesCursorAndClaudeHarnesses(t *testing.T) {
	catalog, err := parseCatalog(t, peopleCatalog())
	if err != nil {
		t.Fatal(err)
	}
	p, _ := catalog.Pool("example-workers")
	claude, ok := p.ClaudeProfile()
	if p.Profile().RequesterKind() != RequesterCursorOIDC || !ok || claude.Name != "claude-runners" || !claude.Explicit || !p.TakesClaudeSessions() {
		t.Fatalf("profiles: %+v %+v %v", p.Profile(), claude, ok)
	}
	if other, _ := catalog.Pool("claude-sessions"); !other.TakesClaudeSessions() {
		t.Fatal("a claude-session pool does not take Claude sessions")
	}
	data, _ := json.Marshal(peopleCatalog())
	tolerant, dropped, err := ParseTolerant(data)
	if err != nil || len(dropped) != 0 {
		t.Fatalf("tolerant: %v %+v", err, dropped)
	}
	if p, _ := tolerant.Pool("example-workers"); p.Profile().Name != "cursor" {
		t.Fatalf("tolerant kept %+v", p.Profile())
	}
	if _, ok := tolerant.Pool("example-workers"); !ok {
		t.Fatal("tolerant dropped the pool")
	}
	if p, _ := tolerant.Pool("example-workers"); func() bool { _, ok := p.ClaudeProfile(); return !ok }() {
		t.Fatal("tolerant dropped the Claude harness")
	}
}

// A Claude harness alone on a cursor-session pool is its profile, so its Pods are still checked at admission.
func TestClaudeHarnessAloneIsThePoolsProfile(t *testing.T) {
	c := peopleCatalog()
	hs := c["harnesses"].([]any)
	c["harnesses"] = append([]any{}, hs[1:]...)
	catalog, err := parseCatalog(t, c)
	if err != nil {
		t.Fatal(err)
	}
	p, _ := catalog.Pool("example-workers")
	if _, ok := p.ClaudeProfile(); ok || p.Profile().Name != "claude-runners" || !p.Profile().Explicit || !p.TakesClaudeSessions() {
		t.Fatalf("profile %+v", p.Profile())
	}
}

func TestPeoplePoolRefusals(t *testing.T) {
	for name, mutate := range map[string]func(c map[string]any){
		"no ccpool_ ID": func(c map[string]any) {
			delete(c["pools"].([]any)[0].(map[string]any), "ccpoolID")
		},
		"a malformed ccpool_ ID": func(c map[string]any) {
			c["pools"].([]any)[0].(map[string]any)["ccpoolID"] = "pool_people"
		},
		"two Cursor harnesses": func(c map[string]any) {
			harnessAt(c, 3)["identity"].(map[string]any)["requester"] = map[string]any{"kind": "cursor-oidc"}
		},
		"two Claude harnesses": func(c map[string]any) {
			harnessAt(c, 0)["identity"].(map[string]any)["requester"] = map[string]any{"kind": "session-jwt"}
		},
		"a Claude harness deciding for the pool": func(c map[string]any) {
			harnessAt(c, 3)["authorization"].(map[string]any)["mode"] = "pool"
		},
		"a Claude harness on a pool-token pod": func(c map[string]any) {
			harnessAt(c, 3)["identity"].(map[string]any)["kind"] = "pod-token"
		},
	} {
		c := peopleCatalog()
		mutate(c)
		if _, err := parseCatalog(t, c); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
