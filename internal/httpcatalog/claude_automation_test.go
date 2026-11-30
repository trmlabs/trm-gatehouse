package httpcatalog

import (
	"slices"
	"strings"
	"testing"
)

// claudeAutomationCatalog is a cursor-automation pool with the given harness requesters and ccpool_ ID, and blocks given as JSON.
func claudeAutomationCatalog(ccpool string, requesters []string, automations string) string {
	var harnesses []string
	for i, r := range requesters {
		digest := digestA
		if i > 0 {
			digest = digestB
		}
		harnesses = append(harnesses, `{"name":"`+r+`-runs","trustDomain":{"issuer":"https://kubernetes.default.svc.cluster.local","keys":"in-cluster","audience":"gatehouse"},`+
			`"identity":{"kind":"session-jwt","ownerKind":"ServiceAccount","namespaces":["automations"],"imageDigests":["`+digest+`"],"requester":{"kind":"`+r+`"}},`+
			`"path":{"kind":"sidecar"},"authorization":{"mode":"automation","poolName":"automations"},"client":{"proxyEnv":"GATEHOUSE_HTTPS_PROXY","caFileEnv":"GATEHOUSE_CA_FILE"}}`)
	}
	pool := `{"name":"automations","namespace":"automations","serviceAccount":"worker","identity":"cursor-automation","ceiling":"T0"`
	if ccpool != "" {
		pool += `,"ccpoolID":"` + ccpool + `"`
	}
	return `{"harnesses":[` + strings.Join(harnesses, ",") + `],"pools":[` + pool + `}],
		"entries":[{"name":"tracker","host":"api.tracker.example","pathPrefixes":["/v1/"],"methods":["GET"],"header":"Authorization","placeholder":"__vault_KEY__","key":{"mount":"gatehouse","path":"vendors/x","field":"key"},"pools":["automations"]}],
		"automations":[` + automations + `]}`
}

const (
	claudeBlock = `{"id":"routine-alice","name":"alerts","owner":"platform-team","entries":["tracker"],"claudeOwner":"alice@example.com"}`
	cursorBlock = `{"id":"auto-1","name":"explorer","owner":"platform-team","entries":["tracker"]}`
)

var (
	cursorAndClaude = []string{RequesterCursorOIDC, RequesterSessionJWT}
	claudeOnly      = []string{RequesterSessionJWT}
)

// An Automation pool carries a Cursor and a Claude harness, and a block is found by its claudeOwner, never by a run naming its id.
func TestAutomationPoolCarriesClaudeHarness(t *testing.T) {
	c, err := Parse([]byte(claudeAutomationCatalog("ccpool_abc", cursorAndClaude, claudeBlock+","+cursorBlock)))
	if err != nil {
		t.Fatal(err)
	}
	p, _ := c.Pool("automations")
	claude, ok := p.ClaudeProfile()
	if !ok || claude.RequesterKind() != RequesterSessionJWT || p.Profile().RequesterKind() != RequesterCursorOIDC || !p.TakesClaudeSessions() {
		t.Fatalf("profiles: %+v %+v %v", p.Profile(), claude, ok)
	}
	if a, ok := p.ClaudeOwnerAutomation("alice@example.com"); !ok || a.ID != "routine-alice" || a.ClaudeOwner != "alice@example.com" {
		t.Fatalf("by claudeOwner: %+v %v", a, ok)
	}
	for _, owner := range []string{"bob@example.com", "Alice@example.com", "routine-alice", "auto-1", ""} {
		if _, ok := p.ClaudeOwnerAutomation(owner); ok {
			t.Errorf("%q found a block", owner)
		}
	}
	// A Claude harness alone is the pool's profile.
	c, err = Parse([]byte(claudeAutomationCatalog("ccpool_abc", claudeOnly, claudeBlock)))
	if err != nil {
		t.Fatal(err)
	}
	if p, _ := c.Pool("automations"); p.Profile().RequesterKind() != RequesterSessionJWT || !p.TakesClaudeSessions() {
		t.Fatalf("Claude alone: %+v", p.Profile())
	}
	// The Cursor harness alone is unchanged, and serves no Claude owner.
	c, err = Parse([]byte(claudeAutomationCatalog("", []string{RequesterCursorOIDC}, claudeBlock+","+cursorBlock)))
	if err != nil {
		t.Fatal(err)
	}
	p, _ = c.Pool("automations")
	if p.TakesClaudeSessions() || p.Profile().RequesterKind() != RequesterCursorOIDC {
		t.Fatalf("Cursor alone: %+v", p.Profile())
	}
	if _, ok := p.ClaudeOwnerAutomation("alice@example.com"); ok {
		t.Fatal("a pool with no Claude harness served a Claude owner")
	}
	if a, ok := p.Automation("auto-1"); !ok || a.ClaudeOwner != "" {
		t.Fatalf("Cursor block: %+v %v", a, ok)
	}
}

func TestClaudeAutomationCatalogRefusals(t *testing.T) {
	for name, doc := range map[string]string{
		"Claude harness with no ccpool_ ID": claudeAutomationCatalog("", cursorAndClaude, claudeBlock),
		"malformed ccpool_ ID":              claudeAutomationCatalog("pool-abc", cursorAndClaude, claudeBlock),
		"two Cursor harnesses":              claudeAutomationCatalog("ccpool_abc", []string{RequesterCursorOIDC, RequesterCursorOIDC}, claudeBlock),
		"two Claude harnesses":              claudeAutomationCatalog("ccpool_abc", []string{RequesterSessionJWT, RequesterSessionJWT}, claudeBlock),
		"one owner in two blocks": claudeAutomationCatalog("ccpool_abc", cursorAndClaude,
			claudeBlock+`,{"id":"routine-alice-2","name":"other","owner":"platform-team","entries":["tracker"],"claudeOwner":"alice@example.com"}`),
	} {
		if _, err := Parse([]byte(doc)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := Parse([]byte(claudeAutomationCatalog("ccpool_abc", []string{RequesterCursorOIDC}, claudeBlock))); err == nil || !strings.Contains(err.Error(), "no Claude automation harness") {
		t.Errorf("ccpool_ ID with no Claude harness: %v", err)
	}
	// A tolerant load drops that pool alone, with its harness, and loads the rest.
	stray := strings.Replace(claudeAutomationCatalog("ccpool_abc", []string{RequesterCursorOIDC}, claudeBlock), `"pools":[`,
		`"pools":[{"name":"other","namespace":"other","serviceAccount":"worker","identity":"workload"},`, 1)
	stray = strings.Replace(stray, `"entries":[`, `"entries":[{"name":"wiki","host":"api.wiki.example","pathPrefixes":["/v1/"],"methods":["GET"],"header":"Authorization",`+
		`"placeholder":"__vault_KEY__","key":{"mount":"gatehouse","path":"vendors/w","field":"key"},"pools":["other"]},`, 1)
	stray = strings.Replace(stray, `{"harnesses":[`, `{"harnesses":[{"name":"other-pods","trustDomain":{"issuer":"https://kubernetes.default.svc.cluster.local","keys":"in-cluster","audience":"gatehouse"},`+
		`"identity":{"kind":"pod-token","ownerKind":"ServiceAccount","namespaces":["other"],"imageDigests":["`+digestB+`"]},"path":{"kind":"sidecar"},`+
		`"authorization":{"mode":"pool","poolName":"other"},"client":{"proxyEnv":"HTTPS_PROXY","caFileEnv":"SSL_CERT_FILE"}},`, 1)
	if c, dropped, err := ParseTolerant([]byte(stray)); err != nil || !slices.Contains(dropped, Dropped{Kind: "pool", Name: "automations", Reason: "names a ccpoolID but no Claude automation harness"}) {
		t.Errorf("tolerant stray ccpoolID: %v %+v", err, dropped)
	} else if _, ok := c.Pool("other"); !ok {
		t.Errorf("tolerant stray ccpoolID dropped the other pool: %+v", dropped)
	}
	people := `{"name":"people-runs","trustDomain":{"issuer":"https://kubernetes.default.svc.cluster.local","keys":"in-cluster","audience":"gatehouse"},` +
		`"identity":{"kind":"session-jwt","ownerKind":"ServiceAccount","namespaces":["people"],"imageDigests":["` + digestA + `"],"requester":{"kind":"session-jwt"}},` +
		`"path":{"kind":"sidecar"},"authorization":{"mode":"person","poolName":"people"},"client":{"proxyEnv":"HTTPS_PROXY","caFileEnv":"SSL_CERT_FILE"}}`
	shared := strings.Replace(claudeAutomationCatalog("ccpool_abc", claudeOnly, claudeBlock), `"pools":[`,
		`"pools":[{"name":"people","namespace":"people","serviceAccount":"worker","identity":"claude-session","ccpoolID":"ccpool_abc"},`, 1)
	shared = strings.Replace(shared, `{"harnesses":[`, `{"harnesses":[`+people+`,`, 1)
	shared = strings.Replace(shared, `"entries":[`, `"entries":[{"name":"wiki","host":"api.wiki.example","pathPrefixes":["/v1/"],"methods":["GET"],"header":"Authorization",`+
		`"placeholder":"__vault_KEY__","key":{"mount":"gatehouse","path":"vendors/w","field":"key"},"pools":["people"]},`, 1)
	if _, err := Parse([]byte(shared)); err == nil || !strings.Contains(err.Error(), "names the ccpoolID") {
		t.Errorf("environment shared with a person pool: %v", err)
	}
	if _, err := Parse([]byte(strings.Replace(shared, `"ccpoolID":"ccpool_abc"},`, `"ccpoolID":"ccpool_people"},`, 1))); err != nil {
		t.Errorf("separate environments refused: %v", err)
	}
	// A tolerant load drops the automation pool alone, and the person pool keeps serving.
	c, dropped, err := ParseTolerant([]byte(shared))
	if err != nil || !slices.Contains(dropped, Dropped{Kind: "pool", Name: "automations", Reason: `names pool "people"'s ccpoolID; an automation pool's Claude environment serves no other pool`}) {
		t.Fatalf("tolerant: %v %+v", err, dropped)
	}
	if _, ok := c.Pool("people"); !ok {
		t.Fatalf("the person pool was dropped: %+v", dropped)
	}
	for name, block := range map[string]string{
		"upper case":        `"claudeOwner":"Alice@example.com"`,
		"no domain":         `"claudeOwner":"alice"`,
		"vendor user id":    `"claudeOwner":"user:u1"`,
		"wildcard":          `"claudeOwner":"*@example.com"`,
		"two addresses":     `"claudeOwner":"alice@example.com,bob@example.com"`,
		"space":             `"claudeOwner":"alice @example.com"`,
		"too long":          `"claudeOwner":"` + strings.Repeat("a", 250) + `@example.com"`,
		"with subagents":    `"claudeOwner":"alice@example.com","subagents":2`,
		"with a token hash": `"claudeOwner":"alice@example.com","tokenSHA256":["` + strings.Repeat("a", 64) + `"],"expires":"2000-01-01T00:00:00Z"`,
		"with gumloop":      `"claudeOwner":"alice@example.com","gumloop":{"orgID":"org1"}`,
	} {
		if _, err := ParseAutomationBlock([]byte(`- {"id":"routine-alice","name":"x","owner":"platform-team","entries":["tracker"],` + block + `}`)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := ParseAutomationBlock([]byte(`- ` + claudeBlock)); err != nil {
		t.Fatalf("valid block refused: %v", err)
	}
}

// A tolerant load drops both blocks claiming one owner and keeps the rest.
func TestTolerantDropsDuplicateClaudeOwner(t *testing.T) {
	doc := claudeAutomationCatalog("ccpool_abc", cursorAndClaude,
		claudeBlock+`,{"id":"routine-alice-2","name":"other","owner":"platform-team","entries":["tracker"],"claudeOwner":"alice@example.com"},`+
			`{"id":"routine-carol","name":"third","owner":"platform-team","entries":["tracker"],"claudeOwner":"carol@example.com"}`)
	c, dropped, err := ParseTolerant([]byte(doc))
	if err != nil || len(dropped) != 2 {
		t.Fatalf("tolerant: %v %+v", err, dropped)
	}
	p, _ := c.Pool("automations")
	if _, ok := p.ClaudeOwnerAutomation("alice@example.com"); ok {
		t.Fatal("a contested owner is still served")
	}
	if a, ok := p.ClaudeOwnerAutomation("carol@example.com"); !ok || a.ID != "routine-carol" {
		t.Fatalf("kept block: %+v %v", a, ok)
	}
}

// twoAutomationPools adds a second automation pool, on the given Claude environment, beside the first on ccpool_abc.
func twoAutomationPools(second string) string {
	doc := claudeAutomationCatalog("ccpool_abc", claudeOnly, claudeBlock)
	harness := `{"name":"second-runs","trustDomain":{"issuer":"https://kubernetes.default.svc.cluster.local","keys":"in-cluster","audience":"gatehouse"},` +
		`"identity":{"kind":"session-jwt","ownerKind":"ServiceAccount","namespaces":["automations2"],"imageDigests":["` + digestB + `"],"requester":{"kind":"session-jwt"}},` +
		`"path":{"kind":"sidecar"},"authorization":{"mode":"automation","poolName":"automations-2"},"client":{"proxyEnv":"GATEHOUSE_HTTPS_PROXY","caFileEnv":"GATEHOUSE_CA_FILE"}}`
	doc = strings.Replace(doc, `{"harnesses":[`, `{"harnesses":[`+harness+`,`, 1)
	doc = strings.Replace(doc, `"pools":[`, `"pools":[{"name":"automations-2","namespace":"automations2","serviceAccount":"worker","identity":"cursor-automation","ccpoolID":"`+second+`"},`, 1)
	return strings.Replace(doc, `"pools":["automations"]`, `"pools":["automations","automations-2"]`, 1)
}

// Two automation pools on one Claude environment are refused, and a tolerant load drops both; on separate environments the owner's block serves both.
func TestAutomationPoolsKeepTheirOwnEnvironments(t *testing.T) {
	if _, err := Parse([]byte(twoAutomationPools("ccpool_abc"))); err == nil || !strings.Contains(err.Error(), "names the ccpoolID") {
		t.Fatalf("shared environment: %v", err)
	}
	_, dropped, err := ParseTolerant([]byte(twoAutomationPools("ccpool_abc")))
	var pools []string
	for _, d := range dropped {
		if d.Kind == "pool" {
			pools = append(pools, d.Name)
		}
	}
	slices.Sort(pools)
	if err != nil || strings.Join(pools, ",") != "automations,automations-2" {
		t.Fatalf("tolerant: %v %v", err, pools)
	}
	c, err := Parse([]byte(twoAutomationPools("ccpool_xyz")))
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"automations", "automations-2"} {
		p, _ := c.Pool(name)
		if a, ok := p.ClaudeOwnerAutomation("alice@example.com"); !ok || a.ID != "routine-alice" {
			t.Errorf("%s: %+v %v", name, a, ok)
		}
	}
}
