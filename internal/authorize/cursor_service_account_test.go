package authorize

import (
	"context"
	"testing"
	"time"

	"github.com/trmlabs/trm-gatehouse/internal/authorize/authorizetest"
	"github.com/trmlabs/trm-gatehouse/internal/brokercore"
	"github.com/trmlabs/trm-gatehouse/internal/httpcatalog"
	"github.com/trmlabs/trm-gatehouse/internal/runnerid"
)

// serviceAccountCatalog lists a run-token block granting subagents, auto-1, and ciao, the block for Cursor service account sa-1.
func serviceAccountCatalog(t *testing.T) httpcatalog.Catalog {
	t.Helper()
	entry := func(name, extra string) string {
		return `{"name":"` + name + `","host":"api.` + name + `.example","pathPrefixes":["/v1/"],"methods":["GET"],"header":"Authorization","scheme":"Bearer",` +
			`"placeholder":"__vault_KEY__","key":{"mount":"gatehouse","path":"vendors/x","field":"key"},"pools":["automations"]` + extra + `}`
	}
	c, err := httpcatalog.Parse([]byte(`{
		"pools":[{"name":"automations","namespace":"cursor","serviceAccount":"worker","identity":"cursor-automation","ceiling":"T2"}],
		"entries":[` + entry("tracker", "") + `,` + entry("ledger", `,"tier":"T1","requires":["`+automationGroup+`"]`) + `],
		"automations":[
			{"id":"auto-1","name":"explorer","owner":"platform-team","entries":["tracker","ledger"],"subagents":2},
			{"id":"ciao","name":"ciao","owner":"devex-team","entries":["tracker"],"cursorServiceAccount":"sa-1","settings":{"REPO":"b2b"}}]}`))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func serviceAccountRun(account, run, source, automation string) runnerid.Session {
	return runnerid.Session{Kind: runnerid.KindAgent, Subject: "service_account:" + account, Owner: "service_account:" + account, Run: run,
		Source: source, Automation: automation, Team: "7", Unnamed: runnerid.UnnamedServiceAccount}
}

var serviceAccountRuns = cursorRuns{
	"ciao":          serviceAccountRun("sa-1", "bc-50", "API", ""),
	"ciao-website":  serviceAccountRun("sa-1", "bc-51", "WEBSITE", ""),
	"ciao-slack":    serviceAccountRun("sa-1", "bc-52", "SLACK", ""),
	"ciao-named":    serviceAccountRun("sa-1", "bc-53", "AUTOMATIONS", "ciao"),
	"ciao-auto-id":  serviceAccountRun("sa-1", "bc-54", "API", "auto-1"),
	"unknown":       serviceAccountRun("sa-9", "bc-55", "API", ""),
	"user-api":      {Kind: runnerid.KindPerson, Subject: "alice@example.com", Owner: "user:1", Run: "bc-56", Source: "API", Team: "7"},
	"explorer":      automationRun("alice@example.com", "bc-57", "auto-1"),
	"svc-explorer":  serviceAccountRun("sa-1", "bc-58", "AUTOMATIONS", "auto-1"),
	"forged-person": {Kind: runnerid.KindPerson, Subject: "service_account:sa-1", Owner: "user:1", Run: "bc-59", Source: "API", Team: "7"},
}

func resolveServiceAccountRun(t *testing.T, pool httpcatalog.Pool, token string, b Binder) (Requester, string) {
	t.Helper()
	if mb, ok := b.(*authorizetest.MemBinder); ok && pool.GrantsSubagents() {
		b = &Subagents{Binder: mb, Registry: &memSubagents{}, Pods: &livePods{}, Wait: time.Millisecond}
	}
	return Resolve(context.Background(), pool, token, Claims{Pod: "pod-" + token, ClaimedRun: serviceAccountRuns[token].Run}, serviceAccountRuns, b)
}

// A run sa-1 started through the API is served as ciao, and the audit row names the block and the account.
func TestServiceAccountAPIRunIsServedAsItsBlock(t *testing.T) {
	catalog := serviceAccountCatalog(t)
	pool, _ := catalog.Pool("automations")
	who, refusal := resolveServiceAccountRun(t, pool, "ciao", &authorizetest.MemBinder{})
	if refusal != "" || who.Kind != "automation" || who.Subject != "ciao" || who.Source != SourceCursorServiceAccount || who.Automation != "ciao" ||
		who.AutomationName != "ciao" || who.AutomationOwner != "devex-team" || who.RunPerson != "service_account:sa-1" || who.Run != "bc-50" ||
		who.TokenSHA256 != "sha-ciao" {
		t.Fatalf("%q %+v", refusal, who)
	}
	if user, agent := who.Identities(); user != "service_account:sa-1" || agent != "ciao" || who.Audited() != "service_account:sa-1" {
		t.Errorf("identities %q %q %q", user, agent, who.Audited())
	}
	if who.BranchSegment() != "automation-ciao" || who.Settings()["REPO"] != "b2b" {
		t.Errorf("branch segment %q settings %v", who.BranchSegment(), who.Settings())
	}
	tracker, _ := catalog.Match("api.tracker.example", 443, "GET", "/v1/x", "automations")
	ledger, _ := catalog.Match("api.ledger.example", 443, "GET", "/v1/x", "automations")
	if d := Decide(context.Background(), nil, pool, *tracker, who); !d.Allowed {
		t.Errorf("listed entry: %+v", d)
	}
	if d := Decide(context.Background(), nil, pool, *ledger, who); d.Allowed || d.Outcome != "automation_not_granted" {
		t.Errorf("unlisted entry: %+v", d)
	}
	att := Attribute(context.Background(), pool, "ciao", Claims{Pod: "pod-ciao"}, serviceAccountRuns, &Subagents{Binder: &authorizetest.MemBinder{}, Registry: &memSubagents{}, Pods: &livePods{}})
	if att.Source != SourceCursorServiceAccount || att.Automation != "ciao" || att.AutomationOwner != "devex-team" || att.RunPerson != "service_account:sa-1" || att.Run != "bc-50" {
		t.Errorf("attribute %+v", att)
	}
	// The block grants no subagents: its run is not an Automation's.
	if _, refusal := RegisterSubagent(context.Background(), pool, who, Claims{}, "bc-60", &Subagents{Binder: &authorizetest.MemBinder{}, Registry: &memSubagents{}, Pods: &livePods{}}); refusal != "not_automation" {
		t.Errorf("subagent registration: %q", refusal)
	}
}

// Only an API run of a listed account with no Automation id reaches a service account's block; every other run keeps today's answer.
func TestServiceAccountBlockRefusesOtherRuns(t *testing.T) {
	pool, _ := serviceAccountCatalog(t).Pool("automations")
	for _, b := range []Binder{&authorizetest.MemBinder{}, &Subagents{Binder: &authorizetest.MemBinder{}, Registry: &memSubagents{}, Pods: &livePods{}, Wait: 10 * time.Millisecond}} {
		for token, want := range map[string]string{
			"unknown":       "not_automation",
			"user-api":      "not_automation",
			"ciao-website":  "not_automation",
			"ciao-slack":    "not_automation",
			"ciao-auto-id":  "not_automation",
			"forged-person": "not_automation",
			"ciao-named":    "automation_unlisted",
			"forged":        "session_token",
		} {
			if who, refusal := resolveServiceAccountRun(t, pool, token, b); refusal != want || who.Kind == "automation" {
				t.Errorf("%T %s: %q %+v, want %q", b, token, refusal, who, want)
			}
		}
	}
	// A run token naming a run-token block is served as before, whoever its owner.
	for token, want := range map[string]string{"explorer": "alice@example.com", "svc-explorer": ""} {
		who, refusal := resolveServiceAccountRun(t, pool, token, &authorizetest.MemBinder{})
		if refusal != "" || who.Subject != "auto-1" || who.Source != "AUTOMATIONS" || who.RunPerson != want {
			t.Errorf("%s: %q %+v", token, refusal, who)
		}
	}
}

// A person pool never serves a service account's block; its run there is a run with no person.
func TestServiceAccountBlockIsOnlyOnAutomationPools(t *testing.T) {
	c, err := httpcatalog.Parse([]byte(`{
		"pools":[{"name":"people","namespace":"cursor","serviceAccount":"worker","identity":"cursor-session","ceiling":"T0"}],
		"entries":[{"name":"tracker","host":"api.tracker.example","pathPrefixes":["/v1/"],"methods":["GET"],"header":"Authorization","scheme":"Bearer",
			"placeholder":"__vault_KEY__","key":{"mount":"gatehouse","path":"vendors/x","field":"key"},"pools":["people"]}],
		"automations":[{"id":"ciao","name":"ciao","owner":"devex-team","entries":["tracker"],"cursorServiceAccount":"sa-1"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	pool, _ := c.Pool("people")
	if who, refusal := resolveServiceAccountRun(t, pool, "ciao", &authorizetest.MemBinder{}); refusal != "no_person" || who.Kind == "automation" {
		t.Fatalf("%q %+v", refusal, who)
	}
}

// A run its parent registered stays that Automation's subagent even when its service account names a block; an unreadable registry refuses.
func TestRegisteredSubagentOutranksServiceAccountBlock(t *testing.T) {
	pool, _ := serviceAccountCatalog(t).Pool("automations")
	reg, pods := &memSubagents{}, &livePods{}
	b := &Subagents{Binder: &authorizetest.MemBinder{}, Registry: reg, Pods: pods, Wait: 10 * time.Millisecond}
	notAfter := time.Now().Add(time.Hour)
	claims := Claims{Pod: "pod-svc-explorer", ClaimedRun: "bc-58", NotAfter: notAfter,
		PodRef: brokercore.PodRef{Namespace: "cursor", Name: "worker-1", UID: "pod-svc-explorer", Container: "agent"}}
	pods.set("pod-svc-explorer", "bc-58", true)
	parent, refusal := Resolve(context.Background(), pool, "svc-explorer", claims, serviceAccountRuns, b)
	if refusal != "" {
		t.Fatalf("parent: %q", refusal)
	}
	if _, refusal := RegisterSubagent(context.Background(), pool, parent, claims, "bc-50", b); refusal != "" {
		t.Fatalf("register: %q", refusal)
	}
	who, refusal := resolveServiceAccountRun(t, pool, "ciao", b)
	if refusal != "" || who.Subject != "auto-1" || who.ParentRun != "bc-58" || who.Source != "API" {
		t.Fatalf("registered run: %q %+v", refusal, who)
	}
	reg.fail = true
	if _, refusal := resolveServiceAccountRun(t, pool, "ciao", b); refusal != "subagent_unavailable" {
		t.Fatalf("unreadable registry: %q", refusal)
	}
}

// A pool granting no subagents never reads the registry, so an outage does not refuse the block's runs.
func TestServiceAccountBlockIgnoresRegistryWithoutSubagentGrant(t *testing.T) {
	c, err := httpcatalog.Parse([]byte(`{
		"pools":[{"name":"automations","namespace":"cursor","serviceAccount":"worker","identity":"cursor-automation","ceiling":"T2"}],
		"entries":[{"name":"tracker","host":"api.tracker.example","pathPrefixes":["/v1/"],"methods":["GET"],"header":"Authorization","scheme":"Bearer",
			"placeholder":"__vault_KEY__","key":{"mount":"gatehouse","path":"vendors/x","field":"key"},"pools":["automations"]}],
		"automations":[{"id":"ciao","name":"ciao","owner":"devex-team","entries":["tracker"],"cursorServiceAccount":"sa-1"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	pool, _ := c.Pool("automations")
	b := &Subagents{Binder: &authorizetest.MemBinder{}, Registry: &memSubagents{fail: true}, Pods: &livePods{}}
	if who, refusal := resolveServiceAccountRun(t, pool, "ciao", b); refusal != "" || who.Subject != "ciao" {
		t.Fatalf("%q %+v", refusal, who)
	}
}

// A Pod first served as the block stays on it when a registration lands later, and its refusals are attributed to the block.
func TestServiceAccountBlockChoiceIsPinnedPerPod(t *testing.T) {
	pool, _ := serviceAccountCatalog(t).Pool("automations")
	reg, pods := &memSubagents{}, &livePods{}
	b := &Subagents{Binder: &authorizetest.MemBinder{}, Registry: reg, Pods: pods, Wait: 10 * time.Millisecond}
	if who, refusal := resolveServiceAccountRun(t, pool, "ciao", b); refusal != "" || who.Subject != "ciao" {
		t.Fatalf("first request: %q %+v", refusal, who)
	}
	registerSubagent(t, pool, reg, pods, b)
	if who, refusal := resolveServiceAccountRun(t, pool, "ciao", b); refusal != "" || who.Subject != "ciao" || who.ParentRun != "" {
		t.Fatalf("after registration: %q %+v", refusal, who)
	}
	if att := Attribute(context.Background(), pool, "ciao", Claims{Pod: "pod-ciao"}, serviceAccountRuns, b); att.Source != SourceCursorServiceAccount || att.Automation != "ciao" {
		t.Errorf("pinned Pod attributed %+v", att)
	}
	// A pinned Pod is served without reading the registry.
	reg.fail = true
	if who, refusal := resolveServiceAccountRun(t, pool, "ciao", b); refusal != "" || who.Subject != "ciao" {
		t.Fatalf("registry down: %q %+v", refusal, who)
	}
	// A Pod the registry knows as a subagent and that has no pin is not attributed to the block.
	reg.fail = false
	if att := Attribute(context.Background(), pool, "ciao", Claims{Pod: "pod-fresh"}, serviceAccountRuns, b); att.Source == SourceCursorServiceAccount {
		t.Errorf("registered run attributed to the block: %+v", att)
	}
}

// A clone whose first request precedes its parent's registration waits for it and is served as the parent's block.
func TestServiceAccountClonePrecedingRegistrationIsASubagent(t *testing.T) {
	pool, _ := serviceAccountCatalog(t).Pool("automations")
	reg, pods := &memSubagents{}, &livePods{}
	b := &Subagents{Binder: &authorizetest.MemBinder{}, Registry: reg, Pods: pods, Wait: 5 * time.Second}
	go func() {
		time.Sleep(100 * time.Millisecond)
		registerSubagent(t, pool, reg, pods, b)
	}()
	who, refusal := resolveServiceAccountRun(t, pool, "ciao", b)
	if refusal != "" || who.Subject != "auto-1" || who.ParentRun != "bc-58" {
		t.Fatalf("clone: %q %+v", refusal, who)
	}
}

// A pool granting subagents refuses a service account's run when the session store cannot serve them, rather than skip the registry.
func TestServiceAccountBlockNeedsSubagentStore(t *testing.T) {
	pool, _ := serviceAccountCatalog(t).Pool("automations")
	if _, refusal := Resolve(context.Background(), pool, "ciao", Claims{Pod: "pod-ciao", ClaimedRun: "bc-50"}, serviceAccountRuns, &authorizetest.MemBinder{}); refusal != "subagent_unavailable" {
		t.Fatalf("%q", refusal)
	}
}

func registerSubagent(t *testing.T, pool httpcatalog.Pool, reg *memSubagents, pods *livePods, b *Subagents) {
	t.Helper()
	claims := Claims{Pod: "pod-svc-explorer", ClaimedRun: "bc-58", NotAfter: time.Now().Add(time.Hour),
		PodRef: brokercore.PodRef{Namespace: "cursor", Name: "worker-1", UID: "pod-svc-explorer", Container: "agent"}}
	pods.set("pod-svc-explorer", "bc-58", true)
	parent, refusal := Resolve(context.Background(), pool, "svc-explorer", claims, serviceAccountRuns, b)
	if refusal != "" {
		t.Errorf("parent: %q", refusal)
		return
	}
	if _, refusal := RegisterSubagent(context.Background(), pool, parent, claims, "bc-50", b); refusal != "" {
		t.Errorf("register: %q", refusal)
	}
}

// An API run on a pool where some block grants subagents waits only the configured window for a parent, then is the block's.
func TestServiceAccountFirstRequestWaitIsBounded(t *testing.T) {
	pool, _ := serviceAccountCatalog(t).Pool("automations")
	b := &Subagents{Binder: &authorizetest.MemBinder{}, Registry: &memSubagents{}, Pods: &livePods{}, Wait: 200 * time.Millisecond}
	start := time.Now()
	who, refusal := Resolve(context.Background(), pool, "ciao", Claims{Pod: "pod-ciao", ClaimedRun: "bc-50"}, serviceAccountRuns, b)
	if refusal != "" || who.Subject != "ciao" {
		t.Fatalf("%q %+v", refusal, who)
	}
	if took := time.Since(start); took < 150*time.Millisecond || took > 5*time.Second {
		t.Errorf("first request took %v, want about the 200ms window", took)
	}
}

// A request cancelled during the wait is refused and pins nothing, so a later registration still wins.
func TestServiceAccountCancelledWaitDoesNotPinTheBlock(t *testing.T) {
	pool, _ := serviceAccountCatalog(t).Pool("automations")
	b := &Subagents{Binder: &authorizetest.MemBinder{}, Registry: &memSubagents{}, Pods: &livePods{}, Wait: 5 * time.Second}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if _, refusal := Resolve(ctx, pool, "ciao", Claims{Pod: "pod-ciao", ClaimedRun: "bc-50"}, serviceAccountRuns, b); refusal != "subagent_unavailable" {
		t.Fatalf("%q", refusal)
	}
	if _, found, err := b.pin(context.Background(), "cursor-sa-block:pod-ciao"); err != nil || found {
		t.Errorf("a cancelled wait pinned the Pod: found %v, err %v", found, err)
	}
}
