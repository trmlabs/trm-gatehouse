package authorize

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/trmlabs/trm-gatehouse/internal/authorize/authorizetest"
	"github.com/trmlabs/trm-gatehouse/internal/entitlement"
	"github.com/trmlabs/trm-gatehouse/internal/httpcatalog"
	"github.com/trmlabs/trm-gatehouse/internal/runnerid"
)

var routineVendors = bothVendors{
	claude: map[string]runnerid.Session{
		"alice":     vendors.claude["alice"],
		"bob":       vendors.claude["bob"],
		"no-email":  vendors.claude["no-email"],
		"agent":     vendors.claude["agent"],
		"elsewhere": vendors.claude["elsewhere"],
	},
	cursor: map[string]runnerid.Session{
		"cursor-explorer": automationRun("alice@example.com", "bc-1", "auto-1"),
		"cursor-routine":  automationRun("alice@example.com", "bc-2", "routine-alice"),
	},
}

// routinePool decides per Automation and carries a Cursor and a Claude harness; routine-alice is alice's Claude block.
func routinePool(t *testing.T) httpcatalog.Pool {
	t.Helper()
	domain := `"trustDomain":{"issuer":"https://kubernetes.default.svc.cluster.local","keys":"in-cluster","audience":"gatehouse"}`
	client := `"client":{"proxyEnv":"GATEHOUSE_HTTPS_PROXY","caFileEnv":"GATEHOUSE_CA_FILE"}`
	harness := func(name, requester, image string) string {
		return `{"name":"` + name + `",` + domain + `,"identity":{"kind":"session-jwt","ownerKind":"ServiceAccount","namespaces":["automations"],"imageDigests":["` + image +
			`"],"requester":{"kind":"` + requester + `"}},"path":{"kind":"sidecar"},"authorization":{"mode":"automation","poolName":"automations"},` + client + `}`
	}
	entry := func(name string) string {
		return `{"name":"` + name + `","host":"api.` + name + `.example","pathPrefixes":["/v1/"],"methods":["GET"],"header":"Authorization",` +
			`"placeholder":"__vault_KEY__","key":{"mount":"gatehouse","path":"vendors/x","field":"key"},"pools":["automations"]}`
	}
	other := "sha256:" + strings.Repeat("2", 64)
	c, err := httpcatalog.Parse([]byte(`{"harnesses":[` + harness("cursor-automations", "cursor-oidc", digest) + `,` + harness("claude-automations", "session-jwt", other) + `],
		"pools":[{"name":"automations","namespace":"automations","serviceAccount":"worker","identity":"cursor-automation","ccpoolID":"ccpool_abc","ceiling":"T2"}],
		"entries":[` + entry("tracker") + `,` + entry("ledger") + `],
		"automations":[
			{"id":"auto-1","name":"explorer","owner":"platform-team","entries":["tracker","ledger"]},
			{"id":"routine-alice","name":"alerts","owner":"security-team","entries":["tracker"],"claudeOwner":"alice@example.com","settings":{"API_BASE":"https://api.example.com/v1"}}]}`))
	if err != nil {
		t.Fatal(err)
	}
	p, _ := c.Pool("automations")
	return p
}

// Every Claude session alice runs in the automations environment is served as her block, and the audit row names both.
func TestClaudeOwnerWithABlockIsAdmitted(t *testing.T) {
	pool, ctx := routinePool(t), context.Background()
	who, refusal := Resolve(ctx, pool, "alice", Claims{Pod: "claude-pod", ClaimedAccount: "user_u1"}, routineVendors, &authorizetest.MemBinder{})
	if refusal != "" || who.Kind != "automation" || who.Subject != "routine-alice" || who.Source != SourceClaudeOwner || who.Automation != "routine-alice" ||
		who.AutomationName != "alerts" || who.AutomationOwner != "security-team" || who.RunPerson != "alice@example.com" || who.Run != "cse_1" ||
		who.TokenID != "jti-1" || !who.Expires.Equal(claudeExpiry) {
		t.Fatalf("%q %+v", refusal, who)
	}
	if user, agent := who.Identities(); user != "alice@example.com" || agent != "routine-alice" || who.Audited() != "alice@example.com" {
		t.Errorf("identities %q %q %q", user, agent, who.Audited())
	}
	if got := who.BranchSegment(); got != "automation-routine-alice" {
		t.Errorf("branch segment %q", got)
	}
	if who.Settings()["API_BASE"] != "https://api.example.com/v1" {
		t.Errorf("settings %v", who.Settings())
	}
	if d := Decide(ctx, nil, pool, httpcatalog.Entry{Name: "tracker", Tier: "T0"}, who); !d.Allowed {
		t.Errorf("listed entry: %+v", d)
	}
	if d := Decide(ctx, nil, pool, httpcatalog.Entry{Name: "ledger", Tier: "T0"}, who); d.Allowed || d.Outcome != "automation_not_granted" {
		t.Errorf("unlisted entry: %+v", d)
	}
}

func TestClaudeOwnerWithoutABlockIsRefused(t *testing.T) {
	pool, ctx := routinePool(t), context.Background()
	for name, c := range map[string]struct{ token, account, want string }{
		"a person no block names": {"bob", "user_u2", "claude_owner_unlisted"},
		"an agent session":        {"agent", "agent:a1", "no_person"},
		"no work email":           {"no-email", "user_u3", "no_person"},
		"another environment":     {"elsewhere", "user_u1", "session_pool"},
		"another account's Pod":   {"alice", "user_u2", "session_run"},
		"forged":                  {"mallory", "user_u1", "session_token"},
	} {
		who, refusal := Resolve(ctx, pool, c.token, Claims{Pod: "pod-" + name, ClaimedAccount: c.account}, routineVendors, &authorizetest.MemBinder{})
		if refusal != c.want || who.Kind == "automation" || who.AutomationName != "" {
			t.Errorf("%s: %q %+v, want %q", name, refusal, who, c.want)
		}
		if r := who.Remedy(refusal); r != "" {
			t.Errorf("%s: a person remedy on an automation pool: %q", name, r)
		}
	}
	// Without the runner annotation the Pod is a Cursor worker's, so a Claude token does not verify.
	if _, refusal := Resolve(ctx, pool, "alice", Claims{Pod: "pod-x"}, routineVendors, &authorizetest.MemBinder{}); refusal != "session_token" {
		t.Errorf("unannotated Pod: %q", refusal)
	}
}

// A person pool still serves a Claude session as its person, whatever automation blocks name them.
func TestPersonPoolUnchangedByClaudeOwners(t *testing.T) {
	ctx := context.Background()
	who, refusal := Resolve(ctx, peoplePool(t), "alice", Claims{Pod: "claude-pod", ClaimedAccount: "user_u1"}, routineVendors, &authorizetest.MemBinder{})
	if refusal != "" || who.Kind != "person" || who.Subject != "alice@example.com" || who.Source != "" || who.AutomationName != "" {
		t.Fatalf("%q %+v", refusal, who)
	}
	if _, refusal := Resolve(ctx, peoplePool(t), "agent", Claims{Pod: "pod-y", ClaimedAccount: "agent:a1"}, routineVendors, &authorizetest.MemBinder{}); refusal != "no_person" {
		t.Errorf("agent on a person pool: %q", refusal)
	}
}

// A Cursor Automation's run on the same pool is served as before, and a Cursor run naming a Claude owner's block is refused.
func TestCursorAutomationUnchangedBesideClaudeOwners(t *testing.T) {
	pool, ctx := routinePool(t), context.Background()
	who, refusal := Resolve(ctx, pool, "cursor-explorer", Claims{Pod: "cursor-pod", ClaimedRun: "bc-1"}, routineVendors, &authorizetest.MemBinder{})
	if refusal != "" || who.Kind != "automation" || who.Subject != "auto-1" || who.Source != runnerid.SourceAutomations || who.RunPerson != "alice@example.com" {
		t.Fatalf("Cursor run: %q %+v", refusal, who)
	}
	if _, refusal := Resolve(ctx, pool, "cursor-routine", Claims{Pod: "cursor-pod-2", ClaimedRun: "bc-2"}, routineVendors, &authorizetest.MemBinder{}); refusal != "automation_unlisted" {
		t.Fatalf("Cursor run naming a Claude block: %q", refusal)
	}
	if who := Attribute(ctx, pool, "cursor-routine", Claims{}, routineVendors, nil); who.AutomationName != "" {
		t.Fatalf("Cursor run naming a Claude block is attributed: %+v", who)
	}
}

// A Claude owner's session registers no subagents.
func TestClaudeOwnerRegistersNoSubagents(t *testing.T) {
	pool, ctx := routinePool(t), context.Background()
	who, refusal := Resolve(ctx, pool, "alice", Claims{Pod: "claude-pod", ClaimedAccount: "user_u1"}, routineVendors, &authorizetest.MemBinder{})
	if refusal != "" {
		t.Fatal(refusal)
	}
	b := &Subagents{Binder: &authorizetest.MemBinder{}, Registry: &memSubagents{}, Pods: &livePods{}}
	if _, refusal := RegisterSubagent(ctx, pool, who, Claims{Pod: "claude-pod", NotAfter: time.Now().Add(time.Hour)}, "bc-9", b); refusal != "not_automation" {
		t.Fatalf("registration: %q", refusal)
	}
}

// A refusal before any entry is authorized still names the block and its owner, and only for a verified, listed owner.
func TestAttributeNamesClaudeOwnerBlock(t *testing.T) {
	pool, ctx := routinePool(t), context.Background()
	who := Attribute(ctx, pool, "alice", Claims{ClaimedAccount: "user_u1"}, routineVendors, nil)
	if who.Source != SourceClaudeOwner || who.Automation != "routine-alice" || who.AutomationName != "alerts" || who.AutomationOwner != "security-team" ||
		who.Run != "cse_1" || who.RunPerson != "alice@example.com" {
		t.Fatalf("%+v", who)
	}
	for _, token := range []string{"bob", "agent", "no-email", "elsewhere", "mallory"} {
		if who := Attribute(ctx, pool, token, Claims{ClaimedAccount: "user_u1"}, routineVendors, nil); who != (Requester{}) {
			t.Errorf("%s: %+v", token, who)
		}
	}
	if who := Attribute(ctx, peoplePool(t), "alice", Claims{ClaimedAccount: "user_u1"}, routineVendors, nil); who != (Requester{}) {
		t.Errorf("person pool: %+v", who)
	}
}

// Claims the verifier does not know are logged by name, once per session, and never with their values.
func TestUnrecognizedClaimsLoggedOncePerSession(t *testing.T) {
	var buf bytes.Buffer
	restore := claimLogger
	claimLogger = &claimLog{logger: slog.New(slog.NewJSONHandler(&buf, nil)), now: time.Now}
	t.Cleanup(func() { claimLogger = restore })

	alice := vendors.claude["alice"]
	alice.Unrecognized = []string{"act.routine_id", "ccr:trigger_id"}
	again := alice
	again.TokenSHA256 = "other-token"
	other := alice
	other.Run = "cse_other"
	v := bothVendors{claude: map[string]runnerid.Session{"first": alice, "refresh": again, "other": other, "plain": vendors.claude["bob"]}}
	pool, ctx := routinePool(t), context.Background()
	for _, token := range []string{"first", "refresh", "other", "plain", "first"} {
		Resolve(ctx, pool, token, Claims{Pod: "pod-" + token, ClaimedAccount: "user_u1"}, v, &authorizetest.MemBinder{})
	}
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("want one line per session, got %d:\n%s", len(lines), buf.String())
	}
	var line struct {
		Level, Msg, Pool, Platform string
		Claims                     []string
	}
	if err := json.Unmarshal([]byte(lines[0]), &line); err != nil {
		t.Fatal(err)
	}
	if line.Level != "INFO" || line.Pool != "automations" || line.Platform != PlatformClaude || strings.Join(line.Claims, ",") != "act.routine_id,ccr:trigger_id" {
		t.Fatalf("line %+v", line)
	}
	if strings.Contains(buf.String(), "alice") || strings.Contains(buf.String(), "cse_") {
		t.Fatalf("the line names the person or session: %s", buf.String())
	}
}

// ownerDirectory answers the directory for owners: alice enabled, carol disabled, anyone else unknown.
type ownerDirectory struct{}

func (ownerDirectory) Lookup(_ context.Context, subject string, groups []string) (entitlement.Person, error) {
	switch {
	case len(groups) != 0:
		return entitlement.Person{}, errors.New("an owner's groups are never asked")
	case subject == "alice@example.com":
		return entitlement.Person{ObjectID: "oid-alice", Enabled: true}, nil
	case subject == "carol@example.com":
		return entitlement.Person{ObjectID: "oid-carol"}, nil
	}
	return entitlement.Person{}, entitlement.ErrNotInDirectory
}

// Above T0 a Claude owner's block serves only while the owner's directory account exists and is enabled; no group is checked.
func TestClaudeOwnerMustBeLiveAboveT0(t *testing.T) {
	pool, ctx := routinePool(t), context.Background()
	cache := &entitlement.Cache{Source: ownerDirectory{}}
	who, refusal := Resolve(ctx, pool, "alice", Claims{Pod: "claude-pod", ClaimedAccount: "user_u1"}, routineVendors, &authorizetest.MemBinder{})
	if refusal != "" {
		t.Fatal(refusal)
	}
	t1 := httpcatalog.Entry{Name: "tracker", Tier: "T1", Requires: []string{"some-group"}}
	if d := Decide(ctx, cache, pool, t1, who); !d.Allowed || d.Outcome != "automation_granted" || d.ObjectID != "oid-alice" {
		t.Fatalf("live owner: %+v", d)
	}
	if d := Decide(ctx, nil, pool, t1, who); d.Allowed || d.Outcome != "entitlement_config" {
		t.Fatalf("no directory: %+v", d)
	}
	for owner, want := range map[string]string{"carol@example.com": "account_disabled", "gone@example.com": "not_in_directory"} {
		gone := who
		gone.RunPerson = owner
		if d := Decide(ctx, cache, pool, t1, gone); d.Allowed || d.Outcome != want {
			t.Errorf("%s: %+v, want %s", owner, d, want)
		}
		if d := Decide(ctx, cache, pool, httpcatalog.Entry{Name: "tracker", Tier: "T0"}, gone); !d.Allowed {
			t.Errorf("%s at T0: %+v", owner, d)
		}
	}
	// A Cursor Automation's run still never asks the directory.
	cursor, refusal := Resolve(ctx, pool, "cursor-explorer", Claims{Pod: "cursor-pod", ClaimedRun: "bc-1"}, routineVendors, &authorizetest.MemBinder{})
	if refusal != "" {
		t.Fatal(refusal)
	}
	if d := Decide(ctx, nil, pool, t1, cursor); !d.Allowed || d.Outcome != "automation_granted" || d.ObjectID != "" {
		t.Fatalf("Cursor run: %+v", d)
	}
}
