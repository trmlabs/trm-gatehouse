package authorize

import (
	"context"
	"testing"
	"time"

	"github.com/Infisical/agent-vault/internal/authorize/authorizetest"
	"github.com/Infisical/agent-vault/internal/httpcatalog"
	"github.com/Infisical/agent-vault/internal/runnerid"
)

// bothVendors answers Claude tokens by Verify and Cursor tokens by VerifyCursor, as runnerid.Verifiers does.
type bothVendors struct {
	claude, cursor map[string]runnerid.Session
}

var claudeExpiry = time.Now().Add(4 * time.Hour)

func (v bothVendors) Verify(_ context.Context, token string) (runnerid.Session, error) {
	s, ok := v.claude[token]
	if !ok {
		return runnerid.Session{}, runnerid.ErrInvalid
	}
	s.TokenSHA256, s.Expires = "sha-"+token, claudeExpiry
	return s, nil
}

func (v bothVendors) VerifyCursor(_ context.Context, token string) (runnerid.Session, error) {
	s, ok := v.cursor[token]
	if !ok {
		return runnerid.Session{}, runnerid.ErrInvalid
	}
	s.TokenSHA256, s.Expires = "sha-"+token, time.Now().Add(5*time.Minute)
	return s, nil
}

var vendors = bothVendors{
	claude: map[string]runnerid.Session{
		"alice":     {Kind: runnerid.KindPerson, Subject: "alice@example.com", Owner: "user:u1", Account: "user_u1", Run: "cse_1", TokenID: "jti-1", Pools: []string{"ccpool_abc"}},
		"alice-new": {Kind: runnerid.KindPerson, Subject: "alice@example.com", Owner: "user:u1", Account: "user_u1", Run: "cse_1", TokenID: "jti-2", Pools: []string{"ccpool_abc"}},
		"bob":       {Kind: runnerid.KindPerson, Subject: "bob@example.com", Owner: "user:u2", Account: "user_u2", Run: "cse_2", Pools: []string{"ccpool_abc"}},
		"no-email":  {Kind: runnerid.KindNone, Owner: "user:u3", Account: "user_u3", Run: "cse_3", Pools: []string{"ccpool_abc"}},
		"agent":     {Kind: runnerid.KindAgent, Subject: "agent:a1", Owner: "agent:a1", Run: "cse_4", Pools: []string{"ccpool_abc"}},
		"elsewhere": {Kind: runnerid.KindPerson, Subject: "alice@example.com", Owner: "user:u1", Account: "user_u1", Pools: []string{"ccpool_zzz"}},
	},
	cursor: map[string]runnerid.Session{
		"carol": {Kind: runnerid.KindPerson, Subject: "carol@example.com", Owner: "user:9", Run: "bc-1"},
	},
}

// peoplePool is a cursor-session pool carrying a Cursor and a Claude runner harness.
func peoplePool(t *testing.T) httpcatalog.Pool {
	t.Helper()
	domain := `"trustDomain":{"issuer":"https://kubernetes.default.svc.cluster.local","keys":"in-cluster","audience":"gatehouse"}`
	client := `"client":{"proxyEnv":"GATEHOUSE_HTTPS_PROXY","caFileEnv":"GATEHOUSE_CA_FILE"}`
	harness := func(name, requester string) string {
		return `{"name":"` + name + `",` + domain + `,"identity":{"kind":"session-jwt","ownerKind":"ServiceAccount","namespaces":["people"],"imageDigests":["` + digest +
			`"],"requester":{"kind":"` + requester + `"}},"path":{"kind":"sidecar"},"authorization":{"mode":"person","poolName":"people"},` + client + `}`
	}
	c, err := httpcatalog.Parse([]byte(`{"harnesses":[` + harness("cursor-workers", "cursor-oidc") + `,` + harness("claude-runners", "session-jwt") + `],
		"pools":[{"name":"people","namespace":"people","serviceAccount":"worker","identity":"cursor-session","ccpoolID":"ccpool_abc","ceiling":"T1"}],
		"entries":[{"name":"vendor","host":"api.vendor.example","pathPrefixes":["/v1/"],"methods":["GET"],"header":"Authorization","placeholder":"__vault_KEY__","key":{"mount":"gatehouse","path":"vendors/x","field":"key"},"pools":["people"]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	p, _ := c.Pool("people")
	if _, ok := p.ClaudeProfile(); !ok || !p.TakesClaudeSessions() || p.Profile().RequesterKind() != httpcatalog.RequesterCursorOIDC {
		t.Fatal("the pool does not carry both harnesses")
	}
	return p
}

// On a pool with both harnesses, the Pod's annotation picks the vendor and each token is checked as its own.
func TestPeoplePoolServesClaudeAndCursorPods(t *testing.T) {
	pool := peoplePool(t)
	ctx := context.Background()
	b := &authorizetest.MemBinder{}
	who, refusal := Resolve(ctx, pool, "alice", Claims{Pod: "claude-pod", ClaimedAccount: "user_u1"}, vendors, b)
	if refusal != "" || who.Kind != "person" || who.Subject != "alice@example.com" || who.Run != "cse_1" || who.TokenID != "jti-1" || !who.Expires.Equal(claudeExpiry) {
		t.Fatalf("Claude runner: %q %+v", refusal, who)
	}
	if who, refusal := Resolve(ctx, pool, "carol", Claims{Pod: "cursor-pod", ClaimedRun: "bc-1"}, vendors, b); refusal != "" || who.Subject != "carol@example.com" {
		t.Fatalf("Cursor worker: %q %+v", refusal, who)
	}
	// A Cursor token on a Claude Pod, or a Claude token on a Cursor Pod, verifies as neither.
	if _, refusal := Resolve(ctx, pool, "carol", Claims{Pod: "claude-pod-2", ClaimedAccount: "user_9"}, vendors, b); refusal != "session_token" {
		t.Fatalf("Cursor token on a Claude Pod: %q", refusal)
	}
	if _, refusal := Resolve(ctx, pool, "alice", Claims{Pod: "cursor-pod-2", ClaimedRun: "bc-1"}, vendors, b); refusal != "session_token" {
		t.Fatalf("Claude token on a Cursor Pod: %q", refusal)
	}
	if _, refusal := Resolve(ctx, pool, "alice", Claims{Pod: "both", ClaimedAccount: "user_u1", ClaimedRun: "bc-1"}, vendors, b); refusal != "session_run" {
		t.Fatalf("a Pod claiming both vendors: %q", refusal)
	}
	// A runner Pod that sends no token gets nothing, not the pool's lowest tier; after its first token that is mid-run.
	if who, refusal := Resolve(ctx, pool, "", Claims{Pod: "claude-pod", ClaimedAccount: "user_u1"}, vendors, b); refusal != "session_missing" || who.Kind != "none" || who.SessionGap != SessionMidRun {
		t.Fatalf("Claude Pod without a token: %q %+v", refusal, who)
	}
	if who, refusal := Resolve(ctx, pool, "", Claims{Pod: "new-claude-pod", ClaimedAccount: "user_u1"}, vendors, b); refusal != "session_missing" || who.SessionGap != SessionStartup {
		t.Fatalf("new Claude Pod without a token: %q %+v", refusal, who)
	}
	// A refreshed token for the same session serves the same Pod.
	if _, refusal := Resolve(ctx, pool, "alice-new", Claims{Pod: "claude-pod", ClaimedAccount: "user:u1"}, vendors, b); refusal != "" {
		t.Fatalf("refreshed token: %q", refusal)
	}
}

func TestClaudeRunnerPodRefusals(t *testing.T) {
	pool := peoplePool(t)
	ctx := context.Background()
	for name, c := range map[string]struct {
		token   string
		account string
		want    string
	}{
		"another person's account":  {"alice", "user_u2", "session_run"},
		"wrong environment":         {"elsewhere", "user_u1", "session_pool"},
		"no email to name a person": {"no-email", "user_u3", "no_person"},
		"an agent identity":         {"agent", "agent:a1", "no_person"},
		"forged":                    {"mallory", "user_u1", "session_token"},
	} {
		if _, refusal := Resolve(ctx, pool, c.token, Claims{Pod: "pod-" + name, ClaimedAccount: c.account}, vendors, &authorizetest.MemBinder{}); refusal != c.want {
			t.Errorf("%s: %q, want %q", name, refusal, c.want)
		}
	}
	// A Claude runner Pod serves one account for its life.
	b := &authorizetest.MemBinder{}
	if _, refusal := Resolve(ctx, pool, "alice", Claims{Pod: "pod-a", ClaimedAccount: "user_u1"}, vendors, b); refusal != "" {
		t.Fatalf("first account: %q", refusal)
	}
	if _, refusal := Resolve(ctx, pool, "bob", Claims{Pod: "pod-a", ClaimedAccount: "user_u2"}, vendors, b); refusal != "session_pod_owner" {
		t.Fatalf("second account on the same Pod: %q", refusal)
	}
}

// A claude-session pool's Pod started by the spawn hook gets the same checks; one without the annotation keeps the token pin alone.
func TestClaudeSessionPoolAnnotation(t *testing.T) {
	ctx := context.Background()
	if _, refusal := Resolve(ctx, claude, "no-email", Claims{Pod: "pod-a", ClaimedAccount: "user_u3"}, vendors, &authorizetest.MemBinder{}); refusal != "no_person" {
		t.Fatalf("annotated Pod, no email: %q", refusal)
	}
	if _, refusal := Resolve(ctx, claude, "alice", Claims{Pod: "pod-a", ClaimedAccount: "user_u2"}, vendors, &authorizetest.MemBinder{}); refusal != "session_run" {
		t.Fatalf("annotated Pod, another account: %q", refusal)
	}
	if who, refusal := Resolve(ctx, claude, "no-email", Claims{Pod: "pod-a"}, vendors, &authorizetest.MemBinder{}); refusal != "" || who.Kind != "none" {
		t.Fatalf("unannotated Pod: %q %+v", refusal, who)
	}
	if _, refusal := Resolve(ctx, claude, "", Claims{Pod: "pod-b", ClaimedAccount: "user_u1"}, vendors, &authorizetest.MemBinder{}); refusal != "session_missing" {
		t.Fatalf("annotated Pod without a token: %q", refusal)
	}
	if _, refusal := Resolve(ctx, claude, "", Claims{Pod: "pod-c"}, vendors, &authorizetest.MemBinder{}); refusal != "" {
		t.Fatalf("unannotated Pod without a token: %q", refusal)
	}
	// Both vendors' annotations are refused even on a pool that takes neither.
	if _, refusal := Resolve(ctx, httpcatalog.Pool{Name: "plain"}, "", Claims{Pod: "pod-d", ClaimedAccount: "user_u1", ClaimedRun: "bc-1"}, vendors, &authorizetest.MemBinder{}); refusal != "session_run" {
		t.Fatalf("both annotations on a plain pool: %q", refusal)
	}
}
