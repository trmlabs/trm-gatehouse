package authorize

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/trmlabs/trm-gatehouse/internal/authorize/authorizetest"
	"github.com/trmlabs/trm-gatehouse/internal/httpcatalog"
	"github.com/trmlabs/trm-gatehouse/internal/runnerid"
)

// captureDrift swaps the drift reporter for one writing to a buffer, on a clock the test moves.
func captureDrift(t *testing.T) (*bytes.Buffer, *time.Time) {
	t.Helper()
	var buf bytes.Buffer
	now := time.Now()
	old := driftReporter
	driftReporter = &driftLog{out: &buf, now: func() time.Time { return now }}
	t.Cleanup(func() { driftReporter = old })
	return &buf, &now
}

// driftLines parses every line written, failing on one that is not a drift row of the documented shape.
func driftLines(t *testing.T, buf *bytes.Buffer) []Drift {
	t.Helper()
	var out []Drift
	for _, line := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
		if line == "" {
			continue
		}
		var row map[string]string
		if err := json.Unmarshal([]byte(line), &row); err != nil || row["type"] != DriftType {
			t.Fatalf("not a drift row: %s", line)
		}
		for k := range row {
			switch k {
			case "type", "platform", "pool", "runSource", "kind", "reason":
			default:
				t.Fatalf("unexpected field %q in %s", k, line)
			}
		}
		out = append(out, Drift{Platform: row["platform"], Pool: row["pool"], RunSource: row["runSource"], Kind: row["kind"], Reason: row["reason"]})
	}
	return out
}

func wantDrift(t *testing.T, buf *bytes.Buffer, want ...Drift) {
	t.Helper()
	got := driftLines(t, buf)
	if len(got) != len(want) {
		t.Fatalf("drift lines %+v, want %+v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("drift line %d: %+v, want %+v", i, got[i], want[i])
		}
	}
	buf.Reset()
}

var (
	driftCursorPool = httpcatalog.Pool{Name: "people", Identity: "cursor-session"}
	driftRuns       = cursorRuns{
		"team-slack": {Kind: runnerid.KindAgent, Subject: "service_account:9", Owner: "service_account:9", Run: "bc-1", Source: "SLACK", Unnamed: runnerid.UnnamedServiceAccount},
		"no-mail":    {Kind: runnerid.KindNone, Owner: "user:3", Run: "bc-2", Source: "WEBSITE", Unnamed: runnerid.UnnamedEmailMissing},
		"linear":     {Kind: runnerid.KindPerson, Subject: "alice@example.com", Owner: "user:1", Run: "bc-3", Source: "LINEAR", Unseen: runnerid.UnseenSource},
		"new-sub":    {Kind: runnerid.KindNone, Run: "bc-4", Source: "WEBSITE", Unnamed: runnerid.UnnamedSubjectUnknown},
		"alice":      {Kind: runnerid.KindPerson, Subject: "alice@example.com", Owner: "user:1", Run: "bc-5", Source: "WEBSITE"},
		"odd-source": {Kind: runnerid.KindPerson, Subject: "alice@example.com", Owner: "user:1", Run: "bc-6", Source: "ä-weird", Unseen: runnerid.UnseenSource},
	}
)

// A Cursor team service account's run is still refused on a person pool, now with a line naming why and a next step for the agent.
func TestCursorServiceAccountRunIsReportedAndStillRefused(t *testing.T) {
	buf, _ := captureDrift(t)
	who, refusal := Resolve(context.Background(), driftCursorPool, "team-slack", Claims{Pod: "pod-a", ClaimedRun: "bc-1"}, driftRuns, &authorizetest.MemBinder{})
	if refusal != "no_person" || who.Kind != "none" || who.Subject != "" {
		t.Fatalf("%q %+v", refusal, who)
	}
	wantDrift(t, buf, Drift{Platform: PlatformCursor, Pool: "people", RunSource: "SLACK", Kind: DriftNoPerson, Reason: runnerid.UnnamedServiceAccount})
	if r := who.Remedy("no_person"); !strings.Contains(r, "cursor.com/agents") || !strings.Contains(r, "service account") {
		t.Fatalf("remedy %q", r)
	}
	if who.Remedy("not_entitled") != "" {
		t.Fatal("a remedy for another refusal")
	}
}

// The line names no token, hash, email or run.
func TestDriftLineCarriesNoIdentity(t *testing.T) {
	buf, _ := captureDrift(t)
	Resolve(context.Background(), driftCursorPool, "no-mail", Claims{Pod: "pod-a", ClaimedRun: "bc-2"}, driftRuns, &authorizetest.MemBinder{})
	line := buf.String()
	for _, secret := range []string{"no-mail", "sha-", "user:3", "bc-2", "pod-a", "@"} {
		if strings.Contains(line, secret) {
			t.Fatalf("line carries %q: %s", secret, line)
		}
	}
	wantDrift(t, buf, Drift{Platform: PlatformCursor, Pool: "people", RunSource: "WEBSITE", Kind: DriftNoPerson, Reason: runnerid.UnnamedEmailMissing})
}

// An unseen source is reported but changes nothing: the person is served as before.
func TestCursorUnseenSourceIsReportedAndServed(t *testing.T) {
	buf, _ := captureDrift(t)
	who, refusal := Resolve(context.Background(), driftCursorPool, "linear", Claims{Pod: "pod-a", ClaimedRun: "bc-3"}, driftRuns, &authorizetest.MemBinder{})
	if refusal != "" || who.Kind != "person" || who.Subject != "alice@example.com" {
		t.Fatalf("%q %+v", refusal, who)
	}
	wantDrift(t, buf, Drift{Platform: PlatformCursor, Pool: "people", RunSource: "LINEAR", Kind: DriftNewClaim, Reason: runnerid.UnseenSource})
	// A source that is not a plain code is logged as other.
	Resolve(context.Background(), driftCursorPool, "odd-source", Claims{Pod: "pod-b", ClaimedRun: "bc-6"}, driftRuns, &authorizetest.MemBinder{})
	wantDrift(t, buf, Drift{Platform: PlatformCursor, Pool: "people", RunSource: "other", Kind: DriftNewClaim, Reason: runnerid.UnseenSource})
}

// An unknown subject prefix is a new claim and, where it still pins an owner on a person pool, no person as well.
func TestCursorUnknownSubjectPrefixIsReported(t *testing.T) {
	buf, _ := captureDrift(t)
	if _, refusal := Resolve(context.Background(), driftCursorPool, "new-sub", Claims{Pod: "pod-a", ClaimedRun: "bc-4"}, driftRuns, &authorizetest.MemBinder{}); refusal != "session_token" {
		t.Fatalf("refusal %q", refusal)
	}
	// An owner the broker cannot pin is still refused, and the new prefix is reported before that refusal.
	wantDrift(t, buf, Drift{Platform: PlatformCursor, Pool: "people", RunSource: "WEBSITE", Kind: DriftNewClaim, Reason: runnerid.UnnamedSubjectUnknown})
	runs := cursorRuns{"new-sub": {Kind: runnerid.KindNone, Owner: "team_id:7", Run: "bc-4", Unnamed: runnerid.UnnamedSubjectUnknown}}
	if _, refusal := Resolve(context.Background(), driftCursorPool, "new-sub", Claims{Pod: "pod-a", ClaimedRun: "bc-4"}, runs, &authorizetest.MemBinder{}); refusal != "no_person" {
		t.Fatalf("refusal %q", refusal)
	}
	// The same token's new claim was already reported for this run within the hour.
	wantDrift(t, buf, Drift{Platform: PlatformCursor, Pool: "people", Kind: DriftNoPerson, Reason: runnerid.UnnamedSubjectUnknown})
}

// A person's ordinary run writes nothing.
func TestPersonRunWritesNoDrift(t *testing.T) {
	buf, _ := captureDrift(t)
	if _, refusal := Resolve(context.Background(), driftCursorPool, "alice", Claims{Pod: "pod-a", ClaimedRun: "bc-5"}, driftRuns, &authorizetest.MemBinder{}); refusal != "" {
		t.Fatalf("refusal %q", refusal)
	}
	wantDrift(t, buf)
}

// A pool that decides per Automation needs no person, so a service account's Automation run there is not drift.
func TestAutomationPoolServiceAccountRunIsNotDrift(t *testing.T) {
	buf, _ := captureDrift(t)
	pool, _ := automationCatalog(t).Pool("automations")
	if _, refusal := Resolve(context.Background(), pool, "svc", Claims{Pod: "pod-a", ClaimedRun: "bc-14"}, automationRuns, &authorizetest.MemBinder{}); refusal != "" {
		t.Fatalf("refusal %q", refusal)
	}
	wantDrift(t, buf)
	// An Automation's run on a person pool is refused as such, not reported as no person.
	if _, refusal := Resolve(context.Background(), driftCursorPool, "svc", Claims{Pod: "pod-b", ClaimedRun: "bc-14"}, automationRuns, &authorizetest.MemBinder{}); refusal != "automation_on_person_pool" {
		t.Fatalf("refusal %q", refusal)
	}
	wantDrift(t, buf)
}

// A spawned Claude runner needs its person; an agent session there is reported with Claude's own next step.
func TestClaudeAgentSessionOnARunnerPodIsReported(t *testing.T) {
	buf, _ := captureDrift(t)
	pool := peoplePool(t)
	sessions := bothVendors{claude: map[string]runnerid.Session{
		"agent": {Kind: runnerid.KindAgent, Subject: "agent:a1", Owner: "agent:a1", Account: "user_u1", Run: "cse_4", Pools: []string{"ccpool_abc"}, Unnamed: runnerid.UnnamedAgent},
	}}
	who, refusal := Resolve(context.Background(), pool, "agent", Claims{Pod: "claude-pod", ClaimedAccount: "user_u1"}, sessions, &authorizetest.MemBinder{})
	if refusal != "no_person" {
		t.Fatalf("refusal %q", refusal)
	}
	wantDrift(t, buf, Drift{Platform: PlatformClaude, Pool: "people", Kind: DriftNoPerson, Reason: runnerid.UnnamedAgent})
	if r := who.Remedy("no_person"); !strings.Contains(r, "Claude Code") {
		t.Fatalf("remedy %q", r)
	}
}

// A claude-session pool's unspawned Pod serves agent sessions at T0 by design, so they are not drift.
func TestClaudeAgentSessionOnASharedPoolIsNotDrift(t *testing.T) {
	buf, _ := captureDrift(t)
	who, refusal := Resolve(context.Background(), claude, "agent", Claims{Pod: "pod-a"}, vendors, &authorizetest.MemBinder{})
	if refusal != "" || who.Kind != "agent" {
		t.Fatalf("%q %+v", refusal, who)
	}
	wantDrift(t, buf)
}

// A sandbox login outside the work domains names no person: reported once per Pod, served at T0 as before.
func TestSandboxLoginOutsideTheDomainsIsReported(t *testing.T) {
	buf, _ := captureDrift(t)
	person, _ := attestedPools(t)
	persons := runnerid.Verifiers{SandboxDomains: []string{"example.org"}}
	b := &authorizetest.MemBinder{}
	for range 3 {
		who, refusal := Resolve(context.Background(), person, "", Claims{Pod: "pod-a", AttestedRequester: "alice@example.com"}, persons, b)
		if refusal != "" || who.Kind != "none" || !strings.Contains(who.Remedy("no_person"), "work account") {
			t.Fatalf("%q %+v", refusal, who)
		}
	}
	wantDrift(t, buf, Drift{Platform: PlatformSandbox, Pool: "developers", Kind: DriftNoPerson, Reason: ReasonLoginNotWorkEmail})
	if who, _ := Resolve(context.Background(), person, "", Claims{Pod: "pod-a", AttestedRequester: "alice@example.org"}, persons, b); who.Kind != "person" {
		t.Fatalf("%+v", who)
	}
	wantDrift(t, buf)
}

// One line per run and reason an hour, however many requests the run makes.
func TestDriftIsWrittenOncePerRunAnHour(t *testing.T) {
	buf, now := captureDrift(t)
	resolve := func() {
		Resolve(context.Background(), driftCursorPool, "team-slack", Claims{Pod: "pod-a", ClaimedRun: "bc-1"}, driftRuns, &authorizetest.MemBinder{})
	}
	resolve()
	resolve()
	if n := len(driftLines(t, buf)); n != 1 {
		t.Fatalf("%d lines", n)
	}
	buf.Reset()
	*now = now.Add(driftRepeat)
	resolve()
	if n := len(driftLines(t, buf)); n != 1 {
		t.Fatalf("%d lines after an hour", n)
	}
}

// A full key set is pruned, never grown past its bound.
func TestDriftKeysStayBounded(t *testing.T) {
	var buf bytes.Buffer
	now := time.Now()
	l := &driftLog{out: &buf, now: func() time.Time { return now }}
	e := Drift{Platform: PlatformCursor, Pool: "people", Kind: DriftNoPerson, Reason: runnerid.UnnamedServiceAccount}
	for i := range driftKeys + 5 {
		l.report(strings.Repeat("r", 1+i%3)+string(rune('a'+i%26))+time.Duration(i).String(), e)
	}
	if len(l.seen) > driftKeys {
		t.Fatalf("%d keys", len(l.seen))
	}
}
