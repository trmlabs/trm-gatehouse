package pgproxy

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Infisical/agent-vault/internal/brokercore"
	"github.com/jackc/pgx/v5/pgconn"
)

// graceLoop runs one authorization loop whose store answers per mode and reports whether it terminated.
type graceLoop struct {
	mode       atomic.Value // string: ok, outage, stall, stall-once, swapped, ignores-ctx, revoked, db-outage, moved, deleted
	terminated chan struct{}
	cancel     context.CancelFunc
	done       chan struct{}
}

func startGraceLoop(t *testing.T, grace time.Duration) *graceLoop {
	t.Helper()
	scope := AgentScope{VaultID: "v", ActorID: "a"}
	svc := DatabaseService{Name: "db", Addr: "host:5432", Role: "readonly"}
	g := &graceLoop{terminated: make(chan struct{}, 4), done: make(chan struct{})}
	g.mode.Store("ok")
	b := New("", Options{AuthorizationInterval: 5 * time.Millisecond, AuthorizationTimeout: 30 * time.Millisecond, AuthorizationGrace: grace,
		Auth: authFunc(func(ctx context.Context, _, _ string) (*AgentScope, error) {
			switch g.mode.Load().(string) {
			case "outage":
				return nil, brokercore.Unavailable("store_unavailable")
			case "stall":
				<-ctx.Done()
				return nil, ctx.Err()
			case "stall-once":
				g.mode.Store("ok")
				<-ctx.Done()
				return nil, ctx.Err()
			case "revoked":
				return nil, errors.New("revoked")
			case "swapped":
				return &AgentScope{VaultID: "v", ActorID: "other"}, nil
			case "ignores-ctx":
				time.Sleep(80 * time.Millisecond)
				return nil, errors.New("late")
			}
			copy := scope
			return &copy, nil
		}),
		Databases: resolverFunc(func(context.Context, AgentScope, string) (*DatabaseService, error) {
			switch g.mode.Load().(string) {
			case "db-outage":
				return nil, &pgconn.PgError{Code: "57P01"}
			case "moved":
				copy := svc
				copy.Role = "writer"
				return &copy, nil
			case "deleted":
				return nil, errors.New("deleted")
			}
			copy := svc
			return &copy, nil
		})})
	ctx, cancel := context.WithCancel(context.Background()) // #nosec G118 -- the cleanup below calls cancel.
	g.cancel = cancel
	go func() {
		defer close(g.done)
		b.authorizationLoop(ctx, "token", "", "db", scope, svc, func() {
			select {
			case g.terminated <- struct{}{}:
			default:
			}
		}, netip.Addr{})
	}()
	t.Cleanup(func() { cancel(); <-g.done })
	return g
}

func (g *graceLoop) ended(within time.Duration) bool {
	select {
	case <-g.terminated:
		return true
	case <-time.After(within):
		return false
	}
}

func TestRecheckGraceKeepsSessionThroughAnOutageThatEnds(t *testing.T) {
	g := startGraceLoop(t, 2*time.Second)
	g.mode.Store("outage")
	if g.ended(200 * time.Millisecond) {
		t.Fatal("an unanswered recheck ended the session inside the grace period")
	}
	g.mode.Store("ok")
	if g.ended(200 * time.Millisecond) {
		t.Fatal("the session ended after the store came back")
	}
}

func TestRecheckGraceCountsFromTheLastConfirmation(t *testing.T) {
	g := startGraceLoop(t, 150*time.Millisecond)
	time.Sleep(60 * time.Millisecond)
	g.mode.Store("outage")
	if !g.ended(time.Second) {
		t.Fatal("the session outlived its grace period")
	}
}

func TestRecheckGraceCoversADatabaseLookupOutageAndAStall(t *testing.T) {
	for _, mode := range []string{"db-outage", "stall"} {
		t.Run(mode, func(t *testing.T) {
			g := startGraceLoop(t, 2*time.Second)
			g.mode.Store(mode)
			if g.ended(250 * time.Millisecond) {
				t.Fatal("an unanswered recheck ended the session inside the grace period")
			}
		})
	}
}

func TestRecheckGraceNeverCoversARefusal(t *testing.T) {
	for _, mode := range []string{"revoked", "swapped", "moved", "deleted"} {
		t.Run(mode, func(t *testing.T) {
			g := startGraceLoop(t, time.Minute)
			g.mode.Store(mode)
			if !g.ended(time.Second) {
				t.Fatal("a refusal did not end the session")
			}
		})
	}
}

func TestRecheckWithoutGraceFailsClosedOnAnOutage(t *testing.T) {
	for _, mode := range []string{"outage", "db-outage", "stall"} {
		t.Run(mode, func(t *testing.T) {
			g := startGraceLoop(t, 0)
			g.mode.Store(mode)
			if !g.ended(time.Second) {
				t.Fatal("the session survived an unanswered recheck with no grace")
			}
		})
	}
}

func TestParseRecheckGrace(t *testing.T) {
	logger := slog.New(slog.DiscardHandler)
	for raw, want := range map[string]time.Duration{"": 0, "0": 0, "90": 90 * time.Second, "600": 10 * time.Minute, "601": 0, "-1": 0, "soon": 0} {
		if got := parseRecheckGrace(raw, logger); got != want {
			t.Errorf("%q: got %s, want %s", raw, got, want)
		}
	}
}

func TestRecheckGraceReadsTheEnvironmentOnlyWhenUnset(t *testing.T) {
	t.Setenv("AGENT_VAULT_DB_RECHECK_GRACE_SECONDS", "45")
	if got := New("", Options{}).opts.AuthorizationGrace; got != 45*time.Second {
		t.Fatalf("env grace %s, want 45s", got)
	}
	if got := New("", Options{AuthorizationGrace: time.Second}).opts.AuthorizationGrace; got != time.Second {
		t.Fatalf("explicit grace %s, want 1s", got)
	}
}

func TestRecheckGraceStillEndsADependencyThatIgnoresItsContext(t *testing.T) {
	g := startGraceLoop(t, 100*time.Millisecond)
	g.mode.Store("ignores-ctx")
	if !g.ended(2 * time.Second) {
		t.Fatal("a check that ignored its deadline kept the session past the grace period")
	}
}

func TestRecheckGraceBelowOneMissedCheckIsRaisedToOne(t *testing.T) {
	g := startGraceLoop(t, time.Millisecond)
	g.mode.Store("outage")
	if g.ended(20 * time.Millisecond) {
		t.Fatal("a tiny grace ended the session on the first missed check")
	}
}

func TestRecheckGraceBelowOneMissedCheckSurvivesOneStalledCheck(t *testing.T) {
	g := startGraceLoop(t, time.Millisecond)
	g.mode.Store("stall-once")
	if g.ended(200 * time.Millisecond) {
		t.Fatal("a tiny grace ended the session on one check that stalled to its timeout")
	}
}

func TestNegativeGraceIsOffEvenWithTheEnvironmentSet(t *testing.T) {
	t.Setenv("AGENT_VAULT_DB_RECHECK_GRACE_SECONDS", "45")
	if got := New("", Options{AuthorizationGrace: -1}).opts.AuthorizationGrace; got != 0 {
		t.Fatalf("grace %s, want off", got)
	}
}
