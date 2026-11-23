package authorize

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/Infisical/agent-vault/internal/authorize/authorizetest"
	"github.com/Infisical/agent-vault/internal/httpcatalog"
	"github.com/Infisical/agent-vault/internal/runnerid"
)

type oneToken struct{}

var tokenExpiry = time.Now().Add(time.Hour)

func (oneToken) Verify(_ context.Context, token string) (runnerid.Session, error) {
	if token != "alice" {
		return runnerid.Session{}, runnerid.ErrInvalid
	}
	return runnerid.Session{Kind: runnerid.KindPerson, Subject: "sso|alice", Pools: []string{"ccpool_abc"}, TokenSHA256: "aa", Expires: tokenExpiry}, nil
}

type failingBinder struct{}

func (failingBinder) BindRunnerSession(context.Context, string, string, time.Time) (string, error) {
	return "", context.DeadlineExceeded
}

type brokenBinder struct{}

func (brokenBinder) BindRunnerSession(context.Context, string, string, time.Time) (string, error) {
	return "", &pgconn.PgError{Code: "42P01"}
}

var claude = httpcatalog.Pool{Identity: "claude-session", CCPoolID: "ccpool_abc"}

// A runner session token is pinned to the first Pod that presents it.
func TestSessionIsPinnedToItsFirstPod(t *testing.T) {
	b := &authorizetest.MemBinder{}
	ctx := context.Background()
	if who, refusal := Resolve(ctx, claude, "alice", Claims{Pod: "pod-a"}, oneToken{}, b); refusal != "" || who.Subject != "sso|alice" {
		t.Fatalf("first use on pod A: %q %+v", refusal, who)
	}
	if _, refusal := Resolve(ctx, claude, "alice", Claims{Pod: "pod-a"}, oneToken{}, b); refusal != "" {
		t.Fatalf("recheck on pod A refused: %q", refusal)
	}
	if who, refusal := Resolve(ctx, claude, "alice", Claims{Pod: "pod-b"}, oneToken{}, b); refusal != "session_pod_mismatch" || who.Kind != "none" {
		t.Fatalf("same token on pod B: %q %+v", refusal, who)
	}
}

func TestSessionWithoutABindingIsRefused(t *testing.T) {
	ctx := context.Background()
	for name, c := range map[string]struct {
		pod  string
		b    Binder
		want string
	}{
		"no binder":         {"pod-a", nil, "session_unbindable"},
		"no pod":            {"", &authorizetest.MemBinder{}, "session_unbindable"},
		"binder timing out": {"pod-a", failingBinder{}, "session_bind_unavailable"},
		"binder broken":     {"pod-a", brokenBinder{}, "session_unbindable"},
	} {
		if _, refusal := Resolve(ctx, claude, "alice", Claims{Pod: c.pod}, oneToken{}, c.b); refusal != c.want {
			t.Errorf("%s: %q, want %s", name, refusal, c.want)
		}
	}
	// No session at all needs no binding: no person, T0 only.
	if who, refusal := Resolve(ctx, claude, "", Claims{Pod: "pod-a"}, oneToken{}, nil); refusal != "" || who.Kind != "none" {
		t.Fatalf("no session: %q %+v", refusal, who)
	}
}
