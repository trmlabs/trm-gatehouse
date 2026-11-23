package pgproxy

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Infisical/agent-vault/internal/auditchain"
	"github.com/Infisical/agent-vault/internal/bolt"
	"github.com/Infisical/agent-vault/internal/brokercore"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgproto3"
)

var loginScope = &AgentScope{VaultID: "v", ActorID: "agent-1", WorkloadID: "pod-1"}

// failSecondCheck answers the admission proof and fails the recheck that follows it.
func failSecondCheck(err error) authFunc {
	var calls atomic.Int32
	return func(context.Context, string, string) (*AgentScope, error) {
		if calls.Add(1) > 1 {
			return nil, err
		}
		return loginScope, nil
	}
}

func deniedOutcome(t *testing.T, a *recordingAudit) auditchain.Event {
	t.Helper()
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, e := range a.events {
		if e.Event == auditchain.EventDenied {
			return e
		}
	}
	t.Fatalf("no denied audit row: %+v", a.events)
	return auditchain.Event{}
}

var (
	storeDown = &pgconn.PgError{Code: "57P01"}
	errBadTok = errors.New("token rejected")
)

func TestPostgresLoginDuringAnOutageIsRetryable(t *testing.T) {
	up := startFakeUpstream(t, authTrust, "")
	svc := &DatabaseService{Name: "db", Addr: up.addr()}
	for _, tc := range []struct {
		name, code, outcome string
		auth                AgentAuthenticator
		resolve             error
	}{
		{"store down at sign-in", "57P03", "store_unavailable", authFunc(func(context.Context, string, string) (*AgentScope, error) { return nil, storeDown }), nil},
		{"identity check unavailable", "57P03", "store_unavailable", authFunc(func(context.Context, string, string) (*AgentScope, error) {
			return nil, brokercore.Unavailable("kube_unavailable")
		}), nil},
		{"store down at the recheck", "57P03", "store_unavailable", failSecondCheck(storeDown), nil},
		{"store down at the lookup", "57P03", "store_unavailable", authFunc(func(context.Context, string, string) (*AgentScope, error) { return loginScope, nil }), storeDown},
		{"directory unavailable", "57P03", "entitlement_unavailable", authFunc(func(context.Context, string, string) (*AgentScope, error) { return loginScope, nil }), &RefusedError{Outcome: "entitlement_unavailable"}},
		{"run session not arrived yet", "57P03", "session_missing", authFunc(func(context.Context, string, string) (*AgentScope, error) { return loginScope, nil }), &RefusedError{Outcome: "session_missing"}},
		{"unknown identity", "28000", "authentication", authFunc(func(context.Context, string, string) (*AgentScope, error) { return nil, errBadTok }), nil},
		{"identity denied", "28000", "authentication", authFunc(func(context.Context, string, string) (*AgentScope, error) {
			return nil, brokercore.Denied("unknown_agent")
		}), nil},
		{"recheck refused", "28000", "authentication", failSecondCheck(errBadTok), nil},
		{"not entitled", "42501", "not_entitled", authFunc(func(context.Context, string, string) (*AgentScope, error) { return loginScope, nil }), &RefusedError{Outcome: "not_entitled"}},
		{"no such database", "3D000", "no_database", authFunc(func(context.Context, string, string) (*AgentScope, error) { return loginScope, nil }), errors.New("no service")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			audit := &recordingAudit{}
			_, addr := startBroker(t, Options{Auth: tc.auth, Audit: audit, Leases: &fakeMinter{lease: newLease()},
				Databases: &fakeResolver{svc: svc, err: tc.resolve}})
			if code := connectExpectCode(t, addr, "tok", "db"); code != tc.code {
				t.Fatalf("code %q, want %q", code, tc.code)
			}
			if got := deniedOutcome(t, audit).Outcome; got != tc.outcome {
				t.Fatalf("audit outcome %q, want %q", got, tc.outcome)
			}
		})
	}
}

func TestPostgresTransientIdentityDecisionIsAudited(t *testing.T) {
	audit := &recordingAudit{}
	_, addr := startBroker(t, Options{Audit: audit, Leases: &fakeMinter{lease: newLease()}, Databases: &fakeResolver{},
		Auth: authFunc(func(context.Context, string, string) (*AgentScope, error) {
			return nil, brokercore.Unavailable("store_unavailable")
		})})
	if code := connectExpectCode(t, addr, "tok", "db"); code != "57P03" {
		t.Fatalf("code %q", code)
	}
	if e := deniedOutcome(t, audit); e.Decision != "identity_store_unavailable" || e.Outcome != "store_unavailable" {
		t.Fatalf("row %+v", e)
	}
}

func TestBoltLoginDuringAnOutageIsRetryable(t *testing.T) {
	const transient, client = "Gatehouse.TransientError.General.Unavailable", "Gatehouse.ClientError.Security.Unauthorized"
	signedAuth := func(err error) authFunc {
		return func(context.Context, string, string) (*AgentScope, error) { return nil, err }
	}
	for _, tc := range []struct {
		name, code, outcome string
		auth                AgentAuthenticator
		graphErr            error
	}{
		{"store down at sign-in", transient, "store_unavailable", signedAuth(storeDown), nil},
		{"identity check unavailable", transient, "store_unavailable", signedAuth(brokercore.Unavailable("kube_unavailable")), nil},
		{"store down at the recheck", transient, "store_unavailable", failSecondCheck(storeDown), nil},
		{"store down at the lookup", transient, "store_unavailable", nil, storeDown},
		{"directory unavailable", transient, "entitlement_unavailable", nil, &RefusedError{Outcome: "entitlement_unavailable"}},
		{"unknown identity", client, "authentication", signedAuth(errBadTok), nil},
		{"identity denied", client, "authentication", signedAuth(brokercore.Denied("unknown_agent")), nil},
		{"recheck refused", client, "authentication", failSecondCheck(errBadTok), nil},
		{"not entitled", "Gatehouse.ClientError.Security.Forbidden", "not_entitled", nil, &RefusedError{Outcome: "not_entitled"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := startBoltFixture(t, func(o *Options) {
				if tc.auth != nil {
					o.Auth = tc.auth
				}
			})
			f.graphs.err = tc.graphErr
			_, reply := dialBoltTest(t, f.addr, bolt52, "app-graph", "agent-proof-token")
			if reply == nil || reply.Tag != bolt.TagFailure {
				t.Fatalf("sign-in answered %+v", reply)
			}
			if meta, _ := reply.Map(0); meta["code"] != tc.code {
				t.Fatalf("code %v, want %s", meta["code"], tc.code)
			}
			if got := deniedOutcome(t, f.audit).Outcome; got != tc.outcome {
				t.Fatalf("audit outcome %q, want %q", got, tc.outcome)
			}
		})
	}
}

func TestClientSideSignInFailureIsNotAnOutage(t *testing.T) {
	client, server := net.Pipe()
	defer func() { _ = server.Close() }()
	go func() {
		fe := pgproto3.NewFrontend(client, client)
		_, _ = fe.Receive()
	}()
	_ = server.SetDeadline(time.Now().Add(50 * time.Millisecond))
	backend := pgproto3.NewBackend(server, server)
	auth := authFunc(func(context.Context, string, string) (*AgentScope, error) {
		t.Error("the identity check ran before the client sent a token")
		return nil, storeDown
	})
	_, _, err := authenticateAgent(context.Background(), backend, auth, nil, &pgproto3.StartupMessage{}, nil)
	var unanswered *unansweredError
	if err == nil || errors.As(err, &unanswered) {
		t.Fatalf("a silent client was reported as an outage: %v", err)
	}
}

func TestOnlyAnUnansweredBindIsTransient(t *testing.T) {
	for outcome, want := range map[string]bool{"session_bind_unavailable": true, "session_unbindable": false, "session_missing": true, "not_entitled": false} {
		if got := (&RefusedError{Outcome: outcome}).Transient(); got != want {
			t.Errorf("%s: transient %v, want %v", outcome, got, want)
		}
	}
}

func TestALateChangedIdentityIsNotAnOutage(t *testing.T) {
	own := &AgentScope{ActorID: "a", VaultID: "v", WorkloadID: "w"}
	for name, c := range map[string]struct {
		current *AgentScope
		err     error
		want    bool
	}{
		"same identity":      {&AgentScope{ActorID: "a", VaultID: "v", WorkloadID: "w"}, nil, false},
		"other actor":        {&AgentScope{ActorID: "b", VaultID: "v", WorkloadID: "w"}, nil, true},
		"other workload":     {&AgentScope{ActorID: "a", VaultID: "v", WorkloadID: "x"}, nil, true},
		"no answer":          {nil, nil, false},
		"error with a scope": {&AgentScope{ActorID: "b"}, errors.New("boom"), false},
	} {
		if got := identityChanged(c.current, c.err, own); got != c.want {
			t.Errorf("%s: got %v, want %v", name, got, c.want)
		}
	}
}
