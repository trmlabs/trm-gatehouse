package pgproxy

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Infisical/agent-vault/internal/hashicorp"
	"github.com/Infisical/agent-vault/internal/store"
	"github.com/Infisical/agent-vault/internal/store/storetest"
)

type durableVaultFixture struct {
	mu         sync.Mutex
	issued     int
	next       int
	failRevoke bool
	// failSelfRevoke fails only a child token's revoke-self, so the lease it
	// issued stays live in Vault.
	failSelfRevoke bool
	denyLookup     bool
	selfRevokes    int
	accessorRevs   int
	loseResponse   bool
	live           map[string]bool
	journal        *store.SQLStore
	mintStarted    chan struct{}
	mintRelease    chan struct{}
	// slowRole holds credential reads for that role until slowRelease closes, without holding the fixture lock.
	slowRole    string
	slowStarted chan struct{}
	slowRelease chan struct{}
	// Vault's lease store as the lease list shows it: the lease each live
	// child token issued, plus leases other Vault clients hold.
	leases   map[string]string
	issuedAt map[string]time.Time
	leaseAge time.Duration // how long before now Vault says each new lease was issued
	foreign  []string
	lists    int
	denyList bool
	// leaseRevokes counts lease revokes Vault answered.
	leaseRevokes int
	// revokeStatus, when set, answers every lease revoke with this status.
	revokeStatus int
	// credsStatus, when set, answers every credential read with this status
	// and credsErrors, issuing nothing.
	credsStatus int
	credsErrors []string
}

// leaseRef is the child token a fixture lease ID belongs to.
func leaseRef(leaseID string) string {
	if i := strings.LastIndex(leaseID, "/lease-"); i >= 0 {
		return leaseID[i+len("/lease-"):]
	}
	return leaseID
}

func durableFixture(t *testing.T) (*hashicorp.Client, *store.SQLStore, *durableVaultFixture) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "journal.db")
	storetest.Seed(t, path)
	st, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return durableFixtureOn(t, st)
}

func durableFixtureOn(t *testing.T, st *store.SQLStore) (*hashicorp.Client, *store.SQLStore, *durableVaultFixture) {
	t.Helper()
	f := &durableVaultFixture{live: make(map[string]bool), leases: make(map[string]string), issuedAt: make(map[string]time.Time), journal: st}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		write := func(v any) { _ = json.NewEncoder(w).Encode(v) }
		switch {
		case r.URL.Path == "/v1/auth/token/lookup-self":
			if f.denyLookup {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			write(map[string]any{"data": map[string]any{"id": "parent"}})
		case r.URL.Path == "/v1/auth/token/create":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			f.next++
			ref := fmt.Sprintf("ref-%d", f.next)
			write(map[string]any{"auth": map[string]any{"accessor": ref, "client_token": ref, "policies": body["policies"], "lease_duration": 60, "renewable": false}})
		case strings.Contains(r.URL.Path, "/creds/") && !strings.HasPrefix(r.URL.Path, "/v1/sys/"):
			ref := r.Header.Get("X-Vault-Token")
			records, err := st.ListDatabaseCleanup(r.Context())
			if err != nil {
				t.Error(err)
			}
			persisted := false
			for _, record := range records {
				if record.Accessor == ref {
					persisted = true
				}
			}
			if !persisted {
				t.Error("mint happened before durable cleanup reference")
			}
			if f.credsStatus != 0 {
				w.WriteHeader(f.credsStatus)
				write(map[string]any{"errors": f.credsErrors})
				return
			}
			if f.slowRole != "" && strings.Contains(r.URL.Path, "/creds/"+f.slowRole) {
				f.mu.Unlock()
				select {
				case f.slowStarted <- struct{}{}:
				default:
				}
				select {
				case <-f.slowRelease:
				case <-r.Context().Done():
				}
				f.mu.Lock()
			}
			f.issued++
			f.live[ref] = true
			f.leases[ref] = strings.TrimPrefix(r.URL.Path, "/v1/") + "/lease-" + ref
			f.issuedAt[ref] = time.Now().Add(-f.leaseAge)
			if f.mintStarted != nil {
				close(f.mintStarted)
				select {
				case <-f.mintRelease:
				case <-r.Context().Done():
					return
				}
			}
			if f.loseResponse {
				_, _ = w.Write([]byte("interrupted-json"))
				return
			}
			write(map[string]any{"lease_id": f.leases[ref], "lease_duration": 30, "renewable": true, "data": map[string]any{"username": "user-" + ref, "password": "synthetic-private-password"}})
		case r.URL.Path == "/v1/auth/token/revoke-self":
			if f.failRevoke || f.failSelfRevoke {
				w.WriteHeader(503)
				write(map[string]any{"errors": []string{"synthetic cleanup unavailable"}})
				return
			}
			f.selfRevokes++ // the handler holds f.mu
			delete(f.live, r.Header.Get("X-Vault-Token"))
			w.WriteHeader(204)
		case r.URL.Path == "/v1/auth/token/revoke-accessor":
			if f.failRevoke {
				w.WriteHeader(503)
				write(map[string]any{"errors": []string{"synthetic cleanup unavailable"}})
				return
			}
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			f.accessorRevs++
			delete(f.live, body["accessor"])
			w.WriteHeader(204)
		case strings.HasPrefix(r.URL.Path, "/v1/sys/leases/revoke/"):
			if f.revokeStatus != 0 {
				w.WriteHeader(f.revokeStatus)
				write(map[string]any{"errors": []string{"synthetic revoke blip"}})
				return
			}
			if f.failRevoke {
				w.WriteHeader(403)
				write(map[string]any{"errors": []string{"synthetic cleanup unavailable"}})
				return
			}
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body["sync"] != true {
				t.Error("database revoke was not synchronous")
			}
			f.leaseRevokes++
			delete(f.live, leaseRef(strings.TrimPrefix(r.URL.Path, "/v1/sys/leases/revoke/")))
			w.WriteHeader(204)
		case strings.HasPrefix(r.URL.Path, "/v1/sys/leases/lookup/") && r.URL.Query().Get("list") == "true":
			f.lists++
			if f.denyList {
				w.WriteHeader(http.StatusForbidden)
				write(map[string]any{"errors": []string{"permission denied"}})
				return
			}
			prefix := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/v1/sys/leases/lookup/"), "/") + "/"
			keys := []string{}
			for ref, lease := range f.leases {
				if f.live[ref] && strings.HasPrefix(lease, prefix) {
					keys = append(keys, strings.TrimPrefix(lease, prefix))
				}
			}
			for _, lease := range f.foreign {
				if strings.HasPrefix(lease, prefix) {
					keys = append(keys, strings.TrimPrefix(lease, prefix))
				}
			}
			if len(keys) == 0 {
				w.WriteHeader(http.StatusNotFound)
				write(map[string]any{"errors": []string{}})
				return
			}
			write(map[string]any{"data": map[string]any{"keys": keys}})
		case r.URL.Path == "/v1/sys/leases/lookup":
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			if ref := leaseRef(body["lease_id"]); f.live[ref] && f.leases[ref] == body["lease_id"] {
				write(map[string]any{"data": map[string]any{"id": body["lease_id"], "issue_time": f.issuedAt[ref].Format(time.RFC3339Nano)}})
				return
			}
			w.WriteHeader(400)
			write(map[string]any{"errors": []string{"invalid lease"}})
		case r.URL.Path == "/v1/sys/leases/renew":
			write(map[string]any{"lease_duration": 120})
		default:
			t.Error("unexpected Vault API", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	t.Setenv("VAULT_ADDR", srv.URL)
	t.Setenv("VAULT_TOKEN", "parent")
	t.Setenv("VAULT_ROLE_ID", "")
	t.Setenv("VAULT_SECRET_ID", "")
	client, err := hashicorp.NewClient(context.Background(), slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	return client, st, f
}

func newDurableForTest(t *testing.T, client *hashicorp.Client, st *store.SQLStore) *DurableLeaseMinter {
	t.Helper()
	m, err := NewDurableLeaseMinter(context.Background(), client, st, DurableLeaseOptions{RetryInterval: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = m.Close(ctx)
	})
	return m
}

func TestDurableLeaseCleanupFailureBlocksBindingAndPreservesOtherSession(t *testing.T) {
	client, st, f := durableFixture(t)
	m := newDurableForTest(t, client, st)
	ctx := context.Background()
	svc := &DatabaseService{Name: "db", Mount: "database", Role: "reader"}
	first, err := m.Mint(ctx, AgentScope{VaultID: "vault"}, svc)
	if err != nil {
		t.Fatal(err)
	}
	second, err := m.Mint(ctx, AgentScope{VaultID: "vault"}, svc)
	if err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	f.failRevoke = true
	f.mu.Unlock()
	if err = m.Revoke(ctx, first.ID); err == nil {
		t.Fatal("cleanup outage accepted")
	}
	if _, err = m.Mint(ctx, AgentScope{VaultID: "vault"}, svc); err == nil {
		t.Fatal("unreconciled binding reopened")
	}
	f.mu.Lock()
	if f.issued != 2 || !f.live[m.active[second.ID].accessor] {
		t.Error("cleanup changed independent session")
	}
	f.failRevoke = false
	f.mu.Unlock()
	third, err := m.Mint(ctx, AgentScope{VaultID: "vault"}, svc)
	if err != nil {
		t.Fatal(err)
	}
	if err = m.Revoke(ctx, second.ID); err != nil {
		t.Fatal(err)
	}
	if err = m.Revoke(ctx, third.ID); err != nil {
		t.Fatal(err)
	}
	records, err := st.ListDatabaseCleanup(ctx)
	if err != nil || len(records) != 0 {
		t.Fatal("cleanup records remain", err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.live) != 0 {
		t.Fatal("live fixture credentials remain")
	}
}

// A lost response whose child token could not revoke itself survives a stop and a restart as a record; the
// database keeps issuing meanwhile, and an operator's confirmation still closes the record.
func TestDurableLeaseLostIssuanceStaysRecordedAcrossRestart(t *testing.T) {
	client, st, f := durableFixture(t)
	m := newDurableForTest(t, client, st)
	ctx := context.Background()
	svc := &DatabaseService{Name: "db", Mount: "database", Role: "reader"}
	f.mu.Lock()
	f.loseResponse = true
	f.failRevoke = true
	f.mu.Unlock()
	if _, err := m.Mint(ctx, AgentScope{VaultID: "vault"}, svc); err == nil {
		t.Fatal("interrupted response accepted")
	}
	if err := m.Close(ctx); err != nil {
		t.Fatal("an unresolved unknown issuance failed the stop:", err)
	}
	records, err := st.ListDatabaseCleanup(ctx)
	if err != nil || len(records) != 1 || records[0].LeaseID != "" {
		t.Fatal("lost unknown issuance recovery record", err)
	}
	m2 := newDurableForTest(t, client, st)
	f.mu.Lock()
	f.failRevoke = false
	f.loseResponse = false
	f.mu.Unlock()
	lease, err := m2.Mint(ctx, AgentScope{VaultID: "vault"}, svc)
	if err != nil {
		t.Fatal("restart closed the database over an unresolved record:", err)
	}
	if records, err := st.ListDatabaseCleanup(ctx); err != nil || len(records) != 2 {
		t.Fatalf("unknown issuance not kept beside the new lease: %d %v", len(records), err)
	}
	if err = m2.ConfirmDatabaseCleanup(ctx, records[0].Accessor, "test: observed fixture credential absence"); err != nil {
		t.Fatal(err)
	}
	if err = m2.Revoke(ctx, lease.ID); err != nil {
		t.Fatal(err)
	}
	if records, err := st.ListDatabaseCleanup(ctx); err != nil || len(records) != 0 {
		t.Fatalf("records remain: %d %v", len(records), err)
	}
}

func TestDurableLeaseConfirmationCannotRaceIssuance(t *testing.T) {
	client, st, f := durableFixture(t)
	m := newDurableForTest(t, client, st)
	f.mintStarted = make(chan struct{})
	f.mintRelease = make(chan struct{})
	type result struct {
		lease *Lease
		err   error
	}
	issued := make(chan result, 1)
	go func() {
		lease, err := m.Mint(context.Background(), AgentScope{VaultID: "vault"}, &DatabaseService{Name: "db", Mount: "database", Role: "reader"})
		issued <- result{lease, err}
	}()
	select {
	case <-f.mintStarted:
	case <-time.After(time.Second):
		t.Fatal("issuance not reached")
	}
	records, err := st.ListDatabaseCleanup(context.Background())
	if err != nil || len(records) != 1 {
		t.Fatal("missing issuance intent", err)
	}
	confirmed := make(chan error, 1)
	go func() {
		confirmed <- m.ConfirmDatabaseCleanup(context.Background(), records[0].Accessor, "operator evidence prepared during issuance")
	}()
	select {
	case <-confirmed:
		t.Fatal("confirmation overlapped issuance")
	case <-time.After(30 * time.Millisecond):
	}
	close(f.mintRelease)
	got := <-issued
	if got.err != nil {
		t.Fatal(got.err)
	}
	if err := <-confirmed; err == nil {
		t.Fatal("known lease was manually cleared")
	}
	records, err = st.ListDatabaseCleanup(context.Background())
	if err != nil || len(records) != 1 || records[0].LeaseID != got.lease.ID {
		t.Fatal("issued lease disappeared from recovery journal", err)
	}
	if err = m.Revoke(context.Background(), got.lease.ID); err != nil {
		t.Fatal(err)
	}
}

// Replicas share the journal; each loses authority on its own.
func TestDurableLeaseReplicasCoexistAndAuthorityLoss(t *testing.T) {
	client, st, _ := durableFixture(t)
	m, err := NewDurableLeaseMinter(context.Background(), client, st, DurableLeaseOptions{OwnerTTL: 3 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close(context.Background())
	other, err := NewDurableLeaseMinter(context.Background(), client, st, DurableLeaseOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close(context.Background())
	if m.owner == other.owner {
		t.Fatal("replicas share an owner ID")
	}
	if err := st.ReleaseDatabaseCleanupOwner(context.Background(), m.owner); err != nil {
		t.Fatal(err)
	}
	select {
	case <-m.AuthorityDone():
	case <-time.After(2 * time.Second):
		t.Fatal("owner loss did not stop authority")
	}
	if !m.Fenced() || other.Fenced() || other.AuthorityDone() == nil {
		t.Fatal("authority loss crossed replicas")
	}
	select {
	case <-other.AuthorityDone():
		t.Fatal("other replica lost authority")
	default:
	}
	if _, err = m.Mint(context.Background(), AgentScope{VaultID: "vault"}, &DatabaseService{Name: "db", Mount: "database", Role: "reader"}); err == nil {
		t.Fatal("minted after authority lost")
	}
}

func TestDurableLeaseRenewalIsBoundedByChildExpiry(t *testing.T) {
	client, st, _ := durableFixture(t)
	m := newDurableForTest(t, client, st)
	lease, err := m.Mint(context.Background(), AgentScope{VaultID: "vault"}, &DatabaseService{Name: "db", Mount: "database", Role: "reader"})
	if err != nil {
		t.Fatal(err)
	}
	expiry, err := m.Renew(context.Background(), lease.ID, 2*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if !expiry.Equal(m.active[lease.ID].expires) {
		t.Fatal("lease renewal escaped child-token maximum lifetime")
	}
}

// A session this replica still holds revokes itself with its child token, so
// the broker needs no right over other tokens; only recovery uses accessors.
func TestDurableLeaseRevokeUsesTheChildToken(t *testing.T) {
	client, st, f := durableFixture(t)
	m := newDurableForTest(t, client, st)
	ctx := context.Background()
	lease, err := m.Mint(ctx, AgentScope{VaultID: "vault"}, &DatabaseService{Name: "db", Mount: "database", Role: "reader"})
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Revoke(ctx, lease.ID); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.selfRevokes != 1 || f.accessorRevs != 0 || len(f.live) != 0 {
		t.Fatalf("self revokes %d, accessor revokes %d, live %v", f.selfRevokes, f.accessorRevs, f.live)
	}
}

// Cleaning up after a dead replica revokes credentials by path and never
// revokes tokens by accessor, a right no policy can limit to the broker's own.
func TestDurableRecoveryNeverRevokesByAccessor(t *testing.T) {
	client, st, f := durableFixture(t)
	m := newDurableForTest(t, client, st)
	ctx := context.Background()
	svc := &DatabaseService{Name: "db", Mount: "database", Role: "reader"}
	if _, err := m.Mint(ctx, AgentScope{VaultID: "vault"}, svc); err != nil {
		t.Fatal(err)
	}
	// The replica dies without releasing; a survivor reconciles its records.
	m.activeMu.Lock()
	m.active = map[string]durableLease{}
	m.activeMu.Unlock()
	if _, err := m.Mint(ctx, AgentScope{VaultID: "vault"}, svc); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.accessorRevs != 0 {
		t.Fatalf("recovery revoked %d tokens by accessor", f.accessorRevs)
	}
}

// A lost credential response: the process still holds the child token, so it revokes it with its own token at
// once, taking the unknown credential with it.
func TestDurableLeaseLostIssuanceRevokesTheHeldChild(t *testing.T) {
	client, st, f := durableFixture(t)
	m := newDurableForTest(t, client, st)
	ctx := context.Background()
	svc := &DatabaseService{Name: "db", Mount: "database", Role: "reader"}
	f.mu.Lock()
	f.loseResponse = true
	f.mu.Unlock()
	if _, err := m.Mint(ctx, AgentScope{VaultID: "vault"}, svc); err == nil {
		t.Fatal("interrupted response accepted")
	}
	f.mu.Lock()
	if f.selfRevokes != 1 || f.accessorRevs != 0 || len(f.live) != 0 {
		t.Errorf("self revokes %d, accessor revokes %d, live %v", f.selfRevokes, f.accessorRevs, f.live)
	}
	f.loseResponse = false
	f.mu.Unlock()
	lease, err := m.Mint(ctx, AgentScope{VaultID: "vault"}, svc)
	if err != nil {
		t.Fatal("database closed over a lost response:", err)
	}
	if records, err := st.ListDatabaseCleanup(ctx); err != nil || len(records) != 2 {
		t.Fatalf("unknown issuance not kept for its check: %d %v", len(records), err)
	}
	if err := m.Revoke(ctx, lease.ID); err != nil {
		t.Fatal(err)
	}
}

// Vault refusing a credential read with 403 is its own evidence that nothing was issued, so the record closes
// at once, even under a shared role the broker cannot list.
func TestDurableLeaseVaultRefusalClosesItsRecord(t *testing.T) {
	client, st, f := durableFixture(t)
	m := newDurableForTest(t, client, st)
	ctx := context.Background()
	svc := &DatabaseService{Name: "db", Mount: "database", Role: "shared.readonly"}
	f.mu.Lock()
	f.credsStatus, f.credsErrors = 403, []string{"1 error occurred:\n\t* permission denied\n\n"}
	f.mu.Unlock()
	_, err := m.Mint(ctx, AgentScope{VaultID: "vault"}, svc)
	if err == nil || !strings.Contains(err.Error(), "database credential issuance failed: database credential read failed: Vault answered 403: 1 error occurred: * permission denied") {
		t.Fatal("refusal lost Vault's answer:", err)
	}
	if records, err := st.ListDatabaseCleanup(ctx); err != nil || len(records) != 0 {
		t.Fatalf("a refused read left an open record: %d %v", len(records), err)
	}
	f.mu.Lock()
	f.credsStatus, f.credsErrors = 500, []string{`failed to execute query: ERROR: role "x" does not exist (SQLSTATE 42704)`}
	f.mu.Unlock()
	if _, err = m.Mint(ctx, AgentScope{VaultID: "vault"}, svc); err == nil || !strings.Contains(err.Error(), "Vault answered 500: failed to execute query") {
		t.Fatal("server error lost Vault's answer:", err)
	}
	records, err := st.ListDatabaseCleanup(ctx)
	if err != nil || len(records) != 1 || records[0].LeaseID != "" {
		t.Fatalf("an ambiguous failure did not stay an unknown issuance: %d %v", len(records), err)
	}
	f.mu.Lock()
	f.credsStatus = 0
	f.mu.Unlock()
	lease, err := m.Mint(ctx, AgentScope{VaultID: "vault"}, svc)
	if err != nil {
		t.Fatal("the database closed after a failed read:", err)
	}
	if err = m.Revoke(ctx, lease.ID); err != nil {
		t.Fatal(err)
	}
}

// An orphan age within the margin of the issuance bound could revoke an issuance still under way.
func TestDurableLeaseOrphanAgeMustExceedIssueTimeout(t *testing.T) {
	client, st, _ := durableFixture(t)
	for _, age := range []time.Duration{time.Second, 10 * time.Second, 11 * time.Second, 39 * time.Second} {
		if _, err := NewDurableLeaseMinter(context.Background(), client, st, DurableLeaseOptions{RetryInterval: time.Hour, IssueTimeout: 10 * time.Second, OrphanAge: age}); err == nil {
			t.Fatalf("orphan age %v within the margin of the issue timeout was accepted", age)
		}
	}
	m, err := NewDurableLeaseMinter(context.Background(), client, st, DurableLeaseOptions{RetryInterval: time.Hour, IssueTimeout: 10 * time.Second, OrphanAge: 40 * time.Second})
	if err != nil {
		t.Fatalf("orphan age past the margin: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	_ = m.Close(ctx)
}

// A reconcile pass that holds the database while Revoke waits must not revoke the lease out from under it.
func TestDurableLeaseRevokeWaitingForKeyKeepsLeaseActive(t *testing.T) {
	client, st, f := durableFixture(t)
	m := newDurableForTest(t, client, st)
	svc := &DatabaseService{Name: "db", Mount: "database", Role: "r"}
	ctx := context.Background()
	lease, err := m.Mint(ctx, AgentScope{VaultID: "vault"}, svc)
	if err != nil {
		t.Fatal(err)
	}
	binding := databaseBinding("vault", svc)
	f.mu.Lock()
	before := f.leaseRevokes
	f.mu.Unlock()
	unlock, err := m.keys.lock(ctx, binding)
	if err != nil {
		t.Fatal(err)
	}
	revoked := make(chan error, 1)
	go func() { revoked <- m.Revoke(ctx, lease.ID) }()
	// Wait until Revoke is queued on the key this test holds.
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
		m.keys.mu.Lock()
		e := m.keys.entries[binding]
		queued := e != nil && e.refs > 1
		m.keys.mu.Unlock()
		if queued {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("Revoke never queued on the database key")
		}
	}
	if err := m.reconcileBinding(ctx, binding, false); err != nil {
		t.Fatalf("reconcile while Revoke waits: %v", err)
	}
	unlock()
	if err := <-revoked; err != nil {
		t.Fatalf("Revoke after a reconcile pass held its database: %v", err)
	}
	f.mu.Lock()
	n := f.leaseRevokes - before
	f.mu.Unlock()
	if n != 1 {
		t.Fatalf("lease revoked %d times, want once by its own Revoke", n)
	}
}

// A record a Revoke cleared after the pass listed it is not revoked a second time.
func TestDurableLeaseReconcileSkipsRecordClearedSinceList(t *testing.T) {
	client, st, f := durableFixture(t)
	m := newDurableForTest(t, client, st)
	ctx := context.Background()
	lease, err := m.Mint(ctx, AgentScope{VaultID: "vault"}, &DatabaseService{Name: "db", Mount: "database", Role: "r"})
	if err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	before := f.leaseRevokes
	f.mu.Unlock()
	if !m.gate.tryRLock() {
		t.Fatal("gate unavailable")
	}
	defer m.gate.rUnlock()
	first := true
	err = m.reconcileDatabases(ctx, func(binding string) (func(), bool) {
		if first {
			first = false
			if err := m.Revoke(ctx, lease.ID); err != nil {
				t.Fatalf("Revoke between list and lock: %v", err)
			}
		}
		return m.keys.tryLock(binding)
	})
	if err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	f.mu.Lock()
	n := f.leaseRevokes - before
	f.mu.Unlock()
	if n != 1 {
		t.Fatalf("lease revoked %d times, want once", n)
	}
}
