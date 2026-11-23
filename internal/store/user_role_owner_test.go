package store

import (
	"context"
	"database/sql"
	"errors"
	"sync"
	"testing"
)

func TestSetUserRoleKeepingOwner(t *testing.T) {
	checkSetUserRoleKeepingOwner(t, openTestDB(t))
}

// checkSetUserRoleKeepingOwner runs against any store; owners that already exist only make demotions succeed.
func checkSetUserRoleKeepingOwner(t *testing.T, s *SQLStore) {
	t.Helper()
	ctx := context.Background()
	before, err := s.CountAllOwners(ctx)
	if err != nil {
		t.Fatal(err)
	}
	suffix := newUUID()
	owner := func(name string) *User {
		u, err := s.CreateUser(ctx, name+"-"+suffix+"@test.com", []byte("h"), []byte("s"), "owner", 600000, 0, 0, "pbkdf2-sha256")
		if err != nil {
			t.Fatal(err)
		}
		if err := s.ActivateUser(ctx, u.ID); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = s.DeleteUser(context.Background(), u.ID) })
		return u
	}
	a, b := owner("a"), owner("b")

	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i, u := range []*User{a, b} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs[i] = s.SetUserRoleKeepingOwner(ctx, u.ID, "member")
		}()
	}
	wg.Wait()
	after, err := s.CountAllOwners(ctx)
	if err != nil || after < 1 {
		t.Fatalf("no owner left: %d %v (errors %v)", after, err, errs)
	}
	if before == 0 && (errs[0] == nil) == (errs[1] == nil) {
		t.Fatalf("want exactly one demotion of the two last owners, got %v", errs)
	}

	if before == 0 {
		kept := a
		if errs[0] == nil {
			kept = b
		}
		if err := s.SetUserRoleKeepingOwner(ctx, kept.ID, "no-access"); !errors.Is(err, ErrLastOwner) {
			t.Fatalf("last owner demoted: %v", err)
		}
	}
	if err := s.SetUserRoleKeepingOwner(ctx, a.ID, "owner"); err != nil {
		t.Fatalf("promote: %v", err)
	}
	if err := s.SetUserRoleKeepingOwner(ctx, "missing-"+suffix, "member"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("missing user: %v", err)
	}
}

func TestDeleteSessionsMintedBy(t *testing.T) {
	s := openTestDB(t)
	ctx := context.Background()
	v, err := s.CreateVault(ctx, "minted")
	if err != nil {
		t.Fatal(err)
	}
	mint := func(actor, kind string) *Session {
		sess, err := s.CreateScopedSession(ctx, CreateScopedSessionParams{VaultID: v.ID, VaultRole: "proxy", CreatedByActorID: actor, CreatedByActorType: kind})
		if err != nil {
			t.Fatal(err)
		}
		return sess
	}
	mine, other, agent := mint("user-1", "user"), mint("user-2", "user"), mint("user-1", "agent")
	if err := s.DeleteSessionsMintedBy(ctx, "user-1"); err != nil {
		t.Fatal(err)
	}
	for sess, want := range map[*Session]bool{mine: false, other: true, agent: true} {
		if got, _ := s.GetSession(ctx, sess.ID); (got != nil) != want {
			t.Errorf("token minted by %s/%s: present %v, want %v", sess.CreatedByActorID, sess.CreatedByActorType, got != nil, want)
		}
	}
}
