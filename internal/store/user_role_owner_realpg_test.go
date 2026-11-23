//go:build realpg

package store

import (
	"os"
	"testing"
)

func TestRealPostgres_LastOwnerSurvivesConcurrentDemotions(t *testing.T) {
	dsn := os.Getenv("AV_TEST_STORE_PG_URL")
	if dsn == "" {
		t.Skip("set AV_TEST_STORE_PG_URL to a disposable PostgreSQL database")
	}
	s, err := openPostgres(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() }) // registered first, so it runs after the check's user cleanups
	checkSetUserRoleKeepingOwner(t, s)
}
