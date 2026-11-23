package brokercore

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
)

func TestStoreUnavailable(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want bool
	}{
		{"nil", nil, false},
		{"no rows is an answer", sql.ErrNoRows, false},
		{"canceled caller", context.Canceled, false},
		{"deadline", context.DeadlineExceeded, true},
		{"bad connection", driver.ErrBadConn, true},
		{"closed connection", sql.ErrConnDone, true},
		{"connection class", &pgconn.PgError{Code: "08006"}, true},
		{"login refused", &pgconn.PgError{Code: "28P01"}, true},
		{"resources", &pgconn.PgError{Code: "53300"}, true},
		{"operator shutdown", &pgconn.PgError{Code: "57P01"}, true},
		{"missing table is an answer", &pgconn.PgError{Code: "42P01"}, false},
		{"wrapped", fmt.Errorf("listing: %w", &pgconn.PgError{Code: "57P03"}), true},
		{"plain error", errors.New("deleted"), false},
	}
	for _, c := range cases {
		if got := StoreUnavailable(c.err); got != c.want {
			t.Errorf("%s: StoreUnavailable = %v, want %v", c.name, got, c.want)
		}
	}
}
