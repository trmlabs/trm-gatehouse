package cmd

import (
	"net/http"
	"testing"
	"time"
)

func TestSignInFailedEventAlwaysValid(t *testing.T) {
	for name, tc := range map[string]struct {
		status     int
		wantStatus int
		wantMethod string
	}{
		"before any request": {0, 0, ""},
		"upstream status":    {429, 429, http.MethodPost},
		"out of range high":  {999, 0, ""},
		"out of range low":   {42, 0, ""},
	} {
		t.Run(name, func(t *testing.T) {
			e := signInFailedEvent("app", "status", tc.status, time.Second)
			if err := e.Validate(); err != nil {
				t.Fatalf("row rejected: %v", err)
			}
			if e.Status != tc.wantStatus || e.Method != tc.wantMethod || e.Outcome != "signin_status" || e.Binding != "app/signin" {
				t.Fatalf("got %+v", e)
			}
		})
	}
}
