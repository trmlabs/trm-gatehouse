package mitm

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/trmlabs/trm-gatehouse/internal/brokercore"
)

func TestIsLoopbackPeer(t *testing.T) {
	cases := []struct {
		remote string
		want   bool
	}{
		{"127.0.0.1:54321", true},
		{"127.1.2.3:54321", true},
		{"[::1]:54321", true},
		{"10.0.0.5:54321", false},
		{"172.17.0.1:54321", false},
		{"203.0.113.9:54321", false},
		{"[2001:db8::1]:54321", false},
		{"", false},
		{"not-an-address", false},
	}
	for _, tc := range cases {
		r := &http.Request{RemoteAddr: tc.remote}
		if got := isLoopbackPeer(r); got != tc.want {
			t.Errorf("isLoopbackPeer(%q) = %v, want %v", tc.remote, got, tc.want)
		}
	}
}

// A session check the broker could not complete answers 503 with Retry-After, never a credential challenge.
func TestWriteAuthErrorUnavailableIsRetryable(t *testing.T) {
	p := &Proxy{identityRetry: 7 * time.Second}
	rec := httptest.NewRecorder()
	p.writeAuthError(rec, brokercore.Unavailable("store_unavailable"))
	if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") != "7" || rec.Header().Get("Proxy-Authenticate") != "" {
		t.Fatalf("unavailable check: %d %v", rec.Code, rec.Header())
	}
	rec = httptest.NewRecorder()
	p.writeAuthError(rec, brokercore.ErrInvalidSession)
	if rec.Code != http.StatusProxyAuthRequired {
		t.Fatalf("invalid session: %d", rec.Code)
	}
}
