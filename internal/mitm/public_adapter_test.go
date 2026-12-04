package mitm

import (
	"context"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/trmlabs/trm-gatehouse/internal/auditchain"
	"github.com/trmlabs/trm-gatehouse/internal/brokercore"
	"github.com/trmlabs/trm-gatehouse/internal/httpcatalog"
)

// A public entry sends the vendor nothing from the worker's credential headers, refuses a placeholder anywhere else, and audits every request.
func TestPublicEntryDropsCredentialsAndIsAudited(t *testing.T) {
	var calls atomic.Int32
	var seen atomic.Value
	vendor := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		seen.Store(r.Header.Clone())
		_, _ = io.WriteString(w, "jwks")
	}))
	t.Cleanup(vendor.Close)
	_, portText, _ := net.SplitHostPort(strings.TrimPrefix(vendor.URL, "https://"))
	port, _ := strconv.Atoi(portText)
	catalog, err := httpcatalog.Parse([]byte(fmt.Sprintf(`{"entries":[{"name":"jwks","host":"example.com","port":%d,
		"pathPrefixes":["/.well-known/"],"methods":["GET","HEAD"],"public":true,"pools":["pool-agent"]}]}`, port)))
	if err != nil {
		t.Fatal(err)
	}
	audit := &adapterAudit{}
	sessions := &scopeResolver{scope: &brokercore.ProxyScope{VaultID: "vault-1", AgentID: "agent-uuid-1", Pool: "pool-agent", WorkloadID: "pod-uid-1", VaultRole: "proxy"}}
	proxyURL, roots, p := setupProxy(t, sessions, &fakeCredProvider{}, func(o *Options) {
		o.StrictCredentialProxy = true
		o.HeaderAdapter = &HeaderAdapter{Catalog: catalog, Keys: &adapterKeys{}, Audit: audit}
	})
	vendorRoots := x509.NewCertPool()
	vendorRoots.AddCert(vendor.Certificate())
	p.upstream.TLSClientConfig.RootCAs = vendorRoots
	p.upstream.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, strings.TrimPrefix(vendor.URL, "https://"))
	}
	client := newTrustingClient(proxyURL, url.User("workload-token"), roots)
	t.Cleanup(client.CloseIdleConnections)
	do := func(method, path string, mutate func(*http.Request)) (int, string) {
		r, _ := http.NewRequest(method, "https://example.com:"+strconv.Itoa(port)+path, nil)
		if mutate != nil {
			mutate(r)
		}
		resp, err := client.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(body)
	}

	for _, mutate := range []func(*http.Request){nil, func(r *http.Request) {
		r.Header.Set("Authorization", "Bearer sk-worker-own")
		r.Header.Set("Cookie", "session=worker")
	}} {
		if code, body := do("GET", "/.well-known/jwks.json", mutate); code != 200 || body != "jwks" {
			t.Fatalf("read: %d %q", code, body)
		}
		if h, _ := seen.Load().(http.Header); h.Get("Authorization") != "" || h.Get("Cookie") != "" {
			t.Fatalf("vendor saw worker credentials: %v", h)
		}
	}
	events := audit.all()
	if len(events) != 4 || events[0].Event != auditchain.EventHTTPRequest || events[0].Binding != "jwks" || events[1].Event != auditchain.EventHTTPResponse || events[1].Outcome != "completed" {
		t.Fatalf("audit: %+v", events)
	}

	before := calls.Load()
	for name, tc := range map[string]struct {
		method, path string
		mutate       func(*http.Request)
		code         int
	}{
		"placeholder in a header": {"GET", "/.well-known/jwks.json", func(r *http.Request) { r.Header.Set("X-Key", "__vault_ANY__") }, 400},
		"placeholder in query":    {"GET", "/.well-known/jwks.json?k=__vault_ANY__", nil, 400},
		"post":                    {"POST", "/.well-known/jwks.json", nil, 405},
		"other path":              {"GET", "/oauth/token", nil, 403},
		"dot segments":            {"GET", "/.well-known/../oauth/token", nil, 400},
		"encoded dot segments":    {"GET", "/.well-known/..%2Foauth/token", nil, 400},
	} {
		if code, _ := do(tc.method, tc.path, tc.mutate); code != tc.code || calls.Load() != before {
			t.Errorf("%s: code %d (want %d), vendor calls %d", name, code, tc.code, calls.Load()-before)
		}
	}
}
