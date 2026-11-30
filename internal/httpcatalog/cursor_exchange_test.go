package httpcatalog

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const cursorKeyPath = "gatehouse/data/vendors/cursor"

func cursorCatalog(fields string) string {
	return `{"entries":[{"name":"cursor","host":"api2.cursor.sh","pathPrefixes":["/auth/exchange_user_api_key","/agent.v1."],"methods":["POST"],` +
		fields + `,"pools":["pool-agent"]}]}`
}

const cursorHeader = `"header":"Authorization","scheme":"Bearer","placeholder":"__vault_CURSOR_KEY__"`
const cursorKey = `"key":{"mount":"gatehouse","path":"vendors/cursor","field":"key"}`

func TestCursorKeyExchangeEntries(t *testing.T) {
	c, err := Parse([]byte(cursorCatalog(cursorHeader + "," + cursorKey + `,"cursorKeyExchange":true`)))
	if err != nil {
		t.Fatal(err)
	}
	if e := c.Entries()[0]; !e.CursorKeyExchange || !c.HasTokenHost("API2.cursor.sh") || c.HasTokenHost("api.cursor.com") {
		t.Fatalf("parsed %+v", e)
	}
	for name, catalog := range map[string]string{
		"no key":             cursorCatalog(cursorHeader + `,"cursorKeyExchange":true`),
		"another header":     cursorCatalog(`"header":"X-Api-Key","scheme":"Bearer","placeholder":"__vault_CURSOR_KEY__",` + cursorKey + `,"cursorKeyExchange":true`),
		"no scheme":          cursorCatalog(`"header":"Authorization","placeholder":"__vault_CURSOR_KEY__",` + cursorKey + `,"cursorKeyExchange":true`),
		"basic":              cursorCatalog(`"header":"Authorization","basicUser":true,"placeholder":"__vault_CURSOR_KEY__",` + cursorKey + `,"cursorKeyExchange":true`),
		"client credentials": cursorCatalog(cursorHeader + `,"cursorKeyExchange":true,` + clientBinding),
		"no header":          cursorCatalog(`"clientCertificate":{"mount":"gatehouse","path":"vendors/cert"},"cursorKeyExchange":true`),
		"exchange path unlisted": `{"entries":[{"name":"cursor","host":"api2.cursor.sh","pathPrefixes":["/agent.v1."],"methods":["POST"],` +
			cursorHeader + "," + cursorKey + `,"cursorKeyExchange":true,"pools":["pool-agent"]}]}`,
		"no POST": `{"entries":[{"name":"cursor","host":"api2.cursor.sh","pathPrefixes":["/auth/"],"methods":["GET"],` +
			cursorHeader + "," + cursorKey + `,"cursorKeyExchange":true,"pools":["pool-agent"]}]}`,
		"git": `{"entries":[{"name":"g","kind":"git","host":"github.com","placeholder":"__vault_GIT__","cursorKeyExchange":true,` +
			`"git":{"appID":1,"installationID":2,"repos":[{"repo":"example/repo","access":"read"}]},"pools":["pool-agent"]}]}`,
	} {
		if _, err := Parse([]byte(catalog)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func cursorJWT(exp time.Time) string {
	enc := base64.RawURLEncoding
	return enc.EncodeToString([]byte(`{"alg":"none"}`)) + "." + enc.EncodeToString([]byte(fmt.Sprintf(`{"exp":%d}`, exp.Unix()))) + ".sig"
}

type cursorFixture struct {
	server    *httptest.Server
	exchanges atomic.Int32
	answer    func(w http.ResponseWriter, n int32) // nil: a token that lives an hour
	tokens    *ClientTokens
	entry     *Entry
	mu        sync.Mutex
	now       time.Time
}

func (f *cursorFixture) clock() time.Time { f.mu.Lock(); defer f.mu.Unlock(); return f.now }

func (f *cursorFixture) advance(d time.Duration) { f.mu.Lock(); f.now = f.now.Add(d); f.mu.Unlock() }

func newCursorFixture(t *testing.T) *cursorFixture {
	t.Helper()
	f := &cursorFixture{now: time.Now()}
	f.server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := f.exchanges.Add(1)
		body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<10))
		if r.Method != http.MethodPost || r.URL.Path != "/auth/exchange_user_api_key" || r.Header.Get("Authorization") != "Bearer cursor-key-one" ||
			r.Header.Get("Content-Type") != "application/json" || string(body) != "{}" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if f.answer != nil {
			f.answer(w, n)
			return
		}
		fmt.Fprintf(w, `{"accessToken":%q,"refreshToken":"refresh-%d"}`, cursorJWT(f.clock().Add(time.Hour))+fmt.Sprint(n), n)
	}))
	t.Cleanup(f.server.Close)
	// The test server's certificate names example.com.
	c, err := Parse([]byte(strings.Replace(cursorCatalog(cursorHeader+","+cursorKey+`,"cursorKeyExchange":true`), "api2.cursor.sh", "example.com", 1)))
	if err != nil {
		t.Fatal(err)
	}
	vault := newCertVault()
	vault.setFields(cursorKeyPath, map[string]interface{}{"key": "cursor-key-one"})
	tr := f.server.Client().Transport.(*http.Transport).Clone()
	addr := f.server.Listener.Addr().String()
	tr.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}
	f.tokens = &ClientTokens{Keys: &Keys{Vault: vault, Now: f.clock}, Client: &http.Client{Transport: tr}, Now: f.clock}
	f.entry = &c.Entries()[0]
	return f
}

func TestCursorTokensExchangeCacheAndRefresh(t *testing.T) {
	f := newCursorFixture(t)
	ctx := context.Background()
	first, err := f.tokens.Token(ctx, f.entry)
	if err != nil || !strings.HasSuffix(first.Value(), ".sig1") {
		t.Fatalf("first token: %v %v", first, err)
	}
	f.advance(44 * time.Minute)
	if again, err := f.tokens.Token(ctx, f.entry); err != nil || again.Value() != first.Value() || f.exchanges.Load() != 1 {
		t.Fatalf("cached token: %v %v exchanges=%d", again, err, f.exchanges.Load())
	}
	f.advance(2 * time.Minute)
	if renewed, err := f.tokens.Token(ctx, f.entry); err != nil || !strings.HasSuffix(renewed.Value(), ".sig2") {
		t.Fatalf("renewed token: %v %v", renewed, err)
	}
}

// A token that is not a JWT with an expiry is kept for the default life only.
func TestCursorTokensWithoutExpiryUseTheDefaultLife(t *testing.T) {
	f := newCursorFixture(t)
	f.answer = func(w http.ResponseWriter, n int32) { fmt.Fprintf(w, `{"accessToken":"opaque-%d"}`, n) }
	ctx := context.Background()
	if s, err := f.tokens.Token(ctx, f.entry); err != nil || s.Value() != "opaque-1" {
		t.Fatalf("first: %v %v", s, err)
	}
	f.advance(cursorDefaultLife * 3 / 4)
	if s, err := f.tokens.Token(ctx, f.entry); err != nil || s.Value() != "opaque-2" {
		t.Fatalf("after three quarters of the default life: %v %v", s, err)
	}
}

func TestCursorTokensFailedExchangeFailsClosed(t *testing.T) {
	for name, answer := range map[string]func(http.ResponseWriter, int32){
		"refused":         func(w http.ResponseWriter, _ int32) { w.WriteHeader(http.StatusUnauthorized) },
		"no access token": func(w http.ResponseWriter, _ int32) { fmt.Fprint(w, `{"refreshToken":"r"}`) },
		"unsafe token":    func(w http.ResponseWriter, _ int32) { fmt.Fprint(w, `{"accessToken":"a b"}`) },
		"expiring": func(w http.ResponseWriter, _ int32) {
			fmt.Fprintf(w, `{"accessToken":%q}`, cursorJWT(time.Now().Add(time.Minute)))
		},
	} {
		f := newCursorFixture(t)
		f.answer = answer
		for range 2 {
			if _, err := f.tokens.Token(context.Background(), f.entry); !errors.Is(err, ErrCursorExchange) {
				t.Fatalf("%s: %v", name, err)
			}
		}
		if f.exchanges.Load() != 1 {
			t.Fatalf("%s: exchanges %d, want one until the wait passes", name, f.exchanges.Load())
		}
	}
}
