package mitm

import (
	"encoding/json"
	"fmt"
	"net/http"
	"testing"

	"github.com/trmlabs/trm-gatehouse/internal/httpcatalog"
)

// newCursorExchangeFixture is the adapter fixture with a cursorKeyExchange entry whose access token is minted (adapterKeyV1).
func newCursorExchangeFixture(t *testing.T, tokens *mintedTokens) *adapterFixture {
	t.Helper()
	return newAdapterFixture(t, func(o *Options) {
		catalog, err := httpcatalog.Parse([]byte(fmt.Sprintf(`{"entries":[{
			"name":"cursor","host":"example.com","port":%d,"pathPrefixes":["/auth/exchange_user_api_key","/v1/chat"],
			"methods":["POST","GET"],"header":"Authorization","scheme":"Bearer","placeholder":"__vault_LLM_KEY__",
			"key":{"mount":"gatehouse","path":"vendors/cursor","field":"key"},"cursorKeyExchange":true,
			"pools":["pool-agent"]}]}`, o.HeaderAdapter.Catalog.Current().Entries()[0].Port)))
		if err != nil {
			t.Fatal(err)
		}
		o.HeaderAdapter.Catalog = catalog
		if tokens != nil {
			o.HeaderAdapter.ClientTokens = tokens
		}
	})
}

func TestCursorExchangeIsAnsweredWithThePlaceholder(t *testing.T) {
	f := newCursorExchangeFixture(t, &mintedTokens{value: adapterKeyV1})
	f.keys.err = httpcatalog.ErrKeyDeleted // the key is read only by the exchange, never sent as is
	for _, mutate := range []func(*http.Request){nil, func(r *http.Request) { r.Header.Del("Authorization") }} {
		code, body, err := f.do(t, "POST", httpcatalog.CursorExchangePath, `{}`, mutate)
		var answer map[string]string
		if err != nil || code != 200 || json.Unmarshal([]byte(body), &answer) != nil ||
			answer["accessToken"] != "__vault_LLM_KEY__" || answer["refreshToken"] != "__vault_LLM_KEY__" || len(answer) != 2 {
			t.Fatalf("exchange: %d %q %v", code, body, err)
		}
	}
	if f.calls.Load() != 0 {
		t.Fatalf("the exchange reached the vendor %d times", f.calls.Load())
	}
	rows := f.audit.all()
	if last := rows[len(rows)-1]; last.Outcome != "completed" || last.Status != 200 || last.Binding != "cursor" || last.Path != httpcatalog.CursorExchangePath ||
		rows[len(rows)-2].Outcome != "admitted" {
		t.Fatalf("audit rows: %+v", rows[len(rows)-2:])
	}
	if code, _, _ := f.do(t, "GET", httpcatalog.CursorExchangePath, "", nil); code != 405 || f.audit.last().Outcome != "method" {
		t.Fatalf("GET exchange: %d %+v", code, f.audit.last())
	}
}

func TestCursorExchangeReplacesThePlaceholderAndRefusesRealValues(t *testing.T) {
	tokens := &mintedTokens{value: adapterKeyV1}
	f := newCursorExchangeFixture(t, tokens)
	for _, mutate := range []func(*http.Request){nil, func(r *http.Request) { r.Header.Del("Authorization") }} {
		if code, body, err := f.do(t, "POST", "/v1/chat/completions", `{}`, mutate); err != nil || code != 200 || body != `{"method":"POST","bytes":2}` {
			t.Fatalf("chat: %d %q %v", code, body, err)
		}
	}
	for _, path := range []string{httpcatalog.CursorExchangePath, "/v1/chat/completions"} {
		for _, value := range []string{"Bearer key_real-cursor-key", "Bearer " + adapterKeyV1, "Bearer eyJhbGciOi.real.token"} {
			code, _, _ := f.do(t, "POST", path, `{}`, func(r *http.Request) { r.Header.Set("Authorization", value) })
			if code != 400 || f.audit.last().Outcome != "credential_header" {
				t.Fatalf("%s with a caller value: %d %+v", path, code, f.audit.last())
			}
		}
	}
	f.acceptsV = adapterKeyV2
	if code, _, _ := f.do(t, "POST", "/v1/chat/completions", `{}`, nil); code != 401 || tokens.invalidated != 1 || f.keys.invalidated != 0 {
		t.Fatalf("vendor refusal: %d token invalidated=%d, key invalidated=%d", code, tokens.invalidated, f.keys.invalidated)
	}
}

func TestCursorExchangeFailureFailsClosed(t *testing.T) {
	for _, tc := range []struct {
		err     error
		outcome string
		code    string
	}{
		{httpcatalog.ErrCursorExchange, "cursor_exchange_failed", "cursor_exchange_failed"},
		{httpcatalog.ErrKeyDeleted, "key_deleted", "key_deleted"},
	} {
		f := newCursorExchangeFixture(t, &mintedTokens{err: tc.err})
		for _, path := range []string{httpcatalog.CursorExchangePath, "/v1/chat/completions"} {
			r, _ := http.NewRequest("POST", f.url(path), nil)
			r.Header.Set("Authorization", "Bearer __vault_LLM_KEY__")
			resp, err := f.client.Do(r)
			if err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()
			if resp.StatusCode != 503 || resp.Header.Get(RefusalHeader) != tc.code || f.audit.last().Outcome != tc.outcome || f.calls.Load() != 0 {
				t.Fatalf("%v %s: %d %q row %q, vendor calls %d", tc.err, path, resp.StatusCode, resp.Header.Get(RefusalHeader), f.audit.last().Outcome, f.calls.Load())
			}
		}
	}
	f := newCursorExchangeFixture(t, nil)
	r, _ := http.NewRequest("POST", f.url(httpcatalog.CursorExchangePath), nil)
	resp, err := f.client.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != 503 || resp.Header.Get(RefusalHeader) != "broker_misconfigured" || f.calls.Load() != 0 {
		t.Fatalf("no minter: %d %q", resp.StatusCode, resp.Header.Get(RefusalHeader))
	}
}

// Cursor's RPCs are HTTP/2; the placeholder bearer is replaced with the exchanged token there too.
func TestCursorExchangeTokenReplacesThePlaceholderOverHTTP2(t *testing.T) {
	f := newGRPCFixture(t, func(o *Options) {
		catalog, err := httpcatalog.Parse([]byte(`{"entries":[
		  {"name":"cursor","host":"rpc.example.com","http2":true,"pathPrefixes":["/example.v1.Reads/","/auth/exchange_user_api_key"],"methods":["POST"],
		   "header":"Authorization","scheme":"Bearer","placeholder":"__vault_RPC_KEY__","forwardHeaders":["X-Example-Param"],
		   "key":{"mount":"gatehouse","path":"vendors/cursor","field":"key"},"cursorKeyExchange":true,"pools":["pool-agent"]}]}`))
		if err != nil {
			t.Fatal(err)
		}
		o.HeaderAdapter.Catalog = catalog
		o.HeaderAdapter.Keys = &adapterKeys{err: httpcatalog.ErrKeyDeleted}
		o.HeaderAdapter.ClientTokens = &mintedTokens{value: grpcKey}
	})
	out, _, err := f.unary(t, f.client(t, "rpc.example.com"), "/example.v1.Reads/Get", "row 7")
	if err != nil || out != "got row 7" {
		t.Fatalf("call: %q %v", out, err)
	}
	f.vendor.mu.Lock()
	defer f.vendor.mu.Unlock()
	if len(f.vendor.auth) != 1 || f.vendor.auth[0] != "Bearer "+grpcKey {
		t.Fatalf("vendor saw %d calls, token injected %v", len(f.vendor.auth), len(f.vendor.auth) == 1 && f.vendor.auth[0] == "Bearer "+grpcKey)
	}
}
