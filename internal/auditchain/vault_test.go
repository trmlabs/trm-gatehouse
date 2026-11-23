package auditchain

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	vaultapi "github.com/hashicorp/vault/api"
)

// fakeVault serves KV v2 and Transit ed25519 with synthetic keys.
type fakeVault struct {
	hmac    map[int][]byte
	private ed25519.PrivateKey
	public  ed25519.PublicKey
	signs   int
}

func newFakeVault(t *testing.T) (*fakeVault, *vaultapi.Client) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeVault{hmac: map[int][]byte{1: bytes.Repeat([]byte{0x11}, 32), 2: bytes.Repeat([]byte{0x22}, 32)}, private: private, public: public}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		write := func(data map[string]any) { _ = json.NewEncoder(w).Encode(map[string]any{"data": data}) }
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/secret/data/gatehouse/example-audit-hmac":
			version := len(f.hmac)
			if v := r.URL.Query().Get("version"); v != "" {
				version = int(v[0] - '0')
			}
			key, ok := f.hmac[version]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			write(map[string]any{"data": map[string]any{"key": base64.StdEncoding.EncodeToString(key)}, "metadata": map[string]any{"version": version}})
		case r.Method == http.MethodPut && r.URL.Path == "/v1/transit/sign/example-audit-signing":
			var body struct{ Input string }
			_ = json.NewDecoder(r.Body).Decode(&body)
			input, _ := base64.StdEncoding.DecodeString(body.Input)
			f.signs++
			write(map[string]any{"signature": "vault:v1:" + base64.StdEncoding.EncodeToString(ed25519.Sign(f.private, input))})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/transit/keys/example-audit-signing":
			write(map[string]any{"type": "ed25519", "keys": map[string]any{"1": map[string]any{"public_key": base64.StdEncoding.EncodeToString(f.public)}}})
		default:
			_, _ = io.Copy(io.Discard, r.Body)
			w.WriteHeader(http.StatusForbidden)
		}
	}))
	t.Cleanup(srv.Close)
	config := vaultapi.DefaultConfig()
	config.Address = srv.URL
	client, err := vaultapi.NewClient(config)
	if err != nil {
		t.Fatal(err)
	}
	client.SetToken("synthetic-test-token")
	return f, client
}

// The production adapters drive a chain that the verifier checks with historical key reads and the public key.
func TestVaultBackedChainVerifies(t *testing.T) {
	fake, client := newFakeVault(t)
	keys := KVKeys{Vault: client.Logical(), Mount: "secret", Path: "gatehouse/example-audit-hmac", Field: "key"}
	signer := TransitSigner{Vault: client.Logical(), Mount: "transit", Key: "example-audit-signing"}
	key, err := keys.Current(context.Background())
	if err != nil || key.Version != 2 {
		t.Fatalf("current key: %v %v", key, err)
	}
	var out bytes.Buffer
	chain, err := New(context.Background(), Options{Out: &out, Replica: "broker-0", Keys: keys, Signer: signer, Boots: newMemBoots()})
	if err != nil {
		t.Fatal(err)
	}
	if err := chain.Record(Event{Event: EventDenied, Outcome: "authentication"}); err != nil {
		t.Fatal(err)
	}
	if err := chain.Checkpoint(context.Background()); err != nil || fake.signs != 1 {
		t.Fatalf("checkpoint: %v signs=%d", err, fake.signs)
	}
	public, err := signer.PublicKeys(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	v := Verifier{HMACKey: func(version int) ([]byte, error) { return keys.Version(context.Background(), version) }, PublicKeys: public, MaxUnsigned: time.Minute}
	report, err := v.Verify(strings.NewReader(out.String()))
	if err != nil || len(report.Findings) != 0 || report.Rows != 3 {
		t.Fatalf("report %+v %v", report, err)
	}
	if strings.Contains(out.String(), base64.StdEncoding.EncodeToString(fake.hmac[2])) {
		t.Fatal("HMAC key in output")
	}
}

func TestVaultAdaptersFailWithoutDisclosure(t *testing.T) {
	_, client := newFakeVault(t)
	for _, k := range []KVKeys{
		{Vault: client.Logical(), Mount: "secret", Path: "missing", Field: "key"},
		{Vault: client.Logical(), Mount: "secret", Path: "gatehouse/example-audit-hmac", Field: "absent"},
		{Vault: client.Logical(), Mount: "secret", Path: "../escape", Field: "key"},
		{Mount: "secret", Path: "gatehouse/example-audit-hmac", Field: "key"},
	} {
		if _, err := k.Current(context.Background()); err == nil || strings.Contains(err.Error(), "synthetic") || strings.Contains(err.Error(), "ERERER") {
			t.Fatalf("unexpected result for %+v: %v", k.Path, err)
		}
	}
	keys := KVKeys{Vault: client.Logical(), Mount: "secret", Path: "gatehouse/example-audit-hmac", Field: "key"}
	if _, err := keys.Version(context.Background(), 9); err == nil {
		t.Fatal("missing version returned a key")
	}
	if _, err := (TransitSigner{Vault: client.Logical(), Mount: "transit", Key: "other"}).Sign(context.Background(), []byte("x")); err == nil {
		t.Fatal("denied signing succeeded")
	}
	if _, err := (TransitSigner{Vault: client.Logical(), Mount: "transit", Key: "other"}).PublicKeys(context.Background()); !errors.Is(err, ErrUnusable) || !strings.Contains(err.Error(), "403") {
		t.Fatalf("denied public key read: %v, want a final error naming the status", err)
	}
}

// Refusals and malformed keys are final; an outage stays retryable. Neither carries Vault's response text.
func TestVaultAdapterErrorsSayWhetherARetryCanHelp(t *testing.T) {
	for name, tc := range map[string]struct {
		status int
		body   string
		final  bool
	}{
		"sealed":     {http.StatusServiceUnavailable, `{"errors":["synthetic sealed"]}`, false},
		"refused":    {http.StatusForbidden, `{"errors":["synthetic denied"]}`, true},
		"missing":    {http.StatusNotFound, ``, true},
		"incomplete": {http.StatusOK, `{"data":{"data":{},"metadata":{"version":1}}}`, true},
		"not base64": {http.StatusOK, `{"data":{"data":{"key":"%%%"},"metadata":{"version":1}}}`, true},
		"too short":  {http.StatusOK, `{"data":{"data":{"key":"c3ludGhldGlj"},"metadata":{"version":1}}}`, true},
	} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()
			config := vaultapi.DefaultConfig()
			config.Address = srv.URL
			config.MaxRetries = 0
			client, err := vaultapi.NewClient(config)
			if err != nil {
				t.Fatal(err)
			}
			client.SetToken("synthetic-test-token")
			_, err = KVKeys{Vault: client.Logical(), Mount: "secret", Path: "example-audit-hmac", Field: "key"}.Current(context.Background())
			if err == nil || errors.Is(err, ErrUnusable) != tc.final || strings.Contains(err.Error(), "synthetic") {
				t.Fatalf("err %v, want final=%v without Vault's text", err, tc.final)
			}
			if tc.status != http.StatusOK && tc.status != http.StatusNotFound && !strings.Contains(err.Error(), strconv.Itoa(tc.status)) {
				t.Fatalf("err %v does not name status %d", err, tc.status)
			}
		})
	}
}
