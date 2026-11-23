package httpcatalog

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	vaultapi "github.com/hashicorp/vault/api"
)

const validEntry = `{"name":"serpapi","host":"serpapi.com","pathPrefixes":["/search","/account/"],"methods":["get"],
	"header":"x-api-key","placeholder":"__vault_SERPAPI_KEY__","key":{"mount":"gatehouse","path":"vendors/serpapi","field":"key"},"pools":["pool-a"]}`

func entryWith(change string) string {
	return `{"entries":[` + strings.Replace(validEntry, `"pools":["pool-a"]`, `"pools":["pool-a"]`+change, 1) + `]}`
}

func TestParseNormalizesAndRejects(t *testing.T) {
	c, err := Parse([]byte(`{"entries":[` + validEntry + `]}`))
	if err != nil {
		t.Fatal(err)
	}
	e := c.Entries()[0]
	if e.Port != 443 || e.Header != "X-Api-Key" || e.Methods[0] != "GET" || e.MaxRequestBytes != 1<<20 || e.MaxResponseBytes != 32<<20 {
		t.Fatalf("defaults: %+v", e)
	}
	for name, doc := range map[string]string{
		"wildcard host":      strings.Replace(entryWith(""), `"serpapi.com"`, `"*.serpapi.com"`, 1),
		"ip host":            strings.Replace(entryWith(""), `"serpapi.com"`, `"10.0.0.1"`, 1),
		"routing header":     strings.Replace(entryWith(""), `"x-api-key"`, `"X-Forwarded-Host"`, 1),
		"bad placeholder":    strings.Replace(entryWith(""), `__vault_SERPAPI_KEY__`, `SERPAPI`, 1),
		"traversal prefix":   strings.Replace(entryWith(""), `"/search"`, `"/a/../b"`, 1),
		"unsupported method": strings.Replace(entryWith(""), `["get"]`, `["CONNECT"]`, 1),
		"no pools":           strings.Replace(entryWith(""), `"pools":["pool-a"]`, `"pools":[]`, 1),
		"reserved forward":   entryWith(`,"forwardHeaders":["Cookie"]`),
		"unknown field":      entryWith(`,"insecure":true`),
		"oversized request":  entryWith(`,"maxRequestBytes":999999999`),
		"duplicate route":    `{"entries":[` + validEntry + `,` + strings.Replace(validEntry, `"serpapi"`, `"copy"`, 1) + `]}`,
		"trailing data":      `{"entries":[` + validEntry + `]} {}`,
		"empty":              `{"entries":[]}`,
		"key path traversal": strings.Replace(entryWith(""), `vendors/serpapi`, `vendors/../root`, 1),
		"basic user header":  entryWith(`,"basicUser":true`),
		"basic user scheme":  strings.Replace(entryWith(`,"basicUser":true,"scheme":"Basic"`), `"x-api-key"`, `"Authorization"`, 1),
	} {
		if _, err := Parse([]byte(doc)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestCredentialEncodesBasicUser(t *testing.T) {
	c, err := Parse([]byte(strings.Replace(entryWith(`,"basicUser":true`), `"x-api-key"`, `"authorization"`, 1)))
	if err != nil {
		t.Fatal(err)
	}
	e := c.Entries()[0]
	if got := e.Credential("__vault_SERPAPI_KEY__"); got != "Basic X192YXVsdF9TRVJQQVBJX0tFWV9fOg==" {
		t.Fatalf("basic: %q", got)
	}
	bearer := Entry{Scheme: "Bearer"}
	if bearer.Credential("k") != "Bearer k" || (&Entry{}).Credential("k") != "k" {
		t.Fatal("scheme credential changed")
	}
	pg := `{"entries":[{"name":"db","kind":"postgres","host":"db.example.com","pools":["pool-a"],"basicUser":true,` +
		`"postgres":{"database":"core","mount":"database","role":"readonly"}}]}`
	if _, err := Parse([]byte(pg)); err == nil || !strings.Contains(err.Error(), "postgres entries take only") {
		t.Fatalf("basicUser on a postgres entry: %v", err)
	}
	if _, err := Parse([]byte(strings.Replace(pg, `"basicUser":true,`, ``, 1))); err != nil {
		t.Fatalf("control postgres entry: %v", err)
	}
}

func TestCredentialEncodesBasicPair(t *testing.T) {
	authorization := func(doc string) string { return strings.Replace(doc, `"x-api-key"`, `"authorization"`, 1) }
	c, err := Parse([]byte(authorization(entryWith(`,"basicPair":true`))))
	if err != nil {
		t.Fatal(err)
	}
	e := c.Entries()[0]
	if got := e.Credential("pk-synthetic:sk-synthetic"); got != "Basic cGstc3ludGhldGljOnNrLXN5bnRoZXRpYw==" {
		t.Fatalf("pair: %q", got)
	}
	if got := e.CallerCredential(); got != "Basic X192YXVsdF9TRVJQQVBJX0tFWV9fOl9fdmF1bHRfU0VSUEFQSV9LRVlfXw==" {
		t.Fatalf("caller: %q", got)
	}
	user := Entry{BasicUser: true, Placeholder: "__vault_SERPAPI_KEY__"}
	if user.CallerCredential() != user.Credential(user.Placeholder) {
		t.Fatal("basicUser caller credential changed")
	}
	for name, doc := range map[string]string{
		"other header":     entryWith(`,"basicPair":true`),
		"with scheme":      authorization(entryWith(`,"basicPair":true,"scheme":"Bearer"`)),
		"with basicUser":   authorization(entryWith(`,"basicPair":true,"basicUser":true`)),
		"postgres entry":   `{"entries":[{"name":"db","kind":"postgres","host":"db.example.com","pools":["pool-a"],"basicPair":true,"postgres":{"database":"core","mount":"database","role":"readonly"}}]}`,
		"browser session":  `{"entries":[` + browserEntryJSON(`,"basicPair":true`) + `]}`,
		"gcp entry":        `{` + gcpPools + `,"entries":[` + strings.Replace(gcsEntry, `"kind":"gcp",`, `"kind":"gcp","basicPair":true,`, 1) + `]}`,
		"git entry":        `{"entries":[` + strings.Replace(gitEntry, `"kind":"git",`, `"kind":"git","basicPair":true,`, 1) + `]}`,
		"github-api entry": `{"entries":[` + strings.Replace(apiEntry, `"kind":"github-api",`, `"kind":"github-api","basicPair":true,`, 1) + `]}`,
	} {
		if _, err := Parse([]byte(doc)); err == nil {
			t.Errorf("%s: basicPair accepted", name)
		}
	}
	for _, doc := range []string{`{"entries":[` + gitEntry + `]}`, `{"entries":[` + apiEntry + `]}`} {
		if _, err := Parse([]byte(doc)); err != nil {
			t.Fatalf("control git entry: %v", err)
		}
	}
	for key, want := range map[string]bool{"pk:sk": true, "pk:sk:x": true, "pk": false, ":sk": false, "pk:": false, "": false} {
		halves := strings.SplitN(key, ":", 2)
		if user, password, ok := SplitPair(key); ok != want || (ok && (user != halves[0] || password != halves[1])) {
			t.Errorf("SplitPair(%q) = %q, %q, %v", key, user, password, ok)
		}
	}
}

func TestCallerPairUserReadsOnlyTheUserBesideThePlaceholder(t *testing.T) {
	e := Entry{BasicPair: true, Placeholder: "__vault_SERPAPI_KEY__"}
	encode := func(s string) string { return "Basic " + base64.StdEncoding.EncodeToString([]byte(s)) }
	if user, ok := e.CallerPairUser(encode("pk-lf-synthetic:__vault_SERPAPI_KEY__")); !ok || user != "pk-lf-synthetic" {
		t.Fatalf("public key with the placeholder: %q %v", user, ok)
	}
	for name, value := range map[string]string{
		"own secret":        encode("pk-lf-synthetic:sk-lf-synthetic"),
		"other placeholder": encode("pk-lf-synthetic:__vault_OTHER__"),
		"placeholder tail":  encode("pk-lf-synthetic:x__vault_SERPAPI_KEY__"),
		"no user":           encode(":__vault_SERPAPI_KEY__"),
		"user with colon":   encode("pk:lf:__vault_SERPAPI_KEY__"),
		"unpadded":          strings.TrimRight(encode("pk-lf-synthetic:__vault_SERPAPI_KEY__"), "="),
		"not base64":        "Basic pk-lf-synthetic:__vault_SERPAPI_KEY__",
		"other scheme":      "Bearer " + base64.StdEncoding.EncodeToString([]byte("pk-lf-synthetic:__vault_SERPAPI_KEY__")),
		"lower-case basic":  "basic " + base64.StdEncoding.EncodeToString([]byte("pk-lf-synthetic:__vault_SERPAPI_KEY__")),
	} {
		if user, ok := e.CallerPairUser(value); ok {
			t.Errorf("%s: read user %q", name, user)
		}
	}
	notPair := Entry{BasicUser: true, Placeholder: "__vault_SERPAPI_KEY__"}
	if _, ok := notPair.CallerPairUser(encode("pk-lf-synthetic:__vault_SERPAPI_KEY__")); ok {
		t.Fatal("a basicUser entry read a pair user")
	}
}

func TestPairUserHeaderNeedsABasicPairEntry(t *testing.T) {
	authorization := func(doc string) string { return strings.Replace(doc, `"x-api-key"`, `"authorization"`, 1) }
	c, err := Parse([]byte(authorization(entryWith(`,"basicPair":true,"pairUserHeader":"x-langfuse-public-key"`))))
	if err != nil {
		t.Fatal(err)
	}
	if got := c.Entries()[0].PairUserHeader; got != "X-Langfuse-Public-Key" {
		t.Fatalf("header not canonical: %q", got)
	}
	for name, doc := range map[string]string{
		"without basicPair": authorization(entryWith(`,"pairUserHeader":"X-Langfuse-Public-Key"`)),
		"basicUser":         authorization(entryWith(`,"basicUser":true,"pairUserHeader":"X-Langfuse-Public-Key"`)),
		"reserved":          authorization(entryWith(`,"basicPair":true,"pairUserHeader":"Cookie"`)),
		"the key header":    authorization(entryWith(`,"basicPair":true,"pairUserHeader":"Authorization"`)),
		"forwarded too":     authorization(entryWith(`,"basicPair":true,"pairUserHeader":"X-Langfuse-Public-Key","forwardHeaders":["x-langfuse-public-key"]`)),
		"forwarded anyway":  authorization(entryWith(`,"basicPair":true,"pairUserHeader":"user-agent"`)),
		"not a token":       authorization(entryWith(`,"basicPair":true,"pairUserHeader":"X Langfuse"`)),
		"postgres entry":    `{"entries":[{"name":"db","kind":"postgres","host":"db.example.com","pools":["pool-a"],"pairUserHeader":"X-User","postgres":{"database":"core","mount":"database","role":"readonly"}}]}`,
		"browser session":   `{"entries":[` + browserEntryJSON(`,"pairUserHeader":"X-User"`) + `]}`,
		"gcp entry":         `{` + gcpPools + `,"entries":[` + strings.Replace(gcsEntry, `"kind":"gcp",`, `"kind":"gcp","pairUserHeader":"X-User",`, 1) + `]}`,
		"git entry":         `{"entries":[` + strings.Replace(gitEntry, `"kind":"git",`, `"kind":"git","pairUserHeader":"X-User",`, 1) + `]}`,
		"github-api entry":  `{"entries":[` + strings.Replace(apiEntry, `"kind":"github-api",`, `"kind":"github-api","pairUserHeader":"X-User",`, 1) + `]}`,
		"memgraph entry":    `{"entries":[` + strings.Replace(graphEntry, `"kind":"memgraph",`, `"kind":"memgraph","pairUserHeader":"X-User",`, 1) + `]}`,
		"certificate only": `{"entries":[{"name":"reads","host":"rpc.example.com","pathPrefixes":["/v1/"],"methods":["GET"],` +
			`"clientCertificate":{"mount":"gatehouse","path":"vendors/example-mtls"},"pairUserHeader":"X-User","pools":["pool-a"]}]}`,
	} {
		if _, err := Parse([]byte(doc)); err == nil {
			t.Errorf("%s: pairUserHeader accepted", name)
		}
	}
}

func TestMatchUsesSegmentsAndLongestPrefix(t *testing.T) {
	other := strings.NewReplacer(`"serpapi"`, `"serpapi-search-v2"`, `["/search","/account/"]`, `["/search/v2"]`, `["get"]`, `["post"]`).Replace(validEntry)
	c, err := Parse([]byte(`{"entries":[` + validEntry + `,` + other + `]}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		host, method, path, pool, want string
		err                            error
	}{
		{"serpapi.com", "GET", "/search", "pool-a", "serpapi", nil},
		{"SERPAPI.com", "GET", "/search/json", "pool-a", "serpapi", nil},
		{"serpapi.com", "POST", "/search/v2/run", "pool-a", "serpapi-search-v2", nil},
		{"serpapi.com", "GET", "/account/me", "pool-a", "serpapi", nil},
		{"serpapi.com", "GET", "/searchable", "pool-a", "", ErrUnlisted},
		{"serpapi.com", "GET", "/account", "pool-a", "", ErrUnlisted},
		{"api.serpapi.com", "GET", "/search", "pool-a", "", ErrUnlisted},
		{"serpapi.com", "DELETE", "/search", "pool-a", "serpapi", ErrMethod},
		{"serpapi.com", "GET", "/search", "pool-b", "serpapi", ErrPool},
	} {
		e, err := c.Match(tc.host, 443, tc.method, tc.path, tc.pool)
		got := ""
		if e != nil {
			got = e.Name
		}
		if !errors.Is(err, tc.err) || got != tc.want {
			t.Errorf("%s %s %s: got %q %v", tc.method, tc.host, tc.path, got, err)
		}
	}
	if !c.HasHost("serpapi.com", 443) || c.HasHost("serpapi.com", 8443) || c.HasHost("example.com", 443) {
		t.Fatal("HasHost wrong")
	}
	if !c.HasHostForPool("SerpAPI.com", 443, "pool-a") || c.HasHostForPool("serpapi.com", 443, "pool-b") ||
		c.HasHostForPool("serpapi.com", 443, "") || c.HasHostForPool("example.com", 443, "pool-a") {
		t.Fatal("HasHostForPool wrong")
	}
}

type fakeVault struct {
	mu      sync.Mutex
	value   string
	version int
	err     error
	reads   atomic.Int32
}

func (v *fakeVault) ReadWithDataWithContext(context.Context, string, map[string][]string) (*vaultapi.Secret, error) {
	v.reads.Add(1)
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.err != nil {
		return nil, fmt.Errorf("vault said: %s", v.value) // must never surface
	}
	return &vaultapi.Secret{Data: map[string]interface{}{"data": map[string]interface{}{"key": v.value}, "metadata": map[string]interface{}{"version": float64(v.version)}}}, nil
}

func (v *fakeVault) set(value string, version int, err error) {
	v.mu.Lock()
	v.value, v.version, v.err = value, version, err
	v.mu.Unlock()
}

func TestKeysCacheRotateAndFailClosed(t *testing.T) {
	ref := KeyRef{Mount: "gatehouse", Path: "vendors/serpapi", Field: "key"}
	vault := &fakeVault{value: "synthetic-key-one", version: 1}
	now := time.Date(2026, 10, 2, 9, 0, 0, 0, time.UTC)
	keys := &Keys{Vault: vault, TTL: time.Minute, MaxStale: 5 * time.Minute, Now: func() time.Time { return now }}
	get := func() (Secret, error) { return keys.Get(context.Background(), ref) }

	var wg sync.WaitGroup
	for range 20 {
		wg.Add(1)
		go func() { defer wg.Done(); _, _ = get() }()
	}
	wg.Wait()
	if vault.reads.Load() != 1 {
		t.Fatalf("concurrent misses read Vault %d times", vault.reads.Load())
	}
	vault.set("synthetic-key-two", 2, nil)
	if s, _ := get(); s.Value() != "synthetic-key-one" {
		t.Fatal("cache bypassed inside TTL")
	}
	now = now.Add(61 * time.Second)
	if s, _ := get(); s.Value() != "synthetic-key-two" || s.Version != 2 {
		t.Fatalf("rotation not picked up after TTL: v%d", s.Version)
	}
	vault.set("synthetic-key-three", 3, nil)
	keys.Invalidate(ref)
	if s, _ := get(); s.Version != 3 {
		t.Fatal("invalidate did not force a read")
	}
	now = now.Add(invalidateInterval)
	vault.set("synthetic-key-three", 3, errors.New("sealed"))
	now = now.Add(2 * time.Minute)
	if s, err := get(); err != nil || s.Version != 3 {
		t.Fatalf("stale key not served within MaxStale: %v", err)
	}
	now = now.Add(10 * time.Minute)
	if _, err := get(); !errors.Is(err, ErrKeyUnavailable) || strings.Contains(err.Error(), "synthetic") {
		t.Fatalf("expired key served or leaked: %v", err)
	}
	for _, bad := range []string{"", "has space", "line\nbreak", strings.Repeat("k", 8193)} {
		vault.set(bad, 4, nil)
		now = now.Add(invalidateInterval)
		keys.Invalidate(ref)
		if _, err := get(); err == nil {
			t.Fatalf("unsafe key value accepted: %q", bad[:min(len(bad), 10)])
		}
	}
}

func TestSecretNeverPrints(t *testing.T) {
	vault := &fakeVault{value: "synthetic-key-print", version: 7}
	s, err := (&Keys{Vault: vault}).Get(context.Background(), KeyRef{Mount: "m", Path: "p", Field: "key"})
	if err != nil {
		t.Fatal(err)
	}
	for _, out := range []string{fmt.Sprint(s), fmt.Sprintf("%v %+v %#v %s %q", s, s, s, s, s)} {
		if strings.Contains(out, "synthetic") || !strings.Contains(out, "http-key(v7)") {
			t.Fatalf("secret rendering %q", out)
		}
	}
}

func TestInvalidateIsRateLimitedPerKey(t *testing.T) {
	ref := KeyRef{Mount: "gatehouse", Path: "vendors/a", Field: "key"}
	other := KeyRef{Mount: "gatehouse", Path: "vendors/b", Field: "key"}
	vault := &fakeVault{value: "synthetic-key-limit", version: 1}
	now := time.Date(2026, 10, 2, 9, 0, 0, 0, time.UTC)
	keys := &Keys{Vault: vault, Now: func() time.Time { return now }}
	if _, err := keys.Get(context.Background(), ref); err != nil {
		t.Fatal(err)
	}
	for range 100 { // a burst of rejected calls
		keys.Invalidate(ref)
		if _, err := keys.Get(context.Background(), ref); err != nil {
			t.Fatal(err)
		}
		now = now.Add(100 * time.Millisecond)
	}
	if got := vault.reads.Load(); got != 2 {
		t.Fatalf("100 rejections inside 10s caused %d Vault reads, want 2", got)
	}
	keys.Invalidate(other) // limits are per key
	if _, err := keys.Get(context.Background(), other); err != nil || vault.reads.Load() != 3 {
		t.Fatalf("another key was throttled: reads=%d", vault.reads.Load())
	}
	now = now.Add(invalidateInterval)
	keys.Invalidate(ref)
	if _, err := keys.Get(context.Background(), ref); err != nil || vault.reads.Load() != 4 {
		t.Fatalf("refetch not allowed after the interval: reads=%d", vault.reads.Load())
	}
}

func TestTTLIsCappedAtOneMinute(t *testing.T) {
	ref := KeyRef{Mount: "gatehouse", Path: "vendors/a", Field: "key"}
	vault := &fakeVault{value: "synthetic-key-ttl", version: 1}
	now := time.Date(2026, 10, 2, 9, 0, 0, 0, time.UTC)
	keys := &Keys{Vault: vault, TTL: time.Hour, Now: func() time.Time { return now }}
	_, _ = keys.Get(context.Background(), ref)
	now = now.Add(61 * time.Second)
	_, _ = keys.Get(context.Background(), ref)
	if vault.reads.Load() != 2 {
		t.Fatal("a TTL above one minute was honored")
	}
}

func TestBasicUserRefusedOnBrowserAndGoogleEntries(t *testing.T) {
	browser := `{"entries":[` + browserEntryJSON(`,"basicUser":true`) + `]}`
	if _, err := Parse([]byte(browser)); err == nil {
		t.Fatal("basicUser on a browser-session entry was accepted")
	}
	gcp := `{` + gcpPools + `,"entries":[` + strings.Replace(gcsEntry, `"kind":"gcp",`, `"kind":"gcp","basicUser":true,`, 1) + `]}`
	if _, err := Parse([]byte(gcp)); err == nil {
		t.Fatal("basicUser on a gcp entry was accepted")
	}
	if _, err := Parse([]byte(`{` + gcpPools + `,"entries":[` + gcsEntry + `]}`)); err != nil {
		t.Fatalf("control gcp entry: %v", err)
	}
}

func TestExpiresMustBeAnRFC3339TimeOnHeaderEntries(t *testing.T) {
	for _, bad := range []string{"tomorrow", "2026-12-31", "2026-13-01T00:00:00Z", "0001-01-01T00:00:00Z", "12/31/2026"} {
		if _, err := Parse([]byte(entryWith(`,"expires":"` + bad + `"`))); err == nil {
			t.Errorf("expires %q accepted", bad)
		}
		if _, dropped, err := ParseTolerant([]byte(entryWith(`,"expires":"` + bad + `"`))); err != nil || len(dropped) != 1 || dropped[0].Kind != "entry" {
			t.Errorf("tolerant load of expires %q: dropped %+v, err %v", bad, dropped, err)
		}
	}
	for _, ok := range []string{"2026-12-31T00:00:00Z", "2026-12-31T05:30:00+05:30"} {
		if _, err := Parse([]byte(entryWith(`,"expires":"` + ok + `"`))); err != nil {
			t.Errorf("expires %q: %v", ok, err)
		}
	}
	if _, err := Parse([]byte(`{"entries":[{"name":"db","host":"db.example.com","kind":"postgres","pools":["pool-a"],"expires":"2026-12-31T00:00:00Z"}]}`)); err == nil {
		t.Error("expires accepted on a database entry")
	}
}

func TestMatchRefusesAnEntryAtOrPastItsExpiry(t *testing.T) {
	c, err := Parse([]byte(entryWith(`,"expires":"2026-12-31T00:00:00Z"`)))
	if err != nil {
		t.Fatal(err)
	}
	var at time.Time
	entryClock = func() time.Time { return at }
	t.Cleanup(func() { entryClock = time.Now })
	for _, tc := range []struct {
		now  string
		want error
	}{
		{"2026-12-30T23:59:59Z", nil},
		{"2026-12-31T00:00:00Z", ErrExpired},
		{"2027-06-01T00:00:00Z", ErrExpired},
	} {
		at, _ = time.Parse(time.RFC3339, tc.now)
		e, err := c.Match("serpapi.com", 443, "GET", "/search", "pool-a")
		if !errors.Is(err, tc.want) || e == nil {
			t.Errorf("%s: %v", tc.now, err)
		}
		_, wrongMethod := c.Match("serpapi.com", 443, "DELETE", "/search", "pool-a")
		if (tc.want != nil) != errors.Is(wrongMethod, ErrExpired) {
			t.Errorf("%s: wrong method gave %v", tc.now, wrongMethod)
		}
		if _, other := c.Match("serpapi.com", 443, "GET", "/search", "pool-b"); !errors.Is(other, ErrPool) {
			t.Errorf("%s: a pool without the grant gave %v", tc.now, other)
		}
	}
}

func TestMatchNeverExpiresAnEntryWithoutExpires(t *testing.T) {
	c, err := Parse([]byte(`{"entries":[` + validEntry + `]}`))
	if err != nil {
		t.Fatal(err)
	}
	entryClock = func() time.Time { return time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC) }
	t.Cleanup(func() { entryClock = time.Now })
	if _, err := c.Match("serpapi.com", 443, "GET", "/search", "pool-a"); err != nil {
		t.Fatal(err)
	}
}
