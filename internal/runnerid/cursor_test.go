package runnerid

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

type rsaIssuer struct{ keys map[string]*rsa.PrivateKey }

func (i *rsaIssuer) ServeHTTP(w http.ResponseWriter, _ *http.Request) {
	var keys []map[string]string
	for kid, k := range i.keys {
		keys = append(keys, map[string]string{"kty": "RSA", "kid": kid, "alg": "RS256", "use": "sig",
			"n": b64(k.N.Bytes()), "e": b64(big.NewInt(int64(k.E)).Bytes())})
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"keys": keys})
}

func signRS256(t *testing.T, key *rsa.PrivateKey, kid string, claims map[string]any) string {
	t.Helper()
	header, _ := json.Marshal(map[string]string{"alg": "RS256", "kid": kid, "typ": "JWT"})
	payload, _ := json.Marshal(claims)
	input := b64(header) + "." + b64(payload)
	digest := sha256.Sum256([]byte(input))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return input + "." + b64(sig)
}

// cursorClaimsFor is a token as Cursor documents it for a self-hosted run.
func cursorClaimsFor(now time.Time) map[string]any {
	return map[string]any{"iss": CursorIssuer, "sub": "user:42", "aud": "gatehouse-broker", "iat": now.Unix(),
		"nbf": now.Unix() - 5, "exp": now.Unix() + 300, "jti": "j1", "cloud_agent_id": "bc-1",
		"agent_runtime": "self_hosted", "owner_email": "alice@example.com", "owner_user_id": "42", "team_id": "7"}
}

func cursorSetup(t *testing.T) (*CursorVerifier, *rsa.PrivateKey, time.Time) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(&rsaIssuer{keys: map[string]*rsa.PrivateKey{"c1": key}})
	t.Cleanup(srv.Close)
	now := time.Now()
	v := &CursorVerifier{JWKSURL: srv.URL, Issuer: CursorIssuer, Audience: "gatehouse-broker", TeamIDs: []string{"7"},
		PersonDomains: []string{"example.com"}, Client: srv.Client(), Now: func() time.Time { return now }}
	return v, key, now
}

func TestCursorPersonRun(t *testing.T) {
	v, key, now := cursorSetup(t)
	s, err := v.Verify(context.Background(), signRS256(t, key, "c1", cursorClaimsFor(now)))
	if err != nil || s.Kind != KindPerson || s.Subject != "alice@example.com" || s.Owner != "user:42" || s.Run != "bc-1" || s.Team != "7" || len(s.TokenSHA256) != 64 {
		t.Fatalf("session %+v err %v", s, err)
	}
}

func TestCursorServiceAccountRunHasNoPerson(t *testing.T) {
	v, key, now := cursorSetup(t)
	c := cursorClaimsFor(now)
	c["sub"] = "service_account:9"
	s, err := v.Verify(context.Background(), signRS256(t, key, "c1", c))
	if err != nil || s.Kind != KindAgent || s.Subject != "service_account:9" || s.Owner != "service_account:9" {
		t.Fatalf("session %+v err %v", s, err)
	}
}

// An API run a service account started keeps its source and team, and another team's run is refused.
func TestCursorServiceAccountAPIRunIsBoundToTheTeam(t *testing.T) {
	v, key, now := cursorSetup(t)
	c := cursorClaimsFor(now)
	c["sub"], c["source"] = "service_account:sa-1", "api"
	s, err := v.Verify(context.Background(), signRS256(t, key, "c1", c))
	if err != nil || s.Kind != KindAgent || s.Subject != "service_account:sa-1" || s.Source != SourceAPI || s.Automation != "" || s.Team != "7" {
		t.Fatalf("session %+v err %v", s, err)
	}
	c["team_id"] = "8"
	if _, err := v.Verify(context.Background(), signRS256(t, key, "c1", c)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("another team's service account: %v", err)
	}
}

func TestCursorRunWithoutAMappablePerson(t *testing.T) {
	v, key, now := cursorSetup(t)
	cases := map[string]struct {
		change  func(map[string]any)
		unnamed string
	}{
		"no email":           {func(c map[string]any) { delete(c, "owner_email") }, UnnamedEmailMissing},
		"off-list domain":    {func(c map[string]any) { c["owner_email"] = "alice@other.com" }, UnnamedEmailDomain},
		"subdomain":          {func(c map[string]any) { c["owner_email"] = "alice@sub.example.com" }, UnnamedEmailDomain},
		"empty user":         {func(c map[string]any) { c["sub"] = "user:" }, UnnamedSubjectUnknown},
		"team-projected sub": {func(c map[string]any) { c["sub"] = "team_id:7" }, UnnamedSubjectUnknown},
		"no sub":             {func(c map[string]any) { delete(c, "sub") }, UnnamedSubjectMissing},
		"no domains":         {func(map[string]any) { v.PersonDomains = nil }, UnnamedEmailDomain},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			v.PersonDomains = []string{"example.com"}
			c := cursorClaimsFor(now)
			tc.change(c)
			s, err := v.Verify(context.Background(), signRS256(t, key, "c1", c))
			if err != nil || s.Kind != KindNone || s.Subject != "" || s.Unnamed != tc.unnamed {
				t.Fatalf("session %+v err %v", s, err)
			}
		})
	}
}

// A person's run says nothing is unnamed; a service account's run says why it names no one.
func TestCursorRunSaysWhyItNamesNoPerson(t *testing.T) {
	v, key, now := cursorSetup(t)
	if s, err := v.Verify(context.Background(), signRS256(t, key, "c1", cursorClaimsFor(now))); err != nil || s.Unnamed != "" || s.Unseen != "" {
		t.Fatalf("person run %+v err %v", s, err)
	}
	c := cursorClaimsFor(now)
	c["sub"] = "service_account:9"
	if s, err := v.Verify(context.Background(), signRS256(t, key, "c1", c)); err != nil || s.Unnamed != UnnamedServiceAccount {
		t.Fatalf("service account run %+v err %v", s, err)
	}
}

// A source the broker does not know is reported, never refused, and does not change who the run names.
func TestCursorRunFlagsAnUnseenSource(t *testing.T) {
	v, key, now := cursorSetup(t)
	for source, unseen := range map[string]string{"WEBSITE": "", "api": "", "SLACK": "", "AUTOMATIONS": "", "": "", "LINEAR": UnseenSource, "teams": UnseenSource} {
		c := cursorClaimsFor(now)
		if source != "" {
			c["source"] = source
		}
		s, err := v.Verify(context.Background(), signRS256(t, key, "c1", c))
		if err != nil || s.Unseen != unseen || s.Kind != KindPerson || s.Subject != "alice@example.com" {
			t.Fatalf("source %q: %+v err %v", source, s, err)
		}
	}
}

func TestCursorRefusals(t *testing.T) {
	v, key, now := cursorSetup(t)
	other, _ := rsa.GenerateKey(rand.Reader, 2048)
	cases := map[string]func(map[string]any){
		"another audience":      func(c map[string]any) { c["aud"] = "sts.amazonaws.com" },
		"audience list of two":  func(c map[string]any) { c["aud"] = []string{"gatehouse-broker", "x"} },
		"Cursor-hosted run":     func(c map[string]any) { c["agent_runtime"] = "managed" },
		"no runtime":            func(c map[string]any) { delete(c, "agent_runtime") },
		"another team":          func(c map[string]any) { c["team_id"] = "8" },
		"no team":               func(c map[string]any) { delete(c, "team_id") },
		"no run":                func(c map[string]any) { delete(c, "cloud_agent_id") },
		"another issuer":        func(c map[string]any) { c["iss"] = "https://api2.cursor.sh/cloud-agent/identity" },
		"expired":               func(c map[string]any) { c["exp"] = now.Unix() - 1 },
		"lifetime over an hour": func(c map[string]any) { c["exp"] = now.Unix() + 7200 },
		"issued in the future":  func(c map[string]any) { c["iat"] = now.Unix() + 600 },
		"subject with a quote":  func(c map[string]any) { c["sub"] = "service_account:9\"" },
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			c := cursorClaimsFor(now)
			change(c)
			if _, err := v.Verify(context.Background(), signRS256(t, key, "c1", c)); err == nil {
				t.Fatal("accepted")
			}
		})
	}
	if _, err := v.Verify(context.Background(), signRS256(t, other, "c1", cursorClaimsFor(now))); err == nil {
		t.Fatal("accepted another key's signature")
	}
	// An ES256 token (a Claude runner's shape) is not a Cursor token.
	_, _, claude, n := setup(t)
	if _, err := v.Verify(context.Background(), sign(t, claude, "k1", personClaims(*n))); err == nil {
		t.Fatal("accepted an ES256 token")
	}
	for _, unset := range []func(){func() { v.TeamIDs = nil }, func() { v.Audience = "" }} {
		unset()
		if _, err := v.Verify(context.Background(), signRS256(t, key, "c1", cursorClaimsFor(now))); err == nil {
			t.Fatal("accepted without a team or audience configured")
		}
	}
}

func TestCursorJWKSRefusesWeakRSAKeys(t *testing.T) {
	small, _ := rsa.GenerateKey(rand.Reader, 1024) // #nosec G403 -- the weak key under test
	if small == nil {
		t.Skip("FIPS 140-only mode cannot generate a 1024-bit RSA key")
	}
	srv := httptest.NewServer(&rsaIssuer{keys: map[string]*rsa.PrivateKey{"c1": small}})
	defer srv.Close()
	now := time.Now()
	v := &CursorVerifier{JWKSURL: srv.URL, Issuer: CursorIssuer, Audience: "gatehouse-broker", TeamIDs: []string{"7"},
		Client: srv.Client(), Now: func() time.Time { return now }}
	if _, err := v.Verify(context.Background(), signRS256(t, small, "c1", cursorClaimsFor(now))); err == nil {
		t.Fatal("accepted a 1024-bit key")
	}
}

// An Automation's run carries its source and id; a person's run carries
// neither, and the session says so.
func TestCursorRunCarriesSourceAndAutomation(t *testing.T) {
	v, key, now := cursorSetup(t)
	s, err := v.Verify(context.Background(), signRS256(t, key, "c1", cursorClaimsFor(now)))
	if err != nil || s.Source != "" || s.Automation != "" {
		t.Fatalf("person run %+v err %v", s, err)
	}
	for _, source := range []string{"AUTOMATIONS", "automations"} {
		c := cursorClaimsFor(now)
		c["source"], c["automation_id"] = source, "auto-123"
		s, err = v.Verify(context.Background(), signRS256(t, key, "c1", c))
		if err != nil || s.Source != SourceAutomations || s.Automation != "auto-123" || s.Kind != KindPerson {
			t.Fatalf("automation run (%s) %+v err %v", source, s, err)
		}
	}
	c := cursorClaimsFor(now)
	c["source"] = "SLACK"
	if s, err = v.Verify(context.Background(), signRS256(t, key, "c1", c)); err != nil || s.Source != "SLACK" || s.Automation != "" {
		t.Fatalf("slack run %+v err %v", s, err)
	}
}

// A source or automation id that is not a plain value refuses the token, like any other claim the broker keys on or logs.
func TestCursorRunRefusesAnUnsafeSourceOrAutomation(t *testing.T) {
	v, key, now := cursorSetup(t)
	for _, bad := range []map[string]any{{"source": "AUTO MATIONS"}, {"automation_id": "a\"b"}, {"automation_id": 1}} {
		c := cursorClaimsFor(now)
		for k, v := range bad {
			c[k] = v
		}
		if _, err := v.Verify(context.Background(), signRS256(t, key, "c1", c)); err == nil {
			t.Fatalf("%v accepted", bad)
		}
	}
}

const peopleOID = "22222222-2222-2222-2222-222222222222"

func TestCursorPeopleMapNamesTheMappedUser(t *testing.T) {
	v, key, now := cursorSetup(t)
	v.People = map[string]string{"42": peopleOID}
	s, err := v.Verify(context.Background(), signRS256(t, key, "c1", cursorClaimsFor(now)))
	if err != nil || s.Kind != KindPerson || s.Subject != peopleOID || s.Owner != "user:42" {
		t.Fatalf("session %+v err %v", s, err)
	}
}

func TestCursorPeopleMapIgnoresOwnerEmail(t *testing.T) {
	v, key, now := cursorSetup(t)
	v.People = map[string]string{"42": peopleOID}
	for name, email := range map[string]string{"other domain": "alice@other.com", "none": "", "someone else": "bob@example.com"} {
		t.Run(name, func(t *testing.T) {
			c := cursorClaimsFor(now)
			c["owner_email"] = email
			s, err := v.Verify(context.Background(), signRS256(t, key, "c1", c))
			if err != nil || s.Kind != KindPerson || s.Subject != peopleOID {
				t.Fatalf("session %+v err %v", s, err)
			}
		})
	}
	// With no domains the email path names no one, the map still does.
	v.PersonDomains = nil
	if s, err := v.Verify(context.Background(), signRS256(t, key, "c1", cursorClaimsFor(now))); err != nil || s.Subject != peopleOID {
		t.Fatalf("session %+v err %v", s, err)
	}
}

func TestCursorPeopleMapUnmappedUserNamesNoPerson(t *testing.T) {
	v, key, now := cursorSetup(t)
	v.People = map[string]string{"99": peopleOID}
	// The email is in a configured domain, yet the user is not in the map.
	s, err := v.Verify(context.Background(), signRS256(t, key, "c1", cursorClaimsFor(now)))
	if err != nil || s.Kind != KindNone || s.Subject != "" || s.Owner != "user:42" || s.Unnamed != UnnamedUserUnmapped {
		t.Fatalf("session %+v err %v", s, err)
	}
	// A service account is never a person, mapped or not.
	c := cursorClaimsFor(now)
	c["sub"] = "service_account:99"
	if s, err := v.Verify(context.Background(), signRS256(t, key, "c1", c)); err != nil || s.Kind != KindAgent {
		t.Fatalf("session %+v err %v", s, err)
	}
}
