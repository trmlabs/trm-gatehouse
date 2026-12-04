package httpcatalog

import (
	"errors"
	"strings"
	"testing"
)

const publicEntry = `{"name":"jwks","host":"auth.example.com","pathPrefixes":["/.well-known/"],"methods":["get","head"],"public":true,"pools":["pool-a"]}`

func TestPublicEntryTakesNoCredential(t *testing.T) {
	c, err := Parse([]byte(`{"entries":[` + publicEntry + `]}`))
	if err != nil {
		t.Fatal(err)
	}
	e := c.Entries()[0]
	if e.HeaderCredential() || e.Methods[0] != "GET" || e.Methods[1] != "HEAD" {
		t.Fatalf("normalized: %+v", e)
	}
	for _, tc := range []struct {
		host, method, path string
		want               error
	}{
		{"auth.example.com", "GET", "/.well-known/jwks.json", nil},
		{"auth.example.com", "HEAD", "/.well-known/openid-configuration", nil},
		{"auth.example.com", "GET", "/oauth/token", ErrUnlisted},
		{"auth.example.com", "POST", "/.well-known/jwks.json", ErrMethod},
		{"other.example.com", "GET", "/.well-known/jwks.json", ErrUnlisted},
	} {
		if _, err := c.Match(tc.host, 443, tc.method, tc.path, "pool-a"); !errors.Is(err, tc.want) {
			t.Errorf("%s %s%s: got %v, want %v", tc.method, tc.host, tc.path, err, tc.want)
		}
	}
}

func TestPublicEntryRejectsWritesAndCredentials(t *testing.T) {
	for name, change := range map[string][2]string{
		"post":              {`"methods":["get","head"]`, `"methods":["get","post"]`},
		"header":            {`"public":true`, `"public":true,"header":"Authorization"`},
		"placeholder":       {`"public":true`, `"public":true,"placeholder":"__vault_X__"`},
		"key":               {`"public":true`, `"public":true,"key":{"mount":"gatehouse","path":"vendors/x","field":"key"}`},
		"certificate":       {`"public":true`, `"public":true,"clientCertificate":{"mount":"gatehouse","path":"vendors/x"}`},
		"no prefix":         {`"pathPrefixes":["/.well-known/"]`, `"pathPrefixes":[]`},
		"no pool":           {`"pools":["pool-a"]`, `"pools":[]`},
		"transcript":        {`"public":true`, `"public":true,"transcript":true`},
		"forwards a header": {`"public":true`, `"public":true,"forwardHeaders":["Private-Token"]`},
		"git kind":          {`"public":true`, `"public":true,"kind":"git"`},
	} {
		doc := `{"entries":[` + strings.Replace(publicEntry, change[0], change[1], 1) + `]}`
		if _, err := Parse([]byte(doc)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestKeyedEntryStillNeedsAKey(t *testing.T) {
	doc := `{"entries":[` + strings.Replace(publicEntry, `"public":true`, `"public":false`, 1) + `]}`
	if _, err := Parse([]byte(doc)); err == nil {
		t.Fatal("an entry with no credential and no public flag was accepted")
	}
}

func TestPublicEntryMayScreenResponses(t *testing.T) {
	doc := `{"entries":[` + strings.Replace(publicEntry, `"public":true`, `"public":true,"screenResponses":true`, 1) + `]}`
	if _, err := Parse([]byte(doc)); err != nil {
		t.Fatal(err)
	}
}
