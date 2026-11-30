package httpcatalog

import (
	"strings"
	"testing"
)

const serviceAccountBlock = `{"id":"ciao","name":"ciao","owner":"platform-team","entries":["tracker"],"cursorServiceAccount":"sa-1"}`

// A block is found by its cursorServiceAccount on an automation pool, never by a run token naming its id.
func TestCursorServiceAccountBlockIsIndexed(t *testing.T) {
	c, err := Parse([]byte(claudeAutomationCatalog("", []string{RequesterCursorOIDC}, serviceAccountBlock+","+cursorBlock)))
	if err != nil {
		t.Fatal(err)
	}
	p, _ := c.Pool("automations")
	a, ok := p.CursorServiceAccountAutomation("sa-1")
	if !ok || a.ID != "ciao" || a.RunTokenNames() || a.HasOwnIdentity() {
		t.Fatalf("by service account: %+v %v", a, ok)
	}
	for _, id := range []string{"sa-2", "service_account:sa-1", "ciao", "auto-1", ""} {
		if _, ok := p.CursorServiceAccountAutomation(id); ok {
			t.Errorf("%q found a block", id)
		}
	}
	if a, ok := p.Automation("auto-1"); !ok || !a.RunTokenNames() {
		t.Fatalf("Cursor block: %+v %v", a, ok)
	}
}

// One account belongs to one block, and a block proves one identity.
func TestCursorServiceAccountRefusals(t *testing.T) {
	other := `{"id":"ciao-2","name":"other","owner":"platform-team","entries":["tracker"],"cursorServiceAccount":"sa-1"}`
	if _, err := Parse([]byte(claudeAutomationCatalog("", []string{RequesterCursorOIDC}, serviceAccountBlock+","+other))); err == nil ||
		!strings.Contains(err.Error(), `automations "ciao" and "ciao-2" name the same cursorServiceAccount`) {
		t.Errorf("one account in two blocks: %v", err)
	}
	for name, block := range map[string]string{
		"with the prefix":       `"cursorServiceAccount":"service_account:sa-1"`,
		"space":                 `"cursorServiceAccount":"sa 1"`,
		"too long":              `"cursorServiceAccount":"` + strings.Repeat("a", 129) + `"`,
		"with subagents":        `"cursorServiceAccount":"sa-1","subagents":2`,
		"with a claude owner":   `"cursorServiceAccount":"sa-1","claudeOwner":"alice@example.com"`,
		"with a token hash":     `"cursorServiceAccount":"sa-1","tokenSHA256":["` + strings.Repeat("a", 64) + `"],"expires":"2000-01-01T00:00:00Z"`,
		"with gumloop":          `"cursorServiceAccount":"sa-1","gumloop":{"orgID":"org1"}`,
		"with a google account": `"cursorServiceAccount":"sa-1","googleServiceAccount":{"email":"robot-one@example-project.iam.gserviceaccount.com","uniqueID":"1234567890"}`,
		"with a signed token":   `"cursorServiceAccount":"sa-1","signedToken":{"harness":"ci","subject":"repo:x"}`,
	} {
		if _, err := ParseAutomationBlock([]byte(`- {"id":"ciao","name":"x","owner":"platform-team","entries":["tracker"],` + block + `}`)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := ParseAutomationBlock([]byte(`- ` + serviceAccountBlock)); err != nil {
		t.Fatalf("valid block refused: %v", err)
	}
}

// A tolerant load drops both blocks claiming one account and keeps the rest.
func TestTolerantDropsDuplicateCursorServiceAccount(t *testing.T) {
	doc := claudeAutomationCatalog("", []string{RequesterCursorOIDC}, serviceAccountBlock+
		`,{"id":"ciao-2","name":"other","owner":"platform-team","entries":["tracker"],"cursorServiceAccount":"sa-1"},`+
		`{"id":"ciao-3","name":"third","owner":"platform-team","entries":["tracker"],"cursorServiceAccount":"sa-3"}`)
	c, dropped, err := ParseTolerant([]byte(doc))
	if err != nil || len(dropped) != 2 {
		t.Fatalf("tolerant: %v %+v", err, dropped)
	}
	p, _ := c.Pool("automations")
	if _, ok := p.CursorServiceAccountAutomation("sa-1"); ok {
		t.Fatal("a contested account is still served")
	}
	if a, ok := p.CursorServiceAccountAutomation("sa-3"); !ok || a.ID != "ciao-3" {
		t.Fatalf("kept block: %+v %v", a, ok)
	}
}
