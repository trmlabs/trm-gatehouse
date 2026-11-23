package httpcatalog

import (
	"strings"
	"testing"
)

func TestScreenResponsesIsOptInForHeaderEntriesOnly(t *testing.T) {
	on := strings.Replace(slackEntry, `"host":"slack.com"`, `"host":"slack.com","screenResponses":true`, 1)
	c, err := Parse([]byte(`{"entries":[` + on + `]}`))
	if err != nil || !c.Entries()[0].ScreenResponses {
		t.Fatalf("screenResponses not kept: %v", err)
	}
	if c, err := Parse([]byte(`{"entries":[` + slackEntry + `]}`)); err != nil || c.Entries()[0].ScreenResponses {
		t.Fatalf("screenResponses is not the default: %v", err)
	}
	git := `{"name":"g","kind":"git","host":"github.com","pools":["pool-a"],"screenResponses":true,
		"git":{"appID":1,"installationID":2,"repos":[{"repo":"example-org/example-app","access":"read"}]}}`
	if _, err := Parse([]byte(`{"entries":[` + git + `]}`)); err == nil || !strings.Contains(err.Error(), "screenResponses") {
		t.Fatalf("git screenResponses entry: %v", err)
	}
}

func TestScreenResponsesRefusedOnHTTP2Entry(t *testing.T) {
	h2 := strings.Replace(slackEntry, `"host":"slack.com"`, `"host":"slack.com","screenResponses":true,"http2":true`, 1)
	if _, err := Parse([]byte(`{"entries":[` + h2 + `]}`)); err == nil || !strings.Contains(err.Error(), "http2") {
		t.Fatalf("http2 screenResponses entry: %v", err)
	}
}
