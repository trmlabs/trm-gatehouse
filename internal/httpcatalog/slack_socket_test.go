package httpcatalog

import (
	"errors"
	"strings"
	"testing"
)

const socketEntry = `{"name":"responder","host":"slack.com","pathPrefixes":["/api/chat.postMessage"],"methods":["POST"],
	"header":"Authorization","scheme":"Bearer","placeholder":"__vault_BOT__","key":{"mount":"gatehouse","path":"vendors/responder","field":"bot"},
	"pools":["pool-a","pool-b"],"requestFields":[{"name":"channel","values":["C0123456789"]}],
	"slackSocketMode":{"placeholder":"__vault_APP__","key":{"mount":"gatehouse","path":"vendors/responder","field":"app"},"pools":["pool-a"]}}`

func TestSlackSocketModeLoads(t *testing.T) {
	c, err := Parse([]byte(`{"entries":[` + socketEntry + `]}`))
	if err != nil {
		t.Fatal(err)
	}
	if !c.HasHostForPool(SlackSocketHost, 443, "pool-a") || c.HasHostForPool(SlackSocketHost, 443, "pool-b") || !c.HasHost(SlackSocketHost, 443) ||
		c.HasHostForPool(SlackSocketHost, 8443, "pool-a") || c.HasHostForPool("wss-primary.slack.com", 443, "pool-a") {
		t.Fatal("only the granted pool reaches the socket host, on 443 only")
	}
	plain, err := Parse([]byte(`{"entries":[` + slackEntry + `]}`))
	if err != nil {
		t.Fatal(err)
	}
	if plain.HasHost(SlackSocketHost, 443) || plain.HasHostForPool(SlackSocketHost, 443, "pool-a") {
		t.Fatal("a catalog without Socket Mode lists no socket host")
	}
	if got := c.Entries()[0].SlackChannels(); len(got) != 1 || got[0] != "C0123456789" {
		t.Fatalf("channels %v", got)
	}
}

func TestSlackSocketModeRefusedAtLoad(t *testing.T) {
	twin := strings.NewReplacer(`"name":"responder"`, `"name":"twin"`, `"/api/chat.postMessage"`, `"/api/chat.update"`, `"pools":["pool-a","pool-b"]`, `"pools":["pool-a"]`).Replace(socketEntry)
	for name, doc := range map[string]string{
		"no channel rule":                  strings.Replace(socketEntry, `"requestFields":[{"name":"channel","values":["C0123456789"]}],`, ``, 1),
		"another vendor":                   strings.NewReplacer(`"host":"slack.com"`, `"host":"api.linear.app"`, `"name":"channel"`, `"name":"teamId"`).Replace(socketEntry),
		"the bot placeholder":              strings.Replace(socketEntry, `"__vault_APP__"`, `"__vault_BOT__"`, 1),
		"a bad placeholder":                strings.Replace(socketEntry, `"__vault_APP__"`, `"xapp-1"`, 1),
		"the bot key":                      strings.Replace(socketEntry, `"field":"app"`, `"field":"bot"`, 1),
		"a key outside vendors":            strings.Replace(socketEntry, `"path":"vendors/responder","field":"app"`, `"path":"other/responder","field":"app"`, 1),
		"no pools":                         strings.Replace(socketEntry, `"pools":["pool-a"]}`, `"pools":[]}`, 1),
		"a pool the entry lacks":           strings.Replace(socketEntry, `"pools":["pool-a"]}`, `"pools":["pool-c"]}`, 1),
		"a repeated pool":                  strings.Replace(socketEntry, `"pools":["pool-a"]}`, `"pools":["pool-a","pool-a"]}`, 1),
		"a scheme other than Bearer":       strings.Replace(socketEntry, `"scheme":"Bearer"`, `"scheme":"Token"`, 1),
		"an unknown socket field":          strings.Replace(socketEntry, `"pools":["pool-a"]}`, `"pools":["pool-a"],"channels":["C1"]}`, 1),
		"the socket host as an entry":      strings.Replace(slackEntry, `"host":"slack.com"`, `"host":"wss.slack.com"`, 1),
		"a git entry on the socket host":   strings.Replace(gitEntry, `"host":"github.com"`, `"host":"wss.slack.com"`, 1),
		"a browser app on the socket host": strings.Replace(browserEntryJSON(""), `"appHost":"app.example.com"`, `"appHost":"wss.slack.com"`, 1),
		"two socket entries per pool":      socketEntry + `,` + twin,
		"two entries on one app token": socketEntry + `,` + strings.NewReplacer(`"pools":["pool-a"],"requestFields"`, `"pools":["pool-b"],"requestFields"`,
			`"pools":["pool-a"]}`, `"pools":["pool-b"]}`).Replace(twin),
	} {
		if _, err := Parse([]byte(`{"entries":[` + doc + `]}`)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	other := strings.NewReplacer(`"pools":["pool-a"],"requestFields"`, `"pools":["pool-b"],"requestFields"`, `"pools":["pool-a"]}`, `"pools":["pool-b"]}`,
		`"field":"app"`, `"field":"app-twin"`).Replace(twin)
	if _, err := Parse([]byte(`{"entries":[` + socketEntry + `,` + other + `]}`)); err != nil {
		t.Errorf("one socket entry per pool: %v", err)
	}
}

func TestSlackSocketMatch(t *testing.T) {
	c, err := Parse([]byte(`{"entries":[` + socketEntry + `]}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, host     string
		port           int
		path, pool     string
		ok             bool
		want           error
		entryWanted    bool
		notSocketRoute bool
	}{
		{"open", "slack.com", 443, SlackSocketOpenPath, "pool-a", true, nil, true, false},
		{"socket", SlackSocketHost, 443, SlackSocketPath, "pool-a", true, nil, true, false},
		{"socket on any path", "WSS.slack.com", 443, "/api/chat.postMessage", "pool-a", true, nil, true, false},
		{"open by an ungranted pool", "slack.com", 443, SlackSocketOpenPath, "pool-b", true, ErrPool, false, false},
		{"socket by an ungranted pool", SlackSocketHost, 443, SlackSocketPath, "pool-b", true, ErrPool, false, false},
		{"open on another port", "slack.com", 8443, SlackSocketOpenPath, "pool-a", false, nil, false, true},
		{"socket on another port", SlackSocketHost, 8443, SlackSocketPath, "pool-a", false, nil, false, true},
		{"a Web API method", "slack.com", 443, "/api/chat.postMessage", "pool-a", false, nil, false, true},
	} {
		e, ok, err := c.SlackSocketMatch(tc.host, tc.port, tc.path, tc.pool)
		if ok != tc.ok || !errors.Is(err, tc.want) || (e != nil) != tc.entryWanted || (e != nil && e.Name != "responder") {
			t.Errorf("%s: entry %v ok %v err %v", tc.name, e, ok, err)
		}
	}
	plain, _ := Parse([]byte(`{"entries":[` + slackEntry + `]}`))
	if _, ok, err := plain.SlackSocketMatch(SlackSocketHost, 443, SlackSocketPath, "pool-a"); !ok || !errors.Is(err, ErrUnlisted) {
		t.Errorf("socket host with no Socket Mode entry: ok %v err %v", ok, err)
	}
	if _, ok, _ := plain.SlackSocketMatch("slack.com", 443, SlackSocketOpenPath, "pool-a"); ok {
		t.Error("connections.open on a catalog without Socket Mode is an ordinary unlisted path")
	}
	expired, err := Parse([]byte(`{"entries":[` + strings.Replace(socketEntry, `"name":"responder",`, `"name":"responder","expires":"2020-01-01T00:00:00Z",`, 1) + `]}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := expired.SlackSocketMatch(SlackSocketHost, 443, SlackSocketPath, "pool-a"); !errors.Is(err, ErrExpired) {
		t.Errorf("expired: %v", err)
	}
	if expired.SlackSocketEntry("responder", "pool-a") != nil || c.SlackSocketEntry("responder", "pool-b") != nil || c.SlackSocketEntry("other", "pool-a") != nil {
		t.Error("SlackSocketEntry served an expired, ungranted or renamed entry")
	}
	if c.SlackSocketEntry("responder", "pool-a") == nil {
		t.Error("SlackSocketEntry missed the granted entry")
	}
}

func TestSlackSocketKeyIsAnEntryCredential(t *testing.T) {
	c, err := Parse([]byte(`{"entries":[` + socketEntry + `]}`))
	if err != nil {
		t.Fatal(err)
	}
	e := c.Entries()[0]
	if !entryOwnsHTTPKey(e, KeyRef{Mount: "gatehouse", Path: "vendors/responder", Field: "app"}) {
		t.Fatal("the app token's document is not counted as the entry's own credential")
	}
}

// A bad Socket Mode entry is dropped alone by the tolerant loader, never failing the whole reload.
func TestSlackSocketTolerantDropsOnlyTheConflict(t *testing.T) {
	twin := strings.NewReplacer(`"name":"responder"`, `"name":"twin"`, `"/api/chat.postMessage"`, `"/api/chat.update"`,
		`"pools":["pool-a"]}`, `"pools":["pool-b"]}`, `"field":"app"`, `"field":"app-twin"`).Replace(socketEntry)
	keep := entryNamed("other", "other.example.com")
	for name, tc := range map[string]struct{ entries, kept, dropped string }{
		"the socket host as an entry":    {strings.Replace(slackEntry, `"host":"slack.com"`, `"host":"wss.slack.com"`, 1), "other,responder", "entry:slack"},
		"two socket entries per pool":    {strings.Replace(twin, `"pools":["pool-b"]}`, `"pools":["pool-a"]}`, 1), "other", "entry:responder,entry:twin"},
		"one app token twice":            {strings.Replace(twin, `"field":"app-twin"`, `"field":"app"`, 1), "other", "entry:responder,entry:twin"},
		"a git entry on the socket host": {strings.Replace(gitEntry, `"host":"github.com"`, `"host":"wss.slack.com"`, 1), "other,responder", "entry:github"},
		"no conflict":                    {twin, "other,responder,twin", ""},
	} {
		c, dropped, err := ParseTolerant([]byte(`{"entries":[` + socketEntry + `,` + tc.entries + `,` + keep + `]}`))
		if err != nil {
			t.Errorf("%s: the reload is refused: %v", name, err)
			continue
		}
		if entryNames(c) != tc.kept || droppedNames(dropped) != tc.dropped {
			t.Errorf("%s: kept %q, dropped %q", name, entryNames(c), droppedNames(dropped))
		}
	}
}
