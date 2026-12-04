package httpcatalog

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

const slackBindingsCatalog = `{"pools":[{"name":"automations","namespace":"n","serviceAccount":"worker","identity":"cursor-automation"}],
"entries":[{"name":"slack","host":"slack.com","pathPrefixes":["/api/chat.postMessage","/api/conversations.history"],"methods":["GET","POST"],"header":"Authorization","scheme":"Bearer","placeholder":"__vault_SLACK_BOT_TOKEN__","key":{"mount":"gatehouse","path":"vendors/factory-slack","field":"bot_token"},"requestFields":[{"name":"channel","values":["C0FACTORY01"]}],"pools":["automations"]}],
"automations":[{"id":"weekly","name":"weekly","owner":"team","entries":["slack"],"write":[],"slackBindings":{"slack":{"key":{"mount":"gatehouse","path":"vendors/weekly-slack","field":"bot_token"},"channels":["C0WEEKLY002","C0WEEKLY001"]}}},
{"id":"factory","name":"factory","owner":"team","entries":["slack"],"write":[]}]}`

func parseBoth(t *testing.T, raw string) []Catalog {
	t.Helper()
	strict, err := Parse([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	tolerant, dropped, err := ParseTolerant([]byte(raw))
	if err != nil || len(dropped) != 0 {
		t.Fatalf("tolerant: %v %+v", err, dropped)
	}
	return []Catalog{strict, tolerant}
}

func TestSlackBindingSelectsOwnKeyAndChannels(t *testing.T) {
	for _, c := range parseBoth(t, slackBindingsCatalog) {
		weekly, _ := c.Automation("weekly")
		factory, _ := c.Automation("factory")
		b, ok := weekly.SlackBinding("slack")
		if !ok || b.Key.Path != "vendors/weekly-slack" || c.HTTPKeyAutomation(b.Key) != "weekly" || strings.Join(b.Channels, ",") != "C0WEEKLY001,C0WEEKLY002" {
			t.Fatalf("binding %+v", b)
		}
		if _, ok := factory.SlackBinding("slack"); ok {
			t.Fatal("factory inherited the binding")
		}
		entry, err := c.Match("slack.com", 443, "POST", "/api/chat.postMessage", "automations")
		if err != nil || entry.Key.Path != "vendors/factory-slack" {
			t.Fatalf("default changed: %+v %v", entry, err)
		}
		bound := entry.WithSlackChannels(b.Channels)
		form := []string{"application/x-www-form-urlencoded"}
		for body, want := range map[string]bool{"channel=C0WEEKLY001&text=hi": true, "channel=C0WEEKLY002": true, "channel=C0FACTORY01&text=hi": false} {
			if got := bound.CheckRequestFields("/api/chat.postMessage", "", form, []byte(body)) == nil; got != want {
				t.Errorf("bound %q allowed=%v", body, got)
			}
		}
		if entry.CheckRequestFields("/api/chat.postMessage", "", form, []byte("channel=C0WEEKLY001")) == nil ||
			entry.CheckRequestFields("/api/chat.postMessage", "", form, []byte("channel=C0FACTORY01")) != nil {
			t.Fatal("binding changed the shared entry's channels")
		}
		raw, _ := json.Marshal(weekly)
		if !strings.Contains(string(raw), `"slackBindings"`) {
			t.Fatal("schema")
		}
	}
}

// keylessSlack has no default token or channels, so only bound Automations reach it.
func keylessSlack(raw string) string {
	return strings.Replace(raw, `"key":{"mount":"gatehouse","path":"vendors/factory-slack","field":"bot_token"},"requestFields":[{"name":"channel","values":["C0FACTORY01"]}],`, ``, 1)
}

func TestSlackBindingKeylessEntry(t *testing.T) {
	raw := keylessSlack(slackBindingsCatalog)
	for _, c := range parseBoth(t, raw) {
		entry, err := c.Match("slack.com", 443, "POST", "/api/chat.postMessage", "automations")
		if err != nil || !entry.RequiresSlackBinding() {
			t.Fatalf("%+v %v", entry, err)
		}
		if entry.CheckRequestFields("/api/chat.postMessage", "", []string{"application/json"}, []byte(`{"channel":"C0WEEKLY001"}`)) == nil {
			t.Fatal("an entry with no channels allowed a request")
		}
	}
	unbound := strings.Replace(raw, `,"slackBindings":{"slack":{"key":{"mount":"gatehouse","path":"vendors/weekly-slack","field":"bot_token"},"channels":["C0WEEKLY002","C0WEEKLY001"]}}`, ``, 1)
	if _, err := Parse([]byte(unbound)); err == nil {
		t.Fatal("keyless Slack entry with no binding loaded")
	}
	// A keyed Slack entry still needs channels of its own.
	if _, err := Parse([]byte(strings.Replace(slackBindingsCatalog, `"requestFields":[{"name":"channel","values":["C0FACTORY01"]}],`, ``, 1))); err == nil {
		t.Fatal("keyed Slack entry without channels loaded")
	}
	// httpKeys on a channel-free Slack entry would carry no channel lock.
	httpKey := strings.Replace(raw, `"methods":["GET","POST"]`, `"methods":["GET"]`, 1)
	httpKey = strings.Replace(httpKey, `"slackBindings":{"slack":{"key":{"mount":"gatehouse","path":"vendors/weekly-slack","field":"bot_token"},"channels":["C0WEEKLY002","C0WEEKLY001"]}}`,
		`"httpKeys":{"slack":{"mount":"gatehouse","path":"vendors/weekly-slack","field":"bot_token"}}`, 1)
	if _, err := Parse([]byte(httpKey)); err == nil {
		t.Fatal("httpKeys served a Slack entry without channels")
	}
}

func TestSlackBindingRefusals(t *testing.T) {
	binding := `"slackBindings":{"slack":{"key":{"mount":"gatehouse","path":"vendors/weekly-slack","field":"bot_token"},"channels":["C0WEEKLY002","C0WEEKLY001"]}}`
	with := func(b string) func(string) string {
		return func(s string) string { return strings.Replace(s, binding, b, 1) }
	}
	for name, change := range map[string]func(string) string{
		"empty":           with(`"slackBindings":{}`),
		"unlisted entry":  with(`"slackBindings":{"other":{"key":{"mount":"gatehouse","path":"vendors/weekly-slack","field":"bot_token"},"channels":["C0WEEKLY001"]}}`),
		"no channels":     with(`"slackBindings":{"slack":{"key":{"mount":"gatehouse","path":"vendors/weekly-slack","field":"bot_token"},"channels":[]}}`),
		"direct message":  with(`"slackBindings":{"slack":{"key":{"mount":"gatehouse","path":"vendors/weekly-slack","field":"bot_token"},"channels":["D0WEEKLY001"]}}`),
		"group":           with(`"slackBindings":{"slack":{"key":{"mount":"gatehouse","path":"vendors/weekly-slack","field":"bot_token"},"channels":["G0WEEKLY001"]}}`),
		"repeated":        with(`"slackBindings":{"slack":{"key":{"mount":"gatehouse","path":"vendors/weekly-slack","field":"bot_token"},"channels":["C0WEEKLY001","C0WEEKLY001"]}}`),
		"unknown field":   with(`"slackBindings":{"slack":{"key":{"mount":"gatehouse","path":"vendors/weekly-slack","field":"bot_token"},"channels":["C0WEEKLY001"],"pools":["x"]}}`),
		"duplicate field": with(`"slackBindings":{"slack":{"key":{"mount":"gatehouse","path":"vendors/weekly-slack","field":"bot_token"},"channels":["C0WEEKLY001"],"channels":["C0FACTORY01"]}}`),
		"outside prefix":  with(`"slackBindings":{"slack":{"key":{"mount":"gatehouse","path":"other/weekly-slack","field":"bot_token"},"channels":["C0WEEKLY001"]}}`),
		"other mount":     with(`"slackBindings":{"slack":{"key":{"mount":"other","path":"vendors/weekly-slack","field":"bot_token"},"channels":["C0WEEKLY001"]}}`),
		"entry default":   with(`"slackBindings":{"slack":{"key":{"mount":"gatehouse","path":"vendors/factory-slack","field":"other"},"channels":["C0WEEKLY001"]}}`),
		"also httpKeys":   with(binding + `,"httpKeys":{"slack":{"mount":"gatehouse","path":"vendors/weekly-other","field":"bot_token"}}`),
		"a Socket Mode entry": func(s string) string {
			return strings.Replace(s, `"pools":["automations"]}],`, `"pools":["automations"],"slackSocketMode":{"placeholder":"__vault_SLACK_APP__",`+
				`"key":{"mount":"gatehouse","path":"vendors/factory-slack","field":"app_token"},"pools":["automations"]}}],`, 1)
		},
		"not Slack": func(s string) string {
			return strings.Replace(s, `"host":"slack.com","pathPrefixes":["/api/chat.postMessage","/api/conversations.history"]`, `"host":"api.example.com","pathPrefixes":["/v1"]`, 1)
		},
	} {
		t.Run(name, func(t *testing.T) {
			raw := change(slackBindingsCatalog)
			if raw == slackBindingsCatalog {
				t.Fatal("change did not apply")
			}
			if _, err := Parse([]byte(raw)); err == nil {
				t.Fatal("accepted")
			}
			if c, _, err := ParseTolerant([]byte(raw)); err == nil {
				if _, ok := c.Automation("weekly"); ok {
					t.Fatal("invalid binding survived")
				}
			}
		})
	}
}

func TestSlackBindingKeyBelongsToOneBinding(t *testing.T) {
	for name, other := range map[string]string{
		"another Automation's binding":  `{"id":"other","name":"other","owner":"team","entries":["slack"],"write":[],"slackBindings":{"slack":{"key":{"mount":"gatehouse","path":"vendors/weekly-slack","field":"bot_token"},"channels":["C0OTHER0001"]}}}`,
		"another field of the document": `{"id":"other","name":"other","owner":"team","entries":["slack"],"write":[],"slackBindings":{"slack":{"key":{"mount":"gatehouse","path":"vendors/weekly-slack","field":"app_token"},"channels":["C0OTHER0001"]}}}`,
		"an httpKeys read":              `{"id":"other","name":"other","owner":"team","entries":["reads"],"write":[],"httpKeys":{"reads":{"mount":"gatehouse","path":"vendors/weekly-slack","field":"bot_token"}}}`,
	} {
		t.Run(name, func(t *testing.T) {
			reads := `{"name":"reads","host":"api.example.com","pathPrefixes":["/v1"],"methods":["GET"],"header":"Authorization","placeholder":"__vault_KEY__","key":{"mount":"gatehouse","path":"vendors/reads","field":"key"},"pools":["automations"]},`
			raw := strings.Replace(slackBindingsCatalog, `"entries":[`, `"entries":[`+reads, 1)
			raw = strings.Replace(raw, `"automations":[{"id":"weekly"`, `"automations":[`+other+`,{"id":"weekly"`, 1)
			if _, err := Parse([]byte(raw)); err == nil {
				t.Fatal("one bot token served two bindings")
			}
			c, dropped, err := ParseTolerant([]byte(raw))
			if err != nil || len(dropped) != 2 {
				t.Fatalf("%v %+v", err, dropped)
			}
			for id, want := range map[string]bool{"weekly": false, "other": false, "factory": true} {
				if _, ok := c.Automation(id); ok != want {
					t.Errorf("%s kept=%v", id, ok)
				}
			}
		})
	}
}

func TestSlackBindingRejectedAutomationReservesItsKey(t *testing.T) {
	// A block that fails to decode still reserves its token, so another Automation cannot take it over in the same version.
	rejected := `{"id":"old","name":"old","owner":"team","entries":["slack"],"write":[],"unknown":true,"slackBindings":{"slack":{"key":{"mount":"gatehouse","path":"vendors/weekly-slack","field":"bot_token"},"channels":["C0OLD000001"]}}}`
	raw := strings.Replace(slackBindingsCatalog, `"automations":[`, `"automations":[`+rejected+`,`, 1)
	c, dropped, err := ParseTolerant([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := c.Automation("weekly"); ok || len(dropped) != 2 {
		t.Fatalf("reserved token taken over: %+v", dropped)
	}
	for _, broken := range []string{
		strings.Replace(raw, `"slackBindings":{"slack":{"key":{"mount":"gatehouse","path":"vendors/weekly-slack","field":"bot_token"},"channels":["C0OLD000001"]}}`, `"slackBindings":{"slack":[]}`, 1),
		strings.Replace(raw, `"path":"vendors/weekly-slack","field":"bot_token"},"channels":["C0OLD000001"]`, `"path":"vendors/weekly-slack","path":"x","field":"bot_token"},"channels":["C0OLD000001"]`, 1),
	} {
		if _, _, err := ParseTolerant([]byte(broken)); err == nil {
			t.Fatal("unreadable reference must keep the last good catalog")
		}
	}
}

// A null names no key, so its block is dropped alone instead of refusing the reload.
func TestSlackBindingNullDropsOnlyItsBlock(t *testing.T) {
	for _, value := range []string{`"slackBindings":null`, `"httpKeys":null`, `"slackBindings":{"slack":{"key":null,"channels":["C0OLD000001"]}}`,
		`"slackBindings":{"slack":null}`, `"httpKeys":{"slack":null}`} {
		rejected := `{"id":"old","name":"old","owner":"team","entries":["slack"],"write":[],` + value + `}`
		raw := strings.Replace(slackBindingsCatalog, `"automations":[`, `"automations":[`+rejected+`,`, 1)
		c, dropped, err := ParseTolerant([]byte(raw))
		if err != nil || len(dropped) != 1 || dropped[0].Name != "old" || c.Automations() != 2 {
			t.Fatalf("%s: %v %+v", value, err, dropped)
		}
	}
}

func TestSlackBindingLimitIsConfigurable(t *testing.T) {
	t.Cleanup(func() { _ = SetAutomationKeysMax("") })
	if AutomationKeysMax() != DefaultAutomationKeysMax {
		t.Fatal("default")
	}
	if err := SetAutomationKeysMax("1"); err != nil {
		t.Fatal(err)
	}
	if _, err := Parse([]byte(slackBindingsCatalog)); err == nil || !strings.Contains(err.Error(), "from one to 1 channels") {
		t.Fatalf("two channels over a limit of one: %v", err)
	}
	if err := SetAutomationKeysMax("5000"); err != nil {
		t.Fatal(err)
	}
	channels := make([]string, 4000)
	for i := range channels {
		channels[i] = fmt.Sprintf(`"C%010d"`, i)
	}
	many := strings.Replace(slackBindingsCatalog, `"C0WEEKLY002","C0WEEKLY001"`, strings.Join(channels, ","), 1)
	if _, err := Parse([]byte(many)); err != nil {
		t.Fatalf("4000 channels under a limit of 5000: %v", err)
	}
	for _, bad := range []string{"0", "10001", "x"} {
		if SetAutomationKeysMax(bad) == nil {
			t.Fatalf("limit %q accepted", bad)
		}
	}
}

func scaledSlackBindings(n int, shared ...int) []byte {
	var b strings.Builder
	b.WriteString(`{"pools":[{"name":"automations","namespace":"n","serviceAccount":"worker","identity":"cursor-automation"}],"entries":[`)
	b.WriteString(`{"name":"slack","host":"slack.com","pathPrefixes":["/api/auth.test","/api/chat.postMessage","/api/conversations.history"],"methods":["GET","POST"],"header":"Authorization","scheme":"Bearer","placeholder":"__vault_SLACK_BOT_TOKEN__","pools":["automations"]}],"automations":[`)
	for i := range n {
		key := i
		for _, s := range shared {
			if i == s {
				key = shared[0]
			}
		}
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `{"id":"bot-%06d","name":"bot-%06d","owner":"team","entries":["slack"],"write":[],"slackBindings":{"slack":{"key":{"mount":"gatehouse","path":"vendors/bots/%06d","field":"bot_token"},"channels":["C%010d","C%010d"]}}}`, i, i, key, 2*i, 2*i+1)
	}
	b.WriteString(`]}`)
	return []byte(b.String())
}

// Each Automation brings its own token and channels to one shared entry; loads must stay linear in the number of bindings.
func TestThousandsOfSlackBindingsLoad(t *testing.T) {
	if testing.Short() {
		t.Skip("scale test")
	}
	load := func(n int) time.Duration {
		data := scaledSlackBindings(n)
		start := time.Now()
		c, dropped, err := ParseTolerant(data)
		took := time.Since(start)
		if err != nil || len(dropped) != 0 || c.Automations() != n {
			t.Fatalf("%d: %v dropped %d", n, err, len(dropped))
		}
		if _, err := Parse(data); err != nil {
			t.Fatal(err)
		}
		last, _ := c.Automation(fmt.Sprintf("bot-%06d", n-1))
		if b, ok := last.SlackBinding("slack"); !ok || c.HTTPKeyAutomation(b.Key) != last.ID || b.Channels[0] != fmt.Sprintf("C%010d", 2*(n-1)) {
			t.Fatalf("binding %+v", b)
		}
		t.Logf("%d Automations with their own Slack bot: document %d bytes, tolerant load %s", n, len(data), took)
		return took
	}
	small, large := load(2_000), load(20_000)
	// Ten times the bindings is ten times the work if linear and a hundred if quadratic.
	if ratio := float64(large) / float64(small); ratio > 40 && !raceDetector {
		t.Fatalf("20,000 bindings took %.1fx 2,000", ratio)
	}
	if large > 10*time.Second && !raceDetector {
		t.Fatalf("load took %s", large)
	}

	// Two Automations naming one token lose only themselves, among thousands.
	c, dropped, err := ParseTolerant(scaledSlackBindings(5_000, 17, 4_321))
	if err != nil || c.Automations() != 4_998 || len(dropped) != 2 || dropped[0].Name != "bot-000017" || dropped[1].Name != "bot-004321" {
		t.Fatalf("%v kept %d dropped %+v", err, c.Automations(), dropped)
	}
}
