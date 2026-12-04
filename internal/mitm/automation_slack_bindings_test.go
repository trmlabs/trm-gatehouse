package mitm

import (
	"context"
	"fmt"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/trmlabs/trm-gatehouse/internal/authorize/authorizetest"
	"github.com/trmlabs/trm-gatehouse/internal/brokercore"
	"github.com/trmlabs/trm-gatehouse/internal/httpcatalog"
	"github.com/trmlabs/trm-gatehouse/internal/runnerid"
)

func slackBindingCatalog(t *testing.T, port int, keyless bool) httpcatalog.Catalog {
	t.Helper()
	defaults := `"key":{"mount":"gatehouse","path":"vendors/factory-slack","field":"bot_token"},"requestFields":[{"name":"channel","values":["C0FACTORY01"]}],`
	if keyless {
		defaults = ""
	}
	catalog, err := httpcatalog.Parse([]byte(fmt.Sprintf(`{"pools":[{"name":"automations","namespace":"n","serviceAccount":"worker","identity":"cursor-automation"}],
	"entries":[{"name":"slack","host":"slack.com","port":%d,"pathPrefixes":["/api/chat.postMessage"],"methods":["POST"],"header":"Authorization","scheme":"Bearer","placeholder":"__vault_SLACK_BOT_TOKEN__",%s"pools":["automations"]}],
	"automations":[{"id":"weekly","name":"weekly","owner":"team","entries":["slack"],"write":[],"slackBindings":{"slack":{"key":{"mount":"gatehouse","path":"vendors/weekly-slack","field":"bot_token"},"channels":["C0WEEKLY001"]}}},
	{"id":"factory","name":"factory","owner":"team","entries":["slack"],"write":[]}]}`, port, defaults)))
	if err != nil {
		t.Fatal(err)
	}
	return catalog
}

func TestSlackBindingServesEachAutomationItsOwnBot(t *testing.T) {
	shared := httpcatalog.KeyRef{Mount: "gatehouse", Path: "vendors/factory-slack", Field: "bot_token"}
	own := httpcatalog.KeyRef{Mount: "gatehouse", Path: "vendors/weekly-slack", Field: "bot_token"}
	both := map[httpcatalog.KeyRef]string{shared: adapterKeyV1, own: adapterKeyV1}
	for _, tc := range []struct {
		name, token, channel string
		keyless              bool
		keys                 map[httpcatalog.KeyRef]string
		wantRef              httpcatalog.KeyRef
		status               int
		outcome              string
	}{
		{"bound Automation posts with its own bot", "weekly", "C0WEEKLY001", false, both, own, 200, ""},
		{"bound Automation cannot reach the default channel", "weekly", "C0FACTORY01", false, both, httpcatalog.KeyRef{}, 403, "request_field"},
		{"unbound Automation keeps the default", "factory", "C0FACTORY01", false, both, shared, 200, ""},
		{"unbound Automation cannot reach a bound channel", "factory", "C0WEEKLY001", false, both, httpcatalog.KeyRef{}, 403, "request_field"},
		{"missing own token never falls back", "weekly", "C0WEEKLY001", false, map[httpcatalog.KeyRef]string{shared: adapterKeyV1}, own, 503, ""},
		{"keyless entry serves the bound Automation", "weekly", "C0WEEKLY001", true, both, own, 200, ""},
		{"keyless entry refuses an unbound Automation", "factory", "C0WEEKLY001", true, both, httpcatalog.KeyRef{}, 403, "credential_owner"},
		{"forged identity reads no key", "forged", "C0WEEKLY001", true, both, httpcatalog.KeyRef{}, 403, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newAdapterFixture(t)
			f.proxy.upstream.TLSClientConfig.ServerName = "example.com"
			keys := &automationHTTPKeys{values: tc.keys}
			f.proxy.adapter.Catalog, f.proxy.adapter.Keys = slackBindingCatalog(t, f.port, tc.keyless), keys
			f.proxy.adapter.Runner = cursorRunner{
				"weekly":  {Kind: runnerid.KindPerson, Subject: "alice@example.com", Owner: "user:1", Run: "bc-weekly", Source: "AUTOMATIONS", Automation: "weekly"},
				"factory": {Kind: runnerid.KindPerson, Subject: "alice@example.com", Owner: "user:1", Run: "bc-factory", Source: "AUTOMATIONS", Automation: "factory"},
			}
			f.proxy.adapter.Sessions = &authorizetest.MemBinder{}
			target := fmt.Sprintf("slack.com:%d", f.port)
			r := httptest.NewRequest("POST", "/api/chat.postMessage", strings.NewReader("channel="+tc.channel+"&text=weekly+report")).
				WithContext(withSessionToken(context.Background(), tc.token))
			r.Host = target
			r.Header.Set("Authorization", "Bearer __vault_SLACK_BOT_TOKEN__")
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			scope := &brokercore.ProxyScope{Pool: "automations", AgentID: "agent", WorkloadID: "pod-1", ClaimedRun: "bc-" + tc.token}
			rec := httptest.NewRecorder()
			f.proxy.forwardCatalog(rec, r, target, "slack.com", f.port, true, scope)
			if rec.Code != tc.status {
				t.Fatalf("status=%d want=%d body=%q", rec.Code, tc.status, rec.Body.String())
			}
			if tc.outcome != "" && f.audit.last().Outcome != tc.outcome {
				t.Fatalf("outcome=%q want=%q", f.audit.last().Outcome, tc.outcome)
			}
			keys.mu.Lock()
			defer keys.mu.Unlock()
			var want []httpcatalog.KeyRef
			if tc.wantRef != (httpcatalog.KeyRef{}) {
				want = []httpcatalog.KeyRef{tc.wantRef}
			}
			if !reflect.DeepEqual(keys.reads, want) {
				t.Fatalf("key reads=%+v want=%+v", keys.reads, want)
			}
			if tc.wantRef == own && f.audit.last().Binding != "slack/automation" {
				t.Fatalf("binding=%q", f.audit.last().Binding)
			}
		})
	}
}
