package mitm

import (
	"context"
	"fmt"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/trmlabs/trm-gatehouse/internal/auditchain"
	"github.com/trmlabs/trm-gatehouse/internal/authorize/authorizetest"
	"github.com/trmlabs/trm-gatehouse/internal/brokercore"
	"github.com/trmlabs/trm-gatehouse/internal/httpcatalog"
	"github.com/trmlabs/trm-gatehouse/internal/runnerid"
)

type automationHTTPKeys struct {
	mu          sync.Mutex
	values      map[httpcatalog.KeyRef]string
	reads       []httpcatalog.KeyRef
	invalidated []httpcatalog.KeyRef
}

func (k *automationHTTPKeys) Get(_ context.Context, ref httpcatalog.KeyRef) (httpcatalog.Secret, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.reads = append(k.reads, ref)
	if value := k.values[ref]; value != "" {
		return testSecret(value), nil
	}
	return httpcatalog.Secret{}, httpcatalog.ErrKeyDeleted
}

func (k *automationHTTPKeys) Invalidate(ref httpcatalog.KeyRef) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.invalidated = append(k.invalidated, ref)
}

func automationKeyCatalog(t *testing.T, port int, host, path string) httpcatalog.Catalog {
	t.Helper()
	// Factory has an audit grant here to prove that a route grant cannot borrow the private credential.
	catalog, err := httpcatalog.Parse([]byte(fmt.Sprintf(`{"pools":[{"name":"automations","namespace":"n","serviceAccount":"worker","identity":"cursor-automation"}],
	"entries":[{"name":"flags","host":%q,"port":%d,"pathPrefixes":["/v1/chat"],"methods":["GET"],"header":"Authorization","scheme":"Bearer","placeholder":"__vault_LLM_KEY__","key":{"mount":"gatehouse","path":"vendors/factory","field":"key"},"pools":["automations"]},
	{"name":"audit","host":%q,"port":%d,"pathPrefixes":["/v1/audit"],"methods":["GET"],"header":"Authorization","scheme":"Bearer","placeholder":"__vault_LLM_KEY__","pools":["automations"]}],
	"automations":[{"id":"wet","name":"wet","owner":"team","entries":["flags","audit"],"write":[],"httpKeys":{"flags":{"mount":"gatehouse","path":%q,"field":"key"},"audit":{"mount":"gatehouse","path":%q,"field":"key"}}},
	{"id":"factory","name":"factory","owner":"team","entries":["flags","audit"],"write":[]}]}`, host, port, host, port, path, path)))
	if err != nil {
		t.Fatal(err)
	}
	return catalog
}

func TestAutomationHTTPKeySelection(t *testing.T) {
	shared := httpcatalog.KeyRef{Mount: "gatehouse", Path: "vendors/factory", Field: "key"}
	own := httpcatalog.KeyRef{Mount: "gatehouse", Path: "vendors/wet", Field: "key"}
	for _, tc := range []struct {
		name, token, path string
		keys              map[httpcatalog.KeyRef]string
		wantRef           httpcatalog.KeyRef
		status            int
	}{
		{"dedicated key works without shared key", "wet", "/v1/chat/clean", map[httpcatalog.KeyRef]string{own: adapterKeyV1}, own, 200},
		{"same private key reads audit", "wet", "/v1/audit/clean", map[httpcatalog.KeyRef]string{own: adapterKeyV1}, own, 200},
		{"factory keeps shared key", "factory", "/v1/chat/clean", map[httpcatalog.KeyRef]string{shared: adapterKeyV1, own: adapterKeyV2}, shared, 200},
		{"factory cannot use private audit credential even with route grant", "factory", "/v1/audit/clean", map[httpcatalog.KeyRef]string{shared: adapterKeyV1, own: adapterKeyV1}, httpcatalog.KeyRef{}, 403},
		{"unlisted route reads no credential", "wet", "/unlisted", map[httpcatalog.KeyRef]string{own: adapterKeyV1}, httpcatalog.KeyRef{}, 403},
		{"missing dedicated key never falls back", "wet", "/v1/chat/clean", map[httpcatalog.KeyRef]string{shared: adapterKeyV1}, own, 503},
		{"vendor refusal invalidates dedicated key", "wet", "/v1/chat/clean", map[httpcatalog.KeyRef]string{own: adapterKeyV2}, own, 401},
		{"forged identity reads no key", "forged", "/v1/chat/clean", map[httpcatalog.KeyRef]string{own: adapterKeyV1}, httpcatalog.KeyRef{}, 403},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newAdapterFixture(t)
			catalog := automationKeyCatalog(t, f.port, "example.com", "vendors/wet")
			keys := &automationHTTPKeys{values: tc.keys}
			f.proxy.adapter.Catalog, f.proxy.adapter.Keys = catalog, keys
			f.proxy.adapter.Runner = cursorRunner{
				"wet":     {Kind: runnerid.KindPerson, Subject: "alice@example.com", Owner: "user:1", Run: "bc-wet", Source: "AUTOMATIONS", Automation: "wet"},
				"factory": {Kind: runnerid.KindPerson, Subject: "alice@example.com", Owner: "user:1", Run: "bc-factory", Source: "AUTOMATIONS", Automation: "factory"},
			}
			f.proxy.adapter.Sessions = &authorizetest.MemBinder{}
			target := fmt.Sprintf("example.com:%d", f.port)
			r := httptest.NewRequest("GET", tc.path, nil).WithContext(withSessionToken(context.Background(), tc.token))
			r.Host = target
			r.Header.Set("Authorization", "Bearer __vault_LLM_KEY__")
			r.Header.Set("X-Automation-ID", "wet")
			scope := &brokercore.ProxyScope{Pool: "automations", AgentID: "agent", WorkloadID: "pod-1", ClaimedRun: "bc-" + tc.token}
			rec := httptest.NewRecorder()
			f.proxy.forwardCatalog(rec, r, target, "example.com", f.port, true, scope)
			if rec.Code != tc.status {
				t.Fatalf("status=%d want=%d body=%q", rec.Code, tc.status, rec.Body.String())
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
			if tc.status == 401 && !reflect.DeepEqual(keys.invalidated, want) {
				t.Fatalf("invalidated=%+v want=%+v", keys.invalidated, want)
			}
			binding := "flags"
			if strings.HasPrefix(tc.path, "/v1/audit") {
				binding = "audit"
			} else if tc.path == "/unlisted" {
				binding = ""
			}
			if (binding == "flags" || binding == "audit") && tc.wantRef == own {
				binding += "/automation"
			}
			wantEvents := []string{auditchain.EventHTTPRequest, auditchain.EventHTTPResponse}
			if tc.status == 503 || tc.status == 403 {
				wantEvents = []string{auditchain.EventDenied}
			}
			var gotEvents []string
			for _, event := range f.audit.all() {
				switch event.Event {
				case auditchain.EventHTTPRequest, auditchain.EventHTTPResponse, auditchain.EventDenied:
					gotEvents = append(gotEvents, event.Event)
					if event.Binding != binding {
						t.Errorf("%s binding=%q want=%q", event.Event, event.Binding, binding)
					}
				}
			}
			if !reflect.DeepEqual(gotEvents, wantEvents) {
				t.Errorf("audit events=%v want=%v", gotEvents, wantEvents)
			}
		})
	}
}

type reloadingAutomationCatalog struct {
	first, next httpcatalog.Catalog
	reads       atomic.Int64
}

func (s *reloadingAutomationCatalog) Current() httpcatalog.Catalog {
	if s.reads.Add(1) == 1 {
		return s.first
	}
	return s.next
}

func TestAutomationHTTPKeyUsesMatchedCatalogSnapshot(t *testing.T) {
	f := newAdapterFixture(t)
	oldKey := httpcatalog.KeyRef{Mount: "gatehouse", Path: "vendors/wet-old", Field: "key"}
	newKey := httpcatalog.KeyRef{Mount: "gatehouse", Path: "vendors/wet-new", Field: "key"}
	source := &reloadingAutomationCatalog{
		first: automationKeyCatalog(t, f.port, "example.com", oldKey.Path),
		next:  automationKeyCatalog(t, f.port, "other.example", newKey.Path),
	}
	keys := &automationHTTPKeys{values: map[httpcatalog.KeyRef]string{oldKey: adapterKeyV1, newKey: adapterKeyV2}}
	f.proxy.adapter.Catalog, f.proxy.adapter.Keys = source, keys
	f.proxy.adapter.Runner = cursorRunner{"wet": {Kind: runnerid.KindPerson, Subject: "alice@example.com", Owner: "user:1", Run: "bc-wet", Source: "AUTOMATIONS", Automation: "wet"}}
	f.proxy.adapter.Sessions = &authorizetest.MemBinder{}
	target := fmt.Sprintf("example.com:%d", f.port)
	r := httptest.NewRequest("GET", "/v1/chat/clean", nil).WithContext(withSessionToken(context.Background(), "wet"))
	r.Host = target
	r.Header.Set("Authorization", "Bearer __vault_LLM_KEY__")
	rec := httptest.NewRecorder()
	f.proxy.forwardCatalog(rec, r, target, "example.com", f.port, true, &brokercore.ProxyScope{Pool: "automations", AgentID: "agent", WorkloadID: "pod-1", ClaimedRun: "bc-wet"})
	if rec.Code != 200 || source.reads.Load() != 1 || !reflect.DeepEqual(keys.reads, []httpcatalog.KeyRef{oldKey}) {
		t.Fatalf("mixed reload snapshots: status=%d catalog reads=%d key reads=%+v", rec.Code, source.reads.Load(), keys.reads)
	}
}
