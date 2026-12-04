package httpcatalog

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

const automationHTTPKeysCatalog = `{"pools":[{"name":"automations","namespace":"n","serviceAccount":"worker","identity":"cursor-automation"}],
"entries":[{"name":"flags","host":"api.example.com","pathPrefixes":["/flags/example-project"],"methods":["GET"],"header":"Authorization","placeholder":"__vault_KEY__","key":{"mount":"gatehouse","path":"vendors/factory","field":"key"},"screenResponses":true,"pools":["automations"]},
{"name":"audit","host":"api.example.com","pathPrefixes":["/audit"],"methods":["GET"],"header":"Authorization","placeholder":"__vault_KEY__","pools":["automations"]}],
"automations":[{"id":"wet","name":"wet","owner":"team","entries":["flags","audit"],"write":[],"httpKeys":{"flags":{"mount":"gatehouse","path":"vendors/wet","field":"key"},"audit":{"mount":"gatehouse","path":"vendors/wet","field":"key"}}},
{"id":"factory","name":"factory","owner":"team","entries":["flags"],"write":[]}]}`

func TestAutomationHTTPKeysPrivateSelection(t *testing.T) {
	for _, tolerant := range []bool{false, true} {
		var c Catalog
		var err error
		if tolerant {
			var dropped []Dropped
			c, dropped, err = ParseTolerant([]byte(automationHTTPKeysCatalog))
			if len(dropped) != 0 {
				t.Fatal(dropped)
			}
		} else {
			c, err = Parse([]byte(automationHTTPKeysCatalog))
		}
		if err != nil {
			t.Fatal(err)
		}
		wet, _ := c.Automation("wet")
		factory, _ := c.Automation("factory")
		for _, name := range []string{"flags", "audit"} {
			ref, ok := wet.HTTPKey(name)
			if !ok || ref.Path != "vendors/wet" || c.HTTPKeyAutomation(ref) != "wet" {
				t.Fatalf("%s: %+v", name, ref)
			}
			if _, ok := factory.HTTPKey(name); ok {
				t.Fatal("Factory inherited private key")
			}
		}
		flags, _ := c.Match("api.example.com", 443, "GET", "/flags/example-project", "automations")
		audit, _ := c.Match("api.example.com", 443, "GET", "/audit", "automations")
		if flags.Key.Path != "vendors/factory" || !flags.ScreenResponses || !audit.RequiresAutomationHTTPKey() {
			t.Fatal("route defaults or filters changed")
		}
		raw, _ := json.Marshal(wet)
		if !strings.Contains(string(raw), `"httpKeys"`) || strings.Contains(string(raw), `httpCredentials`) {
			t.Fatal("wrong schema")
		}
	}
}

func TestAutomationHTTPKeysInvalidPrivateDeclarations(t *testing.T) {
	for name, change := range map[string]func(string) string{
		"empty": func(s string) string {
			return strings.Replace(s, `"httpKeys":{"flags":{"mount":"gatehouse","path":"vendors/wet","field":"key"},"audit":{"mount":"gatehouse","path":"vendors/wet","field":"key"}}`, `"httpKeys":{}`, 1)
		},
		"unsafe path": func(s string) string { return strings.ReplaceAll(s, `vendors/wet`, `vendors/../other`) },
		"unsafe field": func(s string) string {
			return strings.ReplaceAll(s, `"path":"vendors/wet","field":"key"`, `"path":"vendors/wet","field":"../key"`)
		},
		"cross mount": func(s string) string {
			return strings.ReplaceAll(s, `"mount":"gatehouse","path":"vendors/wet"`, `"mount":"other","path":"vendors/wet"`)
		},
		"ungranted": func(s string) string {
			return strings.Replace(s, `"entries":["flags","audit"],"write"`, `"entries":["flags"],"write"`, 1)
		},
		"write": func(s string) string { return strings.Replace(s, `"methods":["GET"]`, `"methods":["GET","POST"]`, 1) },
		"cross host": func(s string) string {
			return strings.Replace(s, `"name":"audit","host":"api.example.com"`, `"name":"audit","host":"other.example"`, 1)
		},
		"cross port": func(s string) string { return strings.Replace(s, `"name":"audit"`, `"name":"audit","port":8443`, 1) },
		"cross header": func(s string) string {
			return strings.Replace(s, `"name":"audit","host"`, `"name":"audit","scheme":"Bearer","host"`, 1)
		},
		"missing audit binding": func(s string) string {
			return strings.Replace(s, `,"audit":{"mount":"gatehouse","path":"vendors/wet","field":"key"}`, ``, 1)
		},
	} {
		t.Run(name, func(t *testing.T) {
			raw := []byte(change(automationHTTPKeysCatalog))
			if _, err := Parse(raw); err == nil {
				t.Fatal("invalid binding accepted")
			}
			c, _, err := ParseTolerant(raw)
			if err == nil {
				if _, ok := c.Automation("wet"); ok {
					t.Fatal("invalid owner survived")
				}
			}
		})
	}
}

func TestAutomationHTTPKeysRejectEntryAliases(t *testing.T) {
	for name, fields := range map[string]string{
		"default":     `"key":{"mount":"gatehouse","path":"vendors/wet","field":"key"}`,
		"other field": `"key":{"mount":"gatehouse","path":"vendors/wet","field":"other"}`,
		"oauth":       `"scheme":"Bearer","clientCredentials":{"tokenHost":"auth.example.com","tokenPath":"/token","client":{"mount":"gatehouse","path":"vendors/wet"}}`,
		"certificate": `"clientCertificate":{"mount":"gatehouse","path":"vendors/wet"}`,
	} {
		t.Run(name, func(t *testing.T) {
			entry := `{"name":"broader","host":"other.example","pathPrefixes":["/"],"methods":["GET"],"header":"Authorization","placeholder":"__vault_KEY__","pools":["automations"],` + fields + `}`
			raw := strings.Replace(automationHTTPKeysCatalog, `"entries":[`, `"entries":[`+entry+`,`, 1)
			if _, err := Parse([]byte(raw)); err == nil || !strings.Contains(err.Error(), `entry "broader"`) {
				t.Fatalf("wrong strict result: %v", err)
			}
			if _, _, err := ParseTolerant([]byte(raw)); !errors.Is(err, errHTTPKeyOwnership) {
				t.Fatalf("ambiguous ownership must retain the last good catalog: %v", err)
			}
		})
	}
}

func TestAutomationHTTPKeysRejectOtherOwner(t *testing.T) {
	other := `{"id":"other","name":"other","owner":"team","entries":["flags"],"write":[],"httpKeys":{"flags":{"mount":"gatehouse","path":"vendors/wet","field":"other"}}}`
	raw := strings.Replace(automationHTTPKeysCatalog, `"automations":[`, `"automations":[`+other+`,`, 1)
	if _, err := Parse([]byte(raw)); err == nil {
		t.Fatal("private key shared across owners")
	}
	c, _, err := ParseTolerant([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := c.Automation("other"); ok {
		t.Fatal("other owner survived")
	}
	if _, ok := c.Automation("factory"); !ok {
		t.Fatal("unrelated Factory lost")
	}
}

func TestAutomationHTTPKeysRejectedMetadataInventory(t *testing.T) {
	other := `{"id":"other","name":"other","owner":"team","entries":["flags"],"write":[],"unknown":true,"httpKeys":{"flags":{"mount":"gatehouse","path":"vendors/other","field":"key"}}}`
	raw := strings.Replace(automationHTTPKeysCatalog, `"automations":[`, `"automations":[`+other+`,`, 1)
	c, dropped, err := ParseTolerant([]byte(raw))
	if err != nil || c.Automations() != 2 || len(dropped) != 1 {
		t.Fatalf("unrelated grants affected: %+v %v", dropped, err)
	}
	for _, broken := range []string{
		strings.Replace(raw, `"path":"vendors/other"`, `"path":42`, 1),
		strings.Replace(raw, `"path":"vendors/other"`, `"path":"vendors/other","path":"vendors/hidden"`, 1),
		strings.Replace(raw, `"httpKeys":`, `"httpKeys":{},"httpKeys":`, 1),
	} {
		if _, _, err := ParseTolerant([]byte(broken)); err == nil {
			t.Fatal("ambiguous reference must reject reload and keep last good catalog")
		}
	}
}

func TestAutomationHTTPKeysBadOverridePreservesSharedEntry(t *testing.T) {
	for _, metadata := range []string{"", `,"unknown":true`} {
		for _, field := range []string{"key", "other"} {
			other := `{"id":"rogue","name":"rogue","owner":"team","entries":["flags"],"write":[]` + metadata + `,"httpKeys":{"flags":{"mount":"gatehouse","path":"vendors/factory","field":"` + field + `"}}}`
			raw := strings.Replace(automationHTTPKeysCatalog, `"automations":[`, `"automations":[`+other+`,`, 1)
			if _, err := Parse([]byte(raw)); err == nil {
				t.Fatal("shared default accepted as a private key")
			}
			c, dropped, err := ParseTolerant([]byte(raw))
			if err != nil || len(dropped) != 1 || dropped[0].Name != "rogue" || c.Automations() != 2 {
				t.Fatalf("rogue edit affected other users: %+v %v", dropped, err)
			}
			flags, err := c.Match("api.example.com", 443, "GET", "/flags/example-project", "automations")
			if err != nil || flags.Key.Path != "vendors/factory" {
				t.Fatalf("shared route lost: %+v %v", flags, err)
			}
			if _, ok := c.Automation("factory"); !ok {
				t.Fatal("Factory lost its grant")
			}
		}
	}
}

func TestAutomationHTTPKeysAmbiguousAliasKeepsLastGood(t *testing.T) {
	for _, invalidOwner := range []bool{false, true} {
		loader := &scriptedLoader{doc: automationHTTPKeysCatalog, version: 1}
		source, err := Open(context.Background(), loader.load)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		rejected := make(chan struct{}, 1)
		go source.Watch(ctx, time.Millisecond, loader.load, func(int, error) {
			select {
			case rejected <- struct{}{}:
			default:
			}
		})
		entry := `{"name":"broader","host":"other.example","pathPrefixes":["/"],"methods":["GET"],"header":"Authorization","placeholder":"__vault_KEY__","pools":["automations"],"key":{"mount":"gatehouse","path":"vendors/wet","field":"key"}}`
		raw := strings.Replace(automationHTTPKeysCatalog, `"entries":[`, `"entries":[`+entry+`,`, 1)
		if invalidOwner {
			raw = strings.Replace(raw, `"id":"wet"`, `"id":"wet","unknown":true`, 1)
		}
		loader.set(raw, 2, nil)
		waitFor(t, "ambiguous ownership refusal", func() bool {
			select {
			case <-rejected:
				return true
			default:
				return false
			}
		})
		cancel()
		if source.Version() != 1 || source.Current().Automations() != 2 || source.Current().HasHost("other.example", 443) {
			t.Fatal("ambiguous alias replaced the working catalog")
		}
	}
}

func TestAutomationHTTPKeysProfileListsAreUnordered(t *testing.T) {
	var doc map[string]any
	if err := json.Unmarshal([]byte(automationHTTPKeysCatalog), &doc); err != nil {
		t.Fatal(err)
	}
	pools := doc["pools"].([]any)
	pools[0].(map[string]any)["ceiling"] = "T1"
	doc["pools"] = append(pools, map[string]any{"name": "other", "namespace": "other", "serviceAccount": "worker", "identity": "cursor-automation", "ceiling": "T1"})
	entries := doc["entries"].([]any)
	flags, audit := entries[0].(map[string]any), entries[1].(map[string]any)
	flags["pools"], audit["pools"] = []string{"automations", "other"}, []string{"other", "automations"}
	flags["tier"], audit["tier"] = "T1", "T1"
	flags["requires"] = []string{group, "22222222-2222-2222-2222-222222222222"}
	audit["requires"] = []string{"22222222-2222-2222-2222-222222222222", group}
	raw, _ := json.Marshal(doc)
	if _, err := Parse(raw); err != nil {
		t.Fatalf("equivalent sets refused: %v", err)
	}
	if c, dropped, err := ParseTolerant(raw); err != nil || len(dropped) != 0 || c.Automations() != 2 {
		t.Fatalf("equivalent sets dropped: %+v %v", dropped, err)
	}
	audit["requires"] = []string{group}
	raw, _ = json.Marshal(doc)
	if _, err := Parse(raw); err == nil {
		t.Fatal("different groups accepted as equivalent")
	}
}

func BenchmarkAutomationHTTPKeysLoad(b *testing.B) {
	for _, n := range []int{1000, 10000} {
		b.Run(fmt.Sprint(n), func(b *testing.B) {
			var doc map[string]any
			_ = json.Unmarshal([]byte(automationHTTPKeysCatalog), &doc)
			doc["entries"] = doc["entries"].([]any)[:1]
			list := make([]any, n)
			for i := range n {
				list[i] = map[string]any{"id": fmt.Sprintf("worker-%d", i), "name": "worker", "owner": "team", "entries": []string{"flags"}, "write": []string{}, "httpKeys": map[string]any{"flags": KeyRef{Mount: "gatehouse", Path: fmt.Sprintf("vendors/worker-%d", i), Field: "key"}}}
			}
			doc["automations"] = list
			raw, _ := json.Marshal(doc)
			b.ResetTimer()
			for range b.N {
				c, d, err := ParseTolerant(raw)
				if err != nil || len(d) != 0 || c.Automations() != n {
					b.Fatalf("%d %v %v", c.Automations(), d, err)
				}
			}
		})
	}
}
