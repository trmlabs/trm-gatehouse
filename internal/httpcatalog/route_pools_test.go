package httpcatalog

import (
	"errors"
	"strings"
	"testing"
)

const routePools = `"pools":[{"name":"pool-a","namespace":"a","serviceAccount":"w"},{"name":"pool-b","namespace":"b","serviceAccount":"w"},
	{"name":"pool-c","namespace":"c","serviceAccount":"w"}]`

func routeEntry(name, pools, methods string) string {
	return strings.NewReplacer(`"name":"serpapi"`, `"name":"`+name+`"`, `"pools":["pool-a"]`, `"pools":`+pools, `["get"]`, methods).Replace(validEntry)
}

func TestHeaderRoutesAreUniquePerPool(t *testing.T) {
	doc := `{` + routePools + `,"entries":[` + routeEntry("serpapi", `["pool-a"]`, `["get"]`) + `,` + routeEntry("serpapi-b", `["pool-b"]`, `["post"]`) + `]}`
	c, err := Parse([]byte(doc))
	if err != nil {
		t.Fatalf("two pools on one route: %v", err)
	}
	for _, tc := range []struct {
		method, path, pool, want string
		err                      error
	}{
		{"GET", "/search", "pool-a", "serpapi", nil},
		{"POST", "/search/json", "pool-b", "serpapi-b", nil},
		{"POST", "/account/me", "pool-a", "serpapi", ErrMethod},
		{"GET", "/account/me", "pool-b", "serpapi-b", ErrMethod},
		{"GET", "/search", "pool-c", "serpapi", ErrPool},
		{"GET", "/searchable", "pool-a", "", ErrUnlisted},
	} {
		e, err := c.Match("serpapi.com", 443, tc.method, tc.path, tc.pool)
		got := ""
		if e != nil {
			got = e.Name
		}
		if !errors.Is(err, tc.err) || got != tc.want {
			t.Errorf("%s %s as %s: got %q %v", tc.method, tc.path, tc.pool, got, err)
		}
	}

	shared := `{` + routePools + `,"entries":[` + routeEntry("serpapi", `["pool-a"]`, `["get"]`) + `,` + routeEntry("serpapi-b", `["pool-b","pool-a"]`, `["get"]`)
	if _, err := Parse([]byte(shared + `]}`)); err == nil || !strings.Contains(err.Error(), "share a route in one pool") {
		t.Fatalf("two entries on one route for pool-a: %v", err)
	}
	other := strings.Replace(entryNamed("other", "other.example.com"), `"pools":["pool-a"]`, `"pools":["pool-c"]`, 1)
	c, dropped, err := ParseTolerant([]byte(shared + `,` + other + `]}`))
	if err != nil || entryNames(c) != "other" || droppedNames(dropped) != "entry:serpapi,entry:serpapi-b" {
		t.Fatalf("tolerant load of a repeat in one pool: kept %q, dropped %q, %v", entryNames(c), droppedNames(dropped), err)
	}
	if _, err := Parse([]byte(`{` + routePools + `,"entries":[` + routeEntry("serpapi", `["pool-a","pool-a"]`, `["get"]`) + `]}`)); err != nil {
		t.Fatalf("an entry naming its pool twice: %v", err)
	}
	c, dropped, err = ParseTolerant([]byte(doc))
	if err != nil || entryNames(c) != "serpapi,serpapi-b" || len(dropped) != 0 {
		t.Fatalf("tolerant load of one route in two pools: kept %q, dropped %q, %v", entryNames(c), droppedNames(dropped), err)
	}
}

func TestOtherKindsKeepRoutesCatalogWide(t *testing.T) {
	pools := strings.Replace(gcpPools, `]`, `,{"name":"claude-b","namespace":"n","serviceAccount":"claude","identity":"claude-session","ccpoolID":"ccpool_def","ceiling":"T1"}]`, 1)
	twin := strings.NewReplacer(`"name":"bq-cases"`, `"name":"bq-twin"`, `"pools":["claude"]`, `"pools":["claude-b"]`).Replace(bqEntry)
	if _, err := Parse([]byte(`{` + pools + `,"entries":[` + bqEntry + `]}`)); err != nil {
		t.Fatalf("control: %v", err)
	}
	if _, err := Parse([]byte(`{` + pools + `,"entries":[` + bqEntry + `,` + twin + `]}`)); err == nil || !strings.Contains(err.Error(), "share a route") {
		t.Fatalf("gcp entries sharing a route across pools: %v", err)
	}
}
