package cmd

import (
	"bytes"
	"strings"
	"testing"

	"github.com/trmlabs/trm-gatehouse/internal/httpcatalog"
)

const exampleCatalogYAML = `pools:
  - {name: cursor, namespace: example-agents, serviceAccount: example-worker}
entries:
  - name: examplecore
    kind: postgres
    host: p.abc.db.postgresbridge.com
    pools: [cursor]
    postgres: {database: app, mount: database, role: staging.us.example.app-readonly}
  - name: serpapi
    host: serpapi.com
    pathPrefixes: [/search]
    methods: [GET]
    header: X-Api-Key
    placeholder: __vault_SERPAPI_KEY__
    key: {mount: gatehouse, path: vendors/serpapi, field: key}
    pools: [cursor]
`

func TestBrokerCatalogValidate(t *testing.T) {
	httpcatalog.Environment.Store("staging")
	t.Cleanup(func() { httpcatalog.Environment.Store("") })
	var out bytes.Buffer
	if err := validateBrokerCatalog([]byte(exampleCatalogYAML), []string{".postgresbridge.com", "serpapi.com"}, true, &out); err != nil {
		t.Fatal(err)
	}
	if got := out.String(); got != "valid: pools=1 postgres=1 http=1\n" {
		t.Fatalf("summary %q", got)
	}
	for name, tc := range map[string]struct {
		doc      string
		suffixes []string
		pools    bool
	}{
		"wildcard host":   {strings.Replace(exampleCatalogYAML, "host: serpapi.com", "host: '*.serpapi.com'", 1), nil, false},
		"undefined pool":  {strings.Replace(exampleCatalogYAML, "pools: [cursor]\n    postgres", "pools: [ci]\n    postgres", 1), nil, false},
		"outside domains": {exampleCatalogYAML, []string{".postgresbridge.com"}, false},
		"pools required":  {strings.Replace(exampleCatalogYAML, "pools:\n  - {name: cursor, namespace: example-agents, serviceAccount: example-worker}\n", "", 1), nil, true},
		"unknown field":   {exampleCatalogYAML + "    insecure: true\n", nil, false},
		"not yaml":        {"entries: [", nil, false},
	} {
		if err := validateBrokerCatalog([]byte(tc.doc), tc.suffixes, tc.pools, &bytes.Buffer{}); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

// validate runs the broker's own parser, so an unknown kind or a role outside --environment is refused.
func TestBrokerCatalogValidateUsesTheBrokerParser(t *testing.T) {
	t.Cleanup(func() { httpcatalog.Environment.Store("") })
	var out bytes.Buffer
	httpKind := []byte(`{"entries":[{"name":"serpapi","kind":"http","host":"serpapi.com","pathPrefixes":["/search"],"methods":["GET"],"header":"X-Api-Key","placeholder":"__vault_SERPAPI_KEY__","key":{"mount":"gatehouse","path":"vendors/serpapi","field":"key"},"pools":["pool-a"]}]}`)
	if err := validateBrokerCatalog(httpKind, nil, false, &out); err == nil || !strings.Contains(err.Error(), "unknown kind") {
		t.Fatalf("kind http: %v", err)
	}
	if err := catalogEnvironment(func(string) string { return "staging" }); err != nil {
		t.Fatal(err)
	}
	prodRole := []byte(`{"entries":[{"name":"app","kind":"postgres","host":"p.abc.db.postgresbridge.com","pools":["pool-a"],"postgres":{"database":"app","mount":"database","role":"prod.us.example.app-readonly"}}]}`)
	if err := validateBrokerCatalog(prodRole, nil, false, &out); err == nil {
		t.Fatal("a prod role validated for staging")
	}
	if err := catalogEnvironment(func(string) string { return "Staging!" }); err == nil {
		t.Fatal("malformed environment accepted")
	}
}

const identityCatalogYAML = `pools:
  - {name: claude, namespace: example-agents, serviceAccount: example-worker, identity: claude-session, ccpoolID: ccpool_abc, ceiling: T1}
entries:
  - name: example-svc
    kind: gcp
    host: svc.example.com
    tier: T1
    requires: ["22222222-2222-2222-2222-222222222222"]
    placeholder: __vault_GCP__
    pools: [claude]
    pathPrefixes: [/api/]
    gcp:
      serviceAccount: example-svc-caller@example-analytics.iam.gserviceaccount.com
      audience: https://svc.example.com
`

// An identity entry needs one service account and one audience, and a non-Google host.
func TestBrokerCatalogValidateGCPIdentity(t *testing.T) {
	var out bytes.Buffer
	if err := validateBrokerCatalog([]byte(identityCatalogYAML), []string{".example.com"}, true, &out); err != nil {
		t.Fatal(err)
	}
	if got := out.String(); got != "valid: pools=1 gcp=1\n" {
		t.Fatalf("summary %q", got)
	}
	for name, doc := range map[string]string{
		"audience with scopes":      strings.Replace(identityCatalogYAML, "      audience:", "      scopes: [https://www.googleapis.com/auth/cloud-platform]\n      audience:", 1),
		"audience with bucket":      strings.Replace(identityCatalogYAML, "      audience:", "      bucket: example-agent-files\n      audience:", 1),
		"audience with role":        strings.Replace(identityCatalogYAML, "      audience:", "      role: roles/storage.objectViewer\n      audience:", 1),
		"empty audience":            strings.Replace(identityCatalogYAML, "audience: https://svc.example.com", `audience: ""`, 1),
		"audience on a Google host": strings.Replace(identityCatalogYAML, "host: svc.example.com", "host: iamcredentials.googleapis.com", 1),
	} {
		if err := validateBrokerCatalog([]byte(doc), nil, false, &bytes.Buffer{}); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

const artifactoryCatalogYAML = `pools:
  - {name: claude, namespace: example-agents, serviceAccount: example-worker, identity: claude-session, ccpoolID: ccpool_abc, ceiling: T1}
entries:
  - name: npm-read
    kind: artifactory
    host: artifactory.example.com
    tier: T0
    placeholder: __vault_ARTIFACTORY__
    pools: [claude]
    pathPrefixes: [/artifactory/api/npm/npm-virtual/]
    artifactory:
      serviceAccount: gatehouse-broker@example-project.iam.gserviceaccount.com
      audience: https://artifactory.example.com
      providerName: gatehouse
`

// An artifactory entry is read-only and may be T0; a write method or a missing provider is refused.
func TestBrokerCatalogValidateArtifactory(t *testing.T) {
	var out bytes.Buffer
	if err := validateBrokerCatalog([]byte(artifactoryCatalogYAML), []string{".example.com"}, true, &out); err != nil {
		t.Fatal(err)
	}
	if got := out.String(); got != "valid: pools=1 artifactory=1\n" {
		t.Fatalf("summary %q", got)
	}
	for name, doc := range map[string]string{
		"a write method":      strings.Replace(artifactoryCatalogYAML, "    pathPrefixes:", "    methods: [GET, PUT]\n    pathPrefixes:", 1),
		"no provider":         strings.Replace(artifactoryCatalogYAML, "providerName: gatehouse", `providerName: ""`, 1),
		"a Google host":       strings.Replace(artifactoryCatalogYAML, "host: artifactory.example.com", "host: storage.googleapis.com", 1),
		"no path prefix":      strings.Replace(artifactoryCatalogYAML, "    pathPrefixes: [/artifactory/api/npm/npm-virtual/]\n", "", 1),
		"settings without it": strings.Replace(artifactoryCatalogYAML, "kind: artifactory", "kind: gcp", 1),
	} {
		if err := validateBrokerCatalog([]byte(doc), nil, false, &bytes.Buffer{}); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}
