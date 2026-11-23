package httpcatalog

import (
	"testing"
)

const servicePrefix = "registry.example.com/example-project/example-service/"

// serviceCatalog adds one service-token harness and its pool to the shared harness catalog.
func serviceCatalog() map[string]any {
	c := harnessCatalog()
	c["harnesses"] = append(c["harnesses"].([]any), map[string]any{"name": "example-service",
		"trustDomain":   harnessAt(c, 0)["trustDomain"],
		"identity":      map[string]any{"kind": "service-token", "namespaces": []any{"example-service"}, "imagePrefix": servicePrefix},
		"path":          map[string]any{"kind": "direct"},
		"authorization": map[string]any{"mode": "pool", "poolName": "example-service"},
		"client":        map[string]any{"proxyEnv": "HTTPS_PROXY", "caFileEnv": "SSL_CERT_FILE"}})
	c["pools"] = append(c["pools"].([]any), map[string]any{"name": "example-service", "namespace": "example-service", "serviceAccount": "example-service"})
	return c
}

func TestServiceTokenHarnessLoadsAndShapesItsProfile(t *testing.T) {
	catalog, err := parseCatalog(t, serviceCatalog())
	if err != nil {
		t.Fatal(err)
	}
	pool, ok := catalog.Pool("example-service")
	p := pool.Profile()
	if !ok || !p.Explicit || p.Identity.Kind != IdentityServiceToken || p.Identity.OwnerKind != "" || p.Identity.ImagePrefix != servicePrefix ||
		p.Path.Kind != PathDirect || p.Authorization.Mode != AuthorizePool || p.RequesterKind() != "" {
		t.Fatalf("profile %+v", p)
	}
	c := serviceCatalog()
	id := harnessAt(c, 3)["identity"].(map[string]any)
	delete(id, "imagePrefix")
	id["imageDigests"] = []any{digestA}
	if _, err := parseCatalog(t, c); err != nil {
		t.Fatalf("a service pinned by digest refused: %v", err)
	}
}

func TestServiceTokenHarnessIsClosedByDefault(t *testing.T) {
	identity := func(c map[string]any) map[string]any { return harnessAt(c, 3)["identity"].(map[string]any) }
	cases := map[string]func(c map[string]any){
		"an owner kind":      func(c map[string]any) { identity(c)["ownerKind"] = "ReplicaSet" },
		"no images":          func(c map[string]any) { delete(identity(c), "imagePrefix") },
		"a prefix too broad": func(c map[string]any) { identity(c)["imagePrefix"] = "registry.example.com/" },
		"a prefix without /": func(c map[string]any) {
			identity(c)["imagePrefix"] = "registry.example.com/example-project/example-service"
		},
		"no namespace":        func(c map[string]any) { identity(c)["namespaces"] = []any{} },
		"a sidecar path":      func(c map[string]any) { harnessAt(c, 3)["path"] = map[string]any{"kind": "sidecar"} },
		"a shared proxy path": func(c map[string]any) { harnessAt(c, 3)["path"] = map[string]any{"kind": "shared-proxy"} },
		"a cross-cluster path": func(c map[string]any) {
			harnessAt(c, 3)["path"] = map[string]any{"kind": "direct", "crossCluster": true}
		},
		"a requester":          func(c map[string]any) { identity(c)["requester"] = map[string]any{"kind": "pod-annotation"} },
		"person authorization": func(c map[string]any) { harnessAt(c, 3)["authorization"].(map[string]any)["mode"] = "person" },
		"a namespace the pool does not use": func(c map[string]any) {
			identity(c)["namespaces"] = []any{"other-service"}
		},
		"an overlapping prefix": func(c map[string]any) {
			identity(c)["imagePrefix"] = "registry.example.com/example-project/"
			harnessAt(c, 2)["identity"].(map[string]any)["imagePrefix"] = "registry.example.com/example-project/example-service/"
			delete(harnessAt(c, 2)["identity"].(map[string]any), "imageDigests")
		},
	}
	for name, mutate := range cases {
		c := serviceCatalog()
		mutate(c)
		if _, err := parseCatalog(t, c); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// A prefix and the direct path stay closed to every other kind.
func TestImagePrefixAndDirectPathStayClosedToOtherKinds(t *testing.T) {
	for i, kind := range []string{"pod-token", "session-jwt"} {
		c := harnessCatalog()
		harnessAt(c, i)["identity"].(map[string]any)["imagePrefix"] = "registry.example.com/example-project/cursor/"
		if _, err := parseCatalog(t, c); err == nil {
			t.Errorf("a %s harness took an image prefix", kind)
		}
		c = harnessCatalog()
		harnessAt(c, i)["path"] = map[string]any{"kind": "direct"}
		if _, err := parseCatalog(t, c); err == nil {
			t.Errorf("a %s harness took the direct path", kind)
		}
	}
}
