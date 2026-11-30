package workloadidentity

import (
	"context"
	"strings"
	"testing"

	"github.com/trmlabs/trm-gatehouse/internal/brokercore"
)

// setupArgoService is the service fixture with its binding naming an Argo CD Application instead of an account UID.
func setupArgoService(t *testing.T) *poolFixture {
	t.Helper()
	f := setupService(t)
	f.r.config.Bindings[0].ServiceAccountUID, f.r.config.Bindings[0].ArgoApplication = "", "example-app"
	return f
}

func (f *poolFixture) annotations() map[string]any {
	return f.account["metadata"].(map[string]any)["annotations"].(map[string]any)
}

func TestArgoManagedServiceAdmittedByNameWhileLiveAndTracked(t *testing.T) {
	f := setupArgoService(t)
	if scope, err := f.r.Attest(context.Background(), f.token(f.c), workerIP); err != nil || scope.Pool != "example-runtime" {
		t.Fatalf("Argo-managed account refused: %+v %v", scope, err)
	}
}

func TestArgoManagedServiceRefusals(t *testing.T) {
	reason := map[string]string{"recreated account has a new UID": "account_uid_mismatch", "deleted account": "account_unreadable", "unreadable account": "account_unreadable"}
	cases := map[string]func(f *poolFixture){
		"recreated account has a new UID": func(f *poolFixture) { f.account["metadata"].(map[string]any)["uid"] = "new-account-uid" },
		"deleted account":                 func(f *poolFixture) { f.accountSt = 404 },
		"no tracking annotation":          func(f *poolFixture) { delete(f.annotations(), "argocd.argoproj.io/tracking-id") },
		"another application": func(f *poolFixture) {
			f.annotations()["argocd.argoproj.io/tracking-id"] = "other-app:/ServiceAccount:pool/worker"
		},
		"application prefix lookalike": func(f *poolFixture) {
			f.annotations()["argocd.argoproj.io/tracking-id"] = "example-app-evil:/ServiceAccount:pool/worker"
		},
		"another object": func(f *poolFixture) {
			f.annotations()["argocd.argoproj.io/tracking-id"] = "example-app:apps/Deployment:pool/worker"
		},
		"another account's id": func(f *poolFixture) {
			f.annotations()["argocd.argoproj.io/tracking-id"] = "example-app:/ServiceAccount:pool/intruder"
		},
		"unreadable account": func(f *poolFixture) { f.accountSt = 403 },
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			f := setupArgoService(t)
			change(f)
			want := reason[name]
			if want == "" {
				want = "account_not_argo_managed"
			}
			if scope, err := f.r.Attest(context.Background(), f.token(f.c), workerIP); err == nil || scope != nil || brokercore.DenialUnavailable(err) || brokercore.DenialReason(err) != want {
				t.Fatalf("admitted, retryable or wrong reason (want %s): %+v %v", want, scope, err)
			}
		})
	}
	t.Run("token of another UID", func(t *testing.T) {
		f := setupArgoService(t)
		c := f.c
		c.Kubernetes.ServiceAccount.UID = "old-account-uid"
		if scope, err := f.r.Attest(context.Background(), f.token(c), workerIP); err == nil || scope != nil || brokercore.DenialUnavailable(err) || brokercore.DenialReason(err) != "account_uid_mismatch" {
			t.Fatalf("a deleted account's token admitted or retryable: %+v", scope)
		}
	})
	t.Run("API outage is retryable", func(t *testing.T) {
		f := setupArgoService(t)
		f.accountSt = 503
		_, err := f.r.Attest(context.Background(), f.token(f.c), workerIP)
		if brokercore.DenialReason(err) != "account_lookup_unavailable" || !brokercore.DenialUnavailable(err) {
			t.Fatalf("outage: %v", err)
		}
	})
	t.Run("a UID binding is unchanged", func(t *testing.T) {
		f := setupService(t)
		f.accountSt = 500
		if _, err := f.r.Attest(context.Background(), f.token(f.c), workerIP); err != nil {
			t.Fatalf("UID binding read the account: %v", err)
		}
	})
}

func TestArgoApplicationBindingValidation(t *testing.T) {
	good := Binding{Namespace: "pool", ServiceAccount: "worker", AgentID: "a", VaultID: "v", Service: true, ImageDigests: []string{workerDigest}, Pool: "example-runtime", ArgoApplication: "example-app"}
	// Each case is valid but for argoApplication, so only the Argo rules can refuse it.
	for name, mutate := range map[string]func(b *Binding){
		"not a service":       func(b *Binding) { b.Service, b.Pool, b.ImageDigests = false, "", nil },
		"with an account UID": func(b *Binding) { b.ServiceAccountUID = "uid" },
		"remote domain":       func(b *Binding) { b.TrustDomain = "workers" },
		"colon in the name":   func(b *Binding) { b.ArgoApplication = "a:b" },
	} {
		t.Run(name, func(t *testing.T) {
			f := setupService(t)
			c := f.r.config
			c.TrustDomains = []TrustDomain{newRemotePods(t).td}
			b := good
			mutate(&b)
			c.Bindings = []Binding{b}
			if _, err := New(c, &fakeStore{status: "active", role: "proxy"}); err == nil || !strings.Contains(err.Error(), "argoApplication") {
				t.Fatalf("not refused by the Argo rules: %v", err)
			}
		})
	}
	f := setupService(t)
	c := f.r.config
	c.Bindings = []Binding{good}
	if _, err := New(c, &fakeStore{status: "active", role: "proxy"}); err != nil {
		t.Fatalf("a valid Argo-managed binding refused: %v", err)
	}
}
