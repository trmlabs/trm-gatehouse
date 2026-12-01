package workloadidentity

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/trmlabs/trm-gatehouse/internal/brokercore"
)

// exited marks the worker container as exited, as the sidecar sees it while it stops.
func (f *poolFixture) exited() {
	f.pod["status"].(map[string]any)["containerStatuses"] = []any{map[string]any{"name": "agent", "imageID": "registry.example/worker@" + workerDigest,
		"restartCount": 0, "state": map[string]any{"terminated": map[string]any{"exitCode": 0}}}}
}

// A finished Pod is admitted while it is deleted and past its lifetime, carrying its run.
func TestAttestFinishedAdmitsAnExitedWorker(t *testing.T) {
	for name, change := range map[string]func(f *poolFixture){
		"still running phase": func(*poolFixture) {},
		"being deleted": func(f *poolFixture) {
			f.pod["metadata"].(map[string]any)["deletionTimestamp"] = time.Now().UTC().Format(time.RFC3339)
		},
		"past its lifetime": func(f *poolFixture) {
			f.pod["status"].(map[string]any)["startTime"] = time.Now().Add(-2 * time.Hour).UTC().Format(time.RFC3339)
		},
	} {
		f := setupPool(t)
		f.exited()
		f.pod["metadata"].(map[string]any)["annotations"] = map[string]any{brokercore.CursorRunAnnotation: "bc-1"}
		change(f)
		scope, err := f.r.AttestFinished(context.Background(), f.token(f.c), workerIP)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if scope.ClaimedRun != "bc-1" || scope.WorkloadID != "pod-uid" || scope.Pool != "database-developers" || !scope.NotAfter.Equal(time.Unix(f.c.Expires, 0)) {
			t.Errorf("%s: scope %+v", name, scope)
		}
	}
}

// The ordinary checks still hold, the worker must have exited, and a finished worker gets no ordinary session.
func TestAttestFinishedRefusals(t *testing.T) {
	for name, change := range map[string]func(f *poolFixture) netip.Addr{
		"worker still running": func(f *poolFixture) netip.Addr {
			f.pod["status"].(map[string]any)["containerStatuses"] = []any{map[string]any{"name": "agent", "imageID": "registry.example/worker@" + workerDigest,
				"restartCount": 0, "state": map[string]any{"running": map[string]any{}}}}
			return workerIP
		},
		"worker restarted": func(f *poolFixture) netip.Addr {
			f.pod["status"].(map[string]any)["containerStatuses"] = []any{map[string]any{"name": "agent", "imageID": "registry.example/worker@" + workerDigest,
				"restartCount": 1, "state": map[string]any{"running": map[string]any{}}}}
			return workerIP
		},
		"another address": func(*poolFixture) netip.Addr { return netip.MustParseAddr("10.244.0.77") },
		"replaced Pod": func(f *poolFixture) netip.Addr {
			f.pod["metadata"].(map[string]any)["uid"] = "new-pod-uid"
			return workerIP
		},
		"gone": func(f *poolFixture) netip.Addr { f.podStatus = 404; return workerIP },
		"pending": func(f *poolFixture) netip.Addr {
			f.pod["status"].(map[string]any)["phase"] = "Pending"
			return workerIP
		},
		"completed, its address free for another Pod": func(f *poolFixture) netip.Addr {
			f.pod["status"].(map[string]any)["phase"] = "Succeeded"
			return workerIP
		},
		"failed": func(f *poolFixture) netip.Addr {
			f.pod["status"].(map[string]any)["phase"] = "Failed"
			return workerIP
		},
		"swapped image": func(f *poolFixture) netip.Addr {
			f.pod["status"].(map[string]any)["containerStatuses"].([]any)[0].(map[string]any)["imageID"] = "registry.example/worker@" + otherDigest
			return workerIP
		},
		"binding names no container": func(f *poolFixture) netip.Addr { f.r.config.Bindings[0].ContainerName = ""; return workerIP },
	} {
		f := setupPool(t)
		f.exited()
		peer := change(f)
		if scope, err := f.r.AttestFinished(context.Background(), f.token(f.c), peer); err == nil {
			t.Errorf("%s: admitted %+v", name, scope)
		}
	}
	f := setupPool(t)
	f.exited()
	if scope, err := f.r.Attest(context.Background(), f.token(f.c), workerIP); err == nil {
		t.Errorf("exited worker got a session: %+v", scope)
	}
}
