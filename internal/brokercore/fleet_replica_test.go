package brokercore

import (
	"errors"
	"testing"
)

func TestFleetReplicaNameNeedsThePodName(t *testing.T) {
	env := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	if _, err := FleetReplicaName(env(map[string]string{"DATABASE_URL": "postgres://x", "GATEHOUSE_AUDIT_REPLICA": "gatehouse-0"})); !errors.Is(err, ErrFleetReplicaName) {
		t.Fatalf("fleet fell back: %v", err)
	}
	if name, err := FleetReplicaName(env(map[string]string{"DATABASE_URL": "postgres://x", "GATEHOUSE_REPLICA": "gatehouse-1", "GATEHOUSE_AUDIT_REPLICA": "gatehouse-0"})); err != nil || name != "gatehouse-1" {
		t.Fatalf("fleet name %q %v", name, err)
	}
	if _, err := FleetReplicaName(env(map[string]string{"DATABASE_URL_FILE": "/run/secrets/store-url", "GATEHOUSE_AUDIT_REPLICA": "gatehouse-0"})); !errors.Is(err, ErrFleetReplicaName) {
		t.Fatalf("file-based store fell back: %v", err)
	}
	if name, err := FleetReplicaName(env(map[string]string{"GATEHOUSE_AUDIT_REPLICA": "gatehouse-0"})); err != nil || name != "gatehouse-0" {
		t.Fatalf("single broker name %q %v", name, err)
	}
}
