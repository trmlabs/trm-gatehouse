package auditchain

import (
	"bytes"
	"context"
	"testing"
)

func TestOnRecordSeesWrittenEventsOnly(t *testing.T) {
	var seen []Event
	chain, err := New(context.Background(), Options{Out: &bytes.Buffer{}, Replica: "broker-0", Keys: newTestKeys(t), Signer: newTestSigner(t), Boots: newMemBoots(), OnRecord: func(e Event) { seen = append(seen, e) }})
	if err != nil {
		t.Fatal(err)
	}
	if err := chain.Record(Event{Event: EventDenied, Outcome: "pool"}); err != nil {
		t.Fatal(err)
	}
	if err := chain.Record(Event{Event: "bogus"}); err == nil {
		t.Fatal("invalid event was accepted")
	}
	if len(seen) != 1 || seen[0].Outcome != "pool" {
		t.Fatalf("OnRecord saw %+v, want the one written event", seen)
	}
}
