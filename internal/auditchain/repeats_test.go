package auditchain

import (
	"strings"
	"testing"
)

func repeatsEvent() Event {
	return Event{Event: EventDeniedRepeats, Pool: "cursor", Outcome: "unlisted", Session: "0123456789abcdef01234567", Target: "api.example.com:443",
		Method: "POST", Path: "/aiserver.v1.Service/{id}", Status: 403, Repeats: 41, FirstSeen: "2026-11-28T03:00:00Z", LastSeen: "2026-11-28T03:00:59.25Z"}
}

// Only a denied_repeats event carries a count and window, and it needs a positive count and canonical UTC times in order.
func TestRepeatFieldsOnlyOnDeniedRepeats(t *testing.T) {
	if err := repeatsEvent().Validate(); err != nil {
		t.Fatalf("valid repeats event: %v", err)
	}
	for name, edit := range map[string]func(*Event){
		"zero count":          func(e *Event) { e.Repeats = 0 },
		"negative count":      func(e *Event) { e.Repeats = -1 },
		"no first seen":       func(e *Event) { e.FirstSeen = "" },
		"not UTC":             func(e *Event) { e.LastSeen = "2026-11-28T03:00:59-08:00" },
		"not canonical":       func(e *Event) { e.FirstSeen = "2026-11-28T03:00:00.000Z" },
		"last before first":   func(e *Event) { e.LastSeen = "2026-11-28T02:59:59Z" },
		"free text":           func(e *Event) { e.FirstSeen = "yesterday" },
		"count on a denied":   func(e *Event) { e.Event = EventDenied },
		"window on a request": func(e *Event) { e.Event, e.Repeats = EventHTTPRequest, 0 },
	} {
		e := repeatsEvent()
		edit(&e)
		if e.Validate() == nil {
			t.Errorf("%s: accepted %+v", name, e)
		}
	}
}

// Editing a folded count or its window fails verification.
func TestRepeatFieldEditsAreDetected(t *testing.T) {
	f := newFixture(t)
	if err := f.chain.Record(repeatsEvent()); err != nil {
		t.Fatal(err)
	}
	f.checkpoint(t)
	out := f.out.String()
	if report := verify(t, f.verifier(), out); len(report.Findings) != 0 {
		t.Fatalf("untouched trail: %v", kinds(report))
	}
	for name, edit := range map[string][2]string{
		"count":      {`"repeats":41`, `"repeats":1`},
		"first seen": {`"firstSeen":"2026-11-28T03:00:00Z"`, `"firstSeen":"2026-11-28T03:00:30Z"`},
		"last seen":  {`"lastSeen":"2026-11-28T03:00:59.25Z"`, `"lastSeen":"2026-11-28T03:00:01Z"`},
	} {
		if !strings.Contains(out, edit[0]) {
			t.Fatalf("%s: row lacks %s", name, edit[0])
		}
		if report := verify(t, f.verifier(), strings.Replace(out, edit[0], edit[1], 1)); !hasKind(report, FindingEdit) {
			t.Errorf("%s edit not detected: %v", name, kinds(report))
		}
	}
}
