package mitm

import (
	"encoding/json"
	"net/http"

	"github.com/trmlabs/trm-gatehouse/internal/auditchain"
	"github.com/trmlabs/trm-gatehouse/internal/httpcatalog"
)

// answerCursorExchange answers the worker's key exchange with the placeholder as both tokens, so its later calls carry only the placeholder.
func (p *Proxy) answerCursorExchange(w http.ResponseWriter, event auditchain.Event, entry *httpcatalog.Entry) {
	admitted := event
	admitted.Event, admitted.Outcome = auditchain.EventHTTPRequest, "admitted"
	if err := p.adapter.Audit.Record(admitted); err != nil {
		refuse(w, "audit_unavailable")
		return
	}
	body, _ := json.Marshal(map[string]string{"accessToken": entry.Placeholder, "refreshToken": entry.Placeholder})
	done := event
	done.Event, done.Outcome, done.Status = auditchain.EventHTTPResponse, "completed", http.StatusOK
	_ = p.adapter.Audit.Record(done)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}
