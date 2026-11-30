package mitm

import (
	"encoding/json"
	"net/http"
	"strconv"
	"time"

	"github.com/trmlabs/trm-gatehouse/internal/auditchain"
	"github.com/trmlabs/trm-gatehouse/internal/authorize"
	"github.com/trmlabs/trm-gatehouse/internal/brokercore"
	"github.com/trmlabs/trm-gatehouse/internal/httpcatalog"
	"github.com/trmlabs/trm-gatehouse/internal/ratelimit"
)

// settingsOperation names a settings request in its audit row.
const settingsOperation = "automation.settings"

// isSettingsRequest reports an origin-form request for the settings route,
// which a sidecar sends on the listener it already reaches the broker on.
func (p *Proxy) isSettingsRequest(r *http.Request) bool {
	return p.adapter.valid() && r.URL.Host == "" && r.URL.Path == httpcatalog.SettingsPath
}

// handleSettings serves GET httpcatalog.SettingsPath: the plain settings for the Automation behind the calling worker's run, and every refusal is a bare 403.
func (p *Proxy) handleSettings(w http.ResponseWriter, r *http.Request) {
	a := p.adapter
	bare := func(status int) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Length", "0")
		w.WriteHeader(status)
	}
	if r.Method != http.MethodGet || r.RequestURI != httpcatalog.SettingsPath || r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
		bare(http.StatusBadRequest)
		return
	}
	if p.rateLimit != nil && !isLoopbackPeer(r) {
		if d := p.rateLimit.Check(ratelimit.TierAuth, mitmIPKey(r)); !d.Allow {
			w.Header().Set("Retry-After", strconv.Itoa(max(1, int(d.RetryAfter.Seconds()))))
			bare(http.StatusTooManyRequests)
			return
		}
	}
	event := auditchain.Event{Event: auditchain.EventDenied, Method: http.MethodGet, Path: httpcatalog.SettingsPath, Operation: settingsOperation}
	deny := func(decision string) {
		event.Outcome, event.Decision, event.Status = "refused", decision, http.StatusForbidden
		if a.Audit.Record(event) != nil {
			bare(http.StatusServiceUnavailable)
			return
		}
		bare(http.StatusForbidden)
	}
	token, hint, err := brokercore.ParseProxyAuth(r)
	if err != nil {
		p.recordAuthFailure(r)
		deny("")
		return
	}
	peer, peerErr := peerFromContext(r.Context())
	scope, err := p.resolveScope(r.Context(), token, hint, peer, peerErr, false)
	if err != nil {
		p.recordIdentityFailure(r, err)
		if key := brokercore.DenialKey(err); key != nil {
			event.Kid, event.KidSHA256, event.Peer = key.Kid, key.KidSHA256, key.Peer
		}
		brokercore.DenialKnown(err).Fill(&event)
		decision := ""
		if reason := brokercore.DenialReason(err); reason != "" {
			decision = "identity_" + reason
		}
		if brokercore.DenialUnavailable(err) {
			// The sidecar asks again on any status but 403; an audit failure answers the same 503.
			event.Outcome, event.Decision, event.Status = "broker_unavailable", decision, http.StatusServiceUnavailable
			_ = a.Audit.Record(event)
			w.Header().Set("Retry-After", strconv.Itoa(int(p.identityRetry/time.Second)))
			bare(http.StatusServiceUnavailable)
			return
		}
		deny(decision)
		return
	}
	event.Pool, event.Agent, event.PodUID = scope.Pool, scope.AgentID, scope.WorkloadID
	if a.Audit.Admit() != nil {
		bare(http.StatusServiceUnavailable)
		return
	}
	pool, _ := a.Catalog.Current().Pool(scope.Pool)
	var verifier authorize.Verifier
	if a.Runner != nil {
		verifier = a.Runner
	}
	who, refusal := authorize.Resolve(r.Context(), pool, r.Header.Get(SessionHeader),
		authorize.Claims{Pod: scope.WorkloadID, ClaimedRun: scope.ClaimedRun, ClaimedAccount: scope.ClaimedAccount, AttestedRequester: scope.AttestedRequester}, verifier, a.Sessions)
	event.TokenSHA256, event.TokenID, event.RequesterKind = who.TokenSHA256, who.TokenID, who.Kind
	event.Run, event.ParentRun = who.Run, who.ParentRun
	event.Source, event.Automation, event.AutomationName, event.AutomationOwner = who.Source, who.Automation, who.AutomationName, who.AutomationOwner
	event.User, event.AgentIdentity = who.Identities()
	if refusal != "" {
		deny(refusal)
		return
	}
	settings := who.Settings()
	if settings == nil {
		settings = map[string]string{}
	}
	body, err := json.Marshal(struct {
		Settings map[string]string `json:"settings"`
	}{settings})
	if err != nil {
		bare(http.StatusInternalServerError)
		return
	}
	event.Event, event.Outcome, event.Status = auditchain.EventSettings, "served", http.StatusOK
	event.Requester, event.Settings = who.Audited(), auditchain.SettingsField(httpcatalog.SettingNames(settings))
	if a.Audit.Record(event) != nil {
		bare(http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}
