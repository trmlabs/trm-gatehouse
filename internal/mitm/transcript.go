package mitm

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"strconv"
	"time"

	"github.com/trmlabs/trm-gatehouse/internal/auditchain"
	"github.com/trmlabs/trm-gatehouse/internal/brokercore"
	"github.com/trmlabs/trm-gatehouse/internal/ratelimit"
	"github.com/trmlabs/trm-gatehouse/internal/transcripts"
)

// transcriptOperation names a transcript hand-off in its audit row.
const transcriptOperation = "run.transcripts"

// TranscriptStore keeps a finished run's transcripts; Put returns transcripts.ErrExists for a Pod already stored.
type TranscriptStore interface {
	Put(ctx context.Context, name string, body io.Reader, size int64) error
}

func (a *HeaderAdapter) maxTranscriptBytes() int64 {
	if a.MaxTranscriptBytes > 0 {
		return a.MaxTranscriptBytes
	}
	return transcripts.DefaultMaxBytes
}

// isTranscriptRequest reports an origin-form request for the transcript route on a broker that keeps transcripts.
func (p *Proxy) isTranscriptRequest(r *http.Request) bool {
	return p.adapter.valid() && p.adapter.Transcripts != nil && r.URL.Host == "" && r.URL.Path == transcripts.Path
}

// handleTranscript stores a finished worker's transcripts under the run its live Pod was started for; nothing in the request names the run.
func (p *Proxy) handleTranscript(w http.ResponseWriter, r *http.Request) {
	a := p.adapter
	bare := func(status int) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Length", "0")
		w.Header().Set("Connection", "close")
		w.WriteHeader(status)
	}
	if r.Method != http.MethodPost || r.RequestURI != transcripts.Path || r.Header.Get("Content-Type") != transcripts.ContentType ||
		len(r.TransferEncoding) != 0 || r.ContentLength <= 0 {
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
	event := auditchain.Event{Event: auditchain.EventDenied, Method: http.MethodPost, Path: transcripts.Path, Operation: transcriptOperation}
	answer := func(decision string, status int) {
		event.Outcome, event.Decision, event.Status = "refused", decision, status
		if a.Audit.Record(event) != nil {
			bare(http.StatusServiceUnavailable)
			return
		}
		bare(status)
	}
	token, _, err := brokercore.ParseProxyAuth(r)
	if err != nil {
		p.recordAuthFailure(r)
		answer("", http.StatusForbidden)
		return
	}
	peer, peerErr := peerFromContext(r.Context())
	scope, err := p.resolveFinished(r.Context(), token, peer, peerErr)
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
			event.Outcome, event.Decision, event.Status = "broker_unavailable", decision, http.StatusServiceUnavailable
			_ = a.Audit.Record(event)
			w.Header().Set("Retry-After", strconv.Itoa(int(p.identityRetry/time.Second)))
			bare(http.StatusServiceUnavailable)
			return
		}
		answer(decision, http.StatusForbidden)
		return
	}
	event.Pool, event.Agent, event.PodUID, event.WorkloadIdentity, event.Run = scope.Pool, scope.AgentID, scope.WorkloadID, scope.WorkloadID, scope.ClaimedRun
	if a.Audit.Admit() != nil {
		bare(http.StatusServiceUnavailable)
		return
	}
	name := transcripts.ObjectName(scope.ClaimedRun, scope.WorkloadID)
	if name == "" {
		event.Run = ""
		answer("no_run", http.StatusForbidden)
		return
	}
	if r.ContentLength > a.maxTranscriptBytes() {
		answer("too_large", http.StatusRequestEntityTooLarge)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), transcripts.UploadTimeout)
	defer cancel()
	started := time.Now()
	err = a.Transcripts.Put(ctx, name, r.Body, r.ContentLength)
	event.Duration = time.Since(started).Milliseconds()
	switch {
	case errors.Is(err, transcripts.ErrExists):
		// A retry after a lost answer finds its own object: this row accounts for it.
		event.Event, event.Outcome, event.Decision, event.Status = auditchain.EventTranscript, "already_stored", "already_stored", http.StatusConflict
		if a.Audit.Record(event) != nil {
			bare(http.StatusServiceUnavailable)
			return
		}
		bare(http.StatusConflict)
	case err != nil:
		p.logger.Warn("run transcripts not stored", "pool", scope.Pool, "pod", scope.WorkloadID, "error", err.Error())
		event.Outcome, event.Status = "store_unavailable", http.StatusServiceUnavailable
		if err := a.Audit.Record(event); err != nil {
			p.logger.Warn("run transcript refusal not audited", "pool", scope.Pool, "pod", scope.WorkloadID, "error", err.Error())
		}
		bare(http.StatusServiceUnavailable)
	default:
		event.Event, event.Outcome, event.Status = auditchain.EventTranscript, "stored", http.StatusCreated
		if a.Audit.Record(event) != nil {
			bare(http.StatusServiceUnavailable)
			return
		}
		bare(http.StatusCreated)
	}
}

// resolveFinished admits only a pool Pod whose worker has exited, through the attestor; token review never vouches for one.
func (p *Proxy) resolveFinished(ctx context.Context, token string, peer netip.Addr, peerErr error) (*brokercore.ProxyScope, error) {
	finished, ok := p.attestor.(brokercore.FinishedAttestor)
	if !ok || peerErr != nil || !peer.IsValid() {
		return nil, brokercore.ErrInvalidSession
	}
	scope, err := finished.AttestFinished(ctx, token, peer)
	if err != nil || scope == nil {
		reason := brokercore.DenialReason(err)
		p.logRefusal(reason, brokercore.DenialKey(err))
		if reason == "" {
			if known := brokercore.DenialKnown(err); known != nil {
				return nil, brokercore.WithDenialContext(brokercore.ErrInvalidSession, *known)
			}
			return nil, brokercore.ErrInvalidSession
		}
		return nil, err
	}
	if !listenerAdmits(connKinds(ctx), scope) {
		p.logRefusal(reasonListenerKind, nil)
		return nil, brokercore.Denied(reasonListenerKind)
	}
	return scope, nil
}
