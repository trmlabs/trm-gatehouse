package mitm

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/trmlabs/trm-gatehouse/internal/auditchain"
	"github.com/trmlabs/trm-gatehouse/internal/brokercore"
	"github.com/trmlabs/trm-gatehouse/internal/decoy"
	"github.com/trmlabs/trm-gatehouse/internal/httpcatalog"
	"github.com/trmlabs/trm-gatehouse/internal/injection"
)

const (
	// slackSocketLifetime ends a socket so the worker reconnects through a fresh identity check and connections.open.
	slackSocketLifetime = time.Hour
	// slackSocketPending bounds envelopes given to a worker and not yet acknowledged; past it the socket ends.
	slackSocketPending = 1024
	// slackSocketMaxInbound bounds one message from Slack, below the entry's response limit.
	slackSocketMaxInbound = 16 << 20
	slackOpenMaxBytes     = 4 << 10
	slackOpenAnswerBytes  = 64 << 10
)

// slackSocketsPerEntry caps one pod's open sockets per entry at Slack's per-app connection limit; a var so tests can lower it.
var slackSocketsPerEntry = 10

func (p *Proxy) holdSlackSocket(entry string) bool {
	p.slackSocketsMu.Lock()
	defer p.slackSocketsMu.Unlock()
	if p.slackSockets[entry] >= slackSocketsPerEntry {
		return false
	}
	if p.slackSockets == nil {
		p.slackSockets = map[string]int{}
	}
	p.slackSockets[entry]++
	return true
}

func (p *Proxy) dropSlackSocket(entry string) {
	p.slackSocketsMu.Lock()
	defer p.slackSocketsMu.Unlock()
	if p.slackSockets[entry]--; p.slackSockets[entry] <= 0 {
		delete(p.slackSockets, entry)
	}
}

// slackSocketURL is what the broker answers apps.connections.open with; the worker's query is never forwarded, so the SDK may add to it.
var slackSocketURL = "wss://" + httpcatalog.SlackSocketHost + httpcatalog.SlackSocketPath + "?gatehouse=1"

var errSocketClosed = errors.New("websocket closed")

func slackSocketOperation(host string) string {
	if strings.EqualFold(host, httpcatalog.SlackSocketHost) {
		return "slack.socket_mode"
	}
	return "slack.apps_connections_open"
}

// forwardSlackSocket serves Socket Mode for the pool's entry: apps.connections.open on its Web API host, the WebSocket on SlackSocketHost.
func (p *Proxy) forwardSlackSocket(w http.ResponseWriter, r *http.Request, target, host string, scope *brokercore.ProxyScope, event auditchain.Event, entry *httpcatalog.Entry, err error) {
	deny := func(status int, outcome string) { p.adapterDeny(w, event, target, status, outcome) }
	switch {
	case errors.Is(err, httpcatalog.ErrUnlisted):
		deny(http.StatusForbidden, "unlisted")
		return
	case errors.Is(err, httpcatalog.ErrExpired):
		deny(http.StatusForbidden, "expired")
		return
	case err != nil:
		deny(http.StatusForbidden, "pool")
		return
	}
	if r.URL.IsAbs() || !authorityMatches(r, target) || r.URL.User != nil || r.URL.Fragment != "" || r.URL.RawPath != "" || unsafePath(r.URL.Path) ||
		strings.Contains(r.URL.RawQuery, placeholderMarker) || r.Header.Get("Content-Encoding") != "" || len(r.Trailer) > 0 {
		deny(http.StatusBadRequest, "request_shape")
		return
	}
	socket := strings.EqualFold(host, httpcatalog.SlackSocketHost)
	for name, values := range r.Header {
		for _, v := range values {
			if strings.Contains(v, placeholderMarker) && (socket || name != "Authorization") {
				deny(http.StatusBadRequest, "placeholder_misplaced")
				return
			}
		}
	}
	if socket {
		p.serveSlackSocket(w, r, target, scope, event, entry)
		return
	}
	p.answerSlackSocketOpen(w, r, target, scope, event, entry)
}

// answerSlackSocketOpen answers the worker's apps.connections.open with the broker's own socket URL; Slack is called only when that socket opens.
func (p *Proxy) answerSlackSocketOpen(w http.ResponseWriter, r *http.Request, target string, scope *brokercore.ProxyScope, event auditchain.Event, entry *httpcatalog.Entry) {
	deny := func(status int, outcome string) { p.adapterDeny(w, event, target, status, outcome) }
	if r.Method != http.MethodPost {
		deny(http.StatusMethodNotAllowed, "method")
		return
	}
	if r.Header.Get("Upgrade") != "" {
		deny(http.StatusBadRequest, "request_shape")
		return
	}
	if values := r.Header.Values("Authorization"); len(values) != 1 || values[0] != "Bearer "+entry.SlackSocketMode.Placeholder {
		deny(http.StatusBadRequest, "credential_header")
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, slackOpenMaxBytes+1))
	switch {
	case err != nil:
		deny(http.StatusBadRequest, "request_shape")
		return
	case len(body) > slackOpenMaxBytes:
		deny(http.StatusRequestEntityTooLarge, "request_too_large")
		return
	case p.refuseDecoyBody(w, event, target, body):
		return
	case bytes.Contains(body, []byte(placeholderMarker)):
		deny(http.StatusBadRequest, "placeholder_misplaced")
		return
	}
	enf := p.rateLimit.EnforceProxy(r.Context(), proxyLimitActor(scope), entry.Name)
	if !enf.Allowed {
		p.adapterRateDeny(w, event, target, enf.Decision)
		return
	}
	defer enf.Release()
	admitted := event
	admitted.Event, admitted.Outcome = auditchain.EventHTTPRequest, "admitted"
	if err := p.adapter.Audit.Record(admitted); err != nil {
		refuse(w, "audit_unavailable")
		return
	}
	done := event
	done.Event, done.Outcome, done.Status = auditchain.EventHTTPResponse, "completed", http.StatusOK
	_ = p.adapter.Audit.Record(done)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	answer, _ := json.Marshal(map[string]any{"ok": true, "url": slackSocketURL})
	_, _ = w.Write(answer)
}

// serveSlackSocket opens Socket Mode at Slack with the app token, pins this socket to the host Slack names, and relays only listed channels' envelopes.
func (p *Proxy) serveSlackSocket(w http.ResponseWriter, r *http.Request, target string, scope *brokercore.ProxyScope, event auditchain.Event, entry *httpcatalog.Entry) {
	a := p.adapter
	deny := func(status int, outcome string) { p.adapterDeny(w, event, target, status, outcome) }
	podKey := r.Header.Get("Sec-Websocket-Key")
	if r.Method != http.MethodGet {
		deny(http.StatusMethodNotAllowed, "method")
		return
	}
	if r.URL.Path != httpcatalog.SlackSocketPath || !isWebSocketUpgrade(r) || r.Header.Get("Sec-Websocket-Version") != "13" || !validWSKey(podKey) ||
		r.ContentLength != 0 || len(r.TransferEncoding) > 0 || r.ProtoMajor != 1 {
		deny(http.StatusBadRequest, "request_shape")
		return
	}
	enf := p.rateLimit.EnforceProxy(r.Context(), proxyLimitActor(scope), entry.Name)
	if !enf.Allowed {
		p.adapterRateDeny(w, event, target, enf.Decision)
		return
	}
	// The slot covers opening the socket; Slack's events are not the worker's requests.
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(enf.Release) }
	defer release()
	if !p.holdSlackSocket(entry.Name) {
		deny(http.StatusTooManyRequests, "socket_limit")
		return
	}
	var dropOnce sync.Once
	drop := func() { dropOnce.Do(func() { p.dropSlackSocket(entry.Name) }) }
	defer drop()
	ref := entry.SlackSocketMode.Key
	secret, err := a.Keys.Get(r.Context(), ref)
	if err != nil {
		deny(http.StatusServiceUnavailable, keyOutcome(err))
		return
	}
	admitted := event
	admitted.Event, admitted.Outcome = auditchain.EventHTTPRequest, "admitted"
	if err := a.Audit.Record(admitted); err != nil {
		refuse(w, "audit_unavailable")
		return
	}
	start := time.Now()
	finish := func(status int, outcome string) {
		outcome, cause := splitOutcome(outcome)
		done := event
		done.Event, done.Outcome, done.Cause, done.Status = auditchain.EventHTTPResponse, outcome, cause, status
		done.Duration = time.Since(start).Milliseconds()
		_ = a.Audit.Record(done)
	}
	slackURL, outcome := p.openSlackSocket(r.Context(), entry, secret.Value())
	if outcome == "key_rejected" {
		a.Keys.Invalidate(ref)
	}
	if outcome != "" {
		finish(http.StatusServiceUnavailable, outcome)
		switch outcome {
		case "key_rejected":
			outcome = "socket_key_rejected"
		case "socket_rate_limited":
		default:
			outcome = "socket_open_failed"
		}
		refuse(w, outcome)
		return
	}
	out, err := http.NewRequestWithContext(r.Context(), http.MethodGet, (&url.URL{Scheme: "https", Host: net.JoinHostPort(slackURL.Hostname(), "443"),
		Path: slackURL.Path, RawQuery: slackURL.RawQuery}).String(), nil)
	if err != nil {
		finish(http.StatusServiceUnavailable, "socket_open_failed")
		refuse(w, "socket_open_failed")
		return
	}
	out.Host = slackURL.Hostname()
	// The worker's nonce goes to Slack and Slack's answer back, so the worker checks the handshake; FIPS-only builds refuse SHA-1 here.
	out.Header = http.Header{"Upgrade": {"websocket"}, "Connection": {"Upgrade"}, "Sec-Websocket-Version": {"13"}, "Sec-Websocket-Key": {podKey}}
	slackConn, slackReader, resp, err := p.dialWebSocketUpstream(r.Context(), out)
	if err != nil {
		finish(http.StatusBadGateway, upstreamFailed(out, err))
		refuse(w, "socket_open_failed")
		return
	}
	_ = resp.Body.Close()
	accept := resp.Header.Get("Sec-Websocket-Accept")
	if resp.StatusCode != http.StatusSwitchingProtocols || !strings.EqualFold(resp.Header.Get("Upgrade"), "websocket") || !validWSAccept(accept) ||
		len(resp.Header.Values("Sec-Websocket-Accept")) != 1 || resp.Header.Get("Sec-Websocket-Extensions") != "" || resp.Header.Get("Sec-Websocket-Protocol") != "" {
		_ = slackConn.Close()
		finish(http.StatusBadGateway, "socket_open_failed")
		refuse(w, "socket_open_failed")
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		_ = slackConn.Close()
		finish(http.StatusInternalServerError, "socket_open_failed")
		refuse(w, "socket_open_failed")
		return
	}
	podConn, podBuf, err := hj.Hijack()
	if err != nil {
		_ = slackConn.Close()
		finish(http.StatusInternalServerError, "client_gone")
		return
	}
	_ = podConn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := fmt.Fprintf(podConn, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n", accept); err != nil {
		_ = podConn.Close()
		_ = slackConn.Close()
		finish(http.StatusSwitchingProtocols, "client_gone")
		return
	}
	_ = podConn.SetDeadline(time.Time{})
	release()
	s := &slackSocket{p: p, event: event, entry: entry.Name, pool: scope.Pool, pod: podConn, podR: podBuf.Reader, slack: slackConn, slackR: slackReader,
		pending: map[string]bool{}, needles: secretRepresentations(map[string]string{"key": secret.Value()}), rules: injection.NewRuleSet(),
		maxOut: entry.MaxRequestBytes, maxIn: min(entry.MaxResponseBytes, slackSocketMaxInbound)}
	outcome = s.run()
	drop() // before the closing row, so a worker that sees it may reconnect at once
	finish(http.StatusSwitchingProtocols, outcome)
}

// openSlackSocket asks Slack for a Socket Mode URL with the app token, returning it only if it is a wss URL on a slack.com host.
func (p *Proxy) openSlackSocket(ctx context.Context, entry *httpcatalog.Entry, appToken string) (*url.URL, string) {
	hostport := net.JoinHostPort(entry.Host, strconv.Itoa(entry.Port))
	out, err := http.NewRequestWithContext(ctx, http.MethodPost, (&url.URL{Scheme: "https", Host: hostport, Path: httpcatalog.SlackSocketOpenPath}).String(), nil)
	if err != nil {
		return nil, "socket_open_failed"
	}
	out.Host = hostHeaderForScheme("https", hostport)
	out.Header.Set("Authorization", "Bearer "+appToken)
	out.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	out.Header.Set("Accept-Encoding", "identity")
	resp, err := p.upstream.RoundTrip(out)
	if err != nil {
		return nil, upstreamFailed(out, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return nil, "key_rejected"
	}
	if resp.StatusCode == http.StatusTooManyRequests {
		return nil, "socket_rate_limited"
	}
	var answer struct {
		OK    bool   `json:"ok"`
		URL   string `json:"url"`
		Error string `json:"error"`
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, slackOpenAnswerBytes+1))
	if err != nil || len(data) > slackOpenAnswerBytes || resp.StatusCode != http.StatusOK || json.Unmarshal(data, &answer) != nil {
		return nil, "socket_open_failed"
	}
	switch {
	case !answer.OK && (answer.Error == "invalid_auth" || answer.Error == "not_authed" || answer.Error == "token_revoked" || answer.Error == "account_inactive" ||
		answer.Error == "not_allowed_token_type"):
		return nil, "key_rejected"
	case !answer.OK && answer.Error == "ratelimited":
		return nil, "socket_rate_limited"
	case !answer.OK:
		return nil, "socket_open_failed"
	}
	u, ok := slackSocketTarget(answer.URL)
	if !ok {
		return nil, "socket_target"
	}
	return u, ""
}

// slackSocketTarget admits only wss://<name>.slack.com[:443]/path, with no user, fragment or other port.
func slackSocketTarget(raw string) (*url.URL, bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "wss" || u.User != nil || u.Fragment != "" || u.Opaque != "" || !strings.HasPrefix(u.Path, "/") {
		return nil, false
	}
	host := u.Hostname()
	if (u.Port() != "" && u.Port() != "443") || host != strings.ToLower(host) || !strings.HasSuffix(host, ".slack.com") || net.ParseIP(host) != nil {
		return nil, false
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 || strings.Trim(label, "abcdefghijklmnopqrstuvwxyz0123456789-") != "" || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return nil, false
		}
	}
	return u, true
}

func validWSKey(key string) bool {
	b, err := base64.StdEncoding.DecodeString(key)
	return err == nil && len(b) == 16
}

// validWSAccept admits a Sec-WebSocket-Accept of the one shape RFC 6455 gives it, a base64 SHA-1 digest.
func validWSAccept(accept string) bool {
	b, err := base64.StdEncoding.DecodeString(accept)
	return err == nil && len(b) == 20
}

// slackSocket relays one Socket Mode connection: Slack's envelopes for listed channels to the worker, the worker's acknowledgements back.
type slackSocket struct {
	p           *Proxy
	event       auditchain.Event
	entry, pool string
	pod, slack  net.Conn
	podR        *bufio.Reader
	slackR      *bufio.Reader
	needles     [][]byte
	rules       *injection.RuleSet
	maxIn       int64
	maxOut      int64

	podMu, slackMu sync.Mutex
	mu             sync.Mutex
	pending        map[string]bool // envelope ID given to the worker: whether Slack takes a reply with its acknowledgement
}

// run relays until either side ends, a rule refuses a message, or the socket reaches its lifetime; it returns the outcome.
func (s *slackSocket) run() string {
	outcomes := make(chan string, 3)
	var once sync.Once
	end := func(outcome string) {
		once.Do(func() {
			outcomes <- outcome
			_ = s.pod.Close()
			_ = s.slack.Close()
		})
	}
	lifetime := time.AfterFunc(slackSocketLifetime, func() { end("socket_lifetime") })
	defer lifetime.Stop()
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); end(s.fromSlack()) }()
	go func() { defer wg.Done(); end(s.fromPod()) }()
	wg.Wait()
	return <-outcomes
}

func (s *slackSocket) writePod(op byte, payload []byte) error {
	s.podMu.Lock()
	defer s.podMu.Unlock()
	_ = s.pod.SetWriteDeadline(time.Now().Add(10 * time.Second))
	return writeWSFrame(s.pod, op, payload, false)
}

func (s *slackSocket) writeSlack(op byte, payload []byte) error {
	s.slackMu.Lock()
	defer s.slackMu.Unlock()
	_ = s.slack.SetWriteDeadline(time.Now().Add(10 * time.Second))
	return writeWSFrame(s.slack, op, payload, true)
}

// idleDeadline pushes conn's read deadline out before each frame, so pings alone keep a quiet socket open.
func idleDeadline(conn net.Conn) func() {
	return func() { _ = conn.SetReadDeadline(time.Now().Add(wsIdleTimeout)) }
}

// relayControl passes pings and pongs across and ends the socket on a close, which it passes on first.
func relayControl(write func(byte, []byte) error) wsHandler {
	return func(op byte, payload []byte) error {
		if err := write(op, payload); err != nil {
			return err
		}
		if op == wsOpClose {
			return errSocketClosed
		}
		return nil
	}
}

func (s *slackSocket) fromSlack() string {
	for {
		msg, err := readWSMessage(s.slackR, false, s.maxIn, idleDeadline(s.slack), relayControl(s.writePod))
		if err != nil {
			return socketEnd(err, "response_too_large")
		}
		if containsSecret(msg, s.needles) {
			return "secret_echo"
		}
		entry := s.p.adapter.Catalog.Current().SlackSocketEntry(s.entry, s.pool)
		if entry == nil {
			return "catalog_changed"
		}
		verdict, env, err := slackInbound(msg, entry.SlackChannels())
		if err != nil {
			return "socket_refused"
		}
		if verdict == slackDrop {
			if env.EnvelopeID == "" {
				continue
			}
			ack, _ := json.Marshal(map[string]string{"envelope_id": env.EnvelopeID})
			if err := s.writeSlack(wsOpText, ack); err != nil {
				return "completed"
			}
			if !s.recordDrop() {
				return "audit_unavailable"
			}
			continue
		}
		if env.EnvelopeID != "" {
			if !s.give(env.EnvelopeID, env.AcceptsResponsePayload) {
				return "socket_pending"
			}
			s.screen(msg)
		}
		if err := s.writePod(wsOpText, msg); err != nil {
			return "completed"
		}
	}
}

func (s *slackSocket) fromPod() string {
	for {
		msg, err := readWSMessage(s.podR, true, s.maxOut, idleDeadline(s.pod), relayControl(s.writeSlack))
		if err != nil {
			return socketEnd(err, "request_too_large")
		}
		if m, ok := s.p.adapter.decoys().Body(msg); ok {
			s.recordDecoy(m)
			return outcomeDecoy
		}
		_, reply, err := parseSlackAck(msg, s.take)
		if err != nil {
			return "socket_refused"
		}
		if reply && !s.recordReply() {
			return "audit_unavailable"
		}
		if err := s.writeSlack(wsOpText, msg); err != nil {
			return "completed"
		}
	}
}

// socketEnd names how a read ended: a close or a dropped connection completes the socket; anything else refuses it.
func socketEnd(err error, tooLarge string) string {
	switch {
	case errors.Is(err, errWSTooLarge):
		return tooLarge
	case errors.Is(err, errWSProtocol):
		return "socket_refused"
	}
	return "completed"
}

func (s *slackSocket) give(id string, acceptsPayload bool) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.pending[id]; !ok && len(s.pending) >= slackSocketPending {
		return false
	}
	s.pending[id] = acceptsPayload
	return true
}

func (s *slackSocket) take(id string) (bool, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	accepts, ok := s.pending[id]
	delete(s.pending, id)
	return accepts, ok
}

// screen hands a relayed envelope to the injection screen, which flags and never changes it.
func (s *slackSocket) screen(msg []byte) {
	f := s.p.adapter.injection()
	body := msg[:min(len(msg), injection.MaxBodyBytes)]
	if f == nil || !f.Reserve(len(body)) {
		return
	}
	event := s.event
	event.Route = "slack.socket_mode"
	f.Submit(injection.Item{Event: event, Body: bytes.Clone(body), Rules: s.rules})
}

// recordDecoy writes the paging decoy row for an acknowledgement carrying a decoy, as refuseDecoy does for a request.
func (s *slackSocket) recordDecoy(m decoy.Match) {
	e := s.event
	e.Event, e.Outcome, e.Status = auditchain.EventDenied, outcomeDecoy, 0
	e.Binding, e.Decision, e.Path = "decoy/"+m.Label, m.Surface, ""
	_ = s.p.adapter.Audit.Record(e)
}

// recordReply writes the row for an acknowledgement whose reply Slack posts in the channel; false means the trail is not recording.
func (s *slackSocket) recordReply() bool {
	e := s.event
	e.Event, e.Outcome, e.Status, e.Operation = auditchain.EventHTTPRequest, "admitted", 0, "slack.socket_ack"
	return s.p.adapter.Audit.Record(e) == nil
}

// recordDrop writes the row for an envelope kept from the worker, folding repeats; false means the trail is not recording.
func (s *slackSocket) recordDrop() bool {
	a := s.p.adapter
	e := s.event
	e.Event, e.Outcome, e.Status = auditchain.EventDenied, "socket_channel", 0
	ref, due, err := s.p.folds.fold(e, a.Audit.Admit)
	s.p.recordRepeats(due)
	switch {
	case err != nil:
		return false
	case ref != "":
		return true
	case a.Audit.Record(e) != nil:
		return false
	}
	s.p.folds.opened(e)
	return true
}
