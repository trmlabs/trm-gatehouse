package taskrelay

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/textproto"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/trmlabs/trm-gatehouse/internal/brokercore"
)

func (r *relay) connect(w http.ResponseWriter, req *http.Request) {
	setupStart := time.Now()
	if !r.acquire() {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	defer r.release()
	c := r.config.Connect
	if req.Method != http.MethodConnect || req.URL.Host != req.Host || req.RequestURI != req.Host || req.ContentLength != 0 || len(req.TransferEncoding) != 0 || req.URL.User != nil || req.URL.RawQuery != "" {
		http.Error(w, "denied", http.StatusForbidden)
		return
	}
	allowed := c.Routes == routesBroker && brokerRouteTarget(req.Host)
	for _, target := range c.AllowedTargets {
		if req.Host == target {
			allowed = true
		}
	}
	for h := range req.Header {
		switch h {
		case "User-Agent", "Proxy-Connection", "Accept":
		case "Connection":
			values := req.Header.Values(h)
			if len(values) != 1 || (!strings.EqualFold(strings.TrimSpace(values[0]), "close") && !strings.EqualFold(strings.TrimSpace(values[0]), "keep-alive")) {
				allowed = false
			}
		default:
			// npm 10 copies its own Npm-* and Pacote-* request headers onto the CONNECT; they are dropped like the rest, never forwarded.
			if !strings.HasPrefix(h, "Npm-") && !strings.HasPrefix(h, "Pacote-") {
				allowed = false
			}
		}
	}
	if !allowed || r.admit(req.Context(), req.RemoteAddr, "connect") != nil {
		http.Error(w, "denied", http.StatusForbidden)
		return
	}
	defer func() { _ = r.record("connect", "terminal") }()
	// Wait for the run token before dialing.
	session := awaitSession(req.Context(), r.log, c.Upstream, r.sessionWait(setupStart))
	if session == "" && c.Upstream.SessionFile != "" && r.fileWaitLogged.CompareAndSwap(false, true) {
		_, e := os.Stat(c.Upstream.SessionFile)
		r.log.Warn("session_file_no_token", "missing", e != nil)
	}
	proof, expiry, e := readProof(c.Upstream, r.config.Deadline)
	if e != nil {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	dialCtx, cancelDial := context.WithTimeout(req.Context(), r.handshake())
	up, e := dialUpstream(dialCtx, c.Upstream)
	cancelDial()
	r.upstreams.dialed(r.log, c.Upstream.Address, e)
	if e != nil {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	defer func() { _ = up.Close() }()
	stop := context.AfterFunc(r.ctx, func() { _ = up.Close() })
	defer stop()
	_ = up.SetDeadline(minTime(expiry, time.Now().Add(r.handshake())))
	if !time.Now().Before(expiry) || r.pair.check(req.Context(), req.RemoteAddr) != nil {
		http.Error(w, "denied", http.StatusForbidden)
		return
	}
	if session != "" {
		session = "Gatehouse-Session: " + session + "\r\n"
	}
	attestation, agent, e := r.attest(req.RemoteAddr)
	if e != nil {
		http.Error(w, "denied", http.StatusForbidden)
		return
	}
	if attestation != "" {
		session += brokercore.AttestationHeader + ": " + attestation + "\r\n"
	}
	if _, e = fmt.Fprintf(up, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: Bearer %s\r\n%s\r\n", req.Host, req.Host, proof, session); e != nil {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	// Bound the whole response header; nothing from it reaches the caller, even if the broker echoes the proof.
	limited := &io.LimitedReader{R: up, N: 8193}
	reader := bufio.NewReader(limited)
	status, e := reader.ReadString('\n')
	if e == nil && !strings.HasPrefix(status, "HTTP/1.1 200 ") {
		// Only the broker's status, not its text, names the refusal in the log.
		if code := strings.TrimPrefix(status, "HTTP/1.1 "); len(code) >= 3 && strings.Trim(code[:3], "0123456789") == "" {
			_ = r.record("connect", "refused:"+code[:3])
		}
	}
	if e == nil && strings.HasPrefix(status, "HTTP/1.1 403 ") {
		// A refusal, not an outage: only the status passes.
		http.Error(w, "denied", http.StatusForbidden)
		return
	}
	if e != nil || !strings.HasPrefix(status, "HTTP/1.1 200 ") || !strings.HasSuffix(status, "\r\n") {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	headers, e := textproto.NewReader(reader).ReadMIMEHeader()
	if e != nil || limited.N <= 0 || len(headers.Values("Content-Length")) > 1 || (headers.Get("Content-Length") != "" && headers.Get("Content-Length") != "0") || len(headers.Values("Transfer-Encoding")) != 0 || r.pair.check(req.Context(), req.RemoteAddr) != nil {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	if r.record("connect", "established") != nil {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	conn, buffer, e := w.(http.Hijacker).Hijack()
	if e != nil {
		return
	}
	defer func() { _ = conn.Close() }()
	if _, e = buffer.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); e != nil {
		return
	}
	if buffer.Flush() != nil {
		return
	}
	// Restore the bounded reader after parsing; buffered tunnel bytes are kept.
	limited.N = 1<<63 - 1
	end, started := &ending{}, time.Now()
	defer func() { r.logClose("connect", req.RemoteAddr, agent, c.Upstream.Address, req.Host, started, end) }()
	stopWatch := r.watchPeer(req.RemoteAddr, agent, func() { end.set(endWithdrawn); _ = conn.Close(); _ = up.Close() })
	defer stopWatch()
	copyTunnel(r.ctx, conn, buffer, up, reader, expiry, end)
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

// readSession reads the token fresh for each connection; "" when none is configured or the file holds no single-line token.
func readSession(log *slog.Logger, c UpstreamConfig) string {
	if c.SessionSocketDir != "" {
		return cursorTokens.token(log, c.SessionSocketDir, c.SessionAudience)
	}
	if c.SessionFile == "" {
		return ""
	}
	b, e := readBoundedFile(c.SessionFile, 8<<10) // the broker reads no more
	if e != nil {
		return ""
	}
	token := strings.TrimSpace(string(b))
	if parts := strings.Split(token, "."); len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" || strings.ContainsAny(token, " \t\r\n") {
		return ""
	}
	return token
}

// heldSession is the token already in hand: a Cursor cache entry, or one more read of a Claude runner's session file.
func heldSession(log *slog.Logger, c UpstreamConfig) string {
	if c.SessionSocketDir != "" {
		return cursorTokens.cached(c.SessionSocketDir, c.SessionAudience)
	}
	return readSession(log, c)
}

const (
	// sessionWait is how long a connection waits for a run token before it is sent without one.
	sessionWait = 3 * time.Second
	sessionPoll = 500 * time.Millisecond
	// sessionReserve is the setup time kept back for the pair check, broker dial and answer after the wait.
	sessionReserve = 2 * time.Second
)

// awaitSession is readSession, read again for up to wait while a Cursor or Claude runner pod has no token.
func awaitSession(ctx context.Context, log *slog.Logger, c UpstreamConfig, wait time.Duration) string {
	if !c.waitsForSession() {
		return readSession(log, c)
	}
	if wait <= 0 {
		return heldSession(log, c) // no time left to mint
	}
	deadline := time.NewTimer(wait)
	defer deadline.Stop()
	tick := time.NewTicker(sessionPoll)
	defer tick.Stop()
	for {
		res := make(chan string, 1)
		go func() { res <- readSession(log, c) }()
		select {
		case s := <-res:
			if s != "" {
				return s
			}
		case <-ctx.Done():
			return ""
		case <-deadline.C:
			select {
			case s := <-res:
				return s
			default:
				return heldSession(log, c) // the wait ran out
			}
		}
		select {
		case <-ctx.Done():
			return ""
		case <-deadline.C:
			return heldSession(log, c)
		case <-tick.C:
		}
	}
}

var dnsHostLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// brokerRouteTarget accepts a lower-case DNS name of two or more labels (last not all digits) on port 443 only; the broker's catalog decides the rest.
func brokerRouteTarget(target string) bool {
	host, port, e := net.SplitHostPort(target)
	if e != nil || port != "443" || len(host) > 253 {
		return false
	}
	labels := strings.Split(host, ".")
	if len(labels) < 2 {
		return false
	}
	for _, label := range labels {
		if !dnsHostLabel.MatchString(label) {
			return false
		}
	}
	return strings.Trim(labels[len(labels)-1], "0123456789") != ""
}
