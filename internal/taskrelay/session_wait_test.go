package taskrelay

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/binary"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgproto3"
)

// startRelay runs a self-mode Postgres relay on a socket directory.
func startRelay(t *testing.T, dir string, waitSeconds int) (listen, audit string, got chan string) {
	t.Helper()
	return startRelayWith(t, func(up *UpstreamConfig) {
		if dir != "" {
			up.SessionSocketDir, up.SessionAudience = dir, "gatehouse-broker"
		}
	}, waitSeconds)
}

// startRelayWith is startRelay with the upstream's session source set by session.
func startRelayWith(t *testing.T, session func(*UpstreamConfig), waitSeconds int) (listen, audit string, got chan string) {
	t.Helper()
	f := newRelayFixture(t)
	l, e := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{f.cert}})
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = l.Close() })
	got = make(chan string, 1)
	go func() {
		c, e := l.Accept()
		if e != nil {
			return
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		r := bufio.NewReader(c)
		var s string
		if head, _ := r.Peek(8); string(head) == "GHSESS1 " {
			s, _ = r.ReadString('\n')
		}
		if _, e := readStartupPacket(r); e == nil {
			got <- s
		}
	}()
	up := f.upstream(t, l.Addr().String())
	session(&up)
	listen = freeAddress(t)
	audit = filepath.Join(t.TempDir(), "audit.jsonl")
	c := FixedConfig{TaskID: "pool-worker", Deadline: time.Now().Add(time.Hour), AuditFile: audit, Self: true, SessionWaitSeconds: waitSeconds,
		PostgresBindings: []PostgresConfig{{Listen: listen, Upstream: up, Database: "core", User: "workload", Placeholder: "gatehouse-relay-placeholder"}}}
	if e := c.Validate(time.Now()); e != nil {
		t.Fatalf("config refused: %v", e)
	}
	go func() { _ = runReserved(t.Context(), c) }()
	mustBeBound(t, listen)
	return listen, audit, got
}

// sendPassword dials the relay and sends the startup and the placeholder password.
func sendPassword(t *testing.T, listen string) net.Conn {
	t.Helper()
	conn, e := net.Dial("tcp", listen)
	if e != nil {
		t.Fatal(e)
	}
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	b, _ := (&pgproto3.StartupMessage{ProtocolVersion: pgproto3.ProtocolVersionNumber, Parameters: map[string]string{"user": "workload", "database": "core"}}).Encode(nil)
	_, _ = conn.Write(b)
	typ, body, e := readPGFrame(conn, 1024)
	if e != nil || typ != 'R' || binary.BigEndian.Uint32(body) != 3 {
		t.Fatal("startup refused")
	}
	_, _ = conn.Write(encodePGFrame('p', []byte("gatehouse-relay-placeholder\x00")))
	return conn
}

// connectThroughRelay returns what the broker saw for one worker connection.
func connectThroughRelay(t *testing.T, dir string, waitSeconds int, afterPassword func()) (line string, took time.Duration) {
	t.Helper()
	listen, _, got := startRelay(t, dir, waitSeconds)
	start := time.Now()
	conn := sendPassword(t, listen)
	defer conn.Close()
	if afterPassword != nil {
		afterPassword()
	}
	select {
	case s := <-got:
		return s, time.Since(start)
	case <-time.After(10 * time.Second):
		t.Fatal("nothing reached the broker")
	}
	return "", 0
}

// A first database connection that beats its run token waits for it and carries it to the broker.
func TestPostgresConnectionWaitsForTheRunToken(t *testing.T) {
	dir := socketDir(t)
	late := &identitySocket{}
	late.status.Store(200)
	// The claim appears after the worker sends its password.
	line, _ := connectThroughRelay(t, dir, 0, func() {
		time.Sleep(700 * time.Millisecond)
		serveIdentitySocket(t, dir, "bc-7", late, func() int64 { return time.Now().Add(5 * time.Minute).Unix() })
	})
	if !strings.HasPrefix(line, "GHSESS1 h.p.bc-7") {
		t.Fatalf("broker saw %q", line)
	}
}

// With no run token inside the wait, the connection goes out without one, so the broker refuses it as session_missing.
func TestPostgresConnectionSendsNoTokenAfterTheWait(t *testing.T) {
	line, took := connectThroughRelay(t, socketDir(t), 1, nil)
	if line != "" {
		t.Fatalf("broker saw %q", line)
	}
	if took < time.Second || took > 4*time.Second {
		t.Fatalf("waited %v", took)
	}
}

func TestSessionWaitValidation(t *testing.T) {
	for name, wait := range map[string]int{"negative": -1, "over the cap": 5} {
		c := selfConfig()
		c.SessionWaitSeconds = wait
		if c.Validate(time.Now()) == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	c := selfConfig()
	c.PostgresBindings[0].Upstream.SessionSocketDir, c.PostgresBindings[0].Upstream.SessionAudience = "/run/claims", "gatehouse-broker"
	c.SessionWaitSeconds = 4
	if err := c.Validate(time.Now()); err != nil {
		t.Errorf("4 seconds refused: %v", err)
	}
}

// A wait with no Cursor upstream does nothing, so it is refused rather than silently ignored.
func TestSessionWaitNeedsACursorUpstream(t *testing.T) {
	c := selfConfig()
	c.SessionWaitSeconds = 2
	if c.Validate(time.Now()) == nil {
		t.Fatal("wait accepted without a Cursor upstream")
	}
}

// A session file is waited on for CONNECT only, so only a Connect upstream with one accepts a wait.
func TestSessionWaitSessionFileValidation(t *testing.T) {
	up := func(c *FixedConfig) UpstreamConfig { return c.PostgresBindings[0].Upstream }
	c := selfConfig()
	u := up(&c)
	u.SessionFile = "/run/session"
	c.Connect = &ConnectConfig{Listen: "127.0.0.1:15001", Upstream: u, AllowedTargets: []string{"github.com:443"}}
	c.SessionWaitSeconds = 2
	if err := c.Validate(time.Now()); err != nil {
		t.Errorf("connect with a session file refused: %v", err)
	}
	c = selfConfig()
	c.PostgresBindings[0].Upstream.SessionFile = "/run/session"
	c.SessionWaitSeconds = 2
	if c.Validate(time.Now()) == nil {
		t.Error("wait accepted with only a file-backed database listener")
	}
}

// An explicit Cursor-backed wait that would use the whole setup budget is refused; an unset wait is cut at runtime.
func TestSessionWaitMustFitTheHandshake(t *testing.T) {
	cursor := func(handshake, wait int) FixedConfig {
		c := selfConfig()
		c.PostgresBindings[0].Upstream.SessionSocketDir, c.PostgresBindings[0].Upstream.SessionAudience = "/run/claims", "gatehouse-broker"
		c.HandshakeSeconds, c.SessionWaitSeconds = handshake, wait
		return c
	}
	for name, c := range map[string]FixedConfig{"4 s wait, 4 s handshake": cursor(4, 4), "1 s wait, 2 s handshake": cursor(2, 1)} {
		if c.Validate(time.Now()) == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	for name, c := range map[string]FixedConfig{"1 s wait, 3 s handshake": cursor(3, 1), "2 s wait, 4 s handshake": cursor(4, 2), "2 s wait, 5 s handshake": cursor(5, 2), "defaults": cursor(0, 0), "default wait, 2 s handshake": cursor(2, 0), "default wait, 1 s handshake": cursor(1, 0)} {
		if err := c.Validate(time.Now()); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	plain := selfConfig()
	plain.HandshakeSeconds = 2
	if err := plain.Validate(time.Now()); err != nil {
		t.Errorf("no Cursor socket: %v", err)
	}
}

// The wait is cut to what is left of the setup budget, less the refusal reserve.
func TestSessionWaitShrinksWithTheSetupClock(t *testing.T) {
	r := &relay{config: FixedConfig{HandshakeSeconds: 4}}
	if got := r.sessionWait(time.Now()); got > 2*time.Second || got < 1500*time.Millisecond {
		t.Fatalf("fresh budget waited %v", got)
	}
	if got := r.sessionWait(time.Now().Add(-2500 * time.Millisecond)); got != 0 {
		t.Fatalf("spent budget waited %v", got)
	}
}

// A mint stuck in flight cannot hold the connection past the wait.
func TestSessionWaitIsNotExtendedByASlowMint(t *testing.T) {
	dir := socketDir(t)
	slow := &identitySocket{gate: make(chan struct{}), asked: make(chan struct{}, 1)}
	slow.status.Store(200)
	t.Cleanup(func() { close(slow.gate) })
	serveIdentitySocket(t, dir, "bc-9", slow, func() int64 { return time.Now().Add(5 * time.Minute).Unix() })
	start := time.Now()
	got := awaitSession(context.Background(), quiet, UpstreamConfig{SessionSocketDir: dir, SessionAudience: "gatehouse-broker"}, time.Second)
	if got != "" || time.Since(start) > 1500*time.Millisecond {
		t.Fatalf("got %q after %v", got, time.Since(start))
	}
}

// A valid cached token is returned even when the wait is already used up.
func TestAwaitSessionKeepsACachedTokenWhenTheWaitIsSpent(t *testing.T) {
	dir := socketDir(t)
	s := &identitySocket{}
	s.status.Store(200)
	serveIdentitySocket(t, dir, "bc-5", s, func() int64 { return time.Now().Add(5 * time.Minute).Unix() })
	up := UpstreamConfig{SessionSocketDir: dir, SessionAudience: "gatehouse-broker"}
	if readSession(quiet, up) == "" {
		t.Fatal("no token minted")
	}
	for i := 0; i < 50; i++ {
		for _, wait := range []time.Duration{0, time.Nanosecond} {
			if got := awaitSession(context.Background(), quiet, up, wait); !strings.HasPrefix(got, "h.p.bc-5") {
				t.Fatalf("wait %v attempt %d returned %q", wait, i, got)
			}
		}
	}
	if n := s.mints.Load(); n != 1 {
		t.Fatalf("minted %d times", n)
	}
}

// A spent wait with nothing cached starts no mint.
func TestAwaitSessionStartsNoMintWhenTheWaitIsSpent(t *testing.T) {
	dir := socketDir(t)
	s := &identitySocket{}
	s.status.Store(200)
	serveIdentitySocket(t, dir, "bc-4", s, func() int64 { return time.Now().Add(5 * time.Minute).Unix() })
	if got := awaitSession(context.Background(), quiet, UpstreamConfig{SessionSocketDir: dir, SessionAudience: "gatehouse-broker"}, 0); got != "" || s.mints.Load() != 0 {
		t.Fatalf("got %q after %d mints", got, s.mints.Load())
	}
}

// A worker that hangs up during the wait ends it at once and nothing goes to the broker.
func TestPostgresWaitEndsWhenTheWorkerHangsUp(t *testing.T) {
	listen, audit, got := startRelay(t, socketDir(t), 0)
	conn := sendPassword(t, listen)
	time.Sleep(300 * time.Millisecond)
	_ = conn.Close()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if b, _ := os.ReadFile(audit); strings.Contains(string(b), "terminal") {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if b, _ := os.ReadFile(audit); !strings.Contains(string(b), "terminal") {
		t.Fatal("the wait outlived the worker")
	}
	select {
	case s := <-got:
		t.Fatalf("broker saw %q", s)
	case <-time.After(500 * time.Millisecond):
	}
}

// A byte from the worker during the wait is refused with its own audit reason, not taken for a hang-up.
func TestPostgresRefusesEarlyDataDuringTheWait(t *testing.T) {
	listen, audit, got := startRelay(t, socketDir(t), 0)
	conn := sendPassword(t, listen)
	defer conn.Close()
	time.Sleep(200 * time.Millisecond)
	_, _ = conn.Write([]byte{'X'})
	typ, _, e := readPGFrame(conn, 1024)
	if e != nil || typ != 'E' {
		t.Fatalf("no refusal frame: %q %v", typ, e)
	}
	if b, _ := os.ReadFile(audit); !strings.Contains(string(b), "denied:early-data") {
		t.Fatalf("audit lacks the early-data reason: %s", b)
	}
	select {
	case s := <-got:
		t.Fatalf("broker saw %q", s)
	case <-time.After(300 * time.Millisecond):
	}
}

// A routed Postgres listener on a Cursor socket counts as a Cursor upstream.
func TestRoutedPostgresListenerCountsAsSessionUpstream(t *testing.T) {
	c := FixedConfig{PostgresListeners: []PostgresListenerConfig{{Upstream: UpstreamConfig{SessionSocketDir: "/run/claims"}}}}
	if !c.hasSessionUpstream() {
		t.Fatal("routed listener with a session socket not counted")
	}
}

// A Browser upstream never waits for a token, so it does not count as a Cursor upstream.
func TestBrowserUpstreamIsNotASessionUpstream(t *testing.T) {
	c := FixedConfig{Browser: &BrowserConfig{Upstream: UpstreamConfig{SessionSocketDir: "/run/claims"}}}
	if c.hasSessionUpstream() {
		t.Fatal("browser upstream counted")
	}
}

// readProbe is a worker connection whose Read reports a byte only once the watch has been stopped, or counts reads.
type readProbe struct {
	net.Conn
	stopped chan struct{}
	reads   atomic.Int32
	late    bool
}

func (p *readProbe) SetReadDeadline(time.Time) error {
	select {
	case <-p.stopped:
	default:
		close(p.stopped)
	}
	return nil
}

func (p *readProbe) Read(b []byte) (int, error) {
	p.reads.Add(1)
	if p.late {
		<-p.stopped
		return 1, nil
	}
	<-p.stopped
	return 0, os.ErrDeadlineExceeded
}

// A byte read after the watch was stopped is still early data, never dropped.
func TestPostgresByteReadAfterStopCountsAsEarlyData(t *testing.T) {
	r := &relay{ctx: t.Context(), log: quiet, config: FixedConfig{HandshakeSeconds: 4, SessionWaitSeconds: 1}}
	p := &readProbe{stopped: make(chan struct{}), late: true}
	_, early, _ := r.awaitPostgresSession(p, UpstreamConfig{SessionSocketDir: filepath.Join(t.TempDir(), "none"), SessionAudience: "gatehouse-broker"}, time.Now())
	if !early {
		t.Fatal("byte read after stop was dropped")
	}
}

// Without a session socket the Postgres worker is never read.
func TestPostgresWithoutSessionSocketDoesNotWatchTheWorker(t *testing.T) {
	r := &relay{ctx: t.Context(), log: quiet, config: FixedConfig{HandshakeSeconds: 4}}
	p := &readProbe{stopped: make(chan struct{})}
	if _, early, hungUp := r.awaitPostgresSession(p, UpstreamConfig{}, time.Now()); early || hungUp {
		t.Fatal("worker watched")
	}
	time.Sleep(100 * time.Millisecond)
	if n := p.reads.Load(); n != 0 {
		t.Fatalf("worker read %d times", n)
	}
}
