package taskrelay

import (
	"bufio"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/trmlabs/trm-gatehouse/internal/bolt"
)

const fileSession = "h.p.claude-run"

// lateClaim is how long after the CONNECT the token appears; the wait is the 4s maximum so a slow runner still has seconds to spare.
const lateClaim = 300 * time.Millisecond

// connectThroughSelfRelay sends one CONNECT through a self-mode HTTP relay and returns the session header the broker saw and how long the answer took.
func connectThroughSelfRelay(t *testing.T, session func(*UpstreamConfig), waitSeconds int, afterConnect func()) (header string, took time.Duration) {
	t.Helper()
	f := newRelayFixture(t)
	seen := make(chan string, 1)
	broker := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		seen <- req.Header.Get(sessionHeader)
		conn, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = rw.WriteString("HTTP/1.1 200 OK\r\n\r\n")
		_ = rw.Flush()
	}))
	broker.TLS = &tls.Config{Certificates: []tls.Certificate{f.cert}}
	broker.StartTLS()
	t.Cleanup(broker.Close)
	up := f.upstream(t, broker.Listener.Addr().String())
	session(&up)
	listen := freeAddress(t)
	c := FixedConfig{TaskID: "pool-worker", Deadline: time.Now().Add(time.Hour), AuditFile: filepath.Join(t.TempDir(), "audit.jsonl"), Self: true, SessionWaitSeconds: waitSeconds,
		Connect: &ConnectConfig{Listen: listen, Upstream: up, AllowedTargets: []string{"github.com:443"}}}
	if e := c.Validate(time.Now()); e != nil {
		t.Fatalf("config refused: %v", e)
	}
	go func() { _ = runReserved(t.Context(), c) }()
	mustBeBound(t, listen)
	start := time.Now()
	conn, e := net.Dial("tcp", listen)
	if e != nil {
		t.Fatal(e)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	_, _ = conn.Write([]byte("CONNECT github.com:443 HTTP/1.1\r\nHost: github.com:443\r\n\r\n"))
	if afterConnect != nil {
		afterConnect()
	}
	select {
	case header = <-seen:
		return header, time.Since(start)
	case <-time.After(10 * time.Second):
		t.Fatal("nothing reached the broker")
	}
	return "", 0
}

func claudeSessionFile(t *testing.T) func(*UpstreamConfig) {
	path := filepath.Join(t.TempDir(), "session")
	return func(up *UpstreamConfig) { up.SessionFile = path }
}

// A CONNECT that beats a Claude runner's session file waits for it and carries the token.
func TestConnectWaitsForTheClaudeSessionFile(t *testing.T) {
	session := claudeSessionFile(t)
	var up UpstreamConfig
	session(&up)
	header, _ := connectThroughSelfRelay(t, session, 4, func() {
		time.Sleep(lateClaim)
		if e := os.WriteFile(up.SessionFile, []byte(fileSession+"\n"), 0o600); e != nil {
			t.Error(e)
		}
	})
	if header != fileSession {
		t.Fatalf("broker saw %q", header)
	}
}

// A session file that never appears sends no token after the bound, so the broker refuses the tunnel as session_missing.
func TestConnectSendsNoTokenWhenTheClaudeSessionFileNeverAppears(t *testing.T) {
	header, took := connectThroughSelfRelay(t, claudeSessionFile(t), 1, nil)
	if header != "" {
		t.Fatalf("broker saw %q", header)
	}
	if took < time.Second || took > 4*time.Second {
		t.Fatalf("waited %v", took)
	}
}

// A CONNECT that beats a Cursor claim waits for it and carries the token.
func TestConnectWaitsForTheCursorClaim(t *testing.T) {
	dir := socketDir(t)
	late := &identitySocket{}
	late.status.Store(200)
	header, _ := connectThroughSelfRelay(t, func(up *UpstreamConfig) { up.SessionSocketDir, up.SessionAudience = dir, "gatehouse-broker" }, 4, func() {
		time.Sleep(lateClaim)
		serveIdentitySocket(t, dir, "bc-7", late, func() int64 { return time.Now().Add(5 * time.Minute).Unix() })
	})
	if header != "h.p.bc-71" {
		t.Fatalf("broker saw %q", header)
	}
}

// A Cursor claim that never appears sends no token after the bound.
func TestConnectSendsNoTokenWhenTheCursorClaimNeverAppears(t *testing.T) {
	dir := socketDir(t)
	header, took := connectThroughSelfRelay(t, func(up *UpstreamConfig) { up.SessionSocketDir, up.SessionAudience = dir, "gatehouse-broker" }, 1, nil)
	if header != "" || took < time.Second || took > 4*time.Second {
		t.Fatalf("broker saw %q after %v", header, took)
	}
}

// A file-backed Postgres client that sends right after its password, before any token read, is served as before.
func TestFilePostgresClientSendingEarlyIsServed(t *testing.T) {
	session := claudeSessionFile(t)
	var up UpstreamConfig
	session(&up)
	if e := os.WriteFile(up.SessionFile, []byte(fileSession+"\n"), 0o600); e != nil {
		t.Fatal(e)
	}
	listen, _, got := startRelayWith(t, session, 0)
	conn := sendPassword(t, listen)
	defer conn.Close()
	_, _ = conn.Write([]byte("Q"))
	select {
	case line := <-got:
		if line != "GHSESS1 "+fileSession+"\n" {
			t.Fatalf("broker saw %q", line)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("nothing reached the broker")
	}
}

// A file-backed Bolt client that pipelines its handshake, HELLO and LOGON in one write is served, not refused as early data.
func TestFileBoltClientPipeliningIsServed(t *testing.T) {
	bf := startBolt(t, nil)
	conn := bf.dial(t, bf.c.BoltListeners[0].Listen)
	hello, _ := bolt.Encode(bolt.TagHello, map[string]any{"user_agent": "test/1.0", "routing": map[string]any{"address": conn.RemoteAddr().String()}})
	logon, _ := bolt.Encode(bolt.TagLogon, map[string]any{"scheme": "basic", "principal": "graph-orders", "credentials": boltPlaceholder})
	out := append(proposals(bolt.Version{Major: 5, Minor: 2}), bolt.Frame(hello)...)
	out = append(out, bolt.Frame(logon)...)
	if _, e := conn.Write(out); e != nil {
		t.Fatal(e)
	}
	r := bufio.NewReader(conn)
	if _, e := bolt.ReadVersion(r); e != nil {
		t.Fatal(e)
	}
	select {
	case a := <-bf.broker.seen:
		if a.session != boltSession {
			t.Fatalf("broker saw session %q", a.session)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("pipelined login never reached the broker")
	}
}
