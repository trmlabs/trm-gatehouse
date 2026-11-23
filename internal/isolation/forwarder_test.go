package isolation

import (
	"context"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// startEchoUpstream starts a loopback TCP server that echoes each line
// back with "echo: " prefix. Returns the bound port and a stop func.
func startEchoUpstream(t *testing.T) (int, func()) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	var wg sync.WaitGroup
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func(c net.Conn) {
				defer wg.Done()
				defer func() { _ = c.Close() }()
				buf := make([]byte, 4096)
				for {
					n, err := c.Read(buf)
					if n > 0 {
						_, _ = c.Write(append([]byte("echo: "), buf[:n]...))
					}
					if err != nil {
						return
					}
				}
			}(c)
		}
	}()
	return l.Addr().(*net.TCPAddr).Port, func() {
		_ = l.Close()
		wg.Wait()
	}
}

func TestForwarder_RoundTripsBytes(t *testing.T) {
	httpPort, stopHTTP := startEchoUpstream(t)
	defer stopHTTP()
	mitmPort, stopMITM := startEchoUpstream(t)
	defer stopMITM()

	fwd, err := StartForwarder(context.Background(), net.ParseIP("127.0.0.1"), httpPort, mitmPort)
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	defer fwd.Close()

	for name, port := range map[string]int{"http": fwd.HTTPPort, "mitm": fwd.MITMPort} {
		t.Run(name, func(t *testing.T) {
			c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), 2*time.Second)
			if err != nil {
				t.Fatalf("dial forwarder: %v", err)
			}
			defer func() { _ = c.Close() }()
			if _, err := c.Write([]byte("ping")); err != nil {
				t.Fatalf("write: %v", err)
			}
			_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
			got, err := io.ReadAll(io.LimitReader(c, 1024))
			if err != nil && err != io.EOF {
				// Close the client after write so upstream echoes; the read deadline bounds ReadAll.
				if !strings.Contains(err.Error(), "i/o timeout") {
					t.Fatalf("read: %v", err)
				}
			}
			if !strings.Contains(string(got), "echo: ping") {
				t.Errorf("got %q, want substring %q", got, "echo: ping")
			}
		})
	}
}

func TestForwarder_CancelClosesCleanly(t *testing.T) {
	_, stop := startEchoUpstream(t)
	defer stop()

	ctx, cancel := context.WithCancel(context.Background())
	fwd, err := StartForwarder(ctx, net.ParseIP("127.0.0.1"), 65534, 65533)
	if err != nil {
		t.Fatalf("start: %v", err)
	}

	cancel()

	select {
	case <-fwd.done:
	case <-time.After(2 * time.Second):
		t.Fatal("forwarder did not shut down within 2s of ctx cancel")
	}

	// Ask the listeners directly: a dial to a freed port can connect elsewhere.
	for _, l := range []net.Listener{fwd.httpListener, fwd.mitmListener} {
		_ = l.(*net.TCPListener).SetDeadline(time.Now().Add(time.Second))
		if _, err := l.Accept(); !errors.Is(err, net.ErrClosed) {
			t.Errorf("listener still open after forwarder shutdown: %v", err)
		}
	}
}

func TestForwarder_RequiresBindIP(t *testing.T) {
	_, err := StartForwarder(context.Background(), nil, 1, 2)
	if err == nil {
		t.Fatal("expected error when bindIP is nil")
	}
}

func TestForwarder_UpstreamDownFailsGracefully(t *testing.T) {
	// No echo server: the relay dial fails and the client conn closes; the forwarder must not crash.
	fwd, err := StartForwarder(context.Background(), net.ParseIP("127.0.0.1"), 1, 2)
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	defer fwd.Close()

	c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(fwd.HTTPPort)), 2*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer func() { _ = c.Close() }()
	// Read should hit EOF quickly when upstream dial fails.
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 16)
	_, err = c.Read(buf)
	if err == nil {
		t.Error("expected EOF or read error when upstream is down")
	}
}
