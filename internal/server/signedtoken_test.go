package server

import (
	"io"
	"log/slog"
	"net"
	"testing"
	"time"

	"github.com/Infisical/agent-vault/internal/brokercore"
)

func TestSignedTokenListenerAdmitsOnlyConnect(t *testing.T) {
	for name, c := range map[string]struct {
		send string
		ok   bool
	}{
		"HTTP CONNECT":                      {proxyLine + "CONNECT h:443 HTTP/1.1\r\n\r\n", true},
		"PostgreSQL attestation preamble":   {proxyLine + "GHATTS1 abc\nrest", false},
		"proxy certificate request":         {proxyLine + "POST /v1/proxy-certificate HTTP/1.1\r\n\r\n", false},
		"plain HTTP request":                {proxyLine + "GET / HTTP/1.1\r\n\r\n", false},
		"absolute-form forward-proxy start": {proxyLine + "GET http://h/ HTTP/1.1\r\n\r\n", false},
		"no PROXY header":                   {"CONNECT h:443 HTTP/1.1\r\n\r\n", false},
		"a second PROXY line":               {proxyLine + proxyLine + "CONNECT h:443 HTTP/1.1\r\n\r\n", false},
		"too short after the header":        {proxyLine + "CONN", false},
	} {
		routed, err := routeSignedToken(loopbackPair(t, c.send))
		if (err == nil) != c.ok {
			t.Errorf("%s: err %v", name, err)
			continue
		}
		if !c.ok {
			continue
		}
		b, _ := io.ReadAll(routed)
		kinds := brokercore.ConnKinds(routed)
		if string(b) != c.send || len(kinds) != 1 || kinds[0] != brokercore.KindSignedToken {
			t.Errorf("%s: replayed %q with kinds %v", name, b, kinds)
		}
	}
}

func TestSignedTokenAndCrossClusterShareNoKind(t *testing.T) {
	routed, _, err := routeCrossCluster(loopbackPair(t, proxyLine+"CONNECT h:443 HTTP/1.1\r\n\r\n"))
	if err != nil {
		t.Fatal(err)
	}
	if brokercore.KindAdmitted(brokercore.ConnKinds(routed), brokercore.KindSignedToken) {
		t.Error("the cross-cluster listener admits a signed token")
	}
	static, err := routeStaticToken(loopbackPair(t, proxyLine+"CONNECT h:443 HTTP/1.1\r\n\r\n"))
	if err != nil {
		t.Fatal(err)
	}
	if brokercore.KindAdmitted(brokercore.ConnKinds(static), brokercore.KindSignedToken) || brokercore.KindAdmitted(brokercore.ConnKinds(nil), brokercore.KindSignedToken) {
		t.Error("another listener admits the signed-token kind")
	}
	signed, err := routeSignedToken(loopbackPair(t, proxyLine+"CONNECT h:443 HTTP/1.1\r\n\r\n"))
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{brokercore.KindProxyAttested, brokercore.KindPodToken, brokercore.KindTokenReview, brokercore.KindStaticToken, ""} {
		if brokercore.KindAdmitted(brokercore.ConnKinds(signed), kind) {
			t.Errorf("the signed-token listener admits %q", kind)
		}
	}
}

func TestSignedTokenListenerMustBeLoopbackAndApartFromCrossCluster(t *testing.T) {
	s := &Server{}
	for _, addr := range []string{"0.0.0.0:14328", "192.0.2.10:14328", "[::]:14328", ":14328", "localhost:14328", "127.0.0.2:14328", "[::1]:14328"} {
		if s.EnableSignedToken(addr) == nil {
			t.Errorf("signed-token listener on %s accepted", addr)
		}
	}
	if err := s.EnableCrossCluster("127.0.0.1:14325"); err != nil {
		t.Fatal(err)
	}
	if err := s.EnableStaticToken("127.0.0.1:14326"); err != nil {
		t.Fatal(err)
	}
	if s.EnableSignedToken("127.0.0.1:14326") == nil {
		t.Error("the signed-token listener took the static-token port")
	}
	if s.EnableSignedToken("127.0.0.1:14325") == nil {
		t.Error("the signed-token listener took the cross-cluster port")
	}
	if err := s.EnableSignedToken("127.0.0.1:14328"); err != nil || s.signedTokenAddr != "127.0.0.1:14328" {
		t.Fatalf("loopback refused: %v", err)
	}
	if s.EnableStaticToken("127.0.0.1:14328") == nil {
		t.Error("the static-token listener took the signed-token port")
	}
}

func TestServeSignedTokenInjectsOnlyConnect(t *testing.T) {
	front, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	merged := newMergedListener(inner)
	t.Cleanup(func() { _ = merged.Close(); _ = front.Close() })
	go func() { _ = serveSignedToken(front, merged, slog.New(slog.DiscardHandler)) }()

	bad, err := net.Dial("tcp", front.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(bad, proxyLine+"GET / HTTP/1.1\r\n\r\n")
	_ = bad.SetReadDeadline(time.Now().Add(5 * time.Second))
	// A reset or end is fine; a connection left open until the deadline is not.
	if _, err := io.ReadAll(bad); err != nil {
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			t.Fatalf("a refused start was left open: %v", err)
		}
	}

	good, err := net.Dial("tcp", front.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer good.Close()
	_, _ = io.WriteString(good, proxyLine+"CONNECT h:443 HTTP/1.1\r\n\r\n")
	got := make(chan net.Conn, 1)
	go func() {
		c, _ := merged.Accept()
		got <- c
	}()
	select {
	case c := <-got:
		kinds := brokercore.ConnKinds(c)
		if len(kinds) != 1 || kinds[0] != brokercore.KindSignedToken {
			t.Errorf("kinds %v", kinds)
		}
		_ = c.Close()
	case <-time.After(5 * time.Second):
		t.Fatal("a CONNECT was not handed to the HTTP listener")
	}
}
