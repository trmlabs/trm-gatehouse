package server

import (
	"io"
	"log/slog"
	"net"
	"testing"
	"time"

	"github.com/trmlabs/trm-gatehouse/internal/brokercore"
)

func TestServiceTokenListenerAdmitsOnlyConnect(t *testing.T) {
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
	} {
		routed, err := routeServiceToken(loopbackPair(t, c.send))
		if (err == nil) != c.ok {
			t.Errorf("%s: err %v", name, err)
			continue
		}
		if !c.ok {
			continue
		}
		b, _ := io.ReadAll(routed)
		kinds := brokercore.ConnKinds(routed)
		if string(b) != c.send || len(kinds) != 1 || kinds[0] != brokercore.KindServiceToken {
			t.Errorf("%s: replayed %q with kinds %v", name, b, kinds)
		}
	}
}

// Only the service-token listener admits a service Pod, and it admits nothing else.
func TestServiceTokenIsAdmittedOnlyByItsOwnListener(t *testing.T) {
	service, err := routeServiceToken(loopbackPair(t, proxyLine+"CONNECT h:443 HTTP/1.1\r\n\r\n"))
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{brokercore.KindProxyAttested, brokercore.KindPodToken, brokercore.KindTokenReview, brokercore.KindStaticToken, ""} {
		if brokercore.KindAdmitted(brokercore.ConnKinds(service), kind) {
			t.Errorf("the service-token listener admits %q", kind)
		}
	}
	cross, _, err := routeCrossCluster(loopbackPair(t, proxyLine+"CONNECT h:443 HTTP/1.1\r\n\r\n"))
	if err != nil {
		t.Fatal(err)
	}
	static, err := routeStaticToken(loopbackPair(t, proxyLine+"CONNECT h:443 HTTP/1.1\r\n\r\n"))
	if err != nil {
		t.Fatal(err)
	}
	for name, conn := range map[string]net.Conn{"cross-cluster": cross, "static-token": static, "default": nil} {
		if brokercore.KindAdmitted(brokercore.ConnKinds(conn), brokercore.KindServiceToken) {
			t.Errorf("the %s listener admits a service token", name)
		}
	}
}

func TestServiceTokenListenerMustBeLoopbackAndApartFromTheOthers(t *testing.T) {
	s := &Server{}
	for _, addr := range []string{"0.0.0.0:14327", "192.0.2.10:14327", "[::]:14327", ":14327", "localhost:14327", "127.0.0.2:14327", "[::1]:14327"} {
		if s.EnableServiceToken(addr) == nil {
			t.Errorf("service-token listener on %s accepted", addr)
		}
	}
	if err := s.EnableCrossCluster("127.0.0.1:14325"); err != nil {
		t.Fatal(err)
	}
	if err := s.EnableStaticToken("127.0.0.1:14326"); err != nil {
		t.Fatal(err)
	}
	for _, addr := range []string{"127.0.0.1:14325", "127.0.0.1:14326"} {
		if s.EnableServiceToken(addr) == nil {
			t.Errorf("the service-token listener took %s", addr)
		}
	}
	if err := s.EnableServiceToken("127.0.0.1:14327"); err != nil || s.serviceTokenAddr != "127.0.0.1:14327" {
		t.Fatalf("loopback refused: %v", err)
	}
	if s.EnableStaticToken("127.0.0.1:14327") == nil {
		t.Error("the static-token listener took the service-token port")
	}
}

func TestServeServiceTokenInjectsOnlyConnect(t *testing.T) {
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
	go func() { _ = serveServiceToken(front, merged, slog.New(slog.DiscardHandler)) }()

	bad, err := net.Dial("tcp", front.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(bad, proxyLine+"GET / HTTP/1.1\r\n\r\n")
	_ = bad.SetReadDeadline(time.Now().Add(5 * time.Second))
	// A reset or end is fine; a connection left open until the deadline is not.
	if _, err := io.ReadAll(bad); err != nil {
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			t.Fatal("a non-CONNECT stream was left open")
		}
	}
	_ = bad.Close()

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
		if len(kinds) != 1 || kinds[0] != brokercore.KindServiceToken {
			t.Errorf("kinds %v", kinds)
		}
		_ = c.Close()
	case <-time.After(5 * time.Second):
		t.Fatal("a CONNECT was not handed to the HTTP listener")
	}
}
