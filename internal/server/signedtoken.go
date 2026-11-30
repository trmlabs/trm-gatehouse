package server

import (
	"bytes"
	"errors"
	"io"
	"log/slog"
	"net"
	"time"

	"github.com/trmlabs/trm-gatehouse/internal/brokercore"
)

// The signed-token listener carries HTTP CONNECT only and admits only signed-token harness ID tokens.

// EnableSignedToken opens the listener on 127.0.0.1 behind a same-Pod TLS front that sends a PROXY header. It needs the credential proxy.
func (s *Server) EnableSignedToken(addr string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil || host != "127.0.0.1" {
		return errors.New("the signed-token listener binds 127.0.0.1 only, behind its TLS front")
	}
	if addr == s.crossClusterAddr || addr == s.staticTokenAddr || addr == s.serviceTokenAddr {
		return errors.New("the signed-token listener needs its own port, apart from the cross-cluster, static-token and service-token listeners")
	}
	s.signedTokenAddr = addr
	return nil
}

var signedTokenKinds = []string{brokercore.KindSignedToken}

var errSignedUnrouted = errors.New("signed-token connection is not an HTTP CONNECT")

func routeSignedToken(c net.Conn) (net.Conn, error) {
	_ = c.SetReadDeadline(time.Now().Add(crossClusterRouteTimeout))
	defer func() { _ = c.SetReadDeadline(time.Time{}) }()
	var seen bytes.Buffer
	if _, err := brokercore.ReadProxyV1(io.TeeReader(c, &seen), c.RemoteAddr()); err != nil {
		return nil, err
	}
	head := make([]byte, 8)
	if _, err := io.ReadFull(c, head); err != nil {
		return nil, err
	}
	seen.Write(head)
	if string(head) != "CONNECT " {
		return nil, errSignedUnrouted
	}
	return &brokercore.KindedConn{Conn: c, Kinds: signedTokenKinds, Prefix: bytes.NewReader(seen.Bytes())}, nil
}

func serveSignedToken(l net.Listener, httpLn *mergedListener, logger *slog.Logger) error {
	return acceptLoop(l, "signed-token", logger, func(c net.Conn) {
		go func() {
			routed, err := routeSignedToken(c)
			if err != nil {
				_ = c.Close()
				return
			}
			httpLn.inject(routed)
		}()
	})
}
