package server

import (
	"bytes"
	"errors"
	"io"
	"log/slog"
	"net"
	"time"

	"github.com/Infisical/agent-vault/internal/brokercore"
)

// The service-token listener carries HTTP CONNECT only and admits only a service Pod's token.

// EnableServiceToken opens the listener on 127.0.0.1 behind a same-Pod TLS front that sends a PROXY header. It needs the credential proxy.
func (s *Server) EnableServiceToken(addr string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil || host != "127.0.0.1" {
		return errors.New("the service-token listener binds 127.0.0.1 only, behind its TLS front")
	}
	if addr == s.crossClusterAddr || addr == s.staticTokenAddr || addr == s.signedTokenAddr {
		return errors.New("the service-token listener needs its own port, apart from the cross-cluster, static-token and signed-token listeners")
	}
	s.serviceTokenAddr = addr
	return nil
}

var serviceTokenKinds = []string{brokercore.KindServiceToken}

var errServiceUnrouted = errors.New("service-token connection is not an HTTP CONNECT")

func routeServiceToken(c net.Conn) (net.Conn, error) {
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
		return nil, errServiceUnrouted
	}
	return &brokercore.KindedConn{Conn: c, Kinds: serviceTokenKinds, Prefix: bytes.NewReader(seen.Bytes())}, nil
}

func serveServiceToken(l net.Listener, httpLn *mergedListener, logger *slog.Logger) error {
	return acceptLoop(l, "service-token", logger, func(c net.Conn) {
		go func() {
			routed, err := routeServiceToken(c)
			if err != nil {
				_ = c.Close()
				return
			}
			httpLn.inject(routed)
		}()
	})
}
