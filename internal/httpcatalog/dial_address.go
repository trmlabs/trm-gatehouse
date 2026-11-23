package httpcatalog

import (
	"context"
	"net"
	"strconv"
	"strings"
)

type dialKey struct{}

type dialTarget struct{ from, to string }

// WithDialAddress asks the dialer to connect to address when a connection to from (host:port) is opened;
// the URL, Host header and TLS server name stay as they were.
func WithDialAddress(ctx context.Context, from, to string) context.Context {
	return context.WithValue(ctx, dialKey{}, dialTarget{from, to})
}

// DialAddress is the address to connect to for addr: the override for this context when it names addr, else addr itself.
func DialAddress(ctx context.Context, addr string) string {
	if t, ok := ctx.Value(dialKey{}).(dialTarget); ok && strings.EqualFold(t.from, addr) {
		return t.to
	}
	return addr
}

// HostPort is the host:port a connection to the entry opens, with the default port filled in.
func (e *Entry) HostPort() string { return net.JoinHostPort(e.Host, strconv.Itoa(e.Port)) }
