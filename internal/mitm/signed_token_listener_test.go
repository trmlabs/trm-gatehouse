package mitm

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/Infisical/agent-vault/internal/agenttoken"
	"github.com/Infisical/agent-vault/internal/authorize"
	"github.com/Infisical/agent-vault/internal/brokercore"
)

type sourceVerifier struct{ source string }

func (v sourceVerifier) Verify(context.Context, string) (agenttoken.Session, error) {
	return agenttoken.Session{Automation: "agent-1", Pool: "automations", Source: v.source, Expires: time.Now().Add(time.Hour)}, nil
}

// The signed-token listener admits only an ID token a signed-token harness verified; the static-token listener still admits every source.
func TestSignedTokenListenerAdmitsOnlySignedTokens(t *testing.T) {
	peer := netip.MustParseAddr("192.0.2.7")
	for name, c := range map[string]struct {
		source string
		kinds  []string
		ok     bool
	}{
		"signed token on the signed-token listener":  {authorize.SourceSignedToken, []string{brokercore.KindSignedToken}, true},
		"static token on the signed-token listener":  {"", []string{brokercore.KindSignedToken}, false},
		"Gumloop token on the signed-token listener": {authorize.SourceGumloopOIDC, []string{brokercore.KindSignedToken}, false},
		"Google token on the signed-token listener":  {authorize.SourceGoogleOIDC, []string{brokercore.KindSignedToken}, false},
		"static token on the static-token listener":  {"", []string{brokercore.KindStaticToken}, true},
		"Gumloop token on the static-token listener": {authorize.SourceGumloopOIDC, []string{brokercore.KindStaticToken}, true},
		"signed token on the static-token listener":  {authorize.SourceSignedToken, []string{brokercore.KindStaticToken}, true},
		"signed token on a listener with two kinds":  {authorize.SourceSignedToken, []string{brokercore.KindSignedToken, brokercore.KindStaticToken}, false},
		"signed token on a pool listener":            {authorize.SourceSignedToken, nil, false},
		"signed token on the cross-cluster listener": {authorize.SourceSignedToken, []string{brokercore.KindProxyAttested}, false},
	} {
		a, b := net.Pipe()
		conn := net.Conn(a)
		if c.kinds != nil {
			conn = &brokercore.KindedConn{Conn: a, Kinds: c.kinds}
		}
		ctx := withPeerConn(context.Background(), &peerConn{Conn: conn})
		p := &Proxy{agentTokens: sourceVerifier{c.source}, attestor: kindAttestor{brokercore.KindStaticToken}}
		_, err := p.resolveScope(ctx, "token", "", peer, nil, false)
		if (err == nil) != c.ok {
			t.Errorf("%s: err %v", name, err)
		}
		if !c.ok && c.kinds != nil && len(c.kinds) == 1 && c.kinds[0] == brokercore.KindSignedToken && brokercore.DenialReason(err) != reasonListenerKind {
			t.Errorf("%s: reason %q", name, brokercore.DenialReason(err))
		}
		_ = a.Close()
		_ = b.Close()
	}
}

// A pod-token scope is never admitted by the signed-token listener, which never reaches the Attestor.
func TestSignedTokenListenerNeverUsesTheAttestor(t *testing.T) {
	peer := netip.MustParseAddr("192.0.2.7")
	a, b := net.Pipe()
	defer func() { _ = a.Close(); _ = b.Close() }()
	ctx := withPeerConn(context.Background(), &peerConn{Conn: &brokercore.KindedConn{Conn: a, Kinds: []string{brokercore.KindSignedToken}}})
	p := &Proxy{attestor: kindAttestor{brokercore.KindPodToken}}
	if _, err := p.resolveScope(ctx, "token", "", peer, nil, false); brokercore.DenialReason(err) != reasonNoVerifier {
		t.Errorf("the signed-token listener fell back to the Attestor: %v", err)
	}
}
