package brokercore

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"

	"github.com/Infisical/agent-vault/internal/auditchain"
)

func TestKindedConnReadsItsPrefixFirst(t *testing.T) {
	client, server := net.Pipe()
	go func() { _, _ = io.WriteString(client, "rest"); _ = client.Close() }()
	c := &KindedConn{Conn: server, Kinds: []string{KindProxyAttested}, Prefix: strings.NewReader("head-")}
	b, err := io.ReadAll(c)
	if err != nil || string(b) != "head-rest" {
		t.Fatalf("read %q %v", b, err)
	}
	if !KindAdmitted(ConnKinds(c), KindProxyAttested) || KindAdmitted(ConnKinds(c), KindPodToken) {
		t.Fatal("tagged connection admits the wrong kinds")
	}
	if KindAdmitted(ConnKinds(server), KindProxyAttested) || !KindAdmitted(ConnKinds(server), KindPodToken) || !KindAdmitted(ConnKinds(nil), "") {
		t.Fatal("untagged connection admits the wrong kinds")
	}
}

// An unfinished check is still a refusal to every caller; only DenialUnavailable tells it apart, and wrapping or a peer keeps the mark.
func TestUnavailableIsARefusalMarkedRetryable(t *testing.T) {
	err := Unavailable("store_unavailable")
	if !errors.Is(err, ErrInvalidSession) || DenialReason(err) != "store_unavailable" || !DenialUnavailable(err) {
		t.Fatalf("unavailable refusal %v", err)
	}
	if wrapped := fmt.Errorf("resolve: %w", err); !DenialUnavailable(wrapped) || !errors.Is(wrapped, ErrInvalidSession) {
		t.Fatal("wrapping lost the mark or the refusal")
	}
	peer := netip.MustParseAddr("10.0.0.1")
	if !DenialUnavailable(WithPeer(err, peer)) {
		t.Fatal("WithPeer lost the mark")
	}
	keyed := WithPeer(DeniedKey("token_signature", "k1"), peer)
	if DenialUnavailable(keyed) || DenialKey(keyed).Peer != "10.0.0.1" {
		t.Fatal("a key refusal became retryable or lost its peer")
	}
	for _, lasting := range []error{nil, Denied("pod_unreadable"), ErrInvalidSession, ErrVaultAccessDenied} {
		if DenialUnavailable(lasting) {
			t.Fatalf("%v marked retryable", lasting)
		}
	}
}

// Fill never blanks a value the event already holds, and records an unfit workload value as invalid.
func TestDenialContextFill(t *testing.T) {
	e := auditchain.Event{Event: auditchain.EventDenied, Pool: "kept", PodUID: "kept-uid"}
	(&DenialContext{PodName: "has space", Namespace: "agents", ClaimedAccount: "acct-1", ClaimedSession: "bad\"quote"}).Fill(&e)
	if e.Pool != "kept" || e.PodUID != "kept-uid" || e.PodName != "invalid" || e.PodNamespace != "agents" || e.ClaimedAccount != "acct-1" || e.ClaimedSession != "invalid" {
		t.Fatalf("event %+v", e)
	}
	if e.Validate() != nil {
		t.Fatal("a filled event fails validation")
	}
	var none *DenialContext
	none.Fill(&e)
}

func TestDenialContextFillHashesRejectedClaims(t *testing.T) {
	var e auditchain.Event
	(&DenialContext{PodUID: "pod-uid", ClaimedAccount: "user_01AbC", ClaimedSession: "${x}"}).Fill(&e)
	if e.ClaimedAccount != "user_01AbC" || e.ClaimedAccountSHA256 != "" || e.ClaimedSession != "invalid" || len(e.ClaimedSessionSHA256) != 12 || !e.UnverifiedPod {
		t.Fatalf("event %+v", e)
	}
	verified := auditchain.Event{PodUID: "pod-uid"}
	(&DenialContext{PodUID: "pod-uid"}).Fill(&verified)
	if verified.UnverifiedPod {
		t.Fatal("a Pod already verified was marked unverified")
	}
}

func TestWithDenialContextWrapsAnyError(t *testing.T) {
	known := DenialContext{Pool: "pool-a", Namespace: "agents", PodName: "runner-1", PodUID: "pod-uid"}
	for _, sentinel := range []error{ErrInvalidSession, ErrVaultAccessDenied, ErrVaultHintMismatch} {
		err := WithDenialContext(sentinel, known)
		if !errors.Is(err, sentinel) || err.Error() != sentinel.Error() || DenialReason(err) != "" || DenialUnavailable(err) {
			t.Fatalf("%v wrapped as %v reason %q", sentinel, err, DenialReason(err))
		}
		if got := DenialKnown(err); got == nil || *got != known {
			t.Fatalf("known %+v", got)
		}
		if sentinel != ErrInvalidSession && errors.Is(err, ErrInvalidSession) {
			t.Fatalf("%v matched ErrInvalidSession", sentinel)
		}
	}
	if WithDenialContext(nil, known) != nil {
		t.Fatal("nil wrapped")
	}
}

func TestDenialContextFillVerifiedKeepsPodAndAgent(t *testing.T) {
	var e auditchain.Event
	(&DenialContext{PodUID: "pod-uid", Agent: "agent", Verified: true}).Fill(&e)
	if e.UnverifiedPod || e.Agent != "agent" || e.PodUID != "pod-uid" {
		t.Fatalf("verified fill %+v", e)
	}
	var read auditchain.Event
	(&DenialContext{PodUID: "pod-uid", Agent: "agent"}).Fill(&read)
	if !read.UnverifiedPod || read.Agent != "" {
		t.Fatalf("read-only fill %+v", read)
	}
}
