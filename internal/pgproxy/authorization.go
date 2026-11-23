package pgproxy

import (
	"context"
	"errors"
	"net/netip"
	"time"

	"github.com/Infisical/agent-vault/internal/brokercore"
)

// authorizationLoop bounds the lifetime of an already-open session after token revocation/expiry, grant
// removal, or a binding change.
func (b *Broker) authorizationLoop(ctx context.Context, token, hint, requested string, scope AgentScope, svc DatabaseService, terminate func(), peer netip.Addr) {
	b.authorizationLoopWith(ctx, token, hint, scope, svc.Name, func(ctx context.Context, current AgentScope) error {
		next, err := b.opts.Databases.ResolveDatabase(ctx, current, requested)
		if err != nil {
			return err
		}
		if next == nil || !sameBinding(svc, *next) {
			return errBindingChanged
		}
		return nil
	}, terminate, peer)
}

// errBindingChanged and errIdentityChanged are answers, not outages.
var (
	errBindingChanged  = errors.New("pgproxy: database binding changed")
	errIdentityChanged = errors.New("pgproxy: session identity changed")
)

// unconfirmed reports a recheck that got no answer, as opposed to a refusal.
func unconfirmed(verdict error, checkCtx context.Context) bool {
	if verdict == nil {
		return errors.Is(checkCtx.Err(), context.DeadlineExceeded)
	}
	return brokercore.DenialUnavailable(verdict) || brokercore.StoreUnavailable(verdict)
}

// identityChanged reports an answer, even a late one, that names a different identity than the session's own.
func identityChanged(current *AgentScope, checkErr error, scope *AgentScope) bool {
	return checkErr == nil && current != nil && (current.ActorID != scope.ActorID || current.VaultID != scope.VaultID || current.WorkloadID != scope.WorkloadID)
}

// authorizationLoopWith ends a session on a refusal, or once an unanswered recheck outlasts the grace.
func (b *Broker) authorizationLoopWith(ctx context.Context, token, hint string, scope AgentScope, service string, confirm func(context.Context, AgentScope) error, terminate func(), peer netip.Addr) {
	defer func() {
		if recover() != nil {
			terminate()
		}
	}()
	grace := b.opts.AuthorizationGrace
	// A check that stalls to its timeout ends up to one interval plus one timeout after the last confirmation; one more timeout is margin.
	if grace > 0 {
		grace = max(grace, b.opts.AuthorizationInterval+2*b.opts.AuthorizationTimeout)
	}
	lastConfirmed := time.Now()
	waiting := false
	ticker := time.NewTicker(b.opts.AuthorizationInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		checkCtx, cancel := context.WithTimeout(WithRecheck(ctx), b.opts.AuthorizationTimeout)
		// A late dependency cannot postpone termination; the watchdog waits out the grace left.
		budget := b.opts.AuthorizationTimeout
		if left := grace - time.Since(lastConfirmed); left > 0 {
			budget += left
		}
		watchdog := time.AfterFunc(budget, terminate)
		current, verdict := b.renewalAuthenticator(peer).Authenticate(checkCtx, token, hint)
		if verdict == nil && (current == nil || current.ActorID != scope.ActorID || current.VaultID != scope.VaultID || current.WorkloadID != scope.WorkloadID) {
			verdict = errIdentityChanged
		}
		if verdict == nil {
			verdict = confirm(checkCtx, *current)
		}
		stopped := watchdog.Stop()
		stalled := unconfirmed(verdict, checkCtx)
		answered := verdict == nil && checkCtx.Err() == nil
		cancel()
		if stopped && answered {
			if waiting {
				b.logger.Info("pgproxy: authorization confirmed again", "service", service, "actor", scope.ActorID)
				waiting = false
			}
			lastConfirmed = time.Now()
			continue
		}
		if ctx.Err() != nil {
			terminate()
			return
		}
		if stopped && stalled && time.Since(lastConfirmed) < grace {
			if !waiting {
				b.logger.Warn("pgproxy: authorization could not be confirmed; keeping the session until the grace period ends",
					"service", service, "actor", scope.ActorID, "grace", grace)
				waiting = true
			}
			continue
		}
		b.logger.Warn("pgproxy: authorization no longer confirmed; terminating session", "service", service, "actor", scope.ActorID, "unanswered", stalled)
		terminate()
		return
	}
}

func sameBinding(a, b DatabaseService) bool {
	a.MaxConns, b.MaxConns = 0, 0
	return a == b
}

// peerAuth adapts a PeerAuthenticator to the plain interface for one connection.
type peerAuth struct {
	auth    PeerAuthenticator
	peer    netip.Addr
	renewal bool
}

func (p peerAuth) Authenticate(ctx context.Context, token, hint string) (*AgentScope, error) {
	return p.auth.AuthenticatePeer(ctx, token, hint, p.peer, p.renewal)
}

// authenticator binds admission to the connection's peer when the configured
// authenticator supports it; otherwise it is the plain token check.
func (b *Broker) authenticator(peer netip.Addr) AgentAuthenticator {
	if auth, ok := b.opts.Auth.(PeerAuthenticator); ok && peer.IsValid() {
		return peerAuth{auth: auth, peer: peer}
	}
	return b.opts.Auth
}

func (b *Broker) renewalAuthenticator(peer netip.Addr) AgentAuthenticator {
	if auth, ok := b.opts.Auth.(PeerAuthenticator); ok && peer.IsValid() {
		return peerAuth{auth: auth, peer: peer, renewal: true}
	}
	return b.opts.Auth
}

type recheckKey struct{}

// WithRecheck marks a context as the periodic recheck of an open session.
func WithRecheck(ctx context.Context) context.Context {
	return context.WithValue(ctx, recheckKey{}, true)
}

// IsRecheck reports whether a DatabaseResolver call is the periodic recheck of
// an open session rather than an admission.
func IsRecheck(ctx context.Context) bool { v, _ := ctx.Value(recheckKey{}).(bool); return v }
