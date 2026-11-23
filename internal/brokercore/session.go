package brokercore

import (
	"context"
	"time"

	"github.com/Infisical/agent-vault/internal/store"
)

// DefaultMaxRequestBytes is the default request body cap on the MITM ingress, separate from the control-plane limitBody.
const DefaultMaxRequestBytes int64 = 1 << 30 // 1 GiB

// MaxMaterializeBytes caps request bodies buffered in RAM for body substitutions; small because they target API payloads.
const MaxMaterializeBytes int64 = 64 << 20 // 64 MiB

// ProxyScope is the resolved identity + vault context for a proxy request.
type ProxyScope struct {
	WorkloadID string // verified runtime instance UID; empty for legacy sessions
	AgentID    string // non-empty for agent tokens
	UserID     string // non-empty for user sessions
	VaultID    string
	VaultName  string
	VaultRole  string
	NotAfter   time.Time // zero, or the instant the session must end (a pool Pod's deadline)
	Pool       string    // catalog pool name, set by the Attestor for pool workers; empty matches no catalog grant
	// IdentityKind is how the workload proved itself (a Kind constant); empty for a legacy session.
	IdentityKind string
	// ClaimedRun is the Cursor run recorded on the live Pod (CursorRunAnnotation); empty when none.
	ClaimedRun string
	// ClaimedAccount is the Claude account recorded on the live Pod (ClaudeAccountAnnotation); empty when none.
	ClaimedAccount string
	// Pod locates the attested pool Pod for a later liveness check; zero for any other identity.
	Pod PodRef
	// Automation is the catalog Automation a verified agent token names
	// (KindStaticToken); empty for every other identity.
	Automation string
	// TokenSource names the proof behind Automation when it was not a static token; empty otherwise.
	TokenSource string
	// TokenOwner is the verified Gumloop owner id behind Automation, for the audit row; empty otherwise.
	TokenOwner string
	// TokenRun and TokenActor are the signed-token run and who started it, for the audit row; empty otherwise.
	TokenRun, TokenActor string
	// AttestedRequester is the login a shared proxy attested for the agent,
	// from its Pod's requester annotation; empty when the proxy names none.
	AttestedRequester string
}

// CursorRunAnnotation is where the spawn hook records the claimed Cursor run on the worker Pod, which cannot change it.
const CursorRunAnnotation = "gatehouse.trmlabs.com/cursor-request-id"

// ClaudeSessionAnnotation is where the spawn hook records the Claude session a runner Pod serves; the broker never trusts it.
const ClaudeSessionAnnotation = "gatehouse.trmlabs.com/claude-session"

// ClaudeAccountAnnotation is where the spawn hook records the Claude account a runner Pod serves, which the Pod cannot change.
const ClaudeAccountAnnotation = "gatehouse.trmlabs.com/claude-account"

// ActorID returns the non-empty principal ID (UserID or AgentID), used as the rate-limit actor dimension.
func (s *ProxyScope) ActorID() string {
	if s.UserID != "" {
		return s.UserID
	}
	return s.AgentID
}

// SessionResolver validates the bearer token and selects the vault; an empty hint means infer from session.
type SessionResolver interface {
	ResolveForProxy(ctx context.Context, token, vaultHint string) (*ProxyScope, error)
}

// SessionStore is the minimal store surface used by StoreSessionResolver.
// Kept narrow so tests can supply fakes without stubbing the full store.
type SessionStore interface {
	GetSession(ctx context.Context, rawToken string) (*store.Session, error)
	GetVault(ctx context.Context, name string) (*store.Vault, error)
	GetVaultByID(ctx context.Context, id string) (*store.Vault, error)
	GetVaultRole(ctx context.Context, actorID, vaultID string) (string, error)
	ListActorGrants(ctx context.Context, actorID string) ([]store.VaultGrant, error)
}

// StoreSessionResolver resolves sessions through a SessionStore. Now is
// injectable so tests can control expiry without wall-clock flake.
type StoreSessionResolver struct {
	Store SessionStore
	Now   func() time.Time
}

// NewStoreSessionResolver constructs a resolver backed by s; a nil s panics on use.
func NewStoreSessionResolver(s SessionStore) *StoreSessionResolver {
	return &StoreSessionResolver{Store: s, Now: time.Now}
}

// ResolveForProxy validates token, applies the vault hint, and returns a
// ProxyScope. See the sentinel errors in errors.go for the full taxonomy.
func (r *StoreSessionResolver) ResolveForProxy(ctx context.Context, token, vaultHint string) (*ProxyScope, error) {
	if token == "" {
		return nil, ErrInvalidSession
	}
	sess, err := r.Store.GetSession(ctx, token)
	if err != nil || sess == nil {
		return nil, lookupFailed(err, ErrInvalidSession)
	}
	now := r.Now
	if now == nil {
		now = time.Now
	}
	if sess.IsExpired(now()) {
		return nil, ErrInvalidSession
	}

	// Scoped session: vault is baked into the session. A hint must match
	// the session's vault name; never silently retarget.
	if sess.VaultID != "" {
		v, err := r.Store.GetVaultByID(ctx, sess.VaultID)
		if err != nil || v == nil {
			return nil, lookupFailed(err, ErrVaultNotFound)
		}
		if vaultHint != "" && vaultHint != v.Name {
			return nil, ErrVaultHintMismatch
		}
		return &ProxyScope{
			UserID:    sess.UserID,
			AgentID:   sess.AgentID,
			VaultID:   v.ID,
			VaultName: v.Name,
			VaultRole: sess.VaultRole,
		}, nil
	}

	// Instance-level agent token: resolve vault from hint, or from the
	// agent's unique grant if any.
	if sess.AgentID == "" {
		return nil, ErrNoVaultContext
	}

	if vaultHint != "" {
		v, err := r.Store.GetVault(ctx, vaultHint)
		if err != nil || v == nil {
			return nil, lookupFailed(err, ErrVaultNotFound)
		}
		role, err := r.Store.GetVaultRole(ctx, sess.AgentID, v.ID)
		if err != nil || role == "" {
			return nil, lookupFailed(err, ErrVaultAccessDenied)
		}
		return &ProxyScope{
			AgentID:   sess.AgentID,
			VaultID:   v.ID,
			VaultName: v.Name,
			VaultRole: role,
		}, nil
	}

	grants, err := r.Store.ListActorGrants(ctx, sess.AgentID)
	if err != nil {
		return nil, lookupFailed(err, ErrNoVaultContext)
	}
	switch len(grants) {
	case 0:
		return nil, ErrNoVaultContext
	case 1:
		g := grants[0]
		return &ProxyScope{
			AgentID:   sess.AgentID,
			VaultID:   g.VaultID,
			VaultName: g.VaultName,
			VaultRole: g.Role,
		}, nil
	default:
		return nil, ErrAgentVaultAmbiguous
	}
}

// lookupFailed is deny for a store read that failed, or a retryable refusal when the store did not answer.
func lookupFailed(err, deny error) error {
	if err != nil && StoreUnavailable(err) {
		return Unavailable("store_unavailable")
	}
	return deny
}
