package pgproxy

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Infisical/agent-vault/internal/hashicorp"
	"github.com/Infisical/agent-vault/internal/store"
)

// CleanupJournal is the store's per-replica cleanup journal. Owner expiry is
// written and compared by the database clock inside these methods.
type CleanupJournal interface {
	CheckDatabaseCleanupOwner(context.Context, string) error
	ClaimDatabaseCleanupOwner(context.Context, string, time.Duration) error
	RenewDatabaseCleanupOwner(context.Context, string, time.Duration) error
	ReleaseDatabaseCleanupOwner(context.Context, string) error
	ClaimOrphanedDatabaseCleanup(context.Context, string) (int, error)
	LiveDatabaseCleanupOwners(context.Context) (int, error)
	AddDatabaseCleanup(context.Context, string, store.DatabaseCleanup) error
	SetDatabaseCleanupLease(context.Context, string, string, string) error
	MarkDatabaseCleanupTokenRevoked(context.Context, string, string) error
	AdoptDatabaseCleanup(context.Context, string, string, string, string, time.Duration) error
	SettledDatabaseCleanup(context.Context, string, time.Duration) ([]store.DatabaseCleanup, error)
	QuarantineDatabaseCleanup(context.Context, string, string) error
	ReleaseDatabaseCleanupQuarantine(context.Context, string, string) error
	DatabaseBindingQuarantined(context.Context, string) (bool, error)
	ListDatabaseCleanup(context.Context) ([]store.DatabaseCleanup, error)
	ListOwnedDatabaseCleanup(context.Context, string) ([]store.DatabaseCleanup, error)
	DeleteDatabaseCleanup(context.Context, string) error
	ConfirmDatabaseCleanup(context.Context, string, string, string) error
}

type DurableLeaseOptions struct {
	TokenTTL      time.Duration
	RetryInterval time.Duration
	// OwnerTTL is the takeover delay: survivors may claim this replica's records once this long has passed, by
	// the database clock, since its last renewal.
	OwnerTTL time.Duration
	// FenceAfter stops this replica when no renewal has succeeded for this long since the renewal was sent.
	FenceAfter time.Duration
	// Heartbeat is the renewal interval. Default one sixth of OwnerTTL.
	Heartbeat time.Duration
	// Replica names the broker in owner IDs, for operators. Each process adds a
	// random suffix, so a restarted Pod never inherits its predecessor's records.
	Replica string
	// Logger names a refused start or a duplicate-name fence. Default discard.
	Logger *slog.Logger
	// IssueTimeout bounds one issuance from child token to journaled lease.
	// Neither its caller leaving nor a graceful Close cuts it short.
	IssueTimeout time.Duration
	// OrphanAge is how old an unaccounted lease must be, by Vault's clock, to be revoked as an orphan.
	// At least IssueTimeout plus 30s, so clock skew between Vault and the broker never makes an issuance under way look like one. Default IssueTimeout plus a minute.
	OrphanAge time.Duration
	// UnknownSettle is how long an unknown issuance's child token must have been dead, by the database clock,
	// before Vault's lease list is read to clear it.
	UnknownSettle time.Duration
	// UnknownRecheck spaces automatic checks of one unknown issuance that
	// could not be cleared. Default 30s.
	UnknownRecheck time.Duration
	// SharedRoleMaxTTL closes a shared role's unknown issuance once its token has
	// been dead this long (at least the role's max_ttl). Default 768h, Vault's system max.
	SharedRoleMaxTTL time.Duration
	// SharedWarnEvery spaces the warning for one open shared-role record. Default 1h.
	SharedWarnEvery time.Duration
}

type durableLease struct {
	accessor string
	binding  string
	expires  time.Time
	session  *hashicorp.DatabaseSession // revokes itself while this process holds it
}

// DurableLeaseMinter journals a child-token accessor before credential issuance.
// Only an orphan lease Vault refuses to revoke on two checks in a row closes the binding, fleet-wide.
type DurableLeaseMinter struct {
	client  *hashicorp.Client
	journal CleanupJournal
	opts    DurableLeaseOptions
	owner   string
	ctx     context.Context
	cancel  context.CancelFunc
	done    chan struct{}
	// keys serializes work per database; gate is shared by that work and exclusive for Close.
	gate     workGate
	keys     keyedLocks
	inflight atomic.Int64  // database work under way
	workGen  atomic.Uint64 // bumped each time database work ends
	// endedMu guards ended: per database, the work generation its last work ended at; pruned once a pass lists past it.
	endedMu  sync.Mutex
	ended    map[string]uint64
	activeMu sync.Mutex
	active   map[string]durableLease
	closed   bool
	closeErr error

	releaseOnce sync.Once
	releaseErr  error

	renewMu   sync.Mutex
	lastRenew time.Time // send time of the last successful renewal
	fenced    atomic.Bool
	live      atomic.Int64
	kick      chan struct{}

	draining atomic.Bool // shutdown has begun: no new issuance starts

	checkMu sync.Mutex           // one pass of unknown-issuance checks at a time
	checked map[string]time.Time // last check per unknown issuance; under checkMu
	refused map[string]int       // checks in a row whose orphan revoke Vault refused; under checkMu
	warned  map[string]time.Time // last shared-role warning per unknown issuance; under checkMu
}

func NewDurableLeaseMinter(ctx context.Context, client *hashicorp.Client, journal CleanupJournal, opts DurableLeaseOptions) (*DurableLeaseMinter, error) {
	if client == nil || journal == nil {
		return nil, fmt.Errorf("database cleanup requires Vault and durable storage")
	}
	if opts.TokenTTL <= 0 {
		opts.TokenTTL = time.Hour
	}
	if opts.RetryInterval <= 0 {
		opts.RetryInterval = time.Second
	}
	if opts.OwnerTTL <= 0 {
		opts.OwnerTTL = 30 * time.Second
	}
	if opts.FenceAfter <= 0 {
		opts.FenceAfter = opts.OwnerTTL * 2 / 3
	}
	if opts.Heartbeat <= 0 {
		opts.Heartbeat = opts.OwnerTTL / 6
	}
	if opts.IssueTimeout <= 0 {
		opts.IssueTimeout = defaultHandshakeTimeout
	}
	if opts.UnknownSettle <= 0 {
		opts.UnknownSettle = 3 * time.Minute
	}
	if opts.SharedRoleMaxTTL <= 0 {
		opts.SharedRoleMaxTTL = 768 * time.Hour
	}
	if opts.SharedWarnEvery <= 0 {
		opts.SharedWarnEvery = time.Hour
	}
	if opts.UnknownRecheck <= 0 {
		opts.UnknownRecheck = 30 * time.Second
	}
	if opts.OwnerTTL < 3*time.Second || opts.TokenTTL < time.Second || opts.TokenTTL > 24*time.Hour ||
		opts.Heartbeat >= opts.FenceAfter || opts.FenceAfter >= opts.OwnerTTL ||
		(opts.OrphanAge > 0 && opts.OrphanAge < opts.IssueTimeout+orphanAgeMargin) {
		return nil, fmt.Errorf("invalid database lifecycle timing")
	}
	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		return nil, err
	}
	owner := fmt.Sprintf("%x", random)
	if opts.Replica != "" {
		owner = opts.Replica + "/" + owner
	}
	m := &DurableLeaseMinter{client: client, journal: journal, opts: opts, owner: owner, done: make(chan struct{}), active: make(map[string]durableLease), kick: make(chan struct{}, 1), checked: make(map[string]time.Time), refused: make(map[string]int), warned: make(map[string]time.Time)}
	m.ctx, m.cancel = context.WithCancel(ctx)
	if opts.Logger == nil {
		opts.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
		m.opts.Logger = opts.Logger
	}
	sent, err := claimOwner(ctx, journal, m.owner, opts)
	if err != nil {
		m.cancel()
		return nil, err
	}
	m.lastRenew = sent
	m.live.Store(1)
	if n, err := journal.LiveDatabaseCleanupOwners(ctx); err == nil && n > 0 {
		m.live.Store(int64(n))
	}
	// A restart takes over expired predecessors at once rather than a heartbeat later.
	if claimed, err := journal.ClaimOrphanedDatabaseCleanup(ctx, m.owner); err == nil && claimed > 0 {
		m.kick <- struct{}{}
	}
	go m.run()
	return m, nil
}

// claimOwner registers this process.
func claimOwner(ctx context.Context, journal CleanupJournal, owner string, opts DurableLeaseOptions) (time.Time, error) {
	deadline := time.Now().Add(opts.OwnerTTL + opts.Heartbeat)
	for {
		sent := time.Now()
		err := journal.ClaimDatabaseCleanupOwner(ctx, owner, opts.OwnerTTL)
		if !errors.Is(err, store.ErrReplicaNameInUse) {
			return sent, err
		}
		if time.Now().After(deadline) {
			opts.Logger.Error("pgproxy: replica name held by another live broker; refusing to start", slog.String("replica", opts.Replica))
			return time.Time{}, fmt.Errorf("%w: replica %q (each broker needs its own AGENT_VAULT_REPLICA)", store.ErrReplicaNameInUse, opts.Replica)
		}
		select {
		case <-ctx.Done():
			return time.Time{}, ctx.Err()
		case <-time.After(opts.Heartbeat):
		}
	}
}

// AuthorityDone closes when this replica fences itself or closes. The broker
// then stops accepting and closes every session.
func (m *DurableLeaseMinter) AuthorityDone() <-chan struct{} { return m.ctx.Done() }

// Owner is this process's owner ID in the journal, for session rows.
func (m *DurableLeaseMinter) Owner() string { return m.owner }

// Fenced reports that this replica lost or could not renew its owner row.
func (m *DurableLeaseMinter) Fenced() bool { return m.fenced.Load() }

// Ready reports a fresh owner row: claimed at start or renewed within half the fence deadline.
// A restarted process is ready only once it holds its own new row.
func (m *DurableLeaseMinter) Ready() bool {
	return !m.fenced.Load() && !m.draining.Load() && m.ctx.Err() == nil && m.untilFence(time.Now()) > m.opts.FenceAfter/2
}

// LiveReplicas is the number of live owner rows at the last heartbeat,
// including this replica.
func (m *DurableLeaseMinter) LiveReplicas() int { return int(max(1, m.live.Load())) }

// It counts both monotonic and wall time since the last renewal was sent: the monotonic clock can stop while
// a host is suspended, and the larger reading wins.
func (m *DurableLeaseMinter) untilFence(now time.Time) time.Duration {
	m.renewMu.Lock()
	last := m.lastRenew
	m.renewMu.Unlock()
	elapsed := max(now.Sub(last), now.Round(0).Sub(last.Round(0)))
	return m.opts.FenceAfter - elapsed
}

func (m *DurableLeaseMinter) fence() {
	m.fenced.Store(true)
	m.cancel()
}

// heartbeat renews the owner row, then claims orphaned records.
// It returns false when this replica must fence: ownership is lost, or the fence deadline passed.
func (m *DurableLeaseMinter) heartbeat() bool {
	sent := time.Now()
	remaining := m.untilFence(sent)
	if remaining <= 0 {
		return false
	}
	ctx, cancel := context.WithTimeout(m.ctx, min(m.opts.Heartbeat, remaining))
	defer cancel()
	err := m.journal.RenewDatabaseCleanupOwner(ctx, m.owner, m.opts.OwnerTTL)
	if errors.Is(err, store.ErrReplicaNameInUse) {
		m.opts.Logger.Error("pgproxy: replica name held by another live broker; fencing", slog.String("replica", m.opts.Replica))
		return false
	}
	if errors.Is(err, store.ErrDatabaseCleanupOwnershipLost) {
		return false
	}
	if err != nil {
		return m.untilFence(time.Now()) > 0
	}
	m.renewMu.Lock()
	m.lastRenew = sent
	m.renewMu.Unlock()
	if n, err := m.journal.LiveDatabaseCleanupOwners(ctx); err == nil && n > 0 {
		m.live.Store(int64(n))
	}
	if claimed, err := m.journal.ClaimOrphanedDatabaseCleanup(ctx, m.owner); err == nil && claimed > 0 {
		select {
		case m.kick <- struct{}{}:
		default:
		}
	}
	return true
}

// lockAll waits for every database's work to finish and holds all of it off until the returned unlock.
func (m *DurableLeaseMinter) lockAll(ctx context.Context) (func(), error) {
	// A waiting caller holds off new shared takers, so overlapping database work cannot starve it.
	if err := m.gate.lock(ctx); err != nil {
		return nil, err
	}
	return m.gate.unlock, nil
}

// lockDatabase serializes work on one binding, beside work on any other.
func (m *DurableLeaseMinter) lockDatabase(ctx context.Context, binding string) (func(), error) {
	// The key comes first so a caller queued behind a busy binding holds no share of the gate.
	unlock, err := m.keys.lock(ctx, binding)
	if err != nil {
		return nil, err
	}
	if err := lockGate(ctx, m.gate.tryRLock); err != nil {
		unlock()
		return nil, err
	}
	end := m.beginWork()
	return func() { end(); m.noteEnded(binding); m.gate.rUnlock(); unlock() }, nil
}

// noteEnded records that work on binding ended, before its key is released.
func (m *DurableLeaseMinter) noteEnded(binding string) {
	m.endedMu.Lock()
	defer m.endedMu.Unlock()
	if m.ended == nil {
		m.ended = map[string]uint64{}
	}
	m.ended[binding] = m.workGen.Load()
}

// endedSince reports whether work on binding ended after generation gen, and forgets every database's work at or before it.
func (m *DurableLeaseMinter) endedSince(binding string, gen uint64) bool {
	m.endedMu.Lock()
	defer m.endedMu.Unlock()
	for b, at := range m.ended {
		if at <= gen {
			delete(m.ended, b)
		}
	}
	_, ok := m.ended[binding]
	return ok
}

// beginWork marks database work under way; the returned func ends it and bumps the work generation.
func (m *DurableLeaseMinter) beginWork() func() {
	m.inflight.Add(1)
	return func() { m.workGen.Add(1); m.inflight.Add(-1) }
}

// ConfirmDatabaseCleanup serializes operator attestation with issuance and reconciliation.
// A response that arrived while the operator was investigating must remain a known lease.
func (m *DurableLeaseMinter) ConfirmDatabaseCleanup(ctx context.Context, accessor, evidence string) error {
	// The record names its binding, and only issuance and cleanup under that binding can race it.
	found, err := m.journal.ListDatabaseCleanup(ctx)
	if err != nil {
		return err
	}
	binding := ""
	for _, record := range found {
		if record.Accessor == accessor {
			binding = record.Binding
			break
		}
	}
	if binding == "" {
		return fmt.Errorf("unknown-issuance record not found")
	}
	unlock, err := m.lockDatabase(ctx, binding)
	if err != nil {
		return err
	}
	defer unlock()
	if m.ctx.Err() != nil || m.closed || m.untilFence(time.Now()) <= 0 {
		return fmt.Errorf("database cleanup authority unavailable")
	}
	if err := m.journal.CheckDatabaseCleanupOwner(ctx, m.owner); err != nil {
		return fmt.Errorf("database cleanup authority unavailable")
	}
	records, err := m.journal.ListDatabaseCleanup(ctx)
	if err != nil {
		return err
	}
	unknown := false
	for _, record := range records {
		if record.Accessor == accessor {
			unknown = record.LeaseID == ""
			break
		}
	}
	if !unknown {
		return fmt.Errorf("unknown-issuance record not found")
	}
	// The record's child token is not revoked here: its value died with the process that held it, and it expires
	// within its TTL, revoking any lease it issued.
	return m.journal.ConfirmDatabaseCleanup(ctx, m.owner, accessor, evidence)
}

func (m *DurableLeaseMinter) run() {
	defer close(m.done)
	heartbeat := time.NewTicker(m.opts.Heartbeat)
	defer heartbeat.Stop()
	retry := time.NewTicker(m.opts.RetryInterval)
	defer retry.Stop()
	fence := time.NewTimer(m.untilFence(time.Now()))
	defer fence.Stop()
	// Heartbeats must continue while a failed external cleanup is timing out.
	var cleanup sync.WaitGroup
	defer cleanup.Wait()
	busy := make(chan struct{}, 1)
	for {
		reconcile := false
		select {
		case <-m.ctx.Done():
			return
		case <-fence.C:
			m.fence()
			return
		case <-heartbeat.C:
			if !m.heartbeat() {
				m.fence()
				return
			}
			fence.Reset(m.untilFence(time.Now()))
		case <-retry.C:
			reconcile = true
		case <-m.kick:
			reconcile = true
		}
		if reconcile {
			select {
			case busy <- struct{}{}:
				cleanup.Add(1)
				go func() {
					defer cleanup.Done()
					defer func() { <-busy }()
					m.reconcilePass()
					// Unknown issuances are checked outside the gate so a slow Vault never holds up issuance.
					m.checkUnknowns()
				}()
			default:
			}
		}
	}
}

// reconcilePass revokes unheld known leases per database, skipping any database that is busy.
func (m *DurableLeaseMinter) reconcilePass() {
	if !m.gate.tryRLock() {
		return
	}
	defer m.gate.rUnlock()
	ctx, cancel := context.WithTimeout(m.ctx, leaseRevokeTimeout)
	defer cancel()
	// Claim on every pass so a dead replica's records move soon after it expires.
	if m.untilFence(time.Now()) > 0 {
		_, _ = m.journal.ClaimOrphanedDatabaseCleanup(ctx, m.owner)
	}
	_ = m.reconcileDatabases(ctx, func(binding string) (func(), bool) { return m.keys.tryLock(binding) })
}

// reconcileDatabases reconciles each binding with records under its lock, skipping refused ones; the caller holds the gate.
func (m *DurableLeaseMinter) reconcileDatabases(ctx context.Context, lock func(binding string) (func(), bool)) error {
	byBinding := map[string][]store.DatabaseCleanup{}
	var listedAt uint64
	list := func() error {
		gen := m.workGen.Load()
		records, err := m.journal.ListOwnedDatabaseCleanup(ctx, m.owner)
		if err != nil {
			return err
		}
		listedAt = gen
		clear(byBinding)
		for _, record := range records {
			byBinding[record.Binding] = append(byBinding[record.Binding], record)
		}
		return nil
	}
	if err := list(); err != nil {
		return err
	}
	m.endedSince("", listedAt)
	if err := m.journal.CheckDatabaseCleanupOwner(ctx, m.owner); err != nil {
		return err
	}
	var order []string
	for binding := range byBinding {
		order = append(order, binding)
	}
	slices.Sort(order)
	var failure error
	relisted := false
	for _, binding := range order {
		unlock, ok := lock(binding)
		if !ok {
			continue
		}
		// Work on this database since the list may have cleared some of its records: re-read once per pass, and leave a later busy database to the next pass.
		if m.endedSince(binding, listedAt) {
			if relisted {
				unlock()
				continue
			}
			relisted = true
			if err := list(); err != nil {
				unlock()
				failure = err
				continue
			}
		}
		end := m.beginWork()
		err := m.reconcileRecords(ctx, binding, byBinding[binding], false)
		end()
		unlock()
		if err != nil {
			failure = err
		}
	}
	return failure
}

func databaseBinding(vaultID string, svc *DatabaseService) string {
	// A reconfigured binding retains its identity so unresolved old credentials
	// prevent reopening the same service under a different mount or role.
	return vaultID + "/" + svc.Name
}

// reconcile revokes this replica's records that no live session holds, including records claimed from dead
// replicas.
func (m *DurableLeaseMinter) reconcile(ctx context.Context, binding string) error {
	return m.reconcileBinding(ctx, binding, true)
}

// reconcileBinding is reconcile for one binding; checkQuarantine also fails it while an unrevocable orphan is held.
func (m *DurableLeaseMinter) reconcileBinding(ctx context.Context, binding string, checkQuarantine bool) error {
	if err := m.journal.CheckDatabaseCleanupOwner(ctx, m.owner); err != nil {
		return err
	}
	records, err := m.journal.ListOwnedDatabaseCleanup(ctx, m.owner)
	if err != nil {
		return err
	}
	return m.reconcileRecords(ctx, binding, records, checkQuarantine)
}

// reconcileRecords is reconcileBinding over records the caller already listed; each revoke still checks ownership first.
func (m *DurableLeaseMinter) reconcileRecords(ctx context.Context, binding string, records []store.DatabaseCleanup, checkQuarantine bool) error {
	m.activeMu.Lock()
	active := make(map[string]bool, len(m.active))
	for _, lease := range m.active {
		active[lease.accessor] = true
	}
	m.activeMu.Unlock()
	var failure error
	for _, record := range records {
		if active[record.Accessor] || record.LeaseID == "" || (binding != "" && binding != record.Binding) {
			continue
		}
		if err := m.journal.CheckDatabaseCleanupOwner(ctx, m.owner); err != nil {
			return err
		}
		// A record no live session holds is a dead session's: its credential is revoked by path, its child token is not (no policy could limit accessor revoke to the broker's own tokens).
		// The journal is the broker's own record of what it minted, so a restarted replica may still revoke it.
		m.client.AdoptLease(record.LeaseID)
		cleanupCtx, cancel := context.WithTimeout(ctx, leaseRevokeTimeout)
		err := m.client.RevokeDatabaseLeaseConfirmed(cleanupCtx, record.LeaseID)
		cancel()
		if err == nil {
			err = m.journal.DeleteDatabaseCleanup(ctx, record.Accessor)
		}
		if err != nil {
			failure = fmt.Errorf("database binding cleanup incomplete: %w", err)
		}
	}
	if failure == nil && checkQuarantine && binding != "" {
		// An unknown issuance whose orphan Vault cannot revoke, held by any
		// replica, closes the binding.
		if quarantined, err := m.journal.DatabaseBindingQuarantined(ctx, binding); err != nil || quarantined {
			failure = errors.New("database binding cleanup incomplete: Vault cannot revoke an orphan lease under this role")
		}
	}
	return failure
}

// unknownState is where one check left an unknown issuance.
type unknownState int

const (
	// unknownUnavailable: the check could not finish (a journal or Vault call failed or timed out, or the minter
	// is stopping), or Vault refused an orphan's revocation for the first time.
	unknownUnavailable unknownState = iota
	// unknownPending: a complete check found no orphan Vault refuses to revoke, but leases the journal does not
	// account for yet.
	unknownPending
	// unknownCleared: Vault holds no credential from it; the record is closed.
	unknownCleared
	// unknownStuck: Vault refused to revoke an orphan lease under the role on
	// two checks in a row, a database fault. Only this closes the binding.
	unknownStuck
)

// orphanAgeMargin is the least OrphanAge may exceed IssueTimeout by, for clock skew between Vault and the broker.
const orphanAgeMargin = 30 * time.Second

// orphanAge is how old an unaccounted lease must be, by Vault's clock.
func (m *DurableLeaseMinter) orphanAge() time.Duration {
	if m.opts.OrphanAge > 0 {
		return m.opts.OrphanAge
	}
	return m.opts.IssueTimeout + time.Minute
}

// credentialPath is one mount and role whose unknown issuances share a check.
type credentialPath struct{ mount, role string }

// pathCheck is the outcome of one check of a credential path, shared by every
// unknown issuance under it.
type pathCheck struct {
	listed, unaccounted, young, refused int
	unavailable                         bool
	shared                              bool // not a Gatehouse role: never listed
}

// gatehouseRolePrefix names the Vault roles only Gatehouse uses.
const gatehouseRolePrefix = "gatehouse-"

func gatehouseRole(role string) bool { return strings.HasPrefix(role, gatehouseRolePrefix) }

// state is where this check leaves an issuance that Vault refused to revoke
// an orphan for on refusals checks in a row (zero when it did not refuse).
func (c pathCheck) state(refusals int) unknownState {
	switch {
	case refusals >= 2:
		return unknownStuck
	case refusals == 1 || c.unavailable || c.shared:
		return unknownUnavailable
	case c.unaccounted > 0:
		return unknownPending
	}
	return unknownCleared
}

// checkUnknowns clears an unknown issuance once its child token has been dead for UnknownSettle and Vault's
// lease list holds no lease the journal does not account for. Only gatehouse-* roles are ever listed or revoked.
func (m *DurableLeaseMinter) checkUnknowns() {
	m.checkMu.Lock()
	defer m.checkMu.Unlock()
	if m.ctx.Err() != nil || m.untilFence(time.Now()) <= 0 {
		return
	}
	ctx, cancel := context.WithTimeout(m.ctx, leaseRevokeTimeout)
	err := m.journal.CheckDatabaseCleanupOwner(ctx, m.owner)
	var records []store.DatabaseCleanup
	if err == nil {
		records, err = m.journal.ListOwnedDatabaseCleanup(ctx, m.owner)
	}
	cancel()
	if err != nil {
		return
	}
	now := time.Now()
	current := make(map[string]bool)
	var due []store.DatabaseCleanup
	for _, record := range records {
		if record.LeaseID != "" {
			continue
		}
		current[record.Accessor] = true
		if record.Mount == "" || record.Role == "" {
			// A mark an older build wrote for any unknown issuance.
			// Such a record cannot be checked until a request for its binding adopts a mount and role.
			if record.Quarantined {
				ctx, cancel := context.WithTimeout(m.ctx, leaseRevokeTimeout)
				_ = m.journal.ReleaseDatabaseCleanupQuarantine(ctx, m.owner, record.Accessor)
				cancel()
			}
			continue
		}
		if last, ok := m.checked[record.Accessor]; !ok || now.Sub(last) >= m.opts.UnknownRecheck {
			due = append(due, record)
		}
	}
	for accessor := range m.checked {
		if !current[accessor] {
			delete(m.checked, accessor)
		}
	}
	for accessor := range m.refused {
		if !current[accessor] {
			delete(m.refused, accessor)
		}
	}
	if len(due) == 0 {
		return
	}
	ctx, cancel = context.WithTimeout(m.ctx, leaseRevokeTimeout)
	settled, err := m.journal.SettledDatabaseCleanup(ctx, m.owner, m.opts.UnknownSettle)
	cancel()
	if err != nil {
		return
	}
	ready := make(map[string]bool, len(settled))
	for _, record := range settled {
		ready[record.Accessor] = true
	}
	groups := make(map[credentialPath][]store.DatabaseCleanup)
	var paths []credentialPath
	for _, record := range due {
		if !ready[record.Accessor] {
			continue
		}
		m.checked[record.Accessor] = now
		path := credentialPath{record.Mount, record.Role}
		if _, ok := groups[path]; !ok {
			paths = append(paths, path)
		}
		groups[path] = append(groups[path], record)
	}
	if len(paths) == 0 {
		return
	}
	// Every list comes before the journal read: a lease issued meanwhile by
	// a live session is then either journaled or still unaccounted.
	listed := make(map[credentialPath][]string, len(paths))
	failed := make(map[credentialPath]bool)
	for _, path := range paths {
		if !gatehouseRole(path.role) {
			continue
		}
		ctx, cancel := context.WithTimeout(m.ctx, leaseRevokeTimeout)
		leases, err := m.client.ListDatabaseLeases(ctx, path.mount, path.role)
		cancel()
		if err != nil {
			failed[path] = true
			continue
		}
		listed[path] = leases
	}
	known := make(map[string]bool)
	ctx, cancel = context.WithTimeout(m.ctx, leaseRevokeTimeout)
	fleet, err := m.journal.ListDatabaseCleanup(ctx)
	cancel()
	if err != nil {
		return
	}
	for _, other := range fleet {
		if other.LeaseID != "" {
			known[other.LeaseID] = true
		}
	}
	expired := m.expiredShared(paths)
	for _, path := range paths {
		var check pathCheck
		switch {
		case !gatehouseRole(path.role):
			check.shared = true
		case failed[path]:
			check.unavailable = true
		default:
			check = m.checkPath(path, listed[path], known)
		}
		m.settlePath(path, groups[path], check, expired, now)
	}
}

// expiredShared returns the accessors whose token died at least SharedRoleMaxTTL ago, when a shared role is among paths.
func (m *DurableLeaseMinter) expiredShared(paths []credentialPath) map[string]bool {
	if !slices.ContainsFunc(paths, func(p credentialPath) bool { return !gatehouseRole(p.role) }) {
		return nil
	}
	ctx, cancel := context.WithTimeout(m.ctx, leaseRevokeTimeout)
	defer cancel()
	records, err := m.journal.SettledDatabaseCleanup(ctx, m.owner, m.opts.SharedRoleMaxTTL)
	if err != nil {
		return nil
	}
	out := make(map[string]bool, len(records))
	for _, record := range records {
		out[record.Accessor] = true
	}
	return out
}

// checkPath revokes the orphans among a credential path's unaccounted leases,
// each on its own deadline.
func (m *DurableLeaseMinter) checkPath(path credentialPath, leases []string, known map[string]bool) pathCheck {
	check := pathCheck{listed: len(leases)}
	prefix, err := hashicorp.DatabaseLeasePrefix(path.mount, path.role)
	if err != nil || !gatehouseRole(path.role) {
		return pathCheck{shared: true}
	}
	for _, lease := range leases {
		if known[lease] || !strings.HasPrefix(lease, prefix) {
			continue
		}
		check.unaccounted++
		ctx, cancel := context.WithTimeout(m.ctx, leaseRevokeTimeout)
		issued, err := m.client.DatabaseLeaseIssued(ctx, lease)
		cancel()
		switch {
		case errors.Is(err, hashicorp.ErrLeaseGone):
			continue
		case err != nil:
			check.unavailable = true
			continue
		case time.Since(issued) < m.orphanAge():
			check.young++
			continue
		}
		ctx, cancel = context.WithTimeout(m.ctx, leaseRevokeTimeout)
		err = m.client.RevokeDatabaseLeaseConfirmed(ctx, lease)
		cancel()
		switch {
		case errors.Is(err, hashicorp.ErrLeaseRevokeRefused):
			check.refused++
		case err != nil:
			check.unavailable = true
		}
	}
	return check
}

// settlePath applies one credential path's check to each unknown issuance
// under it.
func (m *DurableLeaseMinter) settlePath(path credentialPath, records []store.DatabaseCleanup, check pathCheck, expired map[string]bool, now time.Time) {
	prefix, _ := hashicorp.DatabaseLeasePrefix(path.mount, path.role)
	log := m.opts.Logger.With(slog.String("lease_prefix", prefix), slog.Int("unknown_issuances", len(records)))
	counts := make(map[unknownState]int)
	warnDue := 0
	for _, record := range records {
		refusals := 0
		if check.refused > 0 {
			m.refused[record.Accessor]++
			refusals = m.refused[record.Accessor]
		} else if !check.unavailable {
			delete(m.refused, record.Accessor)
		}
		state := check.state(refusals)
		if check.shared && expired[record.Accessor] {
			state = unknownCleared
		}
		ctx, cancel := context.WithTimeout(m.ctx, leaseRevokeTimeout)
		switch state {
		case unknownStuck:
			if !record.Quarantined && m.journal.QuarantineDatabaseCleanup(ctx, m.owner, record.Accessor) != nil {
				state = unknownUnavailable
			}
		case unknownPending:
			if record.Quarantined && m.journal.ReleaseDatabaseCleanupQuarantine(ctx, m.owner, record.Accessor) != nil {
				state = unknownUnavailable
			}
		case unknownCleared:
			verification := "automated_vault_lease_absence"
			if check.shared {
				verification = "shared_role_max_ttl_elapsed"
			}
			fields := map[string]any{
				"verification": verification, "checked_at": now.UTC().Format(time.RFC3339Nano),
				"lease_prefix": prefix, "settle_seconds": int(m.opts.UnknownSettle / time.Second),
			}
			if check.shared {
				fields["max_ttl_seconds"] = int(m.opts.SharedRoleMaxTTL / time.Second)
			} else {
				fields["listed_leases"] = check.listed
			}
			evidence, _ := json.Marshal(fields)
			if m.journal.ConfirmDatabaseCleanup(ctx, m.owner, record.Accessor, string(evidence)) != nil {
				state = unknownUnavailable
			} else {
				delete(m.checked, record.Accessor)
				delete(m.refused, record.Accessor)
			}
		}
		cancel()
		counts[state]++
		if state == unknownCleared {
			delete(m.warned, record.Accessor)
		} else if check.shared && now.Sub(m.warned[record.Accessor]) >= m.opts.SharedWarnEvery {
			m.warned[record.Accessor] = now
			warnDue++
		}
	}
	switch {
	case counts[unknownStuck] > 0:
		log.Error("pgproxy: unknown database issuance stuck: Vault refused to revoke an orphan lease under this role on two checks in a row; the database refuses to drop it",
			slog.Int("unrevocable", check.refused), slog.Int("closed", counts[unknownStuck]))
	case check.refused > 0:
		log.Warn("pgproxy: unknown database issuance unresolved: Vault refused to revoke an orphan lease under this role; the database closes if the next check is refused too",
			slog.Int("unrevocable", check.refused))
	case check.shared && warnDue > 0:
		log.Warn("pgproxy: unknown database issuance unresolved: the role is not a Gatehouse role (" + gatehouseRolePrefix + "*), so the broker never lists or revokes its leases; the record closes by itself once the shared role's maximum lease lifetime has passed")
	case check.unavailable:
		log.Warn("pgproxy: unknown database issuance unresolved: Vault or the journal did not answer; nothing changes until a check completes")
	case check.unaccounted > 0:
		log.Warn("pgproxy: unknown database issuance unresolved: Vault holds leases the journal does not account for yet",
			slog.Int("unaccounted", check.unaccounted), slog.Int("too_young_to_revoke", check.young))
	}
	if counts[unknownCleared] > 0 {
		why := "Vault holds no unaccounted lease for it"
		if check.shared {
			why = "the shared role's maximum lease lifetime has passed"
		}
		log.Info("pgproxy: unknown database issuance cleared: "+why, slog.Int("cleared", counts[unknownCleared]))
	}
}

// errDraining refuses an issuance once Close has begun.
var errDraining = errors.New("database broker is stopping")

func (m *DurableLeaseMinter) Mint(ctx context.Context, scope AgentScope, svc *DatabaseService) (*Lease, error) {
	if svc == nil || scope.VaultID == "" || svc.Name == "" {
		return nil, fmt.Errorf("database binding is required")
	}
	// A drain refuses with errDraining, never with the cancellation Close causes: Close cancels m.ctx after it
	// begins the drain, and AfterFunc may already have canceled ctx by the time the lock is tried.
	if m.draining.Load() {
		return nil, errDraining
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(m.ctx, cancel)
	defer stop()
	binding := databaseBinding(scope.VaultID, svc)
	unlock, err := m.lockDatabase(ctx, binding)
	if err != nil {
		if m.draining.Load() {
			return nil, errDraining
		}
		return nil, err
	}
	defer unlock()
	if m.draining.Load() {
		return nil, errDraining
	}
	if m.ctx.Err() != nil || m.untilFence(time.Now()) <= 0 {
		return nil, fmt.Errorf("database cleanup authority unavailable")
	}
	m.adoptLegacy(ctx, binding, svc)
	if err := m.reconcile(ctx, binding); err != nil {
		return nil, err
	}
	return m.issue(ctx, scope, svc, binding)
}

// adoptLegacy brings this binding's unknown issuances from before records kept their credential path into the
// automatic check.
func (m *DurableLeaseMinter) adoptLegacy(ctx context.Context, binding string, svc *DatabaseService) {
	if svc.Mount == "" || svc.Role == "" {
		return
	}
	records, err := m.journal.ListOwnedDatabaseCleanup(ctx, m.owner)
	if err != nil {
		return
	}
	for _, record := range records {
		if record.Binding != binding || record.LeaseID != "" || record.Mount != "" {
			continue
		}
		if m.journal.AdoptDatabaseCleanup(ctx, m.owner, record.Accessor, svc.Mount, svc.Role, m.opts.TokenTTL) == nil {
			m.opts.Logger.Info("pgproxy: unknown database issuance from an older build adopted for the automatic check",
				slog.String("binding", binding), slog.Time("check_after", time.Now().Add(m.opts.TokenTTL+m.opts.UnknownSettle)))
		}
	}
}

// issue runs one issuance, from child token to journaled lease, under its own deadline.
// Only IssueTimeout or a fence ends it early.
func (m *DurableLeaseMinter) issue(caller context.Context, scope AgentScope, svc *DatabaseService, binding string) (*Lease, error) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(caller), m.opts.IssueTimeout)
	defer cancel()
	stop := context.AfterFunc(m.ctx, cancel)
	defer stop()
	session, err := m.client.NewDatabaseSession(ctx, svc.Mount, svc.Role, m.opts.TokenTTL)
	if err != nil {
		return nil, err
	}
	record := store.DatabaseCleanup{Accessor: session.Accessor, Binding: binding, ActorID: scope.ActorID, WorkloadID: scope.WorkloadID,
		Mount: svc.Mount, Role: svc.Role, TokenTTL: m.opts.TokenTTL}
	if err := m.journal.AddDatabaseCleanup(ctx, m.owner, record); err != nil {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), leaseRevokeTimeout)
		defer cleanupCancel()
		_ = session.Revoke(cleanupCtx)
		return nil, fmt.Errorf("persist database cleanup before issuance: %w", err)
	}
	issued := time.Now()
	credential, err := session.ReadCredential(ctx)
	if err != nil {
		// Vault may have issued a credential whose response was lost. This process still holds the child token, and
		// revoking it with its own token revokes every lease it issued, that one included.
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), leaseRevokeTimeout)
		defer cleanupCancel()
		if session.Revoke(cleanupCtx) == nil {
			_ = m.journal.MarkDatabaseCleanupTokenRevoked(cleanupCtx, m.owner, session.Accessor)
		}
		// Vault refused the read before creating anything, so no credential can remain: the record closes now,
		// shared role or not.
		var refused *hashicorp.CredentialReadError
		if errors.Is(err, hashicorp.ErrCredentialNotIssued) && errors.As(err, &refused) {
			evidence, _ := json.Marshal(map[string]any{
				"verification": "vault_refused_issuance", "checked_at": time.Now().UTC().Format(time.RFC3339Nano),
				"vault_status": refused.Status,
			})
			_ = m.journal.ConfirmDatabaseCleanup(cleanupCtx, m.owner, session.Accessor, string(evidence))
		}
		_ = m.reconcile(cleanupCtx, binding)
		return nil, err
	}
	// Active before the journal row names the lease, so reconcile never revokes it as a dead session's.
	m.activeMu.Lock()
	m.active[credential.LeaseID] = durableLease{accessor: session.Accessor, binding: binding, expires: session.ExpiresAt, session: session}
	m.activeMu.Unlock()
	dropActive := func() {
		m.activeMu.Lock()
		delete(m.active, credential.LeaseID)
		m.activeMu.Unlock()
	}
	if err := m.journal.SetDatabaseCleanupLease(ctx, m.owner, session.Accessor, credential.LeaseID); err != nil {
		dropActive()
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), leaseRevokeTimeout)
		defer cleanupCancel()
		_ = m.client.RevokeDatabaseLeaseConfirmed(cleanupCtx, credential.LeaseID)
		_ = session.Revoke(cleanupCtx)
		return nil, fmt.Errorf("persist issued database lease: %w", err)
	}
	if err := caller.Err(); err != nil {
		dropActive()
		// The lease is journaled, so a failed revoke here is retried by path.
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), leaseRevokeTimeout)
		defer cleanupCancel()
		if m.client.RevokeDatabaseLeaseConfirmed(cleanupCtx, credential.LeaseID) == nil {
			_ = session.Revoke(cleanupCtx)
			_ = m.journal.DeleteDatabaseCleanup(cleanupCtx, session.Accessor)
		}
		return nil, err
	}
	expiry := credential.ExpiresAt(issued)
	if expiry.After(session.ExpiresAt) {
		expiry = session.ExpiresAt
	}
	return &Lease{ID: credential.LeaseID, Username: credential.Username, Password: credential.Password, ExpiresAt: expiry, Renewable: credential.Renewable}, nil
}

func (m *DurableLeaseMinter) Renew(ctx context.Context, id string, increment time.Duration) (time.Time, error) {
	m.activeMu.Lock()
	lease, ok := m.active[id]
	m.activeMu.Unlock()
	if !ok || m.ctx.Err() != nil || m.untilFence(time.Now()) <= 0 || !time.Now().Before(lease.expires) {
		return time.Time{}, fmt.Errorf("database session unavailable")
	}
	started := time.Now()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(m.ctx, cancel)
	defer stop()
	ttl, err := m.client.RenewLease(ctx, id, increment)
	if err != nil {
		return time.Time{}, err
	}
	expiry := started.Add(ttl)
	if expiry.After(lease.expires) {
		expiry = lease.expires
	}
	return expiry, nil
}

func (m *DurableLeaseMinter) Revoke(ctx context.Context, id string) error {
	m.activeMu.Lock()
	lease, ok := m.active[id]
	m.activeMu.Unlock()
	if !ok {
		return fmt.Errorf("database session is not active")
	}
	drop := func() bool {
		m.activeMu.Lock()
		defer m.activeMu.Unlock()
		if _, held := m.active[id]; !held {
			return false
		}
		delete(m.active, id)
		return true
	}
	// The lease stays active until its key is held, so reconciliation never revokes it under this caller.
	unlock, err := m.lockDatabase(ctx, lease.binding)
	if err != nil {
		// A timed-out caller still leaves the record to reconciliation.
		drop()
		return err
	}
	defer unlock()
	if !drop() {
		return fmt.Errorf("database session is not active")
	}
	if err := m.client.RevokeDatabaseLeaseConfirmed(ctx, id); err != nil {
		return err
	}
	// The credential is gone; ending the child token is tidiness, not a
	// condition for clearing the record (see DatabaseSession.Revoke).
	if lease.session != nil {
		_ = lease.session.Revoke(ctx)
	}
	return m.journal.DeleteDatabaseCleanup(ctx, lease.accessor)
}

// BeginDrain starts the drain at the start of shutdown: readiness turns false
// and no new issuance starts, while one under way finishes. Close drains too.
func (m *DurableLeaseMinter) BeginDrain() { m.draining.Store(true) }

// Close runs after the broker stops sessions. Failed records remain durable for the next owner.
func (m *DurableLeaseMinter) Close(ctx context.Context) error {
	defer func() { _ = m.release() }()
	// Drain: no new issuance starts, and one under way finishes and journals its lease before authority ends.
	m.BeginDrain()
	if unlock, err := m.lockAll(ctx); err == nil {
		unlock()
	}
	m.cancel()
	select {
	case <-m.done:
	case <-ctx.Done():
		return ctx.Err()
	}
	unlock, err := m.lockAll(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	if m.closed {
		return m.closeErr
	}
	m.closed = true
	m.activeMu.Lock()
	m.active = make(map[string]durableLease)
	m.activeMu.Unlock()
	err = m.reconcileDatabases(ctx, func(string) (func(), bool) { return func() {}, true })
	if releaseErr := m.release(); err == nil {
		err = releaseErr
	}
	m.closeErr = err
	return err
}

// release gives up the owner row once, even after the caller's deadline.
func (m *DurableLeaseMinter) release() error {
	m.releaseOnce.Do(func() {
		ctx, cancel := context.WithTimeout(context.Background(), leaseRevokeTimeout)
		defer cancel()
		m.releaseErr = m.journal.ReleaseDatabaseCleanupOwner(ctx, m.owner)
	})
	return m.releaseErr
}
