package pgproxy

import (
	"context"
	"fmt"
	"time"

	"github.com/Infisical/agent-vault/internal/runtimestatus"
)

// CleanupSnapshot observes the dedicated broker after admission is withdrawn.
// It never issues or revokes a lease.
func CleanupSnapshot(b *Broker, m *DurableLeaseMinter) runtimestatus.Snapshot {
	return func(ctx context.Context) (runtimestatus.Observation, error) {
		var result runtimestatus.Observation
		if b == nil || m == nil || m.ctx == nil || b.opts.Leases != m {
			return result, fmt.Errorf("cleanup observer unavailable")
		}
		// Wait for idle holding nothing, then detect database work that starts during the read.
		if err := m.waitIdle(ctx); err != nil {
			return result, err
		}
		// The shared side only keeps Close out.
		if err := lockGate(ctx, m.gate.tryRLock); err != nil {
			return result, err
		}
		defer m.gate.rUnlock()
		workBefore := m.workGen.Load()
		busy := m.inflight.Load() > 0
		if m.closed || m.ctx.Err() != nil {
			return result, fmt.Errorf("cleanup authority unavailable")
		}
		attributed := make(map[runtimestatus.Attribution]runtimestatus.Counts)
		var unattributed runtimestatus.Counts
		tally := func(owner runtimestatus.Attribution, change func(*runtimestatus.Counts)) {
			if owner.ActorID == "" {
				change(&unattributed)
				return
			}
			counts := attributed[owner]
			change(&counts)
			attributed[owner] = counts
		}
		b.mu.Lock()
		before := b.connectionGeneration
		active := len(b.conns)
		for conn := range b.conns {
			tally(b.connActors[conn], func(c *runtimestatus.Counts) { c.ActiveConnections++ })
		}
		closed := b.closed
		b.mu.Unlock()
		if closed || !b.IsListening() {
			return result, fmt.Errorf("database broker unavailable")
		}
		if err := m.client.CheckAuthorization(ctx); err != nil {
			return result, err
		}
		records, err := m.journal.ListOwnedDatabaseCleanup(ctx, m.owner)
		if err != nil {
			return result, err
		}
		m.activeMu.Lock()
		activeLeases := len(m.active)
		m.activeMu.Unlock()
		if activeLeases > len(records) {
			return result, fmt.Errorf("cleanup journal inconsistent")
		}
		unknown := 0
		for _, record := range records {
			known := record.LeaseID != ""
			if !known {
				unknown++
			}
			tally(runtimestatus.Attribution{ActorID: record.ActorID, WorkloadID: record.WorkloadID}, func(c *runtimestatus.Counts) {
				c.UnfinishedCleanup++
				if !known {
					c.UnknownCleanup++
				}
			})
		}
		if err := m.journal.CheckDatabaseCleanupOwner(ctx, m.owner); err != nil {
			return result, err
		}
		b.mu.Lock()
		consistent := before == b.connectionGeneration && !b.closed && b.IsListening() && !busy && m.inflight.Load() == 0 && m.workGen.Load() == workBefore
		b.mu.Unlock()
		if ctx.Err() != nil || m.ctx.Err() != nil {
			return result, fmt.Errorf("cleanup authority unavailable")
		}
		return runtimestatus.Observation{Initialized: true, Healthy: true, Consistent: consistent, ActiveConnections: active, UnfinishedCleanup: len(records), UnknownCleanup: unknown,
			Attributed: attributed, Unattributed: unattributed}, nil
	}
}

// waitIdle returns once no database work is under way, or when ctx ends; it blocks no one.
func (m *DurableLeaseMinter) waitIdle(ctx context.Context) error {
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	for m.inflight.Load() > 0 {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
	return nil
}
