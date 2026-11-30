// Package entitlement decides whether an agent's request may use a catalog entry: the lesser of the pool's tier ceiling and, for humans,
// the verified person's live group membership. Every lookup error refuses.
package entitlement

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
)

// maxTrackedPeople bounds the answer cache and lookup budgets, which start over when exceeded; sized for a large organization times a few group sets.
const maxTrackedPeople = 200000

// MaxCacheTTL bounds how long a person's groups are trusted; offboarding takes effect within it because session tokens cannot be revoked.
const MaxCacheTTL = 5 * time.Minute

// Person is one directory user and the subset of asked groups it belongs to.
type Person struct {
	ObjectID   string
	Enabled    bool
	MemberOf   []string // only groups that were asked about
	Department string   // the directory's department, for the audit trail only; never decides
}

// Source looks a person up by SSO subject and checks membership of groups.
type Source interface {
	Lookup(ctx context.Context, subject string, groups []string) (Person, error)
}

type cached struct {
	person  Person
	fetched time.Time
}

// ErrLookupLimited refuses a directory lookup over the per-person budget.
var ErrLookupLimited = errors.New("entitlement lookups over budget")

// ErrNotInDirectory is a lookup the directory answered with no account for the subject; it refuses as lasting, unlike a directory that did not answer.
var ErrNotInDirectory = errors.New("subject not in directory")

const (
	// DefaultLookupsPerMinute is each person's directory budget unless Cache.LookupsPerMinute sets it (GATEHOUSE_ENTITLEMENT_LOOKUPS_PER_MINUTE).
	// Past it a lookup is refused before the directory is asked, so a looping worker cannot get the tenant throttled.
	DefaultLookupsPerMinute = 60
	// DefaultMaxLookupsPerMinute is the highest per-person budget accepted unless raised (GATEHOUSE_ENTITLEMENT_LOOKUPS_PER_MINUTE_MAX).
	// Concurrent lookups of one person and group set share a directory call, so 100 a second covers 10,000 to 100,000 agents; each cache keeps its own budget.
	DefaultMaxLookupsPerMinute = 6000
	// DefaultRecentAnswer is how old an answer a fresh lookup over budget still accepts.
	DefaultRecentAnswer = 5 * time.Second
	lookupTimeout       = 10 * time.Second
)

// flight is one directory lookup that concurrent askers share.
type flight struct {
	done   chan struct{}
	person Person
	err    error
}

// Cache wraps a Source with a short per-person, per-group-set cache; concurrent lookups of one
// question share one directory call, and each person has a directory budget.
type Cache struct {
	Source           Source
	TTL              time.Duration
	Now              func() time.Time
	LookupsPerMinute int           // per person; default DefaultLookupsPerMinute
	RecentAnswer     time.Duration // default DefaultRecentAnswer

	mu      sync.Mutex
	entries map[string]cached
	flights map[string]*flight
	spent   map[string][]time.Time // per person: directory calls in the last minute
	purges  uint64                 // bumped by every Purge, so an older lookup cannot refill the cache
}

func (c *Cache) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

// Lookup returns the person and how old the answer is. Errors are never cached.
func (c *Cache) Lookup(ctx context.Context, subject string, groups []string) (Person, time.Duration, error) {
	return c.lookup(ctx, subject, groups, false)
}

// Fresh asks the source now, ignoring any cached answer, and caches the result. Over the
// person's budget it accepts an answer at most RecentAnswer old or refuses.
func (c *Cache) Fresh(ctx context.Context, subject string, groups []string) (Person, time.Duration, error) {
	return c.lookup(ctx, subject, groups, true)
}

// Purge forgets every cached answer about subject; a lookup already in flight neither refills the cache nor serves anyone who asks after.
func (c *Cache) Purge(subject string) {
	if c == nil {
		return
	}
	prefix := subject + "\x00"
	c.mu.Lock()
	defer c.mu.Unlock()
	c.purges++
	for key := range c.entries {
		if strings.HasPrefix(key, prefix) {
			delete(c.entries, key)
		}
	}
	for key := range c.flights {
		if strings.HasPrefix(key, prefix) {
			delete(c.flights, key)
		}
	}
}

// spend records one directory call for subject if its budget allows; the caller holds c.mu.
func (c *Cache) spend(subject string, now time.Time) bool {
	limit := c.LookupsPerMinute
	if limit <= 0 {
		limit = DefaultLookupsPerMinute
	}
	if c.spent == nil || len(c.spent) > maxTrackedPeople {
		c.spent = map[string][]time.Time{}
	}
	recent := c.spent[subject][:0]
	for _, t := range c.spent[subject] {
		if now.Sub(t) < time.Minute {
			recent = append(recent, t)
		}
	}
	if len(recent) >= limit {
		c.spent[subject] = recent
		return false
	}
	c.spent[subject] = append(recent, now)
	return true
}

func (c *Cache) lookup(ctx context.Context, subject string, groups []string, fresh bool) (Person, time.Duration, error) {
	if c == nil || c.Source == nil {
		return Person{}, 0, errors.New("no entitlement source configured")
	}
	ttl := c.TTL
	if ttl <= 0 || ttl > MaxCacheTTL {
		ttl = MaxCacheTTL
	}
	sorted := append([]string(nil), groups...)
	sort.Strings(sorted)
	key := subject + "\x00" + strings.Join(sorted, ",")
	now := c.now()
	c.mu.Lock()
	e, ok := c.entries[key]
	if ok && !fresh && now.Sub(e.fetched) < ttl {
		c.mu.Unlock()
		return e.person, now.Sub(e.fetched), nil
	}
	if f := c.flights[key]; f != nil {
		c.mu.Unlock()
		select {
		case <-f.done:
			return f.person, 0, f.err
		case <-ctx.Done():
			return Person{}, 0, ctx.Err()
		}
	}
	if !c.spend(subject, now) {
		recent := c.RecentAnswer
		if recent <= 0 {
			recent = DefaultRecentAnswer
		}
		c.mu.Unlock()
		if ok && now.Sub(e.fetched) < min(recent, ttl) {
			return e.person, now.Sub(e.fetched), nil
		}
		return Person{}, 0, ErrLookupLimited
	}
	f := &flight{done: make(chan struct{})}
	if c.flights == nil {
		c.flights = map[string]*flight{}
	}
	c.flights[key] = f
	generation := c.purges
	c.mu.Unlock()
	// The answer serves every asker, so one asker giving up does not end it.
	callCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), lookupTimeout)
	f.person, f.err = c.Source.Lookup(callCtx, subject, sorted)
	cancel()
	c.mu.Lock()
	if c.flights[key] == f {
		delete(c.flights, key)
	}
	if f.err == nil && c.purges == generation {
		if c.entries == nil || len(c.entries) > maxTrackedPeople {
			c.entries = map[string]cached{}
		}
		c.entries[key] = cached{person: f.person, fetched: now}
	}
	c.mu.Unlock()
	close(f.done)
	if f.err != nil {
		return Person{}, 0, f.err
	}
	return f.person, 0, nil
}

// Tier ranks catalog tiers. T0 is readable by everyone allowed on the pool.
func Tier(t string) (int, error) {
	switch t {
	case "", "T0":
		return 0, nil
	case "T1":
		return 1, nil
	case "T2":
		return 2, nil
	}
	return 0, fmt.Errorf("unknown tier %q", t)
}

// Pool is what the decision needs from a catalog pool.
type Pool struct {
	Identity     string // "none" (default), "claude-session", "cursor-session", "attested-person", "cursor-automation" or "workload"
	Ceiling      string // highest tier the pool may reach
	Entitlements []string
}

// Entry is what the decision needs from a catalog entry.
type Entry struct {
	Tier     string
	Requires []string
}

// Requester is the verified identity behind the request.
type Requester struct {
	Kind    string // "person", "agent", "workload", "automation" or "none"
	Subject string // the person's email; for an automation, its id
	// Granted is set for an Automation the catalog lists the entry for; it is the only grant on a cursor-automation pool.
	Granted bool
	// Owner is the person a Claude owner's block serves; above T0 their directory account must
	// exist and be enabled, and from T2 they must be in the entry's groups.
	Owner string
}

// Decision records why a request was allowed or refused, for the audit row.
type Decision struct {
	Allowed    bool
	Outcome    string // fixed code
	Tier       string
	Groups     []string // groups checked
	ObjectID   string
	Department string // the person's directory department when one was looked up
	CacheAge   time.Duration
}

type recheckKey struct{}

// WithRecheck marks a decision as the periodic recheck of an open session.
func WithRecheck(ctx context.Context) context.Context {
	return context.WithValue(ctx, recheckKey{}, true)
}

func isRecheck(ctx context.Context) bool { v, _ := ctx.Value(recheckKey{}).(bool); return v }

// Decide applies the lesser of the pool ceiling and the requester's entitlements. T2 admissions always ask the directory now; T1 may use the cache.
// On a cursor-automation pool, at every tier, the requester must be an Automation the catalog lists the entry for (Granted); no group is checked.
func Decide(ctx context.Context, cache *Cache, pool Pool, entry Entry, who Requester) Decision {
	tier := entry.Tier
	if tier == "" {
		tier = "T0"
	}
	d := Decision{Tier: tier, Groups: append([]string(nil), entry.Requires...)}
	if pool.Identity == "cursor-automation" {
		d.Groups = nil
		if who.Kind != "automation" || who.Subject == "" || !who.Granted {
			d.Outcome = "automation_not_granted"
			return d
		}
	}
	// A pool below T0 reaches nothing; the catalog grants it no entry either.
	if pool.Ceiling == "external" {
		d.Outcome = "pool_external"
		return d
	}
	want, err1 := Tier(entry.Tier)
	ceiling, err2 := Tier(pool.Ceiling)
	if err1 != nil || err2 != nil {
		d.Outcome = "entitlement_config"
		return d
	}
	if want > ceiling {
		d.Outcome = "pool_ceiling"
		return d
	}
	if want == 0 {
		d.Allowed, d.Outcome = true, "t0"
		return d
	}
	switch pool.Identity {
	case "workload":
		if want >= 2 || !subset(entry.Requires, pool.Entitlements) {
			d.Outcome = "workload_not_entitled"
			return d
		}
		d.Allowed, d.Outcome = true, "workload_entitled"
		return d
	case "claude-session", "cursor-session", "attested-person":
		if who.Kind != "person" || who.Subject == "" {
			d.Outcome = "no_person"
			return d
		}
	case "cursor-automation":
		if who.Owner != "" {
			return ownerLive(ctx, cache, who.Owner, entry.Requires, want, !isRecheck(ctx), d)
		}
		d.Allowed, d.Outcome = true, "automation_granted"
		return d
	default:
		d.Outcome = "no_identity"
		return d
	}
	// No directory configured is the operator's to fix, never a passing outage.
	if len(entry.Requires) == 0 || cache == nil || cache.Source == nil {
		d.Outcome = "entitlement_config"
		return d
	}
	fresh := want >= 2 && !isRecheck(ctx)
	person, age, err := cache.lookup(ctx, who.Subject, entry.Requires, fresh)
	d.CacheAge = age
	switch {
	case errors.Is(err, ErrLookupLimited):
		d.Outcome = "entitlement_rate_limited"
		return d
	case errors.Is(err, ErrNotInDirectory):
		d.Outcome = "not_in_directory"
	case err != nil:
		d.Outcome = "entitlement_unavailable"
	case !person.Enabled:
		d.ObjectID, d.Department, d.Outcome = person.ObjectID, person.Department, "account_disabled"
	case !subset(entry.Requires, person.MemberOf):
		d.ObjectID, d.Department, d.Outcome = person.ObjectID, person.Department, "not_entitled"
	default:
		d.ObjectID, d.Department, d.Allowed, d.Outcome = person.ObjectID, person.Department, true, "entitled"
		return d
	}
	// A refusing recheck or fresh answer forgets the person, so none of their other sessions rides an older answer.
	if isRecheck(ctx) || (fresh && (err == nil || errors.Is(err, ErrNotInDirectory))) {
		cache.Purge(who.Subject)
	}
	return d
}

// ownerLive grants a Claude owner's block only while the owner's directory account exists and
// is enabled; from T2 the owner must also be in every required group.
func ownerLive(ctx context.Context, cache *Cache, owner string, requires []string, want int, notRecheck bool, d Decision) Decision {
	fresh := want >= 2 && notRecheck
	var groups []string
	if want >= 2 {
		groups = requires
	}
	if cache == nil || cache.Source == nil {
		d.Outcome = "entitlement_config"
		return d
	}
	person, age, err := cache.lookup(ctx, owner, groups, fresh)
	d.CacheAge = age
	switch {
	case errors.Is(err, ErrLookupLimited):
		d.Outcome = "entitlement_rate_limited"
	case errors.Is(err, ErrNotInDirectory):
		d.Outcome = "not_in_directory"
	case err != nil:
		d.Outcome = "entitlement_unavailable"
	case !person.Enabled:
		d.ObjectID, d.Department, d.Outcome = person.ObjectID, person.Department, "account_disabled"
	case !subset(groups, person.MemberOf):
		d.ObjectID, d.Department, d.Outcome = person.ObjectID, person.Department, "not_entitled"
	default:
		d.ObjectID, d.Department, d.Allowed, d.Outcome = person.ObjectID, person.Department, true, "automation_granted"
		return d
	}
	if isRecheck(ctx) || (fresh && (err == nil || errors.Is(err, ErrNotInDirectory))) {
		cache.Purge(owner)
	}
	return d
}

func subset(want, have []string) bool {
	set := map[string]bool{}
	for _, h := range have {
		set[h] = true
	}
	for _, w := range want {
		if !set[w] {
			return false
		}
	}
	return true
}
