// Package metrics counts served and refused broker calls and times them, from audit events, for a Prometheus scrape.
// Labels come only from fixed audit codes, catalog names and the refused host of an identified caller, and every label and metric is capped, so cardinality stays bounded.
package metrics

import (
	"fmt"
	"io"
	"maps"
	"net/http"
	"slices"
	"sort"
	"strings"
	"sync"

	"github.com/trmlabs/trm-gatehouse/internal/auditchain"
)

const (
	// EnvAddr is the listen address for the metrics endpoint; unset leaves it off.
	EnvAddr = "GATEHOUSE_METRICS_ADDR"
	// EnvAllowRemote lets the listener bind a non-loopback address.
	EnvAllowRemote = "GATEHOUSE_METRICS_ALLOW_REMOTE"

	maxPlatforms = 16
	maxSystems   = 64
	maxReasons   = 32
	maxHosts     = 128
	maxSeries    = 2048
	overflow     = "other"
)

// Buckets are the histogram upper bounds, in seconds.
var Buckets = []float64{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30}

type labels struct{ surface, platform, system, reason, code, host string }

type histogram struct {
	counts []uint64
	sum    float64
	n      uint64
}

// Registry holds the counters and histograms; the zero value is not usable, use New.
type Registry struct {
	mu        sync.Mutex
	served    map[labels]uint64
	refused   map[labels]uint64
	byHost    map[labels]uint64 // refusals by platform, host and reason only
	durations map[labels]*histogram
	platforms guard
	systems   guard
	reasons   guard
	hosts     guard
}

// New returns an empty Registry.
func New() *Registry {
	return &Registry{
		served: map[labels]uint64{}, refused: map[labels]uint64{}, byHost: map[labels]uint64{}, durations: map[labels]*histogram{},
		platforms: newGuard(maxPlatforms), systems: newGuard(maxSystems), reasons: newGuard(maxReasons), hosts: newGuard(maxHosts),
	}
}

// guard admits the first max distinct values of a label and folds the rest into "other".
type guard struct {
	max  int
	seen map[string]struct{}
}

func newGuard(max int) guard { return guard{max: max, seen: map[string]struct{}{}} }

func (g *guard) pick(v string) string {
	if v == "" {
		return "none"
	}
	if _, ok := g.seen[v]; ok {
		return v
	}
	if len(g.seen) >= g.max {
		return overflow
	}
	g.seen[v] = struct{}{}
	return v
}

func surface(e auditchain.Event) string {
	switch {
	case e.Method != "":
		return "http"
	case e.Event == auditchain.EventSessionOpen, e.Event == auditchain.EventTransaction, e.Database != "", strings.HasPrefix(e.Operation, "bolt."), strings.HasPrefix(e.Operation, "pg."):
		return "database"
	case e.Pool != "" && strings.Contains(e.Binding, "/") && !strings.HasPrefix(e.Binding, "decoy/"):
		return "database"
	}
	return "other"
}

// refusalDecoy is the outcome of a decoy credential refusal; it counts as an ordinary refusal, so the unauthenticated endpoint cannot show a decoy was used.
const refusalDecoy = "decoy_credential"

// servedOutcomes are the response row outcomes that mean the call went through; any other ended in a failure.
var servedOutcomes = map[string]bool{"": true, "completed": true, "client_gone": true, "answered": true, "subagent_registered": true}

// statusClass names the class of an HTTP status, or "unknown" when the row carries none.
func statusClass(status int) string {
	if status < 100 || status > 599 {
		return "unknown"
	}
	return fmt.Sprintf("%dxx", status/100)
}

// system is the catalog entry name for an HTTP call and the service name for a database call; a repository or graph suffix is dropped.
func system(e auditchain.Event, surf string) string {
	first, rest, found := strings.Cut(e.Binding, "/")
	if surf == "database" && found {
		rest, _, _ = strings.Cut(rest, "/")
		return rest
	}
	return first
}

// Observe records one audit event; events that are not a served call, a refusal or a timed call are ignored.
func (r *Registry) Observe(e auditchain.Event) {
	var served, refused, timed bool
	weight := uint64(1)
	switch e.Event {
	case auditchain.EventHTTPResponse, auditchain.EventSessionOpen:
		served = true
	case auditchain.EventDenied:
		refused = true
	case auditchain.EventDeniedRepeats:
		// The refusals folded into an earlier denied row, which counted itself.
		refused, weight = true, uint64(max(e.Repeats, 0))
	}
	timed = e.Event == auditchain.EventHTTPResponse || e.Event == auditchain.EventTransaction
	if !served && !refused && !timed {
		return
	}
	if strings.HasSuffix(e.Binding, "/revoke") {
		return
	}
	surf := surface(e)
	r.mu.Lock()
	defer r.mu.Unlock()
	pool, sys, outcome := e.Pool, system(e, surf), e.Outcome
	if refused && outcome == refusalDecoy {
		// The series real refusals fill: an identified caller's unlisted destination, or a database login before authentication.
		pool, sys, outcome = "", "", "authentication"
		if !strings.HasPrefix(e.Operation, "pg.") && !strings.HasPrefix(e.Operation, "bolt.") && e.Database == "" {
			pool, outcome = e.Pool, "unlisted"
			if e.Pool == "" {
				outcome = "refused" // refused before the caller was identified
			}
		}
	}
	l := labels{surface: surf, platform: r.platforms.pick(pool), system: r.systems.pick(sys)}
	switch {
	case served:
		if e.Event == auditchain.EventHTTPResponse {
			l.code = statusClass(e.Status)
			if e.GRPCStatus != "" && e.GRPCStatus != "0" || !servedOutcomes[e.Outcome] {
				l.code = "failed"
			}
		}
		bump(r.served, l, 1)
	case refused:
		l.reason = r.reasons.pick(outcome)
		bump(r.refused, l, weight)
		// A host is labelled only for an identified caller, so no one can fill the label before identity.
		host := "none"
		if pool != "" {
			host = r.hosts.pick(e.Target)
		}
		bump(r.byHost, labels{platform: l.platform, reason: l.reason, host: host}, weight)
	}
	if timed {
		l.reason, l.code = "", ""
		r.observeDuration(l, float64(e.Duration)/1000)
	}
}

func bump(m map[labels]uint64, l labels, n uint64) {
	if _, ok := m[l]; !ok && len(m) >= maxSeries {
		if l.host != "" {
			l = labels{platform: overflow, host: overflow, reason: overflow}
		} else {
			l = labels{surface: l.surface, platform: overflow, system: overflow, reason: overflow, code: l.code}
		}
	}
	m[l] += n
}

func (r *Registry) observeDuration(l labels, seconds float64) {
	l.system = ""
	h, ok := r.durations[l]
	if !ok {
		if len(r.durations) >= maxSeries {
			l = labels{surface: l.surface, platform: overflow}
			h = r.durations[l]
		}
		if h == nil {
			h = &histogram{counts: make([]uint64, len(Buckets))}
			r.durations[l] = h
		}
	}
	for i, ub := range Buckets {
		if seconds <= ub {
			h.counts[i]++
		}
	}
	h.sum += seconds
	h.n++
}

func escape(v string) string {
	return strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`).Replace(v)
}

func render(l labels, extra string) string {
	var parts []string
	if l.surface != "" {
		parts = append(parts, fmt.Sprintf(`surface="%s"`, escape(l.surface)))
	}
	parts = append(parts, fmt.Sprintf(`platform="%s"`, escape(l.platform)))
	if l.host != "" {
		parts = append(parts, fmt.Sprintf(`host="%s"`, escape(l.host)))
	}
	if l.system != "" {
		parts = append(parts, fmt.Sprintf(`system="%s"`, escape(l.system)))
	}
	if l.reason != "" {
		parts = append(parts, fmt.Sprintf(`reason="%s"`, escape(l.reason)))
	}
	if l.code != "" {
		parts = append(parts, fmt.Sprintf(`code="%s"`, escape(l.code)))
	}
	if extra != "" {
		parts = append(parts, extra)
	}
	return "{" + strings.Join(parts, ",") + "}"
}

func sortedKeys[V any](m map[labels]V) []labels {
	keys := make([]labels, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := keys[i], keys[j]
		for _, p := range [][2]string{{a.surface, b.surface}, {a.platform, b.platform}, {a.host, b.host}, {a.system, b.system}, {a.reason, b.reason}, {a.code, b.code}} {
			if p[0] != p[1] {
				return p[0] < p[1]
			}
		}
		return false
	})
	return keys
}

// WriteTo writes the metrics in the Prometheus text format; the lock is held only to copy the counters.
func (r *Registry) WriteTo(w io.Writer) (int64, error) {
	r.mu.Lock()
	served, refused, byHost := maps.Clone(r.served), maps.Clone(r.refused), maps.Clone(r.byHost)
	durations := make(map[labels]histogram, len(r.durations))
	for k, h := range r.durations {
		durations[k] = histogram{counts: slices.Clone(h.counts), sum: h.sum, n: h.n}
	}
	r.mu.Unlock()
	var b strings.Builder
	b.WriteString("# HELP gatehouse_calls_served_total Calls the broker served, by status class for HTTP.\n# TYPE gatehouse_calls_served_total counter\n")
	for _, k := range sortedKeys(served) {
		fmt.Fprintf(&b, "gatehouse_calls_served_total%s %d\n", render(k, ""), served[k])
	}
	b.WriteString("# HELP gatehouse_calls_refused_total Calls the broker refused, by reason.\n# TYPE gatehouse_calls_refused_total counter\n")
	for _, k := range sortedKeys(refused) {
		fmt.Fprintf(&b, "gatehouse_calls_refused_total%s %d\n", render(k, ""), refused[k])
	}
	b.WriteString("# HELP gatehouse_refusals_by_host_total Refusals by pool, host and reason; never a path.\n# TYPE gatehouse_refusals_by_host_total counter\n")
	for _, k := range sortedKeys(byHost) {
		fmt.Fprintf(&b, "gatehouse_refusals_by_host_total%s %d\n", render(k, ""), byHost[k])
	}
	b.WriteString("# HELP gatehouse_call_duration_seconds Time from admission to the end of a call.\n# TYPE gatehouse_call_duration_seconds histogram\n")
	for _, k := range sortedKeys(durations) {
		h := durations[k]
		for i, ub := range Buckets {
			fmt.Fprintf(&b, "gatehouse_call_duration_seconds_bucket%s %d\n", render(k, fmt.Sprintf(`le="%g"`, ub)), h.counts[i])
		}
		fmt.Fprintf(&b, "gatehouse_call_duration_seconds_bucket%s %d\n", render(k, `le="+Inf"`), h.n)
		fmt.Fprintf(&b, "gatehouse_call_duration_seconds_sum%s %g\n", render(k, ""), h.sum)
		fmt.Fprintf(&b, "gatehouse_call_duration_seconds_count%s %d\n", render(k, ""), h.n)
	}
	n, err := io.WriteString(w, b.String())
	return int64(n), err
}

// Handler serves the metrics on GET and HEAD only.
func (r *Registry) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Method != http.MethodGet && req.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		if req.Method == http.MethodGet {
			_, _ = r.WriteTo(w)
		}
	})
}
