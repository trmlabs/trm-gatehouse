package authorize

import (
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"regexp"
	"sync"
	"time"

	"github.com/trmlabs/trm-gatehouse/internal/httpcatalog"
	"github.com/trmlabs/trm-gatehouse/internal/runnerid"
)

// DriftType tags the identity drift line so a log sink can select it from other output.
const DriftType = "gatehouse.identity_drift.v1"

// Drift kinds: a verified identity a person pool cannot serve, or a claim value the broker has not seen.
const (
	DriftNoPerson = "no_person"
	DriftNewClaim = "new_claim"
)

// Platforms a drift line names.
const (
	PlatformCursor  = "cursor"
	PlatformClaude  = "claude"
	PlatformSandbox = "sandbox"
)

// ReasonLoginNotWorkEmail is an attested sandbox login outside the configured work domains.
const ReasonLoginNotWorkEmail = "login_not_work_email"

// Drift is one identity drift line: fixed codes and the pool name only, never a token, email or login.
type Drift struct {
	Platform  string `json:"platform"`
	Pool      string `json:"pool"`
	RunSource string `json:"runSource,omitempty"`
	Kind      string `json:"kind"`
	Reason    string `json:"reason"`
}

// driftSource keeps a run source that is a plain upper-case code; anything else is logged as "other".
var driftSource = regexp.MustCompile(`^[A-Z0-9_]{1,32}$`)

// driftRepeat and driftKeys bound the log to one line per run and reason an hour, in bounded memory.
const (
	driftRepeat = time.Hour
	driftKeys   = 10000
)

// driftLog writes each drift once per run; run is a token hash or Pod UID, used as a key and never written.
type driftLog struct {
	out  io.Writer
	now  func() time.Time
	mu   sync.Mutex
	seen map[string]time.Time
}

var driftReporter = &driftLog{out: os.Stdout, now: time.Now}

func (l *driftLog) report(run string, events ...Drift) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	if l.seen == nil || len(l.seen) >= driftKeys {
		l.prune(now)
	}
	for _, e := range events {
		if e.RunSource != "" && !driftSource.MatchString(e.RunSource) {
			e.RunSource = "other"
		}
		key := run + "\x00" + e.Platform + "\x00" + e.Pool + "\x00" + e.Kind + "\x00" + e.Reason
		if seen, ok := l.seen[key]; ok && now.Sub(seen) < driftRepeat {
			continue
		}
		l.seen[key] = now
		line, err := json.Marshal(struct {
			Type string `json:"type"`
			Drift
		}{DriftType, e})
		if err == nil {
			_, _ = l.out.Write(append(line, '\n'))
		}
	}
}

// prune drops expired keys, and every key when that is not enough; a repeated line is the only cost.
func (l *driftLog) prune(now time.Time) {
	if l.seen == nil {
		l.seen = map[string]time.Time{}
		return
	}
	for k, t := range l.seen {
		if now.Sub(t) >= driftRepeat {
			delete(l.seen, k)
		}
	}
	if len(l.seen) >= driftKeys {
		l.seen = map[string]time.Time{}
	}
}

// claimDrift lists the claim values a verified run token carries that this broker has not
// seen; it is read before any binding, so a refused run is still reported.
func claimDrift(platform string, pool httpcatalog.Pool, s runnerid.Session) []Drift {
	var out []Drift
	for _, reason := range []string{s.Unseen, s.Unnamed} {
		if reason == runnerid.UnseenSource || reason == runnerid.UnnamedSubjectUnknown {
			out = append(out, Drift{Platform: platform, Pool: pool.Name, RunSource: s.Source, Kind: DriftNewClaim, Reason: reason})
		}
	}
	return out
}

// personDrift is the no_person line for a verified run a pool needing a person cannot serve as one, or nil.
func personDrift(platform string, pool httpcatalog.Pool, s runnerid.Session) []Drift {
	if s.Kind == runnerid.KindPerson {
		return nil
	}
	reason := s.Unnamed
	if reason == "" {
		reason = "unspecified"
	}
	return []Drift{{Platform: platform, Pool: pool.Name, RunSource: s.Source, Kind: DriftNoPerson, Reason: reason}}
}

// remedies tell the agent, per platform and reason, how its person can get going; a missing pair keeps the generic refusal text.
var remedies = map[string]string{
	PlatformCursor + "/" + runnerid.UnnamedServiceAccount: "Cursor ran this agent as a team service account, as it does for agents started from Slack, Teams, Linear or GitHub, so no person stands behind it; start the agent yourself from cursor.com/agents.",
	PlatformCursor + "/" + runnerid.UnnamedEmailMissing:   "Cursor did not name a work account as this run's owner; start the agent yourself from cursor.com/agents, signed in with your work account.",
	PlatformCursor + "/" + runnerid.UnnamedEmailDomain:    "Cursor did not name a work account as this run's owner; start the agent yourself from cursor.com/agents, signed in with your work account.",
	PlatformCursor + "/" + runnerid.UnnamedUserUnmapped:   "your Cursor account is not linked to a directory account in Gatehouse; report it and do not retry.",
	PlatformCursor + "/" + runnerid.UnnamedSubjectUnknown: "Cursor named this run's owner in a form Gatehouse does not know yet; start the agent yourself from cursor.com/agents, and report it if that is refused too.",
	PlatformClaude + "/" + runnerid.UnnamedAgent:          "Claude ran this session as an agent with no person behind it, as it does for sessions started from Slack or another integration; start the session yourself in Claude Code.",
	PlatformClaude + "/" + runnerid.UnnamedEmailMissing:   "Claude did not name a work account for this session; start the session yourself in Claude Code, signed in with your work account.",
	PlatformClaude + "/" + runnerid.UnnamedEmailDomain:    "Claude did not name a work account for this session; start the session yourself in Claude Code, signed in with your work account.",
	PlatformClaude + "/" + runnerid.UnnamedSubjectUnknown: "Claude named this session's owner in a form Gatehouse does not know yet; report it and do not retry.",
	PlatformSandbox + "/" + ReasonLoginNotWorkEmail:       "the sandbox was started for a login that is not a work account; start the sandbox yourself, signed in with your work account.",
}

// noPersonRemedy is the remedy for the first no_person drift, or "".
func noPersonRemedy(drift []Drift) string {
	for _, d := range drift {
		if d.Kind == DriftNoPerson {
			return remedies[d.Platform+"/"+d.Reason]
		}
	}
	return ""
}

// claimLog logs, at info and once per session, the names of Claude claims the verifier does not read, so a new one is seen.
type claimLog struct {
	logger *slog.Logger
	now    func() time.Time
	mu     sync.Mutex
	seen   map[string]time.Time
}

var claimLogger = &claimLog{now: time.Now}

// report keys on the session id, else the token hash, held for the longest token lifetime in bounded memory.
func (l *claimLog) report(s runnerid.Session, pool string) {
	if len(s.Unrecognized) == 0 {
		return
	}
	key := s.Run
	if key == "" {
		key = s.TokenSHA256
	}
	l.mu.Lock()
	now := l.now()
	if l.seen == nil || len(l.seen) >= driftKeys {
		l.prune(now)
	}
	if seen, ok := l.seen[key]; ok && now.Sub(seen) < claimRepeat {
		l.mu.Unlock()
		return
	}
	l.seen[key] = now
	l.mu.Unlock()
	logger := l.logger
	if logger == nil {
		logger = slog.Default()
	}
	logger.Info("runner token carries claims the broker does not read", slog.String("platform", PlatformClaude), slog.String("pool", pool), slog.Any("claims", s.Unrecognized))
}

// claimRepeat outlasts any Claude token, so one session logs once.
const claimRepeat = 12 * time.Hour

func (l *claimLog) prune(now time.Time) {
	if l.seen == nil {
		l.seen = map[string]time.Time{}
		return
	}
	for k, t := range l.seen {
		if now.Sub(t) >= claimRepeat {
			delete(l.seen, k)
		}
	}
	if len(l.seen) >= driftKeys {
		l.seen = map[string]time.Time{}
	}
}
