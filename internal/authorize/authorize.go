// Package authorize decides who stands behind a request and whether it may use a catalog entry:
// the lesser of the pool's tier ceiling and the person's entitlements.
package authorize

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/trmlabs/trm-gatehouse/internal/brokercore"
	"github.com/trmlabs/trm-gatehouse/internal/entitlement"
	"github.com/trmlabs/trm-gatehouse/internal/httpcatalog"
	"github.com/trmlabs/trm-gatehouse/internal/runnerid"
)

// Verifier checks a Claude runner session token.
type Verifier interface {
	Verify(context.Context, string) (runnerid.Session, error)
}

// CursorVerifier checks a Cursor run's identity token.
type CursorVerifier interface {
	VerifyCursor(context.Context, string) (runnerid.Session, error)
}

// AttestedPersons returns the Entra UPN behind an attested login, or "" for no person; runnerid.ErrUnverifiable means no domain is configured.
type AttestedPersons interface {
	AttestedPerson(login string) (string, error)
}

// Claims is what the broker learned about the agent's Pod at admission.
type Claims struct {
	Pod        string // the verified Pod UID
	ClaimedRun string // the Cursor run the spawn hook recorded on the Pod
	// ClaimedAccount is the Claude account the spawn hook recorded on the Pod; it also marks a Claude runner on a pool with both harnesses.
	ClaimedAccount string
	// AttestedRequester is the login a shared proxy attested from the Pod's requester annotation.
	AttestedRequester string
	// TokenAgent is the Automation a verified static token names; no Pod stands behind it.
	TokenAgent string
	// PodRef and NotAfter locate the Pod and its deadline for a parent registering a subagent; zero for a non-pool-Pod identity.
	PodRef   brokercore.PodRef
	NotAfter time.Time
	// TokenSource is how that identity was proven, for the audit row; empty is a static token.
	TokenSource string
	// TokenOwner is the verified Gumloop owner id, recorded as the run's person since no Pod or run token names one.
	TokenOwner string
	// TokenRun and TokenActor are the signed-token run and who started it, recorded as the row's run and requester.
	TokenRun, TokenActor string
}

// SourceStaticToken is the audit Source for an Automation admitted by its static token.
const SourceStaticToken = "STATIC_TOKEN"

// SourceGumloopOIDC is the audit row's Source for an Automation admitted by a Gumloop ID token.
const SourceGumloopOIDC = "GUMLOOP_OIDC"

// SourceSignedToken is the audit row's Source for an Automation admitted by a signed-token harness's ID token.
const SourceSignedToken = "SIGNED_TOKEN"

// SourceGoogleOIDC is the audit row's Source for an Automation admitted by a Google ID token.
const SourceGoogleOIDC = "GOOGLE_OIDC"

// SourceClaudeOwner is the audit row's Source for a Claude session served as the block its owner is named in.
const SourceClaudeOwner = "CLAUDE_OWNER"

// SourceCursorServiceAccount is the audit row's Source for a Cursor run its service account started through the API, served as the block naming it.
const SourceCursorServiceAccount = "CURSOR_SERVICE_ACCOUNT"

// podOwnerPin is how long a Pod stays pinned to the first run owner it presents.
// Pod UIDs never repeat, so a day is far past any worker's lifetime.
const podOwnerPin = 24 * time.Hour

// Binder pins a runner session to the first Pod that presents it, across replicas, until the token expires.
type Binder interface {
	BindRunnerSession(ctx context.Context, tokenSHA256, pod string, expires time.Time) (string, error)
}

// PinReader is the optional read a Binder offers: the value pinned under a key, without setting one.
type PinReader interface {
	RunnerSessionPin(ctx context.Context, key string) (string, bool, error)
}

// PodSessions is the optional read a Binder offers: whether a Pod holds a live pin from a verified run token.
type PodSessions interface {
	PodHasSession(ctx context.Context, pod string) (bool, error)
}

// Decisions an audit row carries for a session_missing refusal, so the Pod's first connection racing its session is apart from a session lost mid-run.
const (
	// SessionStartup is no live run token on record for the Pod, usually its first connection racing its session; an expired pin reads the same.
	SessionStartup = "session_startup"
	SessionMidRun  = "session_mid_run"
)

// sessionGapTimeout bounds the lookup that labels a session_missing refusal.
const sessionGapTimeout = 250 * time.Millisecond

// sessionGap names a session_missing refusal for the audit row; empty when the Binder cannot tell.
func sessionGap(ctx context.Context, b Binder, pod string) string {
	ps, ok := b.(PodSessions)
	if !ok || pod == "" {
		return ""
	}
	// The value is diagnostic only: a slow store leaves it empty rather than hold the refusal, and a client hang-up does not cancel it.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), sessionGapTimeout)
	defer cancel()
	seen, err := ps.PodHasSession(ctx, pod)
	switch {
	case err != nil:
		return ""
	case seen:
		return SessionMidRun
	}
	return SessionStartup
}

// Requester is who stands behind a request.
type Requester struct {
	Kind string // person, agent, workload, automation or none
	// SessionGap is set with a session_missing refusal: SessionStartup or SessionMidRun, empty when unknown.
	SessionGap  string
	Subject     string // the person's email, the agent, or the Automation's id
	TokenSHA256 string
	// TokenID is a Claude session token's jti, and Expires when the run token ends; a session it opens must not outlive it.
	TokenID string
	Expires time.Time
	// Source and Automation come from the verified Cursor run token, for the audit row.
	Source     string
	Automation string
	// AutomationName, AutomationOwner and RunPerson (the person the run token names) are read only by the audit row.
	AutomationName  string
	AutomationOwner string
	RunPerson       string
	// Run and ParentRun are read only by the audit row; ParentRun is the Automation run that registered a subagent.
	Run       string
	ParentRun string
	// grant is the catalog's block for a listed Automation, which decides
	// MayWrite. A pointer, so a Requester stays comparable.
	grant *httpcatalog.Automation
	// owner and team are the run token's sub and team_id, which registered subagents must share.
	owner, team string
	// remedy is the platform's own next step when the run names no person, or "".
	remedy string
}

// Remedy is how the person behind a run refused no_person can get going on its platform, or "" to keep the generic text.
func (r Requester) Remedy(outcome string) string {
	if outcome != "no_person" {
		return ""
	}
	return r.remedy
}

// MayWrite reports whether the requester gets the pool's write grant on a git or github-api entry.
// Anyone but an Automation does; an Automation does only on the entries its write key names, and an empty list means read only.
func (r Requester) MayWrite(entry string) bool {
	if r.Kind != "automation" {
		return true
	}
	return r.grant != nil && r.grant.Writes(entry)
}

// MayUseGitHub applies an Automation's repository/operation restriction, in addition to its entries and write grant.
func (r Requester) MayUseGitHub(repo string, operations ...string) bool {
	if r.Kind != "automation" {
		return true
	}
	if r.grant == nil {
		return false
	}
	for _, operation := range operations {
		if !r.grant.AllowsGitHub(repo, operation) {
			return false
		}
	}
	return true
}

// Settings are the plain settings the catalog lists for the requester's Automation, nil for anyone else.
func (r Requester) Settings() map[string]string {
	if r.Kind != "automation" || r.grant == nil {
		return nil
	}
	return r.grant.Settings
}

// HTTPKey selects from the verified Automation grant, never caller headers, and does not grant entry access.
func (r Requester) HTTPKey(entry httpcatalog.Entry) httpcatalog.KeyRef {
	if r.Kind == "automation" && r.grant != nil {
		if ref, ok := r.grant.HTTPKey(entry.Name); ok {
			return ref
		}
		if b, ok := r.grant.SlackBinding(entry.Name); ok {
			return b.Key
		}
	}
	return entry.Key
}

// SlackChannels are the verified Automation's own channels on a Slack entry it binds, which replace the entry's; never from caller headers.
func (r Requester) SlackChannels(entry httpcatalog.Entry) ([]string, bool) {
	if r.Kind == "automation" && r.grant != nil {
		if b, ok := r.grant.SlackBinding(entry.Name); ok {
			return b.Channels, true
		}
	}
	return nil, false
}

// Audited is the verified identity an audit row names as the requester.
func (r Requester) Audited() string {
	switch r.Kind {
	case "person", "agent":
		return r.Subject
	case "automation":
		return r.RunPerson
	}
	return ""
}

// Identities returns the person and the agent (the Automation id its verified token names) an audit row names.
func (r Requester) Identities() (user, agent string) {
	switch r.Kind {
	case "person":
		return r.Subject, r.Automation
	case "agent":
		return "", r.Subject
	case "automation":
		return r.RunPerson, r.Subject
	}
	return "", r.Automation
}

// BranchSegment is the {requester} push-prefix segment: a person's email or an Automation's id, else "".
func (r Requester) BranchSegment() string { return httpcatalog.RequesterSegment(r.Kind, r.Subject) }

// Resolve derives the requester for a pool from the relayed session token, returning a refusal code on failure.
// Claude and Cursor tokens are bearers, pinned to the first Pod that presents them and to the run or account and owner the Pod was started for.
func Resolve(ctx context.Context, pool httpcatalog.Pool, session string, claims Claims, v Verifier, b Binder) (Requester, string) {
	pod, claimedRun := claims.Pod, claims.ClaimedRun
	who := Requester{Kind: "none"}
	if claims.TokenAgent != "" {
		return resolveTokenAgent(pool, session, claims)
	}
	// No Pod is both a Cursor worker and a Claude runner, on any pool.
	if claims.ClaimedAccount != "" && claims.ClaimedRun != "" {
		return who, "session_run"
	}
	requester := pool.Profile().RequesterKind()
	// On a pool with both harnesses, the Pod's Claude account annotation marks a Claude runner.
	if claims.ClaimedAccount != "" && pool.TakesClaudeSessions() {
		requester = httpcatalog.RequesterSessionJWT
	}
	// A proxy fault must not lend a person to a pool whose profile does not take one.
	if claims.AttestedRequester != "" && requester != httpcatalog.RequesterPodAnnotation {
		return who, "requester_unexpected"
	}
	// A session on any other profile is a misconfigured or forged channel.
	if session != "" && requester != httpcatalog.RequesterSessionJWT && requester != httpcatalog.RequesterCursorOIDC {
		return who, "session_unexpected"
	}
	switch requester {
	case "":
		// Pool authorization: a workload pool's fixed entitlements, or none.
		if pool.Identity == "workload" {
			who.Kind = "workload"
		}
	case httpcatalog.RequesterSessionJWT, httpcatalog.RequesterCursorOIDC:
		cursor := requester == httpcatalog.RequesterCursorOIDC
		// A spawned run Pod serves one run or account and one person; a claude-session pool's Pod without the annotation keeps the token pin alone.
		spawned := cursor || claims.ClaimedAccount != "" || pool.Identity != "claude-session"
		if session == "" && spawned {
			who.SessionGap = sessionGap(ctx, b, pod)
			return who, "session_missing"
		}
		if session == "" {
			return who, ""
		}
		var s runnerid.Session
		var err error
		if cv, ok := v.(CursorVerifier); cursor && ok {
			s, err = cv.VerifyCursor(ctx, session)
		} else if v != nil && !cursor {
			s, err = v.Verify(ctx, session)
		} else {
			return who, "session_unverifiable"
		}
		if errors.Is(err, runnerid.ErrUnverifiable) {
			return who, "session_unverifiable"
		}
		if err != nil {
			return who, "session_token"
		}
		who.TokenSHA256, who.Source, who.Automation, who.Run = s.TokenSHA256, s.Source, s.Automation, s.Run
		platform := PlatformClaude
		if cursor {
			platform = PlatformCursor
		}
		driftReporter.report(s.TokenSHA256, claimDrift(platform, pool, s)...)
		// Only a Claude token caps a database session; a Cursor token is read once at start.
		if !cursor {
			who.TokenID, who.Expires = s.TokenID, s.Expires
		}
		// A Cursor token is bound to the broker's teams and audience instead,
		// and to the run the controller started this Pod for.
		if !cursor && !s.InPool(pool.CCPoolID) {
			return who, "session_pool"
		}
		if !cursor {
			claimLogger.report(s, pool.Name)
		}
		if cursor && (claimedRun == "" || s.Run != claimedRun) {
			return who, "session_run"
		}
		// A Claude token is bound to the account the controller started this runner Pod for.
		if !cursor && spawned && (claims.ClaimedAccount == "" || (claims.ClaimedAccount != s.Account && claims.ClaimedAccount != s.Owner)) {
			return who, "session_run"
		}
		if b == nil || pod == "" {
			return who, "session_unbindable"
		}
		bound, err := b.BindRunnerSession(ctx, s.TokenSHA256, pod, s.Expires)
		if err != nil {
			return who, bindRefusal(err)
		}
		if bound != pod {
			return who, "session_pod_mismatch"
		}
		if spawned {
			if s.Owner == "" {
				return who, "session_token"
			}
			vendor := "claude-pod:"
			if cursor {
				vendor = "cursor-pod:"
			}
			owner, err := b.BindRunnerSession(ctx, vendor+pod, s.Owner, time.Now().Add(podOwnerPin))
			if err != nil {
				return who, bindRefusal(err)
			}
			if owner != s.Owner {
				return who, "session_pod_owner"
			}
		}
		automationPool := cursor && pool.Profile().Authorization.Mode == httpcatalog.AuthorizeAutomation
		automationRun := cursor && (s.Source == runnerid.SourceAutomations || s.Automation != "")
		// Only a pool that serves this run as a person needs one; an Automation's run is decided below.
		if spawned && !automationPool && (!automationRun || pool.AutomationRunsAsPerson) {
			drift := personDrift(platform, pool, s)
			driftReporter.report(s.TokenSHA256, drift...)
			// On an automation pool a session the person starts gets their block, so no person remedy applies.
			if pool.Identity != httpcatalog.IdentityCursorAutomation {
				who.remedy = noPersonRemedy(drift)
			}
		}
		if !cursor && pool.Identity == httpcatalog.IdentityCursorAutomation {
			return claudeOwnerAutomation(pool, s, who)
		}
		if cursor {
			if automationPool {
				if s.Source != runnerid.SourceAutomations || s.Automation == "" {
					a, ok, refusal := serviceAccountBlock(ctx, pool, s, b, pod, true)
					if refusal != "" {
						return who, refusal
					}
					if ok {
						return serviceAccountAutomation(a, s, who), ""
					}
					sub, _ := b.(*Subagents)
					if sub != nil {
						return sub.resolve(ctx, pool, s, pod, who)
					}
					return who, "not_automation"
				}
				a, ok := pool.Automation(s.Automation)
				// A block with its own identity or a Claude owner is never reached by a run token naming its id,
				// so vendor ids and catalog ids never alias.
				if !ok || !a.RunTokenNames() {
					return who, "automation_unlisted"
				}
				who.Kind, who.Subject, who.AutomationName, who.AutomationOwner = "automation", a.ID, a.Name, a.Owner
				who.grant, who.owner, who.team = &a, s.Owner, s.Team
				if s.Kind == runnerid.KindPerson {
					who.RunPerson = s.Subject
				}
				return who, ""
			}
			// Either sign of an Automation counts; a new automated source that sets neither would still be served as a person.
			if (s.Source == runnerid.SourceAutomations || s.Automation != "") && !pool.AutomationRunsAsPerson {
				return who, "automation_on_person_pool"
			}
		}
		if spawned && (s.Kind != runnerid.KindPerson || s.Subject == "") {
			return who, "no_person"
		}
		who.Kind, who.Subject = string(s.Kind), s.Subject
	case httpcatalog.RequesterPodAnnotation:
		// The proxy admits no such Pod without a requester, so a missing one is a fault.
		if claims.AttestedRequester == "" {
			return who, "requester_missing"
		}
		persons, ok := v.(AttestedPersons)
		if !ok {
			return who, "requester_unverifiable"
		}
		person, err := persons.AttestedPerson(claims.AttestedRequester)
		if err != nil {
			return who, "requester_unverifiable"
		}
		if person != "" {
			who.Kind, who.Subject = "person", person
		} else {
			drift := []Drift{{Platform: PlatformSandbox, Pool: pool.Name, Kind: DriftNoPerson, Reason: ReasonLoginNotWorkEmail}}
			driftReporter.report(pod, drift...)
			who.remedy = noPersonRemedy(drift)
		}
	default:
		// The catalog refuses such a profile at load; this keeps the decision closed regardless.
		return who, "requester_unverifiable"
	}
	return who, ""
}

// claudeOwnerAutomation serves a verified Claude session as the block naming its person as claudeOwner; anyone else is refused.
func claudeOwnerAutomation(pool httpcatalog.Pool, s runnerid.Session, who Requester) (Requester, string) {
	if s.Kind != runnerid.KindPerson || s.Subject == "" {
		return who, "no_person"
	}
	a, ok := pool.ClaudeOwnerAutomation(s.Subject)
	if !ok {
		return who, "claude_owner_unlisted"
	}
	who.Kind, who.Subject, who.AutomationName, who.AutomationOwner = "automation", a.ID, a.Name, a.Owner
	who.Source, who.Automation, who.RunPerson, who.grant, who.owner = SourceClaudeOwner, a.ID, s.Subject, &a, s.Owner
	return who, ""
}

// apiServiceAccount is the id of the Cursor service account whose key started this run through the API, or "".
func apiServiceAccount(s runnerid.Session) string {
	id, ok := strings.CutPrefix(s.Subject, "service_account:")
	if !ok || s.Kind != runnerid.KindAgent || s.Source != runnerid.SourceAPI || s.Automation != "" {
		return ""
	}
	return id
}

// serviceAccountBlock is the block that serves a service account's API run, unless a parent registered the run as a subagent.
// On a pool granting subagents the choice waits out the first-request race, then is pinned per Pod (bind) or read from that pin.
func serviceAccountBlock(ctx context.Context, pool httpcatalog.Pool, s runnerid.Session, b Binder, pod string, bind bool) (httpcatalog.Automation, bool, string) {
	a, ok := pool.CursorServiceAccountAutomation(apiServiceAccount(s))
	if !ok || !pool.GrantsSubagents() {
		return a, ok, ""
	}
	sub, _ := b.(*Subagents)
	if sub == nil || sub.Registry == nil {
		return a, false, "subagent_unavailable"
	}
	key := "cursor-sa-block:" + pod
	if pod != "" {
		pinned, found, err := sub.pin(ctx, key)
		if err != nil {
			return a, false, bindRefusal(err)
		}
		if found {
			return a, pinned == "block", ""
		}
	}
	parent, _, err := sub.lookup(ctx, s.Run, pod, bind)
	// A cancelled wait reads as no parent; only a wait that ran out may choose the block.
	if err == nil {
		err = ctx.Err()
	}
	if err != nil {
		return a, false, "subagent_unavailable"
	}
	choice := "block"
	if parent != "" {
		choice = "subagent"
	}
	if bind && pod != "" {
		if choice, err = sub.BindRunnerSession(ctx, key, choice, time.Now().Add(podOwnerPin)); err != nil {
			return a, false, bindRefusal(err)
		}
	}
	return a, choice == "block", ""
}

// serviceAccountAutomation serves a run its service account started through the API as the block naming that account.
func serviceAccountAutomation(a httpcatalog.Automation, s runnerid.Session, who Requester) Requester {
	who.Kind, who.Subject, who.AutomationName, who.AutomationOwner = "automation", a.ID, a.Name, a.Owner
	who.Source, who.Automation, who.RunPerson, who.grant, who.owner, who.team = SourceCursorServiceAccount, a.ID, s.Subject, &a, s.Owner, s.Team
	return who
}

// resolveTokenAgent decides for an Automation admitted by its static token, with no person. The pool needs a
// static-token harness and the block a token hash (else automation_unlisted); a run session is refused (session_unexpected).
func resolveTokenAgent(pool httpcatalog.Pool, session string, claims Claims) (Requester, string) {
	who := Requester{Kind: "none"}
	if claims.AttestedRequester != "" {
		return who, "requester_unexpected"
	}
	if session != "" {
		return who, "session_unexpected"
	}
	a, ok := pool.Automation(claims.TokenAgent)
	if !ok || !a.HasOwnIdentity() || !pool.AdmitsToken(a) {
		return who, "automation_unlisted"
	}
	who.Kind, who.Subject, who.AutomationName, who.AutomationOwner = "automation", a.ID, a.Name, a.Owner
	who.Source, who.Automation = SourceStaticToken, a.ID
	switch claims.TokenSource {
	case SourceGumloopOIDC:
		who.Source, who.RunPerson = SourceGumloopOIDC, claims.TokenOwner
	case SourceSignedToken:
		who.Source, who.Run, who.RunPerson = SourceSignedToken, claims.TokenRun, claims.TokenActor
	case SourceGoogleOIDC:
		who.Source = SourceGoogleOIDC
	}
	who.grant = &a
	return who, ""
}

// Attribute names the run behind a refusal made before any entry is authorized, as an authorized row would.
// b is the session store Resolve uses, so a service account's run is named by the choice pinned for its Pod.
func Attribute(ctx context.Context, pool httpcatalog.Pool, session string, claims Claims, v Verifier, b Binder) Requester {
	if claims.TokenAgent != "" {
		who, _ := resolveTokenAgent(pool, "", Claims{TokenAgent: claims.TokenAgent, TokenSource: claims.TokenSource, TokenRun: claims.TokenRun, TokenActor: claims.TokenActor, TokenOwner: claims.TokenOwner})
		return Requester{Source: who.Source, Automation: who.Automation, AutomationName: who.AutomationName, AutomationOwner: who.AutomationOwner, Run: who.Run, RunPerson: who.RunPerson}
	}
	if claims.ClaimedAccount != "" && pool.Identity == httpcatalog.IdentityCursorAutomation && pool.TakesClaudeSessions() {
		return attributeClaudeOwner(ctx, pool, session, claims.ClaimedAccount, v)
	}
	cv, ok := v.(CursorVerifier)
	if !ok || session == "" || pool.Profile().RequesterKind() != httpcatalog.RequesterCursorOIDC {
		return Requester{}
	}
	s, err := cv.VerifyCursor(ctx, session)
	if err != nil {
		return Requester{}
	}
	if a, ok, refusal := serviceAccountBlock(ctx, pool, s, b, claims.Pod, false); ok && refusal == "" {
		return Requester{Source: SourceCursorServiceAccount, Automation: a.ID, AutomationName: a.Name, AutomationOwner: a.Owner, Run: s.Run, RunPerson: s.Subject}
	}
	who := Requester{Source: s.Source, Automation: s.Automation}
	if a, ok := pool.Automation(s.Automation); ok && a.RunTokenNames() && s.Source == runnerid.SourceAutomations {
		who.AutomationName, who.AutomationOwner = a.Name, a.Owner
		if s.Kind == runnerid.KindPerson {
			who.RunPerson = s.Subject
		}
	}
	return who
}

// attributeClaudeOwner names the block and owner of a verified Claude session in this pool's environment, for a refusal before any entry is authorized.
func attributeClaudeOwner(ctx context.Context, pool httpcatalog.Pool, session, account string, v Verifier) Requester {
	if v == nil || session == "" {
		return Requester{}
	}
	s, err := v.Verify(ctx, session)
	if err != nil || s.Kind != runnerid.KindPerson || !s.InPool(pool.CCPoolID) || (account != s.Account && account != s.Owner) {
		return Requester{}
	}
	a, ok := pool.ClaudeOwnerAutomation(s.Subject)
	if !ok {
		return Requester{}
	}
	return Requester{Source: SourceClaudeOwner, Automation: a.ID, AutomationName: a.Name, AutomationOwner: a.Owner, Run: s.Run, RunPerson: s.Subject}
}

// Decide applies the entitlement decision for one entry; on a cursor-automation pool only
// entries listed for the Automation are granted (automation_not_granted).
func Decide(ctx context.Context, cache *entitlement.Cache, pool httpcatalog.Pool, entry httpcatalog.Entry, who Requester) entitlement.Decision {
	requester := entitlement.Requester{Kind: who.Kind, Subject: who.Subject}
	if a, ok := pool.Automation(who.Subject); ok && who.Kind == "automation" {
		requester.Granted = a.Uses(entry.Name)
	}
	if who.Kind == "automation" && who.Source == SourceClaudeOwner {
		requester.Owner = who.RunPerson
	}
	return entitlement.Decide(ctx, cache, entitlement.Pool{Identity: pool.Identity, Ceiling: pool.Ceiling, Entitlements: pool.Entitlements},
		entitlement.Entry{Tier: entry.Tier, Requires: entry.Requires}, requester)
}

// bindRefusal is retryable only when the store gave no answer; any other bind error will not clear by itself.
func bindRefusal(err error) string {
	if brokercore.StoreUnavailable(err) || errors.Is(err, context.DeadlineExceeded) {
		return "session_bind_unavailable"
	}
	return "session_unbindable"
}
