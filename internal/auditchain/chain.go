package auditchain

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/trmlabs/trm-gatehouse/internal/store"
)

// Key is one version of the chain's HMAC key. Its bytes never leave this
// package: Key prints and logs as its version only.
type Key struct {
	Version int
	secret  []byte
}

// NewKey copies secret. Keys shorter than 32 bytes are rejected.
func NewKey(version int, secret []byte) (Key, error) {
	if version < 1 || len(secret) < 32 {
		return Key{}, errors.New("audit HMAC key must have a positive version and at least 32 bytes")
	}
	return Key{Version: version, secret: append([]byte(nil), secret...)}, nil
}

func (k Key) String() string   { return fmt.Sprintf("audit-hmac-key(v%d)", k.Version) }
func (k Key) GoString() string { return k.String() }

// KeySource returns the newest HMAC key version.
type KeySource interface {
	Current(context.Context) (Key, error)
}

// Signer signs a checkpoint input with a key that never leaves the signer
// and returns a Transit-format "vault:vN:<base64>" signature.
type Signer interface {
	Sign(context.Context, []byte) (string, error)
}

// BootStore persists each replica's boot counter and newest checkpoint row.
// *store.SQLStore implements it.
type BootStore interface {
	BeginAuditBoot(ctx context.Context, replica string) (uint64, store.AuditBoot, error)
	RecordAuditCheckpoint(ctx context.Context, replica string, boot, seq uint64, mac string) error
}

// Event is what a caller records; the chain fills in everything else.
type Event struct {
	Event     string
	Pool      string
	Agent     string
	PodUID    string
	Binding   string
	Session   string
	Outcome   string
	Requester string
	// TokenSHA256 identifies a runner session token without storing it.
	RequesterKind string
	RequesterOID  string
	TokenSHA256   string
	Tier          string
	Decision      string
	Groups        string
	CacheAgeSec   int64
	Kid           string
	KidSHA256     string
	Peer          string
	Serial        string
	NotAfter      string
	DNSNames      string // comma-separated, lower-case
	Target        string // set with TargetField
	Branch        string // set with BranchField
	// Set Database with DatabaseField and RequesterDepartment with DepartmentField.
	Operation           string
	Database            string
	RequesterDepartment string
	// Source, Automation, AutomationName and AutomationOwner: see Row.
	Source          string
	Automation      string
	AutomationName  string
	AutomationOwner string
	Path            string // HTTP rows: see Row; set it with PathField
	Settings        string // automation_settings rows: see Row; set it with SettingsField
	GraphQLErrors   string // GitHub GraphQL response rows: see Row; set it with GraphQLErrorsField
	Cause           string // upstream_error rows: one of Causes
	Match           string // injection_flagged rows: see Row
	UpstreamMessage string // GitHub route rows answered at 4xx: see Row; set it with MessageField
	PullRequest     int64  // GitHub REST rows: see Row
	Route           string // GitHub REST route, a Slack operation, or entry:<name> for an opted-in header entry
	GitEntry        string // GitHub code reads: see Row
	Method          string
	Status          int
	Duration        int64 // milliseconds
	// Run and ParentRun: see Row.
	Run, ParentRun string
	// User, AgentIdentity and WorkloadIdentity: see Row. WorkloadIdentity defaults to PodUID.
	User, AgentIdentity, WorkloadIdentity string
	// TokenID: see Row.
	TokenID string
	// PodNamespace, PodName and ClaimedAccount: see Row. Set the Claimed fields, PodNamespace and PodName with ClaimedField.
	PodNamespace, PodName, ClaimedAccount, ClaimedSession string
	// ClaimedAccountSHA256 and ClaimedSessionSHA256: see Row; set them with ClaimedHash.
	ClaimedAccountSHA256, ClaimedSessionSHA256 string
	// UnverifiedPod stops PodUID from defaulting WorkloadIdentity, for a refusal whose Pod the broker only read.
	UnverifiedPod bool
	// GRPCStatus: see Row; set it with GRPCStatusField.
	GRPCStatus string
	// Repeats, FirstSeen and LastSeen: see Row; only a denied_repeats event sets them.
	Repeats             int64
	FirstSeen, LastSeen string
}

var (
	ErrAuditFailed       = errors.New("audit trail unavailable")
	ErrCheckpointOverdue = errors.New("audit checkpoint overdue")
	ErrInvalidEvent      = errors.New("invalid audit event")
)

type Options struct {
	Out     io.Writer // one JSON row per line; os.Stdout in production
	Replica string    // stable replica name, such as the Pod name
	Keys    KeySource
	Signer  Signer
	Boots   BootStore
	// Grace is how long the chain may go without a signed checkpoint before
	// Admit refuses new sessions. Default 5 minutes.
	Grace time.Duration
	Now   func() time.Time
	// OnRecord, when set, sees each caller event after its row is written; it must not block.
	OnRecord func(Event)
}

// Chain is one replica boot's audit chain. All methods are safe for
// concurrent use; rows are written whole and in sequence order.
type Chain struct {
	opts Options
	boot uint64

	mu             sync.Mutex
	seq            uint64
	prev           string
	key            Key
	lastCheckpoint time.Time
	failed         bool
	done           chan struct{} // closed when the chain fails
}

// New fetches the current key and writes the chain_start row. Without a key
// or a writable output there is no chain, and the caller must not serve.
func New(ctx context.Context, opts Options) (*Chain, error) {
	if opts.Out == nil || opts.Keys == nil || opts.Signer == nil || opts.Boots == nil || !identifier(opts.Replica, false) {
		return nil, errors.New("audit chain requires output, replica name, key source, signer and boot store")
	}
	if opts.Grace <= 0 {
		opts.Grace = 5 * time.Minute
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	key, err := opts.Keys.Current(ctx)
	if err != nil {
		return nil, fmt.Errorf("audit HMAC key unavailable: %w", err)
	}
	boot, previous, err := opts.Boots.BeginAuditBoot(ctx, opts.Replica)
	if err != nil {
		return nil, fmt.Errorf("audit boot unavailable: %w", err)
	}
	c := &Chain{opts: opts, boot: boot, key: key, lastCheckpoint: opts.Now(), done: make(chan struct{})}
	c.mu.Lock()
	defer c.mu.Unlock()
	start := Row{Event: EventChainStart, PrevBoot: previous.Boot, PrevCheckpointSeq: previous.CheckpointSeq, PrevCheckpointMAC: previous.CheckpointMAC}
	if _, err := c.appendLocked(start); err != nil {
		return nil, err
	}
	return c, nil
}

// Admit reports whether a new session may start: the output is writable and
// a checkpoint has been signed within the grace period.
func (c *Chain) Admit() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.failed {
		return ErrAuditFailed
	}
	if c.opts.Now().Sub(c.lastCheckpoint) > c.opts.Grace {
		return ErrCheckpointOverdue
	}
	return nil
}

// Validate reports whether Record would accept the event: a known event and
// method, and every text field a bounded identifier.
func (e Event) Validate() error {
	switch e.Event {
	case EventSessionOpen, EventSessionClose, EventDenied, EventDeniedRepeats, EventHTTPRequest, EventHTTPResponse, EventTransaction, EventStateLeak, EventCertificate, EventSettings, EventInjection, EventTranscript:
	default:
		return ErrInvalidEvent
	}
	switch e.Method {
	case "", "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "CONNECT", "TRACE":
	default:
		return ErrInvalidEvent
	}
	if e.Status != 0 && (e.Status < 100 || e.Status > 599) || e.Duration < 0 {
		return ErrInvalidEvent
	}
	if e.CacheAgeSec < 0 || e.PullRequest < 0 || !repeatsValid(e) {
		return ErrInvalidEvent
	}
	for _, v := range []string{e.Pool, e.Agent, e.PodUID, e.Binding, e.Session, e.Outcome, e.Requester, e.RequesterKind, e.RequesterOID, e.TokenSHA256, e.Tier, e.Decision, e.Kid, e.KidSHA256, e.Peer,
		e.Source, e.Automation, e.AutomationName, e.AutomationOwner, e.Run, e.ParentRun, e.User, e.AgentIdentity, e.WorkloadIdentity, e.TokenID, e.PodNamespace, e.PodName, e.ClaimedAccount, e.ClaimedSession, e.ClaimedAccountSHA256, e.ClaimedSessionSHA256, e.GraphQLErrors, e.Route, e.GitEntry} {
		if !identifier(v, true) {
			return ErrInvalidEvent
		}
	}
	if !groupList(e.Groups) {
		return ErrInvalidEvent
	}
	if !dnsNameList(e.DNSNames) {
		return ErrInvalidEvent
	}
	if e.Target != "" && TargetField(e.Target) != e.Target {
		return ErrInvalidEvent
	}
	if e.Branch != "" && BranchField(e.Branch) != e.Branch {
		return ErrInvalidEvent
	}
	if e.Path != "" && PathField(e.Path) != e.Path {
		return ErrInvalidEvent
	}
	if e.GRPCStatus != "" && GRPCStatusField(e.GRPCStatus) != e.GRPCStatus {
		return ErrInvalidEvent
	}
	if !settingNameList(e.Settings) {
		return ErrInvalidEvent
	}
	if e.Operation != "" && !operationName.MatchString(e.Operation) {
		return ErrInvalidEvent
	}
	if e.Database != "" && DatabaseField(e.Database) != e.Database {
		return ErrInvalidEvent
	}
	if e.RequesterDepartment != "" && DepartmentField(e.RequesterDepartment) != e.RequesterDepartment {
		return ErrInvalidEvent
	}
	if e.Cause != "" && !slices.Contains(Causes, e.Cause) {
		return ErrInvalidEvent
	}
	if e.UpstreamMessage != MessageField(e.UpstreamMessage) {
		return ErrInvalidEvent
	}
	if e.Match != "" && !matchHex.MatchString(e.Match) {
		return ErrInvalidEvent
	}
	if e.Serial != "" && !serialHex.MatchString(e.Serial) {
		return ErrInvalidEvent
	}
	if e.NotAfter != "" {
		if t, err := time.Parse(time.RFC3339, e.NotAfter); err != nil || t.UTC().Format(time.RFC3339) != e.NotAfter {
			return ErrInvalidEvent
		}
	}
	return nil
}

// repeatsValid admits repeat fields only on a denied_repeats event, which needs a positive count and canonical UTC times in order.
func repeatsValid(e Event) bool {
	if e.Event != EventDeniedRepeats {
		return e.Repeats == 0 && e.FirstSeen == "" && e.LastSeen == ""
	}
	first, ferr := time.Parse(time.RFC3339Nano, e.FirstSeen)
	last, lerr := time.Parse(time.RFC3339Nano, e.LastSeen)
	return e.Repeats > 0 && ferr == nil && lerr == nil && first.UTC().Format(time.RFC3339Nano) == e.FirstSeen &&
		last.UTC().Format(time.RFC3339Nano) == e.LastSeen && !last.Before(first)
}

// settingName is an environment variable name, as the catalog admits one for an Automation's settings.
var settingName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)

// settingNameList admits comma-separated setting names, so a row names settings and never holds a value.
func settingNameList(s string) bool {
	if s == "" {
		return true
	}
	for _, n := range strings.Split(s, ",") {
		if !settingName.MatchString(n) {
			return false
		}
	}
	return true
}

// SettingsField returns setting names for a row, comma-separated in the order given.
func SettingsField(names []string) string { return strings.Join(names, ",") }

// serialHex is a certificate serial number: at most 20 octets (RFC 5280), in
// lower-case hex with no leading zeros.
var matchHex = regexp.MustCompile(`^[0-9a-f]{64}$`)

// maxMessageBytes bounds an upstream error message on a row.
const maxMessageBytes = 200

// MessageField bounds an upstream error message for a row: printable ASCII, trimmed, cut at maxMessageBytes with "...".
func MessageField(s string) string {
	b := make([]byte, 0, len(s))
	for _, r := range s {
		switch {
		case r >= 0x20 && r <= 0x7e:
			b = append(b, byte(r))
		case r < 0x20 || r == 0x7f:
			b = append(b, ' ')
		default:
			b = append(b, '?')
		}
	}
	out := strings.TrimSpace(string(b))
	if len(out) > maxMessageBytes {
		out = out[:maxMessageBytes-3] + "..."
	}
	return out
}

var serialHex = regexp.MustCompile(`^(0|[1-9a-f][0-9a-f]{0,39})$`)

var dnsName = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$`)

// dnsNameList admits comma-separated lower-case DNS names so no free text enters the row.
func dnsNameList(s string) bool {
	if s == "" {
		return true
	}
	for _, n := range strings.Split(s, ",") {
		if len(n) > 253 || !dnsName.MatchString(n) {
			return false
		}
	}
	return true
}

// operationName matches dotted lower-case words such as "pr.open".
var operationName = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}(\.[a-z][a-z0-9_]{0,31}){0,3}$`)

// databaseName is at most 63 bytes (NAMEDATALEN - 1) of letters, digits, "_", "-" and ".".
var databaseName = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,62}$`)

// DatabaseField returns name when it is a plain database name, else "invalid"; the client chooses it.
func DatabaseField(name string) string {
	if name == "" {
		return ""
	}
	if !databaseName.MatchString(name) {
		return "invalid"
	}
	return name
}

// maxDepartmentBytes is well above Entra's 64-character limit.
const maxDepartmentBytes = 256

// DepartmentField returns the department trimmed with single spaces, or "invalid" when too long or holding a control character, quote or backslash.
func DepartmentField(department string) string {
	department = strings.Join(strings.Fields(department), " ")
	if department == "" {
		return ""
	}
	if len(department) > maxDepartmentBytes || !utf8.ValidString(department) {
		return "invalid"
	}
	for _, r := range department {
		if unicode.IsControl(r) || r == '"' || r == '\\' || !unicode.IsPrint(r) {
			return "invalid"
		}
	}
	return department
}

const maxBranchBytes = 255

// BranchField returns name when it is at most 255 bytes of printable ASCII without space, quote or backslash, else "invalid".
func BranchField(name string) string {
	if name == "" {
		return ""
	}
	if len(name) > maxBranchBytes || !identifier(name, false) {
		return "invalid"
	}
	return name
}

// maxGraphQLErrorEntries and maxGraphQLErrorsBytes bound the error summary; entries past either are counted, not named.
const (
	maxGraphQLErrorEntries = 8
	maxGraphQLErrorsBytes  = 400
)

// GraphQLErrorsField summarizes GraphQL errors as TYPE@path entries, comma-separated, then +N for the rest; never a message or data.
func GraphQLErrorsField(types []string, paths [][]string) string {
	var parts []string
	size, extra := 0, 0
	for i, t := range types {
		if !safeSegment(t) {
			t = "INVALID"
		}
		if t == "" {
			t = "UNKNOWN"
		}
		var p []string
		if i < len(paths) {
			p = paths[i]
		}
		segs := make([]string, 0, len(p))
		for _, s := range p {
			if !safeSegment(s) || s == "" {
				s = "*"
			}
			segs = append(segs, s)
		}
		path := strings.Join(segs, ".")
		if path == "" {
			path = "-"
		}
		entry := t + "@" + path
		if len(parts) >= maxGraphQLErrorEntries || size+len(entry)+1 > maxGraphQLErrorsBytes {
			extra++
			continue
		}
		parts = append(parts, entry)
		size += len(entry) + 1
	}
	out := strings.Join(parts, ",")
	if extra > 0 {
		out += fmt.Sprintf(",+%d", extra)
	}
	return out
}

// safeSegment reports whether s is at most 40 of A-Z, a-z, 0-9 and _ (empty is allowed).
func safeSegment(s string) bool {
	if len(s) > 40 {
		return false
	}
	for i := 0; i < len(s); i++ {
		b := s[i]
		if (b < 'A' || b > 'Z') && (b < 'a' || b > 'z') && (b < '0' || b > '9') && b != '_' {
			return false
		}
	}
	return true
}

// maxPathBytes exceeds the paths HTTP servers commonly accept, so a real path is never cut.
const maxPathBytes = 8192

// GRPCStatusField returns the decimal gRPC status code for a code from 0 to 16, else "" so no row names an invented status.
func GRPCStatusField(code string) string {
	n, err := strconv.Atoi(code)
	if err != nil || n < 0 || n > 16 || strconv.Itoa(n) != code {
		return ""
	}
	return code
}

// PathUnmatched is the path a refusal before authentication records when no catalog path prefix matched it.
const PathUnmatched = "unmatched"

// PathField returns path when it starts with "/" and is printable ASCII without space, quote or backslash, cut to maxPathBytes with "...", else "invalid".
func PathField(path string) string {
	if path == "" || path == PathUnmatched {
		return path
	}
	if !strings.HasPrefix(path, "/") {
		return "invalid"
	}
	for i := 0; i < len(path); i++ {
		if path[i] <= ' ' || path[i] > '~' || path[i] == '"' || path[i] == '\\' {
			return "invalid"
		}
	}
	if len(path) > maxPathBytes {
		return path[:maxPathBytes-3] + "..."
	}
	return path
}

// TargetField returns the canonical lower-case host or host:port, or "invalid"; canonical input is unchanged.
func TargetField(hostport string) string {
	if hostport == "" {
		return ""
	}
	host, port, err := net.SplitHostPort(hostport)
	if err != nil {
		host, port = strings.TrimSuffix(strings.TrimPrefix(hostport, "["), "]"), ""
	}
	host = strings.ToLower(host)
	if ip := net.ParseIP(host); ip != nil {
		host = ip.String()
	} else if len(host) > 253 || !dnsName.MatchString(host) {
		return "invalid"
	}
	if port == "" {
		return host
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port {
		return "invalid"
	}
	return net.JoinHostPort(host, port)
}

var groupID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// groupList admits comma-separated Entra object IDs, with no length limit: the full list is recorded and MACed.
func groupList(s string) bool {
	if s == "" {
		return true
	}
	for _, g := range strings.Split(s, ",") {
		if !groupID.MatchString(g) {
			return false
		}
	}
	return true
}

// Record appends a caller event. An error means the row may not exist, so the
// caller must not start or continue the action it describes.
func (c *Chain) Record(e Event) error {
	if err := e.Validate(); err != nil {
		return err
	}
	// Only MAC v16 and later cover the field.
	if e.WorkloadIdentity == "" && !e.UnverifiedPod && writeMACVersion >= 16 {
		e.WorkloadIdentity = e.PodUID
	}
	c.mu.Lock()
	_, err := c.appendLocked(Row{Event: e.Event, Pool: e.Pool, Agent: e.Agent, PodUID: e.PodUID, Binding: e.Binding, Session: e.Session, Outcome: e.Outcome, Requester: e.Requester,
		RequesterKind: e.RequesterKind, RequesterOID: e.RequesterOID, TokenSHA256: e.TokenSHA256, Tier: e.Tier, Decision: e.Decision, Groups: e.Groups, CacheAgeSec: e.CacheAgeSec,
		Kid: e.Kid, KidSHA256: e.KidSHA256, Peer: e.Peer, Serial: e.Serial, NotAfter: e.NotAfter, DNSNames: e.DNSNames, Target: e.Target,
		Operation: e.Operation, Database: e.Database, RequesterDepartment: e.RequesterDepartment, Branch: e.Branch,
		Source: e.Source, Automation: e.Automation, AutomationName: e.AutomationName, AutomationOwner: e.AutomationOwner,
		Run: e.Run, ParentRun: e.ParentRun, User: e.User, AgentIdentity: e.AgentIdentity, WorkloadIdentity: e.WorkloadIdentity, TokenID: e.TokenID, PodNamespace: e.PodNamespace, PodName: e.PodName, ClaimedAccount: e.ClaimedAccount, ClaimedSession: e.ClaimedSession, ClaimedAccountSHA256: e.ClaimedAccountSHA256, ClaimedSessionSHA256: e.ClaimedSessionSHA256, GRPCStatus: e.GRPCStatus, Repeats: e.Repeats, FirstSeen: e.FirstSeen, LastSeen: e.LastSeen, Path: e.Path, Settings: e.Settings, GraphQLErrors: e.GraphQLErrors, Cause: e.Cause, Match: e.Match, UpstreamMessage: e.UpstreamMessage, PullRequest: e.PullRequest, Route: e.Route, GitEntry: e.GitEntry, Method: e.Method, Status: e.Status, Duration: e.Duration})
	c.mu.Unlock()
	if err == nil && c.opts.OnRecord != nil {
		c.opts.OnRecord(e)
	}
	return err
}

// Checkpoint signs the current head outside the lock and persists the signature row. A failure is recorded in the chain and the grace period keeps running.
func (c *Chain) Checkpoint(ctx context.Context) error {
	c.mu.Lock()
	if c.failed {
		c.mu.Unlock()
		return ErrAuditFailed
	}
	seq, mac := c.seq-1, c.prev
	c.mu.Unlock()
	signature, err := c.opts.Signer.Sign(ctx, checkpointInput(c.opts.Replica, c.boot, seq, mac))
	c.mu.Lock()
	defer c.mu.Unlock()
	if err != nil || !identifier(signature, false) {
		if _, appendErr := c.appendLocked(Row{Event: EventCheckpointFailed, Outcome: "signer_unavailable"}); appendErr != nil {
			return appendErr
		}
		return fmt.Errorf("audit checkpoint not signed: %w", ErrCheckpointOverdue)
	}
	row, err := c.appendLocked(Row{Event: EventCheckpoint, SignedSeq: seq, SignedMAC: mac, Signature: signature})
	if err != nil {
		return err
	}
	// Persist outside the lock so a slow store never stalls session rows.
	c.mu.Unlock()
	err = c.opts.Boots.RecordAuditCheckpoint(ctx, c.opts.Replica, c.boot, row.Seq, row.MAC)
	c.mu.Lock()
	if err != nil {
		if _, appendErr := c.appendLocked(Row{Event: EventCheckpointFailed, Outcome: "store_unavailable"}); appendErr != nil {
			return appendErr
		}
		return fmt.Errorf("audit checkpoint not persisted: %w", ErrCheckpointOverdue)
	}
	c.lastCheckpoint = c.opts.Now()
	return nil
}

// RefreshKey switches to a newer key version; the rotation row is the first under the new key.
func (c *Chain) RefreshKey(ctx context.Context) error {
	key, err := c.opts.Keys.Current(ctx)
	if err != nil {
		return fmt.Errorf("audit HMAC key unavailable: %w", err)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if key.Version <= c.key.Version {
		return nil
	}
	previous := c.key.Version
	c.key = key
	_, err = c.appendLocked(Row{Event: EventKeyRotated, PrevKey: previous})
	return err
}

// Run checkpoints every interval and polls for a rotated key every refresh
// until ctx ends. Failures are recorded in the chain and enforced by Admit.
func (c *Chain) Run(ctx context.Context, interval, refresh time.Duration) {
	checkpoint := time.NewTicker(interval)
	defer checkpoint.Stop()
	rotate := time.NewTicker(refresh)
	defer rotate.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-checkpoint.C:
			signCtx, cancel := context.WithTimeout(ctx, interval/2)
			_ = c.Checkpoint(signCtx)
			cancel()
		case <-rotate.C:
			keyCtx, cancel := context.WithTimeout(ctx, refresh/2)
			_ = c.RefreshKey(keyCtx)
			cancel()
		}
	}
}

// writeMACVersion is the MAC version new rows use; tests lower it.
var writeMACVersion = MACVersionCurrent

func (c *Chain) appendLocked(r Row) (Row, error) {
	if c.failed {
		return Row{}, ErrAuditFailed
	}
	r.Type, r.Replica, r.Boot, r.Seq = RowType, c.opts.Replica, c.boot, c.seq
	r.Time = c.opts.Now().UTC().Format(time.RFC3339Nano)
	r.KeyVersion, r.Prev, r.MACVersion = c.key.Version, c.prev, writeMACVersion
	r.MAC = r.computeMAC(c.key.secret)
	line, err := json.Marshal(r)
	if err != nil {
		c.failLocked()
		return Row{}, ErrAuditFailed
	}
	if _, err := c.opts.Out.Write(append(line, '\n')); err != nil {
		// A partial line may exist: stop rather than continue past a row of unknown presence.
		c.failLocked()
		return Row{}, ErrAuditFailed
	}
	c.seq++
	c.prev = r.MAC
	return r, nil
}

// Failed is closed when the chain stops for good; open sessions must end too, as nothing they do can be recorded.
func (c *Chain) Failed() <-chan struct{} { return c.done }

func (c *Chain) failLocked() {
	if !c.failed {
		c.failed = true
		close(c.done)
	}
}

// identifier admits bounded printable ASCII without spaces or quotes, which
// keeps rows free of free-form text that could carry a secret or forge a line.
func identifier(s string, optional bool) bool {
	if s == "" {
		return optional
	}
	if len(s) > 512 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] <= ' ' || s[i] > '~' || s[i] == '"' || s[i] == '\\' {
			return false
		}
	}
	return true
}

var claimedValue = regexp.MustCompile(`^[A-Za-z0-9._@:-]{1,253}$`)

// ClaimedField is a workload-supplied value fit for a row: itself when it matches [A-Za-z0-9._@:-]{1,253}, else "invalid".
func ClaimedField(s string) string {
	if s != "" && !claimedValue.MatchString(s) {
		return "invalid"
	}
	return s
}

// ClaimedHash is the first 12 hex characters of the SHA-256 of a value ClaimedField rejects, else "".
func ClaimedHash(s string) string {
	if s == "" || claimedValue.MatchString(s) {
		return ""
	}
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])[:12]
}
