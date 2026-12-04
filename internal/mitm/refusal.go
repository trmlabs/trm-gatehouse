package mitm

import (
	"errors"
	"math"
	"net"
	"net/http"
	"strconv"
	"time"

	"github.com/trmlabs/trm-gatehouse/internal/auditchain"
	"github.com/trmlabs/trm-gatehouse/internal/brokercore"
	"github.com/trmlabs/trm-gatehouse/internal/httpcatalog"
)

// RefusalHeader names, on every catalog-adapter refusal, a fixed code from the refusals table that an agent can branch on; never request data.
// The audit outcome can be more or less specific than the code. The broker strips this header from upstream, so its presence means refused here.
const RefusalHeader = brokercore.RefusalHeader

// RefusalRefHeader names the audit row a refusal is recorded in: its session, also on any denied_repeats row that counts this refusal.
const RefusalRefHeader = brokercore.RefusalRefHeader

// refusalKind is how one refusal code answers: a passing refusal sets retryAfter and answers 503 (429 for the requester's own rate); a lasting one keeps its 4xx, or 503 without Retry-After when only an operator can clear it.
type refusalKind struct {
	status     int    // the status this code always answers with; 0 keeps the caller's
	retryAfter int    // seconds; set only when retrying the same request can succeed
	closeConn  bool   // the retry can succeed only on a new connection
	next       string // one line telling the agent what to do
}

const (
	nextRetry      = "this is temporary; wait for Retry-After, then send the same request again; if the third retry is refused the same way, stop and report it."
	nextNotAllowed = "the catalog does not allow this request; do not retry it, report it or ask for a catalog change."
	nextFixRequest = "the broker does not forward a request of this form; change the request, do not resend it as is."
	nextSession    = "the runner session was refused; start a new session and do not reuse this one."
	nextReport     = "this needs an operator; report it and do not retry."
	noPersonLead   = "this destination needs a person behind the run, and this run names none; "
)

var refusals = map[string]refusalKind{
	// Passing: the same request can succeed once the condition clears; session_missing closes the connection so the retry opens a new one.
	"audit_unavailable":        {status: http.StatusServiceUnavailable, retryAfter: 5, next: "the audit trail is not recording; " + nextRetry},
	"broker_unavailable":       {status: http.StatusServiceUnavailable, retryAfter: 1, next: "this broker cannot take the request now; " + nextRetry},
	"key_unavailable":          {status: http.StatusServiceUnavailable, retryAfter: 5, next: "the destination key could not be read; " + nextRetry},
	"token_unavailable":        {status: http.StatusServiceUnavailable, retryAfter: 5, next: "a token for the destination could not be minted; " + nextRetry},
	"cursor_exchange_failed":   {status: http.StatusServiceUnavailable, retryAfter: 5, next: "the broker could not exchange its Cursor key for an access token; " + nextRetry},
	"client_cert_unavailable":  {status: http.StatusServiceUnavailable, retryAfter: 5, next: "the client certificate for the destination could not be read; " + nextRetry},
	"target_lookup":            {status: http.StatusServiceUnavailable, retryAfter: 5, next: "GitHub could not be asked what this GraphQL request's pull request or label is; " + nextRetry},
	"seed_unavailable":         {status: http.StatusServiceUnavailable, retryAfter: 5, next: "the browser session could not be prepared; " + nextRetry},
	"session_missing":          {status: http.StatusServiceUnavailable, retryAfter: 5, closeConn: true, next: "no runner session reached the broker with this connection; " + nextRetry},
	"session_bind_unavailable": {status: http.StatusServiceUnavailable, retryAfter: 5, next: "the broker could not record this runner session just now; " + nextRetry},
	"entitlement_unavailable":  {status: http.StatusServiceUnavailable, retryAfter: 5, next: "the directory could not confirm your access; " + nextRetry},
	"entitlement_rate_limited": {status: http.StatusTooManyRequests, retryAfter: 60, next: "too many access checks for this person in the last minute; " + nextRetry},
	"busy":                     {status: http.StatusTooManyRequests, retryAfter: 5, next: "the broker is at its connection limit, or this address has too many failed sign-ins; " + nextRetry},
	"subagent_unavailable":     {status: http.StatusServiceUnavailable, retryAfter: 5, next: "the broker could not read or write subagent registrations; " + nextRetry},
	"socket_open_failed":       {status: http.StatusServiceUnavailable, retryAfter: 5, next: "Slack did not open a Socket Mode connection for the broker; " + nextRetry},
	"socket_rate_limited":      {status: http.StatusServiceUnavailable, retryAfter: 60, next: "Slack is rate limiting Socket Mode connections for this app; " + nextRetry},
	"socket_limit":             {status: http.StatusTooManyRequests, retryAfter: 60, next: "this app already has as many Socket Mode connections open through this broker as Slack allows; " + nextRetry},
	"graphql_budget":           {status: http.StatusServiceUnavailable, retryAfter: 60, next: "the GitHub App's shared GraphQL budget is nearly spent and Retry-After says when it resets; " + nextRetry},
	// The limiter's own wait replaces this second when it gives one; when it
	// gives none, the second still keeps an agent from retrying at once.
	"rate_limited": {status: http.StatusTooManyRequests, retryAfter: 1, next: "this workload is over its request rate for the destination; " + nextRetry},

	// Lasting: the same request will be refused again.
	"broker_misconfigured":   {status: http.StatusServiceUnavailable, next: "the broker is not set up to serve this destination; " + nextReport},
	"socket_key_rejected":    {status: http.StatusServiceUnavailable, next: "Slack refused the app-level token stored for Socket Mode as invalid, revoked or not an app token; " + nextReport},
	"key_deleted":            {status: http.StatusServiceUnavailable, next: "the destination key was deleted, emptied or revoked in Vault; " + nextReport},
	"key_not_header_safe":    {status: http.StatusServiceUnavailable, next: "the stored destination key cannot be sent in a header; " + nextReport},
	"key_not_basic_pair":     {status: http.StatusServiceUnavailable, next: "the stored destination key is not the user:password pair this destination sends; " + nextReport},
	"client_cert_deleted":    {status: http.StatusServiceUnavailable, next: "the destination's client certificate or its key was deleted or emptied in Vault; " + nextReport},
	"client_cert_invalid":    {status: http.StatusServiceUnavailable, next: "the stored client certificate is not an end-entity certificate with its matching key; " + nextReport},
	"client_cert_expired":    {status: http.StatusServiceUnavailable, next: "the destination's client certificate has expired or is not yet valid; " + nextReport},
	"client_cert_rejected":   {status: http.StatusServiceUnavailable, next: "the destination refused the broker's client certificate; " + nextReport},
	"seed_deadline":          {status: http.StatusServiceUnavailable, next: "this worker ends too soon for a browser session; start a new run."},
	"authentication":         {next: "the broker could not identify this workload; check the proxy credentials, then report it."},
	"identity":               {next: "the broker refused this workload's identity; " + nextReport},
	"plain_http":             {next: "send the request over HTTPS through the proxy."},
	"unlisted":               {next: "no catalog entry for this pool lists this host and path; " + nextNotAllowed},
	"expired":                {next: "the catalog entry for this destination has passed its expiry time; " + nextNotAllowed},
	"path_shape":             {next: "this destination serves package reads only; this path is a login, token, search or management route. " + nextNotAllowed},
	"method":                 {next: "the catalog does not list this method for this destination; " + nextNotAllowed},
	"request_shape":          {next: nextFixRequest},
	"query":                  {next: "this destination serves package reads only and takes no query string; send the request without one."},
	"request_too_large":      {next: "the request body is over this destination's limit; send a smaller one."},
	"placeholder_misplaced":  {next: "a placeholder may appear only in the destination's credential header; remove it from the URL, body and other headers."},
	"credential_header":      {next: "send the destination's credential header once, with the placeholder only, or leave it out."},
	"request_field":          {next: "a limited request field is missing, repeated or not one the catalog lists; " + nextNotAllowed},
	"request_header":         {next: "a limited request header is missing, repeated or not one the catalog lists; " + nextNotAllowed},
	"mcp_tool":               {next: "the broker forwards only some of this MCP server's methods and tools, and not this one; " + nextNotAllowed},
	"mcp_argument":           {next: "the tool does not take this argument or value, such as backend_id, a nested object, gcQL's _from or a subquery; " + nextNotAllowed},
	"mcp_shape":              {next: "the broker forwards one JSON-RPC message per request, on the server's own path, with no repeated or unknown key; " + nextFixRequest},
	"push_shape":             {next: nextFixRequest},
	"read_only":              {next: "this repository is read-only for this pool; " + nextNotAllowed},
	"read_only_path":         {next: "this path is read-only for this pool; " + nextNotAllowed},
	"denied_path":            {next: nextNotAllowed},
	"ref_outside_binding":    {next: "this push names a branch outside the ones this run may write; push to a branch under the run's own prefix, which git's report of the refused push names, or ask for a catalog change."},
	"no_branch_prefix":       {next: "this pool gives each person or Automation branches of their own, and this run names neither, so it may clone and fetch only; " + nextNotAllowed},
	"head":                   {next: "this pull request's branch is outside the ones this run may write; open it from a branch this run pushed under its own prefix, or ask for a catalog change."},
	"comment_target":         {next: "GitHub did not confirm, or could not be asked, that this comment is one this pool's app wrote on a pull request this run may change; report it."},
	"pull_request_target":    {next: "GitHub did not confirm, or could not be asked, that this pull request is one this run may change; report it."},
	"run_target":             {next: "GitHub did not confirm, or could not be asked, that this workflow run is one this run may rerun; report it."},
	"graphql_shape":          {next: "the broker could not read this GraphQL request as one JSON query with its variables; " + nextFixRequest},
	"graphql_unmapped":       {next: "the broker maps no operation to a field, mutation or directive in this GraphQL request, so no catalog change allows it; do not retry it, report it."},
	"graphql_limit":          {next: "this GraphQL request is over the broker's limits on size, depth, aliases, fields, page size or cost; send a smaller one."},
	"graphql_introspection":  {next: "the broker answers gh's own schema checks and forwards no other introspection; " + nextFixRequest},
	"graphql_repository":     {next: "a GraphQL request must reach exactly one repository, named by repository(owner, name), a repo: search qualifier or a node ID; send one per repository."},
	"pool_ceiling":           {next: "this destination's tier is above what this pool may reach; " + nextNotAllowed},
	"pool_external":          {next: "this pool may reach no catalog entry; " + nextNotAllowed},
	"no_identity":            {next: "this destination needs a pool that names who runs it; " + nextNotAllowed},
	"no_person":              {next: noPersonLead + "run it as yourself."},
	"not_entitled":           {next: "your account lacks a group this destination requires; ask for access, do not retry."},
	"not_in_directory":       {next: "the directory has no account for this person; " + nextReport},
	"account_disabled":       {next: "the requester's account is disabled; " + nextReport},
	"workload_not_entitled":  {next: "this pool's workload is not entitled to this destination; " + nextNotAllowed},
	"entitlement_config":     {next: "this destination's access check is not configured; " + nextReport},
	"session_token":          {next: nextSession},
	"session_pool":           {next: nextSession},
	"session_run":            {next: nextSession},
	"session_pod_mismatch":   {next: nextSession},
	"session_pod_owner":      {next: "this Pod already serves another person's run; start a new run on its own Pod."},
	"session_unexpected":     {next: "a runner session arrived on a pool that takes none; " + nextReport},
	"session_unbindable":     {next: "the runner session could not be pinned to this Pod; " + nextReport},
	"session_unverifiable":   {next: "the broker cannot verify runner sessions for this pool; " + nextReport},
	"requester_unexpected":   {next: nextReport},
	"requester_missing":      {next: nextReport},
	"requester_unverifiable": {next: nextReport},
	"refused":                {next: "the broker refused this request; " + nextReport},

	// Lasting, on an Automation's run.
	"not_automation":            {next: "this pool serves only runs a listed Cursor Automation or service account started; " + nextNotAllowed},
	"automation_unlisted":       {next: "the catalog lists no Automation with this run's id; " + nextNotAllowed},
	"automation_on_person_pool": {next: "a run a Cursor Automation started is not served on a pool for people's own runs; " + nextNotAllowed},
	"automation_not_granted":    {next: "the catalog does not list this destination for this run's Automation; " + nextNotAllowed},
	"credential_owner":          {next: "this route requires its Automation-owned credential; " + nextNotAllowed},
	"automation_github_scope":   {next: "the catalog limits this Automation to other GitHub repositories or operations; " + nextNotAllowed},
	"automation_read_only":      {next: "the catalog gives this run's Automation fetch and reads only on this GitHub destination, not pushes or pull request changes; " + nextNotAllowed},
	"claude_owner_unlisted":     {next: "the catalog names no Automation for the person who owns this Claude session on this pool; " + nextNotAllowed},

	// Lasting, on a subagent's run or its registration (authorize.RegisterSubagent).
	"subagents_not_granted": {next: "the catalog does not let this Automation's runs register subagents; " + nextNotAllowed},
	"subagent_nested":       {next: "a subagent cannot register subagents of its own; register each one from the Automation's own run."},
	"subagent_taken":        {next: "another run already registered this subagent's run; do not retry it, report it."},
	"subagent_limit":        {next: "this run has registered as many subagents as its Automation's catalog block allows; " + nextNotAllowed},
	"subagent_mismatch":     {next: "this run was registered by a run with another owner, team, pool or Automation, so it does not act for that Automation; " + nextNotAllowed},
	"subagent_parent_gone":  {next: "the Automation's run that registered this subagent has ended, so the subagent no longer acts for it; stop, and start the work again from a live run."},
}

// refusalCode is the code an agent sees for an audit outcome: the outcome itself, except "pool" shows as "unlisted" and an unmapped outcome as "refused".
func refusalCode(outcome string) string {
	if outcome == "pool" {
		return "unlisted"
	}
	if _, ok := refusals[outcome]; !ok {
		return "refused"
	}
	return outcome
}

// identityRefusalCode is the code for a refusal made before the request reached the catalog; its status says which check refused it.
func identityRefusalCode(status int) string {
	switch status {
	case http.StatusBadRequest:
		return "request_shape"
	case http.StatusProxyAuthRequired:
		return "authentication"
	case http.StatusTooManyRequests:
		return "busy"
	case http.StatusServiceUnavailable:
		return "broker_unavailable"
	}
	return "identity"
}

// refusalFor resolves a code and the caller's status into the code, status and kind to answer with; a code with no entry answers as "refused".
func refusalFor(code string, status int) (string, int, refusalKind) {
	kind, ok := refusals[code]
	if !ok {
		code, kind = "refused", refusals["refused"]
	}
	if kind.status != 0 {
		status = kind.status
	}
	return code, status, kind
}

// remedied swaps a no_person refusal's generic next step for the platform's own (authorize.Requester.Remedy); "" keeps it.
func (k refusalKind) remedied(remedy string) refusalKind {
	if remedy != "" {
		k.next = noPersonLead + remedy
	}
	return k
}

func (k refusalKind) after(wait time.Duration) refusalKind {
	if wait > 0 {
		k.retryAfter = int(math.Ceil(wait.Seconds()))
	}
	return k
}

// writeRefusal answers a refused request with the code in RefusalHeader, Retry-After for a passing refusal, and a one-line body; a refusal only a new connection can clear also closes this one.
// A recorded refusal also names its request's shape in the body and its row in RefusalRefHeader.
func writeRefusal(w http.ResponseWriter, status int, code string, kind refusalKind, request, ref string) {
	w.Header().Set(RefusalHeader, code)
	body := code + ": " + kind.next
	if request != "" {
		body += " Refused: " + request + "."
	}
	if ref != "" {
		w.Header().Set(RefusalRefHeader, ref)
		body += " Reference: " + ref + "."
	}
	if kind.retryAfter > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(kind.retryAfter))
	}
	if kind.closeConn {
		w.Header().Set("Connection", "close")
	}
	http.Error(w, body, status)
}

// refusedRequest is the method, host and shape of path a refusal body names; none for a refusal that read no method.
func (p *Proxy) refusedRequest(e auditchain.Event, path string) string {
	if e.Method == "" {
		return ""
	}
	out := e.Method
	if e.Target != "" {
		out += " " + e.Target
	}
	if path := shapePath(path, p.listedSegments(e.Target)); path != "" {
		out += " " + path
	}
	return out
}

// refuseWith answers a refusal with no row of its own, recorded by the response row; a code with a fixed status uses it, otherwise status.
func refuseWith(w http.ResponseWriter, status int, code string) {
	code, status, kind := refusalFor(code, status)
	writeRefusal(w, status, code, kind, "", "")
}

func refuse(w http.ResponseWriter, code string) {
	refuseWith(w, http.StatusServiceUnavailable, code)
}

// listedSegments is the literal catalog path segments for a refused target, or none without a catalog.
func (p *Proxy) listedSegments(target string) map[string]bool {
	host, portText, err := net.SplitHostPort(target)
	port, perr := strconv.Atoi(portText)
	if err != nil || perr != nil || !p.adapter.valid() {
		return nil
	}
	return p.adapter.Catalog.Current().PathSegments(host, port)
}

// keyOutcome names a key read failure (deleted, emptied, revoked, or one a header cannot carry) apart from one that could not be read, so the agent does not wait on a refusal only an operator can clear.
func keyOutcome(err error) string {
	switch {
	case errors.Is(err, httpcatalog.ErrKeyNotHeaderSafe):
		return "key_not_header_safe"
	case errors.Is(err, httpcatalog.ErrKeyDeleted):
		return "key_deleted"
	}
	return "key_unavailable"
}

// mcpOutcome names an MCP message the broker does not forward apart from a request it cannot read as one message.
func mcpOutcome(err error) string {
	switch {
	case errors.Is(err, httpcatalog.ErrMCPTool):
		return "mcp_tool"
	case errors.Is(err, httpcatalog.ErrMCPArgument):
		return "mcp_argument"
	}
	return "mcp_shape"
}

// seedOutcome names a browser seed failure for a worker whose deadline is too close, which only gets closer.
func seedOutcome(err error) string {
	if errors.Is(err, errSeedDeadline) {
		return "seed_deadline"
	}
	return "seed_unavailable"
}
