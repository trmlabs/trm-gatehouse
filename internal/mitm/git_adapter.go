package mitm

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/trmlabs/trm-gatehouse/internal/auditchain"
	"github.com/trmlabs/trm-gatehouse/internal/brokercore"
	"github.com/trmlabs/trm-gatehouse/internal/githubapp"
	"github.com/trmlabs/trm-gatehouse/internal/httpcatalog"
)

// forwardGit serves git smart-HTTP for a catalog git entry: the worker sends no credential; the broker adds a token for this repository.
// Every ref a push names is checked against the pool's prefixes, so a force push or branch delete is held to the same limits.
func (p *Proxy) forwardGit(w http.ResponseWriter, r *http.Request, target string, scope *brokercore.ProxyScope, event auditchain.Event, git httpcatalog.GitRequest, matchErr error) {
	a := p.adapter
	if git.Entry != nil {
		event.Binding = git.Entry.Name + "/" + git.Repo.Repo
		if git.Repo.Public {
			event.Route = "public" // no token minted
		}
	}
	deny := func(status int, outcome string) { p.adapterDeny(w, event, target, status, outcome) }
	switch {
	case errors.Is(matchErr, httpcatalog.ErrUnlisted):
		deny(http.StatusForbidden, "unlisted")
		return
	case errors.Is(matchErr, httpcatalog.ErrMethod):
		deny(http.StatusMethodNotAllowed, "method")
		return
	case errors.Is(matchErr, httpcatalog.ErrReadOnly):
		deny(http.StatusForbidden, "read_only")
		return
	case errors.Is(matchErr, httpcatalog.ErrAutomationReadOnly):
		deny(http.StatusForbidden, "automation_read_only")
		return
	case errors.Is(matchErr, httpcatalog.ErrAutomationGitHubScope):
		deny(http.StatusForbidden, "automation_github_scope")
		return
	case matchErr != nil:
		deny(http.StatusForbidden, "pool")
		return
	case git.Write && git.Limited && len(git.RefPrefixes) == 0:
		// Every prefix was a {requester} one and this request names no requester branch segment (no session): clone and fetch only.
		deny(http.StatusForbidden, "no_branch_prefix")
		return
	}
	entry := git.Entry
	public := git.Repo.Public
	if !public && a.GitTokens == nil {
		// Waiting does not help: only an operator can give the broker a minter.
		p.adapterDenyAs(w, event, target, http.StatusServiceUnavailable, "token_unavailable", "broker_misconfigured", 0)
		return
	}
	expected := hostHeaderForScheme("https", target)
	if r.URL.IsAbs() || (r.Host != target && r.Host != expected) || r.URL.User != nil || r.URL.Fragment != "" || r.URL.RawPath != "" ||
		unsafePath(r.URL.Path) || r.Header.Get("Upgrade") != "" || strings.Contains(strings.ToLower(r.Header.Get("Connection")), "upgrade") || len(r.Trailer) > 0 ||
		(r.Method == http.MethodGet && r.ContentLength > 0) {
		deny(http.StatusBadRequest, "request_shape")
		return
	}
	// The worker holds no credential, so it may send none, public repository or not.
	if r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
		deny(http.StatusBadRequest, "credential_header")
		return
	}
	// git compresses large fetch negotiations; nothing else may be encoded.
	encoding := r.Header.Get("Content-Encoding")
	if encoding != "" && (encoding != "gzip" || git.Write || r.Method != http.MethodPost) {
		deny(http.StatusBadRequest, "request_shape")
		return
	}
	body := &limitedBody{reader: r.Body, remaining: entry.MaxRequestBytes}
	var outBody io.Reader = body
	if git.Write && r.Method == http.MethodPost {
		// Every push names its refs in the audit row; a limited one may change only refs under its prefixes.
		consumed, refs, capabilities, err := readReceivePackCommands(body, entry.Git.MaxPushCommandBytes)
		if err != nil {
			deny(http.StatusBadRequest, "push_shape")
			return
		}
		event.Branch = refsField(refs)
		if git.Limited {
			for _, ref := range refs {
				if !hasAnyPrefix(ref, git.RefPrefixes) {
					event.Branch = auditchain.BranchField(ref)
					p.refusePush(w, event, target, body, capabilities, refs, git.RefPrefixes, git.OwnRefPrefixes, runnerHarness(scope))
					return
				}
			}
		}
		outBody = io.MultiReader(bytes.NewReader(consumed), body)
	}
	enf := p.rateLimit.EnforceProxy(r.Context(), proxyLimitActor(scope), entry.Name)
	if !enf.Allowed {
		p.adapterRateDeny(w, event, target, enf.Decision)
		return
	}
	defer enf.Release()
	app := githubapp.App{AppID: entry.Git.AppID, InstallationID: entry.Git.InstallationID}
	permissions := githubapp.ContentsRead
	if git.Write {
		permissions = githubapp.ContentsWrite
	}
	var credential, payload, tokenValue string
	if !public {
		token, err := a.GitTokens.Token(r.Context(), app, git.Repo.Repo, permissions)
		if err != nil {
			deny(http.StatusServiceUnavailable, "token_unavailable")
			return
		}
		tokenValue = token.Value()
	}
	outURL := &url.URL{Scheme: "https", Host: target, Path: r.URL.Path, RawQuery: r.URL.RawQuery}
	if r.Method == http.MethodGet {
		outBody = http.NoBody
	}
	out, err := http.NewRequestWithContext(r.Context(), r.Method, outURL.String(), outBody)
	if err != nil {
		deny(http.StatusBadRequest, "request_shape")
		return
	}
	if r.Method == http.MethodPost {
		out.ContentLength = r.ContentLength // -1 streams chunked, as git does for large pushes
	}
	out.Host = expected
	for _, name := range []string{"Accept", "Content-Type", "User-Agent", "Git-Protocol", "Content-Encoding"} {
		if v := r.Header.Values(name); len(v) > 0 {
			out.Header[name] = append([]string(nil), v...)
		}
	}
	if !public {
		payload = "x-access-token:" + tokenValue
		credential = "Basic " + base64.StdEncoding.EncodeToString([]byte(payload))
		out.Header.Set("Authorization", credential)
	}
	out.Header.Set("Accept-Encoding", "identity")

	admitted := event
	admitted.Event, admitted.Outcome = auditchain.EventHTTPRequest, "admitted"
	if err := a.Audit.Record(admitted); err != nil {
		refuse(w, "audit_unavailable")
		return
	}
	admittedAt := time.Now()
	finish := func(status int, outcome string) {
		outcome, cause := splitOutcome(outcome)
		done := event
		done.Event, done.Outcome, done.Cause, done.Status = auditchain.EventHTTPResponse, outcome, cause, status
		done.Duration = time.Since(admittedAt).Milliseconds()
		_ = a.Audit.Record(done)
	}
	var needles [][]byte
	rejected := func(*http.Response) {}
	if !public {
		needles = secretRepresentations(map[string]string{"token": tokenValue, "basic": payload, "credential": credential})
		rejected = func(*http.Response) { a.GitTokens.Invalidate(app, git.Repo.Repo, permissions) }
	}
	p.relayScreened(w, out, needles, entry.MaxResponseBytes, finish, rejected, body.exceeded.Load)
}

type limitedBody struct {
	reader    io.Reader
	remaining int64
	exceeded  atomic.Bool
}

var errBodyTooLarge = errors.New("request body exceeds its limit")

func (b *limitedBody) Read(p []byte) (int, error) {
	if b.remaining <= 0 {
		var probe [1]byte
		if n, _ := b.reader.Read(probe[:]); n > 0 {
			b.exceeded.Store(true)
			return 0, errBodyTooLarge
		}
		return 0, io.EOF
	}
	if int64(len(p)) > b.remaining {
		p = p[:b.remaining]
	}
	n, err := b.reader.Read(p)
	b.remaining -= int64(n)
	return n, err
}

// readReceivePackCommands reads a push's command list (up to limit bytes) and returns the bytes, the
// refs it would change and the capabilities; push certificates are refused.
func readReceivePackCommands(r io.Reader, limit int64) ([]byte, []string, []string, error) {
	var consumed []byte
	var refs, capabilities []string
	for int64(len(consumed)) < limit {
		head := make([]byte, 4)
		if _, err := io.ReadFull(r, head); err != nil {
			return nil, nil, nil, err
		}
		consumed = append(consumed, head...)
		n, err := strconv.ParseUint(string(head), 16, 16)
		if err != nil {
			return nil, nil, nil, err
		}
		if n == 0 {
			if len(refs) == 0 {
				return nil, nil, nil, errors.New("push without commands")
			}
			return consumed, refs, capabilities, nil
		}
		if n < 5 {
			return nil, nil, nil, errors.New("invalid pkt-line")
		}
		payload := make([]byte, n-4)
		if _, err := io.ReadFull(r, payload); err != nil {
			return nil, nil, nil, err
		}
		consumed = append(consumed, payload...)
		line, asked, hasCapabilities := strings.Cut(strings.TrimSuffix(string(payload), "\n"), "\x00")
		switch {
		case strings.HasPrefix(line, "shallow "):
			continue
		case strings.HasPrefix(line, "push-cert"):
			return nil, nil, nil, errors.New("push certificates are not supported")
		}
		fields := strings.Fields(line)
		if len(fields) != 3 || !objectID(fields[0]) || !objectID(fields[1]) || !strings.HasPrefix(fields[2], "refs/") {
			return nil, nil, nil, errors.New("invalid push command")
		}
		if hasCapabilities && len(refs) == 0 {
			capabilities = strings.Fields(asked)
		}
		refs = append(refs, fields[2])
	}
	return nil, nil, nil, errors.New("push command list too long")
}

func objectID(s string) bool {
	if len(s) != 40 && len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// hasAnyPrefix reports whether ref is under one of prefixes; a {requester} prefix not narrowed by ForRequester matches nothing.
func hasAnyPrefix(ref string, prefixes []string) bool {
	for _, prefix := range prefixes {
		if !httpcatalog.IsRequesterTemplate(prefix) && strings.HasPrefix(ref, prefix) {
			return true
		}
	}
	return false
}

// refsField is a push's refs for the audit branch field: as many whole refs as fit, the rest counted as "+N"; a first ref too long reads "invalid".
func refsField(refs []string) string {
	var field string
	for i, ref := range refs {
		next, rest := ref, ""
		if i > 0 {
			next = field + "," + ref
		}
		if i+1 < len(refs) {
			rest = ",+" + strconv.Itoa(len(refs)-i-1)
		}
		if auditchain.BranchField(ref) != ref || len(next)+len(rest) > maxBranchField {
			if i == 0 {
				return "invalid" + rest
			}
			return field + ",+" + strconv.Itoa(len(refs)-i)
		}
		field = next
	}
	return field
}

// maxBranchField is auditchain's limit on a branch field.
const maxBranchField = 255

// refusePush refuses a push changing a ref outside the run's branches, with git's own report; GitHub never sees it.
// The rest of the push is read and dropped first, so git reads the report and not a broken connection.
func (p *Proxy) refusePush(w http.ResponseWriter, event auditchain.Event, target string, body *limitedBody, capabilities, refs, prefixes []string, own int, harness string) {
	reporting := containsString(capabilities, "report-status") || containsString(capabilities, "report-status-v2")
	if _, err := io.Copy(io.Discard, body); err != nil || !reporting {
		p.adapterDeny(w, event, target, http.StatusForbidden, "ref_outside_binding")
		return
	}
	event.Event, event.Outcome, event.Status = auditchain.EventDenied, "ref_outside_binding", http.StatusOK
	event.Target = auditchain.TargetField(target)
	if p.adapter.Audit.Record(event) != nil {
		refuse(w, "audit_unavailable")
		return
	}
	w.Header().Set(RefusalHeader, "ref_outside_binding")
	w.Header().Set("Content-Type", "application/x-git-receive-pack-result")
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(receivePackRefusal(capabilities, refs, prefixes, own, harness))
}

// runnerHarness is "claude" for a Pod carrying the Claude account annotation, "cursor" for one carrying a Cursor run, else "".
func runnerHarness(scope *brokercore.ProxyScope) string {
	switch {
	case scope == nil:
		return ""
	case scope.ClaimedAccount != "":
		return "claude"
	case scope.ClaimedRun != "":
		return "cursor"
	}
	return ""
}

// receivePackRefusal is a receive-pack report rejecting every ref of a push, naming the allowed branches for refs outside prefixes.
// The requester's own branches lead, then the rest; within each group the runner's harness branches come first.
func receivePackRefusal(capabilities, refs, prefixes []string, own int, harness string) []byte {
	var branches []string
	for _, prefix := range prefixes {
		if branch, ok := strings.CutPrefix(prefix, "refs/heads/"); ok && branch != "" {
			branches = append(branches, branch)
		}
	}
	own = min(own, len(branches))
	lead := func(group []string) []string {
		var first, rest []string
		for _, branch := range group {
			if harness != "" && strings.HasPrefix(branch, harness+"/") {
				first = append(first, branch)
			} else {
				rest = append(rest, branch)
			}
		}
		return slices.Concat(first, rest)
	}
	branches = slices.Concat(lead(branches[:own]), lead(branches[own:]))
	reason := "outside the branches this run may push to"
	switch {
	case len(branches) > 3:
		reason += "; push to a branch under " + strings.Join(branches[:3], ", ") + " or another of yours"
	case len(branches) > 0:
		reason += "; push to a branch under " + strings.Join(branches, " or ")
	}
	report := pktLine("unpack ok\n")
	for _, ref := range refs {
		if hasAnyPrefix(ref, prefixes) {
			report += pktLine("ng " + ref + " not pushed: another ref in this push is outside the branches this run may push to\n")
			continue
		}
		report += pktLine("ng " + ref + " " + reason + "\n")
	}
	report += "0000"
	band := 0
	switch {
	case containsString(capabilities, "side-band-64k"):
		band = 65520 - 5
	case containsString(capabilities, "side-band"):
		band = 1000 - 5
	}
	if band == 0 {
		return []byte(report)
	}
	message := "Gatehouse refused this push: it changes a ref outside the branches this run may push to.\n"
	if len(branches) > 0 {
		example := branches[0]
		message += "Push to a branch under " + example + ", for example: git switch -c " + example + "<topic> && git push -u origin HEAD\n"
	}
	var out strings.Builder
	for _, part := range []struct {
		channel byte
		data    string
	}{{2, message}, {1, report}} {
		for data := part.data; data != ""; {
			n := min(len(data), band)
			out.WriteString(pktLine(string(part.channel) + data[:n]))
			data = data[n:]
		}
	}
	out.WriteString("0000")
	return []byte(out.String())
}

func pktLine(payload string) string { return fmt.Sprintf("%04x%s", len(payload)+4, payload) }
