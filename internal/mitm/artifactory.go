package mitm

import (
	"encoding/base64"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/trmlabs/trm-gatehouse/internal/auditchain"
	"github.com/trmlabs/trm-gatehouse/internal/brokercore"
	"github.com/trmlabs/trm-gatehouse/internal/httpcatalog"
)

// forwardArtifactory serves a read-only artifactory entry: the worker holds at most the placeholder; the broker adds a JFrog token on GET and HEAD under the entry's prefixes.
// A failed token exchange refuses the request; the Google token is never forwarded.
func (p *Proxy) forwardArtifactory(w http.ResponseWriter, r *http.Request, target string, scope *brokercore.ProxyScope, event auditchain.Event, entry *httpcatalog.Entry, matchErr error) {
	a := p.adapter
	if entry != nil {
		event.Binding = entry.Name
	}
	deny := func(status int, outcome string) { p.adapterDeny(w, event, target, status, outcome) }
	switch {
	case errors.Is(matchErr, httpcatalog.ErrUnlisted):
		deny(http.StatusForbidden, "unlisted")
		return
	case errors.Is(matchErr, httpcatalog.ErrMethod):
		deny(http.StatusMethodNotAllowed, "method")
		return
	case matchErr != nil:
		deny(http.StatusForbidden, "pool")
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		deny(http.StatusMethodNotAllowed, "method")
		return
	}
	if a.ArtifactoryTokens == nil {
		p.adapterDenyAs(w, event, target, http.StatusServiceUnavailable, "token_unavailable", "broker_misconfigured", 0)
		return
	}
	// Package reads send no query; JFrog query modes such as ?properties or ?list would otherwise reach allowed paths.
	if r.URL.RawQuery != "" || r.URL.ForceQuery {
		deny(http.StatusBadRequest, "query")
		return
	}
	if r.URL.IsAbs() || !authorityMatches(r, target) || r.URL.User != nil || r.URL.Fragment != "" || unsafePath(r.URL.Path) || doubleEncoded(r.URL) || encodedSlash(r.URL) || containsPlaceholder(r.URL.RawQuery) ||
		containsPlaceholder(r.URL.RawPath) || r.Header.Get("Upgrade") != "" || r.Header.Get("Content-Encoding") != "" || len(r.Trailer) > 0 || r.ContentLength > 0 || len(r.TransferEncoding) > 0 {
		deny(http.StatusBadRequest, "request_shape")
		return
	}
	if !entry.ArtifactoryAllowsPath(r.URL.Path) {
		// Only repository reads pass; token, login and management routes are refused here.
		deny(http.StatusForbidden, "path_shape")
		return
	}
	if got := r.Header.Values("Authorization"); len(got) > 1 || (len(got) == 1 && !placeholderAuthorization(got[0], entry.Placeholder)) {
		deny(http.StatusBadRequest, "credential_header")
		return
	}
	enf := p.rateLimit.EnforceProxy(r.Context(), proxyLimitActor(scope), entry.Name)
	if !enf.Allowed {
		p.adapterRateDeny(w, event, target, enf.Decision)
		return
	}
	defer enf.Release()
	token, err := a.ArtifactoryTokens.Token(r.Context(), entry)
	if err != nil {
		deny(http.StatusServiceUnavailable, "token_unavailable")
		return
	}
	// RawPath keeps percent-encoded names (npm's @scope%2fname) as sent.
	outURL := &url.URL{Scheme: "https", Host: target, Path: r.URL.Path, RawPath: r.URL.RawPath, RawQuery: r.URL.RawQuery}
	ctx := r.Context()
	if entry.Artifactory.Address != "" {
		ctx = httpcatalog.WithDialAddress(ctx, entry.HostPort(), entry.Artifactory.Address)
	}
	out, err := http.NewRequestWithContext(ctx, r.Method, outURL.String(), nil)
	if err != nil {
		deny(http.StatusBadRequest, "request_shape")
		return
	}
	out.Host = hostHeaderForScheme("https", target)
	for name, values := range r.Header {
		if entry.ArtifactoryForwardsHeader(name) {
			out.Header[http.CanonicalHeaderKey(name)] = append([]string(nil), values...)
		}
	}
	credential := "Bearer " + token.Value()
	out.Header.Set("Authorization", credential)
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
	values := map[string]string{"token": token.Value(), "credential": credential}
	// An ID-token-style JWT's signature cannot be rebuilt from what a service echoes, so screen it alone too.
	if parts := strings.Split(token.Value(), "."); len(parts) == 3 && len(parts[2]) >= 32 {
		values["signature"] = parts[2]
	}
	needles := append(secretRepresentations(values), base64Alignments(token.Value())...)
	// Only a refused token (401) mints again; a 403 is Artifactory's own permission answer.
	rejected := func(resp *http.Response) {
		if resp.StatusCode == http.StatusUnauthorized {
			a.ArtifactoryTokens.InvalidateIf(entry, token)
		}
	}
	p.relayScreened(w, out, needles, entry.MaxResponseBytes, finish, rejected, nil)
}

// base64Alignments returns the base64 text the token yields at each of the three offsets inside a longer encoded string, such as npm's base64 of user:token.
// The characters that depend on the neighbouring bytes are cut, so the rest matches whatever surrounds the token.
func base64Alignments(token string) [][]byte {
	var out [][]byte
	for pad, drop := range []int{0, 2, 3} {
		raw := append(make([]byte, pad), token...)
		enc := base64.RawStdEncoding.EncodeToString(raw)
		urlEnc := base64.RawURLEncoding.EncodeToString(raw)
		full := len(raw) / 3 * 4
		for _, e := range []string{enc, urlEnc} {
			if full > drop+8 {
				out = append(out, []byte(e[drop:full]))
			}
		}
	}
	return out
}

// doubleEncoded is true when the path holds a percent-encoded percent sign or decodes again to something else, which a backend could read differently.
func doubleEncoded(u *url.URL) bool {
	again, err := url.PathUnescape(u.Path)
	return err != nil || again != u.Path || strings.Contains(u.EscapedPath(), "%25")
}

// encodedSlash is true for any %2f except one inside an @scope segment, the only place npm sends one (@scope%2fname).
func encodedSlash(u *url.URL) bool {
	for _, seg := range strings.Split(strings.ToLower(u.EscapedPath()), "/") {
		at := strings.Index(seg, "%2f")
		if at >= 0 && (!strings.HasPrefix(seg, "@") || strings.Contains(seg[:at], "%") || strings.Contains(seg[at+3:], "%2f")) {
			return true
		}
	}
	return false
}

// placeholderAuthorization accepts the placeholder as a Bearer token or as the password of a Basic pair with any user, as pip, Go, Maven and Gradle send it.
func placeholderAuthorization(h, placeholder string) bool {
	if h == "Bearer "+placeholder {
		return true
	}
	enc, ok := strings.CutPrefix(h, "Basic ")
	if !ok {
		return false
	}
	raw, err := base64.StdEncoding.DecodeString(enc)
	if err != nil {
		return false
	}
	_, pass, ok := strings.Cut(string(raw), ":")
	return ok && pass == placeholder
}
