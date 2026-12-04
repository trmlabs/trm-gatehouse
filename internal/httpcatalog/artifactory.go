package httpcatalog

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// ArtifactoryBinding reads one JFrog Artifactory host with no stored secret: the broker's Google identity mints an ID token for ServiceAccount and Audience,
// and the JFrog OIDC integration named ProviderName exchanges it for a short-lived token. TokenAudience, when set, is the audience asked of that token.
type ArtifactoryBinding struct {
	ServiceAccount string `json:"serviceAccount"`
	Audience       string `json:"audience"`
	ProviderName   string `json:"providerName"`
	TokenAudience  string `json:"tokenAudience,omitempty"`
	// Address is where to connect, an IP or host with an optional port, for an endpoint with no DNS record.
	// The Host header, TLS server name and certificate check keep using the entry's host.
	Address string `json:"address,omitempty"`
}

var (
	jfrogProvider = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	// Artifactory reads are only ever GET or HEAD; this list is the code-level limit, whatever the entry says.
	artifactoryMethods = []string{"GET", "HEAD"}
	// artifactoryForwardHeaders are what package managers need besides ForwardHeaders.
	artifactoryForwardHeaders = []string{"Accept", "User-Agent", "If-None-Match", "If-Modified-Since", "Npm-Command", "Pip-Cache-Control"}
)

// artifactoryPackageTypes are the repository types an /artifactory/api/<type>/<repo>/ prefix may name.
var artifactoryPackageTypes = []string{"npm", "pypi", "go", "maven", "gradle"}

// artifactoryRepoPrefix is true only for /artifactory/api/<type>/<repo>/... or /artifactory/<repo>/..., never management, xray, ui or plugin routes.
func artifactoryRepoPrefix(p string) bool {
	segs := strings.Split(strings.Trim(p, "/"), "/")
	if len(segs) < 2 || segs[0] != "artifactory" {
		return false
	}
	rest := segs[1:]
	// list, webapp and ui are Artifactory routes that reach every repository, not repository keys.
	if contains([]string{"list", "webapp", "ui"}, rest[0]) {
		return false
	}
	if rest[0] == "api" {
		if len(rest) < 3 || !contains(artifactoryPackageTypes, rest[1]) {
			return false
		}
		rest = rest[2:]
	}
	// A repository and anything below it avoid api, auth (npm's routes answer with the token) and hidden segments.
	for _, seg := range rest {
		if seg == "" || seg == "api" || seg == "auth" || strings.ContainsAny(seg[:1], "-_.") {
			return false
		}
	}
	return true
}

var artifactoryRepoKey = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// artifactoryRouteSegments are Artifactory routes, never repository keys.
var artifactoryRouteSegments = []string{"api", "auth", "list", "webapp", "ui"}

// artifactoryKeyShape is a repository name, not a token: a long run with no separator looks like a secret and is refused.
func artifactoryKeyShape(k string) bool {
	return artifactoryRepoKey.MatchString(k) && !contains(artifactoryRouteSegments, k) && (len(k) < 32 || strings.ContainsAny(k, "._-"))
}

// ArtifactoryHost reports whether host has an artifactory entry.
func (c Catalog) ArtifactoryHost(host string, port int) bool {
	host = strings.ToLower(host)
	for i := range c.entries {
		if e := &c.entries[i]; e.Kind == "artifactory" && e.Host == host && e.Port == port {
			return true
		}
	}
	return false
}

// ArtifactoryRepoPrefix is the /artifactory/api/<type>/<repo>/ or /artifactory/<repo>/ prefix of path for a host with an artifactory entry, else "".
// Only a strict repository key is returned, never the rest of the path.
func (c Catalog) ArtifactoryRepoPrefix(host string, port int, path string) string {
	segs := strings.Split(strings.TrimPrefix(path, "/"), "/")
	if !c.ArtifactoryHost(host, port) || len(segs) < 2 || segs[0] != "artifactory" {
		return ""
	}
	rest, prefix := segs[1:], "/artifactory/"
	if rest[0] == "api" {
		if len(rest) < 3 || !contains(artifactoryPackageTypes, rest[1]) {
			return ""
		}
		prefix += "api/" + rest[1] + "/"
		rest = rest[2:]
	}
	repo := rest[0]
	if !artifactoryKeyShape(repo) {
		return ""
	}
	return prefix + repo + "/"
}

func (e *Entry) normalizeArtifactory() error {
	if e.Git != nil || e.Postgres != nil || e.Memgraph != nil || e.BrowserSession != nil || e.GCP != nil || e.Key != (KeyRef{}) || e.Header != "" || e.Scheme != "" ||
		e.BasicUser || e.BasicPair || e.PairUserHeader != "" || e.HTTP2 {
		return errors.New("artifactory entries take host, pools, placeholder, tier, artifactory, path prefixes and optional forward headers")
	}
	a := e.Artifactory
	if a == nil {
		return errors.New("artifactory entries need artifactory settings")
	}
	if underGoogleDomain(e.Host) {
		return errors.New("an artifactory entry never reaches a Google host")
	}
	if !serviceAccount.MatchString(a.ServiceAccount) || !idTokenAudience.MatchString(a.Audience) || !jfrogProvider.MatchString(a.ProviderName) {
		return errors.New("an artifactory entry needs a service account email, a printable audience without spaces and a provider name")
	}
	// A token for one service must not be handed to another that could replay it there, so the audience is an https URL naming this host.
	if u, err := url.Parse(a.Audience); err != nil || u.Scheme != "https" || !strings.EqualFold(u.Hostname(), e.Host) {
		return errors.New("an artifactory entry's audience is an https URL naming the entry's own host")
	}
	if a.TokenAudience != "" && !idTokenAudience.MatchString(a.TokenAudience) {
		return errors.New("artifactory tokenAudience must be printable without spaces")
	}
	if a.Address != "" {
		addr, err := dialAddress(a.Address, e.Port)
		if err != nil {
			return err
		}
		a.Address = addr
	}
	if len(e.PathPrefixes) == 0 {
		return errors.New("an artifactory entry needs explicit path prefixes")
	}
	for _, p := range e.PathPrefixes {
		if !strings.HasPrefix(p, "/") || !strings.HasSuffix(p, "/") || strings.ContainsAny(p, "?#%*{} \\;") || strings.Contains(p, "//") || strings.Contains(p, "/..") || strings.Contains(p, "/./") || strings.Contains(p, "__") {
			return fmt.Errorf("invalid path prefix %q: it starts and ends with /", p)
		}
	}
	for _, m := range e.Methods {
		if !contains(artifactoryMethods, strings.ToUpper(m)) {
			return fmt.Errorf("artifactory entries are read-only: method %q not allowed", m)
		}
	}
	for _, p := range e.PathPrefixes {
		if !artifactoryRepoPrefix(p) {
			return fmt.Errorf("path prefix %q is not a repository: use /artifactory/api/<npm|pypi|go|maven|gradle>/<repo>/ or /artifactory/<repo>/", p)
		}
	}
	e.Methods = append([]string(nil), artifactoryMethods...)
	if !placeholder.MatchString(e.Placeholder) {
		return errors.New("placeholder must look like __vault_NAME__")
	}
	if len(e.Pools) == 0 {
		return errors.New("at least one pool is required")
	}
	for _, pool := range e.Pools {
		if !idPattern.MatchString(pool) {
			return fmt.Errorf("invalid pool %q", pool)
		}
	}
	for i, h := range e.ForwardHeaders {
		e.ForwardHeaders[i] = http.CanonicalHeaderKey(h)
		if !tokenPattern.MatchString(h) || reservedHeaders[e.ForwardHeaders[i]] {
			return fmt.Errorf("forward header %q not allowed", h)
		}
	}
	if e.MaxRequestBytes != 0 {
		return errors.New("artifactory entries take no request body")
	}
	if e.MaxResponseBytes == 0 {
		e.MaxResponseBytes = 1 << 30
	}
	if e.MaxResponseBytes < 1 || e.MaxResponseBytes > 4<<30 {
		return errors.New("size limits out of range")
	}
	return nil
}

// ArtifactoryMatch finds the artifactory entry for a request. Only GET and HEAD ever match an entry, whatever it lists, and only under its path prefixes.
func (c Catalog) ArtifactoryMatch(host string, port int, method, path, pool string) (*Entry, bool, error) {
	host = strings.ToLower(host)
	var best *Entry
	bestLen, listed := -1, false
	for i := range c.entries {
		e := &c.entries[i]
		if e.Kind != "artifactory" || e.Host != host || e.Port != port {
			continue
		}
		listed = true
		for _, prefix := range e.PathPrefixes {
			if pathWithin(path, prefix) && len(prefix) > bestLen {
				best, bestLen = e, len(prefix)
			}
		}
	}
	switch {
	case !listed:
		return nil, false, nil
	case best == nil:
		return nil, true, ErrUnlisted
	case !contains(artifactoryMethods, method):
		return best, true, ErrMethod
	case !contains(best.Pools, pool):
		return best, true, ErrPool
	}
	return best, true, nil
}

// ArtifactoryForwardsHeader never forwards Range or If-Range, so a worker cannot slice a token-bearing answer into pieces the response screen misses.
func (e *Entry) ArtifactoryForwardsHeader(name string) bool {
	name = http.CanonicalHeaderKey(name)
	if name == "Range" || name == "If-Range" {
		return false
	}
	return contains(artifactoryForwardHeaders, name) || contains(e.ForwardHeaders, name)
}

var dialHost = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$`)

// dialAddress checks an artifactory address and returns it as host:port, with the entry's port when none is given.
func dialAddress(address string, defaultPort int) (string, error) {
	var host, port string
	if h, p, err := net.SplitHostPort(address); err == nil {
		host, port = h, p
	} else if strings.Count(address, ":") == 0 || net.ParseIP(strings.Trim(address, "[]")) != nil {
		host, port = strings.Trim(address, "[]"), strconv.Itoa(defaultPort)
	} else {
		return "", errors.New("artifactory address must be an IP or host with an optional port")
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 || (net.ParseIP(host) == nil && !dialHost.MatchString(host)) {
		return "", errors.New("artifactory address must be an IP or host with an optional port")
	}
	return net.JoinHostPort(host, port), nil
}

// artifactoryArchive is the file types a package manager downloads: python, npm, go, maven and gradle artifacts with their checksums and signatures.
var artifactoryArchive = []string{".whl", ".tar.gz", ".tgz", ".zip", ".egg", ".jar", ".pom", ".module", ".aar", ".war", ".sha1", ".sha256", ".sha512", ".md5", ".asc"}

// ArtifactoryAllowsPath is true only for package read shapes (npm, pypi, go, maven) under the entry prefix the path falls under.
// Token, login, auth, search and management routes match none of them.
func (e *Entry) ArtifactoryAllowsPath(path string) bool {
	best := ""
	for _, p := range e.PathPrefixes {
		if pathWithin(path, p) && len(p) > len(best) {
			best = p
		}
	}
	if best == "" {
		return false
	}
	rel := strings.TrimPrefix(path[len(best):], "/")
	dir := strings.HasSuffix(rel, "/")
	segs := strings.Split(strings.TrimSuffix(rel, "/"), "/")
	if rel == "" || len(segs) > 32 {
		return false
	}
	plain := func(seg string) bool {
		return seg != "" && seg != "auth" && seg != "api" && !strings.ContainsAny(seg[:1], "-_.")
	}
	// Package and module names such as api and auth are legitimate below the head segments.
	deep := func(seg string) bool {
		return seg != "" && !strings.ContainsAny(seg[:1], "-_.")
	}
	// Head segments (the repository key under a broad prefix, and the first segment after it) are where Artifactory's own api and auth routes sit.
	off := sumdbOffset(best)
	segOK := func(i int) bool {
		if i <= off {
			return plain(segs[i])
		}
		return deep(segs[i])
	}
	// Go checksum database routes sit at the repository root; under a broad prefix the first segment is the repository key.
	if !dir && len(segs) > off && sumdbRoute(segs[off:], plain, deep) {
		return true
	}
	scoped := len(segs) > 0 && strings.HasPrefix(segs[0], "@")
	// npm tarball: <pkg>/-/<file>.tgz or @scope/<pkg>/-/<file>.tgz
	if n := len(segs); !dir && n >= 3 && segs[n-2] == "-" && strings.HasSuffix(segs[n-1], ".tgz") && deep(segs[n-1]) {
		name := segs[:n-2]
		if (len(name) == 1 && segOK(0) && !scoped) || (len(name) == 2 && scoped && scopeName(name[0]) && segOK(1)) {
			return true
		}
	}
	// Artifactory scoped tarball: @scope/<pkg>/-/@scope/<pkg>-<version>.tgz; the file starts with <pkg>, which segOK(1) already vets.
	if !dir && len(segs) == 5 && scopeName(segs[0]) && segOK(1) && segs[2] == "-" && segs[3] == segs[0] &&
		strings.HasPrefix(segs[4], segs[1]+"-") && strings.HasSuffix(segs[4], ".tgz") {
		return true
	}
	// Artifactory's redirect for a package a remote repository hosts: download/@scope/<pkg>/<version>/<40 hex sha1>, only under /artifactory/api/npm/.
	if !dir && strings.HasPrefix(best, "/artifactory/api/npm/") && len(segs) == 5 && segs[0] == "download" && scopeName(segs[1]) && segOK(2) &&
		npmDownloadVersion.MatchString(segs[3]) && npmDownloadSum.MatchString(segs[4]) {
		return true
	}
	// npm metadata: <pkg> or @scope/<pkg>, only under /artifactory/api/npm/
	if !dir && strings.HasPrefix(best, "/artifactory/api/npm/") && ((len(segs) == 1 && segOK(0) && !scoped) || (len(segs) == 2 && scoped && scopeName(segs[0]) && segOK(1))) {
		return true
	}
	// npm version metadata, as Corepack and npm view fetch it: <pkg>/<version or dist-tag> or @scope/<pkg>/<version or dist-tag>.
	if !dir && strings.HasPrefix(best, "/artifactory/api/npm/") && npmVersionOrTag(segs[len(segs)-1]) &&
		((len(segs) == 2 && segOK(0) && !scoped) || (len(segs) == 3 && scoped && scopeName(segs[0]) && segOK(1))) {
		return true
	}
	// pypi simple index: simple/ or simple/<project>/
	if segs[0] == "simple" && dir && len(segs) <= 2 {
		return len(segs) == 1 || segOK(1)
	}
	last := segs[len(segs)-1]
	if dir {
		return false
	}
	// Every route below keeps hidden segments out and api and auth out of the head; only @v and a final @latest are exempt.
	for i, seg := range segs {
		exempt := seg == "@v" || (seg == "@latest" && i == len(segs)-1)
		if !segOK(i) && !exempt {
			return false
		}
	}
	// go proxy routes
	if n := len(segs); n >= 2 && segs[n-2] == "@v" {
		return last == "list" || hasAnySuffix(last, ".info", ".mod", ".zip")
	}
	if last == "@latest" && len(segs) >= 2 {
		return true
	}
	// maven metadata, every package archive, and PyPI core metadata for a wheel
	return strings.HasPrefix(last, "maven-metadata.xml") || hasAnySuffix(last, artifactoryArchive...) ||
		(strings.HasSuffix(last, ".whl.metadata") && strings.HasPrefix(best, "/artifactory/api/pypi/"))
}

var (
	npmDownloadVersion = regexp.MustCompile(`^[0-9][0-9A-Za-z.+-]{0,63}$`)
	npmDownloadSum     = regexp.MustCompile(`^[0-9a-f]{40}$`)
	npmSemver          = regexp.MustCompile(`^(0|[1-9][0-9]{0,15})\.(0|[1-9][0-9]{0,15})\.(0|[1-9][0-9]{0,15})(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?(\+[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$`)
	npmDistTag         = regexp.MustCompile(`^[A-Za-z][0-9A-Za-z-]{0,63}$`)
)

// npmVersionOrTag is an exact semver or a dist-tag such as latest; a dist-tag never takes a dot, so file names stay out.
func npmVersionOrTag(seg string) bool {
	return len(seg) <= 64 && (npmSemver.MatchString(seg) || (npmDistTag.MatchString(seg) && !contains(artifactoryRouteSegments, seg)))
}

func sumdbOffset(prefix string) int {
	if artifactoryRepoPrefix(prefix) {
		return 0
	}
	return 1
}

// sumdbTile is the tile path golang.org/x/mod/sumdb/tlog writes: tile/<H>/<L|data>/[x###/]###[.p/<W>].
var sumdbTile = regexp.MustCompile(`^tile/([1-9]|[12][0-9]|30)/(data|0|[1-9][0-9]?)/(x(00[1-9]|0[1-9][0-9]|[1-9][0-9]{2})/(x[0-9]{3}/){0,4})?[0-9]{3}(\.p/[1-9][0-9]{0,2})?$`)

// sumdbRoute is true for the Go checksum database reads: latest, lookup/<module>@<version> and tiles.
// A module path's first element takes plain, so it can't name an api or auth route; later elements take deep.
func sumdbRoute(segs []string, plain, deep func(string) bool) bool {
	switch segs[0] {
	case "latest":
		return len(segs) == 1
	case "lookup":
		n := len(segs)
		if n < 2 {
			return false
		}
		element := func(seg string, first bool) bool {
			if first {
				return plain(seg)
			}
			return deep(seg)
		}
		for i, seg := range segs[1 : n-1] {
			if !element(seg, i == 0) || strings.Trim(seg, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-~!") != "" {
				return false
			}
		}
		mod, ver, ok := strings.Cut(segs[n-1], "@")
		return ok && element(mod, n == 2) && strings.HasPrefix(ver, "v") && strings.Trim(mod+ver, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-~!+") == "" && !strings.Contains(ver, "@")
	case "tile":
		m := sumdbTile.FindStringSubmatch(strings.Join(segs, "/"))
		if m == nil {
			return false
		}
		if m[6] != "" {
			h, _ := strconv.Atoi(m[1])
			w, _ := strconv.Atoi(strings.TrimPrefix(m[6], ".p/"))
			return w < 1<<uint(h)
		}
		return true
	}
	return false
}

func scopeName(seg string) bool {
	return len(seg) > 1 && seg[0] == '@' && !strings.ContainsAny(seg[1:2], "-_.")
}

func hasAnySuffix(s string, suffixes ...string) bool {
	for _, x := range suffixes {
		if strings.HasSuffix(s, x) {
			return true
		}
	}
	return false
}
