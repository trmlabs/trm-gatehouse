package httpcatalog

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"
)

// ArtifactoryToken is a JFrog access token; it never prints.
type ArtifactoryToken struct {
	value   string
	Expires time.Time
	issued  time.Time
}

func (t ArtifactoryToken) Value() string { return t.value }
func (t ArtifactoryToken) String() string {
	return "artifactory-token(expires " + t.Expires.UTC().Format(time.RFC3339) + ")"
}
func (t ArtifactoryToken) GoString() string           { return t.String() }
func (t ArtifactoryToken) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(t.String())) }

var ErrArtifactoryToken = errors.New("artifactory token unavailable")

const (
	// A JFrog token is reused until a minute is left, and never longer than an hour from its exchange.
	artifactoryMargin   = time.Minute
	artifactoryMaxLife  = time.Hour
	artifactoryMinLife  = 2 * time.Minute
	artifactoryEndpoint = "/access/api/v1/oidc/token"
	// artifactoryExchangeTimeout bounds one shared exchange, Google mint included.
	artifactoryExchangeTimeout = 15 * time.Second
	// A 401 drops a cached token only once it is this old, so a worker cannot force an exchange per request.
	artifactoryMinReexchange = 30 * time.Second
	// A failed exchange is remembered this long, so callers in the window get the same refusal without minting again.
	artifactoryFailureTTL = 10 * time.Second
)

// ArtifactoryTokens exchanges the broker's own Google ID token for a JFrog token per entry; any failure refuses the request, and the Google token is never forwarded.
type ArtifactoryTokens struct {
	Google interface {
		Token(context.Context, *Entry) (GCPToken, error)
	}
	Client *http.Client
	// BaseURL replaces https://host:port, for tests.
	BaseURL string
	Now     func() time.Time
	// Logger records why an exchange failed, never a token; nil uses the default logger.
	Logger *slog.Logger

	mu     sync.Mutex
	cache  map[string]ArtifactoryToken
	failed map[string]time.Time
	flight singleflight.Group
}

func (a *ArtifactoryTokens) now() time.Time {
	if a.Now != nil {
		return a.Now()
	}
	return time.Now()
}

func (a *ArtifactoryTokens) fresh(t ArtifactoryToken) bool {
	return t.Expires.Sub(a.now()) > artifactoryMargin
}

func artifactoryCacheKey(e *Entry) string {
	b := e.Artifactory
	return strings.Join([]string{e.Name, e.Host, strconv.Itoa(e.Port), b.ServiceAccount, b.Audience, b.ProviderName, b.TokenAudience}, "\x00")
}

func (a *ArtifactoryTokens) Token(ctx context.Context, e *Entry) (ArtifactoryToken, error) {
	if e == nil || e.Artifactory == nil || a.Google == nil || a.Client == nil {
		return ArtifactoryToken{}, ErrArtifactoryToken
	}
	key := artifactoryCacheKey(e)
	if t, ok := a.cached(key); ok {
		return t, nil
	}
	if a.recentlyFailed(key) {
		return ArtifactoryToken{}, ErrArtifactoryToken
	}
	// Concurrent callers share one exchange, failure included, so a slow endpoint costs one timeout, not one per waiter.
	// The exchange runs detached from the first caller's cancellation, with its own bound.
	ch := a.flight.DoChan(key, func() (any, error) {
		if t, ok := a.cached(key); ok {
			return t, nil
		}
		if a.recentlyFailed(key) {
			return nil, ErrArtifactoryToken
		}
		xctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), artifactoryExchangeTimeout)
		defer cancel()
		t, err := a.exchange(xctx, e)
		if err != nil {
			a.logger().Warn("artifactory token exchange failed", slog.String("entry", e.Name), slog.String("error", err.Error()))
			a.mu.Lock()
			if a.failed == nil {
				a.failed = map[string]time.Time{}
			}
			a.failed[key] = a.now()
			a.mu.Unlock()
			return nil, ErrArtifactoryToken
		}
		a.mu.Lock()
		if a.cache == nil {
			a.cache = map[string]ArtifactoryToken{}
		}
		a.cache[key] = t
		delete(a.failed, key)
		a.mu.Unlock()
		return t, nil
	})
	select {
	case r := <-ch:
		if r.Err != nil {
			return ArtifactoryToken{}, ErrArtifactoryToken
		}
		return r.Val.(ArtifactoryToken), nil
	case <-ctx.Done():
		return ArtifactoryToken{}, ErrArtifactoryToken
	}
}

func (a *ArtifactoryTokens) recentlyFailed(key string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	at, ok := a.failed[key]
	return ok && a.now().Sub(at) < artifactoryFailureTTL
}

func (a *ArtifactoryTokens) cached(key string) (ArtifactoryToken, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	t, ok := a.cache[key]
	return t, ok && a.fresh(t)
}

func (a *ArtifactoryTokens) logger() *slog.Logger {
	if a.Logger != nil {
		return a.Logger
	}
	return slog.Default()
}

// InvalidateIf drops the cached token only if it is still t and at least artifactoryMinReexchange old, so late or repeated 401s never force an exchange per request.
func (a *ArtifactoryTokens) InvalidateIf(e *Entry, t ArtifactoryToken) {
	if e == nil || e.Artifactory == nil {
		return
	}
	key := artifactoryCacheKey(e)
	a.mu.Lock()
	if cached, ok := a.cache[key]; ok && cached.value == t.value && a.now().Sub(cached.issued) >= artifactoryMinReexchange {
		delete(a.cache, key)
	}
	a.mu.Unlock()
}

// Prune drops cached tokens and failure marks for entries the catalog no longer holds or whose settings changed.
func (a *ArtifactoryTokens) Prune(c Catalog) {
	keep := map[string]bool{}
	for _, e := range c.Entries() {
		if e.Kind == "artifactory" && e.Artifactory != nil {
			keep[artifactoryCacheKey(&e)] = true
		}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	for k := range a.cache {
		if !keep[k] {
			delete(a.cache, k)
		}
	}
	for k := range a.failed {
		if !keep[k] {
			delete(a.failed, k)
		}
	}
}

func (a *ArtifactoryTokens) Invalidate(e *Entry) {
	if e == nil || e.Artifactory == nil {
		return
	}
	a.mu.Lock()
	delete(a.cache, artifactoryCacheKey(e))
	delete(a.failed, artifactoryCacheKey(e))
	a.mu.Unlock()
}

// identityEntry is the Google identity entry whose ID token the exchange presents.
func identityEntry(e *Entry) *Entry {
	b := e.Artifactory
	return &Entry{Name: "artifactory/" + e.Name, GCP: &GCPBinding{ServiceAccount: b.ServiceAccount, Audience: b.Audience, LifetimeSeconds: 900}}
}

func (a *ArtifactoryTokens) exchange(ctx context.Context, e *Entry) (ArtifactoryToken, error) {
	id, err := a.Google.Token(ctx, identityEntry(e))
	if err != nil || id.Value() == "" {
		return ArtifactoryToken{}, errors.New("the broker's Google ID token could not be minted")
	}
	base := a.BaseURL
	if base == "" {
		base = "https://" + net.JoinHostPort(e.Host, strconv.Itoa(e.Port))
		if e.Port == 443 {
			base = "https://" + e.Host
		}
	}
	form := map[string]string{
		"grant_type":         "urn:ietf:params:oauth:grant-type:token-exchange",
		"subject_token_type": "urn:ietf:params:oauth:token-type:id_token",
		"subject_token":      id.Value(),
		"provider_name":      e.Artifactory.ProviderName,
	}
	if e.Artifactory.TokenAudience != "" {
		form["audience"] = e.Artifactory.TokenAudience
	}
	body, _ := json.Marshal(form)
	if e.Artifactory.Address != "" {
		ctx = WithDialAddress(ctx, e.HostPort(), e.Artifactory.Address)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+artifactoryEndpoint, bytes.NewReader(body))
	if err != nil {
		return ArtifactoryToken{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	// A redirect would replay the ID token elsewhere, so any answer but 200 from this endpoint refuses.
	client := *a.Client
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := client.Do(req)
	if err != nil {
		return ArtifactoryToken{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return ArtifactoryToken{}, err
	}
	if resp.StatusCode != http.StatusOK {
		// JFrog's error text is not passed on: it can echo the token's claims.
		return ArtifactoryToken{}, fmt.Errorf("artifactory token endpoint answered %d", resp.StatusCode)
	}
	var out struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int64  `json:"expires_in"`
	}
	if err := json.Unmarshal(data, &out); err != nil || out.AccessToken == "" || out.ExpiresIn <= 0 {
		return ArtifactoryToken{}, errors.New("the exchange answer holds no access token or no expiry")
	}
	life := time.Duration(out.ExpiresIn) * time.Second
	if life > artifactoryMaxLife {
		life = artifactoryMaxLife
	}
	if life < artifactoryMinLife {
		return ArtifactoryToken{}, errors.New("the exchanged token lives under two minutes")
	}
	return ArtifactoryToken{value: out.AccessToken, Expires: a.now().Add(life), issued: a.now()}, nil
}
