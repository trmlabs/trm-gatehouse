package httpcatalog

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// CursorExchangePath is where Cursor's SDK trades its key for an access token; the broker answers it and does the real exchange itself.
const CursorExchangePath = "/auth/exchange_user_api_key"

// cursorDefaultLife is how long an access token without a readable expiry is kept.
const cursorDefaultLife = 10 * time.Minute

var ErrCursorExchange = errors.New("cursor key exchange failed")

func (e *Entry) normalizeCursorKeyExchange() error {
	if e.Header != "Authorization" || !strings.EqualFold(e.Scheme, "Bearer") || e.BasicUser || e.BasicPair || e.BasicPairs != nil ||
		e.PairUserHeader != "" || e.ClientCredentials != nil || e.ClientCertificate != nil {
		return errors.New("cursorKeyExchange needs header Authorization and scheme Bearer, a key, and no Basic settings, clientCredentials or client certificate")
	}
	e.Scheme = "Bearer"
	if !contains(e.Methods, http.MethodPost) || !e.coversPath(CursorExchangePath) {
		return errors.New("cursorKeyExchange needs method POST and a path prefix covering " + CursorExchangePath)
	}
	return nil
}

func (e *Entry) coversPath(path string) bool {
	for _, prefix := range e.PathPrefixes {
		if pathWithin(path, prefix) {
			return true
		}
	}
	return false
}

func cursorExchangeURL(e *Entry) string {
	host := e.Host
	if e.Port != 0 && e.Port != 443 {
		host = net.JoinHostPort(e.Host, strconv.Itoa(e.Port))
	}
	return "https://" + host + CursorExchangePath
}

// exchange trades the Cursor key for an access token; the key goes only to the entry's own host, and no redirect is followed.
func (t *ClientTokens) exchange(ctx context.Context, e *Entry, key string, issued time.Time) (string, time.Duration, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, cursorExchangeURL(e), strings.NewReader("{}"))
	if err != nil {
		return "", 0, err
	}
	req.Header.Set("Authorization", "Bearer "+key)
	req.Header.Set("Content-Type", "application/json")
	client := *t.Client
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := client.Do(req)
	if err != nil {
		return "", 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil || resp.StatusCode != http.StatusOK {
		return "", 0, ErrCursorExchange
	}
	var out struct {
		AccessToken string `json:"accessToken"`
	}
	if json.Unmarshal(data, &out) != nil || !headerSafe(out.AccessToken) {
		return "", 0, ErrCursorExchange
	}
	life := cursorDefaultLife
	if exp := jwtExpiry(out.AccessToken); !exp.IsZero() {
		life = exp.Sub(issued)
	}
	if life < 2*time.Minute {
		return "", 0, ErrCursorExchange
	}
	return out.AccessToken, life, nil
}
