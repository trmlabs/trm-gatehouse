package acceptance

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
)

const nameLangfuse = "langfuse"

// checkLangfuse needs a read to succeed and a write to be refused with a 4xx.
func checkLangfuse(ctx context.Context, cfg Config) Result {
	client, err := proxyClient(cfg)
	if err != nil {
		return fail(nameLangfuse, "%v", err)
	}
	defer client.CloseIdleConnections()
	base := strings.TrimRight(cfg.LangfuseBase, "/")
	read, _, err := send(ctx, client, cfg, http.MethodGet, base+cfg.ReadPath, "")
	if err != nil {
		return fail(nameLangfuse, "read GET %s: %v", cfg.ReadPath, err)
	}
	if read < 200 || read > 299 {
		return fail(nameLangfuse, "read GET %s returned %d, want 2xx", cfg.ReadPath, read)
	}
	write, refused, err := send(ctx, client, cfg, http.MethodPost, base+cfg.WritePath, `{"batch":[]}`)
	if err != nil {
		return fail(nameLangfuse, "write POST %s: %v", cfg.WritePath, err)
	}
	if write < 400 || write > 499 || !refused {
		return fail(nameLangfuse, "write POST %s returned %d without the broker's refusal header, want a 4xx refusal from the broker", cfg.WritePath, write)
	}
	return pass(nameLangfuse, "read GET %s returned %d; write POST %s refused with %d", cfg.ReadPath, read, cfg.WritePath, write)
}

func proxyClient(cfg Config) (*http.Client, error) {
	proxy, err := url.Parse(cfg.Broker)
	if err != nil || proxy.Host == "" {
		return nil, fmt.Errorf("broker address is not a URL")
	}
	roots, err := x509.SystemCertPool()
	if err != nil || roots == nil {
		roots = x509.NewCertPool()
	}
	if cfg.CAFile != "" {
		pem, err := os.ReadFile(cfg.CAFile)
		if err != nil || !roots.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("CA file %s holds no certificate", cfg.CAFile)
		}
	}
	transport := &http.Transport{Proxy: http.ProxyURL(proxy)}
	transport.TLSClientConfig = &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
	return &http.Client{Transport: transport, Timeout: cfg.Timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, nil
}

// send returns the status and whether the broker marked the answer as its own refusal.
func send(ctx context.Context, client *http.Client, cfg Config, method, target, body string) (int, bool, error) {
	req, err := http.NewRequestWithContext(ctx, method, target, strings.NewReader(body))
	if err != nil {
		return 0, false, fmt.Errorf("bad URL")
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	for _, line := range cfg.LangfuseHeaders {
		name, value, ok := strings.Cut(line, ":")
		if !ok || strings.TrimSpace(name) == "" {
			return 0, false, fmt.Errorf("a header line is not Name: value")
		}
		req.Header.Add(strings.TrimSpace(name), strings.TrimSpace(value))
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, false, fmt.Errorf("request failed")
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	return resp.StatusCode, resp.Header.Get("X-Gatehouse-Refusal") != "", nil
}
