package taskrelay

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/trmlabs/trm-gatehouse/internal/httpcatalog"
)

// AutomationSettingsConfig, in self mode only, has a Cursor worker's or Claude runner's sidecar write the broker's plain settings for the run's Automation to File as shell exports.
type AutomationSettingsConfig struct {
	File string `json:"file"`
	// WaitSeconds bounds how long the file may be missing after the sidecar starts (default 180, 1 to 3600).
	WaitSeconds int `json:"waitSeconds,omitempty"`
	// RefreshSeconds is how often the settings are read again (default 300,
	// 30 to 86400).
	RefreshSeconds int `json:"refreshSeconds,omitempty"`
}

const (
	defaultSettingsWait    = 180
	defaultSettingsRefresh = 300
	// settingsResponseLimit bounds the broker's answer: the largest settings
	// the catalog allows, with room for JSON escaping.
	settingsResponseLimit = 8 * httpcatalog.MaxSettingsMaxBytes
	settingsRetryMax      = 30 * time.Second
	sessionHeader         = "Gatehouse-Session"
)

func (s *AutomationSettingsConfig) validate(c FixedConfig) error {
	// Only a sidecar relaying a run's token (a Cursor socket or a Claude session file) can name an Automation.
	if !c.Self || c.Shared != nil || c.Connect == nil || (c.Connect.Upstream.SessionSocketDir == "" && c.Connect.Upstream.SessionFile == "") {
		return errConfig
	}
	if !filepath.IsAbs(s.File) || filepath.Clean(s.File) != s.File || filepath.Dir(s.File) == "/" || strings.ContainsAny(s.File, "\r\n") {
		return errConfig
	}
	if s.WaitSeconds < 0 || s.WaitSeconds > 3600 || (s.RefreshSeconds != 0 && (s.RefreshSeconds < 30 || s.RefreshSeconds > 86400)) {
		return errConfig
	}
	return nil
}

func (s *AutomationSettingsConfig) wait() time.Duration {
	if s.WaitSeconds == 0 {
		return defaultSettingsWait * time.Second
	}
	return time.Duration(s.WaitSeconds) * time.Second
}

func (s *AutomationSettingsConfig) refresh() time.Duration {
	if s.RefreshSeconds == 0 {
		return defaultSettingsRefresh * time.Second
	}
	return time.Duration(s.RefreshSeconds) * time.Second
}

// errSettings is a broker answer the sidecar does not accept.
var errSettings = errors.New("invalid settings answer")

// settingsWriter keeps File current for the run.
type settingsWriter struct {
	config AutomationSettingsConfig
	log    *slog.Logger
	// token is the run's identity token, empty before the claim.
	token func() string
	fetch func(ctx context.Context, token string) (int, map[string]string, error)
	// tick is the shortest wait between attempts.
	tick time.Duration
}

func newSettingsWriter(c FixedConfig, log *slog.Logger) *settingsWriter {
	upstream := c.Connect.Upstream
	return &settingsWriter{config: *c.AutomationSettings, log: log, tick: time.Second,
		token: func() string { return readSession(log, upstream) },
		fetch: func(ctx context.Context, token string) (int, map[string]string, error) {
			return fetchSettings(ctx, upstream, c.Deadline, token)
		}}
}

// run keeps the file current until ctx ends, retrying with a growing wait after a failed answer and refreshing after an answer or refusal.
func (s *settingsWriter) run(ctx context.Context) {
	started := time.Now()
	written, served := false, false
	retry := s.tick
	for {
		next := s.tick // no claim yet
		if token := s.token(); token != "" {
			next, retry = retry, min(retry*2, settingsRetryMax)
			status, settings, err := s.fetch(ctx, token)
			switch {
			case err == nil && status == http.StatusOK:
				if e := writeSettingsFile(s.config.File, settingsScript(settings)); e != nil {
					s.log.Warn("settings_write_failed", "error", e.Error())
					break
				}
				if !served {
					s.log.Info("settings_written", "settings", len(settings), "names", strings.Join(httpcatalog.SettingNames(settings), ","),
						"afterMs", time.Since(started).Milliseconds())
				}
				written, served = true, true
				next, retry = s.config.refresh(), s.tick
			case err == nil && status == http.StatusForbidden:
				// A refused run is refused everything, so its settings go too.
				s.log.Warn("settings_refused")
				if writeSettingsFile(s.config.File, noticeScript("refused by the broker")) == nil {
					written, served = true, false
				}
				next, retry = s.config.refresh(), s.tick
			default:
				s.log.Warn("settings_unavailable", "status", status, "error", errorText(err))
			}
		}
		if !written {
			left := s.config.wait() - time.Since(started)
			if left <= 0 && writeSettingsFile(s.config.File, noticeScript("no answer from the broker yet")) == nil {
				written = true
				s.log.Warn("settings_wait_expired", "afterMs", time.Since(started).Milliseconds())
			}
			next = min(next, max(left, s.tick))
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(next):
		}
	}
}

func errorText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// fetchSettings asks the broker for the run's settings and returns the status and, on 200, checked settings.
func fetchSettings(ctx context.Context, upstream UpstreamConfig, deadline time.Time, token string) (int, map[string]string, error) {
	proof, _, e := readProof(upstream, deadline)
	if e != nil {
		return 0, nil, e
	}
	ctx, cancel := context.WithTimeout(ctx, brokerRequestTimeout)
	defer cancel()
	conn, e := dialUpstream(ctx, upstream)
	if e != nil {
		return 0, nil, e
	}
	defer func() { _ = conn.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	req, e := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+upstream.ServerName+httpcatalog.SettingsPath, nil)
	if e != nil {
		return 0, nil, e
	}
	req.Header.Set("Proxy-Authorization", "Bearer "+proof)
	req.Header.Set(sessionHeader, token)
	req.Close = true
	if e = req.Write(conn); e != nil {
		return 0, nil, e
	}
	resp, e := http.ReadResponse(bufio.NewReader(conn), req)
	if e != nil {
		return 0, nil, e
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return resp.StatusCode, nil, nil
	}
	body, e := io.ReadAll(io.LimitReader(resp.Body, settingsResponseLimit+1))
	if e != nil {
		return resp.StatusCode, nil, e
	}
	var answer struct {
		Settings map[string]string `json:"settings"`
	}
	d := json.NewDecoder(bytes.NewReader(body))
	d.DisallowUnknownFields()
	if len(body) > settingsResponseLimit || d.Decode(&answer) != nil || d.More() || answer.Settings == nil {
		return resp.StatusCode, nil, errSettings
	}
	// The broker checked them against its catalog; the sidecar checks the
	// shape again before anything reaches a shell.
	if httpcatalog.CheckSettings(answer.Settings, httpcatalog.MaxSettingsMaxBytes) != nil {
		return resp.StatusCode, nil, errSettings
	}
	return resp.StatusCode, answer.Settings, nil
}

// settingsScript is the file for served settings: one single-quoted export per setting, in name order.
func settingsScript(settings map[string]string) []byte {
	var b strings.Builder
	b.WriteString("# This run's Automation settings, from the Gatehouse catalog. Written by the Gatehouse sidecar.\n")
	for _, name := range httpcatalog.SettingNames(settings) {
		b.WriteString("export " + name + "=" + shellQuote(settings[name]) + "\n")
	}
	return []byte(b.String())
}

// noticeScript is the file when there are no settings: it sets nothing and says why on stderr.
func noticeScript(reason string) []byte {
	return []byte("# No Automation settings for this run. Written by the Gatehouse sidecar.\n" +
		"printf '%s\\n' " + shellQuote("gatehouse: this run's Automation settings are unavailable ("+reason+"); the shell starts without them") + " >&2\n")
}

func shellQuote(v string) string { return "'" + strings.ReplaceAll(v, "'", `'\''`) + "'" }

// writeSettingsFile replaces path whole through a rename, so a reader never sees part of it.
func writeSettingsFile(path string, content []byte) (err error) {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = os.Remove(tmp.Name())
		}
	}()
	if _, err = tmp.Write(content); err != nil {
		_ = tmp.Close()
		return err
	}
	if err = tmp.Chmod(0o644); err != nil {
		_ = tmp.Close()
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
