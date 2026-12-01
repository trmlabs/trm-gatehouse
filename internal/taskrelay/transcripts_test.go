package taskrelay

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/trmlabs/trm-gatehouse/internal/transcripts"
)

func transcriptsConfig() FixedConfig {
	c := settingsConfig()
	c.AutomationSettings = nil
	c.Transcripts = &TranscriptsConfig{Dir: "/var/run/cursor-projects"}
	return c
}

// Transcripts belong to a Cursor worker's own sidecar, with an absolute directory and bounded size and time.
func TestTranscriptsConfig(t *testing.T) {
	if err := transcriptsConfig().Validate(time.Now()); err != nil {
		t.Fatalf("valid config refused: %v", err)
	}
	atCap := transcriptsConfig()
	atCap.Transcripts = &TranscriptsConfig{Dir: atCap.Transcripts.Dir, MaxBytes: transcripts.DefaultMaxBytes}
	if err := atCap.Validate(time.Now()); err != nil {
		t.Fatalf("a limit at the broker's 64 MiB refused: %v", err)
	}
	for name, mutate := range map[string]func(*FixedConfig){
		"no Cursor socket":         func(c *FixedConfig) { c.Connect.Upstream.SessionSocketDir, c.Connect.Upstream.SessionAudience = "", "" },
		"no connect":               func(c *FixedConfig) { c.Connect = nil },
		"not a sidecar":            func(c *FixedConfig) { c.Self = false },
		"relative dir":             func(c *FixedConfig) { c.Transcripts.Dir = "projects" },
		"unclean dir":              func(c *FixedConfig) { c.Transcripts.Dir = "/var/run/../projects" },
		"root":                     func(c *FixedConfig) { c.Transcripts.Dir = "/" },
		"over the broker's 64 MiB": func(c *FixedConfig) { c.Transcripts.MaxBytes = transcripts.DefaultMaxBytes + 1 },
		"negative size":            func(c *FixedConfig) { c.Transcripts.MaxBytes = -1 },
		"over five minutes":        func(c *FixedConfig) { c.Transcripts.TimeoutSeconds = 301 },
	} {
		c := transcriptsConfig()
		connect, tr := *c.Connect, *c.Transcripts
		c.Connect, c.Transcripts = &connect, &tr
		mutate(&c)
		if c.Validate(time.Now()) == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// writeTree writes a file and any directories above it.
func writeTree(t *testing.T, path string, b []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, path, b)
}

func readArchive(t *testing.T, data []byte) map[string]string {
	t.Helper()
	zr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(zr)
	files := map[string]string{}
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return files
		}
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(tr)
		files[h.Name] = string(b)
	}
}

// Only regular files under agent-transcripts are sent; links the agent leaves and other project files stay behind.
func TestArchiveTakesTranscriptsOnly(t *testing.T) {
	dir := t.TempDir()
	conv := filepath.Join(dir, "home-worker-workspace", "agent-transcripts", "c-1")
	writeTree(t, filepath.Join(conv, "c-1.jsonl"), []byte(`{"role":"user"}`))
	writeTree(t, filepath.Join(conv, "subagents", "s-1.jsonl"), []byte(`{"role":"agent"}`))
	writeTree(t, filepath.Join(dir, "home-worker-workspace", "state.json"), []byte(`{}`))
	secret := filepath.Join(t.TempDir(), "token")
	writeTestFile(t, secret, []byte("proof"))
	if err := os.Symlink(secret, filepath.Join(conv, "leak.jsonl")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(dir, "home-worker-workspace", "state.json"), filepath.Join(conv, "inside.jsonl")); err != nil {
		t.Fatal(err)
	}
	var data bytes.Buffer
	archive, err := archiveTranscripts(t.Context(), dir, 1<<20, &data)
	if err != nil {
		t.Fatal(err)
	}
	files := readArchive(t, data.Bytes())
	var names []string
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	want := "home-worker-workspace/agent-transcripts/c-1/c-1.jsonl,home-worker-workspace/agent-transcripts/c-1/subagents/s-1.jsonl"
	if strings.Join(names, ",") != want || archive.files != 2 || files[strings.Split(want, ",")[0]] != `{"role":"user"}` {
		t.Fatalf("archived %v (%d files)", names, archive.files)
	}
}

// A file that would pass the cap is left out and counted.
func TestArchiveCapsWhatItSends(t *testing.T) {
	dir := t.TempDir()
	base := filepath.Join(dir, "p", "agent-transcripts", "c-1")
	writeTree(t, filepath.Join(base, "a.jsonl"), []byte(strings.Repeat("a", 10)))
	writeTree(t, filepath.Join(base, "b.jsonl"), []byte(strings.Repeat("b", 10)))
	archive, err := archiveTranscripts(t.Context(), dir, 15, io.Discard)
	if err != nil || archive.files != 1 || archive.tooLarge != 1 || archive.skipped != 0 || archive.bytes != 10 {
		t.Fatalf("%+v %v", archive, err)
	}
}

type transcriptBroker struct {
	srv       *httptest.Server
	up        UpstreamConfig
	proof     string
	mu        sync.Mutex
	bodies    [][]byte
	headers   []http.Header
	responses []int
	calls     atomic.Int32
}

func newTranscriptBroker(t *testing.T, responses ...int) *transcriptBroker {
	t.Helper()
	b := &transcriptBroker{responses: responses}
	b.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := int(b.calls.Add(1)) - 1
		body, _ := io.ReadAll(r.Body)
		b.mu.Lock()
		b.bodies, b.headers = append(b.bodies, body), append(b.headers, r.Header.Clone())
		b.mu.Unlock()
		if r.Method != http.MethodPost || r.RequestURI != transcripts.Path {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.WriteHeader(b.responses[min(n, len(b.responses)-1)])
	}))
	t.Cleanup(b.srv.Close)
	dir := t.TempDir()
	ca := filepath.Join(dir, "ca.pem")
	writeTestFile(t, ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: b.srv.TLS.Certificates[0].Certificate[0]}))
	b.proof = testProof(time.Now().Add(time.Hour), "gatehouse")
	proofFile := filepath.Join(dir, "proof")
	writeTestFile(t, proofFile, []byte(b.proof))
	b.up = UpstreamConfig{Address: b.srv.Listener.Addr().String(), ServerName: "127.0.0.1", CAFile: ca, ProofFile: proofFile, Audience: "gatehouse",
		SessionSocketDir: "/var/run/cursor-identity", SessionAudience: "gatehouse"}
	return b
}

func (b *transcriptBroker) config(dir string, timeout int) FixedConfig {
	c := transcriptsConfig()
	connect := *c.Connect
	connect.Upstream = b.up
	c.Connect = &connect
	c.Transcripts = &TranscriptsConfig{Dir: dir, TimeoutSeconds: timeout}
	return c
}

func logBuffer() (*slog.Logger, *bytes.Buffer) {
	var buf bytes.Buffer
	return slog.New(slog.NewJSONHandler(&buf, nil)), &buf
}

// The hand-off proves the Pod only, retries an unavailable broker, and logs counts, never content.
func TestHandOverSendsOnceWithThePodProof(t *testing.T) {
	b := newTranscriptBroker(t, http.StatusServiceUnavailable, http.StatusCreated)
	dir := t.TempDir()
	writeTree(t, filepath.Join(dir, "p", "agent-transcripts", "c-1", "c-1.jsonl"), []byte(`{"text":"query result row"}`))
	log, out := logBuffer()
	handOverTranscripts(t.Context(), b.config(dir, 10), log)
	if b.calls.Load() != 2 {
		t.Fatalf("calls %d, log %s", b.calls.Load(), out)
	}
	h := b.headers[1]
	if h.Get("Proxy-Authorization") != "Bearer "+b.proof || h.Get("Content-Type") != transcripts.ContentType || h.Get(sessionHeader) != "" {
		t.Fatalf("headers %v", h)
	}
	if files := readArchive(t, b.bodies[1]); files["p/agent-transcripts/c-1/c-1.jsonl"] != `{"text":"query result row"}` {
		t.Fatalf("archive %v", files)
	}
	if !strings.Contains(out.String(), `"msg":"transcripts_stored"`) || strings.Contains(out.String(), "query result") || strings.Contains(out.String(), "c-1") {
		t.Fatalf("log %s", out)
	}
}

// A refusal or an already stored answer ends the hand-off at once; with nothing to send, nothing is asked.
func TestHandOverStopsOnAnAnswer(t *testing.T) {
	for _, status := range []int{http.StatusBadRequest, http.StatusConflict, http.StatusRequestEntityTooLarge} {
		b := newTranscriptBroker(t, status)
		dir := t.TempDir()
		writeTree(t, filepath.Join(dir, "p", "agent-transcripts", "c-1.jsonl"), []byte("x"))
		log, _ := logBuffer()
		handOverTranscripts(t.Context(), b.config(dir, 10), log)
		if b.calls.Load() != 1 {
			t.Errorf("%d: calls %d", status, b.calls.Load())
		}
	}
	b := newTranscriptBroker(t, http.StatusCreated)
	log, out := logBuffer()
	handOverTranscripts(t.Context(), b.config(filepath.Join(t.TempDir(), "missing"), 10), log)
	if b.calls.Load() != 0 || !strings.Contains(out.String(), "transcripts_none") {
		t.Fatalf("calls %d, log %s", b.calls.Load(), out)
	}
}

// A 403 from a broker that still reads the worker as running is retried until the worker reads as exited.
func TestHandOverRetriesARefusalWhileThePodCatchesUp(t *testing.T) {
	b := newTranscriptBroker(t, http.StatusForbidden, http.StatusCreated)
	dir := t.TempDir()
	writeTree(t, filepath.Join(dir, "p", "agent-transcripts", "c-1.jsonl"), []byte("x"))
	log, out := logBuffer()
	handOverTranscripts(t.Context(), b.config(dir, 10), log)
	if b.calls.Load() != 2 || !strings.Contains(out.String(), "transcripts_stored") {
		t.Fatalf("calls %d, log %s", b.calls.Load(), out)
	}
}

// Reading the transcripts counts against the timeout too.
func TestArchiveStopsAtTheTimeout(t *testing.T) {
	dir := t.TempDir()
	writeTree(t, filepath.Join(dir, "p", "agent-transcripts", "c-1.jsonl"), []byte("x"))
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := archiveTranscripts(ctx, dir, 1<<20, io.Discard); !errors.Is(err, context.Canceled) {
		t.Fatalf("err %v", err)
	}
	if err := (&TranscriptsConfig{Dir: "/x", MaxBytes: transcripts.DefaultMaxBytes + 1}).validate(transcriptsConfig()); err == nil {
		t.Fatal("a limit past the broker's default was accepted")
	}
}

// An unanswered broker is retried only until the timeout.
func TestHandOverGivesUpAtItsTimeout(t *testing.T) {
	b := newTranscriptBroker(t, http.StatusServiceUnavailable)
	dir := t.TempDir()
	writeTree(t, filepath.Join(dir, "p", "agent-transcripts", "c-1.jsonl"), []byte("x"))
	log, out := logBuffer()
	started := time.Now()
	handOverTranscripts(t.Context(), b.config(dir, 1), log)
	if took := time.Since(started); took > 3*time.Second || !strings.Contains(out.String(), "transcripts_not_stored") {
		t.Fatalf("took %v, log %s", took, out)
	}
}

// A transcript left out for size is a warning, never the quiet line a run with nothing to keep gets.
func TestHandOverWarnsOfTranscriptsLeftOutForSize(t *testing.T) {
	b := newTranscriptBroker(t, http.StatusCreated)
	dir := t.TempDir()
	writeTree(t, filepath.Join(dir, "p", "agent-transcripts", "big.jsonl"), []byte("0123456789"))
	c := b.config(dir, 10)
	c.Transcripts.MaxBytes = 5
	log, out := logBuffer()
	handOverTranscripts(t.Context(), c, log)
	if b.calls.Load() != 0 || !strings.Contains(out.String(), `"level":"WARN","msg":"transcripts_too_large"`) {
		t.Fatalf("calls %d, log %s", b.calls.Load(), out)
	}
	writeTree(t, filepath.Join(dir, "p", "agent-transcripts", "a.jsonl"), []byte("x"))
	log, out = logBuffer()
	handOverTranscripts(t.Context(), c, log)
	if b.calls.Load() != 1 || !strings.Contains(out.String(), `"level":"WARN","msg":"transcripts_partial"`) {
		t.Fatalf("calls %d, log %s", b.calls.Load(), out)
	}
}

// An unreadable directory elsewhere in the tree is skipped; the transcripts still go.
func TestArchiveSkipsAnUnreadableEntry(t *testing.T) {
	dir := t.TempDir()
	writeTree(t, filepath.Join(dir, "p", "agent-transcripts", "c-1.jsonl"), []byte("x"))
	writeTree(t, filepath.Join(dir, "p", "cache", "blob"), []byte("y"))
	locked := filepath.Join(dir, "p", "cache")
	if err := os.Chmod(locked, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(locked, 0o700) }) //nolint:gosec // the directory needs its search bit back to be removed
	var data bytes.Buffer
	archive, err := archiveTranscripts(t.Context(), dir, 1<<20, &data)
	if err != nil || archive.files != 1 || archive.skipped != 1 {
		t.Fatalf("archive %+v, err %v", archive, err)
	}
}

// A relay that exits on its own, with no stop signal, hands nothing over: the worker may still be running.
func TestRelayExitingEarlyHandsNothingOver(t *testing.T) {
	b := newTranscriptBroker(t, http.StatusCreated)
	dir := t.TempDir()
	writeTree(t, filepath.Join(dir, "p", "agent-transcripts", "c-1.jsonl"), []byte("x"))
	c := b.config(dir, 10)
	c.AuditFile = filepath.Join(t.TempDir(), "audit.jsonl")
	c.Connect.Listen = freeAddress(t)
	refuse := func(string, string) (net.Listener, error) { return nil, errors.New("listen refused") }
	if err := RunWithListen(t.Context(), c, refuse); err == nil {
		t.Fatal("the relay ran without a listener")
	}
	if b.calls.Load() != 0 {
		t.Fatalf("calls %d", b.calls.Load())
	}
}

// A sidecar told to stop hands its transcripts over after its listeners close, then exits.
func TestRelayHandsOverAsItStops(t *testing.T) {
	b := newTranscriptBroker(t, http.StatusCreated)
	dir := t.TempDir()
	writeTree(t, filepath.Join(dir, "p", "agent-transcripts", "c-1.jsonl"), []byte("x"))
	c := b.config(dir, 10)
	c.AuditFile = filepath.Join(t.TempDir(), "audit.jsonl")
	c.Connect.Listen = freeAddress(t)
	ctx, stop := context.WithCancel(t.Context())
	stopped := make(chan error, 1)
	go func() { stopped <- runReserved(ctx, c) }()
	time.Sleep(200 * time.Millisecond)
	if b.calls.Load() != 0 {
		t.Fatal("handed over while running")
	}
	stop()
	select {
	case <-stopped:
	case <-time.After(10 * time.Second):
		t.Fatal("the relay did not stop")
	}
	if b.calls.Load() != 1 {
		t.Fatalf("calls %d", b.calls.Load())
	}
}
