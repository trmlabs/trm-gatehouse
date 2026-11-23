package cmd

import (
	"bytes"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/signal"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/Infisical/agent-vault/internal/pidfile"
	"github.com/Infisical/agent-vault/internal/server"
	vaultapi "github.com/hashicorp/vault/api"
)

// vaultFixture is a Vault that answers 503 until up is set; it counts login attempts.
func vaultFixture(t *testing.T) (up *atomic.Bool, attempts *atomic.Int32) {
	t.Helper()
	up, attempts = new(atomic.Bool), new(atomic.Int32)
	vault := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts.Add(1)
		if !up.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"errors":["Vault is sealed"]}`))
			return
		}
		_, _ = w.Write([]byte(`{"data":{"id":"synthetic","ttl":0}}`))
	}))
	t.Cleanup(vault.Close)
	t.Setenv("VAULT_ADDR", vault.URL)
	t.Setenv("VAULT_TOKEN", "synthetic-test-token")
	t.Setenv("VAULT_MAX_RETRIES", "0")
	t.Setenv("AGENT_VAULT_DB_BROKER", "1")
	t.Setenv("HOME", t.TempDir())
	t.Setenv("VAULT_ROLE_ID", "")
	t.Setenv("VAULT_SECRET_ID", "")
	t.Setenv("VAULT_JWT_ROLE", "")
	return up, attempts
}

func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().String()
}

func status(t *testing.T, addr, path string) int {
	t.Helper()
	resp, err := http.Get("http://" + addr + path)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	return resp.StatusCode
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}
func (s *syncBuffer) String() string { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

func TestVaultDownAtStartBecomesReadyWithoutRestart(t *testing.T) {
	shortStartupRetry(t, 20*time.Millisecond)
	up, attempts := vaultFixture(t)
	addr := freeAddr(t)
	logger := slog.New(slog.DiscardHandler)
	w := startVaultWait(addr, 1, logger)
	if w == nil {
		t.Fatal("no probe listener")
	}
	s := server.New(addr, nil, make([]byte, 32), nil, false, "", logger)
	done := make(chan struct{})
	go func() { attachHashicorpIfConfigured(s, logger); close(done) }()
	// Cleanup runs even after a failed assertion, so no wait state or goroutine outlives the test.
	t.Cleanup(func() { w.Close(); <-done })
	// Wait past the window: the step must still be retrying, live and not ready.
	for deadline := time.Now().Add(5 * time.Second); attempts.Load() < 6; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("login was not retried")
		}
	}
	select {
	case <-done:
		t.Fatal("startup gave up while Vault was down")
	default:
	}
	if got := status(t, addr, "/health"); got != http.StatusOK {
		t.Fatalf("liveness %d, want 200", got)
	}
	if got := status(t, addr, "/readyz"); got != http.StatusServiceUnavailable {
		t.Fatalf("readiness %d, want 503", got)
	}
	up.Store(true)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("login did not finish after Vault came back")
	}
	if s.HashicorpClient() == nil {
		t.Fatal("no Vault client after Vault answered")
	}
	w.Close()
	if waitingForVault.Load() {
		t.Fatal("probe wait left on")
	}
	// The address is free for the real server.
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatalf("address not released: %v", err)
	}
	_ = ln.Close()
}

func TestVaultDownPastTheWindowStaysUnreadyAndLogsClearly(t *testing.T) {
	shortStartupRetry(t, 20*time.Millisecond)
	_, attempts := vaultFixture(t)
	addr := freeAddr(t)
	var logs syncBuffer
	logger := slog.New(slog.NewTextHandler(&logs, nil))
	w := startVaultWait(addr, 1, logger)
	if w == nil {
		t.Fatal("no probe listener")
	}
	s := server.New(addr, nil, make([]byte, 32), nil, false, "", logger)
	done := make(chan struct{})
	go func() { attachHashicorpIfConfigured(s, logger); close(done) }()
	// Ending the wait lets the retry loop return, so no goroutine outlives the test's settings.
	t.Cleanup(func() { w.Close(); <-done })
	for deadline := time.Now().Add(5 * time.Second); !strings.Contains(logs.String(), "staying unready"); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("no clear log past the window: %s", logs.String())
		}
	}
	before := attempts.Load()
	time.Sleep(100 * time.Millisecond)
	if attempts.Load() <= before || s.HashicorpClient() != nil {
		t.Fatalf("retries stopped or a client appeared: %d then %d", before, attempts.Load())
	}
	if got := status(t, addr, "/readyz"); got != http.StatusServiceUnavailable {
		t.Fatalf("readiness %d, want 503", got)
	}
	if strings.Contains(logs.String(), "synthetic-test-token") {
		t.Fatal("log carried the token")
	}
}

func TestNoProbeListenerWhenTryingOnceOrWithoutVault(t *testing.T) {
	addr := freeAddr(t)
	logger := slog.New(slog.DiscardHandler)
	shortStartupRetry(t, 0)
	t.Setenv("VAULT_ADDR", "http://127.0.0.1:1")
	if startVaultWait(addr, 1, logger) != nil {
		t.Fatal("listener started with a zero window")
	}
	shortStartupRetry(t, time.Second)
	t.Setenv("VAULT_ADDR", "")
	if startVaultWait(addr, 1, logger) != nil {
		t.Fatal("listener started without Vault")
	}
}

func TestOptionalVaultDeploymentStartsReadyAfterTheWindow(t *testing.T) {
	shortStartupRetry(t, 20*time.Millisecond)
	_, attempts := vaultFixture(t)
	for _, name := range []string{"AGENT_VAULT_DB_BROKER", "AGENT_VAULT_CREDENTIAL_PROXY", "AGENT_VAULT_AUDIT_CHAIN", "AGENT_VAULT_DB_SERVICES", "AGENT_VAULT_DB_SERVICES_FILE", "AGENT_VAULT_CATALOG_VAULT_PATH", "AGENT_VAULT_CATALOG_VAULT_PREFIX"} {
		t.Setenv(name, "")
	}
	addr := freeAddr(t)
	logger := slog.New(slog.DiscardHandler)
	if startVaultWait(addr, 1, logger) != nil {
		t.Fatal("probe listener started for a deployment that does not need Vault")
	}
	s := server.New(addr, nil, make([]byte, 32), nil, false, "", logger)
	done := make(chan struct{})
	go func() { attachHashicorpIfConfigured(s, logger); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("startup kept waiting for an optional Vault")
	}
	if attempts.Load() == 0 || s.HashicorpClient() != nil {
		t.Fatalf("expected tries and no client, got %d tries", attempts.Load())
	}
}

func TestNoVaultAddressStartsReadyAtOnce(t *testing.T) {
	shortStartupRetry(t, time.Minute)
	t.Setenv("VAULT_ADDR", "")
	t.Setenv("AGENT_VAULT_CREDENTIAL_PROXY", "true")
	logger := slog.New(slog.DiscardHandler)
	s := server.New(freeAddr(t), nil, make([]byte, 32), nil, false, "", logger)
	done := make(chan struct{})
	go func() { attachHashicorpIfConfigured(s, logger); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("startup waited with no Vault configured")
	}
}

func TestVaultRequiredFollowsConfig(t *testing.T) {
	t.Setenv("VAULT_ADDR", "http://127.0.0.1:1")
	for _, name := range []string{"AGENT_VAULT_DB_BROKER", "AGENT_VAULT_CREDENTIAL_PROXY", "AGENT_VAULT_AUDIT_CHAIN", "AGENT_VAULT_DB_SERVICES", "AGENT_VAULT_DB_SERVICES_FILE", "AGENT_VAULT_CATALOG_VAULT_PATH", "AGENT_VAULT_CATALOG_VAULT_PREFIX"} {
		t.Setenv(name, "")
	}
	if vaultRequired(os.Getenv, 1) {
		t.Fatal("required with nothing configured")
	}
	t.Setenv("AGENT_VAULT_AUDIT_CHAIN", "true")
	if vaultRequired(os.Getenv, 1) {
		t.Fatal("the audit chain flag alone made Vault required")
	}
	t.Setenv("AGENT_VAULT_CREDENTIAL_PROXY", "true")
	if !vaultRequired(os.Getenv, 1) {
		t.Fatal("not required with the credential proxy on")
	}
}

func TestDatabaseBrokerSettingsCountOnlyWithItsListener(t *testing.T) {
	t.Setenv("VAULT_ADDR", "http://127.0.0.1:1")
	for _, name := range []string{"AGENT_VAULT_CREDENTIAL_PROXY", "AGENT_VAULT_AUDIT_CHAIN", "AGENT_VAULT_DB_SERVICES", "AGENT_VAULT_DB_SERVICES_FILE", "AGENT_VAULT_CATALOG_VAULT_PATH", "AGENT_VAULT_CATALOG_VAULT_PREFIX"} {
		t.Setenv(name, "")
	}
	t.Setenv("AGENT_VAULT_DB_BROKER", "1")
	if vaultRequired(os.Getenv, 0) {
		t.Fatal("database broker settings counted with no postgres listener")
	}
	if !vaultRequired(os.Getenv, 5432) {
		t.Fatal("database broker settings ignored with a postgres listener")
	}
}

func TestPermanentVaultRefusalIsNotRetriedForever(t *testing.T) {
	shortStartupRetry(t, time.Minute)
	waitingForVault.Store(true)
	t.Cleanup(func() { waitingForVault.Store(false) })
	tries := 0
	err := retryAtStartup(slog.New(slog.DiscardHandler), "vault login", func() error {
		tries++
		return &vaultapi.ResponseError{StatusCode: http.StatusForbidden}
	})
	if err == nil || tries != 1 {
		t.Fatalf("a 403 was retried: %d tries, err %v", tries, err)
	}
}

func TestBackoffDoesNotShrinkAtTheEndOfTheWindow(t *testing.T) {
	shortStartupRetry(t, 30*time.Millisecond)
	old := startupBackoff
	startupBackoff = 20 * time.Millisecond
	t.Cleanup(func() { startupBackoff = old })
	waitingForVault.Store(true)
	t.Cleanup(func() { waitingForVault.Store(false) })
	var stamps []time.Time
	_ = retryAtStartup(slog.New(slog.DiscardHandler), "step", func() error {
		stamps = append(stamps, time.Now())
		if len(stamps) >= 4 {
			return stopRetrying{errors.New("done")}
		}
		return errors.New("down")
	})
	if len(stamps) < 4 {
		t.Fatalf("only %d attempts", len(stamps))
	}
	if gap := stamps[3].Sub(stamps[2]); gap < 30*time.Millisecond {
		t.Fatalf("backoff collapsed to %s after the window", gap)
	}
}

func TestWaitingChildHasAPIDFileForStop(t *testing.T) {
	shortStartupRetry(t, time.Minute)
	vaultFixture(t)
	t.Setenv("HOME", t.TempDir())
	w := startVaultWait(freeAddr(t), 1, slog.New(slog.DiscardHandler))
	if w == nil {
		t.Fatal("no probe listener")
	}
	if pid, err := pidfile.Read(); err != nil || pid != os.Getpid() {
		t.Fatalf("pid file %d, %v; want this process", pid, err)
	}
	w.Close()
	if _, err := pidfile.Read(); err == nil {
		t.Fatal("pid file left after the wait closed")
	}
}

func TestSocketHandsOverWithoutAGap(t *testing.T) {
	shortStartupRetry(t, time.Minute)
	vaultFixture(t)
	t.Setenv("HOME", t.TempDir())
	addr := freeAddr(t)
	w := startVaultWait(addr, 1, slog.New(slog.DiscardHandler))
	if w == nil {
		t.Fatal("no probe listener")
	}
	t.Cleanup(w.Close)
	s := server.New(addr, nil, make([]byte, 32), nil, false, "", slog.New(slog.DiscardHandler))
	w.Handoff(s)
	if got := status(t, addr, "/readyz"); got != http.StatusServiceUnavailable {
		t.Fatalf("probe stopped answering before the handoff: %d", got)
	}
	w.Release()
	// The real server now serves the same socket; the address was never unbound.
	real := &http.Server{Handler: http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) { rw.WriteHeader(http.StatusTeapot) }), ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = real.Serve(w.ln) }()
	t.Cleanup(func() { _ = real.Close() })
	if got := status(t, addr, "/health"); got != http.StatusTeapot {
		t.Fatalf("real server did not take over the socket: %d", got)
	}
}

func TestSignalWhileWaitingEndsTheRetry(t *testing.T) {
	shortStartupRetry(t, 10*time.Millisecond)
	vaultFixture(t)
	t.Setenv("HOME", t.TempDir())
	w := startVaultWait(freeAddr(t), 1, slog.New(slog.DiscardHandler))
	if w == nil {
		t.Fatal("no probe listener")
	}
	t.Cleanup(w.Close)
	errc := make(chan error, 1)
	go func() {
		errc <- retryAtStartup(slog.New(slog.DiscardHandler), "step", func() error { return errors.New("down") })
	}()
	time.Sleep(50 * time.Millisecond)
	if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-errc:
		if err == nil || !strings.Contains(err.Error(), "interrupted") {
			t.Fatalf("want an interrupted error, got %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("retry kept going after SIGTERM")
	}
}

func TestSignalDuringTheWaitIsPassedOnAtHandoff(t *testing.T) {
	shortStartupRetry(t, time.Minute)
	vaultFixture(t)
	t.Setenv("HOME", t.TempDir())
	w := startVaultWait(freeAddr(t), 1, slog.New(slog.DiscardHandler))
	if w == nil {
		t.Fatal("no probe listener")
	}
	t.Cleanup(w.Close)
	if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(5 * time.Second); !w.wasInterrupted(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("signal not seen")
		}
	}
	// A step that succeeds after the signal must not run.
	ran := false
	err := retryAtStartup(slog.New(slog.DiscardHandler), "step", func() error { ran = true; return nil })
	if err == nil || ran {
		t.Fatalf("attempt ran after the signal: %v", err)
	}
	got := make(chan os.Signal, 1)
	signal.Notify(got, syscall.SIGTERM)
	t.Cleanup(func() { signal.Stop(got) })
	w.Release()
	select {
	case <-got:
	case <-time.After(5 * time.Second):
		t.Fatal("the signal was not passed on to the real server")
	}
}

func TestCloseAfterHandoffStillFreesTheWait(t *testing.T) {
	shortStartupRetry(t, time.Minute)
	vaultFixture(t)
	t.Setenv("HOME", t.TempDir())
	addr := freeAddr(t)
	w := startVaultWait(addr, 1, slog.New(slog.DiscardHandler))
	if w == nil {
		t.Fatal("no probe listener")
	}
	w.Handoff(server.New(addr, nil, make([]byte, 32), nil, false, "", slog.New(slog.DiscardHandler)))
	// Start failing after the handoff calls this, so the PID file and signal hook must go.
	w.Close()
	if _, err := pidfile.Read(); err == nil {
		t.Fatal("pid file left after a failed start")
	}
	if waitingForVault.Load() || activeWait.Load() != nil {
		t.Fatal("wait state left set")
	}
}
