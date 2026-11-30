package cmd

import (
	"context"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/trmlabs/trm-gatehouse/internal/envcompat"
	"github.com/trmlabs/trm-gatehouse/internal/pidfile"
	"github.com/trmlabs/trm-gatehouse/internal/server"
)

// vaultRequired reports whether this deployment's settings need Vault to serve.
func vaultRequired(getenv func(string) string, postgresPort int) bool {
	if getenv("VAULT_ADDR") == "" {
		return false
	}
	flags := []string{"GATEHOUSE_CREDENTIAL_PROXY"}
	settings := []string{"GATEHOUSE_CATALOG_VAULT_PATH", "GATEHOUSE_CATALOG_VAULT_PREFIX"}
	// The database broker uses Vault only when its listener is on.
	if postgresPort > 0 {
		flags = append(flags, "GATEHOUSE_DB_BROKER")
		settings = append(settings, "GATEHOUSE_DB_SERVICES", "GATEHOUSE_DB_SERVICES_FILE")
	}
	for _, name := range flags {
		if on, _ := strconv.ParseBool(strings.TrimSpace(getenv(name))); on {
			return true
		}
	}
	for _, name := range settings {
		if strings.TrimSpace(getenv(name)) != "" {
			return true
		}
	}
	return false
}

// activeWait is the running probe wait, read by retryAtStartup to stop on a signal.
var activeWait atomic.Pointer[vaultWait]

// vaultWait answers probes on the server address while Vault steps retry, then hands the same socket to the real server.
type vaultWait struct {
	ln          *net.TCPListener
	probes      *http.Server
	served      chan struct{}
	interrupted chan struct{}
	stopSignals func()
	wrotePID    bool
	releaseOnce sync.Once
	closeOnce   sync.Once
	handoffOnce sync.Once
}

// startVaultWait answers startup probes on addr while Vault is down; nil when not needed.
func startVaultWait(addr string, postgresPort int, logger *slog.Logger) *vaultWait {
	if startupRetry <= 0 || !vaultRequired(envcompat.Getenv, postgresPort) {
		return nil
	}
	ln, err := net.Listen("tcp", addr)
	tcp, isTCP := ln.(*net.TCPListener)
	if err != nil || !isTCP {
		if ln != nil {
			_ = ln.Close()
		}
		logger.Warn("startup probe listener unavailable; Vault steps give up after GATEHOUSE_STARTUP_RETRY_SECONDS", slog.String("addr", addr), slog.Any("error", err))
		return nil
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})
	unready := func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"status":"unready","error":"waiting for vault"}`))
	}
	mux.HandleFunc("GET /readyz", unready)
	mux.HandleFunc("GET /ready", unready)
	w := &vaultWait{ln: tcp, served: make(chan struct{}), interrupted: make(chan struct{})}
	w.probes = &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() { defer close(w.served); _ = w.probes.Serve(sharedListener{tcp}) }()
	// A PID file now lets stop and the start preflight see this process while it waits.
	w.wrotePID = pidfile.WriteIfFree(os.Getpid()) == nil
	// Before the real server installs its handler, a signal ends the wait so deferred cleanup runs.
	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, syscall.SIGINT, syscall.SIGTERM)
	quit := make(chan struct{})
	w.stopSignals = func() { signal.Stop(sigs); close(quit) }
	go func() {
		select {
		case <-sigs:
			logger.Warn("signal received while waiting for Vault; shutting down")
			close(w.interrupted)
		case <-quit:
		}
	}()
	activeWait.Store(w)
	waitingForVault.Store(true)
	return w
}

// sharedListener hides Close so the probe server never closes the socket; the real server takes it over.
type sharedListener struct{ *net.TCPListener }

func (sharedListener) Close() error { return nil }

// Release stops the probe accept loop and leaves the socket open and unserved; Server.Start calls it just before it serves.
func (w *vaultWait) Release() {
	w.release(true)
}

// release stops the probes; with reraise, a signal taken during the wait is sent again for the real server's handler.
func (w *vaultWait) release(reraise bool) {
	w.releaseOnce.Do(func() {
		activeWait.CompareAndSwap(w, nil)
		waitingForVault.Store(false)
		w.stopSignals()
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = w.ln.SetDeadline(time.Now())
		_ = w.probes.Shutdown(ctx)
		<-w.served
		_ = w.ln.SetDeadline(time.Time{})
		if reraise && w.wasInterrupted() {
			_ = syscall.Kill(os.Getpid(), syscall.SIGTERM)
		}
	})
}

// Close frees the address and drops the PID file; used when startup fails or ends before the real server takes over.
func (w *vaultWait) Close() {
	w.closeOnce.Do(func() {
		w.release(false)
		_ = w.ln.Close()
		if w.wrotePID {
			_ = pidfile.Remove()
		}
	})
}

// Handoff gives the socket to srv, which keeps the probe answers until it serves; the PID file stays for Start to claim.
func (w *vaultWait) Handoff(srv *server.Server) {
	w.handoffOnce.Do(func() {
		srv.UseListener(w.ln, w.Release, w.Close)
	})
}

// wasInterrupted reports whether a stop signal arrived during the wait.
func (w *vaultWait) wasInterrupted() bool {
	select {
	case <-w.interrupted:
		return true
	default:
		return false
	}
}
