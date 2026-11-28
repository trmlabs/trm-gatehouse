package cmd

import (
	"bufio"
	"bytes"
	"context"
	"crypto/fips140"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Infisical/agent-vault/internal/agenttoken"
	"github.com/Infisical/agent-vault/internal/auth"
	"github.com/Infisical/agent-vault/internal/brokercore"
	"github.com/Infisical/agent-vault/internal/ca"
	"github.com/Infisical/agent-vault/internal/crypto"
	"github.com/Infisical/agent-vault/internal/envcompat"
	"github.com/Infisical/agent-vault/internal/hashicorp"
	"github.com/Infisical/agent-vault/internal/httpcatalog"
	"github.com/Infisical/agent-vault/internal/imagerule"
	"github.com/Infisical/agent-vault/internal/infisical"
	"github.com/Infisical/agent-vault/internal/metrics"
	"github.com/Infisical/agent-vault/internal/mitm"
	"github.com/Infisical/agent-vault/internal/netguard"
	"github.com/Infisical/agent-vault/internal/notify"
	"github.com/Infisical/agent-vault/internal/pgproxy"
	"github.com/Infisical/agent-vault/internal/pidfile"
	"github.com/Infisical/agent-vault/internal/proxyactivity"
	"github.com/Infisical/agent-vault/internal/proxycert"
	"github.com/Infisical/agent-vault/internal/requestlog"
	"github.com/Infisical/agent-vault/internal/runnerid"
	"github.com/Infisical/agent-vault/internal/runtimestatus"
	"github.com/Infisical/agent-vault/internal/server"
	"github.com/Infisical/agent-vault/internal/session"
	"github.com/Infisical/agent-vault/internal/store"
	"github.com/Infisical/agent-vault/internal/telemetry"
	"github.com/Infisical/agent-vault/internal/workloadidentity"
	"github.com/spf13/cobra"
)

const maxPasswordAttempts = 3

// resolveLogLevel turns the flag or env fallback into a slog.Level; only "info" and "debug" are accepted.
func resolveLogLevel(flagValue string, flagChanged bool) (slog.Level, error) {
	value := flagValue
	if !flagChanged {
		if env := envcompat.Getenv("GATEHOUSE_LOG_LEVEL"); env != "" {
			value = env
		}
	}
	switch strings.ToLower(value) {
	case "", "info":
		return slog.LevelInfo, nil
	case "debug":
		return slog.LevelDebug, nil
	default:
		return 0, fmt.Errorf("invalid log level %q (accepted: info, debug)", value)
	}
}

// resolveBaseURL returns the externally-reachable base URL for the server.
// Priority: GATEHOUSE_ADDR env var > FLY_APP_NAME-derived URL > http://{addr}.
func resolveBaseURL(addr string) string {
	if v := envcompat.Getenv("GATEHOUSE_ADDR"); v != "" {
		return v
	}
	if app := envcompat.Getenv("FLY_APP_NAME"); app != "" {
		return "https://" + app + ".fly.dev"
	}
	return "http://" + addr
}

// buildLogger constructs the process-wide slog logger. Text handler to
// stderr keeps it readable in a terminal without a dependency bump.
func buildLogger(level slog.Level) *slog.Logger {
	return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))
}

var serverCmd = &cobra.Command{
	Use:   "server",
	Short: "Start a Gatehouse server",
	RunE: func(cmd *cobra.Command, args []string) error {
		port, _ := cmd.Flags().GetInt("port")
		host, _ := cmd.Flags().GetString("host")
		detach, _ := cmd.Flags().GetBool("detach")
		mitmPort, _ := cmd.Flags().GetInt("mitm-port")
		postgresPort, _ := cmd.Flags().GetInt("postgres-port")
		logLevelFlag, _ := cmd.Flags().GetString("log-level")
		logLevelChanged := cmd.Flags().Changed("log-level")
		maxRespBytes, _ := cmd.Flags().GetInt64("max-response-bytes")
		maxReqBytes, _ := cmd.Flags().GetInt64("max-request-bytes")
		addr := fmt.Sprintf("%s:%d", host, port)

		logLevel, err := resolveLogLevel(logLevelFlag, logLevelChanged)
		if err != nil {
			return err
		}
		window, err := startupRetryWindow(envcompat.Getenv)
		if err != nil {
			return err
		}
		startupRetry = window
		if err := checkShutdownSeconds(envcompat.Getenv); err != nil {
			return err
		}
		kdfUpgrade, _, err := crypto.KDFConfig()
		if err != nil {
			return err
		}
		if err := imagerule.SetRegistry(envcompat.Getenv(imagerule.RegistryEnv)); err != nil {
			return err
		}
		httpcatalog.EmailClaim.Store(envcompat.Getenv("GATEHOUSE_AUTOMATED_AUTH_EMAIL_CLAIM"))
		logger := buildLogger(logLevel)
		if err := checkFIPS(logger, fips140.Enabled(), kdfUpgrade); err != nil {
			return err
		}

		// --- Detached child path: read master key + initialized flag from stdin pipe ---
		if envcompat.Getenv("_GATEHOUSE_DETACHED") == "1" {
			return runDetachedChild(host, addr, mitmPort, postgresPort, logger, maxRespBytes, maxReqBytes)
		}

		// Pre-flight before unlocking the vault: don't make the user type a
		// master password just to learn the port is taken.
		if pid, err := pidfile.Read(); err == nil {
			if pid != os.Getpid() && pidfile.IsRunning(pid) {
				return fmt.Errorf("server is already running (PID %d). Use 'agent-vault server stop' to stop it first", pid)
			}
			_ = pidfile.Remove()
		}

		dbURL, changed, err := databaseURLWithChange()
		if err != nil {
			return err
		}
		reload := databaseURLReload()
		if flagURL, _ := cmd.Flags().GetString("database-url"); flagURL != "" {
			dbURL, reload, changed = flagURL, nil, nil
		}
		dbPath, err := store.DefaultDBPath()
		if err != nil && dbURL == "" {
			return fmt.Errorf("resolving db path: %w", err)
		}

		db, err := store.OpenStore(store.StoreConfig{
			DatabaseURL:        dbURL,
			SQLitePath:         dbPath,
			ReloadDatabaseURL:  reload,
			DatabaseURLChanged: changed,
		})
		if err != nil {
			return fmt.Errorf("opening store: %w", err)
		}
		defer func() { _ = db.Close() }()

		if dbURL != "" {
			if n, _ := db.CountUsers(context.Background()); n == 0 {
				if sqlitePath, err2 := store.DefaultDBPath(); err2 == nil {
					if _, err2 := os.Stat(sqlitePath); err2 == nil {
						fmt.Fprintln(cmd.OutOrStderr(),
							"warning: DATABASE_URL is set but the Postgres database has no users.",
							"If you have existing data in SQLite, run 'agent-vault migrate-db --to <url>' first.",
						)
					}
				}
			}
		}

		passwordStdin, _ := cmd.Flags().GetBool("password-stdin")
		interactive := !passwordStdin && envcompat.Getenv("GATEHOUSE_MASTER_PASSWORD") == ""

		masterKey, err := unlockOrSetup(cmd, db, passwordStdin)
		if err != nil {
			return err
		}

		// Check if owner account exists; create interactively if possible.
		ctx := context.Background()
		userCount, err := db.CountUsers(ctx)
		if err != nil {
			masterKey.Wipe()
			return fmt.Errorf("checking user count: %w", err)
		}
		initialized := userCount > 0

		if !initialized && interactive {
			if err := promptOwnerSetup(cmd, db, nil); err != nil {
				masterKey.Wipe()
				return err
			}
			initialized = true
		}

		if detach {
			var explicitLogLevel *string
			if logLevelChanged {
				explicitLogLevel = &logLevelFlag
			}
			return spawnDetached(cmd, masterKey, initialized, host, port, mitmPort, postgresPort, addr, explicitLogLevel, maxRespBytes, maxReqBytes)
		}

		// --- Foreground path ---
		defer masterKey.Wipe()
		baseURL := resolveBaseURL(addr)
		smtpCfg := notify.LoadSMTPConfig()
		_ = envcompat.Unsetenv("GATEHOUSE_SMTP_PASSWORD")
		notifier := notify.New(smtpCfg)
		srv := server.New(addr, db, masterKey.Key(), notifier, initialized, baseURL, logger)
		srv.SetSkillCLI(skillCLI)
		srv.AttachTelemetry(tel)
		shutdownLogs := attachLogSink(srv, db, logger)
		defer shutdownLogs()
		if err := attachServerExtensions(srv, host, mitmPort, postgresPort, masterKey.Key(), db, logger, maxRespBytes, maxReqBytes); err != nil {
			return err
		}
		captureServerStart(mitmPort, db.DialectName())
		return srv.Start()
	},
}

// tokenListenerReady reports whether a token listener has a valid port, the credential proxy and a PROXY header on the HTTP listener.
func tokenListenerReady(port string, credentialProxy, proxyHeader bool) bool {
	n, err := strconv.Atoi(port)
	return err == nil && n >= 1 && n <= 65535 && credentialProxy && proxyHeader
}

// attachMITMIfEnabled attaches the MITM proxy; CA init failures are non-fatal so the core HTTP server still runs.
func attachMITMIfEnabled(srv *server.Server, host string, mitmPort int, masterKey []byte, db store.Store, maxRespBytes, maxReqBytes int64, adapter *mitm.HeaderAdapter, resolver ...brokercore.SessionResolver) error {
	if mitmPort <= 0 {
		return nil
	}
	sessions := srv.SessionResolver()
	if len(resolver) > 0 {
		sessions = resolver[0]
	}
	// The fallback keeps every caller on online TokenReview; hiding Attest makes pool bindings refuse.
	switch mode := envcompat.Getenv("GATEHOUSE_WORKLOAD_ATTESTATION"); mode {
	case "":
	case "tokenreview":
		sessions = tokenReviewOnly{sessions}
	default:
		return fmt.Errorf("GATEHOUSE_WORKLOAD_ATTESTATION must be unset or tokenreview")
	}
	// Subagent requests are checked against their parent's live Pod, which the workload identity resolver reads.
	if adapter != nil {
		adapter.Sessions = sessionBinder(srv.CleanupStore(), sessions)
		if err := subagentsServable(adapter); err != nil {
			return err
		}
	}
	// Pool workers need a real peer address, which behind the in-Pod TLS
	// terminator only a PROXY header supplies; without it, keep token review.
	var attestor brokercore.Attestor
	var peerReader mitm.PeerReader
	if boolEnvValue("GATEHOUSE_MITM_PROXY_PROTOCOL") {
		attestor, _ = sessions.(brokercore.Attestor)
		peerReader = func(c net.Conn) (netip.Addr, error) { return brokercore.ReadProxyV1(c, c.RemoteAddr()) }
	}
	// Agent tokens are checked against the live catalog; without one the static-token listener would refuse everyone.
	var agentTokens agenttoken.Verifier
	gumloop, err := gumloopVerifier(envcompat.Getenv)
	if err != nil {
		return err
	}
	google, err := googleVerifier(envcompat.Getenv)
	if err != nil {
		return err
	}
	if envcompat.Getenv("GATEHOUSE_SERVICE_TOKEN_PORT") != "" && (adapter == nil || adapter.Catalog == nil) {
		return fmt.Errorf("GATEHOUSE_SERVICE_TOKEN_PORT needs the HTTP catalog")
	}
	agentTokens, err = agentTokenVerifier(adapter, gumloop, google)
	if err != nil {
		return err
	}
	var extraSANs []string
	if u, err := url.Parse(srv.BaseURL()); err == nil {
		if h := u.Hostname(); h != "" {
			extraSANs = []string{h}
		}
	}
	caOpts := ca.Options{ExtraSANs: extraSANs}
	if db.DialectName() == "postgres" {
		caOpts.Store = &caStoreAdapter{db: db}
	}
	caProv, err := newInterceptionCA(masterKey, caOpts, srv.Logger(), srv.CredentialProxyEnabled())
	if err != nil {
		if srv.CredentialProxyEnabled() {
			return fmt.Errorf("credential proxy CA initialization failed")
		}
		fmt.Fprintf(os.Stderr, "warning: transparent proxy disabled (CA init failed: %v); pass --mitm-port 0 to suppress\n", err)
		return nil
	}
	// A fleet replica drains its tunnels on SIGTERM; unset keeps the 5s stop.
	drainSeconds := min(intEnvValue("GATEHOUSE_SHUTDOWN_SECONDS"), maxShutdownSeconds)
	if drainSeconds > 0 {
		srv.SetShutdownTimeout(time.Duration(drainSeconds) * time.Second)
	}
	srv.AttachMITM(mitm.New(
		net.JoinHostPort(host, strconv.Itoa(mitmPort)),
		mitm.Options{
			CA:                    caProv,
			StrictCredentialProxy: srv.CredentialProxyEnabled(),
			DurableAudit:          requestlog.NewDurable(db),
			HeaderAdapter:         adapter,
			Sessions:              sessions,
			Attestor:              attestor,
			AgentTokens:           agentTokens,
			PeerReader:            peerReader,
			Credentials:           srv.CredentialProvider(),
			BaseURL:               srv.BaseURL(),
			Logger:                srv.Logger(),
			RateLimit:             srv.RateLimit(),
			LogSink:               srv.LogSink(),
			MaxResponseBytes:      maxRespBytes,
			MaxRequestBytes:       maxReqBytes,
			DrainTunnels:          drainSeconds > 0,
			// Pending or active credential-proxy tunnels per replica.
			MaxCredentialProxyTunnels: intEnvValue("GATEHOUSE_MITM_MAX_TUNNELS"),
			MaxIdleUpstreamConns:      intEnvValue("GATEHOUSE_MITM_MAX_IDLE_UPSTREAM_CONNS"),
			// Concurrent requests on one HTTP/2 tunnel (gRPC destinations).
			HTTP2MaxStreams: intEnvValue("GATEHOUSE_MITM_HTTP2_MAX_STREAMS"),
			// Retry-After when an identity check could not complete.
			IdentityRetrySeconds: intEnvValue("GATEHOUSE_MITM_IDENTITY_RETRY_SECONDS"),
		},
	))
	return nil
}

// newInterceptionCA loads or creates the interception CA; in credential-proxy mode it logs the public root once so the trust certificate can be recorded.
func newInterceptionCA(masterKey []byte, opts ca.Options, logger *slog.Logger, credentialProxy bool) (*ca.SoftCA, error) {
	caProv, err := ca.New(masterKey, opts)
	if err != nil {
		return nil, err
	}
	if credentialProxy {
		logInterceptionCA(logger, caProv.RootPEM())
		logBrowserCA(logger, caProv.BrowserCAPEM())
	}
	return caProv, nil
}

// logBrowserCA logs the browser CA's public key hash (for --ignore-certificate-errors-spki-list) and its PEM.
func logBrowserCA(logger *slog.Logger, browserPEM []byte) {
	block, rest := pem.Decode(browserPEM)
	if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
		logger.Warn("browser CA is not a single certificate; not logged", "event", "mitm-browser-ca")
		return
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		logger.Warn("browser CA does not parse; not logged", "event", "mitm-browser-ca")
		return
	}
	spki := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	logger.Info("browser CA", "event", "mitm-browser-ca", "spki_sha256", base64.StdEncoding.EncodeToString(spki[:]), "pem", string(browserPEM))
}

// logInterceptionCA logs the root's SHA-256 and exact PEM, only a single CERTIFICATE block so no key can reach the log.
func logInterceptionCA(logger *slog.Logger, rootPEM []byte) {
	block, rest := pem.Decode(rootPEM)
	if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
		logger.Warn("interception CA root is not a single certificate; not logged", "event", "mitm-ca")
		return
	}
	sum := sha256.Sum256(block.Bytes)
	logger.Info("interception CA", "event", "mitm-ca", "sha256", hex.EncodeToString(sum[:]), "pem", string(rootPEM))
}

// attachProxyCertificates lets shared proxies in another cluster request serving certificates on the cross-cluster listener, signed by a Vault PKI role limited to their names.
// Set all of GATEHOUSE_PROXY_PKI_MOUNT, _PKI_ROLE and _CERT_NAMES, or none; _CERT_TTL defaults to 24h.
func attachProxyCertificates(srv *server.Server, resolver *workloadidentity.Resolver, logger *slog.Logger, getenv func(string) string) error {
	mount, role, names := getenv("GATEHOUSE_PROXY_PKI_MOUNT"), getenv("GATEHOUSE_PROXY_PKI_ROLE"), getenv("GATEHOUSE_PROXY_CERT_NAMES")
	if mount == "" && role == "" && names == "" && getenv("GATEHOUSE_PROXY_CERT_TTL") == "" {
		return nil
	}
	if mount == "" || role == "" || names == "" {
		return fmt.Errorf("proxy certificates need GATEHOUSE_PROXY_PKI_MOUNT, GATEHOUSE_PROXY_PKI_ROLE and GATEHOUSE_PROXY_CERT_NAMES")
	}
	if getenv("GATEHOUSE_CROSS_CLUSTER_PORT") == "" || resolver == nil || srv.HashicorpClient() == nil {
		return fmt.Errorf("proxy certificates need the cross-cluster listener, workload identity and Vault")
	}
	ttl := proxycert.MaxTTL
	if raw := getenv("GATEHOUSE_PROXY_CERT_TTL"); raw != "" {
		parsed, err := time.ParseDuration(raw)
		if err != nil {
			return fmt.Errorf("GATEHOUSE_PROXY_CERT_TTL must be a duration such as 24h")
		}
		ttl = parsed
	}
	var list []string
	for _, name := range strings.Split(names, ",") {
		if name = strings.TrimSpace(name); name != "" {
			list = append(list, name)
		}
	}
	// Every certificate issued is a row in the signed audit trail, so none issues without it.
	chain, err := sharedAuditChain(context.Background(), srv.HashicorpClient(), srv.CleanupStore(), getenv, logger)
	if err != nil {
		return err
	}
	if chain == nil {
		return fmt.Errorf("proxy certificates need the signed audit trail (GATEHOUSE_AUDIT_CHAIN)")
	}
	// Issuance per proxy binding: GATEHOUSE_PROXY_CERT_PER_HOUR and _CERT_BURST (default 1,000 each).
	return srv.EnableProxyCertificates(&proxycert.Issuer{Mount: mount, Role: role, Names: list, TTL: ttl,
		Signer: srv.HashicorpClient(), Verifier: resolver, Audit: chain, Logger: logger,
		PerHour: intEnvValue("GATEHOUSE_PROXY_CERT_PER_HOUR"), Burst: intEnvValue("GATEHOUSE_PROXY_CERT_BURST")})
}

// attachProxyActivity keeps shared proxies' Sandbox activity in the shared store so the idle janitor's view outlives any proxy replica.
// Tuned by GATEHOUSE_PROXY_ACTIVITY_RETENTION (default 24h), _MAX_ROWS and _MAX_STREAMS.
func attachProxyActivity(srv *server.Server, resolver *workloadidentity.Resolver, db store.Store, logger *slog.Logger, getenv func(string) string) error {
	raw := getenv("GATEHOUSE_PROXY_ACTIVITY_RETENTION")
	if getenv("GATEHOUSE_CROSS_CLUSTER_PORT") == "" || resolver == nil {
		if raw != "" {
			return fmt.Errorf("GATEHOUSE_PROXY_ACTIVITY_RETENTION needs the cross-cluster listener and workload identity")
		}
		return nil
	}
	activityStore, ok := db.(proxyactivity.Store)
	if !ok {
		return fmt.Errorf("proxy activity needs the SQL store")
	}
	retention := 24 * time.Hour
	if raw != "" {
		parsed, err := time.ParseDuration(raw)
		if err != nil {
			return fmt.Errorf("GATEHOUSE_PROXY_ACTIVITY_RETENTION must be a duration such as 24h")
		}
		retention = parsed
	}
	maxRows := 0
	if raw := getenv("GATEHOUSE_PROXY_ACTIVITY_MAX_ROWS"); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 1 {
			return fmt.Errorf("GATEHOUSE_PROXY_ACTIVITY_MAX_ROWS must be a positive whole number")
		}
		maxRows = parsed
	}
	maxStreams := 0
	if raw := getenv("GATEHOUSE_PROXY_ACTIVITY_MAX_STREAMS"); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 1 {
			return fmt.Errorf("GATEHOUSE_PROXY_ACTIVITY_MAX_STREAMS must be a positive whole number")
		}
		maxStreams = parsed
	}
	return srv.EnableProxyActivity(&proxyactivity.Service{Store: activityStore, Identifier: proxyIdentifier{resolver}, Retention: retention,
		MaxRows: maxRows, MaxStreams: maxStreams, Logger: logger})
}

type proxyIdentifier struct{ r *workloadidentity.Resolver }

func (p proxyIdentifier) IdentifyProxy(ctx context.Context, token string, peer netip.Addr) (proxyactivity.Identity, error) {
	id, err := p.r.IdentifyProxy(ctx, token, peer)
	return proxyactivity.Identity{Scope: id.Scope, Namespaces: id.Namespaces}, err
}

// attachServerExtensions wires optional subsystems (MITM, Infisical) onto srv.
// Both bootstrap paths (foreground and detached child) call this.
func attachServerExtensions(srv *server.Server, host string, mitmPort, postgresPort int, masterKey []byte, db store.Store, logger *slog.Logger, maxRespBytes, maxReqBytes int64) (err error) {
	if err := attachPersonSignIn(srv, envcompat.Getenv); err != nil {
		return err
	}
	// Checkpoints stop once the sessions drain; the Cloud Logging copy closes after Vault logout so the last rows reach it.
	srv.AttachShutdown(stopAuditCheckpoints)
	srv.AttachFinalShutdown(closeAuditCloudLog)
	auditHealth(srv.AttachReadiness, srv.AttachLiveness)
	strictMode := false
	if raw := envcompat.Getenv("GATEHOUSE_CREDENTIAL_PROXY"); raw != "" {
		var err error
		strictMode, err = strconv.ParseBool(raw)
		if err != nil {
			return fmt.Errorf("GATEHOUSE_CREDENTIAL_PROXY must be true or false")
		}
	}
	if strictMode {
		listenHost := host
		if listenHost == "localhost" {
			listenHost = "127.0.0.1"
		}
		listenIP := net.ParseIP(listenHost)
		if listenIP == nil || !listenIP.IsLoopback() {
			return fmt.Errorf("credential proxy requires loopback listeners behind a verified TLS transport")
		}
		if envcompat.Getenv("GATEHOUSE_WORKLOAD_IDENTITY_FILE") == "" {
			return fmt.Errorf("credential proxy requires workload identity configuration")
		}
		if boolEnvValue("VAULT_SKIP_VERIFY") {
			return fmt.Errorf("credential proxy forbids VAULT_SKIP_VERIFY")
		}
		if mitmPort <= 0 {
			return fmt.Errorf("credential proxy requires its HTTP proxy listener")
		}
		vaultURL, err := url.Parse(envcompat.Getenv("VAULT_ADDR"))
		if err != nil || vaultURL.Host == "" || vaultURL.User != nil {
			return fmt.Errorf("credential proxy requires a valid Vault address")
		}
		ip := net.ParseIP(vaultURL.Hostname())
		if vaultURL.Scheme != "https" && (vaultURL.Scheme != "http" || ip == nil || !ip.IsLoopback()) {
			return fmt.Errorf("credential proxy requires Vault TLS; HTTP is allowed only on a loopback IP for local fixtures")
		}
		srv.EnableCredentialProxy()
	}
	if port := envcompat.Getenv("GATEHOUSE_CROSS_CLUSTER_PORT"); port != "" {
		// Agents in another cluster arrive behind a TLS front that names the source in a PROXY header; both protocol listeners must trust it.
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 || !srv.CredentialProxyEnabled() || !boolEnvValue("GATEHOUSE_MITM_PROXY_PROTOCOL") ||
			(postgresPort > 0 && !boolEnvValue("GATEHOUSE_DB_PROXY_PROTOCOL")) {
			return fmt.Errorf("GATEHOUSE_CROSS_CLUSTER_PORT needs a port, the credential proxy and PROXY headers on both protocol listeners")
		}
		if err := srv.EnableCrossCluster(net.JoinHostPort("127.0.0.1", port)); err != nil {
			return err
		}
		if err := srv.SetCrossClusterLimits(server.CrossClusterLimits{
			Pending:     intEnvValue("GATEHOUSE_CROSS_CLUSTER_MAX_PENDING"),
			Open:        intEnvValue("GATEHOUSE_CROSS_CLUSTER_MAX_CONNS"),
			Certificate: intEnvValue("GATEHOUSE_CROSS_CLUSTER_MAX_CERT_CONNS"),
		}); err != nil {
			return err
		}
	}
	if port := envcompat.Getenv("GATEHOUSE_STATIC_TOKEN_PORT"); port != "" {
		// Agents with no Kubernetes identity arrive behind a TLS front that names the source in a PROXY header and prove themselves with a per-agent catalog token.
		if !tokenListenerReady(port, srv.CredentialProxyEnabled(), boolEnvValue("GATEHOUSE_MITM_PROXY_PROTOCOL")) {
			return fmt.Errorf("GATEHOUSE_STATIC_TOKEN_PORT needs a port, the credential proxy and a PROXY header on the HTTP listener")
		}
		if err := srv.EnableStaticToken(net.JoinHostPort("127.0.0.1", port)); err != nil {
			return err
		}
	}
	if port := envcompat.Getenv("GATEHOUSE_SERVICE_TOKEN_PORT"); port != "" {
		// A service's own Pods arrive behind a TLS front that names the source in a PROXY header; only this listener admits their token.
		if !tokenListenerReady(port, srv.CredentialProxyEnabled(), boolEnvValue("GATEHOUSE_MITM_PROXY_PROTOCOL")) {
			return fmt.Errorf("GATEHOUSE_SERVICE_TOKEN_PORT needs a port, the credential proxy and a PROXY header on the HTTP listener")
		}
		if err := srv.EnableServiceToken(net.JoinHostPort("127.0.0.1", port)); err != nil {
			return err
		}
	}
	if port := envcompat.Getenv("GATEHOUSE_SIGNED_TOKEN_PORT"); port != "" {
		// CI jobs arrive behind a TLS front; this listener admits only a signed-token harness ID token.
		if !tokenListenerReady(port, srv.CredentialProxyEnabled(), boolEnvValue("GATEHOUSE_MITM_PROXY_PROTOCOL")) {
			return fmt.Errorf("GATEHOUSE_SIGNED_TOKEN_PORT needs a port, the credential proxy and a PROXY header on the HTTP listener")
		}
		if err := srv.EnableSignedToken(net.JoinHostPort("127.0.0.1", port)); err != nil {
			return err
		}
	}
	sessions := srv.SessionResolver()
	var proxyIdentity workloadidentity.Config
	var proxyResolver *workloadidentity.Resolver
	if path := envcompat.Getenv("GATEHOUSE_WORKLOAD_IDENTITY_FILE"); path != "" {
		config, err := workloadidentity.LoadConfig(path)
		if err != nil {
			return err
		}
		// Pool bindings without IDs get their pool's agent and vault here, so a deployment with no signed-in owner can run its pools.
		config, err = workloadidentity.ProvisionPools(context.Background(), config, db, logger)
		if err != nil {
			return err
		}
		resolver, err := workloadidentity.New(config, db)
		if err != nil {
			return err
		}
		resolver.SetLogger(logger)
		sessions = resolver
		proxyIdentity = config
		proxyResolver = resolver
	}
	// Armed after the settings checks above, so a bad setting fails before anything answers probes.
	if wait := startVaultWait(srv.Addr(), postgresPort, logger); wait != nil {
		defer func() {
			if err == nil && wait.wasInterrupted() {
				err = errors.New("interrupted while waiting for Vault")
			}
			if err != nil {
				wait.Close()
				return
			}
			wait.Handoff(srv)
		}()
	}
	attachInfisicalIfConfigured(srv, logger)
	attachHashicorpIfConfigured(srv, logger)
	if srv.CredentialProxyEnabled() && srv.HashicorpClient() == nil {
		return fmt.Errorf("credential proxy requires a working HashiCorp Vault client")
	}
	// The HTTP header adapter reads keys through the HashiCorp client, so attach the MITM proxy after it.
	adapter, err := httpHeaderAdapter(context.Background(), srv, envcompat.Getenv)
	if err != nil {
		return fmt.Errorf("http header adapter: %w", err)
	}
	if proxyResolver != nil && adapter != nil {
		proxyResolver.SetProfiles(catalogProfiles(adapter.Catalog))
		proxyResolver.SetNamespaces(catalogNamespaces{adapter.Catalog})
	}
	if err := attachProxyCertificates(srv, proxyResolver, logger, envcompat.Getenv); err != nil {
		return err
	}
	if err := attachProxyActivity(srv, proxyResolver, db, logger, envcompat.Getenv); err != nil {
		return err
	}
	if err := attachMITMIfEnabled(srv, host, mitmPort, masterKey, db, maxRespBytes, maxReqBytes, adapter, sessions); err != nil {
		return err
	}
	// The postgres broker needs the HashiCorp client, so attach it after attachHashicorpIfConfigured.
	if err := attachPostgresBrokerIfEnabled(srv, host, postgresPort, logger, sessions); err != nil {
		return err
	}
	stopMetrics, err := metrics.Serve(envcompat.Getenv(metrics.EnvAddr), boolEnvValue(metrics.EnvAllowRemote), metrics.Default, logger)
	if err != nil {
		return err
	}
	srv.AttachShutdown(stopMetrics)
	if envcompat.Getenv(metrics.EnvAddr) != "" && !boolEnvValue("GATEHOUSE_AUDIT_CHAIN") {
		logger.Warn("metrics endpoint is on but the audit chain is off; it will report no calls")
	}
	observerPort, err := cleanupObserverPort(envcompat.Getenv("GATEHOUSE_CLEANUP_OBSERVER_FILE"), envcompat.Getenv("GATEHOUSE_CLEANUP_OBSERVER_PORT"))
	if err != nil {
		return err
	}
	if path := envcompat.Getenv("GATEHOUSE_CLEANUP_OBSERVER_FILE"); path != "" {
		observer, err := workloadidentity.LoadConfig(path)
		if err != nil {
			return err
		}
		if err := workloadidentity.ValidateObserverSeparation(observer, proxyIdentity); err != nil {
			return err
		}
		identity, err := workloadidentity.NewObserver(observer)
		if err != nil {
			return err
		}
		var grants []runtimestatus.Grants
		if proxyResolver != nil {
			grants = append(grants, proxyResolver.BindingsAuthorized)
		}
		if err := srv.EnableCleanupObserver(identity.Authorize, observerPort, grants...); err != nil {
			return err
		}
	}
	return nil
}

// attachPostgresBrokerIfEnabled wires the PostgreSQL broker listener when enabled; upstream dials go through netguard.
func attachPostgresBrokerIfEnabled(srv *server.Server, host string, postgresPort int, logger *slog.Logger, resolver ...brokercore.SessionResolver) error {
	if postgresPort <= 0 {
		return nil
	}
	services, err := server.LoadDatabaseServices(envcompat.Getenv)
	if err != nil {
		return fmt.Errorf("postgres broker: %w", err)
	}
	// Explicit enablement lets an operator start with an empty store and add the first database at runtime.
	if !boolEnvValue("GATEHOUSE_DB_BROKER") && len(services) == 0 {
		logger.Debug("postgres broker disabled: set GATEHOUSE_DB_BROKER=1 or configure GATEHOUSE_DB_SERVICES")
		return nil
	}
	// A broker that was asked for but has no Vault login fails startup instead of reporting ready with no way to mint.
	client := srv.HashicorpClient()
	if client == nil {
		return fmt.Errorf("postgres broker requires a working HashiCorp Vault client (set VAULT_ADDR)")
	}
	if host == "localhost" {
		host = "127.0.0.1"
	}
	if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("postgres broker requires --host to be a loopback IP; use a local sidecar or authenticated tunnel")
	}
	if seeded, err := srv.SeedDatabaseServices(context.Background(), services); err != nil {
		return fmt.Errorf("postgres broker: %w", err)
	} else if seeded > 0 {
		logger.Info("postgres broker: seeded database services from config", slog.Int("count", seeded))
	}
	sessions := srv.SessionResolver()
	if len(resolver) > 0 {
		sessions = resolver[0]
	}
	// The fallback keeps every caller on online TokenReview; hiding Attest makes pool bindings refuse.
	switch mode := envcompat.Getenv("GATEHOUSE_WORKLOAD_ATTESTATION"); mode {
	case "":
	case "tokenreview":
		sessions = tokenReviewOnly{sessions}
	default:
		return fmt.Errorf("GATEHOUSE_WORKLOAD_ATTESTATION must be unset or tokenreview")
	}
	opts := pgproxy.Options{
		Auth:      server.NewAgentAuthAdapter(sessions),
		Databases: srv.DatabaseResolver(),
		Leases:    server.NewVaultLeaseMinter(client),
		Dialer:    netguard.SafeDialContext(netguard.AllowPrivateFromEnv()),
		Logger:    logger,
	}
	if catalog, err := brokerCatalog(context.Background(), client, srv.CleanupStore(), srv.AttachReadiness, envcompat.Getenv, logger); err != nil {
		return fmt.Errorf("postgres broker catalog: %w", err)
	} else if catalog != nil {
		authz, err := loadAuthorization(envcompat.Getenv)
		if err != nil {
			return fmt.Errorf("postgres broker authorization: %w", err)
		}
		opts.Databases = server.NewCatalogDatabaseResolver(catalog, authz.verifier(), authz.entitlements, sessionBinder(srv.CleanupStore(), sessions))
		// Graph databases (Bolt) arrive on this listener too.
		opts.Graphs = server.NewCatalogGraphResolver(catalog, authz.verifier(), authz.entitlements, sessionBinder(srv.CleanupStore(), sessions))
		opts.GraphLogins = server.NewVaultGraphLogins(&httpcatalog.Keys{Vault: client.Logical()})
	}
	if v := intEnvValue("GATEHOUSE_BOLT_MAX_MESSAGE_BYTES"); v > 0 {
		opts.MaxBoltMessageBytes = v
	}
	if chain, err := sharedAuditChain(context.Background(), client, srv.CleanupStore(), envcompat.Getenv, logger); err != nil {
		return fmt.Errorf("postgres broker audit: %w", err)
	} else if chain != nil {
		opts.Audit = chain
	}
	if decoys, err := decoySource(context.Background(), client, envcompat.Getenv, logger); err != nil {
		return fmt.Errorf("postgres broker decoys: %w", err)
	} else if decoys != nil {
		opts.Decoys = decoys
	}
	if srv.CredentialProxyEnabled() {
		minter, err := server.NewDurableVaultLeaseMinter(context.Background(), client, srv.CleanupStore())
		if err != nil {
			return fmt.Errorf("postgres durable cleanup initialization failed: %w", err)
		}
		opts.Leases = minter
		srv.AttachDatabaseCleanup(minter)
		// Per-Pod caps hold across every replica sharing this store.
		opts.Sessions = server.NewSessionLedger(srv.CleanupStore(), minter)
	}
	// Each database's ceiling is its catalog entry's maxConns (default GATEHOUSE_DB_DEFAULT_DATABASE_CONNS, 50); MaxConns only bounds the broker across all of them.
	if v := intEnvValue("GATEHOUSE_DB_MAX_CONNS"); v > 0 {
		opts.MaxConns = v
	}
	if v := intEnvValue("GATEHOUSE_DB_DEFAULT_DATABASE_CONNS"); v > 0 {
		opts.DefaultDatabaseConns = v
	}
	if v := intEnvValue("GATEHOUSE_DB_MAX_LEASES_PER_ACTOR"); v > 0 {
		opts.MaxLeasesPerActor = v
	}
	if v := intEnvValue("GATEHOUSE_DB_MAX_LEASES_PER_AGENT"); v > 0 {
		opts.MaxLeasesPerAgent = v
	}
	// MaxPendingConns bounds accepted-but-not-serving connections; at the bound, further connections wait in the listen backlog until stalled sockets are reclaimed at StartupTimeout.
	if v := intEnvValue("GATEHOUSE_DB_MAX_PENDING_CONNS"); v > 0 {
		opts.MaxPendingConns = v
	}
	if err := applyAdmissionSettings(&opts, envcompat.Getenv); err != nil {
		return err
	}
	// The PROXY header names the worker's address for pool admission; only the in-Pod TLS terminator may send it, so it is refused off loopback.
	if boolEnvValue("GATEHOUSE_DB_PROXY_PROTOCOL") {
		if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
			return fmt.Errorf("GATEHOUSE_DB_PROXY_PROTOCOL requires a loopback PostgreSQL listener")
		}
		opts.TrustProxyHeader = true
	}
	tlsAddr, certFile, keyFile, err := postgresTLSSettings(envcompat.Getenv, host)
	if err != nil {
		return err
	}
	// Transaction-mode multiplexing: sessions share server connections and one rotating credential per pool and database; MaxConns caps client sessions.
	if boolEnvValue("GATEHOUSE_DB_POOLING") {
		opts.Pool = &pgproxy.PoolOptions{Replicas: intEnvValue("GATEHOUSE_DB_POOL_REPLICAS"), DefaultBudget: firstPositive(intEnvValue("GATEHOUSE_DB_POOL_BUDGET"), intEnvValue("GATEHOUSE_DB_DEFAULT_DATABASE_CONNS")),
			QueueFactor: intEnvValue("GATEHOUSE_DB_POOL_QUEUE_FACTOR"), QueueWait: time.Duration(intEnvValue("GATEHOUSE_DB_POOL_QUEUE_WAIT_MS")) * time.Millisecond,
			DrainSessions: intEnvValue("GATEHOUSE_SHUTDOWN_SECONDS") > 0}
	}
	srv.AttachPostgresBroker(pgproxy.New(net.JoinHostPort(host, strconv.Itoa(postgresPort)), opts))
	if tlsAddr != "" {
		return srv.EnablePostgresTLS(tlsAddr, certFile, keyFile)
	}
	return nil
}

// postgresTLSSettings reads the broker's own TLS listener (GATEHOUSE_DB_TLS_PORT, _TLS_CERT_FILE, _TLS_KEY_FILE), which replaces an in-Pod TLS front
// and cannot be combined with the PROXY header.
func postgresTLSSettings(getenv func(string) string, host string) (addr, certFile, keyFile string, err error) {
	port, certFile, keyFile := getenv("GATEHOUSE_DB_TLS_PORT"), getenv("GATEHOUSE_DB_TLS_CERT_FILE"), getenv("GATEHOUSE_DB_TLS_KEY_FILE")
	if port == "" {
		if certFile != "" || keyFile != "" {
			return "", "", "", fmt.Errorf("GATEHOUSE_DB_TLS_CERT_FILE and GATEHOUSE_DB_TLS_KEY_FILE need GATEHOUSE_DB_TLS_PORT")
		}
		return "", "", "", nil
	}
	n, convErr := strconv.Atoi(port)
	if convErr != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port {
		return "", "", "", fmt.Errorf("GATEHOUSE_DB_TLS_PORT must be a port from 1 to 65535")
	}
	if certFile == "" || keyFile == "" {
		return "", "", "", fmt.Errorf("GATEHOUSE_DB_TLS_PORT needs GATEHOUSE_DB_TLS_CERT_FILE and GATEHOUSE_DB_TLS_KEY_FILE")
	}
	if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
		return "", "", "", fmt.Errorf("GATEHOUSE_DB_TLS_PORT requires a loopback PostgreSQL listener")
	}
	if proxyHeader, _ := strconv.ParseBool(getenv("GATEHOUSE_DB_PROXY_PROTOCOL")); proxyHeader || getenv("GATEHOUSE_CROSS_CLUSTER_PORT") != "" {
		return "", "", "", fmt.Errorf("GATEHOUSE_DB_TLS_PORT replaces the TLS front's PROXY header; unset GATEHOUSE_DB_PROXY_PROTOCOL and GATEHOUSE_CROSS_CLUSTER_PORT")
	}
	return net.JoinHostPort("0.0.0.0", port), certFile, keyFile, nil
}

func firstPositive(values ...int) int {
	for _, v := range values {
		if v > 0 {
			return v
		}
	}
	return 0
}

// applyAdmissionSettings reads admission's concurrency, capacity wait and session-ledger deadline; a malformed value fails startup.
func applyAdmissionSettings(opts *pgproxy.Options, getenv func(string) string) error {
	if raw := getenv("GATEHOUSE_DB_ADMISSION_CONCURRENCY"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 {
			return fmt.Errorf("GATEHOUSE_DB_ADMISSION_CONCURRENCY must be a whole number of at least 1")
		}
		opts.AdmissionConcurrency = n
	}
	for name, field := range map[string]*time.Duration{
		"GATEHOUSE_DB_ADMISSION_TIMEOUT": &opts.AdmissionTimeout,
		"GATEHOUSE_DB_LEDGER_TIMEOUT":    &opts.LedgerTimeout,
	} {
		if raw := getenv(name); raw != "" {
			d, err := time.ParseDuration(raw)
			if err != nil || d <= 0 {
				return fmt.Errorf("%s must be a positive duration such as 2s", name)
			}
			*field = d
		}
	}
	return nil
}

// tokenReviewOnly exposes only ResolveForProxy, hiding a resolver's Attest.
type tokenReviewOnly struct{ brokercore.SessionResolver }

func boolEnvValue(key string) bool {
	if raw := envcompat.Getenv(key); raw != "" {
		if b, err := strconv.ParseBool(raw); err == nil {
			return b
		}
	}
	return false
}

// maxShutdownSeconds keeps a drain, the 5 s database cleanup and the 5 s Vault revoke inside a 75 s grace; a preStop pause spends the same grace, so set a shorter drain.
const maxShutdownSeconds = 65

// checkShutdownSeconds refuses a drain the Pod's grace cannot hold, or the kubelet kills the broker before the Vault logins are revoked.
func checkShutdownSeconds(getenv func(string) string) error {
	raw := getenv("GATEHOUSE_SHUTDOWN_SECONDS")
	if raw == "" {
		return nil
	}
	if n, err := strconv.Atoi(raw); err != nil || n < 0 || n > maxShutdownSeconds {
		return fmt.Errorf("GATEHOUSE_SHUTDOWN_SECONDS must be 0 to %d", maxShutdownSeconds)
	}
	return nil
}

// envRequireFIPS makes startup refuse unless Go's FIPS 140-3 mode and GATEHOUSE_KDF_UPGRADE are both on.
const envRequireFIPS = "GATEHOUSE_REQUIRE_FIPS"

// checkFIPS logs whether FIPS 140-3 mode is on and, with GATEHOUSE_REQUIRE_FIPS=true, refuses a start without it or the KDF upgrade.
func checkFIPS(logger *slog.Logger, fipsMode, kdfUpgrade bool) error {
	require, err := strictBoolEnv(envRequireFIPS)
	if err != nil {
		return err
	}
	logger.Info("FIPS 140-3 mode", "enabled", fipsMode, "required", require)
	switch {
	case require && !fipsMode:
		return fmt.Errorf("%s is true but Go FIPS 140-3 mode is off (build with GOFIPS140 and do not set GODEBUG=fips140=off); refusing to start", envRequireFIPS)
	case require && !kdfUpgrade:
		return fmt.Errorf("%s is true but %s is not; set %s=true or the broker writes Argon2id, which is not FIPS-approved; refusing to start", envRequireFIPS, crypto.KDFUpgradeEnv, crypto.KDFUpgradeEnv)
	}
	return nil
}

func intEnvValue(key string) int {
	if raw := envcompat.Getenv(key); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			return n
		}
	}
	return 0
}

// attachInfisicalIfConfigured wires the Infisical client; the SDK login ignores ctx, so the 10s deadline uses time.After.
func attachInfisicalIfConfigured(srv *server.Server, logger *slog.Logger) {
	if envcompat.Getenv("INFISICAL_URL") == "" {
		return
	}
	type result struct {
		c   *infisical.Client
		err error
	}
	done := make(chan result, 1)
	go func() {
		c, err := infisical.NewClient(context.Background(), logger)
		done <- result{c, err}
	}()
	select {
	case r := <-done:
		if r.err != nil {
			logger.Warn("infisical client unavailable; external-store vaults will not refresh",
				slog.String("err", r.err.Error()))
			return
		}
		srv.AttachInfisical(r.c)
	case <-time.After(10 * time.Second):
		logger.Warn("infisical client login exceeded 10s deadline; continuing without external store")
	}
}

// attachHashicorpIfConfigured logs in to Vault when VAULT_ADDR is set, retrying a failed login at startup.
func attachHashicorpIfConfigured(srv *server.Server, logger *slog.Logger) {
	if envcompat.Getenv("VAULT_ADDR") == "" {
		return
	}
	var client *hashicorp.Client
	err := retryAtStartup(logger, "vault login", func() error {
		c, err := boundedAttempt(10*time.Second, func(ctx context.Context) (*hashicorp.Client, error) {
			return newHashicorpClient(ctx, logger)
		}, func(late *hashicorp.Client) {
			closeCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			late.CloseContext(closeCtx)
		})
		if err != nil && !retryableVaultLogin(err) {
			return stopRetrying{err}
		}
		client = c
		return err
	})
	var stop stopRetrying
	if errors.As(err, &stop) {
		err = stop.err
	}
	if err != nil {
		logger.Warn("hashicorp client unavailable; external-store vaults will not refresh",
			slog.String("err", err.Error()))
		return
	}
	srv.AttachHashicorp(client)
	srv.AttachReadiness("vault-login", client.Ready)
}

// newHashicorpClient is hashicorp.NewClient, replaced in tests.
var newHashicorpClient = hashicorp.NewClient

// retryableVaultLogin is false for a missing or invalid auth setting, which no retry fixes.
func retryableVaultLogin(err error) bool {
	return !errors.Is(err, hashicorp.ErrNotConfigured) && !errors.Is(err, hashicorp.ErrNoAuthMethod) && !errors.Is(err, hashicorp.ErrInvalidAuthConfig)
}

// attachLogSink wires batched request logging and retention; the returned func flushes on shutdown.
func attachLogSink(srv *server.Server, db store.Store, logger *slog.Logger) func() {
	sink := requestlog.NewBatchSink(db, logger, requestlog.BatchSinkConfig{})
	srv.AttachLogSink(sink)

	retentionCtx, cancelRetention := context.WithCancel(context.Background()) // #nosec G118 -- returned shutdown closure owns cancellation.
	go requestlog.RunRetention(retentionCtx, db, logger)

	return func() {
		cancelRetention()
		flushCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := sink.Close(flushCtx); err != nil {
			fmt.Fprintf(os.Stderr, "warning: request_log sink flush: %v\n", err)
		}
	}
}

// promptOwnerSetup interactively creates the owner account.
// masterPassword is optional — if provided, the admin password is checked against it.
func promptOwnerSetup(cmd *cobra.Command, db store.Store, masterPassword []byte) error {
	fmt.Fprintln(cmd.OutOrStderr(), boldText("Create owner account:"))

	email, err := auth.PromptEmail("  Admin email: ")
	if err != nil {
		return fmt.Errorf("email input: %w", err)
	}

	pw, err := auth.PromptNewPassword("  Admin password: ", "  Confirm admin password: ")
	if err != nil {
		return fmt.Errorf("password input: %w", err)
	}

	if len(pw) < 8 {
		return fmt.Errorf("admin password must be at least 8 characters")
	}

	if masterPassword != nil && string(pw) == string(masterPassword) {
		return fmt.Errorf("admin password must be different from the master password")
	}

	hash, salt, kdfP, err := auth.HashUserPassword(pw)
	crypto.WipeBytes(pw)
	if err != nil {
		return fmt.Errorf("hashing password: %w", err)
	}

	// Get the default vault so the owner is granted admin access on it.
	vault, err := db.GetVault(context.Background(), "default")
	if err != nil {
		return fmt.Errorf("looking up default vault: %w", err)
	}

	if _, err := db.RegisterFirstUser(context.Background(), email, hash, salt, vault.ID, kdfP.Time, kdfP.Memory, kdfP.Threads, kdfP.Algorithm); err != nil {
		return fmt.Errorf("creating owner account: %w", err)
	}

	fmt.Fprintf(cmd.OutOrStdout(), "%s Owner account created for %s\n", successText("✓"), email)
	return nil
}

// unlockOrSetup resolves the master password (env, then stdin, then prompt) and returns the DEK; no password means passwordless.
func unlockOrSetup(cmd *cobra.Command, db store.Store, passwordStdin bool) (*auth.MasterKey, error) {
	// 0. GATEHOUSE_MASTER_KEY_KMS: KMS first, the password only as switch-over input or break-glass
	if w, err := kmsWrapperFromEnv(context.Background()); err != nil {
		return nil, err
	} else if w != nil {
		return unlockOrSetupKMS(cmd, db, w, passwordStdin)
	}

	// 1. GATEHOUSE_MASTER_PASSWORD envvar (highest priority, for containerized/cloud deployments)
	envPw := envcompat.Getenv("GATEHOUSE_MASTER_PASSWORD")
	_ = envcompat.Unsetenv("GATEHOUSE_MASTER_PASSWORD")
	if envPw != "" {
		return unlockOrSetupWithPassword(db, []byte(envPw))
	}

	// 2. --password-stdin (non-interactive, single attempt)
	if passwordStdin {
		password, err := readPasswordFromStdin()
		if err != nil {
			return nil, err
		}
		return unlockOrSetupWithPassword(db, password)
	}

	// 3. Interactive prompt
	ctx := context.Background()
	record, err := db.GetMasterKeyRecord(ctx)
	if err != nil {
		return nil, fmt.Errorf("checking master key: %w", err)
	}

	if record == nil {
		// First-time setup — prompt with confirmation, allow empty for passwordless
		fmt.Fprintln(cmd.OutOrStderr(), boldText("Setting up for the first time."))
		pw, err := auth.PromptNewPassword(
			"Enter master password (leave empty for passwordless): ",
			"Confirm master password: ",
		)
		if err != nil {
			return nil, fmt.Errorf("password input: %w", err)
		}
		return setupMasterKey(db, pw)
	}

	if record.KMSWrappedDEK != nil && record.DEKCiphertext == nil {
		return nil, errKMSOnly(record)
	}
	breakGlass, err := kmsGateWithoutKMS(record)
	if err != nil {
		return nil, err
	}

	// Existing record — check if passwordless
	if record.DEKPlaintext != nil {
		verRec := buildVerificationRecord(record)
		mk, err := auth.UnlockPasswordless(verRec)
		if err != nil {
			return nil, fmt.Errorf("unlocking (passwordless): %w", err)
		}
		return mk, nil
	}

	// Password-protected — interactive unlock, up to 3 attempts
	verRec := buildVerificationRecord(record)
	fmt.Fprintln(cmd.OutOrStderr(), boldText("Gatehouse is locked. Enter master password to unlock."))

	for attempt := 1; attempt <= maxPasswordAttempts; attempt++ {
		password, err := auth.PromptPassword("Master password: ")
		if err != nil {
			return nil, fmt.Errorf("password input: %w", err)
		}

		mk, err := auth.Unlock(password, verRec)
		if err == nil {
			rewrapLegacyMasterKey(db, mk, password, record)
		}
		crypto.WipeBytes(password)
		if err == nil {
			if breakGlass {
				recordKMSFallback(db, record)
			}
			return mk, nil
		}

		if attempt < maxPasswordAttempts {
			fmt.Fprintf(cmd.OutOrStderr(), "%s Wrong password. %d attempt(s) remaining.\n", warningText("!"), maxPasswordAttempts-attempt)
		} else {
			return nil, fmt.Errorf("too many failed attempts")
		}
	}

	return nil, fmt.Errorf("too many failed attempts")
}

// unlockOrSetupWithPassword resolves the DEK using a known password (no prompting, no retry).
// Used by the GATEHOUSE_MASTER_PASSWORD envvar and --password-stdin code paths.
func unlockOrSetupWithPassword(db store.Store, password []byte) (*auth.MasterKey, error) {
	ctx := context.Background()
	record, err := db.GetMasterKeyRecord(ctx)
	if err != nil {
		return nil, fmt.Errorf("checking master key: %w", err)
	}

	if record == nil {
		return setupMasterKey(db, password)
	}

	if record.KMSWrappedDEK != nil && record.DEKCiphertext == nil {
		crypto.WipeBytes(password)
		return nil, errKMSOnly(record)
	}
	breakGlass, err := kmsGateWithoutKMS(record)
	if err != nil {
		crypto.WipeBytes(password)
		return nil, err
	}

	// Passwordless instance — password is ignored, unlock without it
	if record.DEKPlaintext != nil {
		crypto.WipeBytes(password)
		verRec := buildVerificationRecord(record)
		mk, err := auth.UnlockPasswordless(verRec)
		if err != nil {
			return nil, fmt.Errorf("unlocking (passwordless): %w", err)
		}
		return mk, nil
	}

	// Password-protected — single attempt, no retry
	verRec := buildVerificationRecord(record)
	mk, err := auth.Unlock(password, verRec)
	if err == nil {
		rewrapLegacyMasterKey(db, mk, password, record)
	}
	crypto.WipeBytes(password)
	if err != nil {
		return nil, fmt.Errorf("wrong password")
	}
	if breakGlass {
		recordKMSFallback(db, record)
	}
	return mk, nil
}

// setupMasterKey generates the DEK; in HA another pod may win the race, so re-read and use the stored record.
func setupMasterKey(db store.Store, password []byte) (*auth.MasterKey, error) {
	var mk *auth.MasterKey
	var rec *auth.VerificationRecord
	var err error

	if len(password) == 0 {
		mk, rec, err = auth.SetupPasswordless()
	} else {
		mk, rec, err = auth.SetupWithPassword(password)
	}
	if err != nil {
		if len(password) > 0 {
			crypto.WipeBytes(password)
		}
		return nil, fmt.Errorf("setting up master key: %w", err)
	}

	ctx := context.Background()
	storeRec := verificationToStoreRecord(rec)
	if err := db.SetMasterKeyRecord(ctx, storeRec); err != nil {
		mk.Wipe()
		if len(password) > 0 {
			crypto.WipeBytes(password)
		}
		return nil, fmt.Errorf("persisting master key record: %w", err)
	}

	// If another pod won the race the DB holds its record, so unlock with that one.
	existing, err := db.GetMasterKeyRecord(ctx)
	if err != nil {
		mk.Wipe()
		if len(password) > 0 {
			crypto.WipeBytes(password)
		}
		return nil, fmt.Errorf("re-reading master key after setup: %w", err)
	}

	verRec := buildVerificationRecord(existing)
	if existing.DEKPlaintext != nil {
		mk.Wipe()
		if len(password) > 0 {
			crypto.WipeBytes(password)
		}
		return auth.UnlockPasswordless(verRec)
	}

	if len(password) > 0 {
		mk.Wipe()
		unlocked, err := auth.Unlock(password, verRec)
		crypto.WipeBytes(password)
		if err != nil {
			return nil, fmt.Errorf("unlocking with password after race: %w", err)
		}
		return unlocked, nil
	}

	// Only a password-protected record with no local password reaches here.
	mk.Wipe()
	return nil, fmt.Errorf("master key in database is password-protected but GATEHOUSE_MASTER_PASSWORD is not set; all pods must use the same master password")
}

// rewrapLegacyMasterKey re-wraps a DEK that is Argon2id or PBKDF2 at another iteration count under the configured PBKDF2 count after an unlock when the upgrade is on; a lost race or failure only logs.
func rewrapLegacyMasterKey(db store.Store, mk *auth.MasterKey, password []byte, record *store.MasterKeyRecord) {
	if record.KDFTime == nil || !buildVerificationRecord(record).Params.NeedsUpgrade() {
		return
	}
	salt, dekCT, dekNonce, params, err := auth.WrapDEK(mk.Key(), password)
	if err == nil {
		upgraded := *record
		upgraded.DEKCiphertext, upgraded.DEKNonce, upgraded.Salt = dekCT, dekNonce, salt
		upgraded.KDFTime, upgraded.KDFMemory, upgraded.KDFThreads = &params.Time, &params.Memory, &params.Threads
		upgraded.KDFAlgorithm = params.Algorithm
		var written bool
		if written, err = db.UpgradeMasterKeyRecord(context.Background(), record, &upgraded); err == nil && !written {
			slog.Debug("master key KDF upgrade skipped, the record changed first")
		}
	}
	if err != nil {
		slog.Warn("master key KDF upgrade failed", "error", err)
	}
}

// verificationToStoreRecord converts an auth VerificationRecord to a store MasterKeyRecord.
func verificationToStoreRecord(rec *auth.VerificationRecord) *store.MasterKeyRecord {
	r := &store.MasterKeyRecord{
		Sentinel:      rec.Sentinel,
		SentinelNonce: rec.SentinelNonce,
		DEKCiphertext: rec.DEKCiphertext,
		DEKNonce:      rec.DEKNonce,
		DEKPlaintext:  rec.DEKPlaintext,
		Salt:          rec.Salt,
	}
	if rec.Params.Time > 0 {
		r.KDFTime = &rec.Params.Time
		r.KDFMemory = &rec.Params.Memory
		r.KDFThreads = &rec.Params.Threads
		r.KDFAlgorithm = rec.Params.Algorithm
	}
	return r
}

// buildVerificationRecord converts a store record to an auth verification record.
func buildVerificationRecord(record *store.MasterKeyRecord) *auth.VerificationRecord {
	vr := &auth.VerificationRecord{
		Sentinel:      record.Sentinel,
		SentinelNonce: record.SentinelNonce,
		DEKCiphertext: record.DEKCiphertext,
		DEKNonce:      record.DEKNonce,
		DEKPlaintext:  record.DEKPlaintext,
		Salt:          record.Salt,
	}
	if record.KDFTime != nil {
		vr.Params = crypto.KDFParams{
			Time:      *record.KDFTime,
			Memory:    *record.KDFMemory,
			Threads:   *record.KDFThreads,
			Algorithm: record.KDFAlgorithm,
			KeyLen:    32,
			SaltLen:   16,
		}
	}
	return vr
}

// readPasswordFromStdin reads a single line from stdin for non-interactive password input.
func readPasswordFromStdin() ([]byte, error) {
	scanner := bufio.NewScanner(os.Stdin)
	if !scanner.Scan() {
		return nil, fmt.Errorf("failed to read password from stdin")
	}
	return []byte(strings.TrimRight(scanner.Text(), "\r\n")), nil
}

// runDetachedChild is the entry point for the detached child process.
// It reads 33 bytes from stdin: 32-byte master key + 1-byte initialized flag.
func runDetachedChild(host, addr string, mitmPort, postgresPort int, logger *slog.Logger, maxRespBytes, maxReqBytes int64) error {
	buf := make([]byte, 33)
	if _, err := io.ReadFull(os.Stdin, buf); err != nil {
		return fmt.Errorf("reading master key from pipe: %w", err)
	}
	key := buf[:32]
	initialized := buf[32] == 1

	dbURL, changed, err := databaseURLWithChange()
	if err != nil {
		return err
	}
	dbPath, err := store.DefaultDBPath()
	if err != nil && dbURL == "" {
		return fmt.Errorf("resolving db path: %w", err)
	}

	db, err := store.OpenStore(store.StoreConfig{
		DatabaseURL:        dbURL,
		SQLitePath:         dbPath,
		ReloadDatabaseURL:  databaseURLReload(),
		DatabaseURLChanged: changed,
	})
	if err != nil {
		return fmt.Errorf("opening store: %w", err)
	}
	defer func() { _ = db.Close() }()

	baseURL := resolveBaseURL(addr)
	smtpCfg := notify.LoadSMTPConfig()
	_ = envcompat.Unsetenv("GATEHOUSE_SMTP_PASSWORD")
	notifier := notify.New(smtpCfg)
	srv := server.New(addr, db, key, notifier, initialized, baseURL, logger)
	srv.SetSkillCLI(skillCLI)
	srv.AttachTelemetry(tel)
	shutdownLogs := attachLogSink(srv, db, logger)
	defer shutdownLogs()
	if err := attachServerExtensions(srv, host, mitmPort, postgresPort, key, db, logger, maxRespBytes, maxReqBytes); err != nil {
		return err
	}
	captureServerStart(mitmPort, db.DialectName())
	return srv.Start()
}

// spawnDetached re-execs the server in the background, passing the master key via a pipe.
func spawnDetached(cmd *cobra.Command, masterKey *auth.MasterKey, initialized bool, host string, port, mitmPort, postgresPort int, addr string, explicitLogLevel *string, maxRespBytes, maxReqBytes int64) error {
	defer masterKey.Wipe()

	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("resolving executable path: %w", err)
	}

	pr, pw, err := os.Pipe()
	if err != nil {
		return fmt.Errorf("creating pipe: %w", err)
	}

	logPath, err := serverLogPath()
	if err != nil {
		return fmt.Errorf("resolving log path: %w", err)
	}
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		_ = pr.Close()
		_ = pw.Close()
		return fmt.Errorf("opening log file: %w", err)
	}

	childArgs := []string{"server", "--port", strconv.Itoa(port), "--host", host, "--mitm-port", strconv.Itoa(mitmPort), "--postgres-port", strconv.Itoa(postgresPort)}
	if explicitLogLevel != nil {
		childArgs = append(childArgs, "--log-level", *explicitLogLevel)
	}
	childArgs = append(childArgs, "--max-response-bytes", strconv.FormatInt(maxRespBytes, 10))
	childArgs = append(childArgs, "--max-request-bytes", strconv.FormatInt(maxReqBytes, 10))
	child := exec.Command(exe, childArgs...)
	child.Stdin = pr
	child.Stdout = logFile
	child.Stderr = logFile
	flagURL, _ := cmd.Flags().GetString("database-url")
	childEnv := make([]string, 0, len(os.Environ())+2)
	for _, kv := range os.Environ() {
		if flagURL != "" && strings.HasPrefix(kv, "DATABASE_URL=") {
			continue
		}
		childEnv = append(childEnv, kv)
	}
	childEnv = append(childEnv, "_GATEHOUSE_DETACHED=1")
	if flagURL != "" {
		childEnv = append(childEnv, "DATABASE_URL="+flagURL)
	}
	child.Env = childEnv
	child.SysProcAttr = &syscall.SysProcAttr{Setsid: true}

	if err := child.Start(); err != nil {
		_ = pr.Close()
		_ = pw.Close()
		_ = logFile.Close()
		return fmt.Errorf("starting detached server: %w", err)
	}

	// Send the master key + initialized flag (33 bytes) to the child via the pipe.
	var initByte byte
	if initialized {
		initByte = 1
	}
	payload := make([]byte, 33)
	copy(payload, masterKey.Key())
	payload[32] = initByte
	if _, err := pw.Write(payload); err != nil {
		crypto.WipeBytes(payload)
		_ = pw.Close()
		_ = pr.Close()
		_ = logFile.Close()
		return fmt.Errorf("sending master key to child: %w", err)
	}
	crypto.WipeBytes(payload)
	_ = pw.Close()
	_ = pr.Close()
	_ = logFile.Close()

	// Poll the health endpoint to verify the child started.
	healthURL := fmt.Sprintf("http://%s/health", addr)
	started := false
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		resp, err := http.Get(healthURL)
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				started = true
				break
			}
		}
		time.Sleep(100 * time.Millisecond)
	}

	if started && waitingForVaultProbe(addr) {
		fmt.Fprintf(cmd.OutOrStdout(), "%s Server process started (PID %d) but is waiting for Vault and not ready. Logs: %s\n",
			warningText("!"), child.Process.Pid, logPath)
		return nil
	}
	if started {
		fmt.Fprintf(cmd.OutOrStdout(), "%s Server started in background (PID %d). Logs: %s\n",
			successText("✓"), child.Process.Pid, logPath)
		return nil
	}

	fmt.Fprintf(cmd.OutOrStderr(), "%s Server may still be starting. Check %s for details.\n",
		warningText("!"), logPath)
	return fmt.Errorf("server did not respond within 3 seconds")
}

// waitingForVaultProbe is true when /readyz answers 503 with the waiting-for-Vault marker.
func waitingForVaultProbe(addr string) bool {
	client := &http.Client{Timeout: 2 * time.Second}
	resp, err := client.Get(fmt.Sprintf("http://%s/readyz", addr))
	if err != nil {
		return false
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
	return resp.StatusCode == http.StatusServiceUnavailable && strings.Contains(string(body), "waiting for vault")
}

func serverLogPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".agent-vault", "server.log"), nil
}

// --- Stop subcommand ---

var stopCmd = &cobra.Command{
	Use:   "stop",
	Short: "Stop a running Gatehouse server",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		pid, err := pidfile.Read()
		if err != nil {
			if os.IsNotExist(err) {
				return fmt.Errorf("no server appears to be running (PID file not found)")
			}
			return fmt.Errorf("reading PID file: %w", err)
		}

		if !pidfile.IsRunning(pid) {
			_ = pidfile.Remove()
			return fmt.Errorf("server process %d is not running (stale PID file removed)", pid)
		}

		fmt.Fprintf(cmd.OutOrStdout(), "Stopping server (PID %d)...\n", pid)

		if err := stopServer(); err != nil {
			return err
		}

		fmt.Fprintf(cmd.OutOrStdout(), "%s Server stopped.\n", successText("✓"))
		return nil
	},
}

func captureServerStart(mitmPort int, dbBackend string) {
	distinctID := telemetry.MachineID()
	if sess, _ := session.Load(); sess != nil && sess.Email != "" {
		distinctID = sess.Email
	}
	if distinctID == "" {
		distinctID = "anonymous_server"
	}
	tel.CaptureEvent(distinctID, "av.server-start", map[string]string{
		"mitm_enabled":     strconv.FormatBool(mitmPort > 0),
		"database_backend": dbBackend,
	})
}

func init() {
	serverCmd.Flags().IntP("port", "p", defaultPort(), "port to listen on (also respects PORT env var)")
	serverCmd.Flags().String("host", DefaultHost, "host to bind to")
	serverCmd.Flags().String("database-url", "", "PostgreSQL connection URL (also respects DATABASE_URL env var)")
	serverCmd.Flags().BoolP("detach", "d", false, "run server in background after unlocking")
	serverCmd.Flags().Bool("password-stdin", false, "read master password from stdin (for non-interactive use)")
	serverCmd.Flags().Int("mitm-port", DefaultMITMPort, "port for the transparent MITM proxy (0 = disabled)")
	serverCmd.Flags().Int("postgres-port", DefaultPostgresPort, "port for the loopback PostgreSQL broker (0 = disabled; requires VAULT_ADDR and GATEHOUSE_DB_BROKER or DB_SERVICES)")
	serverCmd.Flags().String("log-level", "info", "log level: info (default) or debug (per-request proxy logs)")
	serverCmd.Flags().Int64("max-response-bytes", defaultMaxResponseBytes(), "max response body bytes streamed to agents (default: unlimited; also respects GATEHOUSE_MAX_RESPONSE_BYTES)")
	serverCmd.Flags().Int64("max-request-bytes", defaultMaxRequestBytes(), "max request body bytes forwarded to upstreams (default: 1 GiB; also respects GATEHOUSE_MAX_REQUEST_BYTES)")
	serverCmd.AddCommand(stopCmd)
	rootCmd.AddCommand(serverCmd)
}

// caStoreAdapter bridges store.Store to the ca.CAStore interface.
type caStoreAdapter struct {
	db store.Store
}

func (a *caStoreAdapter) GetCAState(ctx context.Context) (*ca.CAStateRecord, error) {
	state, err := a.db.GetCAState(ctx)
	if err != nil {
		return nil, err
	}
	if state == nil {
		return nil, nil
	}
	return &ca.CAStateRecord{
		RootCert:     state.RootCert,
		RootKeyCT:    state.RootKeyCT,
		RootKeyNonce: state.RootKeyNonce,
	}, nil
}

func (a *caStoreAdapter) SetCAState(ctx context.Context, rec *ca.CAStateRecord) error {
	return a.db.SetCAState(ctx, &store.CAState{
		RootCert:     rec.RootCert,
		RootKeyCT:    rec.RootKeyCT,
		RootKeyNonce: rec.RootKeyNonce,
		Source:       "auto",
	})
}

// Both settings are required so adding observer identity cannot expose the owner API.
func cleanupObserverPort(path, value string) (int, error) {
	if path == "" && value == "" {
		return 0, nil
	}
	port, err := strconv.Atoi(value)
	if path == "" || err != nil || port < 1 || port > 65535 || strconv.Itoa(port) != value {
		return 0, fmt.Errorf("cleanup observer requires both policy file and a numeric port from 1 through 65535")
	}
	return port, nil
}

// catalogNamespaces reads the namespaces proxy-attested profiles claim from the live catalog.
type catalogNamespaces struct {
	catalog interface{ Current() httpcatalog.Catalog }
}

func (c catalogNamespaces) PoolFor(namespace, issuer string) (string, bool) {
	return c.catalog.Current().AttestedPool(namespace, issuer)
}

func (c catalogNamespaces) Namespaces(issuer string) []string {
	return c.catalog.Current().AttestedNamespaces(issuer)
}

// catalogProfiles reads each pool's declared harness profile from the live
// catalog, so every admission also matches it.
func catalogProfiles(catalog interface{ Current() httpcatalog.Catalog }) workloadidentity.ProfileSource {
	return func(name string) (workloadidentity.Profile, bool) {
		pool, ok := catalog.Current().Pool(name)
		if !ok {
			return workloadidentity.Profile{}, false
		}
		p := pool.Profile()
		if !p.Explicit {
			return workloadidentity.Profile{}, false
		}
		out := identityProfile(p)
		if claude, ok := pool.ClaudeProfile(); ok {
			out.Also = []workloadidentity.Profile{identityProfile(claude)}
		}
		return out, true
	}
}

func identityProfile(p httpcatalog.Profile) workloadidentity.Profile {
	return workloadidentity.Profile{Name: p.Name, Issuer: p.TrustDomain.Issuer, Audience: p.TrustDomain.Audience, Remote: p.TrustDomain.Keys != httpcatalog.KeysInCluster,
		Kind: p.Identity.Kind, OwnerKind: p.Identity.OwnerKind, Namespaces: p.Identity.Namespaces, ImageDigests: p.Identity.ImageDigests,
		ImagePrefix: p.Identity.ImagePrefix}
}

// agentTokenVerifier checks agent tokens for the static-token and signed-token listeners; it is nil when neither port is set.
func agentTokenVerifier(adapter *mitm.HeaderAdapter, gumloop *runnerid.GumloopVerifier, google *runnerid.GoogleVerifier) (agenttoken.Verifier, error) {
	static, signed := envcompat.Getenv("GATEHOUSE_STATIC_TOKEN_PORT") != "", envcompat.Getenv("GATEHOUSE_SIGNED_TOKEN_PORT") != ""
	if !static && !signed {
		return nil, nil
	}
	if adapter == nil || adapter.Catalog == nil {
		return nil, fmt.Errorf("GATEHOUSE_STATIC_TOKEN_PORT and GATEHOUSE_SIGNED_TOKEN_PORT need the HTTP catalog")
	}
	var v agenttoken.Verifier = agenttoken.Static{Catalog: adapter.Catalog}
	// A token whose issuer a signed-token harness names is checked by that harness's rules; any other keeps its path.
	reserved := []string{runnerid.GoogleIssuer, runnerid.GumloopIssuer, runnerid.CursorIssuer}
	if gumloop != nil {
		reserved = append(reserved, strings.TrimSuffix(gumloop.Issuer, "/"))
	}
	return agenttoken.Either{Static: v, OIDC: agenttoken.SignedByIssuer{
		Signed: &agenttoken.Signed{Catalog: adapter.Catalog, Client: signedTokenClient()}, Fallback: idTokenVerifier(adapter.Catalog, gumloop, google), Reserved: reserved}}, nil
}
