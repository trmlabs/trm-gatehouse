package server

import (
	"context"
	crand "crypto/rand"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"math/big"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/trmlabs/trm-gatehouse/internal/auth"
	"github.com/trmlabs/trm-gatehouse/internal/crypto"
	"github.com/trmlabs/trm-gatehouse/internal/ratelimit"
	"github.com/trmlabs/trm-gatehouse/internal/store"
)

const emailVerificationTTL = 15 * time.Minute

const maxPendingVerifications = 3

const registerUniformMessage = "If this email is not already registered, a verification code has been sent."

// generateAndSendVerificationCode creates a new 6-digit verification code for
// the given email and sends it via email (or logs to stderr if SMTP is not configured).
func (s *Server) generateAndSendVerificationCode(ctx context.Context, email string) (bool, error) {
	// Rate limit verification codes per email.
	pendingCount, err := s.store.CountPendingEmailVerifications(ctx, email)
	if err != nil {
		return false, fmt.Errorf("failed to count pending verifications: %w", err)
	}
	if pendingCount >= maxPendingVerifications {
		return false, errTooManyPendingCodes
	}

	// Generate 6-digit verification code (uniform distribution via rejection sampling).
	codeInt, _ := crand.Int(crand.Reader, big.NewInt(1_000_000))
	code := fmt.Sprintf("%06d", codeInt.Int64())

	_, err = s.store.CreateEmailVerification(ctx, email, code, time.Now().Add(emailVerificationTTL))
	if err != nil {
		return false, fmt.Errorf("failed to create verification: %w", err)
	}

	// The code is a credential: send by email only, never log it.
	emailSent := false
	if s.notifier.Enabled() {
		body := strings.Replace(verificationCodeEmailHTML, "{{CODE}}", html.EscapeString(code), 1)
		if err := s.notifier.SendHTMLMail([]string{email}, "Gatehouse verification code", body); err != nil {
			fmt.Fprintf(os.Stderr, "[agent-vault] Failed to send verification email to %s: %v\n", email, err)
		} else {
			emailSent = true
		}
	} else {
		fmt.Fprintf(os.Stderr, "[agent-vault] Email verification code for %s not delivered: SMTP is not configured\n", email)
	}

	return emailSent, nil
}

func (s *Server) handleRegister(w http.ResponseWriter, r *http.Request) {
	if s.refusePasswordRoute(w, r, "register") {
		return
	}
	var req struct {
		Email       string `json:"email"`
		Password    string `json:"password"`
		DeviceLabel string `json:"device_label,omitempty"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		jsonError(w, http.StatusBadRequest, "Invalid request body")
		return
	}
	if err := auth.ValidateEmail(req.Email); err != nil {
		jsonError(w, http.StatusBadRequest, err.Error())
		return
	}
	if len(req.Password) < 8 {
		jsonError(w, http.StatusBadRequest, "Password must be at least 8 characters")
		return
	}

	ctx := r.Context()

	// Check domain and invite-only restrictions (skip for first user — owner can set any email).
	userCount, _ := s.store.CountUsers(ctx)
	if userCount == 0 && s.headlessStart {
		jsonError(w, http.StatusForbidden, "The first owner signs in through the identity provider on this instance")
		return
	}
	if userCount > 0 {
		if msg := s.checkEmailDomain(ctx, req.Email); msg != "" {
			jsonError(w, http.StatusForbidden, msg)
			return
		}
		if s.isInviteOnly(ctx) {
			jsonError(w, http.StatusForbidden, "This instance is invite-only; accounts can only be created through an invite")
			return
		}
	}

	// Check if email is already taken.
	// Return a uniform response to prevent email enumeration.
	existing, _ := s.store.GetUserByEmail(ctx, req.Email)
	if existing != nil && existing.IsActive {
		// Uniform response — don't reveal that the email is already registered.
		jsonCreated(w, map[string]interface{}{
			"email":                 req.Email,
			"requires_verification": true,
			"email_sent":            s.notifier.Enabled(),
			"message":               registerUniformMessage,
		})
		return
	}

	// Resend a code for an inactive user but never overwrite the password: an unauthenticated attacker could replace it.
	if existing != nil && !existing.IsActive {
		_, err := s.generateAndSendVerificationCode(ctx, req.Email)
		if errors.Is(err, errTooManyPendingCodes) {
			jsonError(w, http.StatusTooManyRequests, "Too many pending verification codes")
			return
		}
		if err != nil {
			jsonError(w, http.StatusInternalServerError, "Failed to create verification")
			return
		}

		jsonCreated(w, map[string]interface{}{
			"email":                 req.Email,
			"requires_verification": true,
			"email_sent":            s.notifier.Enabled(),
			"message":               registerUniformMessage,
		})
		return
	}

	hash, salt, kdfParams, err := auth.HashUserPassword([]byte(req.Password))
	if err != nil {
		jsonError(w, http.StatusInternalServerError, "Failed to hash password")
		return
	}

	// Try to register as the first user (atomic: count + create + activate + grant).
	defaultVault, _ := s.store.GetVault(ctx, store.DefaultVault)
	var defaultVaultID string
	if defaultVault != nil {
		defaultVaultID = defaultVault.ID
	}
	user, err := s.store.RegisterFirstUser(ctx, req.Email, hash, salt, defaultVaultID, kdfParams.Time, kdfParams.Memory, kdfParams.Threads, kdfParams.Algorithm)
	if err == nil {
		// First user: owner created successfully.
		s.initialized.Store(true)

		// Return token and expires_at too so non-cookie clients (the CLI) can persist the session.
		params := newUserSessionParams(r, user.ID)
		params.DeviceLabel = truncateDeviceLabel(req.DeviceLabel)
		session, err := s.store.CreateUserSession(ctx, params)
		if err != nil {
			jsonError(w, http.StatusInternalServerError, "Failed to create session")
			return
		}
		http.SetCookie(w, sessionCookie(r, s.baseURL, session.ID, int(userSessionAbsoluteTTL.Seconds())))

		s.captureEvent(r, "av.register", nil, map[string]string{"email": req.Email, "role": "owner"})
		jsonCreated(w, registerResponse{
			Email:                user.Email,
			Role:                 "owner",
			RequiresVerification: false,
			Authenticated:        true,
			Message:              "Owner account created.",
			Token:                session.ID,
			ExpiresAt:            formatExpiresAt(session.ExpiresAt),
		})
		return
	}
	if err != store.ErrNotFirstUser {
		jsonError(w, http.StatusInternalServerError, "Failed to create owner account")
		return
	}

	// Not the first user: re-check domain restriction. This covers the TOCTOU
	// race where two requests both saw CountUsers==0 and skipped the earlier check.
	if msg := s.checkEmailDomain(ctx, req.Email); msg != "" {
		jsonError(w, http.StatusForbidden, msg)
		return
	}

	// Create as inactive member, require email verification.
	_, err = s.store.CreateUser(ctx, req.Email, hash, salt, "member", kdfParams.Time, kdfParams.Memory, kdfParams.Threads, kdfParams.Algorithm)
	if err != nil {
		jsonError(w, http.StatusInternalServerError, "Failed to create user")
		return
	}

	emailSent, err := s.generateAndSendVerificationCode(ctx, req.Email)
	if errors.Is(err, errTooManyPendingCodes) {
		jsonError(w, http.StatusTooManyRequests, "Too many pending verification codes")
		return
	}
	if err != nil {
		jsonError(w, http.StatusInternalServerError, "Failed to create verification")
		return
	}

	msg := "Account created. Ask your Gatehouse instance owner for the verification code."
	if emailSent {
		msg = "Account created. Check your email for a verification code."
	}

	s.captureEvent(r, "av.register", nil, map[string]string{"email": req.Email, "role": "member"})
	jsonCreated(w, map[string]interface{}{
		"email":                 req.Email,
		"requires_verification": true,
		"email_sent":            emailSent,
		"message":               msg,
	})
}

func (s *Server) handleVerify(w http.ResponseWriter, r *http.Request) {
	if s.refusePasswordRoute(w, r, "verify") {
		return
	}
	var req struct {
		Email       string `json:"email"`
		Code        string `json:"code"`
		DeviceLabel string `json:"device_label,omitempty"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		jsonError(w, http.StatusBadRequest, "Invalid request body")
		return
	}
	if req.Email == "" || req.Code == "" {
		jsonError(w, http.StatusBadRequest, "Email and code are required")
		return
	}

	ctx := r.Context()

	// Rate limit verification attempts per email.
	verifyKey := "v:" + req.Email
	if !s.rateLimit.FailureCheck(ratelimit.TierVerifyFailure, verifyKey) {
		jsonError(w, http.StatusTooManyRequests, "Too many failed verification attempts; request a new code")
		return
	}

	ev, err := s.store.GetPendingEmailVerification(ctx, req.Email, req.Code)
	if err != nil || ev == nil {
		s.rateLimit.FailureRecord(ratelimit.TierVerifyFailure, verifyKey)
		jsonError(w, http.StatusBadRequest, "Invalid or expired verification code")
		return
	}

	user, err := s.store.GetUserByEmail(ctx, req.Email)
	if err != nil || user == nil {
		jsonError(w, http.StatusNotFound, "User not found")
		return
	}

	if user.IsActive {
		jsonError(w, http.StatusConflict, "Account is already verified")
		return
	}

	if err := s.store.MarkEmailVerificationUsed(ctx, ev.ID); err != nil {
		jsonError(w, http.StatusInternalServerError, "Failed to mark verification used")
		return
	}

	if err := s.store.ActivateUser(ctx, user.ID); err != nil {
		jsonError(w, http.StatusInternalServerError, "Failed to activate account")
		return
	}

	// Reset rate limit on successful verification.
	s.rateLimit.FailureReset(ratelimit.TierVerifyFailure, verifyKey)

	// Return token and expires_at so the CLI can persist the session without a follow-up login.
	params := newUserSessionParams(r, user.ID)
	params.DeviceLabel = truncateDeviceLabel(req.DeviceLabel)
	session, err := s.store.CreateUserSession(ctx, params)
	if err != nil {
		jsonError(w, http.StatusInternalServerError, "Failed to create session")
		return
	}
	http.SetCookie(w, sessionCookie(r, s.baseURL, session.ID, int(userSessionAbsoluteTTL.Seconds())))

	jsonOK(w, verifyResponse{
		Email:         user.Email,
		Authenticated: true,
		Message:       "Account verified.",
		Token:         session.ID,
		ExpiresAt:     formatExpiresAt(session.ExpiresAt),
	})
}

// verifyResponse is the POST /v1/auth/verify result; it carries the auto-login session like registerResponse.
type verifyResponse struct {
	Email         string `json:"email"`
	Authenticated bool   `json:"authenticated"`
	Message       string `json:"message"`
	Token         string `json:"token,omitempty"`
	ExpiresAt     string `json:"expires_at,omitempty"`
}

func (s *Server) handleResendVerification(w http.ResponseWriter, r *http.Request) {
	if s.refusePasswordRoute(w, r, "resend-verification") {
		return
	}
	var req struct {
		Email string `json:"email"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Email == "" {
		jsonError(w, http.StatusBadRequest, "Email is required")
		return
	}

	ctx := r.Context()

	// Uniform response to prevent email enumeration.
	uniformResponse := func(emailSent bool) {
		jsonOK(w, map[string]interface{}{
			"message":    "If an unverified account exists for this email, a new verification code has been sent.",
			"email_sent": emailSent,
		})
	}

	user, err := s.store.GetUserByEmail(ctx, req.Email)
	if err != nil || user == nil || user.IsActive {
		uniformResponse(false)
		return
	}

	emailSent, err := s.generateAndSendVerificationCode(ctx, req.Email)
	if err != nil {
		// Don't reveal whether the email exists — return uniform response.
		uniformResponse(false)
		return
	}

	uniformResponse(emailSent)
}

func (s *Server) handleForgotPassword(w http.ResponseWriter, r *http.Request) {
	if s.refusePasswordRoute(w, r, "forgot-password") {
		return
	}
	var req struct {
		Email string `json:"email"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Email == "" {
		jsonError(w, http.StatusBadRequest, "Email is required")
		return
	}

	ctx := r.Context()

	// Lazy expiration of old password resets.
	_, _ = s.store.ExpirePendingPasswordResets(ctx, time.Now())

	// Uniform response to prevent email enumeration.
	uniformResponse := func(emailSent bool) {
		jsonOK(w, map[string]interface{}{
			"message":    "If an account with that email exists, a password reset code has been sent.",
			"email_sent": emailSent,
		})
	}

	user, err := s.store.GetUserByEmail(ctx, req.Email)
	if err != nil || user == nil {
		uniformResponse(false)
		return
	}

	if !user.IsActive || user.KDFAlgorithm == providerOnlyKDF {
		uniformResponse(false)
		return
	}

	// Rate limit pending reset codes per email.
	count, err := s.store.CountPendingPasswordResets(ctx, req.Email)
	if err != nil {
		jsonError(w, http.StatusInternalServerError, "Internal error")
		return
	}
	if count >= maxPendingPasswordResets {
		// Still return uniform response (don't reveal that the email exists).
		uniformResponse(false)
		return
	}

	// Generate 6-digit code (uniform distribution via rejection sampling).
	codeInt, _ := crand.Int(crand.Reader, big.NewInt(1_000_000))
	code := fmt.Sprintf("%06d", codeInt.Int64())

	_, err = s.store.CreatePasswordReset(ctx, req.Email, code, time.Now().Add(passwordResetTTL))
	if err != nil {
		jsonError(w, http.StatusInternalServerError, "Failed to create password reset")
		return
	}

	// The reset code can take over any account, including the owner's: never log it.
	emailSent := false
	if s.notifier.Enabled() {
		body := strings.Replace(passwordResetEmailHTML, "{{CODE}}", html.EscapeString(code), 1)
		if err := s.notifier.SendHTMLMail([]string{req.Email}, "Gatehouse password reset code", body); err != nil {
			fmt.Fprintf(os.Stderr, "[agent-vault] Failed to send password reset email to %s: %v\n", req.Email, err)
		} else {
			emailSent = true
		}
	} else {
		fmt.Fprintf(os.Stderr, "[agent-vault] Password reset code for %s not delivered: SMTP is not configured\n", req.Email)
	}

	uniformResponse(emailSent)
}

func (s *Server) handleResetPassword(w http.ResponseWriter, r *http.Request) {
	if s.refusePasswordRoute(w, r, "reset-password") {
		return
	}
	var req struct {
		Email       string `json:"email"`
		Code        string `json:"code"`
		NewPassword string `json:"new_password"`
		DeviceLabel string `json:"device_label,omitempty"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		jsonError(w, http.StatusBadRequest, "Invalid request body")
		return
	}
	if req.Email == "" || req.Code == "" || req.NewPassword == "" {
		jsonError(w, http.StatusBadRequest, "Email, code, and new_password are required")
		return
	}
	if len(req.NewPassword) < 8 {
		jsonError(w, http.StatusBadRequest, "New password must be at least 8 characters")
		return
	}

	ctx := r.Context()

	// Rate limit verification attempts per email.
	resetKey := "rp:" + req.Email
	if !s.rateLimit.FailureCheck(ratelimit.TierVerifyFailure, resetKey) {
		jsonError(w, http.StatusTooManyRequests, "Too many failed reset attempts; request a new code")
		return
	}

	pr, err := s.store.GetPendingPasswordReset(ctx, req.Email, req.Code)
	if err != nil || pr == nil {
		s.rateLimit.FailureRecord(ratelimit.TierVerifyFailure, resetKey)
		jsonError(w, http.StatusBadRequest, "Invalid or expired reset code")
		return
	}

	user, err := s.store.GetUserByEmail(ctx, req.Email)
	if err != nil || user == nil {
		jsonError(w, http.StatusBadRequest, "Invalid or expired reset code")
		return
	}

	if !user.IsActive || user.KDFAlgorithm == providerOnlyKDF {
		jsonError(w, http.StatusBadRequest, "Invalid or expired reset code")
		return
	}

	// Hash new password.
	hash, salt, newKDFParams, err := auth.HashUserPassword([]byte(req.NewPassword))
	if err != nil {
		jsonError(w, http.StatusInternalServerError, "Failed to hash password")
		return
	}

	if err := s.store.UpdateUserPassword(ctx, user.ID, hash, salt, newKDFParams.Time, newKDFParams.Memory, newKDFParams.Threads, newKDFParams.Algorithm); err != nil {
		jsonError(w, http.StatusInternalServerError, "Failed to update password")
		return
	}

	// Mark reset code as used only after password is successfully updated.
	if err := s.store.MarkPasswordResetUsed(ctx, pr.ID); err != nil {
		jsonError(w, http.StatusInternalServerError, "Failed to process reset")
		return
	}

	// Invalidate all existing sessions.
	_ = s.store.DeleteUserSessions(ctx, user.ID)

	// Reset rate limit on successful reset.
	s.rateLimit.FailureReset(ratelimit.TierVerifyFailure, resetKey)

	// Create new session and auto-login.
	resetParams := newUserSessionParams(r, user.ID)
	resetParams.DeviceLabel = truncateDeviceLabel(req.DeviceLabel)
	session, err := s.store.CreateUserSession(ctx, resetParams)
	if err != nil {
		// Password was reset but session creation failed — user can re-login.
		jsonOK(w, map[string]interface{}{
			"message":       "Password reset successfully. Please log in.",
			"authenticated": false,
		})
		return
	}

	http.SetCookie(w, sessionCookie(r, s.baseURL, session.ID, int(userSessionAbsoluteTTL.Seconds())))

	jsonOK(w, map[string]interface{}{
		"message":       "Password reset successfully.",
		"authenticated": true,
		"expires_at":    formatExpiresAt(session.ExpiresAt),
	})
}

// handleAuthMe returns the current authenticated actor's info.
func (s *Server) handleAuthMe(w http.ResponseWriter, r *http.Request) {
	sess := sessionFromContext(r.Context())
	if sess == nil {
		jsonError(w, http.StatusUnauthorized, "Not authenticated")
		return
	}
	actor, err := s.actorFromSession(r.Context(), sess)
	if err != nil || actor == nil {
		jsonError(w, http.StatusUnauthorized, "Not authenticated")
		return
	}

	if actor.Type == "agent" {
		jsonOK(w, map[string]interface{}{
			"type":       "agent",
			"agent_name": actor.Agent.Name,
			"role":       actor.Role,
			"is_owner":   actor.IsOwner(),
		})
		return
	}

	// User actor.
	user := actor.User

	jsonOK(w, map[string]interface{}{
		"type":     "user",
		"email":    user.Email,
		"role":     user.Role,
		"is_owner": user.Role == "owner",
	})
}

// upgradeLegacyPasswordHash rehashes an Argon2id or off-count PBKDF2 password at the configured
// count after a login when the upgrade is on; a lost race or failure only logs.
func (s *Server) upgradeLegacyPasswordHash(ctx context.Context, user *store.User, password []byte) {
	if !userKDFParams(user).NeedsUpgrade() {
		return
	}
	hash, salt, p, err := auth.HashUserPassword(password)
	if err == nil {
		var written bool
		if written, err = s.store.UpgradeUserPasswordHash(ctx, user, hash, salt, p.Time, p.Memory, p.Threads, p.Algorithm); err == nil && !written {
			s.logger.Debug("password hash upgrade skipped, the password changed first")
		}
	}
	if err != nil {
		s.logger.Warn("password hash upgrade failed", "error", err)
	}
}

// loginDerive is the KDF a login runs; tests wrap it to count calls.
var loginDerive = crypto.DeriveKey

// dummyPassword is the fixed input of every dummy derive, so a typed password only reaches a KDF to verify a real record.
var dummyPassword = []byte("agent-vault-dummy-login-password")

// dummySalt is the salt of every dummy derive, built on first use.
var dummySalt = sync.OnceValue(func() []byte {
	salt, _ := crypto.GenerateSalt(16)
	return salt
})

// burnKDF runs one throwaway derive of the given algorithm; PBKDF2 runs the given iteration count.
func burnKDF(algo string, iterations uint32) {
	p := crypto.KDFParams{Algorithm: algo, Time: iterations, KeyLen: 32, SaltLen: 16}
	if algo == crypto.AlgoArgon2id {
		p = crypto.KDFParams{Algorithm: algo, Time: 3, Memory: 64 * 1024, Threads: 4, KeyLen: 32, SaltLen: 16}
	}
	_, _ = loginDerive(dummyPassword, dummySalt(), p)
}

// configuredIterations is the PBKDF2 count new records and dummy derives use.
func configuredIterations() uint32 {
	if _, n, err := crypto.KDFConfig(); err == nil {
		return n
	}
	return crypto.DefaultPBKDF2Iterations
}

// failLoginKDF tops a failed login up to one Argon2id and one PBKDF2 derive at the configured
// count; derived is the record the check really ran, nil when none did.
func failLoginKDF(derived *crypto.KDFParams) {
	algo := ""
	if derived != nil {
		algo = derived.EffectiveAlgorithm()
	}
	if algo != crypto.AlgoArgon2id {
		burnKDF(crypto.AlgoArgon2id, 0)
	}
	n := configuredIterations()
	switch {
	case algo != crypto.AlgoPBKDF2SHA256:
		burnKDF(crypto.AlgoPBKDF2SHA256, n)
	case derived.Time < n:
		burnKDF(crypto.AlgoPBKDF2SHA256, n-derived.Time)
	}
}

// verifyLoginPassword checks the password with the same KDF counting as a stored record would use; derived is nil when the record could not be derived.
func verifyLoginPassword(password []byte, user *store.User) (ok bool, derived *crypto.KDFParams) {
	p := userKDFParams(user)
	key, err := loginDerive(password, user.PasswordSalt, p)
	if err != nil {
		return false, nil
	}
	return subtle.ConstantTimeCompare(key, user.PasswordHash) == 1, &p
}

// userKDFParams reconstructs KDFParams from a User's stored fields.
// KeyLen and SaltLen use the standard values (32 and 16).
func userKDFParams(u *store.User) crypto.KDFParams {
	return crypto.KDFParams{
		Time:      u.KDFTime,
		Memory:    u.KDFMemory,
		Threads:   u.KDFThreads,
		Algorithm: u.KDFAlgorithm,
		KeyLen:    32,
		SaltLen:   16,
	}
}

// clientIP trusts X-Forwarded-For only from a listed GATEHOUSE_TRUSTED_PROXIES proxy, else RemoteAddr.
func clientIP(r *http.Request) string {
	remoteIP, _, _ := net.SplitHostPort(r.RemoteAddr)
	if remoteIP == "" {
		remoteIP = r.RemoteAddr
	}

	// Only trust XFF when the request comes from a configured trusted proxy.
	if len(trustedProxyCIDRs) > 0 {
		ip := net.ParseIP(remoteIP)
		trusted := false
		if ip != nil {
			for _, cidr := range trustedProxyCIDRs {
				if cidr.Contains(ip) {
					trusted = true
					break
				}
			}
		}
		if trusted {
			if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
				parts := strings.Split(xff, ",")
				for i := len(parts) - 1; i >= 0; i-- {
					entry := strings.TrimSpace(parts[i])
					if entry != "" {
						return entry
					}
				}
			}
		}
	}
	return remoteIP
}

// newUserSessionParams builds a CreateUserSessionParams with the caller's IP and User-Agent and the shared TTLs.
// DeviceLabel is left empty because only the password login path receives one in the request body.
func newUserSessionParams(r *http.Request, userID string) store.CreateUserSessionParams {
	return store.CreateUserSessionParams{
		UserID:        userID,
		ExpiresAt:     time.Now().Add(userSessionAbsoluteTTL),
		IdleTTL:       userSessionIdleTTL,
		LastIP:        clientIP(r),
		LastUserAgent: r.UserAgent(),
	}
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if s.refusePasswordRoute(w, r, "login") {
		return
	}
	var req loginRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Email == "" || req.Password == "" {
		jsonError(w, http.StatusBadRequest, "Email and password are required")
		return
	}

	// Rate limit by IP (peek only, ipAuth already recorded it) and by normalized email so case variations cannot bypass the bucket.
	ip := clientIP(r)
	ipDecision := s.rateLimit.Check(ratelimit.TierAuth, "ip:"+ip)
	emailDecision := s.rateLimit.Allow(ratelimit.TierAuth, "email:"+strings.ToLower(strings.TrimSpace(req.Email)))
	if !ipDecision.Allow || !emailDecision.Allow {
		d := ipDecision
		if !emailDecision.Allow {
			d = emailDecision
		}
		ratelimit.WriteDenial(w, d, "Too many login attempts, try again later")
		return
	}

	ctx := r.Context()

	user, err := s.store.GetUserByEmail(ctx, req.Email)
	if err != nil {
		// Every failed login costs one Argon2id and one PBKDF2 derive, so timing does not reveal accounts or the KDF setting.
		failLoginKDF(nil)
		jsonError(w, http.StatusUnauthorized, "Invalid email or password")
		return
	}

	ok, derived := verifyLoginPassword([]byte(req.Password), user)
	if !ok {
		failLoginKDF(derived)
		jsonError(w, http.StatusUnauthorized, "Invalid email or password")
		return
	}

	if !user.IsActive {
		failLoginKDF(derived)
		jsonError(w, http.StatusUnauthorized, "Invalid email or password")
		return
	}

	s.upgradeLegacyPasswordHash(ctx, user, []byte(req.Password))

	params := newUserSessionParams(r, user.ID)
	params.DeviceLabel = truncateDeviceLabel(req.DeviceLabel)
	session, err := s.store.CreateUserSession(ctx, params)
	if err != nil {
		jsonError(w, http.StatusInternalServerError, "Failed to create session")
		return
	}

	http.SetCookie(w, sessionCookie(r, s.baseURL, session.ID, int(userSessionAbsoluteTTL.Seconds())))

	s.captureEvent(r, "av.login", nil, map[string]string{"email": user.Email})
	jsonOK(w, loginResponse{
		Token:     session.ID,
		ExpiresAt: formatExpiresAt(session.ExpiresAt),
	})
}

func (s *Server) handleChangePassword(w http.ResponseWriter, r *http.Request) {
	if s.refusePasswordRoute(w, r, "change-password") {
		return
	}
	var req struct {
		CurrentPassword string `json:"current_password"`
		NewPassword     string `json:"new_password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		jsonError(w, http.StatusBadRequest, "Invalid request body")
		return
	}
	if req.NewPassword == "" {
		jsonError(w, http.StatusBadRequest, "New_password is required")
		return
	}
	if len(req.NewPassword) < 8 {
		jsonError(w, http.StatusBadRequest, "New password must be at least 8 characters")
		return
	}

	ctx := r.Context()
	sess := sessionFromContext(ctx)
	if sess == nil || sess.UserID == "" {
		jsonError(w, http.StatusForbidden, "User session required")
		return
	}

	user, err := s.store.GetUserByID(ctx, sess.UserID)
	if err != nil || user == nil {
		jsonError(w, http.StatusInternalServerError, "Failed to load user")
		return
	}

	if req.CurrentPassword == "" {
		jsonError(w, http.StatusBadRequest, "Current_password is required")
		return
	}
	if !auth.VerifyUserPassword([]byte(req.CurrentPassword), user.PasswordHash, user.PasswordSalt, userKDFParams(user)) {
		jsonError(w, http.StatusUnauthorized, "Current password is incorrect")
		return
	}

	hash, salt, newKDFParams, err := auth.HashUserPassword([]byte(req.NewPassword))
	if err != nil {
		jsonError(w, http.StatusInternalServerError, "Failed to hash password")
		return
	}

	if err := s.store.UpdateUserPassword(ctx, user.ID, hash, salt, newKDFParams.Time, newKDFParams.Memory, newKDFParams.Threads, newKDFParams.Algorithm); err != nil {
		jsonError(w, http.StatusInternalServerError, "Failed to update password")
		return
	}

	// Carry device_label onto the new session; capture it before DeleteUserSessions wipes the row.
	var carryDeviceLabel string
	if caller := sessionFromContext(ctx); caller != nil {
		carryDeviceLabel = caller.DeviceLabel
	}

	// Invalidate all existing sessions, then create a fresh one for this request.
	_ = s.store.DeleteUserSessions(ctx, user.ID)

	params := newUserSessionParams(r, user.ID)
	params.DeviceLabel = carryDeviceLabel
	newSess, err := s.store.CreateUserSession(ctx, params)
	if err != nil {
		// Password was changed but session creation failed — user can re-login.
		jsonError(w, http.StatusInternalServerError, "Password changed but failed to create new session")
		return
	}

	http.SetCookie(w, sessionCookie(r, s.baseURL, newSess.ID, int(userSessionAbsoluteTTL.Seconds())))

	jsonOK(w, loginResponse{
		Token:     newSess.ID,
		ExpiresAt: formatExpiresAt(newSess.ExpiresAt),
	})
}

func (s *Server) handleDeleteAccount(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	sess := sessionFromContext(ctx)
	if sess == nil || sess.UserID == "" {
		jsonError(w, http.StatusForbidden, "User session required")
		return
	}

	user, err := s.store.GetUserByID(ctx, sess.UserID)
	if err != nil || user == nil {
		jsonError(w, http.StatusInternalServerError, "Failed to load user")
		return
	}

	if user.Role == "owner" {
		jsonError(w, http.StatusConflict, "Owners cannot delete their own account; transfer ownership first")
		return
	}

	_ = s.store.DeleteUserSessions(ctx, user.ID)
	if err := s.store.DeleteUser(ctx, user.ID); err != nil {
		jsonError(w, http.StatusInternalServerError, "Failed to delete account")
		return
	}

	// Clear session cookie.
	http.SetCookie(w, sessionCookie(r, s.baseURL, "", -1))

	jsonOK(w, map[string]string{"status": "deleted", "email": user.Email})
}

// handleLogout clears the session cookie and deletes the session.
// Handles both cookie-based and Bearer token sessions.
func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	var token string
	if header := r.Header.Get("Authorization"); strings.HasPrefix(header, "Bearer ") {
		token = strings.TrimPrefix(header, "Bearer ")
	}
	if c, err := r.Cookie("av_session"); err == nil && c.Value != "" {
		if token == "" {
			token = c.Value
		}
	}
	if token != "" {
		_ = s.store.DeleteSession(r.Context(), token)
		s.touchCache.Delete(token)
	}
	http.SetCookie(w, sessionCookie(r, s.baseURL, "", -1))
	jsonOK(w, map[string]string{"status": "ok"})
}
