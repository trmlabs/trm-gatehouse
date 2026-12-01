package server

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"database/sql"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/trmlabs/trm-gatehouse/internal/oidclogin"
	"github.com/trmlabs/trm-gatehouse/internal/store"
)

const (
	oidcFlowCookie = "av_oidc"
	oidcFlowPath   = "/v1/auth/oidc"
	oidcFlowTTL    = 10 * time.Minute
	// A provider sign-in session is short so that removing the person at the provider ends their access within this window.
	oidcSessionTTL = 12 * time.Hour
)

// PersonSignIn is the OIDC provider people sign in through.
type PersonSignIn interface {
	Begin(ctx context.Context) (string, oidclogin.Flow, error)
	Finish(ctx context.Context, code string, f oidclogin.Flow) (oidclogin.Identity, error)
}

// SetPersonSignIn turns on OIDC sign-in for people; passwordsOff also refuses every local password route.
func (s *Server) SetPersonSignIn(p PersonSignIn, passwordsOff bool) error {
	if passwordsOff && p == nil {
		return errors.New("local passwords can be turned off only when OIDC sign-in is configured")
	}
	s.personSignIn = p
	s.passwordsOff = passwordsOff
	return nil
}

// SetHeadlessStart refuses password registration of the first owner, which nobody at a terminal is there to claim.
func (s *Server) SetHeadlessStart() { s.headlessStart = true }

// PasswordsOff reports whether local password sign-in is turned off.
func (s *Server) PasswordsOff() bool { return s.passwordsOff }

// refusePasswordRoute answers a password route when passwords are off and records the attempt; it reports whether it answered.
func (s *Server) refusePasswordRoute(w http.ResponseWriter, r *http.Request, route string) bool {
	if !s.passwordsOff {
		return false
	}
	s.logger.Warn("local password route refused", "event", "auth.password_refused", "route", route, "ip", clientIP(r))
	jsonStatus(w, http.StatusForbidden, map[string]string{"error": "password_sign_in_disabled",
		"message": "Local passwords are turned off on this instance; sign in through your identity provider."})
	return true
}

func (s *Server) oidcCookie(r *http.Request, value string, maxAge int) *http.Cookie {
	// Lax, not Strict: the provider's redirect back is a cross-site navigation that must carry this cookie.
	return &http.Cookie{Name: oidcFlowCookie, Value: value, Path: oidcFlowPath, HttpOnly: true, //nolint:gosec // G124: Secure follows TLS as for av_session
		Secure: isSecureRequest(r, s.baseURL), SameSite: http.SameSiteLaxMode, MaxAge: maxAge}
}

// redirectSignInError sends the browser back to the login page with a fixed reason code.
func (s *Server) redirectSignInError(w http.ResponseWriter, r *http.Request, code string) {
	http.SetCookie(w, s.oidcCookie(r, "", -1))
	http.Redirect(w, r, "/login?sso_error="+url.QueryEscape(code), http.StatusFound)
}

func (s *Server) handleOIDCLogin(w http.ResponseWriter, r *http.Request) {
	if s.personSignIn == nil {
		http.NotFound(w, r)
		return
	}
	authURL, f, err := s.personSignIn.Begin(r.Context())
	if err != nil {
		s.logger.Warn("oidc sign-in could not start", "event", "auth.oidc_refused", "reason", signInReason(err), "ip", clientIP(r))
		s.redirectSignInError(w, r, "unavailable")
		return
	}
	http.SetCookie(w, s.oidcCookie(r, f.State+"."+f.Nonce+"."+f.Verifier, int(oidcFlowTTL.Seconds())))
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, authURL, http.StatusFound)
}

func (s *Server) handleOIDCCallback(w http.ResponseWriter, r *http.Request) {
	if s.personSignIn == nil {
		http.NotFound(w, r)
		return
	}
	ip := clientIP(r)
	q := r.URL.Query()
	c, err := r.Cookie(oidcFlowCookie)
	parts := []string{}
	if err == nil {
		parts = strings.Split(c.Value, ".")
	}
	if len(parts) != 3 || q.Get("state") == "" || subtle.ConstantTimeCompare([]byte(parts[0]), []byte(q.Get("state"))) != 1 {
		s.logger.Warn("oidc sign-in refused", "event", "auth.oidc_refused", "reason", "state_mismatch", "ip", ip)
		s.redirectSignInError(w, r, "expired")
		return
	}
	if q.Get("error") != "" {
		s.logger.Warn("oidc sign-in refused", "event", "auth.oidc_refused", "reason", "provider_error", "ip", ip)
		s.redirectSignInError(w, r, "denied")
		return
	}
	id, err := s.personSignIn.Finish(r.Context(), q.Get("code"), oidclogin.Flow{State: parts[0], Nonce: parts[1], Verifier: parts[2]})
	if err != nil {
		reason := signInReason(err)
		s.logger.Warn("oidc sign-in refused", "event", "auth.oidc_refused", "reason", reason, "email", id.Email, "ip", ip)
		code := "failed"
		var e *oidclogin.Error
		switch {
		case errors.As(err, &e) && e.Unavailable:
			code = "unavailable"
		case reason == "no_role":
			code = "no_role"
			s.withdrawPerson(r.Context(), id.Email)
		}
		s.redirectSignInError(w, r, code)
		return
	}
	user, code := s.provisionPerson(r.Context(), id)
	if user == nil {
		s.logger.Warn("oidc sign-in refused", "event", "auth.oidc_refused", "reason", code, "email", id.Email, "ip", ip)
		s.redirectSignInError(w, r, code)
		return
	}
	params := newUserSessionParams(r, user.ID)
	params.ExpiresAt = time.Now().Add(oidcSessionTTL)
	params.DeviceLabel = "browser (identity provider)"
	session, err := s.store.CreateUserSession(r.Context(), params)
	if err != nil {
		s.redirectSignInError(w, r, "failed")
		return
	}
	http.SetCookie(w, s.oidcCookie(r, "", -1))
	http.SetCookie(w, sessionCookie(r, s.baseURL, session.ID, int(oidcSessionTTL.Seconds())))
	s.logger.Info("oidc sign-in", "event", "auth.oidc_sign_in", "email", user.Email, "role", user.Role, "ip", ip)
	s.captureEvent(r, "av.login", nil, map[string]string{"email": user.Email, "method": "oidc"})
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, "/", http.StatusFound)
}

func signInReason(err error) string {
	var e *oidclogin.Error
	if errors.As(err, &e) {
		return e.Reason
	}
	return "error"
}

// providerOnlyKDF labels an account the provider created; no KDF derives it, so no password matches and no reset is sent.
const providerOnlyKDF = "provider-only"

// unusablePassword is random bytes under providerOnlyKDF, for a row the users table requires.
func unusablePassword() (hash, salt []byte, kdfTime, kdfMemory uint32, kdfThreads uint8, kdfAlgo string, err error) {
	hash, salt = make([]byte, 32), make([]byte, 16)
	if _, err = rand.Read(hash); err == nil {
		_, err = rand.Read(salt)
	}
	return hash, salt, 0, 0, 0, providerOnlyKDF, err
}

// provisionPerson finds or creates the account for a signed-in person and sets its role from their groups; on refusal it returns a reason code.
func (s *Server) provisionPerson(ctx context.Context, id oidclogin.Identity) (*store.User, string) {
	s.personRoleMu.Lock()
	defer s.personRoleMu.Unlock()
	user, err := s.findUserByEmail(ctx, id.Email)
	switch {
	case errors.Is(err, errEmailAmbiguous):
		return nil, "duplicate_email"
	case err != nil && !errors.Is(err, sql.ErrNoRows):
		return nil, "failed"
	}
	if err != nil {
		count, cerr := s.store.CountUsers(ctx)
		if cerr != nil {
			return nil, "failed"
		}
		hash, salt, kt, km, kth, algo, herr := unusablePassword()
		if herr != nil {
			return nil, "failed"
		}
		// The first account must be an owner, so the instance never starts without one.
		if count == 0 {
			if id.Role != oidclogin.RoleOwner {
				return nil, "no_role"
			}
			var vaultID string
			if v, _ := s.store.GetVault(ctx, store.DefaultVault); v != nil {
				vaultID = v.ID
			}
			user, err = s.store.RegisterFirstUser(ctx, id.Email, hash, salt, vaultID, kt, km, kth, algo)
			if err != nil {
				return nil, "failed"
			}
			s.initialized.Store(true)
			return user, ""
		}
		if msg := s.checkEmailDomain(ctx, id.Email); msg != "" {
			return nil, "domain"
		}
		user, err = s.store.CreateUser(ctx, id.Email, hash, salt, id.Role, kt, km, kth, algo)
		if err != nil {
			return nil, "failed"
		}
	} else if !user.IsActive {
		// An unverified row may carry a password someone else chose at registration, so it is replaced before activation.
		hash, salt, kt, km, kth, algo, herr := unusablePassword()
		if herr != nil || s.store.UpdateUserPassword(ctx, user.ID, hash, salt, kt, km, kth, algo) != nil {
			return nil, "failed"
		}
	}
	if !user.IsActive {
		if s.store.ActivateUser(ctx, user.ID) != nil {
			return nil, "failed"
		}
		user.IsActive = true
	}
	if user.Role != id.Role {
		err := s.store.SetUserRoleKeepingOwner(ctx, user.ID, id.Role)
		if errors.Is(err, store.ErrLastOwner) {
			s.logger.Warn("oidc sign-in kept the last owner", "event", "auth.oidc_last_owner_kept", "email", user.Email, "mapped_role", id.Role)
			return user, ""
		}
		if err != nil {
			return nil, "failed"
		}
		user.Role = id.Role
	}
	return user, ""
}

var errEmailAmbiguous = errors.New("more than one account matches the email")

// findUserByEmail matches an account ignoring case, since older accounts keep the case typed at registration.
func (s *Server) findUserByEmail(ctx context.Context, email string) (*store.User, error) {
	if u, err := s.store.GetUserByEmail(ctx, email); err == nil || !errors.Is(err, sql.ErrNoRows) {
		return u, err
	}
	users, err := s.store.ListUsers(ctx)
	if err != nil {
		return nil, err
	}
	var found *store.User
	for i := range users {
		if strings.EqualFold(users[i].Email, email) {
			if found != nil {
				return nil, errEmailAmbiguous
			}
			found = &users[i]
		}
	}
	if found == nil {
		return nil, sql.ErrNoRows
	}
	return found, nil
}

// withdrawPerson takes the instance role, sessions and minted proxy tokens from an account whose person the provider no longer maps to any role.
func (s *Server) withdrawPerson(ctx context.Context, email string) {
	if email == "" {
		return
	}
	s.personRoleMu.Lock()
	defer s.personRoleMu.Unlock()
	user, err := s.findUserByEmail(ctx, email)
	if err != nil {
		return
	}
	if user.Role != oidclogin.RoleNoAccess {
		err := s.store.SetUserRoleKeepingOwner(ctx, user.ID, oidclogin.RoleNoAccess)
		if errors.Is(err, store.ErrLastOwner) {
			s.logger.Warn("oidc sign-in kept the last owner", "event", "auth.oidc_last_owner_kept", "email", user.Email, "mapped_role", "")
			return
		}
		if err != nil {
			s.logger.Error("oidc sign-in could not withdraw a role", "event", "auth.oidc_withdraw_failed", "email", user.Email)
			return
		}
	}
	if err := errors.Join(s.store.DeleteUserSessions(ctx, user.ID), s.store.DeleteSessionsMintedBy(ctx, user.ID)); err != nil {
		s.logger.Error("oidc sign-in could not end sessions", "event", "auth.oidc_withdraw_failed", "email", user.Email)
		return
	}
	s.logger.Warn("oidc sign-in withdrew access", "event", "auth.oidc_withdrawn", "email", user.Email)
}
