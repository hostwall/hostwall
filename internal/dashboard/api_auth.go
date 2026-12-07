package dashboard

import (
	"encoding/base64"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	qrcode "github.com/skip2/go-qrcode"

	"github.com/hostwall/hostwall/internal/auth"
	"github.com/hostwall/hostwall/internal/storage"
)

func userJSON(u storage.User) map[string]any {
	return map[string]any{
		"username":             u.Email,
		"totp_enabled":         u.TOTPSecret != "",
		"must_change_password": u.MustChange,
		"role":                 u.Role,
	}
}

func (s *Server) handleState(w http.ResponseWriter, r *http.Request) {
	// setup_required stays for older UIs: accounts are created on first start.
	resp := map[string]any{"setup_required": false, "version": s.o.Version, "user": nil}
	if u, ok := s.currentUser(r); ok {
		resp["user"] = userJSON(u)
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Username string `json:"username"`
		Email    string `json:"email"` // older UIs
		Password string `json:"password"`
		Code     string `json:"code"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	name := strings.TrimSpace(strings.ToLower(in.Username))
	if name == "" {
		name = strings.TrimSpace(strings.ToLower(in.Email))
	}
	key := clientKey(r)
	if !s.logins.Allowed(key) || !s.userLogins.Allowed(name) {
		writeError(w, http.StatusTooManyRequests, "too many failed sign-ins; wait 15 minutes (or restart hostwall)")
		return
	}
	u, err := s.o.DB.UserByEmail(r.Context(), name)
	if err != nil && !errors.Is(err, storage.ErrNotFound) {
		s.internalError(w, "database error", err)
		return
	}
	fail := func(msg string, needCode bool) {
		s.logins.Fail(key)
		s.userLogins.Fail(name)
		s.o.Log.Warn("failed dashboard sign-in", "username", name, "ip", key)
		s.audit(r, clip(name, 64), "auth.login_failed", "", msg)
		body := map[string]any{"error": msg}
		if needCode {
			body["need_code"] = true
		}
		writeJSON(w, http.StatusUnauthorized, body)
	}
	if !auth.CheckPasswordOrDummy(u.PassHash, in.Password) {
		fail("wrong username or password", false)
		return
	}
	if u.TOTPSecret != "" {
		code := strings.TrimSpace(in.Code)
		if code == "" {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "enter the 6-digit code from your authenticator app", "need_code": true})
			return
		}
		if !s.totp.Verify(u.Email, u.TOTPSecret, code) {
			fail("that code didn't match; check your phone's clock and try the next code", true)
			return
		}
	}
	s.logins.Reset(key)
	s.userLogins.Reset(name)
	if err := s.startSession(w, r, u.ID); err != nil {
		s.internalError(w, "could not sign in", err)
		return
	}
	s.audit(r, u.Email, "auth.login", "", "")
	if s.o.OnSignIn != nil {
		s.o.OnSignIn(u.Email, clientKey(r))
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "user": userJSON(u)})
}

func (s *Server) startSession(w http.ResponseWriter, r *http.Request, userID int64) error {
	token := auth.RandomToken(32)
	if err := s.o.DB.CreateSession(r.Context(), auth.HashToken(token), userID, sessionTTL); err != nil {
		return err
	}
	http.SetCookie(w, &http.Cookie{
		Name: cookieName, Value: token, Path: "/", MaxAge: int(sessionTTL.Seconds()),
		HttpOnly: true, Secure: s.o.SecureCookies, SameSite: http.SameSiteStrictMode,
	})
	return nil
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if u, ok := s.currentUser(r); ok {
		s.audit(r, u.Email, "auth.logout", "", "")
	}
	if c, err := r.Cookie(cookieName); err == nil {
		_ = s.o.DB.DeleteSession(r.Context(), auth.HashToken(c.Value))
	}
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: "", Path: "/", MaxAge: -1, HttpOnly: true,
		Secure: s.o.SecureCookies, SameSite: http.SameSiteStrictMode})
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handlePassword(w http.ResponseWriter, r *http.Request, u storage.User) {
	var in struct {
		Current string `json:"current"`
		New     string `json:"new"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	key := confirmKey(u)
	if !s.confirm.Allowed(key) {
		writeError(w, http.StatusTooManyRequests, "too many wrong passwords; wait 15 minutes")
		return
	}
	if !auth.CheckPassword(u.PassHash, in.Current) {
		s.confirm.Fail(key)
		s.audit(r, u.Email, "account.password_failed", "", "wrong current password")
		writeError(w, http.StatusUnauthorized, "current password is wrong")
		return
	}
	s.confirm.Reset(key)
	if in.New == in.Current {
		writeError(w, http.StatusBadRequest, "choose a password different from the current one")
		return
	}
	hash, err := auth.HashPassword(in.New)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	keep := ""
	if c, err := r.Cookie(cookieName); err == nil {
		keep = auth.HashToken(c.Value)
	}
	if err := s.o.DB.SetPassword(r.Context(), u.ID, hash, keep); err != nil {
		s.internalError(w, "could not change password", err)
		return
	}
	if s.o.OnPasswordChanged != nil {
		s.o.OnPasswordChanged()
	}
	s.o.Log.Info("dashboard password changed", "username", u.Email)
	s.audit(r, u.Email, "account.password", "", "")
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// ---------- two-factor authentication ----------

func (s *Server) handleTOTPSetup(w http.ResponseWriter, r *http.Request, u storage.User) {
	var in struct{}
	if !readJSON(w, r, &in) {
		return
	}
	if u.TOTPSecret != "" {
		writeError(w, http.StatusConflict, "two-factor authentication is already on")
		return
	}
	secret := auth.NewTOTPSecret()
	otpURL := auth.TOTPURL(secret, u.Email)
	png, err := qrcode.Encode(otpURL, qrcode.Medium, 240)
	if err != nil {
		s.internalError(w, "could not create QR code", err)
		return
	}
	s.pending.Store(u.ID, pendingTOTP{secret: secret, expires: time.Now().Add(15 * time.Minute)})
	writeJSON(w, http.StatusOK, map[string]string{
		"secret":      secret,
		"otpauth_url": otpURL,
		"qr":          "data:image/png;base64," + base64.StdEncoding.EncodeToString(png),
	})
}

func (s *Server) handleTOTPEnable(w http.ResponseWriter, r *http.Request, u storage.User) {
	var in struct {
		Code string `json:"code"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	v, ok := s.pending.Load(u.ID)
	if !ok || time.Now().After(v.(pendingTOTP).expires) {
		s.pending.Delete(u.ID)
		writeError(w, http.StatusBadRequest, "setup expired; start again")
		return
	}
	p := v.(pendingTOTP)
	if !s.totp.Verify("enable:"+u.Email, p.secret, strings.TrimSpace(in.Code)) {
		writeError(w, http.StatusUnauthorized, "that code didn't match; check your phone's clock and try the next code")
		return
	}
	if err := s.o.DB.SetTOTP(r.Context(), u.ID, p.secret); err != nil {
		s.internalError(w, "could not save", err)
		return
	}
	s.pending.Delete(u.ID)
	s.o.Log.Info("two-factor authentication turned on", "username", u.Email)
	s.audit(r, u.Email, "account.2fa_on", "", "")
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleTOTPDisable(w http.ResponseWriter, r *http.Request, u storage.User) {
	var in struct {
		Password string `json:"password"`
		Code     string `json:"code"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	if u.TOTPSecret == "" {
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
		return
	}
	key := confirmKey(u)
	if !s.confirm.Allowed(key) {
		writeError(w, http.StatusTooManyRequests, "too many wrong attempts; wait 15 minutes")
		return
	}
	if !auth.CheckPassword(u.PassHash, in.Password) || !s.totp.Verify(u.Email, u.TOTPSecret, strings.TrimSpace(in.Code)) {
		s.confirm.Fail(key)
		s.audit(r, u.Email, "account.2fa_off_failed", "", "wrong password or code")
		writeError(w, http.StatusUnauthorized, "wrong password or code")
		return
	}
	s.confirm.Reset(key)
	if err := s.o.DB.SetTOTP(r.Context(), u.ID, ""); err != nil {
		s.internalError(w, "could not save", err)
		return
	}
	s.o.Log.Warn("two-factor authentication turned off", "username", u.Email)
	s.audit(r, u.Email, "account.2fa_off", "", "")
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// confirmKey is the limiter key for re-entering the password while signed in.
func confirmKey(u storage.User) string { return "user:" + strconv.FormatInt(u.ID, 10) }
