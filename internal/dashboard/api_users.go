package dashboard

import (
	"errors"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/hostwall/hostwall/internal/auth"
	"github.com/hostwall/hostwall/internal/storage"
)

type userHandler = func(http.ResponseWriter, *http.Request, storage.User)

// roleCheck lets every role read, and only admins and editors change
// anything; anyone may change their own password and 2FA.
func roleCheck(pattern string, h userHandler) userHandler {
	method, path, _ := strings.Cut(pattern, " ")
	// The site check only reads: it looks up DNS and asks the app for a page.
	if method == http.MethodGet || strings.HasPrefix(path, "/api/account/") || path == "/api/sites/check" {
		return h
	}
	return func(w http.ResponseWriter, r *http.Request, u storage.User) {
		if !u.CanEdit() {
			writeError(w, http.StatusForbidden, "your account can only view; ask an admin to make you an editor")
			return
		}
		h(w, r, u)
	}
}

// adminOnly is for managing users.
func adminOnly(h userHandler) userHandler {
	return func(w http.ResponseWriter, r *http.Request, u storage.User) {
		if u.Role != storage.RoleAdmin {
			writeError(w, http.StatusForbidden, "only admins can manage users")
			return
		}
		h(w, r, u)
	}
}

var userNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._@+-]{1,63}$`)

type userView struct {
	ID          int64     `json:"id"`
	Username    string    `json:"username"`
	Role        string    `json:"role"`
	TOTP        bool      `json:"totp_enabled"`
	MustChange  bool      `json:"must_change_password"`
	CreatedAt   time.Time `json:"created_at"`
	CurrentUser bool      `json:"you,omitempty"`
}

func (s *Server) handleUsers(w http.ResponseWriter, r *http.Request, me storage.User) {
	users, err := s.o.DB.Users(r.Context())
	if err != nil {
		s.internalError(w, "database error", err)
		return
	}
	out := make([]userView, 0, len(users))
	for _, u := range users {
		out = append(out, userView{ID: u.ID, Username: u.Email, Role: u.Role, TOTP: u.TOTPSecret != "", MustChange: u.MustChange,
			CreatedAt: u.CreatedAt, CurrentUser: u.ID == me.ID})
	}
	writeJSON(w, http.StatusOK, map[string]any{"users": out})
}

// handleUserCreate adds a user with a random first password, shown once.
func (s *Server) handleUserCreate(w http.ResponseWriter, r *http.Request, me storage.User) {
	var in struct {
		Username string `json:"username"`
		Role     string `json:"role"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	name := strings.ToLower(strings.TrimSpace(in.Username))
	if !userNameRe.MatchString(name) {
		writeError(w, http.StatusBadRequest, "use 2 to 64 letters, digits or . _ @ + - for the user name, such as alex or alex@example.com")
		return
	}
	if !storage.ValidRole(in.Role) {
		writeError(w, http.StatusBadRequest, "choose a role: admin, editor or viewer")
		return
	}
	if _, err := s.o.DB.UserByEmail(r.Context(), name); err == nil {
		writeError(w, http.StatusConflict, "a user with that name already exists")
		return
	}
	pw := auth.InitialPassword()
	hash, err := auth.HashPassword(pw)
	if err != nil {
		s.internalError(w, "could not hash password", err)
		return
	}
	if _, err := s.o.DB.CreateUser(r.Context(), storage.User{Email: name, PassHash: hash, MustChange: true, Role: in.Role}); err != nil {
		s.internalError(w, "could not create user", err)
		return
	}
	s.audit(r, me.Email, "user.create", name, "role "+in.Role)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "username": name, "password": pw})
}

func (s *Server) userFromPath(w http.ResponseWriter, r *http.Request) (storage.User, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err == nil {
		var u storage.User
		if u, err = s.o.DB.UserByID(r.Context(), id); err == nil {
			return u, true
		}
	}
	writeError(w, http.StatusNotFound, "no such user")
	return storage.User{}, false
}

func (s *Server) handleUserUpdate(w http.ResponseWriter, r *http.Request, me storage.User) {
	u, ok := s.userFromPath(w, r)
	if !ok {
		return
	}
	var in struct {
		Role string `json:"role"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	if !storage.ValidRole(in.Role) {
		writeError(w, http.StatusBadRequest, "choose a role: admin, editor or viewer")
		return
	}
	if err := s.o.DB.SetUserRole(r.Context(), u.ID, in.Role); err != nil {
		if errors.Is(err, storage.ErrLastAdmin) {
			writeError(w, http.StatusConflict, "there must always be at least one admin; make someone else an admin first")
			return
		}
		s.internalError(w, "could not change role", err)
		return
	}
	s.audit(r, me.Email, "user.role", u.Email, u.Role+" → "+in.Role)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// handleUserReset gives another user a new first password and turns their
// 2FA off, for a lost password or phone.
func (s *Server) handleUserReset(w http.ResponseWriter, r *http.Request, me storage.User) {
	u, ok := s.userFromPath(w, r)
	if !ok {
		return
	}
	if u.ID == me.ID {
		writeError(w, http.StatusBadRequest, "change your own password in Settings → Account")
		return
	}
	pw := auth.InitialPassword()
	hash, err := auth.HashPassword(pw)
	if err != nil {
		s.internalError(w, "could not hash password", err)
		return
	}
	if err := s.o.DB.ResetUserPassword(r.Context(), u.ID, hash); err != nil {
		s.internalError(w, "could not reset password", err)
		return
	}
	s.audit(r, me.Email, "user.reset", u.Email, "new password; 2FA off")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "username": u.Email, "password": pw})
}

func (s *Server) handleUserDelete(w http.ResponseWriter, r *http.Request, me storage.User) {
	u, ok := s.userFromPath(w, r)
	if !ok {
		return
	}
	if u.ID == me.ID {
		writeError(w, http.StatusBadRequest, "you can't delete your own account; ask another admin")
		return
	}
	if err := s.o.DB.DeleteUser(r.Context(), u.ID); err != nil {
		if errors.Is(err, storage.ErrLastAdmin) {
			writeError(w, http.StatusConflict, "there must always be at least one admin")
			return
		}
		s.internalError(w, "could not delete user", err)
		return
	}
	s.audit(r, me.Email, "user.delete", u.Email, "")
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}
