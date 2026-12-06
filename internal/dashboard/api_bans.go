package dashboard

import (
	"fmt"
	"net/http"

	"github.com/hostwall/hostwall/internal/config"
	"github.com/hostwall/hostwall/internal/storage"
)

// banState returns the automatic ban limits in effect and where they come
// from ("file" or "dashboard").
func (s *Server) banState(r *http.Request) map[string]any {
	b := config.DefaultBans
	if c := s.o.Backend.Snapshot().Config.Bans; c != nil {
		b = *c
	}
	src := "file"
	if saved, err := s.o.DB.BanSettings(r.Context()); err == nil && saved != nil && saved.Validate() == nil {
		b, src = *saved, "dashboard"
	}
	return map[string]any{"attacks": b.Attacks, "not_found": b.NotFound, "window": b.Window, "duration": b.Duration, "source": src}
}

func (s *Server) handleBanSettings(w http.ResponseWriter, r *http.Request, _ storage.User) {
	writeJSON(w, http.StatusOK, s.banState(r))
}

func (s *Server) handleBanSave(w http.ResponseWriter, r *http.Request, u storage.User) {
	var in config.Bans
	if !readJSON(w, r, &in) {
		return
	}
	in.Normalize()
	if err := in.Validate(); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.o.DB.SaveBanSettings(r.Context(), &in); err != nil {
		s.internalError(w, "could not save", err)
		return
	}
	s.audit(r, u.Email, "settings.bans", "", banText(in))
	s.reloadAndRespond(w, r.Context(), s.banState(r))
}

// handleBanReset goes back to the config file's limits.
func (s *Server) handleBanReset(w http.ResponseWriter, r *http.Request, u storage.User) {
	if err := s.o.DB.SaveBanSettings(r.Context(), nil); err != nil {
		s.internalError(w, "could not reset", err)
		return
	}
	s.audit(r, u.Email, "settings.bans", "", "back to the config file")
	s.reloadAndRespond(w, r.Context(), map[string]any{})
}

// banText describes ban limits for the activity log.
func banText(b config.Bans) string {
	if b.Attacks == 0 && b.NotFound == 0 {
		return "automatic bans off"
	}
	limit := func(n int, what string) string {
		if n == 0 {
			return what + " off"
		}
		return fmt.Sprintf("%d %s", n, what)
	}
	return fmt.Sprintf("%s, %s within %s; bans last %s", limit(b.Attacks, "attacks"), limit(b.NotFound, "not found"), b.Window, b.Duration)
}
