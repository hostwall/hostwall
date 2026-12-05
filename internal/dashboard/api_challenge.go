package dashboard

import (
	"fmt"
	"net/http"

	"github.com/hostwall/hostwall/internal/config"
	"github.com/hostwall/hostwall/internal/storage"
)

// challengeState returns the visitor check settings in effect. The secret
// key is never sent back; secret_set says whether one is stored.
func (s *Server) challengeState(r *http.Request) map[string]any {
	c := s.o.Backend.Snapshot().Config.Challenge
	src := "file"
	if saved, err := s.o.DB.ChallengeSettings(r.Context()); err == nil && saved != nil && saved.Validate() == nil {
		c, src = *saved, "dashboard"
	}
	return map[string]any{
		"provider": c.Provider, "difficulty": c.Difficulty, "valid_for": c.ValidFor,
		"site_key": c.SiteKey, "secret_set": c.SecretKey != "", "source": src,
	}
}

func (s *Server) handleChallengeSettings(w http.ResponseWriter, r *http.Request, _ storage.User) {
	writeJSON(w, http.StatusOK, s.challengeState(r))
}

// handleChallengeSave stores the visitor check settings. An empty secret
// key keeps the one already in effect for the same provider.
func (s *Server) handleChallengeSave(w http.ResponseWriter, r *http.Request, u storage.User) {
	var in config.Challenge
	if !readJSON(w, r, &in) {
		return
	}
	in.Normalize()
	if in.SecretKey == "" && in.Provider != config.ChallengePoW {
		cur := s.o.Backend.Snapshot().Config.Challenge
		if saved, err := s.o.DB.ChallengeSettings(r.Context()); err == nil && saved != nil {
			cur = *saved
		}
		if cur.Provider == in.Provider {
			in.SecretKey = cur.SecretKey
		}
	}
	if in.Provider == config.ChallengePoW {
		in.SiteKey, in.SecretKey = "", ""
	}
	if err := in.Validate(); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.o.DB.SaveChallengeSettings(r.Context(), &in); err != nil {
		s.internalError(w, "could not save", err)
		return
	}
	detail := fmt.Sprintf("%s, passes last %s", in.Provider, in.ValidFor)
	if in.Provider == config.ChallengePoW {
		detail = fmt.Sprintf("built-in check (difficulty %d), passes last %s", in.Difficulty, in.ValidFor)
	}
	s.audit(r, u.Email, "settings.challenge", "", detail)
	s.reloadAndRespond(w, r.Context(), s.challengeState(r))
}

// handleChallengeReset goes back to the config file's settings.
func (s *Server) handleChallengeReset(w http.ResponseWriter, r *http.Request, u storage.User) {
	if err := s.o.DB.SaveChallengeSettings(r.Context(), nil); err != nil {
		s.internalError(w, "could not reset", err)
		return
	}
	s.audit(r, u.Email, "settings.challenge", "", "back to the config file")
	s.reloadAndRespond(w, r.Context(), map[string]any{})
}
