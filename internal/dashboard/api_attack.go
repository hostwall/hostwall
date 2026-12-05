package dashboard

import (
	"fmt"
	"net/http"
	"sort"
	"time"

	"github.com/hostwall/hostwall/internal/proxy"
	"github.com/hostwall/hostwall/internal/storage"
)

// attackState describes "under attack" mode and the sites in flood mode.
func attackState(snap Snapshot, now time.Time) map[string]any {
	type floodView struct {
		Site  string    `json:"site"`
		Until time.Time `json:"until"`
	}
	floods := []floodView{}
	for site, until := range snap.Floods {
		if until.After(now) {
			floods = append(floods, floodView{site, until})
		}
	}
	sort.Slice(floods, func(i, j int) bool { return floods[i].Site < floods[j].Site })
	on := !snap.UnderAttackUntil.IsZero() && snap.UnderAttackUntil.After(now)
	var until any
	forever := on && !snap.UnderAttackUntil.Before(storage.UnderAttackForever)
	if on && !forever {
		until = snap.UnderAttackUntil
	}
	return map[string]any{"on": on, "until": until, "forever": forever, "floods": floods}
}

func (s *Server) handleUnderAttack(w http.ResponseWriter, r *http.Request, _ storage.User) {
	writeJSON(w, http.StatusOK, attackState(s.o.Backend.Snapshot(), time.Now()))
}

// handleUnderAttackOn turns "under attack" mode on for some minutes, or
// until it is turned off (minutes 0).
func (s *Server) handleUnderAttackOn(w http.ResponseWriter, r *http.Request, u storage.User) {
	var in struct {
		Minutes int `json:"minutes"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	if in.Minutes < 0 || in.Minutes > 30*24*60 {
		writeError(w, http.StatusBadRequest, "choose up to 30 days, or until you turn it off")
		return
	}
	until, detail := storage.UnderAttackForever, "on until turned off"
	if in.Minutes > 0 {
		until = time.Now().Add(time.Duration(in.Minutes) * time.Minute).Truncate(time.Second)
		detail = "on until " + until.UTC().Format("2 Jan 2006 15:04 UTC")
	}
	if err := s.o.DB.SetUnderAttack(r.Context(), until); err != nil {
		s.internalError(w, "could not save", err)
		return
	}
	s.audit(r, u.Email, "settings.under_attack", "", detail)
	s.reloadAndRespond(w, r.Context(), map[string]any{})
}

func (s *Server) handleUnderAttackOff(w http.ResponseWriter, r *http.Request, u storage.User) {
	if err := s.o.DB.SetUnderAttack(r.Context(), time.Time{}); err != nil {
		s.internalError(w, "could not save", err)
		return
	}
	s.audit(r, u.Email, "settings.under_attack", "", "off")
	s.reloadAndRespond(w, r.Context(), map[string]any{})
}

// handleFloodEnd takes a site out of flood mode before it ends by itself.
func (s *Server) handleFloodEnd(w http.ResponseWriter, r *http.Request, u storage.User) {
	site := r.PathValue("site")
	if _, ok := s.findSite(site); !ok {
		writeError(w, http.StatusNotFound, "unknown site")
		return
	}
	proxy.EndFlood(site)
	s.audit(r, u.Email, "site.flood_end", site, fmt.Sprintf("flood protection reset by %s", u.Email))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}
