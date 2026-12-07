package dashboard

import (
	"context"
	"net/http"
	"time"

	"github.com/hostwall/hostwall/internal/config"
	"github.com/hostwall/hostwall/internal/storage"
)

// Alert settings hold webhook URLs and passwords, so only admins see or
// change them, and secrets are never sent back to the browser.

func (s *Server) alertState(r *http.Request) map[string]any {
	a, src, _ := s.o.DB.EffectiveAlerts(r.Context(), s.o.Backend.Snapshot().Config.Alerts)
	out := map[string]any{"alerts": a.Masked(), "source": src, "threshold": a.Threshold(),
		"events": config.AlertEvents, "types": config.AlertChannelTypes}
	if a.Channels == nil {
		out["alerts"] = config.Alerts{Channels: []config.AlertChannel{}, Events: a.Events, AttackThreshold: a.AttackThreshold}
	}
	if s.o.Alerts != nil {
		out["status"] = s.o.Alerts.Statuses()
	}
	return out
}

func (s *Server) handleAlertSettings(w http.ResponseWriter, r *http.Request, _ storage.User) {
	writeJSON(w, http.StatusOK, s.alertState(r))
}

// readAlerts reads alert settings from the request, putting back secrets
// the browser only had masked.
func (s *Server) readAlerts(w http.ResponseWriter, r *http.Request) (config.Alerts, bool) {
	var in config.Alerts
	if !readJSON(w, r, &in) {
		return in, false
	}
	cur, _, _ := s.o.DB.EffectiveAlerts(r.Context(), s.o.Backend.Snapshot().Config.Alerts)
	in.KeepSecrets(cur)
	if err := in.Validate(); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return in, false
	}
	return in, true
}

func (s *Server) handleAlertSave(w http.ResponseWriter, r *http.Request, u storage.User) {
	in, ok := s.readAlerts(w, r)
	if !ok {
		return
	}
	if err := s.o.DB.SaveAlertSettings(r.Context(), &in); err != nil {
		s.internalError(w, "could not save", err)
		return
	}
	s.audit(r, u.Email, "settings.alerts", "", alertText(in))
	s.reloadAndRespond(w, r.Context(), s.alertState(r))
}

func (s *Server) handleAlertReset(w http.ResponseWriter, r *http.Request, u storage.User) {
	if err := s.o.DB.SaveAlertSettings(r.Context(), nil); err != nil {
		s.internalError(w, "could not reset", err)
		return
	}
	s.audit(r, u.Email, "settings.alerts", "", "back to the config file")
	s.reloadAndRespond(w, r.Context(), map[string]any{})
}

// handleAlertTest sends a test message to the channels in the request
// (which may not be saved yet).
func (s *Server) handleAlertTest(w http.ResponseWriter, r *http.Request, _ storage.User) {
	in, ok := s.readAlerts(w, r)
	if !ok {
		return
	}
	if len(in.Channels) == 0 {
		writeError(w, http.StatusBadRequest, "add a channel first")
		return
	}
	if s.o.Alerts == nil {
		writeError(w, http.StatusServiceUnavailable, "alerts aren't running")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	if err := s.o.Alerts.Test(ctx, in.Channels); err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func alertText(a config.Alerts) string {
	if len(a.Channels) == 0 {
		return "alerts off"
	}
	t := ""
	for i, c := range a.Channels {
		if i > 0 {
			t += ", "
		}
		t += c.Type
	}
	return "send to " + t
}
