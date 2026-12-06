package dashboard

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/hostwall/hostwall/internal/storage"
)

// handleRequests lists the request log, newest first.
//
//	GET /api/requests?site=&ip=&method=&action=&status=4xx&q=&before=&after=&limit=
func (s *Server) handleRequests(w http.ResponseWriter, r *http.Request, _ storage.User) {
	q := r.URL.Query()
	f := storage.RequestFilter{
		Site:     q.Get("site"),
		ClientIP: strings.TrimSpace(q.Get("ip")),
		Country:  q.Get("country"),
		Method:   q.Get("method"),
		Action:   q.Get("action"),
		Search:   strings.TrimSpace(q.Get("q")),
	}
	switch st := strings.ToLower(q.Get("status")); {
	case len(st) == 3 && strings.HasSuffix(st, "xx") && st[0] >= '1' && st[0] <= '5':
		f.Status = int(st[0] - '0')
	case st != "":
		f.Status, _ = strconv.Atoi(st)
	}
	f.BeforeID, _ = strconv.ParseInt(q.Get("before"), 10, 64)
	f.AfterID, _ = strconv.ParseInt(q.Get("after"), 10, 64)
	f.Limit, _ = strconv.Atoi(q.Get("limit"))
	if f.Limit <= 0 || f.Limit > 200 {
		f.Limit = 100
	}
	list, err := s.o.DB.Requests(r.Context(), f)
	if err != nil {
		s.internalError(w, "database error", err)
		return
	}
	var next int64
	if len(list) == f.Limit {
		next = list[len(list)-1].ID
	}
	s.fillRequestCountries(list)
	snap := s.o.Backend.Snapshot()
	writeJSON(w, http.StatusOK, map[string]any{
		"requests":    nonNil(list),
		"next_before": next,
		"enabled":     snap.RequestLog,
		"days":        snap.RequestLogDays,
	})
}

// handleRequest returns one request log entry, with the security event
// recorded for it (if any) and a cURL command to replay it.
func (s *Server) handleRequest(w http.ResponseWriter, r *http.Request, _ storage.User) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad id")
		return
	}
	req, err := s.o.DB.Request(r.Context(), id)
	if errors.Is(err, storage.ErrNotFound) {
		writeError(w, http.StatusNotFound, "this request is no longer in the log")
		return
	}
	if err != nil {
		s.internalError(w, "database error", err)
		return
	}
	if req.Country == "" {
		req.Country = s.country(req.ClientIP)
	}
	eventID, err := s.o.DB.EventIDForRequest(r.Context(), req.RequestID)
	if err != nil {
		s.internalError(w, "database error", err)
		return
	}
	scheme := "https"
	if site, ok := s.findSite(req.Site); ok && !s.o.Backend.Snapshot().TLSSites[site.Domain] {
		scheme = "http"
	}
	curl := "curl"
	if req.Method != http.MethodGet {
		curl += " -X " + shellQuote(req.Method)
	}
	if req.UserAgent != "" {
		curl += " -A " + shellQuote(req.UserAgent)
	}
	curl += " " + shellQuote(scheme+"://"+req.Host+req.URI)
	writeJSON(w, http.StatusOK, map[string]any{"request": req, "event_id": eventID, "curl": curl})
}

func (s *Server) requestLogState(r *http.Request) map[string]any {
	snap := s.o.Backend.Snapshot()
	src := "file"
	if v, _ := s.o.DB.Setting(r.Context(), storage.KeyRequestLog); v != "" {
		src = "dashboard"
	} else if v, _ := s.o.DB.Setting(r.Context(), storage.KeyRequestLogDays); v != "" {
		src = "dashboard"
	}
	return map[string]any{"enabled": snap.RequestLog, "days": snap.RequestLogDays, "source": src, "max_rows": storage.MaxRequestRows}
}

// handleRequestLogSettings returns the request log settings in effect.
func (s *Server) handleRequestLogSettings(w http.ResponseWriter, r *http.Request, _ storage.User) {
	writeJSON(w, http.StatusOK, s.requestLogState(r))
}

// handleRequestLogSave turns the request log on or off and sets how long it
// is kept. Saved in the database; it takes precedence over the config file.
func (s *Server) handleRequestLogSave(w http.ResponseWriter, r *http.Request, u storage.User) {
	var in struct {
		Enabled bool `json:"enabled"`
		Days    int  `json:"days"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	if in.Days < 1 || in.Days > 90 {
		writeError(w, http.StatusBadRequest, "keep the request log for 1 to 90 days")
		return
	}
	ctx := r.Context()
	if err := s.o.DB.SetSetting(ctx, storage.KeyRequestLog, strconv.FormatBool(in.Enabled)); err != nil {
		s.internalError(w, "could not save", err)
		return
	}
	if err := s.o.DB.SetSetting(ctx, storage.KeyRequestLogDays, strconv.Itoa(in.Days)); err != nil {
		s.internalError(w, "could not save", err)
		return
	}
	detail := "off"
	if in.Enabled {
		detail = fmt.Sprintf("on, kept for %d days", in.Days)
	}
	s.audit(r, u.Email, "settings.request_log", "", detail)
	s.reloadAndRespond(w, ctx, map[string]any{})
}

// handleRequestLogReset goes back to the config file's settings.
func (s *Server) handleRequestLogReset(w http.ResponseWriter, r *http.Request, u storage.User) {
	ctx := r.Context()
	_ = s.o.DB.DeleteSetting(ctx, storage.KeyRequestLog)
	_ = s.o.DB.DeleteSetting(ctx, storage.KeyRequestLogDays)
	s.audit(r, u.Email, "settings.request_log", "", "back to the config file")
	s.reloadAndRespond(w, ctx, map[string]any{})
}
