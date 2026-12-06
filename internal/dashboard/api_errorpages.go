package dashboard

import (
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/hostwall/hostwall/internal/config"
	"github.com/hostwall/hostwall/internal/storage"
)

// errorPageKinds describes the pages that can be replaced.
var errorPageKinds = []map[string]any{
	{"kind": config.PageBlocked, "label": "Blocked", "status": 403, "text": "An attack rule, access rule, bot rule or ban stopped the request."},
	{"kind": config.PageRateLimited, "label": "Too many requests", "status": 429, "text": "The visitor went over a rate limit."},
	{"kind": config.PageUnavailable, "label": "Website unavailable", "status": 502, "text": "Your app isn't answering, or took too long."},
	{"kind": config.PageTooLarge, "label": "Request too large", "status": 413, "text": "An upload went over the site's largest upload."},
	{"kind": config.PageError, "label": "Couldn't be checked", "status": 503, "text": "Inspection failed and the site fails closed."},
}

func (s *Server) handleErrorPages(w http.ResponseWriter, r *http.Request, _ storage.User) {
	pages, err := s.o.DB.ErrorPages(r.Context())
	if err != nil {
		s.internalError(w, "database error", err)
		return
	}
	files := map[string]map[string]string{}
	for _, st := range s.o.Backend.Snapshot().Sites {
		if len(st.ErrorPages) > 0 {
			files[st.Domain] = st.ErrorPages
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"kinds": errorPageKinds, "pages": pages, "files": files})
}

func (s *Server) handleErrorPageSave(w http.ResponseWriter, r *http.Request, u storage.User) {
	var in struct {
		Site string `json:"site"`
		Kind string `json:"kind"`
		HTML string `json:"html"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	if !slices.Contains(config.ErrorPageKinds, in.Kind) {
		writeError(w, http.StatusBadRequest, "unknown page "+strconv.Quote(in.Kind))
		return
	}
	if in.Site != "" {
		if _, ok := s.findSite(in.Site); !ok {
			writeError(w, http.StatusBadRequest, "unknown site "+strconv.Quote(in.Site))
			return
		}
	}
	html := in.HTML
	if strings.TrimSpace(html) == "" {
		html = ""
	}
	if len(html) > config.MaxErrorPageBytes {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("keep the page under %d KB", config.MaxErrorPageBytes>>10))
		return
	}
	if err := s.o.DB.SaveErrorPage(r.Context(), in.Site, in.Kind, html); err != nil {
		s.internalError(w, "could not save", err)
		return
	}
	target := in.Site
	if target == "" {
		target = "all sites"
	}
	detail := fmt.Sprintf("%s page: your HTML (%s)", in.Kind, sizeText(len(html)))
	if html == "" {
		detail = in.Kind + " page: back to the built-in page"
	}
	s.audit(r, u.Email, "settings.error_page", target, detail)
	s.reloadAndRespond(w, r.Context(), map[string]any{})
}

func sizeText(n int) string {
	if n < 1024 {
		return fmt.Sprintf("%d bytes", n)
	}
	return fmt.Sprintf("%.1f KB", float64(n)/1024)
}
