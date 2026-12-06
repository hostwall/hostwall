package server

import (
	"context"
	"fmt"
	"maps"
	"os"

	"github.com/hostwall/hostwall/internal/config"
)

// errorPages merges each site's custom error pages. The most specific
// page wins: one set for the site in the dashboard, then the config
// file's, then one set for all sites in the dashboard. An unreadable file
// fails the build, so a broken config doesn't replace a working one.
func (s *Server) errorPages(ctx context.Context, cfg *config.Config, sites []config.Site) (map[string]map[string]string, error) {
	stored, err := s.db.ErrorPages(ctx)
	if err != nil {
		s.log.Warn("ignoring unreadable custom error pages", "err", err)
		stored = nil
	}
	out := map[string]map[string]string{}
	for _, st := range sites {
		m := map[string]string{}
		maps.Copy(m, stored[""])
		for kind, path := range st.ErrorPages {
			data, err := os.ReadFile(cfg.Resolve(path))
			if err != nil {
				return nil, fmt.Errorf("site %s: error page %s: %w", st.Domain, kind, err)
			}
			if len(data) > config.MaxErrorPageBytes {
				return nil, fmt.Errorf("site %s: error page %s is larger than %d KB", st.Domain, kind, config.MaxErrorPageBytes>>10)
			}
			m[kind] = string(data)
		}
		maps.Copy(m, stored[st.Domain])
		if len(m) > 0 {
			out[st.Domain] = m
		}
	}
	return out, nil
}
