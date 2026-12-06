package dashboard

import (
	"context"
	"net/http"
	"sync"
	"time"

	"github.com/hostwall/hostwall/internal/storage"
	"github.com/hostwall/hostwall/internal/update"
)

// ReleasesURL is where every release is listed.
const ReleasesURL = "https://github.com/hostwall/hostwall/releases"

// How often the newest release is looked up, and how soon after a failure
// it's tried again.
const (
	releaseCheckEvery = 12 * time.Hour
	releaseRetryAfter = time.Hour
)

// releaseCheck caches the newest release, so the dashboard asks the
// release server at most every releaseCheckEvery.
type releaseCheck struct {
	mu      sync.Mutex
	rel     *update.Release
	err     string
	checked time.Time
}

func (c *releaseCheck) get(ctx context.Context, latest func(context.Context) (*update.Release, error), now time.Time) (*update.Release, string, time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	wait := releaseCheckEvery
	if c.err != "" {
		wait = releaseRetryAfter
	}
	if c.checked.IsZero() || now.Sub(c.checked) >= wait {
		ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
		defer cancel()
		rel, err := latest(ctx)
		c.checked = now
		if err != nil {
			c.err = err.Error()
		} else {
			c.rel, c.err = rel, ""
		}
	}
	return c.rel, c.err, c.checked
}

// handleVersion says which version is running and, unless update checks
// are off, whether a newer release has been published.
func (s *Server) handleVersion(w http.ResponseWriter, r *http.Request, _ storage.User) {
	out := map[string]any{
		"version":      s.o.Version,
		"releases_url": ReleasesURL,
		"latest_url":   ReleasesURL + "/latest",
		"check":        s.o.LatestRelease != nil,
	}
	if s.o.LatestRelease != nil {
		rel, errText, checked := s.releases.get(r.Context(), s.o.LatestRelease, time.Now())
		out["checked_at"] = checked
		if errText != "" {
			out["error"] = errText
		}
		if rel != nil {
			out["latest"] = rel.Tag
			if rel.URL != "" {
				out["latest_url"] = rel.URL
			}
			// A development build can't be compared with a release.
			out["newer"] = s.o.Version != "dev" && s.o.Version != "" && update.Compare(rel.Tag, s.o.Version) > 0
		}
	}
	writeJSON(w, http.StatusOK, out)
}
