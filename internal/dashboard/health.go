package dashboard

import (
	"context"
	"net/http"
	"time"

	"github.com/hostwall/hostwall/internal/storage"
)

// HealthHandler answers GET /healthz for uptime monitors and load balancers:
// 200 {"status":"ok"} when HostWall is up and its database answers, 503
// otherwise. It needs no sign-in and reveals nothing but the version.
func HealthHandler(db *storage.DB, version string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()
		w.Header().Set("Cache-Control", "no-store")
		if err := db.Ping(ctx); err != nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"status": "error", "error": "database not answering"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "version": version})
	}
}
