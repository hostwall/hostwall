package dashboard

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/hostwall/hostwall/internal/storage"
)

func TestRoleCheck(t *testing.T) {
	ok := func(w http.ResponseWriter, _ *http.Request, _ storage.User) { w.WriteHeader(http.StatusNoContent) }
	cases := []struct {
		pattern, role string
		want          int
	}{
		{"GET /api/sites", storage.RoleViewer, http.StatusNoContent},
		{"POST /api/sites", storage.RoleViewer, http.StatusForbidden},
		{"DELETE /api/access/{id}", storage.RoleViewer, http.StatusForbidden},
		{"POST /api/sites/check", storage.RoleViewer, http.StatusNoContent},
		{"POST /api/account/password", storage.RoleViewer, http.StatusNoContent},
		{"POST /api/sites", storage.RoleEditor, http.StatusNoContent},
		{"PUT /api/settings/bans", storage.RoleAdmin, http.StatusNoContent},
	}
	for _, c := range cases {
		w := httptest.NewRecorder()
		roleCheck(c.pattern, ok)(w, httptest.NewRequest(http.MethodGet, "/", nil), storage.User{Role: c.role})
		if w.Code != c.want {
			t.Errorf("%s as %s: %d, want %d", c.pattern, c.role, w.Code, c.want)
		}
	}
	for role, want := range map[string]int{storage.RoleAdmin: http.StatusNoContent, storage.RoleEditor: http.StatusForbidden, storage.RoleViewer: http.StatusForbidden} {
		w := httptest.NewRecorder()
		adminOnly(ok)(w, httptest.NewRequest(http.MethodGet, "/", nil), storage.User{Role: role})
		if w.Code != want {
			t.Errorf("users API as %s: %d, want %d", role, w.Code, want)
		}
	}
}
