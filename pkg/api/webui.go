package api

import (
	"net/http"

	"github.com/psaab/xpf/pkg/webmgmt"
)

// webUIIndexHandler serves the embedded read-only Web UI HTML entrypoint
// (`GET /{$}`, #19588). Authentication (dynamicAuthMiddleware) and RBAC
// (readAuthz PermView) have already succeeded before this handler runs.
func (s *Server) webUIIndexHandler(w http.ResponseWriter, r *http.Request) {
	webmgmt.ServeIndex(w, r)
}

// webUIStaticHandler serves allow-listed static assets (`GET /static/{file}`,
// #19588) for the embedded read-only Web UI.
func (s *Server) webUIStaticHandler(w http.ResponseWriter, r *http.Request) {
	webmgmt.ServeStatic(w, r, r.PathValue("file"))
}
