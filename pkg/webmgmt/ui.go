package webmgmt

import (
	"embed"
	"net/http"
	"strconv"
)

//go:embed webui
var webuiFS embed.FS

// ContentSecurityPolicy is the strict CSP enforced on every embedded Web UI
// response: zero external origins, zero inline scripts/styles, no framing, and
// no form submission (#19588).
const ContentSecurityPolicy = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; object-src 'none'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"

// staticFiles is the closed allow-list of static assets served under /static/.
// Keeping an explicit allow-list prevents directory listing and path traversal.
var staticFiles = map[string]string{
	"app.js":      "text/javascript; charset=utf-8",
	"features.js": "text/javascript; charset=utf-8",
	"style.css":   "text/css; charset=utf-8",
}

// setSecurityHeaders attaches strict defense-in-depth headers to every Web UI
// response.
func setSecurityHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Content-Security-Policy", ContentSecurityPolicy)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cache-Control", "no-store")
}

// ServeIndex serves the embedded read-only Web UI HTML entrypoint with strict
// security headers.
func ServeIndex(w http.ResponseWriter, r *http.Request) {
	serveEmbedded(w, r, "index.html", "text/html; charset=utf-8")
}

// ServeStatic serves an allow-listed embedded static asset (style.css, app.js,
// features.js) with strict security headers, returning 404 for anything outside
// the list.
func ServeStatic(w http.ResponseWriter, r *http.Request, name string) {
	ct, ok := staticFiles[name]
	if !ok {
		setSecurityHeaders(w)
		http.NotFound(w, r)
		return
	}
	serveEmbedded(w, r, name, ct)
}

func serveEmbedded(w http.ResponseWriter, r *http.Request, name, contentType string) {
	setSecurityHeaders(w)
	data, err := webuiFS.ReadFile("webui/" + name)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return
	}
	_, _ = w.Write(data)
}
