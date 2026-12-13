package webmgmt

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestServeIndexAndStaticHeaders_19588(t *testing.T) {
	rec := httptest.NewRecorder()
	ServeIndex(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("ServeIndex status = %d, want 200", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "text/html; charset=utf-8" {
		t.Errorf("Content-Type = %q", ct)
	}
	csp := rec.Header().Get("Content-Security-Policy")
	for _, wantDir := range []string{"default-src 'self'", "img-src 'self'", "object-src 'none'", "base-uri 'none'", "frame-ancestors 'none'", "form-action 'none'"} {
		if !strings.Contains(csp, wantDir) {
			t.Errorf("CSP missing %q: %q", wantDir, csp)
		}
	}
	if strings.Contains(csp, "data:") {
		t.Errorf("CSP must not allow data: URI: %q", csp)
	}
	if xfo := rec.Header().Get("X-Frame-Options"); xfo != "DENY" {
		t.Errorf("X-Frame-Options = %q, want DENY", xfo)
	}
	if xcto := rec.Header().Get("X-Content-Type-Options"); xcto != "nosniff" {
		t.Errorf("X-Content-Type-Options = %q, want nosniff", xcto)
	}
	body := rec.Body.String()
	// Zero external CDN URLs allowed in embedded HTML.
	if strings.Contains(body, "http://") || strings.Contains(body, "https://") || strings.Contains(body, "//cdn") {
		t.Errorf("index.html must not contain external URLs")
	}

	for name, wantCT := range staticFiles {
		rec := httptest.NewRecorder()
		ServeStatic(rec, httptest.NewRequest(http.MethodGet, "/static/"+name, nil), name)
		if rec.Code != http.StatusOK {
			t.Fatalf("ServeStatic(%q) status = %d, want 200", name, rec.Code)
		}
		if ct := rec.Header().Get("Content-Type"); ct != wantCT {
			t.Errorf("ServeStatic(%q) Content-Type = %q, want %q", name, ct, wantCT)
		}
		if csp := rec.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'self'") {
			t.Errorf("ServeStatic(%q) missing strict CSP: %q", name, csp)
		}
		// Ensure zero external CDN fetches in static assets (SVG namespace XMLNS is fine).
		content := rec.Body.String()
		for _, bad := range []string{"https://", "cdn.jsdelivr", "unpkg.com", "cdnjs."} {
			if strings.Contains(content, bad) {
				t.Errorf("static asset %q contains forbidden external reference %q", name, bad)
			}
		}
	}

	// Path traversal and unknown files must return 404.
	for _, bad := range []string{"../ports.go", "index.html", "secret.txt", ""} {
		rec := httptest.NewRecorder()
		ServeStatic(rec, httptest.NewRequest(http.MethodGet, "/static/"+bad, nil), bad)
		if rec.Code != http.StatusNotFound {
			t.Errorf("ServeStatic(%q) status = %d, want 404", bad, rec.Code)
		}
	}
}
