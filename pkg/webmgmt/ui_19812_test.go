package webmgmt

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestWebUIFeaturePanelsAndStrictCSP_19812(t *testing.T) {
	rec := httptest.NewRecorder()
	ServeIndex(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("ServeIndex status = %d, want 200", rec.Code)
	}
	html := rec.Body.String()

	for _, want := range []string{
		`href="#lb"`,
		`href="#forwarding"`,
		`href="#cni"`,
		`<section id="lb">`,
		`id="lb-kv"`,
		`id="lb-vip-table"`,
		`id="lb-agent-table"`,
		`<section id="forwarding">`,
		`id="fwd-kv"`,
		`id="fwd-group-table"`,
		`id="bmp-kv"`,
		`id="bmp-peer-table"`,
		`<section id="cni">`,
		`id="cni-kv"`,
		`id="cni-source-table"`,
		`id="cni-route-table"`,
		`<script src="/static/features.js"></script>`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("index.html missing expected feature panel markup %q", want)
		}
	}

	// Strict CSP compliance: zero inline scripts, inline event handlers, or inline styles.
	for _, forbidden := range []string{"onclick=", "onload=", "style=", "javascript:", "<script>"} {
		if strings.Contains(strings.ToLower(html), forbidden) {
			t.Errorf("index.html violates strict CSP with %q", forbidden)
		}
	}

	// ServeStatic must expose features.js with strict CSP, security headers, and safe DOM construction.
	jsRec := httptest.NewRecorder()
	ServeStatic(jsRec, httptest.NewRequest(http.MethodGet, "/static/features.js", nil), "features.js")
	if jsRec.Code != http.StatusOK {
		t.Fatalf("ServeStatic(features.js) status = %d, want 200", jsRec.Code)
	}
	if ct := jsRec.Header().Get("Content-Type"); ct != "text/javascript; charset=utf-8" {
		t.Errorf("features.js Content-Type = %q", ct)
	}
	for hdr, want := range map[string]string{
		"X-Content-Type-Options": "nosniff",
		"X-Frame-Options":        "DENY",
		"Referrer-Policy":        "no-referrer",
		"Cache-Control":          "no-store",
	} {
		if got := jsRec.Header().Get(hdr); got != want {
			t.Errorf("features.js header %s = %q, want %q", hdr, got, want)
		}
	}
	csp := jsRec.Header().Get("Content-Security-Policy")
	for _, dir := range []string{"default-src 'self'", "script-src 'self'", "style-src 'self'", "object-src 'none'", "frame-ancestors 'none'"} {
		if !strings.Contains(csp, dir) {
			t.Errorf("features.js CSP missing %q: %q", dir, csp)
		}
	}

	// HEAD /static/features.js must return 200 with identical security headers and empty body.
	headRec := httptest.NewRecorder()
	ServeStatic(headRec, httptest.NewRequest(http.MethodHead, "/static/features.js", nil), "features.js")
	if headRec.Code != http.StatusOK || headRec.Body.Len() != 0 {
		t.Fatalf("HEAD features.js = (%d, body len %d), want (200, 0)", headRec.Code, headRec.Body.Len())
	}
	if headRec.Header().Get("Content-Security-Policy") != ContentSecurityPolicy {
		t.Errorf("HEAD features.js CSP mismatch: %q", headRec.Header().Get("Content-Security-Policy"))
	}

	js := jsRec.Body.String()
	for _, bad := range []string{"innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function", "https://", "http://"} {
		if strings.Contains(js, bad) {
			t.Errorf("features.js contains forbidden unsafe/external pattern %q", bad)
		}
	}
	// Parity check: every DOM ID populated by features.js must exist in index.html.
	for _, domID := range []string{
		"lb-kv",
		"lb-vip-table",
		"lb-agent-table",
		"fwd-kv",
		"fwd-group-table",
		"bmp-kv",
		"bmp-peer-table",
		"cni-kv",
		"cni-source-table",
		"cni-route-table",
	} {
		if !strings.Contains(js, "'"+domID+"'") {
			t.Errorf("features.js missing DOM target %q", domID)
		}
		if !strings.Contains(html, `id="`+domID+`"`) {
			t.Errorf("index.html missing DOM id %q referenced by features.js", domID)
		}
	}
	// Operational guards: AbortController fetch timeout, plain BMP ASN, bounded route rows.
	for _, guard := range []string{"AbortController", "MAX_EPHEMERAL_ROUTE_ROWS", "String(p.as || 0)"} {
		if !strings.Contains(js, guard) {
			t.Errorf("features.js missing required operational guard %q", guard)
		}
	}
	for _, endpoint := range []string{
		"/api/v1/state/lb",
		"/api/v1/state/lb/agents",
		"/api/v1/state/forwarding",
		"/api/v1/state/bmp",
		"/api/v1/routing/ephemeral/sources",
		"/api/v1/routing/ephemeral/routes",
	} {
		if !strings.Contains(js, endpoint) {
			t.Errorf("features.js missing expected read-only API endpoint %q", endpoint)
		}
	}
}
