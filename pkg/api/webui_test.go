package api

import (
	"context"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/authz"
	"github.com/psaab/xpf/pkg/config"
)

func TestWebUIAuthRBACAndCSP_19588(t *testing.T) {
	store := newConfigStore(t, filepath.Join(t.TempDir(), "xpf.conf"))
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	if _, err := store.LoadSet(strings.Join([]string{
		"set system host-name webui-test",
		"set system login class viewer permissions view",
		"set system login class noclass permissions clear",
	}, "\n")); err != nil {
		t.Fatalf("LoadSet: %v", err)
	}
	if _, err := store.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}

	srv := NewServer(Config{
		Addr:  "127.0.0.1:0",
		Store: store,
		Auth: &AuthConfig{
			Users: map[string]string{
				"alice": "secret-a",
				"bob":   "secret-b",
			},
			UserClasses: map[string]string{
				"alice": "viewer",
				"bob":   "noclass",
			},
		},
		PeerLookupFn: func(client, server net.Addr) authz.PeerIdentity {
			return authz.PeerIdentity{Local: false}
		},
		PeerLocalityFn: func(client, server net.Addr) bool { return false },
	})
	ctx, cancel := context.WithCancel(context.Background())
	if err := srv.Start(ctx); err != nil {
		cancel()
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() {
		cancel()
		srv.Wait()
	})
	base := "http://" + srv.EffectiveHTTPAddr()
	client := &http.Client{}

	doReq := func(method, path, user, pass string) (int, http.Header, string) {
		t.Helper()
		req, err := http.NewRequest(method, base+path, nil)
		if err != nil {
			t.Fatalf("NewRequest: %v", err)
		}
		if user != "" {
			req.SetBasicAuth(user, pass)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, resp.Header, string(b)
	}

	// 1. Unauthenticated requests get 401 Unauthorized across GET /, HEAD /, and static JS assets.
	for _, tc := range []struct{ method, path string }{
		{http.MethodGet, "/"},
		{http.MethodHead, "/"},
		{http.MethodGet, "/static/app.js"},
		{http.MethodGet, "/static/features.js"},
	} {
		if code, _, _ := doReq(tc.method, tc.path, "", ""); code != http.StatusUnauthorized {
			t.Fatalf("unauthenticated %s %s = %d, want 401", tc.method, tc.path, code)
		}
	}

	// 2. Authenticated user lacking PermView gets 403 Forbidden across GET /, HEAD /, and static JS assets.
	for _, tc := range []struct{ method, path string }{
		{http.MethodGet, "/"},
		{http.MethodHead, "/"},
		{http.MethodGet, "/static/app.js"},
		{http.MethodGet, "/static/features.js"},
	} {
		if code, _, body := doReq(tc.method, tc.path, "bob", "secret-b"); code != http.StatusForbidden {
			t.Fatalf("no-view %s %s = %d, want 403 (body=%s)", tc.method, tc.path, code, body)
		}
	}

	// 3. Authenticated user with PermView gets 200 with strict CSP + HTML on GET / and empty body on HEAD /.
	code, hdr, body := doReq(http.MethodGet, "/", "alice", "secret-a")
	if code != http.StatusOK {
		t.Fatalf("authorized GET / = %d, want 200 (body=%s)", code, body)
	}
	if csp := hdr.Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'self'") || !strings.Contains(csp, "object-src 'none'") {
		t.Errorf("missing strict CSP: %q", csp)
	}
	if !strings.Contains(body, "/static/app.js") || !strings.Contains(body, "/static/features.js") {
		t.Errorf("index.html missing app.js or features.js reference")
	}
	headCode, headHdr, headBody := doReq(http.MethodHead, "/", "alice", "secret-a")
	if headCode != http.StatusOK || headBody != "" {
		t.Fatalf("authorized HEAD / = %d (body len=%d), want 200 empty body", headCode, len(headBody))
	}
	if csp := headHdr.Get("Content-Security-Policy"); !strings.Contains(csp, "object-src 'none'") {
		t.Errorf("HEAD / missing strict CSP: %q", csp)
	}

	// 4. Static assets succeed for PermView (GET + HEAD) and enforce CSP.
	for _, asset := range []string{"/static/app.js", "/static/features.js", "/static/style.css"} {
		c, h, _ := doReq(http.MethodGet, asset, "alice", "secret-a")
		if c != http.StatusOK {
			t.Fatalf("GET %s = %d, want 200", asset, c)
		}
		if csp := h.Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'self'") {
			t.Errorf("GET %s missing CSP: %q", asset, csp)
		}
		hc, hh, hb := doReq(http.MethodHead, asset, "alice", "secret-a")
		if hc != http.StatusOK || hb != "" {
			t.Fatalf("HEAD %s = (%d, body len %d), want (200, 0)", asset, hc, len(hb))
		}
		if csp := hh.Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'self'") {
			t.Errorf("HEAD %s missing CSP: %q", asset, csp)
		}
	}

	// 5. Unknown static asset returns 404.
	if c, _, _ := doReq(http.MethodGet, "/static/nope.js", "alice", "secret-a"); c != http.StatusNotFound {
		t.Fatalf("GET /static/nope.js = %d, want 404", c)
	}

	// 6. Read-only PermView user can query /api/v1/rates, and cannot POST /api/v1/flows/export/test (PermControl).
	if c, _, b := doReq(http.MethodGet, "/api/v1/rates?window=10m", "alice", "secret-a"); c != http.StatusOK {
		t.Fatalf("GET /api/v1/rates = %d, want 200 (body=%s)", c, b)
	}
	if c, _, b := doReq(http.MethodPost, "/api/v1/flows/export/test", "alice", "secret-a"); c != http.StatusForbidden {
		t.Fatalf("viewer POST /api/v1/flows/export/test = %d, want 403 (body=%s)", c, b)
	}
	if got := restMutationPermissions["POST /api/v1/flows/export/test"]; got != config.PermControl {
		t.Errorf("POST /api/v1/flows/export/test perm = %v, want PermControl", got)
	}
}
