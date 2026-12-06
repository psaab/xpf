package api

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/configstore"
	"github.com/psaab/xpf/pkg/denyaudit"
)

func writeCustomCertWithSANs19276(t *testing.T, dir, name string, dnsNames []string, notBefore, notAfter time.Time) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(19276),
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              dnsNames,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPath := filepath.Join(dir, name+".crt")
	keyPath := filepath.Join(dir, name+".key")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certPath, keyPath
}

// TestDNSRebindingBlockedOnCredentialLessLoopback_19276 exercises the exact
// #19276 exploit end-to-end over a real loopback TCP listener built by the
// production buildHTTPServer constructor with credential-less loopback peer-UID
// super-user authority (Auth: nil).
func TestDNSRebindingBlockedOnCredentialLessLoopback_19276(t *testing.T) {
	usePasswdFixture(t)
	store := authzStore(t, authzTestConfig)

	var commitCalls atomic.Int64
	_, base := authzServer(t, Config{
		Store:        store,
		PeerLookupFn: fixedPeerUID(authzUIDSuperuser),
		CommitFn: func(ctx context.Context, auth configstore.CommitAuthority, comment string) (*config.Config, error) {
			commitCalls.Add(1)
			return store.ActiveConfig(), nil
		},
	})

	client := &http.Client{Timeout: 5 * time.Second}
	doReq := func(t *testing.T, method, path, host, origin, body string) (int, string) {
		t.Helper()
		var bodyReader io.Reader
		if body != "" {
			bodyReader = strings.NewReader(body)
		}
		req, err := http.NewRequest(method, base+path, bodyReader)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = host
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		if method == http.MethodPost {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("%s %s (Host=%q): %v", method, path, host, err)
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatalf("read body: %v", err)
		}
		return resp.StatusCode, string(b)
	}

	auditBefore := denyaudit.Total(denyaudit.SurfaceRESTCrossSite)

	attackRoutes := []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodGet, "/api/v1/config/export", ""},
		{http.MethodGet, "/api/v1/security/sessions", ""},
		{http.MethodGet, "/api/v1/events/stream", ""},
		{http.MethodGet, "/metrics", ""},
		{http.MethodGet, "/health", ""},
		{http.MethodPost, "/api/v1/config/enter", "{}"},
		{http.MethodPost, "/api/v1/config/commit", "{}"},
		{http.MethodPost, "/api/v1/system/action", `{"action":"reboot"}`},
	}
	for _, tc := range attackRoutes {
		t.Run("rebind_"+tc.method+"_"+tc.path, func(t *testing.T) {
			code, body := doReq(t, tc.method, tc.path, "evil.example:8080", "http://evil.example:8080", tc.body)
			if code != http.StatusForbidden {
				t.Fatalf("DNS-rebinding %s %s returned %d, want 403 (body=%s)", tc.method, tc.path, code, body)
			}
			if strings.Contains(body, "authz-test") {
				t.Fatalf("DNS-rebinding %s %s leaked config data in body: %s", tc.method, tc.path, body)
			}
		})
	}
	if got := commitCalls.Load(); got != 0 {
		t.Fatalf("DNS-rebinding POST /api/v1/config/commit invoked CommitFn %d times, want 0", got)
	}
	if delta := denyaudit.Total(denyaudit.SurfaceRESTCrossSite) - auditBefore; delta < uint64(len(attackRoutes)) {
		t.Fatalf("denyaudit SurfaceRESTCrossSite delta = %d, want >= %d", delta, len(attackRoutes))
	}

	for _, host := range []string{
		"127.0.0.1:8080",
		"127.0.0.1",
		"localhost:8080",
		"localhost",
		"[::1]:8080",
		"[::1]",
		"LOCALHOST:8080",
	} {
		t.Run("legit_loopback_"+host, func(t *testing.T) {
			origin := "http://" + host
			code, body := doReq(t, http.MethodGet, "/api/v1/config/export", host, origin, "")
			if code != http.StatusOK {
				t.Fatalf("legit GET /api/v1/config/export (Host=%q) = %d, want 200 (body=%s)", host, code, body)
			}
			if !strings.Contains(body, "authz-test") {
				t.Fatalf("legit GET /api/v1/config/export (Host=%q) missing expected config: %s", host, body)
			}

			code, body = doReq(t, http.MethodPost, "/api/v1/config/enter", host, origin, "")
			if code != http.StatusOK {
				t.Fatalf("legit POST /api/v1/config/enter (Host=%q) = %d, want 200 (body=%s)", host, code, body)
			}
			var resp struct {
				Data struct {
					SessionID string `json:"session_id"`
				} `json:"data"`
			}
			if err := json.Unmarshal([]byte(body), &resp); err == nil && resp.Data.SessionID != "" {
				exitReq, err := http.NewRequest(http.MethodPost, base+"/api/v1/config/exit", nil)
				if err != nil {
					t.Fatal(err)
				}
				exitReq.Host = host
				exitReq.Header.Set("Origin", origin)
				exitReq.Header.Set("Sec-Fetch-Site", "same-origin")
				exitReq.Header.Set("X-Config-Session", resp.Data.SessionID)
				exitResp, err := client.Do(exitReq)
				if err != nil {
					t.Fatal(err)
				}
				_ = exitResp.Body.Close()
			}
		})
	}
}

// TestDNSRebindingHTTPTestNewServerEndToEnd_19276 drives the outermost
// listenerHandler directly over httptest.NewServer to verify real HTTP/1.1 wire
// requests on GET and POST.
func TestDNSRebindingHTTPTestNewServerEndToEnd_19276(t *testing.T) {
	s := NewServer(Config{Addr: "127.0.0.1:8080"})
	s.sharedBase = mutationCrossSiteGuard(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeOK(w, r.Method+" "+r.URL.Path)
	}))
	ts := httptest.NewServer(s.listenerHandler("127.0.0.1:8080", s.newAuthSlot()))
	defer ts.Close()

	client := ts.Client()
	for _, tc := range []struct {
		name   string
		method string
		path   string
		host   string
		origin string
		want   int
	}{
		{"rebind_get_rejected", http.MethodGet, "/api/v1/config/export", "evil.example:8080", "http://evil.example:8080", http.StatusForbidden},
		{"rebind_post_rejected", http.MethodPost, "/api/v1/config/enter", "evil.example:8080", "http://evil.example:8080", http.StatusForbidden},
		{"spoofed_localhost_suffix", http.MethodGet, "/api/v1/config/export", "localhost.evil.com:8080", "http://localhost.evil.com:8080", http.StatusForbidden},
		{"spoofed_ip_suffix", http.MethodPost, "/api/v1/config/enter", "127.0.0.1.evil.com:8080", "http://127.0.0.1.evil.com:8080", http.StatusForbidden},
		{"zero_addr_rejected", http.MethodGet, "/api/v1/config/export", "0.0.0.0:8080", "http://0.0.0.0:8080", http.StatusForbidden},
		{"legit_ipv4_get", http.MethodGet, "/api/v1/config/export", "127.0.0.1:8080", "http://127.0.0.1:8080", http.StatusOK},
		{"legit_ipv4_post", http.MethodPost, "/api/v1/config/enter", "127.0.0.1:8080", "http://127.0.0.1:8080", http.StatusOK},
		{"legit_localhost_upper_post", http.MethodPost, "/api/v1/config/enter", "LOCALHOST:8080", "http://LOCALHOST:8080", http.StatusOK},
		{"legit_ipv6_get", http.MethodGet, "/api/v1/config/export", "[::1]:8080", "http://[::1]:8080", http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req, err := http.NewRequest(tc.method, ts.URL+tc.path, strings.NewReader(`{}`))
			if err != nil {
				t.Fatal(err)
			}
			req.Host = tc.host
			req.Header.Set("Origin", tc.origin)
			req.Header.Set("Sec-Fetch-Site", "same-origin")
			if tc.method == http.MethodPost {
				req.Header.Set("Content-Type", "application/json")
			}
			resp, err := client.Do(req)
			if err != nil {
				t.Fatalf("%s: %v", tc.name, err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != tc.want {
				b, _ := io.ReadAll(resp.Body)
				t.Fatalf("%s: status = %d, want %d (body=%s)", tc.name, resp.StatusCode, tc.want, strings.TrimSpace(string(b)))
			}
		})
	}
}

// TestHostGuardRejectsSpoofedAndMalformedHosts_19276 pins the strict Host
// parser and loopback listener allowlist against spoofed suffixes/prefixes,
// userinfo, invalid IPv6 brackets, unspecified addresses, duplicate Host
// headers, non-loopback IP literals, case-insensitive LOCALHOST binds, and
// zoned loopback IPv6 binds.
func TestHostGuardRejectsSpoofedAndMalformedHosts_19276(t *testing.T) {
	s := NewServer(Config{
		Addr:         "127.0.0.1:8080",
		AllowedHosts: []string{"[2001:db8::99]", "0.0.0.0", "[::]", "224.0.0.1"},
	})
	okNext := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		writeOK(w, "ok")
	})
	loopbackH := s.hostValidationGuard("127.0.0.1:8080", s.newAuthSlot(), nil, okNext)

	rejected := []struct {
		name string
		host string
	}{
		{"empty", ""},
		{"whitespace_only", "   "},
		{"leading_space", " 127.0.0.1:8080"},
		{"trailing_space", "127.0.0.1:8080 "},
		{"foreign_domain", "evil.example"},
		{"foreign_domain_port", "evil.example:8080"},
		{"localhost_evil_suffix", "localhost.evil.com"},
		{"localhost_evil_suffix_port", "localhost.evil.com:8080"},
		{"ip_evil_suffix", "127.0.0.1.evil.com"},
		{"ip_evil_suffix_port", "127.0.0.1.evil.com:8080"},
		{"evil_prefix_localhost", "evil-localhost"},
		{"subdomain_localhost", "sub.localhost"},
		{"subdomain_localhost_port", "sub.localhost:8080"},
		{"trailing_dot_localhost", "localhost."},
		{"userinfo_prefix", "foo@127.0.0.1"},
		{"userinfo_prefix_port", "foo@127.0.0.1:8080"},
		{"userinfo_suffix", "127.0.0.1@evil.example"},
		{"path_in_host", "127.0.0.1/api"},
		{"query_in_host", "127.0.0.1?x=1"},
		{"unclosed_ipv6_bracket", "[::1"},
		{"unopened_ipv6_bracket", "::1]"},
		{"bare_unbracketed_ipv6", "::1"},
		{"ipv4_in_brackets", "[127.0.0.1]"},
		{"ipv4_in_brackets_port", "[127.0.0.1]:8080"},
		{"ipv6_empty_port", "[::1]:"},
		{"ipv6_non_numeric_port", "[::1]:abc"},
		{"ipv6_port_overflow", "[::1]:99999"},
		{"ipv6_trailing_garbage", "[::1]extra"},
		{"ipv6_v4mapped_loopback", "[::ffff:127.0.0.1]:8080"},
		{"unspecified_v4", "0.0.0.0"},
		{"unspecified_v4_port", "0.0.0.0:8080"},
		{"unspecified_v6", "[::]"},
		{"unspecified_v6_port", "[::]:8080"},
		{"multicast_v4_even_if_configured", "224.0.0.1:8080"},
		{"multicast_v6", "[ff02::1]:8080"},
		{"empty_port", "127.0.0.1:"},
		{"zero_port", "127.0.0.1:0"},
		{"leading_zero_port", "127.0.0.1:08080"},
		{"overflow_port", "127.0.0.1:65536"},
		{"non_numeric_port", "127.0.0.1:abc"},
		{"double_port", "127.0.0.1:80:80"},
		{"octal_ipv4", "0177.0.0.1"},
		{"shorthand_ipv4", "127.1"},
		{"decimal_ipv4", "2130706433"},
		{"non_loopback_ip_on_loopback_listener", "10.0.0.1:8080"},
		{"other_loopback_ip_not_bound", "127.0.0.3:8080"},
	}

	for _, tc := range rejected {
		for _, method := range []string{http.MethodGet, http.MethodPost} {
			t.Run(tc.name+"_"+method, func(t *testing.T) {
				req := httptest.NewRequest(method, "http://127.0.0.1:8080/api/v1/config/export", nil)
				req.Host = tc.host
				rec := httptest.NewRecorder()
				loopbackH.ServeHTTP(rec, req)
				if rec.Code != http.StatusForbidden {
					t.Fatalf("%s Host=%q: status = %d, want 403", method, tc.host, rec.Code)
				}
			})
		}
	}

	t.Run("bracketed_ipv6_in_AllowedHosts_admitted", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/health", nil)
		req.Host = "[2001:db8::99]:8080"
		rec := httptest.NewRecorder()
		loopbackH.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("bracketed IPv6 AllowedHosts entry: status = %d, want 200", rec.Code)
		}
	})

	t.Run("duplicate_host_headers_rejected", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/api/v1/config/export", nil)
		req.Header.Add("Host", "127.0.0.1:8080")
		req.Header.Add("Host", "evil.example:8080")
		rec := httptest.NewRecorder()
		loopbackH.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("duplicate Host headers: status = %d, want 403", rec.Code)
		}
	})

	t.Run("conflicting_header_and_r_host_rejected", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/api/v1/config/export", nil)
		req.Header["host"] = []string{"evil.example:8080"}
		rec := httptest.NewRecorder()
		loopbackH.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("conflicting raw host header: status = %d, want 403", rec.Code)
		}
	})

	t.Run("case_insensitive_matching_host_header_allowed", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "http://LOCALHOST:8080/health", nil)
		req.Header.Set("Host", "localhost:8080")
		rec := httptest.NewRecorder()
		loopbackH.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("case-insensitive matching Host header: status = %d, want 200", rec.Code)
		}
	})

	t.Run("bound_alternate_loopback_ip_allowed", func(t *testing.T) {
		altH := s.hostValidationGuard("127.0.0.2:8080", s.newAuthSlot(), nil, okNext)
		for _, tc := range []struct {
			host string
			want int
		}{
			{"127.0.0.2:8080", http.StatusOK},
			{"127.0.0.1:8080", http.StatusOK},
			{"[::1]:8080", http.StatusOK},
			{"localhost:8080", http.StatusOK},
			{"127.0.0.3:8080", http.StatusForbidden},
		} {
			req := httptest.NewRequest(http.MethodGet, "http://127.0.0.2:8080/health", nil)
			req.Host = tc.host
			rec := httptest.NewRecorder()
			altH.ServeHTTP(rec, req)
			if rec.Code != tc.want {
				t.Fatalf("127.0.0.2 listener Host=%q: status = %d, want %d", tc.host, rec.Code, tc.want)
			}
		}
	})

	t.Run("uppercase_LOCALHOST_and_zoned_ipv6_loopback_binds_stay_loopback_only", func(t *testing.T) {
		for _, bindAddr := range []string{"LOCALHOST:8080", "[::1%lo]:8080"} {
			h := s.hostValidationGuard(bindAddr, s.newAuthSlot(), nil, okNext)
			for _, tc := range []struct {
				host string
				want int
			}{
				{"localhost:8080", http.StatusOK},
				{"127.0.0.1:8080", http.StatusOK},
				{"[::1]:8080", http.StatusOK},
				{"10.0.0.1:8080", http.StatusForbidden},
				{"evil.example:8080", http.StatusForbidden},
			} {
				req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/health", nil)
				req.Host = tc.host
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, req)
				if rec.Code != tc.want {
					t.Fatalf("bind=%q Host=%q: status = %d, want %d", bindAddr, tc.host, rec.Code, tc.want)
				}
			}
		}
	})
}

// TestHostGuardNonLoopbackConfiguredHostAndTLSSANs_19276 verifies non-loopback
// HTTP/HTTPS legs: concrete IP literals, configured system host-name/FQDN
// (excluding outbound domain-search), HTTPS custom TLS leaf SANs (scoped
// strictly to the HTTPS leg and rejecting <3-label wildcards), multicast/
// unspecified rejection, and explicit Config.AllowedHosts.
func TestHostGuardNonLoopbackConfiguredHostAndTLSSANs_19276(t *testing.T) {
	const cfgText = `
system {
    host-name fw-edge;
    domain-name corp.example;
    domain-search [ ops.internal ];
}
`
	store := authzStore(t, cfgText)
	certDir := t.TempDir()
	now := time.Now().UTC()
	certPath, keyPath := writeCustomCertWithSANs19276(t, certDir, "mgmt", []string{
		"mgmt.corp.example",
		"*.dc1.corp.example",
		"*.local",
		"*.com",
		"*.localhost",
		"*",
		"fw*.corp.example",
	}, now.Add(-time.Hour), now.Add(24*time.Hour))
	auth := &AuthConfig{
		Users: map[string]string{"admin": "super-secret-password"},
	}
	s := NewServer(Config{
		Addr:           "10.0.0.1:8080",
		HTTPSAddr:      "10.0.0.1:8443",
		TLS:            true,
		TLSCertificate: certPath,
		TLSPrivateKey:  keyPath,
		Auth:           auth,
		Store:          store,
		AllowedHosts:   []string{"proxy.internal"},
	})
	if s.httpServer() == nil || s.httpsServer() == nil {
		t.Fatal("NewServer did not build both HTTP and HTTPS legs")
	}

	probe := func(h http.Handler, host, path string) int {
		req := httptest.NewRequest(http.MethodGet, "http://10.0.0.1:8080"+path, nil)
		req.Host = host
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}

	httpH := s.httpServer().Handler
	for _, tc := range []struct {
		name string
		host string
		path string
		want int
	}{
		{"bind_ip_health", "10.0.0.1:8080", "/health", http.StatusOK},
		{"vip_ip_health", "10.0.0.254:8080", "/health", http.StatusOK},
		{"ipv6_ip_health", "[2001:db8::1]:8080", "/health", http.StatusOK},
		{"loopback_ssh_forward", "127.0.0.1:8080", "/health", http.StatusOK},
		{"localhost_ssh_forward", "localhost:8080", "/health", http.StatusOK},
		{"configured_hostname", "fw-edge:8080", "/health", http.StatusOK},
		{"configured_hostname_upper", "FW-EDGE", "/health", http.StatusOK},
		{"configured_fqdn", "fw-edge.corp.example:8080", "/health", http.StatusOK},
		// Outbound system domain-search suffixes must NOT grant inbound Host trust.
		{"domain_search_rejected", "fw-edge.ops.internal:8080", "/health", http.StatusForbidden},
		{"explicit_allowed_host", "proxy.internal:8080", "/health", http.StatusOK},
		{"explicit_allowed_host_suffix_rejected", "proxy.internal.evil.com:8080", "/health", http.StatusForbidden},
		{"unspecified_v4_rejected_before_auth", "0.0.0.0:8080", "/api/v1/status", http.StatusForbidden},
		{"unspecified_v6_rejected_before_auth", "[::]:8080", "/api/v1/status", http.StatusForbidden},
		{"multicast_v4_rejected_before_auth", "224.0.0.1:8080", "/api/v1/status", http.StatusForbidden},
		{"multicast_v6_rejected_before_auth", "[ff02::1]:8080", "/api/v1/status", http.StatusForbidden},
		{"foreign_domain_rejected_before_auth", "evil.example:8080", "/api/v1/status", http.StatusForbidden},
		{"spoofed_configured_hostname_rejected", "fw-edge.evil.example:8080", "/api/v1/status", http.StatusForbidden},
		{"valid_host_reaches_auth_401", "10.0.0.1:8080", "/api/v1/status", http.StatusUnauthorized},
		{"https_cert_san_rejected_on_plain_http", "mgmt.corp.example:8080", "/health", http.StatusForbidden},
	} {
		t.Run("http_"+tc.name, func(t *testing.T) {
			if got := probe(httpH, tc.host, tc.path); got != tc.want {
				t.Fatalf("HTTP %s (Host=%q): status = %d, want %d", tc.path, tc.host, got, tc.want)
			}
		})
	}

	httpsH := s.httpsServer().Handler
	for _, tc := range []struct {
		name string
		host string
		path string
		want int
	}{
		{"custom_cert_exact_san", "mgmt.corp.example:8443", "/health", http.StatusOK},
		{"custom_cert_exact_san_upper", "MGMT.CORP.EXAMPLE:8443", "/health", http.StatusOK},
		{"custom_cert_3label_wildcard_san", "fw1.dc1.corp.example:8443", "/health", http.StatusOK},
		{"custom_cert_nested_wildcard_rejected", "a.b.dc1.corp.example:8443", "/health", http.StatusForbidden},
		{"custom_cert_2label_wildcard_local_rejected", "evil.local:8443", "/health", http.StatusForbidden},
		{"custom_cert_2label_wildcard_com_rejected", "evil.com:8443", "/health", http.StatusForbidden},
		{"custom_cert_2label_wildcard_localhost_rejected", "evil.localhost:8443", "/health", http.StatusForbidden},
		{"custom_cert_bare_star_rejected", "anything:8443", "/health", http.StatusForbidden},
		{"custom_cert_partial_wildcard_rejected", "fw1.corp.example:8443", "/health", http.StatusForbidden},
		{"foreign_domain_rejected", "evil.example:8443", "/api/v1/status", http.StatusForbidden},
		{"custom_cert_san_reaches_auth_401", "mgmt.corp.example:8443", "/api/v1/status", http.StatusUnauthorized},
	} {
		t.Run("https_"+tc.name, func(t *testing.T) {
			if got := probe(httpsH, tc.host, tc.path); got != tc.want {
				t.Fatalf("HTTPS %s (Host=%q): status = %d, want %d", tc.path, tc.host, got, tc.want)
			}
		})
	}

	wild := NewServer(Config{Addr: "0.0.0.0:8080", Auth: auth, Store: store})
	wildH := wild.httpServer().Handler
	for _, tc := range []struct {
		host string
		want int
	}{
		{"10.0.0.1:8080", http.StatusOK},
		{"127.0.0.1:8080", http.StatusOK},
		{"fw-edge.corp.example:8080", http.StatusOK},
		{"0.0.0.0:8080", http.StatusForbidden},
		{"[::]:8080", http.StatusForbidden},
		{"224.0.0.1:8080", http.StatusForbidden},
		{"[ff02::1]:8080", http.StatusForbidden},
		{"evil.example:8080", http.StatusForbidden},
	} {
		if got := probe(wildH, tc.host, "/health"); got != tc.want {
			t.Fatalf("wildcard HTTP /health (Host=%q): status = %d, want %d", tc.host, got, tc.want)
		}
	}
}

// TestHostGuardLoopbackHTTPSCredentialLessAndWildcardRestrictions_19276 verifies
// that a credential-less loopback HTTPS leg does NOT expand Host trust via TLS
// SANs (neither custom cert SANs nor self-signed hostname SANs), and that a
// credentialed loopback HTTPS leg admits exact SANs while rejecting wildcards.
func TestHostGuardLoopbackHTTPSCredentialLessAndWildcardRestrictions_19276(t *testing.T) {
	resetTLSSeams(t)
	now := time.Now().UTC()
	certDir := t.TempDir()
	certPath, keyPath := writeCustomCertWithSANs19276(t, certDir, "loopback-custom", []string{
		"mgmt.corp.example",
		"*.dc1.corp.example",
	}, now.Add(-time.Hour), now.Add(24*time.Hour))

	probe := func(h http.Handler, host string) int {
		req := httptest.NewRequest(http.MethodGet, "https://127.0.0.1:8443/health", nil)
		req.Host = host
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}

	// 1. Credential-less loopback HTTPS with custom cert: TLS SANs must NOT
	// expand Host trust when Auth is nil (prevents DNS rebinding to ambient
	// loopback peer-UID authority).
	credLessCustom := NewServer(Config{
		HTTPSAddr:      "127.0.0.1:8443",
		TLS:            true,
		TLSCertificate: certPath,
		TLSPrivateKey:  keyPath,
	})
	h := credLessCustom.httpsServer().Handler
	for _, tc := range []struct {
		host string
		want int
	}{
		{"127.0.0.1:8443", http.StatusOK},
		{"localhost:8443", http.StatusOK},
		{"mgmt.corp.example:8443", http.StatusForbidden},
		{"fw1.dc1.corp.example:8443", http.StatusForbidden},
	} {
		if got := probe(h, tc.host); got != tc.want {
			t.Fatalf("credential-less loopback HTTPS (custom cert) Host=%q: got %d, want %d", tc.host, got, tc.want)
		}
	}

	// 2. Credential-less loopback HTTPS with self-signed cert carrying kernel
	// hostname SAN: self-signed hostname SAN must NOT expand Host trust.
	tlsHostname = func() (string, error) { return "selfsigned-fw.corp.example", nil }
	credLessSelf := NewServer(Config{
		HTTPSAddr:        "127.0.0.1:8443",
		TLS:              true,
		TLSSelfSignedDir: t.TempDir(),
	})
	hSelf := credLessSelf.httpsServer().Handler
	if got := probe(hSelf, "selfsigned-fw.corp.example:8443"); got != http.StatusForbidden {
		t.Fatalf("credential-less loopback HTTPS (self-signed cert) admitted kernel hostname SAN: got %d, want 403", got)
	}
	if got := probe(hSelf, "localhost:8443"); got != http.StatusOK {
		t.Fatalf("credential-less loopback HTTPS rejected localhost: got %d, want 200", got)
	}

	// 3. Credentialed loopback HTTPS: exact SAN is allowed, wildcard SAN is
	// still rejected on loopback.
	credCustom := NewServer(Config{
		HTTPSAddr:      "127.0.0.1:8443",
		TLS:            true,
		TLSCertificate: certPath,
		TLSPrivateKey:  keyPath,
		Auth:           &AuthConfig{Users: map[string]string{"admin": "super-secret-password"}},
	})
	hCred := credCustom.httpsServer().Handler
	if got := probe(hCred, "mgmt.corp.example:8443"); got != http.StatusOK {
		t.Fatalf("credentialed loopback HTTPS rejected exact SAN: got %d, want 200", got)
	}
	if got := probe(hCred, "fw1.dc1.corp.example:8443"); got != http.StatusForbidden {
		t.Fatalf("credentialed loopback HTTPS admitted wildcard SAN: got %d, want 403", got)
	}
}

// TestHostGuardTLSCertRotationInvalidationExpiryAndRace_19276 verifies:
//   - live ReconcileTLSCertificate SAN rotation admits the new SAN and rejects
//     the retired SAN immediately;
//   - failManagementTLSCertificate invalidation rejects previously valid SANs;
//   - leaf certificate expiry (via managementTLSNow clock seam) rejects SANs
//     even on an already-built handler;
//   - concurrent config commits + TLS cert reloads race cleanly with
//     hostValidationGuard under -race.
func TestHostGuardTLSCertRotationInvalidationExpiryAndRace_19276(t *testing.T) {
	now := time.Now().UTC()
	var clock atomic.Int64
	clock.Store(now.UnixNano())

	certDir := t.TempDir()
	certA, keyA := writeCustomCertWithSANs19276(t, certDir, "cert-a", []string{"alpha.corp.example"}, now.Add(-time.Hour), now.Add(2*time.Hour))
	certB, keyB := writeCustomCertWithSANs19276(t, certDir, "cert-b", []string{"beta.corp.example"}, now.Add(-time.Hour), now.Add(2*time.Hour))
	certExpired, keyExpired := writeCustomCertWithSANs19276(t, certDir, "cert-exp", []string{"expired.corp.example"}, now.Add(-4*time.Hour), now.Add(-2*time.Hour))

	store := authzStore(t, `system { host-name fw-race-1; domain-name corp.example; }`)
	auth := &AuthConfig{Users: map[string]string{"admin": "super-secret-password"}}
	s := NewServer(Config{
		Addr:           "10.0.0.1:8080",
		HTTPSAddr:      "10.0.0.1:8443",
		TLS:            true,
		TLSCertificate: certA,
		TLSPrivateKey:  keyA,
		Auth:           auth,
		Store:          store,
	})
	s.tlsNow = func() time.Time { return time.Unix(0, clock.Load()).UTC() }
	httpsH := s.httpsServer().Handler
	httpH := s.httpServer().Handler

	probe := func(h http.Handler, host string) int {
		req := httptest.NewRequest(http.MethodGet, "https://10.0.0.1:8443/health", nil)
		req.Host = host
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}

	// Initial cert A admits alpha, rejects beta.
	if got := probe(httpsH, "alpha.corp.example:8443"); got != http.StatusOK {
		t.Fatalf("initial cert A alpha: got %d, want 200", got)
	}
	if got := probe(httpsH, "beta.corp.example:8443"); got != http.StatusForbidden {
		t.Fatalf("initial cert A beta: got %d, want 403", got)
	}

	// Rotate to cert B via ReconcileTLSCertificate: beta admitted, alpha rejected.
	if err := s.ReconcileTLSCertificate(certB, keyB); err != nil {
		t.Fatalf("ReconcileTLSCertificate(certB): %v", err)
	}
	if got := probe(httpsH, "beta.corp.example:8443"); got != http.StatusOK {
		t.Fatalf("rotated cert B beta: got %d, want 200", got)
	}
	if got := probe(httpsH, "alpha.corp.example:8443"); got != http.StatusForbidden {
		t.Fatalf("rotated cert B alpha: got %d, want 403", got)
	}

	// Failed reload (expired custom cert) invalidates live leg SANs immediately.
	if err := s.ReconcileTLSCertificate(certExpired, keyExpired); err == nil {
		t.Fatal("ReconcileTLSCertificate(expired) unexpectedly succeeded")
	}
	if got := probe(httpsH, "beta.corp.example:8443"); got != http.StatusForbidden {
		t.Fatalf("after failed cert reload, stale SAN beta got %d, want 403", got)
	}

	// Restore valid cert B, then advance clock past NotAfter: expired leaf
	// must stop authorizing Host SANs even without another reload.
	if err := s.ReconcileTLSCertificate(certB, keyB); err != nil {
		t.Fatalf("ReconcileTLSCertificate(certB restore): %v", err)
	}
	if got := probe(httpsH, "beta.corp.example:8443"); got != http.StatusOK {
		t.Fatalf("restored cert B beta: got %d, want 200", got)
	}
	clock.Store(now.Add(3 * time.Hour).UnixNano())
	if got := probe(httpsH, "beta.corp.example:8443"); got != http.StatusForbidden {
		t.Fatalf("expired cert B beta: got %d, want 403", got)
	}

	// Reset clock and drive concurrent config commits + TLS cert reloads
	// against live hostValidationGuard reads under -race.
	clock.Store(now.UnixNano())
	var wg sync.WaitGroup
	stop := make(chan struct{})
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			hosts := []string{"alpha.corp.example:8443", "beta.corp.example:8443", "fw-race-1.corp.example:8080", "fw-race-2.corp.example:8080", "evil.example:8443"}
			for i := 0; ; i++ {
				select {
				case <-stop:
					return
				default:
				}
				_ = probe(httpsH, hosts[i%len(hosts)])
				_ = probe(httpH, hosts[i%len(hosts)])
			}
		}()
	}
	for i := range 10 {
		if i%2 == 0 {
			_ = s.ReconcileTLSCertificate(certA, keyA)
		} else {
			_ = s.ReconcileTLSCertificate(certB, keyB)
		}
		if err := store.EnterConfigure(); err == nil {
			name := "fw-race-1"
			if i%2 == 1 {
				name = "fw-race-2"
			}
			_ = store.LoadOverride("system { host-name " + name + "; domain-name corp.example; }")
			_, _ = store.Commit()
			store.ExitConfigure()
		}
	}
	close(stop)
	wg.Wait()
}
