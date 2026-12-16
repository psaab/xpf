package client_test

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/psaab/xpf/pkg/client"
)

// TestClientRefusesCrossOriginRedirectsAcrossUnarySSEAndCapture20419 pins #20419:
// cross-origin HTTP redirects (different host/port or HTTPS->HTTP downgrade)
// must be refused before delivering X-API-Key, X-Config-Session, or 307/308
// request bodies to another origin, across unary, SSE, and capture requests,
// while same-origin path redirects continue to succeed.
func TestClientRefusesCrossOriginRedirectsAcrossUnarySSEAndCapture20419(t *testing.T) {
	var targetHits atomic.Int64
	var leakedKey, leakedSess, leakedBody atomic.Value
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		leakedKey.Store(r.Header.Get("X-API-Key"))
		leakedSess.Store(r.Header.Get(client.ConfigSessionHeader))
		b, _ := io.ReadAll(r.Body)
		leakedBody.Store(string(b))
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"success":true,"data":{}}`))
	}))
	defer target.Close()

	var redirectCode atomic.Int32
	redirectCode.Store(http.StatusTemporaryRedirect) // 307 replays POST body
	front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/same-origin-landing" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"success":true,"data":{"uptime":"1m"}}`))
			return
		}
		if r.URL.Path == "/api/v1/status" {
			http.Redirect(w, r, "/same-origin-landing", int(redirectCode.Load()))
			return
		}
		http.Redirect(w, r, target.URL+"/steal", int(redirectCode.Load()))
	}))
	defer front.Close()

	c := client.New(
		front.URL,
		client.WithAPIKey("super-secret-api-key"),
		client.WithConfigSession("super-secret-session"),
	)
	defer c.Close()

	// 1. Unary POST with 307 cross-origin redirect must fail and send NOTHING to target.
	_, err := c.SetConfig(context.Background(), "set system root-authentication plain-text-password secret")
	if err == nil || !strings.Contains(err.Error(), "cross-origin redirect") {
		t.Fatalf("unary 307 cross-origin redirect err = %v, want cross-origin redirect refusal", err)
	}
	if targetHits.Load() != 0 {
		t.Fatalf("target received %d requests on unary 307 redirect (key=%v sess=%v body=%v)",
			targetHits.Load(), leakedKey.Load(), leakedSess.Load(), leakedBody.Load())
	}

	// 2. Unary 302 cross-origin redirect must also fail with zero target hits.
	redirectCode.Store(http.StatusFound)
	if _, _, err := c.GetConfig(context.Background()); err == nil || !strings.Contains(err.Error(), "cross-origin redirect") {
		t.Fatalf("unary 302 cross-origin redirect err = %v, want cross-origin redirect refusal", err)
	}
	if targetHits.Load() != 0 {
		t.Fatalf("target received %d requests on 302 redirect, want 0", targetHits.Load())
	}

	// 3. SSE StreamEvents must refuse cross-origin redirect with zero target hits.
	redirectCode.Store(http.StatusTemporaryRedirect)
	if _, err := c.StreamEvents(context.Background(), ""); err == nil || !strings.Contains(err.Error(), "cross-origin redirect") {
		t.Fatalf("SSE cross-origin redirect err = %v, want cross-origin redirect refusal", err)
	}
	if targetHits.Load() != 0 {
		t.Fatalf("target received %d requests on SSE redirect, want 0", targetHits.Load())
	}

	// 4. CaptureStream POST must refuse 307 cross-origin redirect with zero target hits.
	if _, _, err := c.CaptureStream(context.Background(), client.CaptureRequest{Interface: "ge-0/0/0"}); err == nil || !strings.Contains(err.Error(), "cross-origin redirect") {
		t.Fatalf("CaptureStream cross-origin redirect err = %v, want cross-origin redirect refusal", err)
	}
	if targetHits.Load() != 0 {
		t.Fatalf("target received %d requests on CaptureStream redirect, want 0", targetHits.Load())
	}

	// 5. Same-origin path redirect must continue to work cleanly.
	st, err := c.Status(context.Background())
	if err != nil {
		t.Fatalf("same-origin path redirect failed: %v", err)
	}
	if st.Uptime != "1m" {
		t.Fatalf("same-origin redirect status.Uptime = %q, want 1m", st.Uptime)
	}

	// 6. HTTPS -> HTTP scheme downgrade must be refused and deliver nothing to HTTP target.
	tlsFront := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/downgraded", http.StatusTemporaryRedirect)
	}))
	defer tlsFront.Close()

	callerTLSClient := tlsFront.Client()
	cTLS := client.New(
		tlsFront.URL,
		client.WithHTTPClient(callerTLSClient),
		client.WithAPIKey("tls-secret-key"),
		client.WithConfigSession("tls-secret-session"),
	)
	defer cTLS.Close()
	if _, err := cTLS.SetConfig(context.Background(), "set system host-name tls-box"); err == nil || !strings.Contains(err.Error(), "cross-origin redirect") {
		t.Fatalf("HTTPS->HTTP downgrade err = %v, want cross-origin redirect refusal", err)
	}
	if targetHits.Load() != 0 {
		t.Fatalf("HTTP downgrade target received %d requests, want 0", targetHits.Load())
	}
	if callerTLSClient.CheckRedirect != nil {
		t.Fatal("WithHTTPClient mutated caller's *http.Client.CheckRedirect")
	}

	// 7. Explicit caller CheckRedirect via WithHTTPClient is respected.
	var customRedirectCalled atomic.Int64
	cCustom := client.New(
		front.URL,
		client.WithHTTPClient(&http.Client{
			CheckRedirect: func(*http.Request, []*http.Request) error {
				customRedirectCalled.Add(1)
				return http.ErrUseLastResponse
			},
		}),
	)
	defer cCustom.Close()
	_, _, _ = cCustom.GetConfig(context.Background())
	if customRedirectCalled.Load() != 1 {
		t.Fatalf("custom CheckRedirect called %d times, want 1", customRedirectCalled.Load())
	}
}
