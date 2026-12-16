package client_test

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/client"
)

type recordingRoundTripper20390 struct {
	calls atomic.Int64
}

func (r *recordingRoundTripper20390) RoundTrip(*http.Request) (*http.Response, error) {
	r.calls.Add(1)
	return nil, errors.New("unexpected custom round trip")
}

func startUnixEchoServer20390(t *testing.T) (string, *atomic.Int64, *atomic.Value, *atomic.Value, *atomic.Value) {
	t.Helper()
	sockPath := filepath.Join(t.TempDir(), "xpf.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("net.Listen(unix): %v", err)
	}
	var hits atomic.Int64
	var gotKey, gotSess, gotBody atomic.Value
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			gotKey.Store(r.Header.Get("X-API-Key"))
			gotSess.Store(r.Header.Get(client.ConfigSessionHeader))
			b, _ := io.ReadAll(r.Body)
			gotBody.Store(string(b))
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"success":true,"data":{"status":"ok"}}`))
		}),
	}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() {
		_ = srv.Close()
		_ = ln.Close()
	})
	return sockPath, &hits, &gotKey, &gotSess, &gotBody
}

// TestNewUnixWithHTTPClientPreservesUnixSocket20390 pins #20390:
// combining NewUnix with WithHTTPClient must never route credentials or bodies
// over TCP to http://xpf:80. Nil and *http.Transport clients must clone and
// force the Unix socket dialer without mutating the caller's client/transport,
// while opaque custom RoundTrippers must fail closed without invoking them.
func TestNewUnixWithHTTPClientPreservesUnixSocket20390(t *testing.T) {
	sockPath, hits, gotKey, gotSess, gotBody := startUnixEchoServer20390(t)

	// 1. Default &http.Client{} (nil Transport) still dials the Unix socket.
	callerNilTr := &http.Client{Timeout: 5 * time.Second}
	c1 := client.NewUnix(
		sockPath,
		client.WithHTTPClient(callerNilTr),
		client.WithAPIKey("unix-secret-key"),
		client.WithConfigSession("unix-session-token"),
	)
	defer c1.Close()
	if _, err := c1.SetConfig(context.Background(), "set system host-name unix-box"); err != nil {
		t.Fatalf("NewUnix + nil-transport WithHTTPClient SetConfig: %v", err)
	}
	if hits.Load() != 1 {
		t.Fatalf("unix socket hits = %d, want 1", hits.Load())
	}
	if gotKey.Load() != "unix-secret-key" || gotSess.Load() != "unix-session-token" {
		t.Fatalf("credentials mismatch on unix socket: key=%v sess=%v", gotKey.Load(), gotSess.Load())
	}
	if body, _ := gotBody.Load().(string); !strings.Contains(body, "unix-box") {
		t.Fatalf("unix socket body = %q, want config payload", body)
	}
	if callerNilTr.Transport != nil {
		t.Fatalf("NewUnix mutated caller's *http.Client.Transport: %#v", callerNilTr.Transport)
	}

	// 2. Custom *http.Transport with TCP dialer and Proxy is cloned and forced
	// to dial the Unix socket without invoking TCP dialer/Proxy or mutating caller.
	var tcpDialCalls, proxyCalls atomic.Int64
	callerTr := &http.Transport{
		Proxy: func(*http.Request) (*url.URL, error) {
			proxyCalls.Add(1)
			return url.Parse("http://127.0.0.1:1")
		},
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			tcpDialCalls.Add(1)
			return nil, errors.New("TCP dial must never be called")
		},
	}
	callerCustomTr := &http.Client{Timeout: 5 * time.Second, Transport: callerTr}
	c2 := client.NewUnix(
		sockPath,
		client.WithHTTPClient(callerCustomTr),
		client.WithTimeout(3*time.Second),
		client.WithAPIKey("unix-secret-key-2"),
	)
	defer c2.Close()
	if _, err := c2.SetConfig(context.Background(), "set system host-name unix-box-2"); err != nil {
		t.Fatalf("NewUnix + *http.Transport WithHTTPClient SetConfig: %v", err)
	}
	if hits.Load() != 2 {
		t.Fatalf("unix socket hits = %d, want 2", hits.Load())
	}
	if tcpDialCalls.Load() != 0 || proxyCalls.Load() != 0 {
		t.Fatalf("NewUnix leaked out of Unix socket: tcpDialCalls=%d proxyCalls=%d", tcpDialCalls.Load(), proxyCalls.Load())
	}
	if callerTr.Proxy == nil {
		t.Fatal("NewUnix mutated caller's *http.Transport.Proxy")
	}
	if callerCustomTr.Timeout != 5*time.Second {
		t.Fatalf("NewUnix mutated caller's *http.Client.Timeout to %v", callerCustomTr.Timeout)
	}

	// 3. Opaque custom RoundTripper fails closed without invoking RoundTrip.
	opaque := &recordingRoundTripper20390{}
	c3 := client.NewUnix(
		sockPath,
		client.WithHTTPClient(&http.Client{Transport: opaque}),
		client.WithAPIKey("must-not-leak"),
	)
	defer c3.Close()
	_, err := c3.SetConfig(context.Background(), "set system host-name leak-check")
	if err == nil {
		t.Fatal("NewUnix with opaque RoundTripper unexpectedly succeeded")
	}
	if opaque.calls.Load() != 0 {
		t.Fatalf("opaque RoundTripper was invoked %d times, want 0 (fail-closed)", opaque.calls.Load())
	}

	// 4. Typed-nil *http.Transport inside http.RoundTripper interface must not
	// panic in tr.Clone() and must still dial the Unix socket.
	var typedNilTr *http.Transport
	c4 := client.NewUnix(
		sockPath,
		client.WithHTTPClient(&http.Client{Transport: typedNilTr}),
		client.WithAPIKey("unix-typed-nil"),
	)
	defer c4.Close()
	if _, err := c4.SetConfig(context.Background(), "set system host-name unix-typed-nil"); err != nil {
		t.Fatalf("NewUnix + typed-nil *http.Transport SetConfig: %v", err)
	}
	if hits.Load() != 3 {
		t.Fatalf("unix socket hits = %d, want 3", hits.Load())
	}
}
