package tailscale

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

func TestReenableOnDifferentLoginServerDoesNotReuseOldClientOrLeakAuthKey19613(t *testing.T) {
	ctx := context.Background()

	var (
		muA       sync.Mutex
		reqsA     int
		seenKeyBA bool
	)
	srvA := NewLocalControlServer("secret-key-A")
	defer srvA.Close()

	// Wrap srvA in a recording proxy so we can assert server A never receives
	// server B's registration or auth key after Stop + re-enable.
	proxyA := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		muA.Lock()
		reqsA++
		if strings.Contains(r.Header.Get("Authorization"), "secret-key-B") {
			seenKeyBA = true
		}
		muA.Unlock()

		reqCopy, err := http.NewRequestWithContext(r.Context(), r.Method, srvA.URL()+r.URL.RequestURI(), r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		reqCopy.Header = r.Header.Clone()
		resp, err := http.DefaultClient.Do(reqCopy)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		for k, vals := range resp.Header {
			for _, v := range vals {
				w.Header().Add(k, v)
			}
		}
		w.WriteHeader(resp.StatusCode)
		var raw map[string]any
		if err := json.NewDecoder(resp.Body).Decode(&raw); err == nil {
			_ = json.NewEncoder(w).Encode(raw)
		}
	}))
	defer proxyA.Close()

	srvB := NewLocalControlServer("secret-key-B")
	defer srvB.Close()

	ctrl := NewController()
	cfgA := &config.TailscaleConfig{
		Interface:   "ts0",
		Hostname:    "gw-a",
		LoginServer: proxyA.URL,
		AuthKey:     config.NewSecret("secret-key-A"),
		Ephemeral:   true,
		ListenPort:  41641,
	}
	if err := ctrl.Reconcile(ctx, cfgA, true); err != nil {
		t.Fatalf("Reconcile A: %v", err)
	}
	if srvA.RegisterCount() != 1 {
		t.Fatalf("srvA RegisterCount = %d, want 1", srvA.RegisterCount())
	}

	if err := ctrl.Stop(ctx); err != nil {
		t.Fatalf("Stop: %v", err)
	}

	muA.Lock()
	reqsAAfterStop := reqsA
	muA.Unlock()

	cfgB := &config.TailscaleConfig{
		Interface:   "ts0",
		Hostname:    "gw-b",
		LoginServer: srvB.URL(),
		AuthKey:     config.NewSecret("secret-key-B"),
		Ephemeral:   true,
		ListenPort:  41641,
	}
	if err := ctrl.Reconcile(ctx, cfgB, true); err != nil {
		t.Fatalf("Reconcile B after Stop: %v", err)
	}

	muA.Lock()
	gotReqsA := reqsA
	gotSeenKeyBA := seenKeyBA
	muA.Unlock()
	if gotReqsA != reqsAAfterStop {
		t.Fatalf("server A received %d unexpected requests after re-enable on server B", gotReqsA-reqsAAfterStop)
	}
	if gotSeenKeyBA {
		t.Fatal("SECURITY BUG: server B auth key was sent to server A")
	}
	if srvB.RegisterCount() != 1 {
		t.Fatalf("srvB RegisterCount = %d, want 1", srvB.RegisterCount())
	}
}
