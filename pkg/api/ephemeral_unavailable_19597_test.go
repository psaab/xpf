package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/routing"
)

// TestEphemeralRIBUnavailableWithoutLiveRoutingApplier19597 proves that a
// production API server constructed without a live routing manager (e.g., when
// routing.New failed in degraded mode) or with an applier-less routing manager
// fails closed with HTTP 503 across all ephemeral RIB endpoints instead of
// reporting fake HTTP 200 Installed counts, while a routing manager backed by a
// live applier succeeds and invokes the applier.
//
// RED on revert: restoring NewServer's default applier-less fallback RIB makes
// PUT/POST/GET return HTTP 200 with Installed=1 despite zero kernel ops.
func TestEphemeralRIBUnavailableWithoutLiveRoutingApplier19597(t *testing.T) {
	usePasswdFixture(t)
	store := authzStore(t, etagTestBaseConfig)
	hc := &http.Client{Timeout: 5 * time.Second}

	t.Run("nil-routing-returns-503", func(t *testing.T) {
		_, base := authzServer(t, Config{
			Addr:         "127.0.0.1:8080",
			Store:        store,
			PeerLookupFn: fixedPeerUID(0),
		})

		cases := []struct {
			method string
			path   string
			body   string
		}{
			{http.MethodPut, "/api/v1/routing/ephemeral/sources/agent1", `{"preference":120,"ttl_seconds":30}`},
			{http.MethodPost, "/api/v1/routing/ephemeral/sources/agent1/routes", `{"routes":[{"prefix":"198.51.100.10/32","next_hop":"10.0.0.2"}]}`},
			{http.MethodPost, "/api/v1/routing/ephemeral/sources/agent1/routes:sync", `{"routes":[{"prefix":"198.51.100.10/32","next_hop":"10.0.0.2"}]}`},
			{http.MethodDelete, "/api/v1/routing/ephemeral/sources/agent1/routes?prefix=198.51.100.10/32", ``},
			{http.MethodDelete, "/api/v1/routing/ephemeral/sources/agent1", ``},
			{http.MethodGet, "/api/v1/routing/ephemeral/sources", ``},
			{http.MethodGet, "/api/v1/routing/ephemeral/sources/agent1", ``},
			{http.MethodGet, "/api/v1/routing/ephemeral/routes", ``},
		}

		for _, tc := range cases {
			var bodyReader *bytes.Reader
			if tc.body != "" {
				bodyReader = bytes.NewReader([]byte(tc.body))
			} else {
				bodyReader = bytes.NewReader(nil)
			}
			req, err := http.NewRequest(tc.method, base+tc.path, bodyReader)
			if err != nil {
				t.Fatalf("new request %s %s: %v", tc.method, tc.path, err)
			}
			if tc.body != "" {
				req.Header.Set("Content-Type", "application/json")
			}
			resp, err := hc.Do(req)
			if err != nil {
				t.Fatalf("%s %s: %v", tc.method, tc.path, err)
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusServiceUnavailable {
				t.Errorf("%s %s status = %d, want 503 Service Unavailable", tc.method, tc.path, resp.StatusCode)
			}
		}
	})

	t.Run("routing-manager-without-applier-returns-503", func(t *testing.T) {
		noApplierRIB := routing.NewEphemeralRIB(routing.EphemeralRIBOptions{
			MinTTL: time.Second,
			MaxTTL: time.Hour,
		})
		t.Cleanup(noApplierRIB.Close)
		rm := routing.NewManagerWithEphemeralRIBForTest(noApplierRIB, nil)

		_, base := authzServer(t, Config{
			Addr:         "127.0.0.1:8080",
			Store:        store,
			Routing:      rm,
			PeerLookupFn: fixedPeerUID(0),
		})

		req, _ := http.NewRequest(http.MethodPut, base+"/api/v1/routing/ephemeral/sources/agent1",
			bytes.NewReader([]byte(`{"preference":120,"ttl_seconds":30}`)))
		req.Header.Set("Content-Type", "application/json")
		resp, err := hc.Do(req)
		if err != nil {
			t.Fatalf("PUT source: %v", err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("PUT source without applier status = %d, want 503", resp.StatusCode)
		}
	})

	t.Run("routing-manager-with-live-applier-succeeds", func(t *testing.T) {
		var mu sync.Mutex
		var applied []routing.EphemeralFIBOp
		applier := routing.EphemeralFIBApplierFunc(func(op routing.EphemeralFIBOp) error {
			mu.Lock()
			applied = append(applied, op)
			mu.Unlock()
			return nil
		})
		liveRIB := routing.NewEphemeralRIB(routing.EphemeralRIBOptions{
			MinTTL:  time.Second,
			MaxTTL:  time.Hour,
			Applier: applier,
		})
		t.Cleanup(liveRIB.Close)
		rm := routing.NewManagerWithEphemeralRIBForTest(liveRIB, nil)

		_, base := authzServer(t, Config{
			Addr:         "127.0.0.1:8080",
			Store:        store,
			Routing:      rm,
			PeerLookupFn: fixedPeerUID(0),
		})

		putReq, _ := http.NewRequest(http.MethodPut, base+"/api/v1/routing/ephemeral/sources/agent1",
			bytes.NewReader([]byte(`{"preference":120,"ttl_seconds":30}`)))
		putReq.Header.Set("Content-Type", "application/json")
		putResp, err := hc.Do(putReq)
		if err != nil {
			t.Fatalf("PUT source: %v", err)
		}
		putResp.Body.Close()
		if putResp.StatusCode != http.StatusOK {
			t.Fatalf("PUT source status = %d, want 200", putResp.StatusCode)
		}

		pushReq, _ := http.NewRequest(http.MethodPost, base+"/api/v1/routing/ephemeral/sources/agent1/routes",
			bytes.NewReader([]byte(`{"routes":[{"prefix":"198.51.100.10/32","next_hop":"10.0.0.2"}]}`)))
		pushReq.Header.Set("Content-Type", "application/json")
		pushResp, err := hc.Do(pushReq)
		if err != nil {
			t.Fatalf("POST routes: %v", err)
		}
		var env struct {
			Success bool                 `json:"success"`
			Data    EphemeralApplyResult `json:"data"`
		}
		_ = json.NewDecoder(pushResp.Body).Decode(&env)
		pushResp.Body.Close()
		if pushResp.StatusCode != http.StatusOK || !env.Success || env.Data.Installed != 1 {
			t.Fatalf("POST routes unexpected: status=%d env=%+v", pushResp.StatusCode, env)
		}

		mu.Lock()
		gotOps := append([]routing.EphemeralFIBOp(nil), applied...)
		mu.Unlock()
		if len(gotOps) != 1 || gotOps[0].Kind != routing.EphemeralOpInstall || gotOps[0].Route.Prefix.String() != "198.51.100.10/32" {
			t.Fatalf("recording applier ops = %+v, want 1 install for 198.51.100.10/32", gotOps)
		}
	})
}
