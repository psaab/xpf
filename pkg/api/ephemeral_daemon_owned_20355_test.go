package api

import (
	"bytes"
	"net/http"
	"net/netip"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/routing"
)

// TestEphemeralAPIRejectsDaemonOwnedSourceMutations20355 verifies that the
// REST ephemeral-RIB mutation endpoints reject PUT/POST/DELETE against
// daemon-owned internal sources (`xpf-cni` and `tailscale-*`, case-insensitively)
// with HTTP 403 Forbidden while keeping read-only GET inspection and external
// sources functional (#20355).
func TestEphemeralAPIRejectsDaemonOwnedSourceMutations20355(t *testing.T) {
	usePasswdFixture(t)
	store := authzStore(t, etagTestBaseConfig)
	hc := &http.Client{Timeout: 5 * time.Second}

	applier := routing.EphemeralFIBApplierFunc(func(routing.EphemeralFIBOp) error { return nil })
	liveRIB := routing.NewEphemeralRIB(routing.EphemeralRIBOptions{
		MinTTL:  time.Second,
		MaxTTL:  time.Hour,
		Applier: applier,
	})
	t.Cleanup(liveRIB.Close)

	// Seed internal daemon-owned sources directly on the RIB as daemon_cni and daemon_tailscale do.
	cniSrc, err := liveRIB.RegisterSource("xpf-cni", 15, time.Hour)
	if err != nil {
		t.Fatalf("internal RegisterSource xpf-cni: %v", err)
	}
	if _, err := liveRIB.UpsertRoutes("xpf-cni", []routing.EphemeralRoute{{
		Prefix:   netip.MustParsePrefix("10.244.1.9/32"),
		NextHops: []routing.EphemeralNextHop{{Interface: "veth_pod9"}},
	}}); err != nil {
		t.Fatalf("internal UpsertRoutes xpf-cni: %v", err)
	}
	tsSrc, err := liveRIB.RegisterSource("tailscale-ts0", 15, time.Hour)
	if err != nil {
		t.Fatalf("internal RegisterSource tailscale-ts0: %v", err)
	}
	if _, err := liveRIB.UpsertRoutes("tailscale-ts0", []routing.EphemeralRoute{{
		Prefix:   netip.MustParsePrefix("100.64.0.5/32"),
		NextHops: []routing.EphemeralNextHop{{Interface: "tailscale0"}},
	}}); err != nil {
		t.Fatalf("internal UpsertRoutes tailscale-ts0: %v", err)
	}

	rm := routing.NewManagerWithEphemeralRIBForTest(liveRIB, nil)
	_, base := authzServer(t, Config{
		Addr:         "127.0.0.1:8080",
		Store:        store,
		Routing:      rm,
		PeerLookupFn: fixedPeerUID(0),
	})

	doReq := func(method, path, body string) int {
		t.Helper()
		var br *bytes.Reader
		if body != "" {
			br = bytes.NewReader([]byte(body))
		} else {
			br = bytes.NewReader(nil)
		}
		req, err := http.NewRequest(method, base+path, br)
		if err != nil {
			t.Fatalf("NewRequest %s %s: %v", method, path, err)
		}
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := hc.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}

	for _, target := range []string{"xpf-cni", "XPF-CNI", "tailscale-ts0", "Tailscale-wg0"} {
		cases := []struct {
			method string
			path   string
			body   string
		}{
			{http.MethodPut, "/api/v1/routing/ephemeral/sources/" + target, `{"preference":250,"ttl_seconds":5}`},
			{http.MethodPost, "/api/v1/routing/ephemeral/sources/" + target + "/routes", `{"routes":[{"prefix":"198.51.100.1/32","discard":true}]}`},
			{http.MethodPost, "/api/v1/routing/ephemeral/sources/" + target + "/routes:sync", `{"routes":[]}`},
			{http.MethodDelete, "/api/v1/routing/ephemeral/sources/" + target + "/routes?prefix=10.244.1.9/32", ``},
			{http.MethodDelete, "/api/v1/routing/ephemeral/sources/" + target, ``},
		}
		for _, tc := range cases {
			if code := doReq(tc.method, tc.path, tc.body); code != http.StatusForbidden {
				t.Errorf("%s %s status = %d, want 403 Forbidden", tc.method, tc.path, code)
			}
		}
	}

	// Verify daemon-owned sources and their routes remain completely intact.
	afterCNI, cniRoutes, ok := liveRIB.Source("xpf-cni")
	if !ok || afterCNI.TTL != cniSrc.TTL || afterCNI.Preference != cniSrc.Preference || len(cniRoutes) != 1 {
		t.Fatalf("xpf-cni mutated by rejected REST calls: src=%+v routes=%+v", afterCNI, cniRoutes)
	}
	afterTS, tsRoutes, ok := liveRIB.Source("tailscale-ts0")
	if !ok || afterTS.TTL != tsSrc.TTL || afterTS.Preference != tsSrc.Preference || len(tsRoutes) != 1 {
		t.Fatalf("tailscale-ts0 mutated by rejected REST calls: src=%+v routes=%+v", afterTS, tsRoutes)
	}

	// Read-only GET inspection must still work for daemon-owned sources.
	if code := doReq(http.MethodGet, "/api/v1/routing/ephemeral/sources/xpf-cni", ""); code != http.StatusOK {
		t.Fatalf("GET xpf-cni status = %d, want 200 OK", code)
	}

	// Ordinary external sources remain unaffected.
	if code := doReq(http.MethodPut, "/api/v1/routing/ephemeral/sources/external-ctrl", `{"preference":120,"ttl_seconds":60}`); code != http.StatusOK {
		t.Fatalf("PUT external-ctrl status = %d, want 200 OK", code)
	}
	if code := doReq(http.MethodDelete, "/api/v1/routing/ephemeral/sources/external-ctrl", ""); code != http.StatusOK {
		t.Fatalf("DELETE external-ctrl status = %d, want 200 OK", code)
	}
}
