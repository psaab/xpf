package api

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/configstore"
	"github.com/psaab/xpf/pkg/frr"
)

type vrfRoutingExec20553 struct {
	frr.RecordingExecutor
	outputs map[string]string
}

func (e *vrfRoutingExec20553) Vtysh(_ context.Context, cmd string) (string, error) {
	return e.outputs[cmd], nil
}

func (e *vrfRoutingExec20553) VtyshStream(_ context.Context, cmd string) (io.ReadCloser, func() error, error) {
	return io.NopCloser(strings.NewReader(e.outputs[cmd])), func() error { return nil }, nil
}

func newRESTVRFStore20553(t *testing.T, cfg *config.Config) *configstore.Store {
	t.Helper()
	store, err := configstore.New(filepath.Join(t.TempDir(), "xpf.conf"))
	if err != nil {
		t.Fatalf("configstore.New: %v", err)
	}
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	if _, err := store.LoadSet("set system host-name xpf-test"); err != nil {
		t.Fatalf("LoadSet: %v", err)
	}
	if _, err := store.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}
	active := store.ActiveConfig()
	*active = *cfg
	return store
}

// TestRESTBGPAndOSPFVRFParity20553 verifies #20553 on REST read surfaces:
//   - GET /api/v1/routing/ospf and GET /api/v1/routing/bgp?type=routes iterate
//     configured VRFs alongside default, preserve authored names like
//     "vrf-mgmt", sanitize partial warnings, enforce maxBGPRoutes across VRFs,
//     and return sanitized 500 when all queried VRFs fail with warnings.
func TestRESTBGPAndOSPFVRFParity20553(t *testing.T) {
	t.Run("multi_vrf_display_and_sanitized_partial_warnings", func(t *testing.T) {
		exec := &vrfRoutingExec20553{
			outputs: map[string]string{
				"show bgp ipv4 unicast":                  "*  10.0.0.0/24 192.0.2.1 0 0 65000 i\n",
				"show bgp vrf vrf-vrf-mgmt ipv4 unicast": "*  10.1.0.0/24 198.51.100.1 0 0 65002 i\n",
				"show bgp vrf vrf-bad ipv4 unicast":      "% BGP VRF down\x1b[31m\u2028\n",
				"show ip ospf neighbor":                  "1.1.1.1 1 Full/DR 35.1s 10.0.0.2 eth0\n",
				"show ip ospf vrf vrf-vrf-mgmt neighbor": "2.2.2.2 1 Full/DR 34.0s 10.1.0.2 eth1\n",
				"show ip ospf vrf vrf-bad neighbor":      "% OSPF VRF down\x1b[2J\u2029\n",
			},
		}
		store := newRESTVRFStore20553(t, &config.Config{
			Protocols: config.ProtocolsConfig{
				BGP:  &config.BGPConfig{LocalAS: 65000},
				OSPF: &config.OSPFConfig{RouterID: "1.1.1.1"},
			},
			RoutingInstances: []*config.RoutingInstanceConfig{
				{
					Name:         "vrf-mgmt",
					InstanceType: "vrf",
					BGP:          &config.BGPConfig{LocalAS: 65002},
					OSPF:         &config.OSPFConfig{RouterID: "2.2.2.2"},
				},
				{
					Name:         "bad",
					InstanceType: "vrf",
					BGP:          &config.BGPConfig{LocalAS: 65099},
					OSPF:         &config.OSPFConfig{RouterID: "9.9.9.9"},
				},
			},
		})
		s := NewServer(Config{
			Store: store,
			FRR:   frr.NewForTest(filepath.Join(t.TempDir(), "frr.conf"), exec),
		})

		for _, tc := range []struct {
			name    string
			handler http.HandlerFunc
			url     string
			wants   []string
		}{
			{
				name:    "bgp_routes",
				handler: s.bgpHandler,
				url:     "/api/v1/routing/bgp?type=routes",
				wants:   []string{"Instance", "default", "10.0.0.0/24", "vrf-mgmt", "10.1.0.0/24", "warning: partial BGP route display", "bad:"},
			},
			{
				name:    "ospf_neighbors",
				handler: s.ospfHandler,
				url:     "/api/v1/routing/ospf",
				wants:   []string{"Instance", "default", "1.1.1.1", "vrf-mgmt", "2.2.2.2", "warning: partial OSPF neighbor display", "bad:"},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				rr := httptest.NewRecorder()
				tc.handler(rr, httptest.NewRequest(http.MethodGet, tc.url, nil))
				if rr.Code != http.StatusOK {
					t.Fatalf("%s status=%d body=%s", tc.name, rr.Code, rr.Body.String())
				}
				var resp struct {
					Success bool         `json:"success"`
					Data    TextResponse `json:"data"`
				}
				if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil || !resp.Success {
					t.Fatalf("%s decode failed: err=%v body=%s", tc.name, err, rr.Body.String())
				}
				for _, want := range tc.wants {
					if !strings.Contains(resp.Data.Output, want) {
						t.Fatalf("%s output missing %q:\n%s", tc.name, want, resp.Data.Output)
					}
				}
				if strings.ContainsRune(resp.Data.Output, '\x1b') ||
					strings.ContainsRune(resp.Data.Output, '\u2028') ||
					strings.ContainsRune(resp.Data.Output, '\u2029') {
					t.Fatalf("%s output leaked raw control/separator: %q", tc.name, resp.Data.Output)
				}
			})
		}
	})

	t.Run("all_vrfs_failing_returns_sanitized_500", func(t *testing.T) {
		exec := &vrfRoutingExec20553{
			outputs: map[string]string{
				"show bgp vrf vrf-bad ipv4 unicast": "% BGP VRF down\x1b[2J\u2028\n",
				"show ip ospf vrf vrf-bad neighbor": "% OSPF VRF down\x1b[2J\u2028\n",
			},
		}
		store := newRESTVRFStore20553(t, &config.Config{
			RoutingInstances: []*config.RoutingInstanceConfig{
				{
					Name:         "bad",
					InstanceType: "vrf",
					BGP:          &config.BGPConfig{LocalAS: 65099},
					OSPF:         &config.OSPFConfig{RouterID: "9.9.9.9"},
				},
			},
		})
		s := NewServer(Config{
			Store: store,
			FRR:   frr.NewForTest(filepath.Join(t.TempDir(), "frr.conf"), exec),
		})

		for _, tc := range []struct {
			handler http.HandlerFunc
			url     string
		}{
			{s.bgpHandler, "/api/v1/routing/bgp?type=routes"},
			{s.ospfHandler, "/api/v1/routing/ospf"},
		} {
			rr := httptest.NewRecorder()
			tc.handler(rr, httptest.NewRequest(http.MethodGet, tc.url, nil))
			if rr.Code != http.StatusInternalServerError {
				t.Fatalf("%s status=%d body=%s, want 500", tc.url, rr.Code, rr.Body.String())
			}
			var resp Response
			if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
				t.Fatalf("%s decode: %v", tc.url, err)
			}
			if strings.ContainsRune(resp.Error, '\x1b') || strings.ContainsRune(resp.Error, '\u2028') {
				t.Fatalf("%s error leaked raw control/separator: %q", tc.url, resp.Error)
			}
		}
	})

	t.Run("bgp_routes_cap_enforced_across_vrfs", func(t *testing.T) {
		oldCap := maxBGPRoutes
		maxBGPRoutes = 2
		t.Cleanup(func() { maxBGPRoutes = oldCap })

		exec := &vrfRoutingExec20553{
			outputs: map[string]string{
				"show bgp vrf vrf-a ipv4 unicast": "*  10.1.0.0/24 192.0.2.1 0 0 65001 i\n*  10.1.1.0/24 192.0.2.1 0 0 65001 i\n",
				"show bgp vrf vrf-b ipv4 unicast": "*  10.2.0.0/24 192.0.2.2 0 0 65002 i\n",
			},
		}
		store := newRESTVRFStore20553(t, &config.Config{
			RoutingInstances: []*config.RoutingInstanceConfig{
				{Name: "a", InstanceType: "vrf", BGP: &config.BGPConfig{LocalAS: 65001}},
				{Name: "b", InstanceType: "vrf", BGP: &config.BGPConfig{LocalAS: 65002}},
			},
		})
		s := NewServer(Config{
			Store: store,
			FRR:   frr.NewForTest(filepath.Join(t.TempDir(), "frr.conf"), exec),
		})
		rr := httptest.NewRecorder()
		s.bgpHandler(rr, httptest.NewRequest(http.MethodGet, "/api/v1/routing/bgp?type=routes", nil))
		if rr.Code != http.StatusOK {
			t.Fatalf("status=%d body=%s", rr.Code, rr.Body.String())
		}
		var resp struct {
			Success bool         `json:"success"`
			Data    TextResponse `json:"data"`
		}
		if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil || !resp.Success {
			t.Fatalf("decode failed: %v body=%s", err, rr.Body.String())
		}
		if got := strings.Count(resp.Data.Output, "/24"); got != 2 {
			t.Fatalf("rendered %d routes across VRFs, want cap 2:\n%s", got, resp.Data.Output)
		}
		if !strings.Contains(resp.Data.Output, "... table truncated at 2 routes") {
			t.Fatalf("missing truncation notice:\n%s", resp.Data.Output)
		}
	})
}
