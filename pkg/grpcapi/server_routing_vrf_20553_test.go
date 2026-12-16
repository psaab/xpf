package grpcapi

import (
	"context"
	"io"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/configstore"
	"github.com/psaab/xpf/pkg/frr"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type vrfExecutor20553 struct {
	frr.RecordingExecutor
	mu      sync.Mutex
	cmds    []string
	outputs map[string]string
	errs    map[string]error
}

func (e *vrfExecutor20553) Vtysh(_ context.Context, cmd string) (string, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.cmds = append(e.cmds, cmd)
	return e.outputs[cmd], e.errs[cmd]
}

func (e *vrfExecutor20553) VtyshStream(ctx context.Context, cmd string) (io.ReadCloser, func() error, error) {
	out, err := e.Vtysh(ctx, cmd)
	if err != nil {
		return nil, nil, err
	}
	return io.NopCloser(strings.NewReader(out)), func() error { return nil }, nil
}

func newVRFStore20553(t *testing.T, cfg *config.Config) *configstore.Store {
	t.Helper()
	s := newConfigStore(t, filepath.Join(t.TempDir(), "xpf.conf"))
	if err := s.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	if _, err := s.LoadSet("set system host-name xpf-test"); err != nil {
		t.Fatalf("LoadSet: %v", err)
	}
	if _, err := s.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}
	active := s.ActiveConfig()
	*active = *cfg
	return s
}

// TestGRPCBGPAndOSPFVRFScope20553 verifies #20553 on the gRPC surface:
//   - SystemAction("bgp-clear") delegates to s.frr.ClearBGPSoft across
//     configured VRFs (preserving authored names like "vrf-mgmt"), skips
//     unscoped default clear on VRF-only boxes, and fails with codes.Internal
//     on FRR '%'-prefixed vtysh warnings rather than returning success;
//   - GetBGPStatus(Type: "routes") and GetOSPFStatus(Type: "neighbor") iterate
//     configured VRFs, preserve authored instance names, ignore forwarding
//     instances, sanitize partial-display errors with termsafe, and return a
//     gRPC error when all queried VRFs fail with warnings.
func TestGRPCBGPAndOSPFVRFScope20553(t *testing.T) {
	t.Run("bgp_clear_vrf_only_and_authored_vrf_name", func(t *testing.T) {
		exec := &vrfExecutor20553{
			outputs: map[string]string{
				"clear bgp vrf vrf-vrf-mgmt * soft": "",
				"clear bgp vrf vrf-tenant * soft":   "",
			},
		}
		store := newVRFStore20553(t, &config.Config{
			RoutingInstances: []*config.RoutingInstanceConfig{
				{Name: "tenant", InstanceType: "virtual-router", BGP: &config.BGPConfig{LocalAS: 65001}},
				{Name: "vrf-mgmt", InstanceType: "vrf", BGP: &config.BGPConfig{LocalAS: 65002}},
				{Name: "fwd-only", InstanceType: "forwarding", BGP: &config.BGPConfig{LocalAS: 65003}},
			},
		})
		s := &Server{store: store, frr: frr.NewForTest(t.TempDir()+"/frr.conf", exec)}

		resp, err := s.SystemAction(context.Background(), &pb.SystemActionRequest{Action: "bgp-clear"})
		if err != nil {
			t.Fatalf("SystemAction(bgp-clear): %v", err)
		}
		if !strings.Contains(resp.Message, "tenant") || !strings.Contains(resp.Message, "vrf-mgmt") {
			t.Fatalf("bgp-clear response missing cleared VRFs: %q", resp.Message)
		}
		seenCmds := map[string]bool{}
		for _, cmd := range exec.cmds {
			seenCmds[cmd] = true
			if cmd == "clear bgp * soft" {
				t.Fatalf("VRF-only config should not issue default-VRF clear; cmds=%v", exec.cmds)
			}
			if strings.Contains(cmd, "fwd-only") {
				t.Fatalf("forwarding instance must not be cleared; cmds=%v", exec.cmds)
			}
		}
		for _, wantCmd := range []string{"clear bgp vrf vrf-tenant * soft", "clear bgp vrf vrf-vrf-mgmt * soft"} {
			if !seenCmds[wantCmd] {
				t.Fatalf("expected vtysh cmd %q; got %v", wantCmd, exec.cmds)
			}
		}
	})

	t.Run("bgp_clear_surfaces_vtysh_warning_as_error_sanitized", func(t *testing.T) {
		exec := &vrfExecutor20553{
			outputs: map[string]string{
				"clear bgp vrf vrf-tenant * soft": "% BGP instance not found\x1b[2J\n",
			},
		}
		store := newVRFStore20553(t, &config.Config{
			RoutingInstances: []*config.RoutingInstanceConfig{
				{Name: "tenant", InstanceType: "vrf", BGP: &config.BGPConfig{LocalAS: 65001}},
			},
		})
		s := &Server{store: store, frr: frr.NewForTest(t.TempDir()+"/frr.conf", exec)}

		resp, err := s.SystemAction(context.Background(), &pb.SystemActionRequest{Action: "bgp-clear"})
		if status.Code(err) != codes.Internal {
			t.Fatalf("bgp-clear with vtysh warning: code=%v resp=%v err=%v, want Internal", status.Code(err), resp, err)
		}
		if strings.Contains(err.Error(), "\x1b") {
			t.Fatalf("bgp-clear error leaked raw ESC byte: %q", err.Error())
		}
		if !strings.Contains(err.Error(), "BGP instance not found") {
			t.Fatalf("bgp-clear error missing warning text: %q", err.Error())
		}
	})

	t.Run("bgp_routes_and_ospf_neighbors_vrf_and_sanitized_partial_errors", func(t *testing.T) {
		exec := &vrfExecutor20553{
			outputs: map[string]string{
				"show bgp ipv4 unicast":                  "*  10.0.0.0/24 192.0.2.1 0 0 65000 i\n",
				"show bgp vrf vrf-vrf-mgmt ipv4 unicast": "*  10.1.0.0/24 198.51.100.1 0 0 65002 i\n",
				"show bgp vrf vrf-bad ipv4 unicast":      "% BGP VRF not running\x1b[31m\n",
				"show ip ospf neighbor":                  "1.1.1.1 1 Full/DR 35.1s 10.0.0.2 eth0\n",
				"show ip ospf vrf vrf-vrf-mgmt neighbor": "2.2.2.2 1 Full/DR 34.0s 10.1.0.2 eth1\n",
				"show ip ospf vrf vrf-bad neighbor":      "% OSPF VRF down\x1b[2J\n",
			},
		}
		store := newVRFStore20553(t, &config.Config{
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
		s := &Server{store: store, frr: frr.NewForTest(t.TempDir()+"/frr.conf", exec)}

		bgpResp, err := s.GetBGPStatus(context.Background(), &pb.GetBGPStatusRequest{Type: "routes"})
		if err != nil {
			t.Fatalf("GetBGPStatus(routes): %v", err)
		}
		for _, want := range []string{"Instance", "default", "10.0.0.0/24", "vrf-mgmt", "10.1.0.0/24", "warning: partial BGP route display", "bad:"} {
			if !strings.Contains(bgpResp.Output, want) {
				t.Fatalf("GetBGPStatus(routes) missing %q:\n%s", want, bgpResp.Output)
			}
		}
		if strings.Contains(bgpResp.Output, "\x1b") {
			t.Fatalf("GetBGPStatus(routes) leaked raw ESC byte:\n%q", bgpResp.Output)
		}

		ospfResp, err := s.GetOSPFStatus(context.Background(), &pb.GetOSPFStatusRequest{Type: "neighbor"})
		if err != nil {
			t.Fatalf("GetOSPFStatus(neighbor): %v", err)
		}
		for _, want := range []string{"Instance", "default", "1.1.1.1", "vrf-mgmt", "2.2.2.2", "warning: partial OSPF neighbor display", "bad:"} {
			if !strings.Contains(ospfResp.Output, want) {
				t.Fatalf("GetOSPFStatus(neighbor) missing %q:\n%s", want, ospfResp.Output)
			}
		}
		if strings.Contains(ospfResp.Output, "\x1b") {
			t.Fatalf("GetOSPFStatus(neighbor) leaked raw ESC byte:\n%q", ospfResp.Output)
		}
	})

	t.Run("all_vrf_queries_failing_returns_error", func(t *testing.T) {
		exec := &vrfExecutor20553{
			outputs: map[string]string{
				"show bgp vrf vrf-bad ipv4 unicast": "% BGP VRF down\x1b[2J\u2028\n",
				"show ip ospf vrf vrf-bad neighbor": "% OSPF VRF down\x1b[2J\u2028\n",
			},
		}
		store := newVRFStore20553(t, &config.Config{
			RoutingInstances: []*config.RoutingInstanceConfig{
				{
					Name:         "bad",
					InstanceType: "vrf",
					BGP:          &config.BGPConfig{LocalAS: 65099},
					OSPF:         &config.OSPFConfig{RouterID: "9.9.9.9"},
				},
			},
		})
		s := &Server{store: store, frr: frr.NewForTest(t.TempDir()+"/frr.conf", exec)}

		if _, err := s.GetBGPStatus(context.Background(), &pb.GetBGPStatusRequest{Type: "routes"}); err == nil {
			t.Fatal("GetBGPStatus(routes) succeeded when sole VRF returned warning; want error")
		} else if strings.ContainsRune(err.Error(), '\x1b') || strings.ContainsRune(err.Error(), '\u2028') {
			t.Fatalf("GetBGPStatus(routes) error leaked raw control/separator: %q", err.Error())
		}
		if _, err := s.GetOSPFStatus(context.Background(), &pb.GetOSPFStatusRequest{Type: "neighbor"}); err == nil {
			t.Fatal("GetOSPFStatus(neighbor) succeeded when sole VRF returned warning; want error")
		} else if strings.ContainsRune(err.Error(), '\x1b') || strings.ContainsRune(err.Error(), '\u2028') {
			t.Fatalf("GetOSPFStatus(neighbor) error leaked raw control/separator: %q", err.Error())
		}
	})

	t.Run("vrf_byte_cap_ceiling_with_failing_and_oversized_vrfs", func(t *testing.T) {
		bigPath := strings.Repeat("x", 768<<10)
		var bigTable strings.Builder
		for i := 0; i < 20; i++ {
			bigTable.WriteString("*  10.2.0.0/24 198.51.100.1 0 0 ")
			bigTable.WriteString(bigPath)
			bigTable.WriteByte('\n')
		}
		hugeWarn := "% BGP VRF failure " + strings.Repeat("W", 4096) + "\n"
		exec := &vrfExecutor20553{
			outputs: map[string]string{
				"show bgp vrf vrf-aaa-fail ipv4 unicast": hugeWarn,
				"show bgp vrf vrf-zzz-big ipv4 unicast":  bigTable.String(),
			},
		}
		store := newVRFStore20553(t, &config.Config{
			RoutingInstances: []*config.RoutingInstanceConfig{
				{Name: "aaa-fail", InstanceType: "vrf", BGP: &config.BGPConfig{LocalAS: 65001}},
				{Name: "zzz-big", InstanceType: "vrf", BGP: &config.BGPConfig{LocalAS: 65002}},
			},
		})
		s := &Server{store: store, frr: frr.NewForTest(t.TempDir()+"/frr.conf", exec)}

		resp, err := s.GetBGPStatus(context.Background(), &pb.GetBGPStatusRequest{Type: "routes"})
		if err != nil {
			t.Fatalf("GetBGPStatus(routes): %v", err)
		}
		if len(resp.Output) > maxGRPCBGPOutputBytes {
			t.Fatalf("len(resp.Output) = %d, exceeds hard ceiling %d", len(resp.Output), maxGRPCBGPOutputBytes)
		}
		if !strings.Contains(resp.Output, "Instance") || !strings.Contains(resp.Output, "zzz-big") {
			t.Fatalf("response missing Instance header or VRF route")
		}
		if !strings.Contains(resp.Output, "table truncated") {
			t.Fatalf("response missing truncation notice")
		}
		if !strings.Contains(resp.Output, "warning: partial BGP route display") {
			t.Fatalf("response missing bounded partial warning")
		}
	})
}
