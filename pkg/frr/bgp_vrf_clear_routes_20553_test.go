package frr

import (
	"context"
	"strings"
	"testing"
)

type recordingVtyshExec20553 struct {
	fakeExecutor
	cmds []string
}

func (r *recordingVtyshExec20553) Vtysh(ctx context.Context, cmd string) (string, error) {
	r.cmds = append(r.cmds, cmd)
	return r.fakeExecutor.Vtysh(ctx, cmd)
}

// TestClearBGPSoftPerVRFAndWarningDetection20553 verifies #20553:
// ClearBGPSoft issues per-VRF soft clears for configured routing instances,
// skips default on VRF-only configs, and fails when vtysh prints a '%' warning
// even with exit 0.
func TestClearBGPSoftPerVRFAndWarningDetection20553(t *testing.T) {
	t.Run("vrf_only_clears_vrf_not_default", func(t *testing.T) {
		exec := &recordingVtyshExec20553{
			fakeExecutor: fakeExecutor{vtyshResp: map[string]string{
				"clear bgp vrf vrf-tenant * soft": "",
			}},
		}
		m := &Manager{exec: exec}
		res, err := m.ClearBGPSoft(context.Background(), false, []string{"tenant"})
		if err != nil {
			t.Fatalf("ClearBGPSoft(vrf-only): %v", err)
		}
		if len(exec.cmds) != 1 || exec.cmds[0] != "clear bgp vrf vrf-tenant * soft" {
			t.Fatalf("commands = %v, want [clear bgp vrf vrf-tenant * soft]", exec.cmds)
		}
		if len(res.Cleared) != 1 || res.Cleared[0] != "tenant" {
			t.Fatalf("Cleared = %v, want [tenant]", res.Cleared)
		}
	})

	t.Run("vtysh_warning_output_fails_clear", func(t *testing.T) {
		exec := &recordingVtyshExec20553{
			fakeExecutor: fakeExecutor{vtyshResp: map[string]string{
				"clear bgp * soft": "% BGP instance not found\n",
			}},
		}
		m := &Manager{exec: exec}
		res, err := m.ClearBGPSoft(context.Background(), true, nil)
		if err == nil {
			t.Fatalf("expected error on vtysh %% warning, got nil (res=%+v)", res)
		}
		if !strings.Contains(err.Error(), "BGP instance not found") {
			t.Fatalf("error = %v, want warning text propagated", err)
		}
		if len(res.Cleared) != 0 {
			t.Fatalf("Cleared = %v, want empty on refused clear", res.Cleared)
		}
	})

	t.Run("default_and_vrf_partial_failure", func(t *testing.T) {
		exec := &recordingVtyshExec20553{
			fakeExecutor: fakeExecutor{vtyshResp: map[string]string{
				"clear bgp * soft":                "",
				"clear bgp vrf vrf-tenant * soft": "% BGP instance not found\n",
			}},
		}
		m := &Manager{exec: exec}
		res, err := m.ClearBGPSoft(context.Background(), true, []string{"tenant"})
		if err == nil {
			t.Fatal("expected error when tenant VRF clear returns warning")
		}
		if len(res.Cleared) != 1 || res.Cleared[0] != "default" {
			t.Fatalf("Cleared = %v, want [default]", res.Cleared)
		}
	})
}

// TestGetBGPRoutesVRFAndOSPFInstance20553 verifies #20553 read-side helpers:
// GetBGPRoutesVRF queries `show bgp vrf vrf-<ri> ipv4 unicast` and stamps
// Instance, and GetOSPFNeighborsVRF stamps Instance on returned neighbors.
func TestGetBGPRoutesVRFAndOSPFInstance20553(t *testing.T) {
	const bgpOut = "   Network          Next Hop            Metric LocPrf Weight Path\n" +
		"*> 198.51.100.0/24  10.10.0.2                0    100      0 65100 i\n"
	const ospfOut = "Neighbor ID     Pri State           Address         Interface\n" +
		"2.2.2.2         1   Full/DR         10.10.0.2       reth0.10\n"

	fake := &fakeExecutor{vtyshResp: map[string]string{
		"show bgp vrf vrf-tenant ipv4 unicast": bgpOut,
		"show ip ospf vrf vrf-tenant neighbor": ospfOut,
	}}
	m := &Manager{exec: fake}

	routes, err := m.GetBGPRoutesVRF(context.Background(), "tenant")
	if err != nil {
		t.Fatalf("GetBGPRoutesVRF: %v", err)
	}
	if len(routes) != 1 || routes[0].Network != "198.51.100.0/24" || routes[0].Instance != "tenant" {
		t.Fatalf("routes = %+v, want 198.51.100.0/24 in tenant", routes)
	}

	neighbors, err := m.GetOSPFNeighborsVRF(context.Background(), "tenant")
	if err != nil {
		t.Fatalf("GetOSPFNeighborsVRF: %v", err)
	}
	if len(neighbors) != 1 || neighbors[0].NeighborID != "2.2.2.2" || neighbors[0].Instance != "tenant" {
		t.Fatalf("neighbors = %+v, want 2.2.2.2 in tenant", neighbors)
	}

	// #16664/#20553: instances literally named "vrf-mgmt" or "vrf-a" must keep
	// their exact authored name (no double-strip of "vrf-").
	prefixedFake := &fakeExecutor{vtyshResp: map[string]string{
		"show bgp vrf vrf-vrf-a ipv4 unicast":    bgpOut,
		"show ip ospf vrf vrf-vrf-mgmt neighbor": ospfOut,
	}}
	pm := &Manager{exec: prefixedFake}
	prefRoutes, err := pm.GetBGPRoutesVRF(context.Background(), "vrf-a")
	if err != nil {
		t.Fatalf("GetBGPRoutesVRF(vrf-a): %v", err)
	}
	if len(prefRoutes) != 1 || prefRoutes[0].Instance != "vrf-a" {
		t.Fatalf("vrf-a routes = %+v, want Instance=vrf-a", prefRoutes)
	}
	prefNeighbors, err := pm.GetOSPFNeighborsVRF(context.Background(), "vrf-mgmt")
	if err != nil {
		t.Fatalf("GetOSPFNeighborsVRF(vrf-mgmt): %v", err)
	}
	if len(prefNeighbors) != 1 || prefNeighbors[0].Instance != "vrf-mgmt" {
		t.Fatalf("vrf-mgmt neighbors = %+v, want Instance=vrf-mgmt", prefNeighbors)
	}

	// FRR '%' warning lines on exit 0 must return an error rather than
	// producing bogus OSPF neighbors or silent empty BGP routes.
	warnFake := &fakeExecutor{vtyshResp: map[string]string{
		"show bgp vrf vrf-missing ipv4 unicast": "% BGP instance not found\n",
		"show ip ospf vrf vrf-missing neighbor": "% OSPF instance not found\n",
	}}
	wm := &Manager{exec: warnFake}
	if r, err := wm.GetBGPRoutesVRF(context.Background(), "missing"); err == nil {
		t.Fatalf("GetBGPRoutesVRF(missing) = (%+v, nil), want warning error", r)
	}
	if n, err := wm.GetOSPFNeighborsVRF(context.Background(), "missing"); err == nil {
		t.Fatalf("GetOSPFNeighborsVRF(missing) = (%+v, nil), want warning error", n)
	}

	// ClearBGPSoft with only empty-string VRF entries falls back to default.
	emptyVRFExec := &recordingVtyshExec20553{
		fakeExecutor: fakeExecutor{vtyshResp: map[string]string{"clear bgp * soft": ""}},
	}
	em := &Manager{exec: emptyVRFExec}
	if res, err := em.ClearBGPSoft(context.Background(), false, []string{""}); err != nil {
		t.Fatalf("ClearBGPSoft(empty-only): %v", err)
	} else if len(emptyVRFExec.cmds) != 1 || emptyVRFExec.cmds[0] != "clear bgp * soft" || len(res.Cleared) != 1 || res.Cleared[0] != "default" {
		t.Fatalf("ClearBGPSoft(empty-only) cmds=%v cleared=%v, want default", emptyVRFExec.cmds, res.Cleared)
	}
}

func TestStreamBGPRoutesVRFAndWarningDetection20553(t *testing.T) {
	bgpOut := "   Network          Next Hop            Metric LocPrf Weight Path\n" +
		"*> 198.51.100.0/24  10.10.0.2                0    100      0 65100 i\n" +
		"*> 203.0.113.0/24   10.10.0.2                0    100      0 65101 i\n"
	fake := &fakeExecutor{vtyshResp: map[string]string{
		"show bgp vrf vrf-vrf-mgmt ipv4 unicast": bgpOut,
		"show bgp vrf vrf-missing ipv4 unicast":  "% BGP instance not found\n",
	}}
	m := &Manager{exec: fake}

	var got []BGPRoute
	trunc, err := m.StreamBGPRoutesVRF(context.Background(), "vrf-mgmt", 1, func(r BGPRoute) error {
		got = append(got, r)
		return nil
	})
	if err != nil {
		t.Fatalf("StreamBGPRoutesVRF(vrf-mgmt, limit=1): %v", err)
	}
	if !trunc || len(got) != 1 || got[0].Network != "198.51.100.0/24" || got[0].Instance != "vrf-mgmt" {
		t.Fatalf("got=(%v, %+v), want truncated=true with 1 route stamped vrf-mgmt", trunc, got)
	}

	got = nil
	if trunc, err := m.StreamBGPRoutesVRF(context.Background(), "missing", 10, func(r BGPRoute) error {
		got = append(got, r)
		return nil
	}); err == nil || trunc || len(got) != 0 {
		t.Fatalf("StreamBGPRoutesVRF(missing) = (trunc=%v, err=%v, got=%+v), want warning error", trunc, err, got)
	}
}
