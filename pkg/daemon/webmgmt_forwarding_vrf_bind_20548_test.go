package daemon

import (
	"testing"

	"github.com/psaab/xpf/pkg/api"
	"github.com/psaab/xpf/pkg/config"
)

// TestWebMgmtBindDeviceExcludesForwardingReservedAndConflicting20548 verifies
// that webMgmtBindDevice shares the canonical non-forwarding, non-reserved,
// conflict-aware VRF resolution policy with dhcpRelayVRFDeviceResolver:
// forwarding-instance members, reserved instances, and quarantined conflicting
// members stay unscoped ("") because no VRF device is created or enslaved for
// them, while virtual-router members keep vrf-<instance> and management wins.
func TestWebMgmtBindDeviceExcludesForwardingReservedAndConflicting20548(t *testing.T) {
	cfg := fxp0WebMgmtCfg16709(t)
	cfg.Interfaces.Interfaces["ge-0/0/1"] = &config.InterfaceConfig{
		Name:  "ge-0/0/1",
		Units: map[int]*config.InterfaceUnit{0: {Number: 0}},
	}
	cfg.Interfaces.Interfaces["ge-0/0/2"] = &config.InterfaceConfig{
		Name:  "ge-0/0/2",
		Units: map[int]*config.InterfaceUnit{0: {Number: 0}},
	}
	cfg.Interfaces.Interfaces["ge-0/0/3"] = &config.InterfaceConfig{
		Name:  "ge-0/0/3",
		Units: map[int]*config.InterfaceUnit{0: {Number: 0}},
	}
	cfg.RoutingInstances = []*config.RoutingInstanceConfig{
		{
			Name:         "isp-fbf",
			InstanceType: "forwarding",
			Interfaces:   []string{"ge-0/0/0.0"},
		},
		{
			Name:         "tenant-vr",
			InstanceType: "virtual-router",
			Interfaces:   []string{"ge-0/0/1.0", "ge-0/0/2.0", "fxp0.0"},
		},
		{
			Name:         "tenant-other",
			InstanceType: "virtual-router",
			Interfaces:   []string{"ge-0/0/2.0"},
		},
		{
			Name:         "mgmt",
			InstanceType: "virtual-router",
			Interfaces:   []string{"ge-0/0/3.0"},
		},
	}

	dhcpResolve := dhcpRelayVRFDeviceResolver(cfg)
	cases := []struct {
		name   string
		ifname string
		want   string
	}{
		{name: "forwarding instance member is unscoped", ifname: "ge-0/0/0.0", want: ""},
		{name: "virtual-router member binds to vrf-<instance>", ifname: "ge-0/0/1.0", want: "vrf-tenant-vr"},
		{name: "conflicting multi-RI member is quarantined unscoped", ifname: "ge-0/0/2.0", want: ""},
		{name: "reserved instance member is unscoped", ifname: "ge-0/0/3.0", want: ""},
		{name: "management class wins over tenant RI", ifname: "fxp0.0", want: config.ManagementVRFDeviceName},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gotWeb := webMgmtBindDevice(cfg, tc.ifname)
			gotDHCP := dhcpResolve(tc.ifname)
			if gotWeb != tc.want {
				t.Fatalf("webMgmtBindDevice(%q) = %q, want %q", tc.ifname, gotWeb, tc.want)
			}
			if gotWeb != gotDHCP {
				t.Fatalf("resolver drift on %q: webMgmtBindDevice=%q != dhcpRelayVRFDeviceResolver=%q", tc.ifname, gotWeb, gotDHCP)
			}
		})
	}
}

// TestResolveAPIBindsLeavesForwardingInstanceMemberUnscoped20548 verifies
// end-to-end through resolveAPIBinds that a tolerant-loaded forwarding-instance
// member yields BindDevices without a nonexistent vrf-<instance> entry.
func TestResolveAPIBindsLeavesForwardingInstanceMemberUnscoped20548(t *testing.T) {
	stubIfaceAddrs16709(t)
	cfg := fxp0WebMgmtCfg16709(t)
	cfg.System.Services.WebManagement.HTTPInterface = "ge-0/0/0.0"
	cfg.System.Services.WebManagement.HTTPSInterface = "ge-0/0/0.0"
	cfg.RoutingInstances = []*config.RoutingInstanceConfig{
		{
			Name:         "isp-fbf",
			InstanceType: "forwarding",
			Interfaces:   []string{"ge-0/0/0.0"},
		},
	}

	d := &Daemon{}
	apiCfg := api.Config{Addr: "127.0.0.1:8080"}
	d.resolveAPIBinds(&apiCfg, cfg)

	if len(apiCfg.HTTPSAddrs) != 1 || apiCfg.HTTPSAddrs[0] != "10.0.1.10:443" {
		t.Fatalf("HTTPSAddrs = %v, want [10.0.1.10:443]", apiCfg.HTTPSAddrs)
	}
	if len(apiCfg.BindDevices) != 0 {
		t.Fatalf("BindDevices = %v, want empty (unscoped) for forwarding-instance member", apiCfg.BindDevices)
	}
}
