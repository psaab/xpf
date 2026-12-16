package dataplane

import (
	"net"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/networkd"
)

// TestNetworkdProtectedLifelineRequiredForOnline20354 pins the dataplane
// compiler's reachable RequiredForOnline wiring (#19356/#20354):
//   - active non-fxp0 management links surfaced by the daemon's #1922
//     protected-interface resolver (whole link or specific VLAN child) set
//     RequiredForOnline=true;
//   - sibling VLAN children, data links, and HA control/fabric links stay
//     RequiredForOnline=false (so networkd emits RequiredForOnline=no);
//   - populating the deferred/unsettable cfg.System.ManagementInterface field
//     alone does NOT silently activate RequiredForOnline.
func TestNetworkdProtectedLifelineRequiredForOnline20354(t *testing.T) {
	oldProt := protectedInterfaceResolver
	t.Cleanup(func() { SetProtectedInterfaceResolver(oldProt) })
	SetProtectedInterfaceResolver(func() map[string]bool {
		return map[string]bool{"enp5s0.100": true, "em0": false}
	})

	cfg := &config.Config{}
	// Even if populated in memory, the deferred System.ManagementInterface field
	// must not be a hidden RequiredForOnline trigger (#20354).
	cfg.System.ManagementInterface = "mgmt0.100"
	cfg.Interfaces.Interfaces = map[string]*config.InterfaceConfig{
		"enp5s0": {
			Name:        "enp5s0",
			VlanTagging: true,
			Units: map[int]*config.InterfaceUnit{
				100: {Number: 100, VlanID: 100, Addresses: []string{"192.0.2.10/24"}},
				200: {Number: 200, VlanID: 200, Addresses: []string{"192.0.2.20/24"}},
			},
		},
		"mgmt0": {
			Name:        "mgmt0",
			VlanTagging: true,
			Units: map[int]*config.InterfaceUnit{
				100: {Number: 100, VlanID: 100, Addresses: []string{"192.0.2.30/24"}},
			},
		},
		"ge-0/0/0": {
			Name: "ge-0/0/0",
			Units: map[int]*config.InterfaceUnit{
				0: {Number: 0, Addresses: []string{"198.51.100.1/24"}},
			},
		},
		"em0": {
			Name: "em0",
			Units: map[int]*config.InterfaceUnit{
				0: {Number: 0, Addresses: []string{"10.99.0.1/24"}},
			},
		},
	}
	result := &CompileResult{ifCache: map[string]*net.Interface{
		"enp5s0":   {Index: 1, Name: "enp5s0", HardwareAddr: net.HardwareAddr{0x02, 0, 0, 0, 0, 1}},
		"mgmt0":    {Index: 2, Name: "mgmt0", HardwareAddr: net.HardwareAddr{0x02, 0, 0, 0, 0, 2}},
		"ge-0-0-0": {Index: 3, Name: "ge-0-0-0", HardwareAddr: net.HardwareAddr{0x02, 0, 0, 0, 0, 3}},
		"em0":      {Index: 4, Name: "em0", HardwareAddr: net.HardwareAddr{0x02, 0, 0, 0, 0, 4}},
	}}
	buildInterfaceNetworkdModels(cfg, result, map[string]bool{})

	models := make(map[string]networkd.InterfaceConfig, len(result.ManagedInterfaces))
	for _, m := range result.ManagedInterfaces {
		models[m.Name] = m
	}

	if !models["enp5s0.100"].RequiredForOnline {
		t.Errorf("enp5s0.100 (protected lifeline) RequiredForOnline = false, want true")
	}
	for _, name := range []string{"enp5s0", "enp5s0.200", "mgmt0", "mgmt0.100", "ge-0-0-0", "em0"} {
		if models[name].RequiredForOnline {
			t.Errorf("%s RequiredForOnline = true, want false", name)
		}
	}
}
