package dataplane

import (
	"net"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/networkd"
)

// TestNetworkdExplicitManagementRequiredForOnline19356 pins the dataplane
// compiler's wiring of System.ManagementInterface into
// networkd.InterfaceConfig.RequiredForOnline (#19356):
//   - an explicit system management-interface (whole link or specific VLAN
//     child) marks only the matching active link RequiredForOnline=true;
//   - sibling VLAN children, data links, and HA control/fabric links stay
//     RequiredForOnline=false (so networkd emits RequiredForOnline=no).
func TestNetworkdExplicitManagementRequiredForOnline19356(t *testing.T) {
	cfg := &config.Config{}
	cfg.System.ManagementInterface = "mgmt0.100"
	cfg.Interfaces.Interfaces = map[string]*config.InterfaceConfig{
		"mgmt0": {
			Name:        "mgmt0",
			VlanTagging: true,
			Units: map[int]*config.InterfaceUnit{
				100: {Number: 100, VlanID: 100, Addresses: []string{"192.0.2.10/24"}},
				200: {Number: 200, VlanID: 200, Addresses: []string{"192.0.2.20/24"}},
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
		"mgmt0":    {Index: 1, Name: "mgmt0", HardwareAddr: net.HardwareAddr{0x02, 0, 0, 0, 0, 1}},
		"ge-0-0-0": {Index: 2, Name: "ge-0-0-0", HardwareAddr: net.HardwareAddr{0x02, 0, 0, 0, 0, 2}},
		"em0":      {Index: 3, Name: "em0", HardwareAddr: net.HardwareAddr{0x02, 0, 0, 0, 0, 3}},
	}}
	buildInterfaceNetworkdModels(cfg, result, map[string]bool{})

	models := make(map[string]networkd.InterfaceConfig, len(result.ManagedInterfaces))
	for _, m := range result.ManagedInterfaces {
		models[m.Name] = m
	}

	if !models["mgmt0.100"].RequiredForOnline {
		t.Errorf("mgmt0.100 RequiredForOnline = false, want true")
	}
	for _, name := range []string{"mgmt0", "mgmt0.200", "ge-0-0-0", "em0"} {
		if models[name].RequiredForOnline {
			t.Errorf("%s RequiredForOnline = true, want false", name)
		}
	}
}
