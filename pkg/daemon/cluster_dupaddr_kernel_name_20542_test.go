package daemon

import (
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

// TestResolveClusterKernelIfNameMatchesTaggedAndAliased20542 pins #20542:
// the daemon's cluster kernel-ifname resolver (shared by heartbeat bind
// selection and Manager.SetHeartbeatControlKernelNameFunc) must resolve
// VLAN-tagged control units to <base>.<vlan>, untagged unit 0 to <base>,
// RETH/alias mappings, and declared dotted interface names via
// cfg.ResolveKernelIfName.
func TestResolveClusterKernelIfNameMatchesTaggedAndAliased20542(t *testing.T) {
	cfg := &config.Config{
		Interfaces: config.InterfacesConfig{
			Interfaces: map[string]*config.InterfaceConfig{
				"ge-0/0/0": {
					Name:        "ge-0/0/0",
					VlanTagging: true,
					Units: map[int]*config.InterfaceUnit{
						0:   {Number: 0},
						100: {Number: 100, VlanID: 200},
					},
				},
				"em0": {
					Name: "em0",
					Units: map[int]*config.InterfaceUnit{
						0: {Number: 0},
					},
				},
				"reth0": {
					Name:            "reth0",
					RedundancyGroup: 1,
					VlanTagging:     true,
					Units: map[int]*config.InterfaceUnit{
						10: {Number: 10, VlanID: 110},
					},
				},
				"ge-0/0/2": {
					Name:            "ge-0/0/2",
					RedundantParent: "reth0",
				},
				// Declared dotted interface name (e.g. aliased device with literal ".0").
				"enp1s0.0": {
					Name: "enp1s0.0",
				},
			},
		},
	}

	if got := resolveClusterKernelIfName(cfg, "ge-0/0/0.100"); got != "ge-0-0-0.200" {
		t.Fatalf("resolveClusterKernelIfName(tagged unit 100 vlan 200) = %q, want ge-0-0-0.200", got)
	}
	if got := resolveClusterKernelIfName(cfg, "ge-0/0/0.0"); got != "ge-0-0-0" {
		t.Fatalf("resolveClusterKernelIfName(untagged unit 0) = %q, want ge-0-0-0", got)
	}
	if got := resolveClusterKernelIfName(cfg, "em0.0"); got != "em0" {
		t.Fatalf("resolveClusterKernelIfName(em0.0) = %q, want em0", got)
	}
	if got := resolveClusterKernelIfName(cfg, "reth0.10"); got != "ge-0-0-2.110" {
		t.Fatalf("resolveClusterKernelIfName(reth0.10) = %q, want ge-0-0-2.110", got)
	}
	if got := resolveClusterKernelIfName(cfg, "enp1s0.0"); got != "enp1s0.0" {
		t.Fatalf("resolveClusterKernelIfName(declared dotted enp1s0.0) = %q, want enp1s0.0", got)
	}
	if got := resolveClusterKernelIfName(nil, "ge-0/0/0.100"); got != "ge-0-0-0.100" {
		t.Fatalf("resolveClusterKernelIfName(nil cfg, tagged) = %q, want ge-0-0-0.100", got)
	}
}
