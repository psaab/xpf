package daemon

import (
	"net"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

// TestResolveClusterInterfaceAddrMatchesFreshBindOnIPv6NewestFirst20206 pins
// that runtime resolveClusterInterfaceAddr agrees with freshBindSelection18606
// even when Linux RTM_GETADDR enumerates same-scope IPv6 globals newest-first
// after an admitted append (so an xpfd restart never moves the control bind).
func TestResolveClusterInterfaceAddrMatchesFreshBindOnIPv6NewestFirst20206(t *testing.T) {
	orig := interfaceAddrsByName
	t.Cleanup(func() { interfaceAddrsByName = orig })

	cfg := &config.Config{
		Chassis: config.ChassisConfig{
			Cluster: &config.ClusterConfig{
				ClusterID:        1,
				ControlInterface: "ge-0/0/1.0",
				PeerAddress:      "2001:db8:14::2",
			},
		},
		Interfaces: config.InterfacesConfig{
			Interfaces: map[string]*config.InterfaceConfig{
				"ge-0/0/1": {
					Name: "ge-0/0/1",
					Units: map[int]*config.InterfaceUnit{
						0: {
							Number:    0,
							Addresses: []string{"2001:db8:14::1/64", "2001:db8:14::9/64"},
						},
					},
				},
			},
		},
	}

	// Simulate Linux newest-first RTM_GETADDR order after appending ::9:
	// kernel returns ::9 BEFORE ::1.
	interfaceAddrsByName = func(name string) ([]net.Addr, error) {
		if name != "ge-0-0-1" {
			t.Fatalf("unexpected kernel lookup %q, want ge-0-0-1", name)
		}
		return []net.Addr{
			mustIPNet(t, "fe80::1/64"),
			mustIPNet(t, "2001:db8:14::9/64"),
			mustIPNet(t, "2001:db8:14::1/64"),
		}, nil
	}

	modelPick := freshBindSelection18606(controlLinkState18606(cfg, "ge-0/0/1.0"), "2001:db8:14::2")
	if modelPick != "2001:db8:14::1" {
		t.Fatalf("freshBindSelection18606 = %q, want 2001:db8:14::1", modelPick)
	}
	runtimePick := resolveClusterInterfaceAddr(cfg, "ge-0/0/1.0", "2001:db8:14::2", "")
	if runtimePick != modelPick {
		t.Fatalf("resolveClusterInterfaceAddr = %q, want model pick %q despite newest-first kernel order",
			runtimePick, modelPick)
	}

	// Verify preferred IPv6 selector also matches between preflight and runtime
	// regardless of kernel enumeration order.
	cfg.Interfaces.Interfaces["ge-0/0/1"].Units[0].PreferredAddressV6 = "2001:db8:14::9/64"
	interfaceAddrsByName = func(name string) ([]net.Addr, error) {
		return []net.Addr{
			mustIPNet(t, "2001:db8:14::1/64"),
			mustIPNet(t, "2001:db8:14::9/64"),
		}, nil
	}
	modelPreferred := freshBindSelection18606(controlLinkState18606(cfg, "ge-0/0/1.0"), "2001:db8:14::2")
	runtimePreferred := resolveClusterInterfaceAddr(cfg, "ge-0/0/1.0", "2001:db8:14::2", "")
	if modelPreferred != "2001:db8:14::9" || runtimePreferred != modelPreferred {
		t.Fatalf("preferred selection mismatch: model=%q runtime=%q, want both 2001:db8:14::9",
			modelPreferred, runtimePreferred)
	}
}
