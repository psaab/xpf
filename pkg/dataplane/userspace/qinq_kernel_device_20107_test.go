package userspace

import (
	"fmt"
	"net"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/vishvananda/netlink"
)

// TestQinQUnitBindsRealStackedKernelDeviceAndNeighbors20107 pins #20107 in the
// userspace snapshot and neighbor pipeline:
//   - When the stacked QinQ inner kernel device exists, the QinQ unit binds its
//     real kernel ifindex (LogicalOnly=false) while keeping ParentIfindex set
//     to the physical AF_XDP parent.
//   - Kernel-learned ARP on that stacked inner device is observed and exported
//     with the matching ifindex.
//   - ResolveKernelIfName and snapshotLinuxName agree on the stacked name.
func TestQinQUnitBindsRealStackedKernelDeviceAndNeighbors20107(t *testing.T) {
	origLinkByName := neighborLinkByNameFn
	origNeighList := neighborListFn
	t.Cleanup(func() {
		neighborLinkByNameFn = origLinkByName
		neighborListFn = origNeighList
	})

	inner100 := config.QinQSubInterfaceName("ge-0-0-0", 100, 200)
	inner101 := config.QinQSubInterfaceName("ge-0-0-0", 100, 201)
	defer stubLinkSnapshot5619(t, map[string]int{
		"ge-0-0-0": 11,
		inner100:   41,
		inner101:   42,
	})()

	linkByName := map[string]netlink.Link{
		"ge-0-0-0": &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Index: 11, Name: "ge-0-0-0", MTU: 1500}},
		inner100:   &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Index: 41, Name: inner100, MTU: 1500}},
		inner101:   &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Index: 42, Name: inner101, MTU: 1500}},
	}
	neighborLinkByNameFn = func(name string) (netlink.Link, error) {
		if l, ok := linkByName[name]; ok {
			return l, nil
		}
		return nil, fmt.Errorf("not found: %s", name)
	}
	neighborListFn = func(linkIndex, family int) ([]netlink.Neigh, error) {
		if linkIndex == 41 && family == netlink.FAMILY_V4 {
			mac, _ := net.ParseMAC("02:aa:bb:cc:dd:01")
			return []netlink.Neigh{{
				LinkIndex:    41,
				IP:           net.ParseIP("10.100.200.5"),
				HardwareAddr: mac,
				State:        netlink.NUD_REACHABLE,
			}}, nil
		}
		return nil, nil
	}

	src := `
interfaces {
    ge-0/0/0 {
        flexible-vlan-tagging;
        unit 100 {
            vlan-tags outer 0x88a8.100 inner 0x8100.200;
            family inet {
                address 10.100.200.1/24;
            }
        }
        unit 101 {
            vlan-tags outer 0x88a8.100 inner 0x8100.201;
            family inet {
                address 10.100.201.1/24;
            }
        }
    }
}
`
	tree, errs := config.NewParser(src).Parse()
	if len(errs) > 0 {
		t.Fatalf("Parse: %v", errs)
	}
	cfg, err := config.CompileConfig(tree)
	if err != nil {
		t.Fatalf("CompileConfig: %v", err)
	}

	// Drift-guard check: ResolveKernelIfName and snapshotLinuxName must agree.
	ifaceCfg := cfg.Interfaces.Interfaces["ge-0/0/0"]
	for _, tc := range []struct {
		ref      string
		unitNum  int
		wantName string
	}{
		{"ge-0/0/0.100", 100, inner100},
		{"ge-0/0/0.101", 101, inner101},
	} {
		if got := cfg.ResolveKernelIfName(tc.ref); got != tc.wantName {
			t.Fatalf("ResolveKernelIfName(%q) = %q, want %q", tc.ref, got, tc.wantName)
		}
		if got := snapshotLinuxName(cfg, "ge-0/0/0", ifaceCfg, ifaceCfg.Units[tc.unitNum]); got != tc.wantName {
			t.Fatalf("snapshotLinuxName(%q) = %q, want %q", tc.ref, got, tc.wantName)
		}
	}

	ifaces := buildInterfaceSnapshots(cfg)
	var row100, row101 *InterfaceSnapshot
	for i := range ifaces {
		switch ifaces[i].Name {
		case "ge-0/0/0.100":
			row100 = &ifaces[i]
		case "ge-0/0/0.101":
			row101 = &ifaces[i]
		}
	}
	if row100 == nil || row100.Ifindex != 41 || row100.ParentIfindex != 11 || row100.LogicalOnly || row100.LinuxName != inner100 {
		t.Fatalf("ge-0/0/0.100 snapshot = %+v, want ifindex=41 parent=11 logicalOnly=false linuxName=%q", row100, inner100)
	}
	if row101 == nil || row101.Ifindex != 42 || row101.ParentIfindex != 11 || row101.LogicalOnly || row101.LinuxName != inner101 {
		t.Fatalf("ge-0/0/0.101 snapshot = %+v, want ifindex=42 parent=11 logicalOnly=false linuxName=%q", row101, inner101)
	}

	neighs := buildNeighborSnapshotsWithInterfaces(cfg, ifaces)
	found := false
	for _, n := range neighs {
		if n.IP == "10.100.200.5" && n.Ifindex == 41 && n.Interface == inner100 && n.MAC == "02:aa:bb:cc:dd:01" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected kernel-learned ARP on stacked QinQ inner device %q (ifindex 41), got %+v", inner100, neighs)
	}

	// NAPI bootstrap probe enumeration must also target the stacked QinQ inner names.
	probeIfs := userspaceBootstrapProbeInterfaces(cfg)
	probeSet := make(map[string]bool, len(probeIfs))
	for _, p := range probeIfs {
		probeSet[p] = true
	}
	if !probeSet[inner100] || !probeSet[inner101] {
		t.Fatalf("userspaceBootstrapProbeInterfaces missing stacked QinQ inner names (%q, %q): got %v", inner100, inner101, probeIfs)
	}
}
