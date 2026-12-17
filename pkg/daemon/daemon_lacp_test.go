package daemon

import (
	"fmt"
	"net"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/vishvananda/netlink"
)

func TestBuildPktIOBondsForConfig_20932(t *testing.T) {
	cfg := &config.Config{
		Interfaces: config.InterfacesConfig{
			Interfaces: map[string]*config.InterfaceConfig{
				"ae0": {
					Name: "ae0",
					AggregatedEtherOpts: &config.AggregatedEtherOptions{
						LACPActive:         true,
						LACPPeriodic:       "fast",
						LACPSystemPriority: 4096,
						MinimumLinks:       2,
					},
					Units: map[int]*config.InterfaceUnit{
						100: {Number: 100, VlanID: 100},
					},
				},
				"ae1": {
					Name:    "ae1",
					Disable: true,
					AggregatedEtherOpts: &config.AggregatedEtherOptions{
						LACPActive: true,
					},
				},
				"ge-0/0/1": {Name: "ge-0/0/1", LAGParent: "ae0"},
				"ge-0/0/2": {Name: "ge-0/0/2", LAGParent: "ae0"},
				"ge-0/0/3": {Name: "ge-0/0/3", LAGParent: "ae1"},
			},
		},
	}

	links := map[string]netlink.Link{
		"ae0": &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{
			Name:         "ae0",
			Index:        100,
			HardwareAddr: net.HardwareAddr{0x02, 0xaa, 0x00, 0x00, 0x00, 0x01},
		}},
		"ae0.100": &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{
			Name:  "ae0.100",
			Index: 110,
		}},
		"ge-0-0-3": &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{
			Name:      "ge-0-0-3",
			Index:     12,
			OperState: netlink.OperUp,
		}},
		"ge-0-0-1": &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{
			Name:         "ge-0-0-1",
			Index:        10,
			HardwareAddr: net.HardwareAddr{0x02, 0xaa, 0x00, 0x00, 0x01, 0x01},
			OperState:    netlink.OperUp,
		}},
		"ge-0-0-2": &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{
			Name:         "ge-0-0-2",
			Index:        11,
			HardwareAddr: net.HardwareAddr{0x02, 0xaa, 0x00, 0x00, 0x01, 0x02},
			OperState:    netlink.OperDown,
		}},
	}
	lookup := func(name string) (netlink.Link, error) {
		if l, ok := links[name]; ok {
			return l, nil
		}
		return nil, fmt.Errorf("not found: %s", name)
	}

	bonds := buildPktIOBondsForConfig(cfg, lookup)
	if len(bonds) != 1 {
		t.Fatalf("len(bonds) = %d, want 1", len(bonds))
	}
	b := bonds[0]
	if b.BondIfID != 100 || b.Name != "ae0" || b.MAC != "02:aa:00:00:00:01" {
		t.Fatalf("bond header = %+v", b)
	}
	if b.LACPMode != "active" || b.LACPRate != "fast" || b.LACPSystemPriority != 4096 || b.MinLinks != 2 {
		t.Fatalf("bond LACP opts = %+v", b)
	}
	if len(b.Members) != 2 || b.Members[0] != 10 || b.Members[1] != 11 {
		t.Fatalf("bond members = %v, want [10 11]", b.Members)
	}
	if b.ActiveMembers == nil || len(*b.ActiveMembers) != 1 || (*b.ActiveMembers)[0] != 10 {
		t.Fatalf("bond active members = %v, want [10]", b.ActiveMembers)
	}
	if len(b.MemberNames) != 2 || b.MemberNames[0] != "ge-0/0/1" || b.MemberNames[1] != "ge-0/0/2" {
		t.Fatalf("member names = %v", b.MemberNames)
	}
	if len(b.Subinterfaces) != 1 || b.Subinterfaces[0].SubIfID != 110 || b.Subinterfaces[0].VlanID != 100 {
		t.Fatalf("subinterfaces = %+v, want [{SubIfID:110 VlanID:100}]", b.Subinterfaces)
	}
}
