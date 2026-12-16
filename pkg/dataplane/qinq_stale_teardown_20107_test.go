package dataplane

import (
	"net"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/networkd"
	"github.com/vishvananda/netlink"
)

// TestStaleStackedQinQTeardownSiblingAndFullUnderLeaveAlone20107 pins Seat 2
// review finding #6 for #20107/#20120:
//  1. Sibling unit deletion (unit 100 kept, unit 101 removed) deletes ONLY
//     unit 101's hashed stacked inner child while preserving the outer 802.1ad
//     carrier and surviving unit 100's inner child.
//  2. Full QinQ teardown (both units removed, even under device-map
//     leave-alone) deletes stacked inner children in Pass 1 and then deletes
//     the now-childless 802.1ad outer carrier in Pass 2 — while issuing zero
//     netlink calls on unrelated unmapped host NICs.
//  3. Long-parent hashed outer carrier ("q<4hex>.4094") + hashed inner child
//     ("q<4hex>.4094.4094") both tear down cleanly once unconfigured.
func TestStaleStackedQinQTeardownSiblingAndFullUnderLeaveAlone20107(t *testing.T) {
	macPhys := net.HardwareAddr{0x02, 0x20, 0x10, 0x07, 0x00, 0x01}
	macLong := net.HardwareAddr{0x02, 0x20, 0x10, 0x07, 0x00, 0x02}
	macUnmapped := net.HardwareAddr{0x02, 0x20, 0x10, 0x07, 0x00, 0x99}

	outerName := config.QinQOuterCarrierName("ge-0-0-0", 100)
	inner200 := config.QinQSubInterfaceName("ge-0-0-0", 100, 200)
	inner201 := config.QinQSubInterfaceName("ge-0-0-0", 100, 201)

	longParent := "enp129s0f0np0"
	longOuter := config.QinQOuterCarrierName(longParent, 4094)
	longInner := config.QinQSubInterfaceName(longParent, 4094, 4094)

	physLink := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Index: 10, Name: "ge-0-0-0", NetNsID: netnsIDLocal, HardwareAddr: macPhys}}
	outerLink := &netlink.Vlan{
		LinkAttrs:    netlink.LinkAttrs{Index: 20, Name: outerName, ParentIndex: 10, NetNsID: netnsIDLocal, HardwareAddr: macPhys},
		VlanId:       100,
		VlanProtocol: netlink.VLAN_PROTOCOL_8021AD,
	}
	inner200Link := &netlink.Vlan{
		LinkAttrs:    netlink.LinkAttrs{Index: 21, Name: inner200, ParentIndex: 20, NetNsID: netnsIDLocal, HardwareAddr: macPhys},
		VlanId:       200,
		VlanProtocol: netlink.VLAN_PROTOCOL_8021Q,
	}
	inner201Link := &netlink.Vlan{
		LinkAttrs:    netlink.LinkAttrs{Index: 22, Name: inner201, ParentIndex: 20, NetNsID: netnsIDLocal, HardwareAddr: macPhys},
		VlanId:       201,
		VlanProtocol: netlink.VLAN_PROTOCOL_8021Q,
	}
	longPhysLink := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Index: 30, Name: longParent, NetNsID: netnsIDLocal, HardwareAddr: macLong}}
	longOuterLink := &netlink.Vlan{
		LinkAttrs:    netlink.LinkAttrs{Index: 31, Name: longOuter, ParentIndex: 30, NetNsID: netnsIDLocal, HardwareAddr: macLong},
		VlanId:       4094,
		VlanProtocol: netlink.VLAN_PROTOCOL_8021AD,
	}
	longInnerLink := &netlink.Vlan{
		LinkAttrs:    netlink.LinkAttrs{Index: 32, Name: longInner, ParentIndex: 31, NetNsID: netnsIDLocal, HardwareAddr: macLong},
		VlanId:       4094,
		VlanProtocol: netlink.VLAN_PROTOCOL_8021Q,
	}
	unmappedNIC := net.Interface{Index: 99, Name: "enp9s0", HardwareAddr: macUnmapped}

	oldLister, oldDelete, oldProt := interfaceLister, linkDelete, protectedInterfaceResolver
	t.Cleanup(func() {
		interfaceLister, linkDelete, protectedInterfaceResolver = oldLister, oldDelete, oldProt
	})
	SetProtectedInterfaceResolver(func() map[string]bool { return nil })

	makeIfaces := func(links ...netlink.Link) []net.Interface {
		out := make([]net.Interface, 0, len(links)+1)
		for _, l := range links {
			out = append(out, net.Interface{
				Index:        l.Attrs().Index,
				Name:         l.Attrs().Name,
				HardwareAddr: l.Attrs().HardwareAddr,
			})
		}
		out = append(out, unmappedNIC)
		return out
	}

	// Case 1: Sibling unit deletion (unit 100 kept, unit 101 deleted).
	t.Run("sibling_unit_deletion", func(t *testing.T) {
		links := []netlink.Link{physLink, outerLink, inner200Link, inner201Link}
		interfaceLister = func() ([]net.Interface, error) { return makeIfaces(links...), nil }
		var deletedOrder []string
		linkDelete = func(l netlink.Link) error {
			deletedOrder = append(deletedOrder, l.Attrs().Name)
			return nil
		}

		res := &CompileResult{
			linkCache: map[string]netlink.Link{
				"ge-0-0-0": physLink,
				outerName:  outerLink,
				inner200:   inner200Link,
				inner201:   inner201Link,
			},
			linkIdxMap: map[int]netlink.Link{
				10: physLink,
				20: outerLink,
				21: inner200Link,
				22: inner201Link,
			},
			ifCache:              map[string]*net.Interface{},
			hostMutations:        map[string]bool{},
			ensuredVLANIfindexes: map[int]bool{20: true, 21: true},
		}
		cfg := &config.Config{
			Interfaces: config.InterfacesConfig{
				Interfaces: map[string]*config.InterfaceConfig{
					"ge-0/0/0": {
						Name:                "ge-0/0/0",
						FlexibleVlanTagging: true,
						Units: map[int]*config.InterfaceUnit{
							100: {Number: 100, VlanID: 100, InnerVlanID: 200},
						},
					},
				},
			},
		}
		seen := map[string]bool{"ge-0-0-0": true, outerName: true, inner200: true}
		stripUnmanagedInterfaces(cfg, res, seen, networkd.ExternalMatchSet{})

		if len(deletedOrder) != 1 || deletedOrder[0] != inner201 {
			t.Fatalf("sibling deletion deleted = %v, want [%s]", deletedOrder, inner201)
		}
	})

	// Case 2: Full QinQ teardown (both units + long-parent QinQ removed) under leave-alone.
	t.Run("full_teardown_leave_alone", func(t *testing.T) {
		links := []netlink.Link{physLink, outerLink, inner200Link, inner201Link, longPhysLink, longOuterLink, longInnerLink}
		interfaceLister = func() ([]net.Interface, error) { return makeIfaces(links...), nil }
		var deletedOrder []string
		linkDelete = func(l netlink.Link) error {
			deletedOrder = append(deletedOrder, l.Attrs().Name)
			return nil
		}

		res := &CompileResult{
			linkCache: map[string]netlink.Link{
				"ge-0-0-0": physLink,
				outerName:  outerLink,
				inner200:   inner200Link,
				inner201:   inner201Link,
				longParent: longPhysLink,
				longOuter:  longOuterLink,
				longInner:  longInnerLink,
			},
			linkIdxMap: map[int]netlink.Link{
				10: physLink,
				20: outerLink,
				21: inner200Link,
				22: inner201Link,
				30: longPhysLink,
				31: longOuterLink,
				32: longInnerLink,
			},
			ifCache:       map[string]*net.Interface{},
			hostMutations: map[string]bool{},
		}
		cfg := &config.Config{
			Chassis: config.ChassisConfig{
				DeviceMap: &config.DeviceMapConfig{
					UnmappedPolicy: config.DeviceMapPolicyLeaveAlone,
					Entries: []config.DeviceMapEntry{
						{LogicalName: "ge-0/0/0"},
						{LogicalName: longParent},
					},
				},
			},
		}
		seen := map[string]bool{"ge-0-0-0": true, longParent: true}
		stripUnmanagedInterfaces(cfg, res, seen, networkd.ExternalMatchSet{})

		wantSet := map[string]bool{
			inner200:  true,
			inner201:  true,
			outerName: true,
			longInner: true,
			longOuter: true,
		}
		if len(deletedOrder) != len(wantSet) {
			t.Fatalf("full teardown deleted = %v, want 5 links (%v)", deletedOrder, wantSet)
		}
		idxOf := make(map[string]int, len(deletedOrder))
		for i, name := range deletedOrder {
			if !wantSet[name] {
				t.Fatalf("unexpected deleted link %q in %v", name, deletedOrder)
			}
			idxOf[name] = i
		}
		// Inner children MUST be deleted before their outer carrier.
		if idxOf[inner200] > idxOf[outerName] || idxOf[inner201] > idxOf[outerName] {
			t.Fatalf("outer %q deleted before its inner children: %v", outerName, deletedOrder)
		}
		if idxOf[longInner] > idxOf[longOuter] {
			t.Fatalf("long outer %q deleted before its inner child: %v", longOuter, deletedOrder)
		}
		// Unmapped NIC enp9s0 must never appear in ManagedInterfaces.
		for _, m := range res.ManagedInterfaces {
			if m.Name == "enp9s0" {
				t.Fatalf("unmapped host NIC enp9s0 was touched under leave-alone: %+v", m)
			}
		}
	})
}
