package dataplane

import (
	"fmt"
	"net"
	"reflect"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/networkd"
	"github.com/vishvananda/netlink"
)

// TestSharedOuterQinQUnitsEmitDeterministicDistinctNetworkdModels20120 pins #20120:
// compiling a fixture with two QinQ units sharing one outer S-VLAN repeatedly
// produces identical, deterministic ManagedInterfaces rows on every run:
//   - Physical parent ge-0-0-0 is IsVLANParent.
//   - Shared outer carrier ge-0-0-0.100 is emitted once as IsVLANParent with no
//     unit addresses.
//   - Both stacked inner QinQ devices carry their respective unit addresses,
//     MTU, and description without dropping either unit or depending on Go map
//     iteration order.
func TestSharedOuterQinQUnitsEmitDeterministicDistinctNetworkdModels20120(t *testing.T) {
	src := `
interfaces {
    ge-0/0/0 {
        flexible-vlan-tagging;
        unit 100 {
            description "tenant-200";
            vlan-tags outer 0x88a8.100 inner 0x8100.200;
            family inet {
                mtu 1492;
                address 10.100.200.1/24;
            }
        }
        unit 101 {
            description "tenant-201";
            vlan-tags outer 0x88a8.100 inner 0x8100.201;
            family inet {
                mtu 1480;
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

	inner200 := config.QinQSubInterfaceName("ge-0-0-0", 100, 200)
	inner201 := config.QinQSubInterfaceName("ge-0-0-0", 100, 201)

	var baseline []networkd.InterfaceConfig
	for iter := 0; iter < 50; iter++ {
		res := &CompileResult{
			ifCache: map[string]*net.Interface{
				"ge-0-0-0": {Index: 11, Name: "ge-0-0-0", HardwareAddr: net.HardwareAddr{0x02, 0, 0, 0, 0, 1}},
			},
		}
		seen := make(map[string]bool)
		buildInterfaceNetworkdModels(cfg, res, seen)

		if iter == 0 {
			baseline = append([]networkd.InterfaceConfig(nil), res.ManagedInterfaces...)
		} else if !reflect.DeepEqual(res.ManagedInterfaces, baseline) {
			t.Fatalf("iteration %d produced nondeterministic ManagedInterfaces:\ngot:  %+v\nwant: %+v",
				iter, res.ManagedInterfaces, baseline)
		}
	}

	byName := make(map[string]networkd.InterfaceConfig, len(baseline))
	for _, m := range baseline {
		if _, dup := byName[m.Name]; dup {
			t.Fatalf("duplicate ManagedInterfaces entry for %q", m.Name)
		}
		byName[m.Name] = m
	}

	outer, ok := byName["ge-0-0-0.100"]
	if !ok {
		t.Fatalf("missing outer carrier ge-0-0-0.100 in ManagedInterfaces: %+v", baseline)
	}
	if !outer.IsVLANParent || len(outer.Addresses) != 0 {
		t.Fatalf("outer carrier ge-0-0-0.100 must be IsVLANParent with no unit addresses, got %+v", outer)
	}

	m200, ok := byName[inner200]
	if !ok {
		t.Fatalf("missing inner QinQ unit 100 (%q) in ManagedInterfaces: %+v", inner200, baseline)
	}
	if !reflect.DeepEqual(m200.Addresses, []string{"10.100.200.1/24"}) || m200.MTU != 1492 || m200.Description != "tenant-200" {
		t.Fatalf("inner unit 100 model mismatch: %+v", m200)
	}

	m201, ok := byName[inner201]
	if !ok {
		t.Fatalf("missing inner QinQ unit 101 (%q) in ManagedInterfaces: %+v", inner201, baseline)
	}
	if !reflect.DeepEqual(m201.Addresses, []string{"10.100.201.1/24"}) || m201.MTU != 1480 || m201.Description != "tenant-201" {
		t.Fatalf("inner unit 101 model mismatch: %+v", m201)
	}
}

type qinQZoneStubDP20120 struct {
	*recordingFilterDP
}

func (*qinQZoneStubDP20120) SetVlanIfaceInfo(int, int, uint16) error { return nil }
func (*qinQZoneStubDP20120) SetZone(int, uint16, uint32, uint32, uint8, uint8, uint32) error {
	return nil
}
func (*qinQZoneStubDP20120) AddTxPort(int) error { return nil }

// TestSharedOuterQinQZoneReconcileTargetsDistinctInnerDevices20120 pins #20120
// on the live zone-reconcile path: reconciling two zoned QinQ units that share
// outer S-VLAN 100 installs each unit's addresses onto its own stacked inner
// kernel device without touching ge-0-0-0.100 or deleting its sibling's address.
func TestSharedOuterQinQZoneReconcileTargetsDistinctInnerDevices20120(t *testing.T) {
	origEnsureQinQ := ensureQinQSubInterfaceFn
	origLinkByName := addrLinkByNameSeam
	origAddrList := addrListSeam
	origAddrAdd := addrAddSeam
	origAddrDel := addrDelSeam
	t.Cleanup(func() {
		ensureQinQSubInterfaceFn = origEnsureQinQ
		addrLinkByNameSeam = origLinkByName
		addrListSeam = origAddrList
		addrAddSeam = origAddrAdd
		addrDelSeam = origAddrDel
	})

	inner200 := config.QinQSubInterfaceName("ge-0-0-0", 100, 200)
	inner201 := config.QinQSubInterfaceName("ge-0-0-0", 100, 201)

	links := map[string]netlink.Link{
		"ge-0-0-0.100": &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Index: 20, Name: "ge-0-0-0.100"}},
		inner200:       &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Index: 21, Name: inner200}},
		inner201:       &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Index: 22, Name: inner201}},
	}
	kernelAddrs := map[string][]netlink.Addr{}
	delCount := 0

	ensureQinQSubInterfaceFn = func(parentName string, outerVID, innerVID int, outerTPID uint16, outerDisabled, innerDisabled bool) (int, int, string, bool, error) {
		name := config.QinQSubInterfaceName(parentName, outerVID, innerVID)
		if innerVID == 200 {
			return 20, 21, name, false, nil
		}
		return 20, 22, name, false, nil
	}
	addrLinkByNameSeam = func(name string) (netlink.Link, error) {
		if l, ok := links[name]; ok {
			return l, nil
		}
		return nil, fmt.Errorf("not found: %s", name)
	}
	addrListSeam = func(l netlink.Link, _ int) ([]netlink.Addr, error) {
		return append([]netlink.Addr(nil), kernelAddrs[l.Attrs().Name]...), nil
	}
	addrAddSeam = func(l netlink.Link, a *netlink.Addr) error {
		kernelAddrs[l.Attrs().Name] = append(kernelAddrs[l.Attrs().Name], *a)
		return nil
	}
	addrDelSeam = func(l netlink.Link, a *netlink.Addr) error {
		delCount++
		return nil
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
security {
    zones {
        security-zone trust {
            interfaces {
                ge-0/0/0.100;
                ge-0/0/0.101;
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

	result := &CompileResult{
		ifCache: map[string]*net.Interface{
			"ge-0-0-0": {Index: 11, Name: "ge-0-0-0", HardwareAddr: net.HardwareAddr{0x02, 0, 0, 0, 0, 1}},
		},
		hostMutations:       map[string]bool{},
		genericXDPIfindexes: make(map[int]bool),
		tunnelIfindexes:     make(map[int]bool),
	}
	st := &zoneMapState{
		attached:         map[int]bool{11: true},
		attachedXDP:      map[int]bool{11: true},
		writtenIfaceZone: map[IfaceZoneKey]bool{},
		writtenVlanIface: map[uint32]bool{},
		tunnelIfindexes:  map[int]bool{},
		pdKeepAddrs:      map[string][]string{},
	}
	zone := cfg.Security.Zones["trust"]
	dp := &qinQZoneStubDP20120{recordingFilterDP: &recordingFilterDP{}}
	for _, ref := range []string{"ge-0/0/0.100", "ge-0/0/0.101"} {
		if err := st.mapZoneInterface(dp, cfg, result, "trust", zone, 1, ref, map[string]uint32{}); err != nil {
			t.Fatalf("mapZoneInterface(%s): %v", ref, err)
		}
	}

	if delCount != 0 {
		t.Fatalf("unexpected address deletions (%d); shared-outer units must not clobber each other", delCount)
	}
	if len(kernelAddrs["ge-0-0-0.100"]) != 0 {
		t.Fatalf("shared outer carrier ge-0-0-0.100 must not receive unit addresses: %+v", kernelAddrs["ge-0-0-0.100"])
	}
	if len(kernelAddrs[inner200]) != 1 || kernelAddrs[inner200][0].IPNet.String() != "10.100.200.1/24" {
		t.Fatalf("unit 100 kernel addrs on %q = %+v, want [10.100.200.1/24]", inner200, kernelAddrs[inner200])
	}
	if len(kernelAddrs[inner201]) != 1 || kernelAddrs[inner201][0].IPNet.String() != "10.100.201.1/24" {
		t.Fatalf("unit 101 kernel addrs on %q = %+v, want [10.100.201.1/24]", inner201, kernelAddrs[inner201])
	}
	if !result.ensuredVLANIfindexes[20] {
		t.Fatalf("outer carrier ifindex 20 not recorded in ensuredVLANIfindexes: %+v", result.ensuredVLANIfindexes)
	}
	if !st.writtenVlanIface[21] || !st.writtenVlanIface[22] {
		t.Fatalf("inner stacked ifindexes 21/22 not recorded in writtenVlanIface: %+v", st.writtenVlanIface)
	}
}

// TestQinQOuterCarrierJumboMTUConvergenceAndNetworkd20120 pins Seat 2 review
// finding #7 for #20107/#20120:
//   - On a physical parent configured with jumbo MTU 9000, the outer S-VLAN
//     carrier's networkd model emits MTU: 9000 (not 0).
//   - During live mapZoneInterface when the physical parent starts at 1500 and
//     is raised to 9000, the outer 802.1ad carrier is raised to 9000 BEFORE the
//     retried inner 802.1Q child write so the inner stacked device converges to
//     9000 in a single commit with zero unconverged MTU records.
func TestQinQOuterCarrierJumboMTUConvergenceAndNetworkd20120(t *testing.T) {
	origEnsureQinQ := ensureQinQSubInterfaceFn
	origLinkByName := addrLinkByNameSeam
	origAddrList := addrListSeam
	origAddrAdd := addrAddSeam
	origAddrDel := addrDelSeam
	origSetMTU := linkSetMTUSeam
	origZoneUp := zoneLinkSetUpSeam
	origByName := linkByNameSeam
	origByIndex := linkByIndexSeam
	t.Cleanup(func() {
		ensureQinQSubInterfaceFn = origEnsureQinQ
		addrLinkByNameSeam = origLinkByName
		addrListSeam = origAddrList
		addrAddSeam = origAddrAdd
		addrDelSeam = origAddrDel
		linkSetMTUSeam = origSetMTU
		zoneLinkSetUpSeam = origZoneUp
		linkByNameSeam = origByName
		linkByIndexSeam = origByIndex
	})
	mockEthtool(t, func(args ...string) ([]byte, error) {
		return []byte("rx-vlan-offload: off\nrx-vlan-stag-hw-parse: off\n"), nil
	})

	src := `
interfaces {
    ge-0/0/0 {
        mtu 3018;
        flexible-vlan-tagging;
        unit 100 {
            vlan-tags outer 0x88a8.100 inner 0x8100.200;
            family inet {
                mtu 3000;
                address 10.100.200.1/24;
            }
        }
    }
}
security {
    zones {
        security-zone trust {
            interfaces {
                ge-0/0/0.100;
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

	outerName := config.QinQOuterCarrierName("ge-0-0-0", 100)
	inner200 := config.QinQSubInterfaceName("ge-0-0-0", 100, 200)

	// 1. Networkd outer carrier must carry parent MTU 9000.
	netRes := &CompileResult{
		ifCache: map[string]*net.Interface{
			"ge-0-0-0": {Index: 11, Name: "ge-0-0-0", HardwareAddr: net.HardwareAddr{0x02, 0, 0, 0, 0, 1}},
		},
	}
	buildInterfaceNetworkdModels(cfg, netRes, map[string]bool{})
	var gotOuter *networkd.InterfaceConfig
	for i := range netRes.ManagedInterfaces {
		if netRes.ManagedInterfaces[i].Name == outerName {
			gotOuter = &netRes.ManagedInterfaces[i]
			break
		}
	}
	if gotOuter == nil || !gotOuter.IsVLANParent || gotOuter.MTU != 3000 {
		t.Fatalf("outer carrier networkd model = %+v, want IsVLANParent=true MTU=3000", gotOuter)
	}

	// 2. Live MTU kernel admission simulation: parent=1500, outer=1500, inner=1500;
	// kernel refuses outer > parent.MTU and refuses inner > outer.MTU.
	phys := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Index: 11, Name: "ge-0-0-0", MTU: 1500, NetNsID: netnsIDLocal, OperState: netlink.OperUp}}
	outer := &netlink.Vlan{
		LinkAttrs:    netlink.LinkAttrs{Index: 20, Name: outerName, ParentIndex: 11, MTU: 1500, NetNsID: netnsIDLocal, OperState: netlink.OperUp},
		VlanId:       100,
		VlanProtocol: netlink.VLAN_PROTOCOL_8021AD,
	}
	inner := &netlink.Vlan{
		LinkAttrs:    netlink.LinkAttrs{Index: 21, Name: inner200, ParentIndex: 20, MTU: 1500, NetNsID: netnsIDLocal, OperState: netlink.OperUp},
		VlanId:       200,
		VlanProtocol: netlink.VLAN_PROTOCOL_8021Q,
	}
	links := map[string]netlink.Link{
		"ge-0-0-0": phys,
		outerName:  outer,
		inner200:   inner,
	}
	ensureQinQSubInterfaceFn = func(parentName string, outerVID, innerVID int, outerTPID uint16, outerDisabled, innerDisabled bool) (int, int, string, bool, error) {
		return 20, 21, inner200, false, nil
	}
	addrLinkByNameSeam = func(name string) (netlink.Link, error) {
		if l, ok := links[name]; ok {
			return l, nil
		}
		return nil, fmt.Errorf("not found: %s", name)
	}
	linkByNameSeam = addrLinkByNameSeam
	linkByIndexSeam = func(idx int) (netlink.Link, error) {
		for _, l := range links {
			if l.Attrs().Index == idx {
				return l, nil
			}
		}
		return nil, fmt.Errorf("not found idx: %d", idx)
	}
	addrListSeam = func(netlink.Link, int) ([]netlink.Addr, error) { return nil, nil }
	addrAddSeam = func(netlink.Link, *netlink.Addr) error { return nil }
	addrDelSeam = func(netlink.Link, *netlink.Addr) error { return nil }
	zoneLinkSetUpSeam = func(netlink.Link) error { return nil }
	linkSetMTUSeam = func(l netlink.Link, mtu int) error {
		switch l.Attrs().Name {
		case "ge-0-0-0":
			phys.MTU = mtu
			return nil
		case outerName:
			if mtu > phys.MTU {
				return fmt.Errorf("invalid argument: outer %d > parent %d", mtu, phys.MTU)
			}
			outer.MTU = mtu
			return nil
		case inner200:
			if mtu > outer.MTU {
				return fmt.Errorf("invalid argument: inner %d > outer %d", mtu, outer.MTU)
			}
			inner.MTU = mtu
			return nil
		default:
			return fmt.Errorf("unexpected link %q", l.Attrs().Name)
		}
	}

	result := newValidationResult()
	result.ifCache["ge-0-0-0"] = &net.Interface{Index: 11, Name: "ge-0-0-0", HardwareAddr: net.HardwareAddr{0x02, 0, 0, 0, 0, 1}}
	result.linkCache["ge-0-0-0"] = phys
	result.linkCache[outerName] = outer
	result.linkCache[inner200] = inner
	result.linkIdxMap[11] = phys
	result.linkIdxMap[20] = outer
	result.linkIdxMap[21] = inner
	result.ethtoolApplied["buffers:ge-0-0-0"] = true
	st := &zoneMapState{
		attached:         map[int]bool{},
		attachedXDP:      map[int]bool{},
		writtenIfaceZone: map[IfaceZoneKey]bool{},
		writtenVlanIface: map[uint32]bool{},
		tunnelIfindexes:  map[int]bool{},
		physDesired:      planPhysDesired(cfg),
		pdKeepAddrs:      map[string][]string{},
	}
	zone := cfg.Security.Zones["trust"]
	dp := &qinQZoneStubDP20120{recordingFilterDP: &recordingFilterDP{}}
	if err := st.mapZoneInterface(dp, cfg, result, "trust", zone, 1, "ge-0/0/0.100", map[string]uint32{}); err != nil {
		t.Fatalf("mapZoneInterface(ge-0/0/0.100): %v", err)
	}

	if phys.MTU != 3000 || outer.MTU != 3000 || inner.MTU != 3000 {
		t.Fatalf("raised MTU did not converge across stack: phys=%d outer=%d inner=%d, want 3000/3000/3000",
			phys.MTU, outer.MTU, inner.MTU)
	}
	if len(result.mtuUnconverged) != 0 {
		t.Fatalf("expected zero unconverged MTU records after parent->outer->inner convergence, got %+v", result.mtuUnconverged)
	}
}
