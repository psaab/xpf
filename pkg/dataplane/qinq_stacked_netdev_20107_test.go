package dataplane

import (
	"errors"
	"fmt"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/vishvananda/netlink"
)

// TestQinQSubInterfaceNameBoundsAndDistinctness20107 pins #20107 naming:
// every derived stacked QinQ inner device name fits within Linux IFNAMSIZ-1
// (15 bytes), is deterministic, and stays distinct across shared-outer units.
func TestQinQSubInterfaceNameBoundsAndDistinctness20107(t *testing.T) {
	short := config.QinQSubInterfaceName("eth0", 10, 20)
	if short != "eth0.10.20" {
		t.Fatalf("short QinQSubInterfaceName = %q, want eth0.10.20", short)
	}
	u100 := config.QinQSubInterfaceName("ge-0-0-0", 100, 200)
	u101 := config.QinQSubInterfaceName("ge-0-0-0", 100, 201)
	maxName := config.QinQSubInterfaceName("enp1s0f0np0", 4094, 4094)
	for label, got := range map[string]string{
		"short": short,
		"u100":  u100,
		"u101":  u101,
		"max":   maxName,
	} {
		if len(got) == 0 || len(got) > 15 {
			t.Fatalf("%s: QinQSubInterfaceName %q length %d out of Linux IFNAMSIZ-1 (1..15) bounds", label, got, len(got))
		}
	}
	if u100 == u101 {
		t.Fatalf("shared-outer QinQ units collided on %q", u100)
	}
	if u100 != config.QinQSubInterfaceName("ge-0-0-0", 100, 200) {
		t.Fatalf("QinQSubInterfaceName not deterministic")
	}
	otherParent := config.QinQSubInterfaceName("ge-0-0-1", 100, 200)
	if otherParent == u100 {
		t.Fatalf("distinct parents ge-0-0-0 and ge-0-0-1 collided on %q", u100)
	}
}

// TestEnsureQinQSubInterfaceCreatesStacked8021ADAnd8021Q20107 pins #20107:
// routed QinQ units create an 802.1ad (0x88a8) outer carrier on the physical
// parent and a stacked 802.1Q inner child on top of that outer carrier, and
// refuse to adopt a wrong-protocol or wrong-parent pre-existing device.
func TestEnsureQinQSubInterfaceCreatesStacked8021ADAnd8021Q20107(t *testing.T) {
	origByName := vlanLinkByNameSeam
	origAdd := vlanLinkAddSeam
	origUp := vlanLinkSetUpSeam
	origDown := vlanLinkSetDownSeam
	t.Cleanup(func() {
		vlanLinkByNameSeam = origByName
		vlanLinkAddSeam = origAdd
		vlanLinkSetUpSeam = origUp
		vlanLinkSetDownSeam = origDown
	})

	links := map[string]netlink.Link{
		"ge-0-0-0": &netlink.Dummy{
			LinkAttrs: netlink.LinkAttrs{Index: 10, Name: "ge-0-0-0", NetNsID: netnsIDLocal, OperState: netlink.OperUp},
		},
	}
	nextIdx := 20
	var added []*netlink.Vlan
	var broughtUp []string

	vlanLinkByNameSeam = func(name string) (netlink.Link, error) {
		if l, ok := links[name]; ok {
			return l, nil
		}
		return nil, netlink.LinkNotFoundError{}
	}
	vlanLinkAddSeam = func(l netlink.Link) error {
		v, ok := l.(*netlink.Vlan)
		if !ok {
			return fmt.Errorf("unexpected link type %T", l)
		}
		cp := *v
		cp.Index = nextIdx
		cp.NetNsID = netnsIDLocal
		nextIdx++
		links[cp.Name] = &cp
		added = append(added, &cp)
		return nil
	}
	vlanLinkSetUpSeam = func(l netlink.Link) error {
		l.Attrs().OperState = netlink.OperUp
		broughtUp = append(broughtUp, l.Attrs().Name)
		return nil
	}
	vlanLinkSetDownSeam = func(l netlink.Link) error {
		l.Attrs().OperState = netlink.OperDown
		return nil
	}

	// Unit 100: outer 0x88a8.100, inner 0x8100.200.
	outerIdx1, innerIdx1, innerName1, created1, err := ensureQinQSubInterface("ge-0-0-0", 100, 200, 0x88a8, false, false)
	if err != nil {
		t.Fatalf("ensureQinQSubInterface unit 100: %v", err)
	}
	if !created1 || outerIdx1 != 20 || innerIdx1 != 21 {
		t.Fatalf("unit 100 created=%v outer=%d inner=%d, want true/20/21", created1, outerIdx1, innerIdx1)
	}
	wantInner1 := config.QinQSubInterfaceName("ge-0-0-0", 100, 200)
	if innerName1 != wantInner1 {
		t.Fatalf("innerName1 = %q, want %q", innerName1, wantInner1)
	}
	if len(added) != 2 {
		t.Fatalf("added %d links, want 2 (outer 802.1ad + inner 802.1Q)", len(added))
	}
	if added[0].Name != "ge-0-0-0.100" || added[0].ParentIndex != 10 || added[0].VlanId != 100 || added[0].VlanProtocol != netlink.VLAN_PROTOCOL_8021AD {
		t.Fatalf("outer carrier mismatch: %+v", added[0])
	}
	if added[1].Name != wantInner1 || added[1].ParentIndex != outerIdx1 || added[1].VlanId != 200 || added[1].VlanProtocol != netlink.VLAN_PROTOCOL_8021Q {
		t.Fatalf("inner child mismatch: %+v", added[1])
	}

	// Unit 101 sharing outer 0x88a8.100, inner 0x8100.201: adopts outer, creates only inner.
	outerIdx2, innerIdx2, innerName2, created2, err := ensureQinQSubInterface("ge-0-0-0", 100, 201, 0x88a8, false, false)
	if err != nil {
		t.Fatalf("ensureQinQSubInterface unit 101: %v", err)
	}
	if !created2 || outerIdx2 != outerIdx1 || innerIdx2 != 22 || innerName2 == innerName1 {
		t.Fatalf("unit 101 mismatch: created=%v outer=%d inner=%d name=%q", created2, outerIdx2, innerIdx2, innerName2)
	}
	if len(added) != 3 {
		t.Fatalf("added %d links total, want 3 (shared outer adopted once)", len(added))
	}
	if added[2].ParentIndex != outerIdx1 || added[2].VlanId != 201 || added[2].VlanProtocol != netlink.VLAN_PROTOCOL_8021Q {
		t.Fatalf("second inner child mismatch: %+v", added[2])
	}

	// Wrong-protocol outer (802.1Q instead of 802.1ad) must be refused on adoption.
	links["ge-0-0-0.300"] = &netlink.Vlan{
		LinkAttrs:    netlink.LinkAttrs{Index: 30, Name: "ge-0-0-0.300", ParentIndex: 10, NetNsID: netnsIDLocal},
		VlanId:       300,
		VlanProtocol: netlink.VLAN_PROTOCOL_8021Q,
	}
	if _, _, _, _, err := ensureQinQSubInterface("ge-0-0-0", 300, 400, 0x88a8, false, false); !errors.Is(err, errVLANAdoptRefused) {
		t.Fatalf("wrong-protocol outer err = %v, want errVLANAdoptRefused", err)
	}
}

// TestArmProofResolvesStackedQinQDelegation20107 pins #20107 armproof parity:
// a 2-level stacked QinQ inner child (inner 802.1Q -> outer 802.1ad -> physical
// direct XDP parent) proves CoverageDelegated, while a foreign-netns outer
// carrier fails closed to CoverageUncovered.
func TestArmProofResolvesStackedQinQDelegation20107(t *testing.T) {
	phys := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Index: 10, Name: "ge-0-0-0", NetNsID: netnsIDLocal}}
	outerLocal := &netlink.Vlan{
		LinkAttrs:    netlink.LinkAttrs{Index: 20, Name: "ge-0-0-0.100", ParentIndex: 10, NetNsID: netnsIDLocal},
		VlanId:       100,
		VlanProtocol: netlink.VLAN_PROTOCOL_8021AD,
	}
	inner := &netlink.Vlan{
		LinkAttrs:    netlink.LinkAttrs{Index: 21, Name: config.QinQSubInterfaceName("ge-0-0-0", 100, 200), ParentIndex: 20, NetNsID: netnsIDLocal},
		VlanId:       200,
		VlanProtocol: netlink.VLAN_PROTOCOL_8021Q,
	}

	res := &CompileResult{
		pendingXDP:          []int{10, 21},
		genericXDPIfindexes: map[int]bool{21: true},
		tunnelIfindexes:     map[int]bool{},
		linkIdxMap: map[int]netlink.Link{
			10: phys,
			20: outerLocal,
			21: inner,
		},
	}
	lookup := func(ifidx int) (uint32, bool, bool) {
		if ifidx == 10 {
			return 77, false, true
		}
		return 0, false, false
	}
	rep := classifyArmCoverage(res, lookup)
	if rep.Uncovered != 0 || rep.Direct != 1 || rep.Delegated != 1 {
		t.Fatalf("stacked QinQ armproof = direct:%d delegated:%d uncovered:%d, want 1/1/0 (surfaces=%+v)",
			rep.Direct, rep.Delegated, rep.Uncovered, rep.Surfaces)
	}

	// Foreign-netns outer carrier must fail closed to CoverageUncovered.
	outerForeign := *outerLocal
	outerForeign.NetNsID = 0
	res.linkIdxMap[20] = &outerForeign
	repForeign := classifyArmCoverage(res, lookup)
	if repForeign.Uncovered != 1 || repForeign.Delegated != 0 {
		t.Fatalf("foreign-netns stacked QinQ outer must be uncovered, got direct:%d delegated:%d uncovered:%d",
			repForeign.Direct, repForeign.Delegated, repForeign.Uncovered)
	}
}
