package vrrp

import (
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/l2announce"
)

// #19895: transferring a VIP between two running VRRP groups sharing one
// interface must withdraw from the source before installing/adopting on the
// destination, regardless of update order or role, and must defer target
// installation if source deletion fails.

type fakeKernelAddrTable19895 struct {
	mu         sync.Mutex
	present    map[string]bool
	failDelFor map[string]bool
	addCalls   int
	delCalls   int
}

func newFakeKernelAddrTable19895(initial ...string) *fakeKernelAddrTable19895 {
	tbl := &fakeKernelAddrTable19895{
		present:    make(map[string]bool),
		failDelFor: make(map[string]bool),
	}
	for _, vip := range initial {
		tbl.present[config.VRRPVIPIdentity(vip)] = true
	}
	return tbl
}

func (tbl *fakeKernelAddrTable19895) attach(vi *vrrpInstance) {
	vi.addrsFn = func() ([]net.Addr, error) { return nil, nil }
	vi.linkByNameFn = func(name string) (netlink.Link, error) {
		return fiveZeroEightTwoLink(name), nil
	}
	vi.addrAddFn = func(_ netlink.Link, addr *netlink.Addr) error {
		tbl.mu.Lock()
		defer tbl.mu.Unlock()
		tbl.addCalls++
		id := config.VRRPVIPIdentity(addr.IPNet.String())
		if tbl.present[id] {
			return unix.EEXIST
		}
		tbl.present[id] = true
		return nil
	}
	vi.addrDelFn = func(_ netlink.Link, addr *netlink.Addr) error {
		tbl.mu.Lock()
		defer tbl.mu.Unlock()
		tbl.delCalls++
		id := config.VRRPVIPIdentity(addr.IPNet.String())
		if tbl.failDelFor[id] {
			return errors.New("injected netlink AddrDel failure")
		}
		if !tbl.present[id] {
			return unix.EADDRNOTAVAIL
		}
		delete(tbl.present, id)
		return nil
	}
}

func (tbl *fakeKernelAddrTable19895) has(vip string) bool {
	tbl.mu.Lock()
	defer tbl.mu.Unlock()
	return tbl.present[config.VRRPVIPIdentity(vip)]
}

func stubAnnounceSeams19895(t *testing.T) {
	t.Helper()
	oldSend, oldGARP, oldNA, oldProbe := sendPacketFn, garpBurstFn, naBurstFn, arpProbeFn
	t.Cleanup(func() {
		sendPacketFn, garpBurstFn, naBurstFn, arpProbeFn = oldSend, oldGARP, oldNA, oldProbe
	})
	sendPacketFn = func(*vrrpInstance, *VRRPPacket, bool) error { return nil }
	garpBurstFn = func(string, net.IP, int, l2announce.BurstStillValid) error { return nil }
	naBurstFn = func(string, net.IP, int, l2announce.BurstStillValid) error { return nil }
	arpProbeFn = func(string, net.IP, net.IP) error { return nil }
}

func TestVIPTransferBetweenRunningGroups_BothOrders_19895(t *testing.T) {
	stubAnnounceSeams19895(t)

	// Test both VRID directions (source<dest and source>dest) and both
	// desired-slice orderings ([source, dest] and [dest, source]) so neither
	// map iteration order nor sorted key order can mask a destination-first bug.
	cases := []struct {
		name        string
		srcVRID     int
		dstVRID     int
		dstFirstArg bool
	}{
		{name: "low-to-high-src-first", srcVRID: 10, dstVRID: 20, dstFirstArg: false},
		{name: "low-to-high-dst-first", srcVRID: 10, dstVRID: 20, dstFirstArg: true},
		{name: "high-to-low-src-first", srcVRID: 20, dstVRID: 10, dstFirstArg: false},
		{name: "high-to-low-dst-first", srcVRID: 20, dstVRID: 10, dstFirstArg: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			const iface = "ge-0-0-0"
			const vipY = "10.95.0.1/24"
			const vipX = "10.95.0.2/24"
			const vipZ = "10.95.0.3/24"

			m, _ := newTestManagerNoNetwork()
			defer stopManagerForTest(m)

			tbl := newFakeKernelAddrTable19895(vipY, vipX, vipZ)

			srcKey := instanceKey{iface: iface, groupID: tc.srcVRID, family: "inet"}
			dstKey := instanceKey{iface: iface, groupID: tc.dstVRID, family: "inet"}
			srcVI := seedRunningInstance(m, srcKey, Instance{
				Interface: iface, Family: "inet", GroupID: tc.srcVRID, Priority: 200,
				VirtualAddresses: []string{vipY, vipX},
			}, 1)
			dstVI := seedRunningInstance(m, dstKey, Instance{
				Interface: iface, Family: "inet", GroupID: tc.dstVRID, Priority: 200,
				VirtualAddresses: []string{vipZ},
			}, 1)
			srcVI.setState(StateMaster)
			dstVI.setState(StateMaster)
			tbl.attach(srcVI)
			tbl.attach(dstVI)

			srcDesired := &Instance{
				Interface: iface, Family: "inet", GroupID: tc.srcVRID, Priority: 200,
				VirtualAddresses: []string{vipY},
			}
			dstDesired := &Instance{
				Interface: iface, Family: "inet", GroupID: tc.dstVRID, Priority: 200,
				VirtualAddresses: []string{vipZ, vipX},
			}
			desired := []*Instance{srcDesired, dstDesired}
			if tc.dstFirstArg {
				desired = []*Instance{dstDesired, srcDesired}
			}

			if err := m.UpdateInstances(desired); err != nil {
				t.Fatalf("UpdateInstances transfer: %v", err)
			}
			if !tbl.has(vipX) {
				t.Fatalf("moved VIP %s is ABSENT from kernel after transfer — former owner deleted it", vipX)
			}
			if !tbl.has(vipY) || !tbl.has(vipZ) {
				t.Fatalf("retained VIPs missing from kernel: Y=%v Z=%v", tbl.has(vipY), tbl.has(vipZ))
			}
			if got := srcVI.vipsSnapshot(); !vipsEqual(got, []string{vipY}) {
				t.Fatalf("source stored VIPs = %v, want [%s]", got, vipY)
			}
			if got := dstVI.vipsSnapshot(); !vipsEqual(got, []string{vipZ, vipX}) {
				t.Fatalf("dest stored VIPs = %v, want [%s %s]", got, vipZ, vipX)
			}
			if srcVI.isVIPDiverged() || dstVI.isVIPDiverged() {
				t.Fatalf("unexpected divergence: src=%v dst=%v", srcVI.isVIPDiverged(), dstVI.isVIPDiverged())
			}
		})
	}
}

func TestVIPTransferDestinationAndSourceRoles_19895(t *testing.T) {
	stubAnnounceSeams19895(t)

	t.Run("master-source-to-backup-dest", func(t *testing.T) {
		const iface = "ge-0-0-1"
		const vipY = "10.95.1.1/24"
		const vipX = "10.95.1.2/24"
		const vipZ = "10.95.1.3/24"

		m, _ := newTestManagerNoNetwork()
		defer stopManagerForTest(m)
		tbl := newFakeKernelAddrTable19895(vipY, vipX)

		srcVI := seedRunningInstance(m, instanceKey{iface: iface, groupID: 20, family: "inet"}, Instance{
			Interface: iface, Family: "inet", GroupID: 20, Priority: 200,
			VirtualAddresses: []string{vipY, vipX},
		}, 1)
		dstVI := seedRunningInstance(m, instanceKey{iface: iface, groupID: 10, family: "inet"}, Instance{
			Interface: iface, Family: "inet", GroupID: 10, Priority: 100,
			VirtualAddresses: []string{vipZ},
		}, 1)
		srcVI.setState(StateMaster)
		dstVI.setState(StateBackup)
		tbl.attach(srcVI)
		tbl.attach(dstVI)

		if err := m.UpdateInstances([]*Instance{
			{Interface: iface, Family: "inet", GroupID: 10, Priority: 100, VirtualAddresses: []string{vipZ, vipX}},
			{Interface: iface, Family: "inet", GroupID: 20, Priority: 200, VirtualAddresses: []string{vipY}},
		}); err != nil {
			t.Fatalf("UpdateInstances: %v", err)
		}
		if tbl.has(vipX) {
			t.Fatalf("moved VIP %s remained in kernel despite BACKUP destination", vipX)
		}
		if !tbl.has(vipY) {
			t.Fatalf("source retained VIP %s missing from kernel", vipY)
		}
		if got := dstVI.vipsSnapshot(); !vipsEqual(got, []string{vipZ, vipX}) {
			t.Fatalf("BACKUP dest stored VIPs = %v, want [%s %s]", got, vipZ, vipX)
		}
	})

	t.Run("backup-source-to-master-dest", func(t *testing.T) {
		const iface = "ge-0-0-2"
		const vipY = "10.95.2.1/24"
		const vipX = "10.95.2.2/24"
		const vipZ = "10.95.2.3/24"

		m, _ := newTestManagerNoNetwork()
		defer stopManagerForTest(m)
		tbl := newFakeKernelAddrTable19895(vipZ)

		srcVI := seedRunningInstance(m, instanceKey{iface: iface, groupID: 20, family: "inet"}, Instance{
			Interface: iface, Family: "inet", GroupID: 20, Priority: 100,
			VirtualAddresses: []string{vipY, vipX},
		}, 1)
		dstVI := seedRunningInstance(m, instanceKey{iface: iface, groupID: 10, family: "inet"}, Instance{
			Interface: iface, Family: "inet", GroupID: 10, Priority: 200,
			VirtualAddresses: []string{vipZ},
		}, 1)
		srcVI.setState(StateBackup)
		dstVI.setState(StateMaster)
		tbl.attach(srcVI)
		tbl.attach(dstVI)

		if err := m.UpdateInstances([]*Instance{
			{Interface: iface, Family: "inet", GroupID: 10, Priority: 200, VirtualAddresses: []string{vipZ, vipX}},
			{Interface: iface, Family: "inet", GroupID: 20, Priority: 100, VirtualAddresses: []string{vipY}},
		}); err != nil {
			t.Fatalf("UpdateInstances: %v", err)
		}
		if !tbl.has(vipX) {
			t.Fatalf("moved VIP %s missing from kernel — BACKUP source sweep deleted MASTER dest's VIP", vipX)
		}
	})
}

func TestVIPTransferSwapCycle_19895(t *testing.T) {
	stubAnnounceSeams19895(t)

	const iface = "ge-0-0-3"
	const vipX = "10.95.3.1/24"
	const vipZ = "10.95.3.2/24"

	m, _ := newTestManagerNoNetwork()
	defer stopManagerForTest(m)
	tbl := newFakeKernelAddrTable19895(vipX, vipZ)

	viA := seedRunningInstance(m, instanceKey{iface: iface, groupID: 10, family: "inet"}, Instance{
		Interface: iface, Family: "inet", GroupID: 10, Priority: 200,
		VirtualAddresses: []string{vipX},
	}, 1)
	viB := seedRunningInstance(m, instanceKey{iface: iface, groupID: 20, family: "inet"}, Instance{
		Interface: iface, Family: "inet", GroupID: 20, Priority: 200,
		VirtualAddresses: []string{vipZ},
	}, 1)
	viA.setState(StateMaster)
	viB.setState(StateMaster)
	tbl.attach(viA)
	tbl.attach(viB)

	if err := m.UpdateInstances([]*Instance{
		{Interface: iface, Family: "inet", GroupID: 10, Priority: 200, VirtualAddresses: []string{vipZ}},
		{Interface: iface, Family: "inet", GroupID: 20, Priority: 200, VirtualAddresses: []string{vipX}},
	}); err != nil {
		t.Fatalf("UpdateInstances swap: %v", err)
	}
	if !tbl.has(vipX) || !tbl.has(vipZ) {
		t.Fatalf("kernel missing swapped VIPs: X=%v Z=%v", tbl.has(vipX), tbl.has(vipZ))
	}
	if got := viA.vipsSnapshot(); !vipsEqual(got, []string{vipZ}) {
		t.Fatalf("A stored VIPs = %v, want [%s]", got, vipZ)
	}
	if got := viB.vipsSnapshot(); !vipsEqual(got, []string{vipX}) {
		t.Fatalf("B stored VIPs = %v, want [%s]", got, vipX)
	}
}

func TestVIPTransferSourceDeleteFailureRecovery_19895(t *testing.T) {
	stubAnnounceSeams19895(t)

	const iface = "ge-0-0-4"
	const vipY = "10.95.4.1/24"
	const vipX = "10.95.4.2/24"
	const vipZ = "10.95.4.3/24"

	m, _ := newTestManagerNoNetwork()
	defer stopManagerForTest(m)
	tbl := newFakeKernelAddrTable19895(vipY, vipX, vipZ)

	srcVI := seedRunningInstance(m, instanceKey{iface: iface, groupID: 20, family: "inet"}, Instance{
		Interface: iface, Family: "inet", GroupID: 20, Priority: 200,
		VirtualAddresses: []string{vipY, vipX},
	}, 1)
	dstVI := seedRunningInstance(m, instanceKey{iface: iface, groupID: 10, family: "inet"}, Instance{
		Interface: iface, Family: "inet", GroupID: 10, Priority: 200,
		VirtualAddresses: []string{vipZ},
	}, 1)
	srcVI.setState(StateMaster)
	dstVI.setState(StateMaster)
	tbl.attach(srcVI)
	tbl.attach(dstVI)

	// Fail source deletion of vipX on Tick 1.
	var dstAddAttempted atomic.Bool
	origDstAdd := dstVI.addrAddFn
	dstVI.addrAddFn = func(link netlink.Link, addr *netlink.Addr) error {
		if config.VRRPVIPIdentity(addr.IPNet.String()) == config.VRRPVIPIdentity(vipX) {
			dstAddAttempted.Store(true)
		}
		return origDstAdd(link, addr)
	}
	tbl.failDelFor[config.VRRPVIPIdentity(vipX)] = true

	desired := []*Instance{
		{Interface: iface, Family: "inet", GroupID: 10, Priority: 200, VirtualAddresses: []string{vipZ, vipX}},
		{Interface: iface, Family: "inet", GroupID: 20, Priority: 200, VirtualAddresses: []string{vipY}},
	}

	// Tick 1: source withdrawal fails; dest must NOT claim vipX yet.
	// Drain eventCh first so we can assert transferBlocked emits VIPDiverged=true (#19895/#19900).
	for len(m.eventCh) > 0 {
		<-m.eventCh
	}
	if err := m.UpdateInstances(desired); err != nil {
		t.Fatalf("UpdateInstances tick 1: %v", err)
	}
	if dstAddAttempted.Load() {
		t.Fatal("destination attempted to install vipX while source deletion failed")
	}
	if !tbl.has(vipX) {
		t.Fatal("vipX vanished from kernel despite source deletion failure")
	}
	if got := srcVI.vipsSnapshot(); !vipsEqual(got, []string{vipY, vipX}) {
		t.Fatalf("source stored VIPs after delete failure = %v, want [%s %s]", got, vipY, vipX)
	}
	if got := dstVI.vipsSnapshot(); !vipsEqual(got, []string{vipZ}) {
		t.Fatalf("dest stored VIPs while source still holds vipX = %v, want [%s]", got, vipZ)
	}
	if !srcVI.isVIPDiverged() || !dstVI.isVIPDiverged() {
		t.Fatalf("expected both source and dest diverged during failed transfer: src=%v dst=%v",
			srcVI.isVIPDiverged(), dstVI.isVIPDiverged())
	}
	var sawDstDivergedEvent bool
	for len(m.eventCh) > 0 {
		ev := <-m.eventCh
		if ev.GroupID == 10 && ev.VIPDiverged {
			sawDstDivergedEvent = true
		}
	}
	if !sawDstDivergedEvent {
		t.Fatal("transferBlocked did not emit a VRRPEvent with VIPDiverged=true for destination group")
	}

	// Tick 2: source deletion now succeeds -> dest installs vipX cleanly.
	delete(tbl.failDelFor, config.VRRPVIPIdentity(vipX))
	if err := m.UpdateInstances(desired); err != nil {
		t.Fatalf("UpdateInstances tick 2: %v", err)
	}
	if !tbl.has(vipX) {
		t.Fatal("vipX absent from kernel after source-delete recovery")
	}
	if got := srcVI.vipsSnapshot(); !vipsEqual(got, []string{vipY}) {
		t.Fatalf("source stored VIPs after recovery = %v, want [%s]", got, vipY)
	}
	if got := dstVI.vipsSnapshot(); !vipsEqual(got, []string{vipZ, vipX}) {
		t.Fatalf("dest stored VIPs after recovery = %v, want [%s %s]", got, vipZ, vipX)
	}
	if srcVI.isVIPDiverged() || dstVI.isVIPDiverged() {
		t.Fatalf("divergence did not clear after recovery: src=%v dst=%v",
			srcVI.isVIPDiverged(), dstVI.isVIPDiverged())
	}
}

func TestVIPTransferSwapCycleUnderIfindexDrift_19895(t *testing.T) {
	stubAnnounceSeams19895(t)

	const iface = "ge-0-0-5"
	const vipX = "10.95.5.1/24"
	const vipY = "10.95.5.2/24"

	m, rec := newTestManagerNoNetwork()
	defer stopManagerForTest(m)
	tbl := newFakeKernelAddrTable19895(vipX, vipY)

	keyA := instanceKey{iface: iface, groupID: 10, family: "inet"}
	keyB := instanceKey{iface: iface, groupID: 20, family: "inet"}
	viA := seedRunningInstance(m, keyA, Instance{
		Interface: iface, Family: "inet", GroupID: 10, Priority: 200,
		VirtualAddresses: []string{vipX},
	}, 1)
	viB := seedRunningInstance(m, keyB, Instance{
		Interface: iface, Family: "inet", GroupID: 20, Priority: 200,
		VirtualAddresses: []string{vipY},
	}, 1)
	viA.setState(StateMaster)
	viB.setState(StateMaster)
	tbl.attach(viA)
	tbl.attach(viB)

	// Interface recreated with a new ifindex (1 -> 2) at the same time A and B
	// swap VIPs X <-> Y. Must withdraw transferred VIPs first and complete both
	// socket rebinds without livelocking.
	m.resolveIface = func(name string) (*net.Interface, error) {
		return &net.Interface{Name: name, Index: 2, MTU: 1500}, nil
	}

	desired := []*Instance{
		{Interface: iface, Family: "inet", GroupID: 10, Priority: 200, VirtualAddresses: []string{vipY}},
		{Interface: iface, Family: "inet", GroupID: 20, Priority: 200, VirtualAddresses: []string{vipX}},
	}
	if err := m.UpdateInstances(desired); err != nil {
		t.Fatalf("UpdateInstances swap+drift: %v", err)
	}

	m.mu.RLock()
	newA := m.instances[keyA]
	newB := m.instances[keyB]
	unbuilt := len(m.unbuiltDesired)
	rebind := len(m.pendingRebind)
	m.mu.RUnlock()

	if newA == viA || newB == viB {
		t.Fatalf("swap+drift livelocked without rebinding: sameA=%v sameB=%v", newA == viA, newB == viB)
	}
	if newA.iface.Index != 2 || newB.iface.Index != 2 {
		t.Fatalf("rebound ifindexes = (%d, %d), want (2, 2)", newA.iface.Index, newB.iface.Index)
	}
	if !vipsEqual(newA.vipsSnapshot(), []string{vipY}) || !vipsEqual(newB.vipsSnapshot(), []string{vipX}) {
		t.Fatalf("swapped VIPs = (A=%v, B=%v), want ([%s], [%s])",
			newA.vipsSnapshot(), newB.vipsSnapshot(), vipY, vipX)
	}
	if unbuilt != 0 || rebind != 0 {
		t.Fatalf("expected clean state after swap+drift, got unbuilt=%d pendingRebind=%d", unbuilt, rebind)
	}
	if _, run, stop := rec.snapshot(); run != 2 || stop != 2 {
		t.Fatalf("expected 2 replacement runs and 2 old stops, got run=%d stop=%d", run, stop)
	}
}

func TestVIPTransferSimultaneousMTUShrinkAndNonTransferredDeletion_19895(t *testing.T) {
	stubAnnounceSeams19895(t)

	const iface = "ge-0-0-6"
	// 81 IPv6 VIPs fit in MTU 1500 (max 89) but exceed MTU 1280 (max 76).
	allVIPs := make([]string, 81)
	for i := range allVIPs {
		allVIPs[i] = capacityBoundaryVIP(true, i+1)
	}
	transferredVIP := allVIPs[0]
	// Source keeps 50 VIPs (fits in MTU 1280), transfers 1 VIP to B, and
	// deletes 30 non-transferred VIPs in the same commit while MTU shrinks 1500->1280.
	sourceFinalVIPs := append([]string(nil), allVIPs[1:51]...)
	destInitialVIP := capacityBoundaryVIP(true, 200)
	destFinalVIPs := []string{destInitialVIP, transferredVIP}

	m, _ := newTestManagerNoNetwork()
	defer stopManagerForTest(m)
	tbl := newFakeKernelAddrTable19895(append(append([]string(nil), allVIPs...), destInitialVIP)...)

	keyA := instanceKey{iface: iface, groupID: 10, family: "inet6"}
	keyB := instanceKey{iface: iface, groupID: 20, family: "inet6"}
	viA := newInstance(Instance{
		Interface: iface, Family: "inet6", GroupID: 10, Priority: 200,
		VirtualAddresses: allVIPs,
	}, &net.Interface{Name: iface, Index: 1, MTU: 1500}, m.eventCh, nil)
	viB := newInstance(Instance{
		Interface: iface, Family: "inet6", GroupID: 20, Priority: 200,
		VirtualAddresses: []string{destInitialVIP},
	}, &net.Interface{Name: iface, Index: 1, MTU: 1500}, m.eventCh, nil)
	viA.setState(StateMaster)
	viB.setState(StateMaster)
	tbl.attach(viA)
	tbl.attach(viB)

	m.mu.Lock()
	m.instances[keyA] = viA
	m.instances[keyB] = viB
	m.mu.Unlock()

	m.resolveIface = func(name string) (*net.Interface, error) {
		return &net.Interface{Name: name, Index: 1, MTU: 1280}, nil
	}

	if err := m.UpdateInstances([]*Instance{
		{Interface: iface, Family: "inet6", GroupID: 10, Priority: 200, VirtualAddresses: sourceFinalVIPs},
		{Interface: iface, Family: "inet6", GroupID: 20, Priority: 200, VirtualAddresses: destFinalVIPs},
	}); err != nil {
		t.Fatalf("UpdateInstances MTU shrink + transfer + delete: %v", err)
	}

	if got := viA.getState(); got != StateMaster {
		t.Fatalf("source MASTER was spuriously demoted to %s during simultaneous MTU shrink + transfer + deletion", got)
	}
	if got := viB.getState(); got != StateMaster {
		t.Fatalf("dest state = %s, want StateMaster", got)
	}
	if !tbl.has(transferredVIP) {
		t.Fatalf("transferred VIP %s missing from kernel", transferredVIP)
	}
	if !vipsEqual(viA.vipsSnapshot(), sourceFinalVIPs) {
		t.Fatalf("source stored VIP count = %d, want %d", len(viA.vipsSnapshot()), len(sourceFinalVIPs))
	}
	if !vipsEqual(viB.vipsSnapshot(), destFinalVIPs) {
		t.Fatalf("dest stored VIPs = %v, want %v", viB.vipsSnapshot(), destFinalVIPs)
	}
	if viA.isVIPDiverged() || viB.isVIPDiverged() {
		t.Fatalf("unexpected divergence: A=%v B=%v", viA.isVIPDiverged(), viB.isVIPDiverged())
	}
}
