package vrrp

import (
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vishvananda/netlink"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/l2announce"
)

// #19896: on a stable MASTER, reconcileVIP must not announce VIPs whose
// netlink AddrAdd failed. It must retain failed additions as repair debt,
// surface divergence, announce only confirmed-present VIPs via the subset
// sender, retry on subsequent reconcile even with an unchanged config, and
// suppress everything on demotion.

func TestReconcileVIPPartialFailureSuppressesMissingGARPAndRetries_19896(t *testing.T) {
	const iface = "reth19896"
	const vip1 = "10.96.0.1/24"
	const vip2 = "10.96.0.2/24"

	m, _ := newTestManagerNoNetwork()
	defer stopManagerForTest(m)

	key := instanceKey{iface: iface, groupID: 101}
	vi := seedRunningInstance(m, key, Instance{
		Interface:        iface,
		GroupID:          101,
		Priority:         200,
		GARPCount:        1,
		VirtualAddresses: []string{vip1, vip2},
	}, 1)
	vi.setState(StateMaster)
	vi.linkByNameFn = func(name string) (netlink.Link, error) { return fiveZeroEightTwoLink(name), nil }
	vi.addrDelFn = func(netlink.Link, *netlink.Addr) error { return nil }

	var failVIP2 atomic.Bool
	failVIP2.Store(true)
	var addMu sync.Mutex
	var added []string
	vi.addrAddFn = func(_ netlink.Link, addr *netlink.Addr) error {
		id := config.VRRPVIPIdentity(addr.IPNet.String())
		if failVIP2.Load() && id == config.VRRPVIPIdentity(vip2) {
			return errors.New("injected AddrAdd failure for vip2")
		}
		addMu.Lock()
		added = append(added, id)
		addMu.Unlock()
		return nil
	}

	oldGARP, oldNA, oldProbe := garpBurstFn, naBurstFn, arpProbeFn
	t.Cleanup(func() { garpBurstFn, naBurstFn, arpProbeFn = oldGARP, oldNA, oldProbe })
	var garpMu sync.Mutex
	var announced []string
	garpBurstFn = func(_ string, ip net.IP, _ int, _ l2announce.BurstStillValid) error {
		garpMu.Lock()
		announced = append(announced, ip.String())
		garpMu.Unlock()
		return nil
	}
	naBurstFn = func(string, net.IP, int, l2announce.BurstStillValid) error { return nil }
	arpProbeFn = func(string, net.IP, net.IP) error { return nil }

	// Step 1: ReconcileVIPs with vip2 failing. Only vip1 may be announced.
	m.ReconcileVIPs()

	garpMu.Lock()
	gotStep1 := append([]string(nil), announced...)
	announced = nil
	garpMu.Unlock()

	if !vipsEqual(gotStep1, []string{"10.96.0.1"}) {
		t.Fatalf("announced after partial reconcile failure = %v, want [10.96.0.1] only", gotStep1)
	}
	if !vi.isVIPDiverged() || !vi.hasReconcileRepairDebt() {
		t.Fatalf("expected reconcile divergence & repair debt: diverged=%v debt=%v",
			vi.isVIPDiverged(), vi.hasReconcileRepairDebt())
	}
	if ready, reasons := m.RGVRRPReady(1, true); ready || len(reasons) == 0 {
		t.Fatalf("RGVRRPReady(1) = (%v, %v), want false with reason", ready, reasons)
	}
	running, _ := m.RuntimeStatusSnapshot()
	ev := running[StateKey(iface, 101, "")]
	if !ev.VIPDiverged {
		t.Fatalf("RuntimeStatusSnapshot VIPDiverged = false, want true")
	}

	// Step 2: Recovery on an UNCHANGED UpdateInstances tick retries vip2 only.
	failVIP2.Store(false)
	addMu.Lock()
	added = nil
	addMu.Unlock()

	if err := m.UpdateInstances([]*Instance{{
		Interface:        iface,
		GroupID:          101,
		Priority:         200,
		GARPCount:        1,
		VirtualAddresses: []string{vip1, vip2},
	}}); err != nil {
		t.Fatalf("UpdateInstances unchanged recovery: %v", err)
	}

	addMu.Lock()
	retried := append([]string(nil), added...)
	addMu.Unlock()
	if !vipsEqual(retried, []string{config.VRRPVIPIdentity(vip2)}) {
		t.Fatalf("repaired VIPs on unchanged tick = %v, want [%s]", retried, config.VRRPVIPIdentity(vip2))
	}

	garpMu.Lock()
	gotStep2 := append([]string(nil), announced...)
	garpMu.Unlock()
	if !vipsEqual(gotStep2, []string{"10.96.0.2"}) {
		t.Fatalf("announced after repair recovery = %v, want [10.96.0.2]", gotStep2)
	}
	if vi.isVIPDiverged() || vi.hasReconcileRepairDebt() {
		t.Fatalf("divergence/debt did not clear after recovery: diverged=%v debt=%v",
			vi.isVIPDiverged(), vi.hasReconcileRepairDebt())
	}
	if ready, reasons := m.RGVRRPReady(1, true); !ready {
		t.Fatalf("RGVRRPReady(1) = false after recovery: %v", reasons)
	}
}

func TestReconcileVIPAllFailedSuppressesAllGARP_19896(t *testing.T) {
	const iface = "reth19896-all"
	vi := newInstance(Instance{
		Interface:        iface,
		GroupID:          101,
		Priority:         200,
		GARPCount:        1,
		VirtualAddresses: []string{"10.96.1.1/24", "10.96.1.2/24"},
	}, &net.Interface{Name: iface, Index: 1}, make(chan VRRPEvent, 8), nil)
	vi.setState(StateMaster)
	vi.linkByNameFn = func(name string) (netlink.Link, error) { return fiveZeroEightTwoLink(name), nil }
	vi.addrAddFn = func(netlink.Link, *netlink.Addr) error { return errors.New("all fail") }

	oldGARP, oldNA, oldProbe := garpBurstFn, naBurstFn, arpProbeFn
	t.Cleanup(func() { garpBurstFn, naBurstFn, arpProbeFn = oldGARP, oldNA, oldProbe })
	var garpCalls atomic.Int32
	garpBurstFn = func(string, net.IP, int, l2announce.BurstStillValid) error {
		garpCalls.Add(1)
		return nil
	}
	naBurstFn = func(string, net.IP, int, l2announce.BurstStillValid) error {
		garpCalls.Add(1)
		return nil
	}
	arpProbeFn = func(string, net.IP, net.IP) error { return nil }

	vi.reconcileVIP()

	if garpCalls.Load() != 0 {
		t.Fatalf("GARP called %d times despite all VIP adds failing, want 0", garpCalls.Load())
	}
	if ep := vi.garpEpoch.Load(); ep != 1 {
		t.Fatalf("garpEpoch = %d, want 1 (must advance to fence any in-flight prior bursts)", ep)
	}
	if last := vi.lastGARPEpoch.Load(); last != 0 {
		t.Fatalf("lastGARPEpoch = %d, want 0 (no burst may be reserved when all adds failed)", last)
	}
	if !vi.isVIPDiverged() || !vi.hasReconcileRepairDebt() {
		t.Fatal("expected reconcile divergence & repair debt when all VIP adds failed")
	}
}

func TestReconcileVIPUnsuppressSkipsRepairDebtVIPs_19896(t *testing.T) {
	const iface = "reth19896-unsup"
	const vip1 = "10.96.3.1/24"
	const vip2 = "10.96.3.2/24"

	m, _ := newTestManagerNoNetwork()
	defer stopManagerForTest(m)

	key := instanceKey{iface: iface, groupID: 101}
	vi := seedRunningInstance(m, key, Instance{
		Interface:        iface,
		GroupID:          101,
		Priority:         200,
		GARPCount:        1,
		VirtualAddresses: []string{vip1, vip2},
	}, 1)
	vi.setState(StateMaster)
	vi.suppressGARP.Store(true)
	vi.linkByNameFn = func(name string) (netlink.Link, error) { return fiveZeroEightTwoLink(name), nil }
	vi.addrDelFn = func(netlink.Link, *netlink.Addr) error { return nil }
	vi.addrAddFn = func(_ netlink.Link, addr *netlink.Addr) error {
		if config.VRRPVIPIdentity(addr.IPNet.String()) == config.VRRPVIPIdentity(vip2) {
			return errors.New("fail vip2")
		}
		return nil
	}

	oldGARP, oldNA, oldProbe := garpBurstFn, naBurstFn, arpProbeFn
	t.Cleanup(func() { garpBurstFn, naBurstFn, arpProbeFn = oldGARP, oldNA, oldProbe })
	var garpMu sync.Mutex
	var announced []string
	sentCh := make(chan struct{}, 4)
	garpBurstFn = func(_ string, ip net.IP, _ int, _ l2announce.BurstStillValid) error {
		garpMu.Lock()
		announced = append(announced, ip.String())
		garpMu.Unlock()
		sentCh <- struct{}{}
		return nil
	}
	naBurstFn = func(string, net.IP, int, l2announce.BurstStillValid) error { return nil }
	arpProbeFn = func(string, net.IP, net.IP) error { return nil }

	// Partial reconcile failure while GARP is suppressed records vip2 debt.
	m.ReconcileVIPs()
	if !vi.hasReconcileRepairDebt() {
		t.Fatal("precondition: expected repair debt on vip2")
	}

	// Lifting GARP suppression triggers full-set sendGARP(true); it MUST skip
	// vip2 and announce only confirmed-present vip1.
	m.SetGARPSuppression(1, false)
	select {
	case <-sentCh:
	case <-time.After(2 * time.Second):
		t.Fatal("SetGARPSuppression(false) did not announce confirmed-present vip1")
	}
	// Wait briefly to confirm no second announcement fires for vip2.
	time.Sleep(20 * time.Millisecond)

	garpMu.Lock()
	got := append([]string(nil), announced...)
	garpMu.Unlock()
	if !vipsEqual(got, []string{"10.96.3.1"}) {
		t.Fatalf("SetGARPSuppression(false) announced %v, want [10.96.3.1] only (vip2 is missing)", got)
	}
}

func TestReconcileVIPAllFailedFencesInFlightBecomeMasterGARP_19896(t *testing.T) {
	const iface = "reth19896-fence"
	const vip1 = "10.96.4.1/24"

	vi := newInstance(Instance{
		Interface:        iface,
		GroupID:          101,
		Priority:         200,
		GARPCount:        1,
		VirtualAddresses: []string{vip1},
	}, &net.Interface{Name: iface, Index: 1}, make(chan VRRPEvent, 8), nil)
	vi.setState(StateBackup)
	vi.linkByNameFn = func(name string) (netlink.Link, error) { return fiveZeroEightTwoLink(name), nil }
	vi.addrDelFn = func(netlink.Link, *netlink.Addr) error { return nil }
	var failAdd atomic.Bool
	vi.addrAddFn = func(netlink.Link, *netlink.Addr) error {
		if failAdd.Load() {
			return errors.New("re-add failed")
		}
		return nil
	}

	oldSend, oldGARP, oldNA, oldProbe := sendPacketFn, garpBurstFn, naBurstFn, arpProbeFn
	t.Cleanup(func() {
		sendPacketFn, garpBurstFn, naBurstFn, arpProbeFn = oldSend, oldGARP, oldNA, oldProbe
	})
	sendPacketFn = func(*vrrpInstance, *VRRPPacket, bool) error { return nil }
	var cbMu sync.Mutex
	var stillValid l2announce.BurstStillValid
	gotCB := make(chan struct{}, 1)
	garpBurstFn = func(_ string, _ net.IP, _ int, valid l2announce.BurstStillValid) error {
		cbMu.Lock()
		stillValid = valid
		cbMu.Unlock()
		select {
		case gotCB <- struct{}{}:
		default:
		}
		return nil
	}
	naBurstFn = func(string, net.IP, int, l2announce.BurstStillValid) error { return nil }
	arpProbeFn = func(string, net.IP, net.IP) error { return nil }

	if !vi.becomeMaster() {
		t.Fatal("precondition: becomeMaster failed")
	}
	select {
	case <-gotCB:
	case <-time.After(2 * time.Second):
		t.Fatal("becomeMaster GARP did not fire")
	}
	cbMu.Lock()
	validBefore := stillValid()
	cbMu.Unlock()
	if !validBefore {
		t.Fatal("precondition: becomeMaster burst callback should be valid before reconcile failure")
	}

	// Now all VIP re-adds fail in reconcileVIP: the epoch bump MUST fence the
	// detached 50ms follow-up burst callback from becomeMaster.
	failAdd.Store(true)
	vi.reconcileVIP()

	cbMu.Lock()
	validAfter := stillValid()
	cbMu.Unlock()
	if validAfter {
		t.Fatal("full-fail reconcileVIP did not fence in-flight becomeMaster GARP follow-up callback")
	}
}

func TestReconcileVIPRepairRunsWhenFamilySocketFails_19896(t *testing.T) {
	const iface = "reth19896-famsock"
	const v4VIP1 = "10.96.5.1/24"
	const v4VIP2 = "10.96.5.2/24"
	const v6VIP = "2001:db8:9605::1/64"

	m, _ := newTestManagerNoNetwork()
	defer stopManagerForTest(m)

	key := instanceKey{iface: iface, groupID: 101}
	vi := seedRunningInstance(m, key, Instance{
		Interface:        iface,
		GroupID:          101,
		Priority:         200,
		GARPCount:        1,
		VirtualAddresses: []string{v4VIP1, v4VIP2},
	}, 1)
	vi.setState(StateMaster)
	vi.linkByNameFn = func(name string) (netlink.Link, error) { return fiveZeroEightTwoLink(name), nil }
	vi.addrDelFn = func(netlink.Link, *netlink.Addr) error { return nil }

	var failVIP2 atomic.Bool
	failVIP2.Store(true)
	vi.addrAddFn = func(_ netlink.Link, addr *netlink.Addr) error {
		if failVIP2.Load() && config.VRRPVIPIdentity(addr.IPNet.String()) == config.VRRPVIPIdentity(v4VIP2) {
			return errors.New("fail v4VIP2")
		}
		return nil
	}
	oldGARP, oldNA, oldProbe := garpBurstFn, naBurstFn, arpProbeFn
	t.Cleanup(func() { garpBurstFn, naBurstFn, arpProbeFn = oldGARP, oldNA, oldProbe })
	garpBurstFn = func(string, net.IP, int, l2announce.BurstStillValid) error { return nil }
	naBurstFn = func(string, net.IP, int, l2announce.BurstStillValid) error { return nil }
	arpProbeFn = func(string, net.IP, net.IP) error { return nil }

	// Step 1: create repair debt on v4VIP2.
	m.ReconcileVIPs()
	if !vi.hasReconcileRepairDebt() {
		t.Fatal("precondition: expected repair debt on v4VIP2")
	}

	// Step 2: v4VIP2 recovers, while desired also attempts to add an IPv6 VIP
	// whose family-socket open fails (!vipSocketsReady). Existing v4 repair
	// debt MUST still be retried and cleared.
	failVIP2.Store(false)
	m.ensureVIPFamilySockets = func(*vrrpInstance, []string) error {
		return errors.New("ipv6 socket open failed")
	}
	if err := m.UpdateInstances([]*Instance{{
		Interface:        iface,
		GroupID:          101,
		Priority:         200,
		GARPCount:        1,
		VirtualAddresses: []string{v4VIP1, v4VIP2, v6VIP},
	}}); err != nil {
		t.Fatalf("UpdateInstances with failing new family socket: %v", err)
	}
	if vi.hasReconcileRepairDebt() {
		t.Fatal("retryReconcileVIPRepair was skipped on !vipSocketsReady branch; v4VIP2 debt still set")
	}
}

func TestReconcileVIPRepairSuppressedOnDemotion_19896(t *testing.T) {
	const iface = "reth19896-demote"
	const vip1 = "10.96.2.1/24"
	const vip2 = "10.96.2.2/24"

	vi := newInstance(Instance{
		Interface:        iface,
		GroupID:          101,
		Priority:         200,
		GARPCount:        1,
		VirtualAddresses: []string{vip1, vip2},
	}, &net.Interface{Name: iface, Index: 1}, make(chan VRRPEvent, 8), nil)
	vi.setState(StateMaster)
	vi.linkByNameFn = func(name string) (netlink.Link, error) { return fiveZeroEightTwoLink(name), nil }

	var deleted []string
	var delMu sync.Mutex
	vi.addrDelFn = func(_ netlink.Link, addr *netlink.Addr) error {
		delMu.Lock()
		deleted = append(deleted, config.VRRPVIPIdentity(addr.IPNet.String()))
		delMu.Unlock()
		return nil
	}

	// Step 1: create repair debt on vip2.
	vi.addrAddFn = func(_ netlink.Link, addr *netlink.Addr) error {
		if config.VRRPVIPIdentity(addr.IPNet.String()) == config.VRRPVIPIdentity(vip2) {
			return errors.New("fail vip2")
		}
		return nil
	}
	oldGARP, oldNA, oldProbe := garpBurstFn, naBurstFn, arpProbeFn
	t.Cleanup(func() { garpBurstFn, naBurstFn, arpProbeFn = oldGARP, oldNA, oldProbe })
	var garpCalls atomic.Int32
	garpBurstFn = func(string, net.IP, int, l2announce.BurstStillValid) error {
		garpCalls.Add(1)
		return nil
	}
	naBurstFn = func(string, net.IP, int, l2announce.BurstStillValid) error { return nil }
	arpProbeFn = func(string, net.IP, net.IP) error { return nil }

	vi.reconcileVIP()
	if !vi.hasReconcileRepairDebt() {
		t.Fatal("precondition: expected repair debt after partial failure")
	}

	// Step 2: race demotion mid-retry; retry must roll back, clear debt, and emit no GARP.
	garpCalls.Store(0)
	vi.addrAddFn = func(_ netlink.Link, _ *netlink.Addr) error {
		vi.setState(StateBackup)
		return nil
	}
	if err := vi.retryReconcileVIPRepair(); err != nil {
		t.Fatalf("retryReconcileVIPRepair on demotion: %v", err)
	}
	if garpCalls.Load() != 0 {
		t.Fatalf("GARP emitted %d times after racing demotion, want 0", garpCalls.Load())
	}
	if vi.hasReconcileRepairDebt() || vi.vipReconcileDiverged.Load() {
		t.Fatal("repair debt must clear on demotion")
	}
	delMu.Lock()
	gotDeleted := append([]string(nil), deleted...)
	delMu.Unlock()
	if !vipsEqual(gotDeleted, []string{config.VRRPVIPIdentity(vip2)}) {
		t.Fatalf("rolled back VIPs = %v, want [%s]", gotDeleted, config.VRRPVIPIdentity(vip2))
	}

	// Also verify normal becomeBackup clears repair debt.
	vi.setState(StateMaster)
	vi.vipMu.Lock()
	vi.setReconcileRepairDebtLocked([]string{vip2})
	vi.vipMu.Unlock()
	md := time.NewTimer(time.Hour)
	adv := time.NewTimer(time.Hour)
	defer md.Stop()
	defer adv.Stop()
	if err := vi.becomeBackup(md, adv); err != nil {
		t.Fatalf("becomeBackup: %v", err)
	}
	if vi.hasReconcileRepairDebt() || vi.vipReconcileDiverged.Load() {
		t.Fatal("becomeBackup must clear reconcile repair debt")
	}
}
