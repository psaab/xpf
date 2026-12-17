package vrrp

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
)

// #20692: When resignation VIP deletion exhausts all retries on a removed
// MASTER, UpdateInstances must retain the failed VIP withdrawal, surface it
// in Status/PendingVIPRemovals, clean it up on subsequent reconcile once
// netlink recovers, and never delete a VIP reassigned to a live owner.
func TestRemovedMasterFailedVIPRemovalRetainedAndReconciled(t *testing.T) {
	m := NewManager()
	m.resolveIface = func(name string) (*net.Interface, error) {
		return &net.Interface{Name: name, Index: 11, MTU: 1500}, nil
	}
	m.openInstanceSocket = func(*vrrpInstance) error { return nil }
	m.runInstance = func(vi *vrrpInstance) {}

	var delCalls atomic.Int32
	var failDel atomic.Bool
	failDel.Store(true)

	vi := newInstance(Instance{
		Interface:         "eth0",
		GroupID:           10,
		Family:            "inet",
		Priority:          200,
		AdvertiseInterval: 1000,
		VirtualAddresses:  []string{"10.10.0.1/24"},
	}, &net.Interface{Name: "eth0", Index: 11, MTU: 1500}, m.eventCh, nil)
	vi.vipReconcileBackoff = time.Millisecond
	vi.suppressGARP.Store(true)
	vi.linkByNameFn = func(name string) (netlink.Link, error) {
		return &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: name, Index: 11}}, nil
	}
	vi.addrDelFn = func(_ netlink.Link, _ *netlink.Addr) error {
		delCalls.Add(1)
		if failDel.Load() {
			return errors.New("transient netlink delete failure")
		}
		return nil
	}

	masterReady := make(chan struct{})
	vi.setState(StateMaster)
	go func() {
		defer close(vi.stopped)
		masterDown := time.NewTimer(time.Hour)
		defer masterDown.Stop()
		advert := time.NewTimer(time.Hour)
		defer advert.Stop()
		close(masterReady)
		for {
			if vi.stepMaster(masterDown, advert) {
				return
			}
		}
	}()
	<-masterReady

	key := instanceKey{iface: "eth0", groupID: 10, family: "inet"}
	m.mu.Lock()
	m.instances[key] = vi
	m.mu.Unlock()

	// Remove the MASTER from desired config while all 6 resignation deletes fail.
	if err := m.UpdateInstances(nil); err != nil {
		t.Fatalf("UpdateInstances(nil): %v", err)
	}
	if got := delCalls.Load(); got < int32(vipRemoveReconcileMax+1) {
		t.Fatalf("expected at least %d delete attempts during resignation, got %d", vipRemoveReconcileMax+1, got)
	}
	pending := m.PendingVIPRemovals()
	if len(pending) != 1 || pending[0].Interface != "eth0" || pending[0].VIP != "10.10.0.1/24" {
		t.Fatalf("PendingVIPRemovals = %+v, want 1 pending eth0 10.10.0.1/24", pending)
	}
	if status := m.Status(); !strings.Contains(status, "pending-vip-removal eth0 10.10.0.1/24") {
		t.Fatalf("Status missing pending-vip-removal line:\n%s", status)
	}

	// Recover netlink and reconcile empty desired state -> VIP cleaned up.
	failDel.Store(false)
	if err := m.UpdateInstances(nil); err != nil {
		t.Fatalf("second UpdateInstances(nil): %v", err)
	}
	if pending := m.PendingVIPRemovals(); len(pending) != 0 {
		t.Fatalf("PendingVIPRemovals after recovery = %+v, want empty", pending)
	}

	// Reassignment control: a pending VIP now owned by a live replacement
	// must NOT be deleted and must clear from pending debt.
	delCalls.Store(0)
	ck, _ := vipClaimKeyFor("eth0", "10.10.0.2/24")
	m.mu.Lock()
	m.pendingVIPRemovals = map[vipClaimKey]*pendingVIPRemovalRecord{
		ck: {
			entry:        PendingVIPRemoval{Interface: "eth0", VIP: "10.10.0.2/24", GroupID: 10, Family: "inet", Err: "stale"},
			linkByNameFn: vi.linkByNameFn,
			addrDelFn:    vi.addrDelFn,
		},
	}
	m.mu.Unlock()
	if err := m.UpdateInstances([]*Instance{{
		Interface:        "eth0",
		GroupID:          11,
		Family:           "inet",
		Priority:         200,
		VirtualAddresses: []string{"10.10.0.2/24"},
	}}); err != nil {
		t.Fatalf("UpdateInstances(reassigned): %v", err)
	}
	if pending := m.PendingVIPRemovals(); len(pending) != 0 {
		t.Fatalf("reassigned VIP still pending: %+v", pending)
	}
	if got := delCalls.Load(); got != 0 {
		t.Fatalf("reassigned VIP must not be deleted, got %d AddrDel calls", got)
	}
}

// #20697: stop() must join any detached BACKUP stale-VIP removal retry before
// returning, and a retired BACKUP must never delete a replacement MASTER's VIP.
func TestRetiredBackupRetryJoinedBeforeReplacementMasterAdd(t *testing.T) {
	var mu sync.Mutex
	var events []string
	record := func(ev string) {
		mu.Lock()
		events = append(events, ev)
		mu.Unlock()
	}

	delEntered := make(chan struct{})
	delRelease := make(chan struct{})

	oldVI := newInstance(Instance{
		Interface:         "eth0",
		GroupID:           20,
		Family:            "inet",
		Priority:          100,
		AdvertiseInterval: 1000,
		VirtualAddresses:  []string{"10.20.0.1/24"},
	}, &net.Interface{Name: "eth0", Index: 21, MTU: 1500}, make(chan VRRPEvent, 8), nil)
	oldVI.vipReconcileBackoff = 5 * time.Millisecond
	oldVI.linkByNameFn = func(name string) (netlink.Link, error) {
		return &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: name, Index: 21}}, nil
	}
	var firstDel atomic.Bool
	oldVI.addrDelFn = func(_ netlink.Link, _ *netlink.Addr) error {
		if firstDel.CompareAndSwap(false, true) {
			close(delEntered)
			<-delRelease
		}
		record("old-del")
		return nil
	}
	oldVI.setState(StateBackup)
	close(oldVI.stopped) // run() already exited

	// Launch detached BACKUP retry and wait until it is inside AddrDel.
	oldVI.scheduleVIPRemoveReconcile()
	<-delEntered

	stopDone := make(chan struct{})
	go func() {
		_ = oldVI.stop()
		close(stopDone)
	}()

	// stop() MUST still be waiting while old AddrDel is blocked.
	select {
	case <-stopDone:
		t.Fatal("stop() returned while detached BACKUP stale-VIP retry was still inside AddrDel (#20697)")
	case <-time.After(30 * time.Millisecond):
	}

	// Release old AddrDel; stop() completes, then replacement MASTER adds VIP.
	close(delRelease)
	<-stopDone
	record("new-add")

	mu.Lock()
	got := append([]string(nil), events...)
	mu.Unlock()
	if len(got) != 2 || got[0] != "old-del" || got[1] != "new-add" {
		t.Fatalf("event order = %v, want [old-del new-add] (#20697)", got)
	}
}

// #20705: AF_BRIDGE RTM_DELLINK (bridge-port detach of a still-live netdev)
// must NOT mark a tracked VRRP interface down or lower effective priority,
// while AF_UNSPEC RTM_DELLINK must still mark down and a later NEWLINK recover.
func TestTrackWatcherIgnoresAFBridgeDellinkForLiveLink(t *testing.T) {
	m := NewManager()
	var linkUp atomic.Bool
	linkUp.Store(true)
	m.linkState = func(name string) (bool, error) {
		return linkUp.Load(), nil
	}

	linkCh := make(chan netlink.LinkUpdate, 16)
	m.subscribeLinks = func(ch chan<- netlink.LinkUpdate, done <-chan struct{}) error {
		go func() {
			for {
				select {
				case <-done:
					return
				case u := <-linkCh:
					select {
					case ch <- u:
					case <-done:
						return
					}
				}
			}
		}()
		return nil
	}

	vi := newInstance(Instance{
		Interface:         "eth0",
		GroupID:           30,
		Family:            "inet",
		Priority:          200,
		TrackInterface:    "ge-0-0-0",
		TrackPriorityCost: 50,
	}, &net.Interface{Name: "eth0", Index: 31, MTU: 1500}, m.eventCh, nil)
	close(vi.stopped) // test only exercises Manager link watcher, not vi.run()
	key := instanceKey{iface: "eth0", groupID: 30, family: "inet"}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := m.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer m.Stop()

	m.mu.Lock()
	m.instances[key] = vi
	m.linkNames[5] = "ge-0-0-0"
	m.ensureLinkWatcherLocked()
	m.mu.Unlock()

	mkLink := func(idx int, name string, operUp bool) netlink.Link {
		oper := netlink.LinkOperState(netlink.OperDown)
		flags := net.Flags(0)
		if operUp {
			oper = netlink.LinkOperState(netlink.OperUp)
			flags = net.FlagUp
		}
		return &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{
			Index:     idx,
			Name:      name,
			OperState: oper,
			Flags:     flags,
		}}
	}

	waitSentinel := func(idx int, name string) {
		t.Helper()
		linkCh <- netlink.LinkUpdate{
			IfInfomsg: nl.IfInfomsg{IfInfomsg: unix.IfInfomsg{Family: unix.AF_UNSPEC}},
			Header:    unix.NlMsghdr{Type: unix.RTM_NEWLINK},
			Link:      mkLink(idx, name, true),
		}
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			m.mu.RLock()
			got := m.linkNames[idx]
			m.mu.RUnlock()
			if got == name {
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for sentinel %s", name)
	}

	// 1. Bridge-port detach: AF_BRIDGE RTM_DELLINK while ge-0-0-0 is still UP.
	linkCh <- netlink.LinkUpdate{
		IfInfomsg: nl.IfInfomsg{IfInfomsg: unix.IfInfomsg{Family: unix.AF_BRIDGE}},
		Header:    unix.NlMsghdr{Type: unix.RTM_DELLINK},
		Link:      mkLink(5, "ge-0-0-0", true),
	}
	waitSentinel(90, "sentinel-bridge")

	if _, eff, down := vi.prioritySnapshot(); down || eff != 200 {
		t.Fatalf("after AF_BRIDGE RTM_DELLINK: trackDown=%v effective=%d, want false/200 (#20705)", down, eff)
	}
	m.mu.RLock()
	cached := m.linkNames[5]
	m.mu.RUnlock()
	if cached != "ge-0-0-0" {
		t.Fatalf("AF_BRIDGE RTM_DELLINK evicted linkNames[5]=%q, want ge-0-0-0", cached)
	}

	// 2. Real AF_UNSPEC RTM_DELLINK marks tracked link down and subtracts cost.
	linkUp.Store(false)
	linkCh <- netlink.LinkUpdate{
		IfInfomsg: nl.IfInfomsg{IfInfomsg: unix.IfInfomsg{Family: unix.AF_UNSPEC}},
		Header:    unix.NlMsghdr{Type: unix.RTM_DELLINK},
		Link:      mkLink(5, "ge-0-0-0", false),
	}
	waitSentinel(91, "sentinel-del")

	if _, eff, down := vi.prioritySnapshot(); !down || eff != 150 {
		t.Fatalf("after AF_UNSPEC RTM_DELLINK: trackDown=%v effective=%d, want true/150", down, eff)
	}

	// 3. Subsequent AF_UNSPEC RTM_NEWLINK recovers priority.
	linkUp.Store(true)
	linkCh <- netlink.LinkUpdate{
		IfInfomsg: nl.IfInfomsg{IfInfomsg: unix.IfInfomsg{Family: unix.AF_UNSPEC}},
		Header:    unix.NlMsghdr{Type: unix.RTM_NEWLINK},
		Link:      mkLink(5, "ge-0-0-0", true),
	}
	waitSentinel(92, "sentinel-up")

	if _, eff, down := vi.prioritySnapshot(); down || eff != 200 {
		t.Fatalf("after AF_UNSPEC RTM_NEWLINK recovery: trackDown=%v effective=%d, want false/200", down, eff)
	}
}

// #20899: stop() must join receiverAfPacket before closing afPacketFD so a
// receiver descheduled between its stopCh check and recvmsg cannot issue
// recvmsg against a closed or reused file descriptor.
func TestStopJoinsAfPacketReceiverBeforeClosingFD(t *testing.T) {
	recvEntered := make(chan struct{})
	recvRelease := make(chan struct{})
	var closeCalled atomic.Bool
	var orderMu sync.Mutex
	var order []string
	record := func(s string) {
		orderMu.Lock()
		order = append(order, s)
		orderMu.Unlock()
	}

	origRecv := afPacketRecvmsg
	origClose := afPacketClose
	t.Cleanup(func() {
		afPacketRecvmsg = origRecv
		afPacketClose = origClose
	})

	var enteredOnce sync.Once
	afPacketRecvmsg = func(fd int, _ []byte, _ []byte, _ int) (int, int, int, unix.Sockaddr, error) {
		enteredOnce.Do(func() { close(recvEntered) })
		<-recvRelease
		record("recv-exit")
		return 0, 0, 0, nil, unix.EAGAIN
	}
	afPacketClose = func(fd int) error {
		closeCalled.Store(true)
		record("fd-close")
		return nil
	}

	vi := newInstance(Instance{
		Interface:         "eth0",
		GroupID:           40,
		Family:            "inet",
		Priority:          200,
		AdvertiseInterval: 1000,
		VirtualAddresses:  []string{"10.40.0.1/24"},
	}, &net.Interface{Name: "eth0", Index: 41, MTU: 1500}, make(chan VRRPEvent, 16), nil)
	vi.afPacketFD = 777
	vi.suppressGARP.Store(true)
	installFakeVIPNetlink(vi)

	go vi.run()
	<-recvEntered

	stopDone := make(chan struct{})
	go func() {
		_ = vi.stop()
		close(stopDone)
	}()

	// FD must NOT be closed while receiverAfPacket is still inside recvmsg.
	select {
	case <-stopDone:
		t.Fatal("stop() returned before receiverAfPacket exited (#20899)")
	case <-time.After(30 * time.Millisecond):
	}
	if closeCalled.Load() {
		t.Fatal("afPacketClose called before receiverAfPacket exited (#20899)")
	}

	close(recvRelease)
	<-stopDone

	if !closeCalled.Load() {
		t.Fatal("afPacketClose was never called after receiverAfPacket exited")
	}
	orderMu.Lock()
	got := append([]string(nil), order...)
	orderMu.Unlock()
	if len(got) < 2 || got[len(got)-2] != "recv-exit" || got[len(got)-1] != "fd-close" {
		t.Fatalf("shutdown order = %v, want recv-exit before fd-close (#20899)", got)
	}
}

// #20899 + #20237: stop() on an idle MASTER whose AF_PACKET socket has no
// incoming traffic and no SO_RCVTIMEO must wake receiverAfPacket via the wakeup
// pipe in << 100ms, still closing afPacketFD strictly after receiver exit.
func TestStopWakesIdleAfPacketReceiverPromptlyWithoutSO_RCVTIMEO(t *testing.T) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("socketpair: %v", err)
	}
	t.Cleanup(func() { _ = unix.Close(fds[1]) })

	var closeCalled atomic.Bool
	origClose := afPacketClose
	t.Cleanup(func() { afPacketClose = origClose })
	afPacketClose = func(fd int) error {
		closeCalled.Store(true)
		return unix.Close(fd)
	}

	vi := newInstance(Instance{
		Interface:         "eth0",
		GroupID:           41,
		Family:            "inet",
		Priority:          200,
		AdvertiseInterval: 30,
		VirtualAddresses:  []string{"10.41.0.1/24"},
	}, &net.Interface{Name: "eth0", Index: 42, MTU: 1500}, make(chan VRRPEvent, 16), nil)
	vi.afPacketFD = fds[0]
	vi.initAfPacketWakePipe()
	if !vi.afPacketWake.active {
		t.Fatal("expected wakeup pipe active")
	}
	vi.suppressGARP.Store(true)
	installFakeVIPNetlink(vi)

	go vi.run()
	// Give receiverAfPacket time to enter unix.Poll on the idle socketpair.
	time.Sleep(15 * time.Millisecond)

	start := time.Now()
	if err := vi.stop(); err != nil {
		t.Fatalf("vi.stop() returned error: %v", err)
	}
	elapsed := time.Since(start)
	if elapsed > 100*time.Millisecond {
		t.Fatalf("idle vi.stop() took %v, want << 100ms (#20899)", elapsed)
	}
	if !closeCalled.Load() {
		t.Fatal("afPacketClose was not called after receiverAfPacket exited (#20899)")
	}
}
