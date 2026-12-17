package daemon

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/dataplane"
	"github.com/psaab/xpf/pkg/forwarding"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
)

func mkForwardingTestLink20705(idx int, name string, up bool) netlink.Link {
	attrs := netlink.LinkAttrs{Index: idx, Name: name}
	if up {
		attrs.OperState = netlink.OperUp
		attrs.RawFlags = unix.IFF_LOWER_UP
		attrs.Flags = net.FlagUp
	} else {
		attrs.OperState = netlink.OperDown
	}
	return &netlink.Dummy{LinkAttrs: attrs}
}

// TestForwardingLinkHealthIgnoresAFBridgeDelLinkForLivePort20705 pins #20705:
// an AF_BRIDGE RTM_DELLINK (bridge-port detach of a still-live netdev) must
// NOT mark a forwarding-group member down or push a down transition before any
// subsequent RTM_NEWLINK, must skip kernel lookups for non-member bridge ports,
// must still observe real carrier loss when re-querying a matched port, and
// must preserve genuine AF_UNSPEC RTM_DELLINK down + RTM_NEWLINK recovery.
func TestForwardingLinkHealthIgnoresAFBridgeDelLinkForLivePort20705(t *testing.T) {
	var (
		mu        sync.Mutex
		links     = []netlink.Link{mkForwardingTestLink20705(5, "ge-0-0-0", true)}
		listCalls atomic.Int32
		pushCount atomic.Int32
		lastSpec  forwarding.ProgramDataplaneSpec
	)

	mgr := forwarding.NewManager()
	mgr.SetDataplaneHooks(
		func(spec forwarding.ProgramDataplaneSpec) {
			mu.Lock()
			lastSpec = spec
			mu.Unlock()
			pushCount.Add(1)
		},
		nil,
		nil,
	)
	if err := mgr.ApplyConfig(forwarding.ProgramConfig{
		Groups: []forwarding.GroupSpec{{
			Name: "wan",
			Members: []forwarding.MemberSpec{
				{Name: "isp-a", Interface: "ge-0/0/0.0", NextHop: netip.MustParseAddr("192.0.2.1"), Weight: 100},
			},
		}},
		Policies: []forwarding.PolicySpec{{
			Name:       "steer",
			Interfaces: []string{"ge-0/0/1.0"},
			Terms:      []forwarding.TermSpec{{Name: "t1", Group: "wan"}},
		}},
	}); err != nil {
		t.Fatalf("ApplyConfig: %v", err)
	}

	d := &Daemon{
		linkStateList: func() ([]netlink.Link, error) {
			listCalls.Add(1)
			mu.Lock()
			defer mu.Unlock()
			out := make([]netlink.Link, len(links))
			copy(out, links)
			return out, nil
		},
	}
	d.fwdMgr.Store(mgr)

	memberLive := func() bool {
		spec := mgr.DataplaneSpec()
		if len(spec.Groups) != 1 || len(spec.Groups[0].Members) != 1 {
			t.Fatalf("unexpected dataplane spec: %+v", spec)
		}
		return spec.Groups[0].Members[0].Live
	}

	// Seed initial UP state via link census so health is known-up.
	d.syncForwardingLinkHealthWithConfig(mgr, nil)
	if !memberLive() {
		t.Fatal("expected member Live=true after initial UP census")
	}

	// 1. Drive the #20346/#20705 AF_BRIDGE sequence through the real
	// runTransitGateLinkSubscription path WITHOUT any subsequent RTM_NEWLINK
	// for ge-0-0-0: OnGap runs once at subscribe (1 lookup, 0 pushes), then
	// unrelated br-port9 detach (0 lookups, 0 pushes), then live ge-0-0-0
	// AF_BRIDGE RTM_DELLINK (1 lookup, 0 pushes, stays Live=true).
	pushesBefore := pushCount.Load()
	listsBefore := listCalls.Load()
	d.transitGateLinkSubscribe = func(ch chan<- netlink.LinkUpdate, _ <-chan struct{}, _ func(error)) error {
		go func() {
			ch <- netlink.LinkUpdate{
				IfInfomsg: nl.IfInfomsg{IfInfomsg: unix.IfInfomsg{Family: unix.AF_BRIDGE}},
				Header:    unix.NlMsghdr{Type: unix.RTM_DELLINK},
				Link:      mkForwardingTestLink20705(77, "br-port9", true),
			}
			ch <- netlink.LinkUpdate{
				IfInfomsg: nl.IfInfomsg{IfInfomsg: unix.IfInfomsg{Family: unix.AF_BRIDGE}},
				Header:    unix.NlMsghdr{Type: unix.RTM_DELLINK},
				Link:      mkForwardingTestLink20705(5, "ge-0-0-0", true),
			}
			close(ch)
		}()
		return nil
	}
	if !d.runTransitGateLinkSubscription(context.Background(), make(chan string, 1)) {
		t.Fatal("expected runTransitGateLinkSubscription to return retry=true on closed stream")
	}
	if !memberLive() {
		t.Fatal("AF_BRIDGE RTM_DELLINK marked live forwarding member down before any NEWLINK (#20705)")
	}
	if got := pushCount.Load(); got != pushesBefore {
		t.Fatalf("AF_BRIDGE RTM_DELLINK on live port triggered %d spurious dataplane pushes, want 0 (#20705)", got-pushesBefore)
	}
	// 1 lookup from initial OnGap resync + 1 lookup for matched ge-0-0-0 (0 for unrelated br-port9).
	if got := listCalls.Load(); got != listsBefore+2 {
		t.Fatalf("link lookup count across OnGap + unrelated + matched AF_BRIDGE = %d, want 2 (#20705)", got-listsBefore)
	}

	// Drive remaining deterministic state transitions through transitGateWatch.OnEvent.
	watch := d.transitGateWatch(make(chan string, 1))

	// 2. Unrelated bridge port detach directly on OnEvent triggers zero lookups.
	listsBefore = listCalls.Load()
	watch.OnEvent(netlink.LinkUpdate{
		IfInfomsg: nl.IfInfomsg{IfInfomsg: unix.IfInfomsg{Family: unix.AF_BRIDGE}},
		Header:    unix.NlMsghdr{Type: unix.RTM_DELLINK},
		Link:      mkForwardingTestLink20705(78, "br-port10", true),
	})
	if got := listCalls.Load(); got != listsBefore {
		t.Fatalf("unrelated AF_BRIDGE RTM_DELLINK triggered %d lookups, want 0", got-listsBefore)
	}

	// 3. AF_BRIDGE event when physical carrier actually dropped: re-query
	// detects down state and withdraws the member.
	mu.Lock()
	links = []netlink.Link{mkForwardingTestLink20705(5, "ge-0-0-0", false)}
	mu.Unlock()
	watch.OnEvent(netlink.LinkUpdate{
		IfInfomsg: nl.IfInfomsg{IfInfomsg: unix.IfInfomsg{Family: unix.AF_BRIDGE}},
		Header:    unix.NlMsghdr{Type: unix.RTM_DELLINK},
		Link:      mkForwardingTestLink20705(5, "ge-0-0-0", true),
	})
	if memberLive() {
		t.Fatal("AF_BRIDGE event with down kernel carrier left member Live=true (#20705)")
	}

	// 4. Recovery via AF_UNSPEC RTM_NEWLINK restores Live=true.
	mu.Lock()
	links = []netlink.Link{mkForwardingTestLink20705(5, "ge-0-0-0", true)}
	mu.Unlock()
	watch.OnEvent(netlink.LinkUpdate{
		IfInfomsg: nl.IfInfomsg{IfInfomsg: unix.IfInfomsg{Family: unix.AF_UNSPEC}},
		Header:    unix.NlMsghdr{Type: unix.RTM_NEWLINK},
		Link:      mkForwardingTestLink20705(5, "ge-0-0-0", true),
	})
	if !memberLive() {
		t.Fatal("AF_UNSPEC RTM_NEWLINK did not restore member to Live=true")
	}

	// 5. Genuine AF_UNSPEC RTM_DELLINK marks member down unconditionally (even
	// if link attrs still carry OperUp), and a later AF_UNSPEC RTM_NEWLINK
	// recovers it.
	watch.OnEvent(netlink.LinkUpdate{
		IfInfomsg: nl.IfInfomsg{IfInfomsg: unix.IfInfomsg{Family: unix.AF_UNSPEC}},
		Header:    unix.NlMsghdr{Type: unix.RTM_DELLINK},
		Link:      mkForwardingTestLink20705(5, "ge-0-0-0", true),
	})
	if memberLive() {
		t.Fatal("genuine AF_UNSPEC RTM_DELLINK left forwarding member Live=true (#20705)")
	}
	mu.Lock()
	pushedDown := lastSpec.Groups[0].Members[0].Live
	mu.Unlock()
	if pushedDown {
		t.Fatal("dataplane push after genuine AF_UNSPEC RTM_DELLINK still had Live=true")
	}

	watch.OnEvent(netlink.LinkUpdate{
		IfInfomsg: nl.IfInfomsg{IfInfomsg: unix.IfInfomsg{Family: unix.AF_UNSPEC}},
		Header:    unix.NlMsghdr{Type: unix.RTM_NEWLINK},
		Link:      mkForwardingTestLink20705(5, "ge-0-0-0", true),
	})
	if !memberLive() {
		t.Fatal("AF_UNSPEC RTM_NEWLINK after genuine delete did not recover member to Live=true")
	}
}

// TestForwardingLinkHealthAFBridgeTransientLookupErrorPreservesLive20705 verifies
// that a transient kernel lookup error during AF_BRIDGE carrier re-query does
// not flap a live forwarding member down.
func TestForwardingLinkHealthAFBridgeTransientLookupErrorPreservesLive20705(t *testing.T) {
	mgr := forwarding.NewManager()
	if err := mgr.ApplyConfig(forwarding.ProgramConfig{
		Groups: []forwarding.GroupSpec{{
			Name: "wan",
			Members: []forwarding.MemberSpec{
				{Name: "isp-a", Interface: "ge-0/0/0.0", NextHop: netip.MustParseAddr("192.0.2.1"), Weight: 100},
			},
		}},
	}); err != nil {
		t.Fatalf("ApplyConfig: %v", err)
	}
	mgr.SetLinkHealth("ge-0/0/0.0", true)

	d := &Daemon{
		linkStateList: func() ([]netlink.Link, error) {
			return nil, errors.New("transient netlink error")
		},
	}
	d.fwdMgr.Store(mgr)

	d.updateForwardingLinkHealth(netlink.LinkUpdate{
		IfInfomsg: nl.IfInfomsg{IfInfomsg: unix.IfInfomsg{Family: unix.AF_BRIDGE}},
		Header:    unix.NlMsghdr{Type: unix.RTM_DELLINK},
		Link:      mkForwardingTestLink20705(5, "ge-0-0-0", true),
	})

	if !mgr.DataplaneSpec().Groups[0].Members[0].Live {
		t.Fatal("transient netlink lookup error on AF_BRIDGE RTM_DELLINK flapped live member down (#20705)")
	}
}

// TestTransitGateLinkWatchIgnoresAFBridgeDelLinkWake20705 verifies that
// transitGateWatch does not spuriously wake the transit gate loop on
// AF_BRIDGE RTM_DELLINK while preserving wakes on genuine AF_UNSPEC RTM_DELLINK.
func TestTransitGateLinkWatchIgnoresAFBridgeDelLinkWake20705(t *testing.T) {
	if isPhysicalLinkDelete(netlink.LinkUpdate{
		IfInfomsg: nl.IfInfomsg{IfInfomsg: unix.IfInfomsg{Family: unix.AF_BRIDGE}},
		Header:    unix.NlMsghdr{Type: unix.RTM_DELLINK},
	}) {
		t.Fatal("isPhysicalLinkDelete returned true for AF_BRIDGE RTM_DELLINK (#20705)")
	}
	if !isPhysicalLinkDelete(netlink.LinkUpdate{
		IfInfomsg: nl.IfInfomsg{IfInfomsg: unix.IfInfomsg{Family: unix.AF_UNSPEC}},
		Header:    unix.NlMsghdr{Type: unix.RTM_DELLINK},
	}) {
		t.Fatal("isPhysicalLinkDelete returned false for AF_UNSPEC RTM_DELLINK")
	}
	if isPhysicalLinkDelete(netlink.LinkUpdate{
		IfInfomsg: nl.IfInfomsg{IfInfomsg: unix.IfInfomsg{Family: unix.AF_UNSPEC}},
		Header:    unix.NlMsghdr{Type: unix.RTM_NEWLINK},
	}) {
		t.Fatal("isPhysicalLinkDelete returned true for AF_UNSPEC RTM_NEWLINK")
	}

	d, rt, _, _ := newOpenGate9848(t)
	rt.readComplete = make(chan struct{})
	rt.secondReadComplete = make(chan struct{})
	rt.eventReadComplete = make(chan struct{})
	updatesReady := make(chan struct{})
	updateCh := make(chan netlink.LinkUpdate, 8)
	d.transitGateLinkSubscribe = func(ch chan<- netlink.LinkUpdate, done <-chan struct{}, _ func(error)) error {
		close(updatesReady)
		go func() {
			for {
				select {
				case <-done:
					return
				case u := <-updateCh:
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
	d.transitGateLinkResubBackoff = time.Millisecond

	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	oldInterval := transitGateTickInterval
	transitGateTickInterval = time.Hour
	t.Cleanup(func() { transitGateTickInterval = oldInterval })
	d.startTransitGateLoop(ctx, &wg)
	d.startTransitGateLinkWatch(ctx, &wg)
	t.Cleanup(func() { cancel(); wg.Wait() })

	select {
	case <-rt.readComplete:
	case <-time.After(time.Second):
		t.Fatal("gate loop did not perform initial census")
	}
	select {
	case <-updatesReady:
	case <-time.After(time.Second):
		t.Fatal("link watcher did not subscribe")
	}
	select {
	case <-rt.secondReadComplete:
	case <-time.After(time.Second):
		t.Fatal("link watcher did not perform initial re-sync")
	}

	// Send AF_BRIDGE RTM_DELLINK: must NOT trigger a 4th gate census wake.
	updateCh <- netlink.LinkUpdate{
		IfInfomsg: nl.IfInfomsg{IfInfomsg: unix.IfInfomsg{Family: unix.AF_BRIDGE}},
		Header:    unix.NlMsghdr{Type: unix.RTM_DELLINK},
		Link:      mkForwardingTestLink20705(5, "ge-0-0-0", true),
	}
	select {
	case <-rt.eventReadComplete:
		t.Fatal("AF_BRIDGE RTM_DELLINK spuriously woke transit gate loop (#20705)")
	case <-time.After(50 * time.Millisecond):
	}

	// Positive control: genuine AF_UNSPEC RTM_DELLINK wakes the gate loop.
	updateCh <- netlink.LinkUpdate{
		IfInfomsg: nl.IfInfomsg{IfInfomsg: unix.IfInfomsg{Family: unix.AF_UNSPEC}},
		Header:    unix.NlMsghdr{Type: unix.RTM_DELLINK},
		Link:      mkForwardingTestLink20705(5, "ge-0-0-0", false),
	}
	select {
	case <-rt.eventReadComplete:
	case <-time.After(time.Second):
		t.Fatal("genuine AF_UNSPEC RTM_DELLINK did not wake transit gate loop")
	}
}

// TestTransitGateLinkWatchAFBridgeDoesNotTriggerRSSReapplyOrClearPending20705
// pins the #20705 defense-in-depth invariant for the RSS key reapplier:
//   - AF_BRIDGE RTM_DELLINK + AF_UNSPEC RTM_NEWLINK at the same ifindex on a
//     cleanly applied tracked NIC must trigger zero ethtool -X calls.
//   - AF_BRIDGE RTM_DELLINK on a tracked NIC with a pending needsApply retry
//     must NOT clear needsApply/retry state.
func TestTransitGateLinkWatchAFBridgeDoesNotTriggerRSSReapplyOrClearPending20705(t *testing.T) {
	type rssCall struct {
		iface string
		key   string
	}
	var (
		callsMu    sync.Mutex
		calls      []rssCall
		failOnce   atomic.Bool
		failedOnce = make(chan struct{}, 1)
		notify     = make(chan rssCall, 32)
	)
	restoreEthtool := dataplane.SetRunEthtoolForTest(func(args ...string) ([]byte, error) {
		if len(args) == 4 && args[0] == "-X" && args[2] == "hkey" {
			if args[1] == "ge-0-0-0" && failOnce.CompareAndSwap(true, false) {
				select {
				case failedOnce <- struct{}{}:
				default:
				}
				return []byte("Device or resource busy\n"), unix.EBUSY
			}
			c := rssCall{iface: args[1], key: args[3]}
			callsMu.Lock()
			calls = append(calls, c)
			callsMu.Unlock()
			select {
			case notify <- c:
			default:
			}
		}
		return nil, nil
	})

	d, _, _, _ := newOpenGate9848(t)
	restoreBackoff := d.rssKeyReapplier().SetRetryBackoffForTest(80*time.Millisecond, 160*time.Millisecond, time.Hour, 4)
	t.Cleanup(restoreBackoff)
	d.rssKeyReapplier().SyncFromApplyResult(&dataplane.ApplyResult{
		RSSHashKeyIfaces: map[string]int{
			"ge-0-0-0": 10,
			"ge-0-0-1": 20,
		},
	})
	resyncCalled := make(chan struct{}, 16)
	restoreList := d.rssKeyReapplier().SetListLinksForTest(func() ([]netlink.Link, error) {
		select {
		case resyncCalled <- struct{}{}:
		default:
		}
		return []netlink.Link{
			&netlink.Device{LinkAttrs: netlink.LinkAttrs{Name: "ge-0-0-0", Index: 10, EncapType: "ether"}},
			&netlink.Device{LinkAttrs: netlink.LinkAttrs{Name: "ge-0-0-1", Index: 20, EncapType: "ether"}},
		}, nil
	})
	t.Cleanup(restoreList)

	eventCh := make(chan netlink.LinkUpdate, 16)
	subscribed := make(chan struct{})
	d.transitGateLinkSubscribe = func(ch chan<- netlink.LinkUpdate, done <-chan struct{}, _ func(error)) error {
		close(subscribed)
		go func() {
			for {
				select {
				case <-done:
					return
				case ev := <-eventCh:
					select {
					case ch <- ev:
					case <-done:
						return
					}
				}
			}
		}()
		return nil
	}
	d.transitGateLinkResubBackoff = time.Millisecond

	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	d.startTransitGateLinkWatch(ctx, &wg)
	t.Cleanup(func() {
		cancel()
		wg.Wait()
		restoreEthtool()
	})

	select {
	case <-subscribed:
	case <-time.After(time.Second):
		t.Fatal("transit-gate link watcher did not subscribe")
	}
	select {
	case <-resyncCalled:
	case <-time.After(time.Second):
		t.Fatal("initial OnGap did not trigger QueueResync")
	}

	waitCall := func(wantIface string) {
		t.Helper()
		deadline := time.After(2 * time.Second)
		for {
			select {
			case c := <-notify:
				if c.iface == wantIface {
					return
				}
			case <-deadline:
				t.Fatalf("timed out waiting for RSS re-apply on %q", wantIface)
			}
		}
	}
	countFor := func(iface string) int {
		callsMu.Lock()
		defer callsMu.Unlock()
		n := 0
		for _, c := range calls {
			if c.iface == iface {
				n++
			}
		}
		return n
	}

	// 1. AF_BRIDGE RTM_DELLINK + AF_UNSPEC RTM_NEWLINK at same ifindex=10 on
	// cleanly applied ge-0-0-0 must trigger ZERO ethtool -X calls. Sentinel
	// ge-0-0-1 ifindex change (20 -> 21) proves both watch + reapplier drained.
	eventCh <- netlink.LinkUpdate{
		IfInfomsg: nl.IfInfomsg{IfInfomsg: unix.IfInfomsg{Family: unix.AF_BRIDGE}},
		Header:    unix.NlMsghdr{Type: unix.RTM_DELLINK},
		Link:      &netlink.Device{LinkAttrs: netlink.LinkAttrs{Name: "ge-0-0-0", Index: 10, EncapType: "ether"}},
	}
	eventCh <- netlink.LinkUpdate{
		IfInfomsg: nl.IfInfomsg{IfInfomsg: unix.IfInfomsg{Family: unix.AF_UNSPEC}},
		Header:    unix.NlMsghdr{Type: unix.RTM_NEWLINK},
		Link:      &netlink.Device{LinkAttrs: netlink.LinkAttrs{Name: "ge-0-0-0", Index: 10, EncapType: "ether"}},
	}
	eventCh <- netlink.LinkUpdate{
		IfInfomsg: nl.IfInfomsg{IfInfomsg: unix.IfInfomsg{Family: unix.AF_UNSPEC}},
		Header:    unix.NlMsghdr{Type: unix.RTM_NEWLINK},
		Link:      &netlink.Device{LinkAttrs: netlink.LinkAttrs{Name: "ge-0-0-1", Index: 21, EncapType: "ether"}},
	}
	waitCall("ge-0-0-1")
	if got := countFor("ge-0-0-0"); got != 0 {
		t.Fatalf("AF_BRIDGE RTM_DELLINK + same-ifindex RTM_NEWLINK triggered %d ethtool -X calls on ge-0-0-0, want 0 (#20705)", got)
	}

	// 2. Pending needsApply preservation: trigger a real rebind (ifindex 10 -> 11)
	// whose first ethtool -X fails with EBUSY (leaving needsApply=true with an
	// 80ms retry timer). Drain via sentinel ge-0-0-1 (21 -> 22) so
	// recordApplyOutcome has definitely persisted retryCount/nextRetry, then
	// send AF_BRIDGE RTM_DELLINK on ge-0-0-0 with NO subsequent RTM_NEWLINK.
	// If AF_BRIDGE wiped needsApply/nextRetry, the automatic retry timer would
	// never fire; preserving it completes the pending ethtool -X on schedule.
	failOnce.Store(true)
	eventCh <- netlink.LinkUpdate{
		IfInfomsg: nl.IfInfomsg{IfInfomsg: unix.IfInfomsg{Family: unix.AF_UNSPEC}},
		Header:    unix.NlMsghdr{Type: unix.RTM_NEWLINK},
		Link:      &netlink.Device{LinkAttrs: netlink.LinkAttrs{Name: "ge-0-0-0", Index: 11, EncapType: "ether"}},
	}
	select {
	case <-failedOnce:
	case <-time.After(2 * time.Second):
		t.Fatal("reapplier did not attempt initial RSS re-apply on ifindex change 10 -> 11")
	}
	eventCh <- netlink.LinkUpdate{
		IfInfomsg: nl.IfInfomsg{IfInfomsg: unix.IfInfomsg{Family: unix.AF_UNSPEC}},
		Header:    unix.NlMsghdr{Type: unix.RTM_NEWLINK},
		Link:      &netlink.Device{LinkAttrs: netlink.LinkAttrs{Name: "ge-0-0-1", Index: 22, EncapType: "ether"}},
	}
	waitCall("ge-0-0-1")

	eventCh <- netlink.LinkUpdate{
		IfInfomsg: nl.IfInfomsg{IfInfomsg: unix.IfInfomsg{Family: unix.AF_BRIDGE}},
		Header:    unix.NlMsghdr{Type: unix.RTM_DELLINK},
		Link:      &netlink.Device{LinkAttrs: netlink.LinkAttrs{Name: "ge-0-0-0", Index: 11, EncapType: "ether"}},
	}
	waitCall("ge-0-0-0")
	if got := countFor("ge-0-0-0"); got != 1 {
		t.Fatalf("ge-0-0-0 RSS re-apply count after AF_BRIDGE detach during pending retry = %d, want 1 (#20705)", got)
	}
}
