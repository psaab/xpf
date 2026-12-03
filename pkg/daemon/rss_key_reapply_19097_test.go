package daemon

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/dataplane"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// #19097: verify the daemon's existing always-on transit-gate link watcher
// re-applies the per-boot RSS hash key when a tracked data interface
// re-registers (new ifindex, DELLINK+NEWLINK, or ENOBUFS resubscribe OnGap
// resync), ignores normal link DOWN/UP flaps at the same ifindex (proven via
// sentinel drain barrier), ignores untracked/removed interfaces, and shuts down
// cleanly without races.
func TestDaemonTransitGateLinkWatchReappliesRSSKeyOnRebind19097(t *testing.T) {
	type rssCall struct {
		iface string
		key   string
	}
	var callsMu sync.Mutex
	var calls []rssCall
	notify := make(chan rssCall, 32)

	restoreEthtool := dataplane.SetRunEthtoolForTest(func(args ...string) ([]byte, error) {
		if len(args) == 4 && args[0] == "-X" && args[2] == "hkey" {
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
	d.rssKeyReapplier().SyncFromApplyResult(&dataplane.ApplyResult{
		RSSHashKeyIfaces: map[string]int{
			"ge-0-0-0": 10,
			"ge-0-0-1": 20,
		},
	})

	var linksMu sync.Mutex
	kernelLinks := []netlink.Link{
		&netlink.Device{LinkAttrs: netlink.LinkAttrs{Name: "ge-0-0-0", Index: 10, EncapType: "ether"}},
		&netlink.Device{LinkAttrs: netlink.LinkAttrs{Name: "ge-0-0-1", Index: 20, EncapType: "ether"}},
	}
	resyncCalled := make(chan struct{}, 16)
	restoreList := d.rssKeyReapplier().SetListLinksForTest(func() ([]netlink.Link, error) {
		linksMu.Lock()
		snap := append([]netlink.Link(nil), kernelLinks...)
		linksMu.Unlock()
		select {
		case resyncCalled <- struct{}{}:
		default:
		}
		return snap, nil
	})
	t.Cleanup(restoreList)

	eventCh := make(chan netlink.LinkUpdate, 16)
	closeFirstSub := make(chan struct{})
	firstSubscribed := make(chan struct{})
	secondSubscribed := make(chan struct{})
	var subCount atomic.Int32
	d.transitGateLinkSubscribe = func(ch chan<- netlink.LinkUpdate, done <-chan struct{}, _ func(error)) error {
		n := subCount.Add(1)
		switch n {
		case 1:
			close(firstSubscribed)
			go func() {
				for {
					select {
					case <-done:
						return
					case <-closeFirstSub:
						close(ch) // simulate ENOBUFS terminal channel close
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
		case 2:
			close(secondSubscribed)
			go func() {
				<-done
			}()
		default:
			go func() { <-done }()
		}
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
	case <-firstSubscribed:
	case <-time.After(time.Second):
		t.Fatal("transit-gate link watcher did not establish initial subscription")
	}
	select {
	case <-resyncCalled:
	case <-time.After(time.Second):
		t.Fatal("initial OnGap did not trigger QueueResync")
	}

	send := func(msgType uint16, link netlink.Link) {
		eventCh <- netlink.LinkUpdate{
			Header: unix.NlMsghdr{Type: msgType},
			Link:   link,
		}
	}
	waitCall := func(wantIface string) rssCall {
		t.Helper()
		deadline := time.After(2 * time.Second)
		for {
			select {
			case c := <-notify:
				if c.iface == wantIface {
					return c
				}
			case <-deadline:
				callsMu.Lock()
				snap := append([]rssCall(nil), calls...)
				callsMu.Unlock()
				t.Fatalf("timed out waiting for RSS re-apply on %q; calls=%v", wantIface, snap)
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

	// Normal link DOWN/UP on ge-0-0-0 at same ifindex=10 and untracked
	// interface rebind must NOT call ethtool -X. Sentinel ge-0-0-1 rebind
	// proves the link-watch + reapplier worker drained before we assert.
	send(unix.RTM_NEWLINK, &netlink.Device{LinkAttrs: netlink.LinkAttrs{Name: "ge-0-0-0", Index: 10, Flags: 0, EncapType: "ether"}})
	send(unix.RTM_NEWLINK, &netlink.Device{LinkAttrs: netlink.LinkAttrs{Name: "ge-0-0-0", Index: 10, Flags: net.FlagUp, EncapType: "ether"}})
	send(unix.RTM_NEWLINK, &netlink.Device{LinkAttrs: netlink.LinkAttrs{Name: "eth-untracked", Index: 99, EncapType: "ether"}})
	send(unix.RTM_NEWLINK, &netlink.Device{LinkAttrs: netlink.LinkAttrs{Name: "ge-0-0-1", Index: 21, EncapType: "ether"}})
	sentinelCall := waitCall("ge-0-0-1")
	if got := countFor("ge-0-0-0"); got != 0 {
		t.Fatalf("ge-0-0-0 got %d ethtool -X calls on same-ifindex flaps, want 0", got)
	}
	if got := countFor("eth-untracked"); got != 0 {
		t.Fatalf("eth-untracked got %d ethtool -X calls, want 0", got)
	}

	// VF unbind/rebind on ge-0-0-0 (DELLINK 10 -> NEWLINK 11) MUST re-apply.
	send(unix.RTM_DELLINK, &netlink.Device{LinkAttrs: netlink.LinkAttrs{Name: "ge-0-0-0", Index: 10, EncapType: "ether"}})
	send(unix.RTM_NEWLINK, &netlink.Device{LinkAttrs: netlink.LinkAttrs{Name: "ge-0-0-0", Index: 11, EncapType: "ether"}})
	first := waitCall("ge-0-0-0")
	if first.key != sentinelCall.key {
		t.Fatalf("ge-0-0-0 key %q != sentinel boot key %q", first.key, sentinelCall.key)
	}

	// Config update removes ge-0-0-1; its subsequent rebind must NOT re-apply.
	d.rssKeyReapplier().SyncFromApplyResult(&dataplane.ApplyResult{
		RSSHashKeyIfaces: map[string]int{"ge-0-0-0": 11},
	})
	send(unix.RTM_DELLINK, &netlink.Device{LinkAttrs: netlink.LinkAttrs{Name: "ge-0-0-1", Index: 21, EncapType: "ether"}})
	send(unix.RTM_NEWLINK, &netlink.Device{LinkAttrs: netlink.LinkAttrs{Name: "ge-0-0-1", Index: 22, EncapType: "ether"}})

	// Second VF reset on ge-0-0-0 (ifindex 11 -> 12) MUST re-apply the EXACT
	// same per-boot key, and acts as a barrier proving removed ge-0-0-1 was ignored.
	send(unix.RTM_NEWLINK, &netlink.Device{LinkAttrs: netlink.LinkAttrs{Name: "ge-0-0-0", Index: 12, EncapType: "ether"}})
	second := waitCall("ge-0-0-0")
	if second.key != first.key {
		t.Fatalf("per-boot RSS key changed across rebinds: %q != %q", second.key, first.key)
	}
	if got := countFor("ge-0-0-1"); got != 1 {
		t.Fatalf("removed interface ge-0-0-1 triggered extra ethtool -X: count=%d, want 1", got)
	}

	// Exercise actual ENOBUFS resubscribe gap (OnGap -> QueueResync): advance
	// kernelLinks for ge-0-0-0 to ifindex=13 and close the first subscription.
	linksMu.Lock()
	kernelLinks = []netlink.Link{
		&netlink.Device{LinkAttrs: netlink.LinkAttrs{Name: "ge-0-0-0", Index: 13, EncapType: "ether"}},
	}
	linksMu.Unlock()
	close(closeFirstSub)
	select {
	case <-secondSubscribed:
	case <-time.After(time.Second):
		t.Fatal("transit-gate link watcher did not resubscribe after ENOBUFS close")
	}
	third := waitCall("ge-0-0-0")
	if third.key != first.key {
		t.Fatalf("post-ENOBUFS OnGap resync key %q != boot key %q", third.key, first.key)
	}
	if got := countFor("ge-0-0-0"); got != 3 {
		t.Fatalf("ge-0-0-0 total ethtool -X calls = %d, want 3 (rebind + reset + OnGap resync)", got)
	}
}

type rssSyncApplyTestDP19097 struct {
	deferredMACReapplyTestDP
	nextResult *dataplane.ApplyResult
	nextErr    error
}

func (d *rssSyncApplyTestDP19097) ApplyConfig(context.Context, *config.Config) (*dataplane.ApplyResult, error) {
	return d.nextResult, d.nextErr
}

// #19097: verify the production applyDataplaneAndHACore and
// reapplyAfterDeferredMAC paths sync ApplyResult.RSSHashKeyIfaces into the
// daemon's RSSKeyReapplier on success (including PublishedSnapshotTailError),
// preserve prior tracking on ordinary failure, and untrack removed interfaces.
func TestDaemonApplyDataplaneCoreSyncsRSSKeyReapplier19097(t *testing.T) {
	withTempTransitForwardSysctls(t, "0")
	withBarrierRecorder(t)

	dp := &rssSyncApplyTestDP19097{
		nextResult: &dataplane.ApplyResult{
			RSSHashKeyIfaces: map[string]int{"ge-0-0-0": 10, "ge-0-0-1": 20},
		},
	}
	d := &Daemon{}
	d.setDataplane(dp)

	if res := d.applyDataplaneAndHACore(context.Background(), &config.Config{}); res.Terminal != nil {
		t.Fatalf("initial applyDataplaneAndHACore: %v", res.Terminal)
	}
	if idx, ok := d.rssKeyReapplier().TrackedIfindex("ge-0-0-0"); !ok || idx != 10 {
		t.Fatalf("TrackedIfindex(ge-0-0-0) = (%d, %v), want (10, true)", idx, ok)
	}
	if idx, ok := d.rssKeyReapplier().TrackedIfindex("ge-0-0-1"); !ok || idx != 20 {
		t.Fatalf("TrackedIfindex(ge-0-0-1) = (%d, %v), want (20, true)", idx, ok)
	}

	// Ordinary apply failure must leave previously tracked interfaces intact.
	dp.nextResult = &dataplane.ApplyResult{RSSHashKeyIfaces: map[string]int{}}
	dp.nextErr = errors.New("transient helper apply error")
	_ = d.applyDataplaneAndHACore(context.Background(), &config.Config{})
	if idx, ok := d.rssKeyReapplier().TrackedIfindex("ge-0-0-1"); !ok || idx != 20 {
		t.Fatalf("failed apply cleared ge-0-0-1 tracking: (%d, %v), want (20, true)", idx, ok)
	}

	// Subsequent commit removing ge-0-0-1 must untrack it.
	dp.nextResult = &dataplane.ApplyResult{
		RSSHashKeyIfaces: map[string]int{"ge-0-0-0": 10},
	}
	dp.nextErr = nil
	if res := d.applyDataplaneAndHACore(context.Background(), &config.Config{}); res.Terminal != nil {
		t.Fatalf("second applyDataplaneAndHACore: %v", res.Terminal)
	}
	if _, ok := d.rssKeyReapplier().TrackedIfindex("ge-0-0-1"); ok {
		t.Fatal("removed interface ge-0-0-1 still tracked after commit")
	}

	// Deferred-MAC replay also updates the tracked ifindex.
	dp.nextResult = &dataplane.ApplyResult{
		RSSHashKeyIfaces: map[string]int{"ge-0-0-0": 15},
	}
	if blocked := d.reapplyAfterDeferredMAC(&config.Config{}); blocked {
		t.Fatal("reapplyAfterDeferredMAC unexpectedly blocked rearm")
	}
	if idx, ok := d.rssKeyReapplier().TrackedIfindex("ge-0-0-0"); !ok || idx != 15 {
		t.Fatalf("TrackedIfindex(ge-0-0-0) after deferred-MAC reapply = (%d, %v), want (15, true)", idx, ok)
	}

	// PublishedSnapshotTailError on deferred-MAC replay still syncs tracked set
	// because CompileConfig and snapshot publication already landed.
	dp.nextResult = &dataplane.ApplyResult{
		RSSHashKeyIfaces: map[string]int{"ge-0-0-0": 16},
	}
	dp.nextErr = &dpuserspace.PublishedSnapshotTailError{}
	if blocked := d.reapplyAfterDeferredMAC(&config.Config{}); !blocked {
		t.Fatal("reapplyAfterDeferredMAC with tail error should return rearmBlocked=true")
	}
	if idx, ok := d.rssKeyReapplier().TrackedIfindex("ge-0-0-0"); !ok || idx != 16 {
		t.Fatalf("TrackedIfindex(ge-0-0-0) after PublishedSnapshotTailError = (%d, %v), want (16, true)", idx, ok)
	}
}
