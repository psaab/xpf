package dataplane

import (
	"context"
	"errors"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// ethtoolCall19097 captures one runEthtool invocation in tests.
type ethtoolCall19097 struct {
	args []string
}

func (c ethtoolCall19097) isRSSSet() (iface, key string, ok bool) {
	if len(c.args) == 4 && c.args[0] == "-X" && c.args[2] == "hkey" {
		return c.args[1], c.args[3], true
	}
	return "", "", false
}

type ethtoolRecorder19097 struct {
	mu     sync.Mutex
	calls  []ethtoolCall19097
	notify chan ethtoolCall19097
	hook   func(args ...string) ([]byte, error)
}

func newEthtoolRecorder19097(t *testing.T, hook func(args ...string) ([]byte, error)) *ethtoolRecorder19097 {
	t.Helper()
	rec := &ethtoolRecorder19097{
		notify: make(chan ethtoolCall19097, 256),
		hook:   hook,
	}
	orig := runEthtool
	origGlob := tuneQueueGlob
	origWrite := tuneWriteFile
	tuneQueueGlob = func(string) ([]string, error) { return nil, nil }
	tuneWriteFile = func(string, []byte, os.FileMode) error { return nil }
	runEthtool = func(args ...string) ([]byte, error) {
		copied := append([]string(nil), args...)
		call := ethtoolCall19097{args: copied}
		rec.mu.Lock()
		rec.calls = append(rec.calls, call)
		rec.mu.Unlock()
		select {
		case rec.notify <- call:
		default:
		}
		if rec.hook != nil {
			return rec.hook(copied...)
		}
		return nil, nil
	}
	t.Cleanup(func() {
		runEthtool = orig
		tuneQueueGlob = origGlob
		tuneWriteFile = origWrite
	})
	return rec
}

func (r *ethtoolRecorder19097) rssSetCallsFor(iface string) []ethtoolCall19097 {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []ethtoolCall19097
	for _, c := range r.calls {
		if got, _, ok := c.isRSSSet(); ok && (iface == "" || got == iface) {
			out = append(out, c)
		}
	}
	return out
}

func (r *ethtoolRecorder19097) rssSetCalls() []ethtoolCall19097 {
	return r.rssSetCallsFor("")
}

func (r *ethtoolRecorder19097) drainNotify() {
	for len(r.notify) > 0 {
		<-r.notify
	}
}

func (r *ethtoolRecorder19097) waitRSSSet(t *testing.T, wantIface string) string {
	t.Helper()
	deadline := time.After(2 * time.Second)
	for {
		select {
		case c := <-r.notify:
			if iface, key, ok := c.isRSSSet(); ok && iface == wantIface {
				return key
			}
		case <-deadline:
			t.Fatalf("timed out waiting for ethtool -X %s hkey; calls=%v", wantIface, r.rssSetCalls())
		}
	}
}

func simulatedCompileTune19097(links ...netlink.Link) *CompileResult {
	res := &CompileResult{ethtoolApplied: make(map[string]bool)}
	for _, l := range links {
		res.tuneInterfaceBuffers(l)
	}
	return res
}

func linkUpdate19097(msgType uint16, link netlink.Link) netlink.LinkUpdate {
	return netlink.LinkUpdate{
		Header: unix.NlMsghdr{Type: msgType},
		Link:   link,
	}
}

// #19097: normal link DOWN/UP and MAC flaps (same ifindex, no DELLINK) must NOT
// re-invoke ethtool -X, while VF unbind/rebind (new ifindex on RTM_NEWLINK, or
// RTM_DELLINK followed by RTM_NEWLINK with either same or new ifindex) MUST
// re-apply the exact same per-boot RSS hash key. Sentinel ge-0-0-1 acts as a
// deterministic worker drain barrier for every negative assertion.
func TestRSSKeyReapplyLinkFlapNoOpAndRebindAppliesSameBootKey19097(t *testing.T) {
	rec := newEthtoolRecorder19097(t, func(args ...string) ([]byte, error) {
		if len(args) > 0 && args[0] == "-g" {
			// Skip /proc/sys and /sys/class/net writes in tuneInterfaceBuffers;
			// RSS key programming still runs on this path (#11057).
			return nil, errors.New("ring query skipped in hermetic test")
		}
		return nil, nil
	})

	dev0 := &netlink.Device{LinkAttrs: netlink.LinkAttrs{
		Name: "ge-0-0-0", Index: 10, TxQLen: 10000, EncapType: "ether",
	}}
	dev1 := &netlink.Device{LinkAttrs: netlink.LinkAttrs{
		Name: "ge-0-0-1", Index: 20, TxQLen: 10000, EncapType: "ether",
	}}
	compiled := simulatedCompileTune19097(dev0, dev1)
	applyRes := ApplyResultFromCompileResult(compiled)

	// Verify ApplyResult.Clone() isolates RSSHashKeyIfaces.
	cloned := applyRes.Clone()
	cloned.RSSHashKeyIfaces["ge-0-0-0"] = 999
	if applyRes.RSSHashKeyIfaces["ge-0-0-0"] != 10 {
		t.Fatalf("ApplyResult.Clone shared RSSHashKeyIfaces backing map: got %d, want 10", applyRes.RSSHashKeyIfaces["ge-0-0-0"])
	}

	initialCalls := rec.rssSetCalls()
	if len(initialCalls) != 2 {
		t.Fatalf("initial CompileConfig RSS calls = %d, want 2 (%v)", len(initialCalls), initialCalls)
	}
	_, bootKey, ok := initialCalls[0].isRSSSet()
	if !ok || bootKey == "" {
		t.Fatalf("initial RSS call malformed: %v", initialCalls[0].args)
	}
	if _, k1, _ := initialCalls[1].isRSSSet(); k1 != bootKey {
		t.Fatalf("boot key differed between interfaces: %q vs %q", bootKey, k1)
	}
	rec.drainNotify()

	reapplier := NewRSSKeyReapplier()
	reapplier.SyncFromApplyResult(applyRes)

	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		reapplier.Run(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		wg.Wait()
	})

	sentinelIdx := 20
	drainSentinel := func(contextLabel string) {
		t.Helper()
		sentinelIdx++
		reapplier.OnLinkUpdate(linkUpdate19097(unix.RTM_NEWLINK, &netlink.Device{
			LinkAttrs: netlink.LinkAttrs{Name: "ge-0-0-1", Index: sentinelIdx, EncapType: "ether"},
		}))
		if got := rec.waitRSSSet(t, "ge-0-0-1"); got != bootKey {
			t.Fatalf("%s: sentinel key = %q, want %q", contextLabel, got, bootKey)
		}
	}

	// 1. Normal link DOWN, MAC change, and link UP on ge-0-0-0 at the SAME
	// ifindex=10 must NOT invoke ethtool -X. Sentinel drain proves the worker
	// processed everything before we assert ge-0-0-0 still has only 1 call.
	reapplier.OnLinkUpdate(linkUpdate19097(unix.RTM_NEWLINK, &netlink.Device{
		LinkAttrs: netlink.LinkAttrs{Name: "ge-0-0-0", Index: 10, Flags: 0, EncapType: "ether"},
	}))
	reapplier.OnLinkUpdate(linkUpdate19097(unix.RTM_NEWLINK, &netlink.Device{
		LinkAttrs: netlink.LinkAttrs{Name: "ge-0-0-0", Index: 10, Flags: net.FlagUp, EncapType: "ether"},
	}))
	drainSentinel("after same-ifindex flaps")
	if got := len(rec.rssSetCallsFor("ge-0-0-0")); got != 1 {
		t.Fatalf("ge-0-0-0 RSS calls after same-ifindex flaps = %d, want 1 (initial only): %v", got, rec.rssSetCallsFor("ge-0-0-0"))
	}

	// 2. VF unbind/rebind on ge-0-0-0 arriving as RTM_NEWLINK with NEW ifindex=11
	// MUST re-apply the exact boot key.
	reapplier.OnLinkUpdate(linkUpdate19097(unix.RTM_NEWLINK, &netlink.Device{
		LinkAttrs: netlink.LinkAttrs{Name: "ge-0-0-0", Index: 11, EncapType: "ether"},
	}))
	if got := rec.waitRSSSet(t, "ge-0-0-0"); got != bootKey {
		t.Fatalf("rebind (ifindex 10->11) key = %q, want exact boot key %q", got, bootKey)
	}
	if got := len(rec.rssSetCallsFor("ge-0-0-0")); got != 2 {
		t.Fatalf("ge-0-0-0 RSS calls after 10->11 rebind = %d, want 2", got)
	}

	// Follow-up carrier-up RTM_NEWLINK at ifindex=11 AND stale out-of-order
	// RTM_DELLINK for old ifindex=10 must NOT trigger ethtool -X.
	reapplier.OnLinkUpdate(linkUpdate19097(unix.RTM_NEWLINK, &netlink.Device{
		LinkAttrs: netlink.LinkAttrs{Name: "ge-0-0-0", Index: 11, Flags: net.FlagUp, EncapType: "ether"},
	}))
	reapplier.OnLinkUpdate(linkUpdate19097(unix.RTM_DELLINK, &netlink.Device{
		LinkAttrs: netlink.LinkAttrs{Name: "ge-0-0-0", Index: 10, EncapType: "ether"},
	}))
	reapplier.OnLinkUpdate(linkUpdate19097(unix.RTM_NEWLINK, &netlink.Device{
		LinkAttrs: netlink.LinkAttrs{Name: "ge-0-0-0", Index: 11, Flags: net.FlagUp, EncapType: "ether"},
	}))
	drainSentinel("after stale DELLINK(10) + NEWLINK(11)")
	if got := len(rec.rssSetCallsFor("ge-0-0-0")); got != 2 {
		t.Fatalf("ge-0-0-0 RSS calls after stale DELLINK(10) = %d, want 2: %v", got, rec.rssSetCallsFor("ge-0-0-0"))
	}

	// 3. RTM_DELLINK(11) + RTM_NEWLINK reusing the SAME ifindex=11 MUST re-apply.
	reapplier.OnLinkUpdate(linkUpdate19097(unix.RTM_DELLINK, &netlink.Device{
		LinkAttrs: netlink.LinkAttrs{Name: "ge-0-0-0", Index: 11, EncapType: "ether"},
	}))
	reapplier.OnLinkUpdate(linkUpdate19097(unix.RTM_NEWLINK, &netlink.Device{
		LinkAttrs: netlink.LinkAttrs{Name: "ge-0-0-0", Index: 11, EncapType: "ether"},
	}))
	if got := rec.waitRSSSet(t, "ge-0-0-0"); got != bootKey {
		t.Fatalf("DELLINK+NEWLINK (same ifindex=11) key = %q, want exact boot key %q", got, bootKey)
	}
	if got := len(rec.rssSetCallsFor("ge-0-0-0")); got != 3 {
		t.Fatalf("ge-0-0-0 RSS calls after DELLINK+NEWLINK(11) = %d, want 3", got)
	}

	// 4. RTM_DELLINK(11) + RTM_NEWLINK with a NEW ifindex=12 MUST re-apply.
	reapplier.OnLinkUpdate(linkUpdate19097(unix.RTM_DELLINK, &netlink.Device{
		LinkAttrs: netlink.LinkAttrs{Name: "ge-0-0-0", Index: 11, EncapType: "ether"},
	}))
	reapplier.OnLinkUpdate(linkUpdate19097(unix.RTM_NEWLINK, &netlink.Device{
		LinkAttrs: netlink.LinkAttrs{Name: "ge-0-0-0", Index: 12, EncapType: "ether"},
	}))
	if got := rec.waitRSSSet(t, "ge-0-0-0"); got != bootKey {
		t.Fatalf("DELLINK+NEWLINK (ifindex 11->12) key = %q, want exact boot key %q", got, bootKey)
	}

	if idx, ok := reapplier.TrackedIfindex("ge-0-0-0"); !ok || idx != 12 {
		t.Fatalf("TrackedIfindex(ge-0-0-0) = (%d, %v), want (12, true)", idx, ok)
	}
	if got := len(rec.rssSetCallsFor("ge-0-0-0")); got != 4 {
		t.Fatalf("total ge-0-0-0 RSS calls = %d, want 4 (1 initial + 3 re-applies): %v", got, rec.rssSetCallsFor("ge-0-0-0"))
	}
}

// #19097: VLAN children, loopback, tun, ipvlan, veth, vxlan, geneve, dummy,
// unsupported NICs, untracked interfaces, and interfaces removed from config
// must NEVER trigger ethtool -X re-application, while a transient EBUSY during
// CompileConfig MUST keep the interface tracked and marked pending.
func TestRSSKeyReapplyIgnoresUntrackedNonDataAndRemovedIfaces19097(t *testing.T) {
	rec := newEthtoolRecorder19097(t, func(args ...string) ([]byte, error) {
		if len(args) > 0 && args[0] == "-g" {
			return nil, errors.New("ring query skipped")
		}
		if len(args) >= 2 && args[0] == "-X" && args[1] == "ge-virtio-fab" {
			return []byte("Hash key setting not supported\n"), errors.New("exit status 95")
		}
		if len(args) >= 2 && args[0] == "-X" && args[1] == "ge-transient-busy" {
			return []byte("Cannot set RX flow hash configuration: Device or resource busy\n"), syscall.EBUSY
		}
		return nil, nil
	})

	dataKeep := &netlink.Device{LinkAttrs: netlink.LinkAttrs{Name: "ge-0-0-0", Index: 10, TxQLen: 10000, EncapType: "ether"}}
	dataRemove := &netlink.Device{LinkAttrs: netlink.LinkAttrs{Name: "ge-0-0-1", Index: 11, TxQLen: 10000, EncapType: "ether"}}
	transientBusy := &netlink.Device{LinkAttrs: netlink.LinkAttrs{Name: "ge-transient-busy", Index: 12, TxQLen: 10000, EncapType: "ether"}}
	virtioFab := &netlink.Device{LinkAttrs: netlink.LinkAttrs{Name: "ge-virtio-fab", Index: 13, TxQLen: 10000, EncapType: "ether"}}
	vlanLink := &netlink.Vlan{LinkAttrs: netlink.LinkAttrs{Name: "ge-0-0-0.100", Index: 14, TxQLen: 10000, EncapType: "ether"}, VlanId: 100}
	loLink := &netlink.Device{LinkAttrs: netlink.LinkAttrs{Name: "lo", Index: 1, TxQLen: 10000, Flags: net.FlagLoopback, EncapType: "loopback"}}
	tunLink := &netlink.Tuntap{LinkAttrs: netlink.LinkAttrs{Name: "st0", Index: 15, TxQLen: 10000, EncapType: "none"}}
	ipvlanLink := &netlink.IPVlan{LinkAttrs: netlink.LinkAttrs{Name: "fab0", Index: 16, TxQLen: 10000, EncapType: "ether"}}
	vethLink := &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "veth0", Index: 17, TxQLen: 10000, EncapType: "ether"}}
	vxlanLink := &netlink.Vxlan{LinkAttrs: netlink.LinkAttrs{Name: "vxlan0", Index: 18, TxQLen: 10000, EncapType: "ether"}}
	geneveLink := &netlink.Geneve{LinkAttrs: netlink.LinkAttrs{Name: "geneve0", Index: 19, TxQLen: 10000, EncapType: "ether"}}
	dummyLink := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "dummy0", Index: 20, TxQLen: 10000, EncapType: "ether"}}

	compiled := simulatedCompileTune19097(
		dataKeep, dataRemove, transientBusy, virtioFab,
		vlanLink, loLink, tunLink, ipvlanLink, vethLink, vxlanLink, geneveLink, dummyLink,
	)

	// Non-data virtual link kinds must not even have ethtool -X invoked during CompileConfig.
	for _, c := range rec.rssSetCalls() {
		iface, _, _ := c.isRSSSet()
		switch iface {
		case "ge-0-0-0.100", "lo", "st0", "fab0", "veth0", "vxlan0", "geneve0":
			t.Fatalf("CompileConfig unexpectedly ran ethtool -X on non-data link %q: %v", iface, c.args)
		}
	}

	applyRes := ApplyResultFromCompileResult(compiled)
	if !applyRes.RSSHashKeyPending["ge-transient-busy"] {
		t.Fatal("transient EBUSY during CompileConfig must mark ge-transient-busy in RSSHashKeyPending")
	}
	// Verify Clone isolates RSSHashKeyPending.
	cloned := applyRes.Clone()
	cloned.RSSHashKeyPending["ge-transient-busy"] = false
	if !applyRes.RSSHashKeyPending["ge-transient-busy"] {
		t.Fatal("ApplyResult.Clone shared RSSHashKeyPending backing map")
	}

	reapplier := NewRSSKeyReapplier()
	reapplier.SyncFromApplyResult(applyRes)

	// Only ge-0-0-0, ge-0-0-1, and ge-transient-busy should be tracked.
	for _, excluded := range []string{"ge-virtio-fab", "ge-0-0-0.100", "lo", "st0", "fab0", "veth0", "vxlan0", "geneve0", "dummy0", "eth-unknown"} {
		if idx, ok := reapplier.TrackedIfindex(excluded); ok {
			t.Fatalf("interface %q should not be tracked, got ifindex=%d", excluded, idx)
		}
	}
	for _, want := range []string{"ge-0-0-0", "ge-0-0-1", "ge-transient-busy"} {
		if _, ok := reapplier.TrackedIfindex(want); !ok {
			t.Fatalf("interface %q must be tracked", want)
		}
	}

	// Recompile keeping only ge-0-0-0 -> ge-0-0-1 and ge-transient-busy are untracked.
	recompiled := simulatedCompileTune19097(dataKeep)
	reapplier.SyncFromCompileResult(recompiled)
	if _, ok := reapplier.TrackedIfindex("ge-0-0-1"); ok {
		t.Fatal("removed interface ge-0-0-1 remained tracked after recompile")
	}
	if _, ok := reapplier.TrackedIfindex("ge-transient-busy"); ok {
		t.Fatal("removed interface ge-transient-busy remained tracked after recompile")
	}

	rec.drainNotify()
	callsBefore := len(rec.rssSetCalls())

	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		reapplier.Run(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		wg.Wait()
	})

	for _, ev := range []netlink.LinkUpdate{
		linkUpdate19097(unix.RTM_DELLINK, dataRemove),
		linkUpdate19097(unix.RTM_NEWLINK, &netlink.Device{LinkAttrs: netlink.LinkAttrs{Name: "ge-0-0-1", Index: 91, EncapType: "ether"}}),
		linkUpdate19097(unix.RTM_NEWLINK, &netlink.Device{LinkAttrs: netlink.LinkAttrs{Name: "ge-virtio-fab", Index: 92, EncapType: "ether"}}),
		linkUpdate19097(unix.RTM_NEWLINK, &netlink.Vlan{LinkAttrs: netlink.LinkAttrs{Name: "ge-0-0-0.100", Index: 93, EncapType: "ether"}, VlanId: 100}),
		linkUpdate19097(unix.RTM_NEWLINK, &netlink.Device{LinkAttrs: netlink.LinkAttrs{Name: "lo", Index: 94, Flags: net.FlagLoopback, EncapType: "loopback"}}),
		linkUpdate19097(unix.RTM_NEWLINK, &netlink.Tuntap{LinkAttrs: netlink.LinkAttrs{Name: "st0", Index: 95, EncapType: "none"}}),
		linkUpdate19097(unix.RTM_NEWLINK, &netlink.IPVlan{LinkAttrs: netlink.LinkAttrs{Name: "fab0", Index: 96, EncapType: "ether"}}),
		linkUpdate19097(unix.RTM_NEWLINK, &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "dummy0", Index: 97, EncapType: "ether"}}),
		linkUpdate19097(unix.RTM_NEWLINK, &netlink.Device{LinkAttrs: netlink.LinkAttrs{Name: "eth-unknown", Index: 98, EncapType: "ether"}}),
		linkUpdate19097(unix.RTM_NEWLINK, &netlink.Device{LinkAttrs: netlink.LinkAttrs{Name: "ge-0-0-0", Index: 25, EncapType: "ether"}}),
	} {
		reapplier.OnLinkUpdate(ev)
	}

	rec.waitRSSSet(t, "ge-0-0-0")
	after := rec.rssSetCalls()[callsBefore:]
	if len(after) != 1 {
		t.Fatalf("expected exactly 1 re-apply (for ge-0-0-0), got %d: %v", len(after), after)
	}
	if iface, _, _ := after[0].isRSSSet(); iface != "ge-0-0-0" {
		t.Fatalf("unexpected re-apply target %q, want ge-0-0-0", iface)
	}
}

// #19097 P0/P1:
//   - Transient EBUSY after VF rebind retries with backoff until recovered,
//     and subsequent same-ifindex flaps remain no-ops once applied.
//   - Permanent EOPNOTSUPP stops retrying immediately.
//   - Transient EBUSY during CompileConfig is automatically retried on sync.
//   - Context cancellation immediately aborts an in-flight ethtool -X call.
func TestRSSKeyReapplyTransientFailureRetriesAndUnsupportedStops19097(t *testing.T) {
	t.Run("transient_ebusy_rebind_and_compile_recovery_and_unsupported_stop", func(t *testing.T) {
		var busyAttempts atomic.Int32
		var compileBusyAttempts atomic.Int32
		var unsupAttempts atomic.Int32

		rec := newEthtoolRecorder19097(t, func(args ...string) ([]byte, error) {
			if len(args) > 0 && args[0] == "-g" {
				return nil, errors.New("ring query skipped")
			}
			if len(args) == 4 && args[0] == "-X" && args[2] == "hkey" {
				switch args[1] {
				case "ge-0-0-0":
					// Initial CompileConfig call (#1) succeeds; post-rebind calls #2 and #3 fail with EBUSY; #4 succeeds.
					n := busyAttempts.Add(1)
					if n == 2 || n == 3 {
						return []byte("Device or resource busy\n"), syscall.EBUSY
					}
				case "ge-compile-busy":
					// Initial CompileConfig call (#1) fails with EBUSY; worker retry (#2) succeeds.
					if compileBusyAttempts.Add(1) == 1 {
						return []byte("Device or resource busy\n"), syscall.EBUSY
					}
				case "ge-unsup-later":
					// Initial CompileConfig call (#1) succeeds; after rebind (#2) returns EOPNOTSUPP.
					if unsupAttempts.Add(1) >= 2 {
						return []byte("Operation not supported\n"), syscall.EOPNOTSUPP
					}
				}
			}
			return nil, nil
		})

		compiled := simulatedCompileTune19097(
			&netlink.Device{LinkAttrs: netlink.LinkAttrs{Name: "ge-0-0-0", Index: 10, TxQLen: 10000, EncapType: "ether"}},
			&netlink.Device{LinkAttrs: netlink.LinkAttrs{Name: "ge-0-0-1", Index: 20, TxQLen: 10000, EncapType: "ether"}},
			&netlink.Device{LinkAttrs: netlink.LinkAttrs{Name: "ge-compile-busy", Index: 30, TxQLen: 10000, EncapType: "ether"}},
			&netlink.Device{LinkAttrs: netlink.LinkAttrs{Name: "ge-unsup-later", Index: 40, TxQLen: 10000, EncapType: "ether"}},
		)
		applyRes := ApplyResultFromCompileResult(compiled)
		_, bootKey, _ := rec.rssSetCallsFor("ge-0-0-0")[0].isRSSSet()
		rec.drainNotify()

		reapplier := NewRSSKeyReapplier()
		restoreBackoff := reapplier.SetRetryBackoffForTest(5*time.Millisecond, 20*time.Millisecond, 5*time.Millisecond, 6)
		t.Cleanup(restoreBackoff)
		reapplier.SyncFromApplyResult(applyRes)

		ctx, cancel := context.WithCancel(context.Background())
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			reapplier.Run(ctx)
		}()
		t.Cleanup(func() {
			cancel()
			wg.Wait()
		})

		// ge-compile-busy failed transiently in CompileConfig -> must retry automatically and recover.
		if got := rec.waitRSSSet(t, "ge-compile-busy"); got != bootKey {
			t.Fatalf("ge-compile-busy recovery key = %q, want %q", got, bootKey)
		}
		if got := compileBusyAttempts.Load(); got != 2 {
			t.Fatalf("ge-compile-busy attempts = %d, want 2 (1 failed compile + 1 successful retry)", got)
		}

		// VF rebind on ge-0-0-0 fails twice with EBUSY then succeeds on 3rd rebind attempt (#4 total).
		reapplier.OnLinkUpdate(linkUpdate19097(unix.RTM_NEWLINK, &netlink.Device{
			LinkAttrs: netlink.LinkAttrs{Name: "ge-0-0-0", Index: 11, EncapType: "ether"},
		}))
		for i := 0; i < 3; i++ {
			if got := rec.waitRSSSet(t, "ge-0-0-0"); got != bootKey {
				t.Fatalf("ge-0-0-0 attempt %d key = %q, want %q", i+1, got, bootKey)
			}
		}
		if got := busyAttempts.Load(); got != 4 {
			t.Fatalf("ge-0-0-0 total attempts = %d, want 4", got)
		}

		// Rebind ge-unsup-later -> returns EOPNOTSUPP -> must NOT retry.
		reapplier.OnLinkUpdate(linkUpdate19097(unix.RTM_NEWLINK, &netlink.Device{
			LinkAttrs: netlink.LinkAttrs{Name: "ge-unsup-later", Index: 41, EncapType: "ether"},
		}))
		_ = rec.waitRSSSet(t, "ge-unsup-later")

		// Wait past several retry windows and flush with sentinel ge-0-0-1.
		time.Sleep(40 * time.Millisecond)
		reapplier.OnLinkUpdate(linkUpdate19097(unix.RTM_NEWLINK, &netlink.Device{
			LinkAttrs: netlink.LinkAttrs{Name: "ge-0-0-0", Index: 11, Flags: net.FlagUp, EncapType: "ether"},
		}))
		reapplier.OnLinkUpdate(linkUpdate19097(unix.RTM_NEWLINK, &netlink.Device{
			LinkAttrs: netlink.LinkAttrs{Name: "ge-0-0-1", Index: 21, EncapType: "ether"},
		}))
		_ = rec.waitRSSSet(t, "ge-0-0-1")

		if got := busyAttempts.Load(); got != 4 {
			t.Fatalf("ge-0-0-0 retried after recovery or flapped on same ifindex: attempts = %d, want 4", got)
		}
		if got := unsupAttempts.Load(); got != 2 {
			t.Fatalf("ge-unsup-later retried after EOPNOTSUPP: attempts = %d, want 2", got)
		}
	})

	t.Run("ctx_cancellation_aborts_inflight_ethtool", func(t *testing.T) {
		started := make(chan struct{})
		aborted := make(chan struct{})
		restoreCtxHook := SetRunEthtoolContextForTest(func(ctx context.Context, args ...string) ([]byte, error) {
			close(started)
			<-ctx.Done()
			close(aborted)
			return nil, ctx.Err()
		})
		t.Cleanup(restoreCtxHook)

		reapplier := NewRSSKeyReapplier()
		reapplier.SyncFromApplyResult(&ApplyResult{
			RSSHashKeyIfaces: map[string]int{"ge-0-0-0": 10},
		})

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			reapplier.Run(ctx)
			close(done)
		}()

		reapplier.OnLinkUpdate(linkUpdate19097(unix.RTM_NEWLINK, &netlink.Device{
			LinkAttrs: netlink.LinkAttrs{Name: "ge-0-0-0", Index: 11, EncapType: "ether"},
		}))

		select {
		case <-started:
		case <-time.After(time.Second):
			t.Fatal("in-flight ethtool context hook was not reached")
		}

		cancel()
		select {
		case <-aborted:
		case <-time.After(200 * time.Millisecond):
			t.Fatal("ctx cancellation did not propagate into in-flight ethtool call")
		}
		select {
		case <-done:
		case <-time.After(200 * time.Millisecond):
			t.Fatal("RSSKeyReapplier.Run did not exit promptly after ctx cancellation")
		}
	})
}

// #19097: QueueResync reconciles tracked ifindexes after a netlink ENOBUFS gap
// without re-applying when nothing changed, and retries transient LinkList errors.
func TestRSSKeyReapplyResyncRecoversMissedGap19097(t *testing.T) {
	rec := newEthtoolRecorder19097(t, func(args ...string) ([]byte, error) {
		if len(args) > 0 && args[0] == "-g" {
			return nil, errors.New("ring query skipped")
		}
		return nil, nil
	})

	dev0 := &netlink.Device{LinkAttrs: netlink.LinkAttrs{Name: "ge-0-0-0", Index: 10, TxQLen: 10000, EncapType: "ether"}}
	dev1 := &netlink.Device{LinkAttrs: netlink.LinkAttrs{Name: "ge-0-0-1", Index: 20, TxQLen: 10000, EncapType: "ether"}}
	compiled := simulatedCompileTune19097(dev0, dev1)
	_, bootKey, _ := rec.rssSetCallsFor("ge-0-0-0")[0].isRSSSet()
	rec.drainNotify()

	reapplier := NewRSSKeyReapplier()
	restoreBackoff := reapplier.SetRetryBackoffForTest(5*time.Millisecond, 20*time.Millisecond, 5*time.Millisecond, 6)
	t.Cleanup(restoreBackoff)
	reapplier.SyncFromCompileResult(compiled)

	var currentLinksMu sync.Mutex
	currentLinks := []netlink.Link{dev0, dev1}
	failNextList := false
	resyncDone := make(chan struct{}, 16)
	restoreList := reapplier.SetListLinksForTest(func() ([]netlink.Link, error) {
		currentLinksMu.Lock()
		fail := failNextList
		failNextList = false
		snap := append([]netlink.Link(nil), currentLinks...)
		currentLinksMu.Unlock()
		resyncDone <- struct{}{}
		if fail {
			return nil, errors.New("transient netlink dump error")
		}
		return snap, nil
	})
	t.Cleanup(restoreList)

	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		reapplier.Run(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		wg.Wait()
	})

	// 1. Unchanged resync MUST complete with zero ge-0-0-0 ethtool -X calls
	// BEFORE we mutate currentLinks.
	reapplier.QueueResync()
	select {
	case <-resyncDone:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for initial unchanged resync")
	}
	// Sentinel drain barrier ensures worker finished processing the unchanged resync.
	reapplier.OnLinkUpdate(linkUpdate19097(unix.RTM_NEWLINK, &netlink.Device{
		LinkAttrs: netlink.LinkAttrs{Name: "ge-0-0-1", Index: 21, EncapType: "ether"},
	}))
	_ = rec.waitRSSSet(t, "ge-0-0-1")
	if got := len(rec.rssSetCallsFor("ge-0-0-0")); got != 1 {
		t.Fatalf("unchanged QueueResync triggered redundant ethtool -X on ge-0-0-0: count=%d, want 1", got)
	}

	// 2. Transient LinkList error followed by recovery must catch missed reset 10 -> 33.
	currentLinksMu.Lock()
	failNextList = true
	currentLinks = []netlink.Link{
		&netlink.Device{LinkAttrs: netlink.LinkAttrs{Name: "ge-0-0-0", Index: 33, EncapType: "ether"}},
		&netlink.Device{LinkAttrs: netlink.LinkAttrs{Name: "ge-0-0-1", Index: 21, EncapType: "ether"}},
	}
	currentLinksMu.Unlock()
	reapplier.QueueResync()

	if got := rec.waitRSSSet(t, "ge-0-0-0"); got != bootKey {
		t.Fatalf("gap-resync key = %q, want exact boot key %q", got, bootKey)
	}
	if got := len(rec.rssSetCallsFor("ge-0-0-0")); got != 2 {
		t.Fatalf("ge-0-0-0 RSS calls = %d, want 2 (1 initial + 1 gap-resync)", got)
	}
}

// #19097 P1: generation fence prevents a slow/stale netlink.LinkList() from
// rolling back a newer OnLinkUpdate, and SyncFromApplyResult never regresses
// ifindex backwards or drops needsApply against concurrent link events.
func TestRSSKeyReapplyGenerationFenceAndSyncRace19097(t *testing.T) {
	t.Run("generation_fence_blocks_stale_linklist", func(t *testing.T) {
		rec := newEthtoolRecorder19097(t, func(args ...string) ([]byte, error) {
			if len(args) > 0 && args[0] == "-g" {
				return nil, errors.New("ring query skipped")
			}
			return nil, nil
		})
		dev0 := &netlink.Device{LinkAttrs: netlink.LinkAttrs{Name: "ge-0-0-0", Index: 10, TxQLen: 10000, EncapType: "ether"}}
		compiled := simulatedCompileTune19097(dev0)
		_, bootKey, _ := rec.rssSetCallsFor("ge-0-0-0")[0].isRSSSet()
		rec.drainNotify()

		reapplier := NewRSSKeyReapplier()
		reapplier.SyncFromCompileResult(compiled)

		inList := make(chan struct{})
		releaseList := make(chan struct{})
		restoreList := reapplier.SetListLinksForTest(func() ([]netlink.Link, error) {
			close(inList)
			<-releaseList
			// Return stale pre-rebind snapshot (ifindex=10).
			return []netlink.Link{dev0}, nil
		})
		t.Cleanup(restoreList)

		ctx, cancel := context.WithCancel(context.Background())
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			reapplier.Run(ctx)
		}()
		t.Cleanup(func() {
			cancel()
			wg.Wait()
		})

		reapplier.QueueResync()
		select {
		case <-inList:
		case <-time.After(time.Second):
			t.Fatal("listLinks did not start")
		}

		// Deliver a live VF rebind (10 -> 11) while LinkList is in flight.
		reapplier.OnLinkUpdate(linkUpdate19097(unix.RTM_NEWLINK, &netlink.Device{
			LinkAttrs: netlink.LinkAttrs{Name: "ge-0-0-0", Index: 11, EncapType: "ether"},
		}))
		close(releaseList)

		if got := rec.waitRSSSet(t, "ge-0-0-0"); got != bootKey {
			t.Fatalf("rebind after stale LinkList key = %q, want %q", got, bootKey)
		}
		if idx, ok := reapplier.TrackedIfindex("ge-0-0-0"); !ok || idx != 11 {
			t.Fatalf("stale LinkList rolled back TrackedIfindex: got (%d, %v), want (11, true)", idx, ok)
		}
	})

	t.Run("sync_configured_preserves_newer_ifindex_and_needsApply", func(t *testing.T) {
		rec := newEthtoolRecorder19097(t, func(args ...string) ([]byte, error) {
			if len(args) > 0 && args[0] == "-g" {
				return nil, errors.New("ring query skipped")
			}
			return nil, nil
		})
		dev0 := &netlink.Device{LinkAttrs: netlink.LinkAttrs{Name: "ge-0-0-0", Index: 10, TxQLen: 10000, EncapType: "ether"}}
		compiled := simulatedCompileTune19097(dev0)
		applyRes := ApplyResultFromCompileResult(compiled)
		_, bootKey, _ := rec.rssSetCallsFor("ge-0-0-0")[0].isRSSSet()
		rec.drainNotify()

		reapplier := NewRSSKeyReapplier()
		restoreList := reapplier.SetListLinksForTest(func() ([]netlink.Link, error) {
			return []netlink.Link{
				&netlink.Device{LinkAttrs: netlink.LinkAttrs{Name: "ge-0-0-0", Index: 11, EncapType: "ether"}},
			}, nil
		})
		t.Cleanup(restoreList)

		// Initial sync at ifindex=10, then live rebind to ifindex=11 arrives BEFORE
		// a concurrent CompileConfig finishes with stale ifindex=10.
		reapplier.SyncFromApplyResult(applyRes)
		reapplier.OnLinkUpdate(linkUpdate19097(unix.RTM_NEWLINK, &netlink.Device{
			LinkAttrs: netlink.LinkAttrs{Name: "ge-0-0-0", Index: 11, EncapType: "ether"},
		}))
		reapplier.SyncFromApplyResult(applyRes) // stale compile-time ifindex=10

		if idx, ok := reapplier.TrackedIfindex("ge-0-0-0"); !ok || idx != 11 {
			t.Fatalf("stale SyncFromApplyResult regressed ifindex: got (%d, %v), want (11, true)", idx, ok)
		}

		ctx, cancel := context.WithCancel(context.Background())
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			reapplier.Run(ctx)
		}()
		t.Cleanup(func() {
			cancel()
			wg.Wait()
		})

		if got := rec.waitRSSSet(t, "ge-0-0-0"); got != bootKey {
			t.Fatalf("preserved pending re-apply key = %q, want %q", got, bootKey)
		}
	})
}

// #19097: verify -race cleanliness under concurrent CompileConfig syncs,
// rapid link events, gap resyncs, transient errors, and context shutdown.
func TestRSSKeyReapplyConcurrentCompileEventsShutdown19097(t *testing.T) {
	var rssCalls atomic.Int64
	_ = newEthtoolRecorder19097(t, func(args ...string) ([]byte, error) {
		if len(args) > 0 && args[0] == "-g" {
			return nil, errors.New("ring query skipped")
		}
		if len(args) == 4 && args[0] == "-X" && args[2] == "hkey" {
			n := rssCalls.Add(1)
			if n%5 == 0 {
				return []byte("Device or resource busy\n"), syscall.EBUSY
			}
		}
		return nil, nil
	})

	reapplier := NewRSSKeyReapplier()
	restoreBackoff := reapplier.SetRetryBackoffForTest(time.Millisecond, 5*time.Millisecond, time.Millisecond, 4)
	t.Cleanup(restoreBackoff)
	restoreList := reapplier.SetListLinksForTest(func() ([]netlink.Link, error) {
		return []netlink.Link{
			&netlink.Device{LinkAttrs: netlink.LinkAttrs{Name: "ge-0-0-0", Index: 42, EncapType: "ether"}},
		}, nil
	})
	t.Cleanup(restoreList)

	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		reapplier.Run(ctx)
	}()

	var producers sync.WaitGroup
	producers.Add(1)
	go func() {
		defer producers.Done()
		for i := 0; i < 40; i++ {
			links := []netlink.Link{
				&netlink.Device{LinkAttrs: netlink.LinkAttrs{Name: "ge-0-0-0", Index: 10 + (i % 3), TxQLen: 10000, EncapType: "ether"}},
			}
			if i%2 == 0 {
				links = append(links, &netlink.Device{LinkAttrs: netlink.LinkAttrs{Name: "ge-0-0-1", Index: 20 + (i % 2), TxQLen: 10000, EncapType: "ether"}})
			}
			res := simulatedCompileTune19097(links...)
			reapplier.SyncFromApplyResult(ApplyResultFromCompileResult(res))
		}
	}()

	producers.Add(1)
	go func() {
		defer producers.Done()
		for i := 0; i < 80; i++ {
			idx := 10 + (i % 5)
			if i%4 == 0 {
				reapplier.OnLinkUpdate(linkUpdate19097(unix.RTM_DELLINK, &netlink.Device{
					LinkAttrs: netlink.LinkAttrs{Name: "ge-0-0-0", Index: idx, EncapType: "ether"},
				}))
			} else {
				reapplier.OnLinkUpdate(linkUpdate19097(unix.RTM_NEWLINK, &netlink.Device{
					LinkAttrs: netlink.LinkAttrs{Name: "ge-0-0-0", Index: idx, EncapType: "ether"},
				}))
			}
			if i%10 == 0 {
				reapplier.QueueResync()
			}
		}
	}()

	producers.Wait()
	cancel()
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("RSSKeyReapplier worker did not exit cleanly on context cancel")
	}
	if rssCalls.Load() == 0 {
		t.Fatal("expected at least one RSS hash key ethtool call during concurrent stress")
	}
}
