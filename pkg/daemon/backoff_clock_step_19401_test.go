package daemon

import (
	"context"
	"errors"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	xnft "github.com/psaab/xpf/pkg/nftables"
	"github.com/vishvananda/netlink"
	"golang.org/x/sync/semaphore"
)

func TestFullResyncBackoffSurvivesBackwardClockStep19401(t *testing.T) {
	t.Run("window_boundaries_reanchor_and_monotonic", func(t *testing.T) {
		d := &Daemon{}
		t0 := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)

		if d.fullResyncHeldOff(t0) {
			t.Fatal("unarmed daemon must not report FullResync held off")
		}
		d.holdOffFullResync(t0)

		if !d.fullResyncHeldOff(t0) {
			t.Fatal("just-armed backoff must hold off at t0")
		}
		if !d.fullResyncHeldOff(t0.Add(fullResyncRetryBackoff / 2)) {
			t.Fatal("backoff must still hold off inside 1s window")
		}
		if d.fullResyncHeldOff(t0.Add(fullResyncRetryBackoff)) {
			t.Fatal("backoff must expire at t0 + fullResyncRetryBackoff")
		}
		if d.fullResyncHeldOff(t0.Add(-time.Nanosecond)) {
			t.Fatal("#19401: backward wall-clock step (-1ns) must not pin FullResync backoff")
		}
		tBack := t0.Add(-time.Hour)
		if d.fullResyncHeldOff(tBack) {
			t.Fatal("#19401: backward wall-clock step (-1h) must not pin FullResync backoff")
		}

		// Re-arming after a backward step must re-anchor at tBack and expire
		// cleanly at tBack + fullResyncRetryBackoff.
		d.holdOffFullResync(tBack)
		if !d.fullResyncHeldOff(tBack.Add(fullResyncRetryBackoff / 2)) {
			t.Fatal("control: re-anchored backoff must hold off inside 1s window")
		}
		if d.fullResyncHeldOff(tBack.Add(fullResyncRetryBackoff)) {
			t.Fatal("control: re-anchored backoff must expire at 1s")
		}

		// Real time.Now() retains Go's monotonic reading across deterministic offsets.
		mono := time.Now()
		d.holdOffFullResync(mono)
		if !d.fullResyncHeldOff(mono.Add(fullResyncRetryBackoff / 2)) {
			t.Fatal("monotonic time.Now() backoff must hold off inside 1s window")
		}
		if d.fullResyncHeldOff(mono.Add(fullResyncRetryBackoff)) {
			t.Fatal("monotonic time.Now() backoff must expire at 1s")
		}
		d.clearFullResyncHoldOff()
		if d.fullResyncHeldOff(mono) {
			t.Fatal("cleared backoff must not hold off")
		}
	})

	t.Run("handleEventStreamFullResync_unblocks_and_reanchors_after_backward_step", func(t *testing.T) {
		d, ss, exporter := resyncFixture9767(t, transitOpen9767())
		ss.FillSendQueueForTesting()

		if d.handleEventStreamFullResync() {
			t.Fatal("setup: full send queue must decline and arm retry backoff")
		}
		if got := exporter.exports.Load(); got != 1 {
			t.Fatalf("setup: exports = %d, want 1", got)
		}
		armed := d.fullResyncRetryArmedAt.Load()
		if armed == nil {
			t.Fatal("setup: failed export must arm fullResyncRetryArmedAt")
		}
		if !d.fullResyncHeldOff(armed.Add(fullResyncRetryBackoff / 2)) {
			t.Fatal("control: armed backoff must hold off inside 1s window")
		}

		// Simulate a 1h backward wall-clock step while the send queue is STILL
		// full: the retry must unblock (not stay pinned), fail again, and
		// re-anchor fullResyncRetryArmedAt to a fresh timestamp.
		futureWall := time.Now().Round(0).Add(time.Hour)
		d.holdOffFullResync(futureWall)
		staleArmed := d.fullResyncRetryArmedAt.Load()

		if d.handleEventStreamFullResync() {
			t.Fatal("control: export into still-full send queue must still decline")
		}
		if got := exporter.exports.Load(); got != 2 {
			t.Fatalf("#19401: exports after backward step = %d, want 2", got)
		}
		reanchored := d.fullResyncRetryArmedAt.Load()
		if reanchored == nil || reanchored == staleArmed {
			t.Fatal("#19401: failed post-step retry did not re-anchor fullResyncRetryArmedAt")
		}
		if !d.fullResyncHeldOff(reanchored.Add(fullResyncRetryBackoff / 2)) {
			t.Fatal("control: re-anchored backoff must hold off inside 1s window")
		}

		// Drain the send queue, simulate another backward wall-clock step, and
		// confirm the retry succeeds and clears the backoff.
		queuedTypes9767(ss)
		d.holdOffFullResync(time.Now().Round(0).Add(time.Hour))

		if !d.handleEventStreamFullResync() {
			t.Fatal("#19401: backward wall-clock step pinned FullResync backoff and head-blocked the stream")
		}
		if got := exporter.exports.Load(); got != 3 {
			t.Fatalf("#19401: exports after second backward step = %d, want 3", got)
		}
		if d.fullResyncRetryArmedAt.Load() != nil {
			t.Fatal("successful FullResync export must clear the retry backoff")
		}
	})

	t.Run("repayOwedFullResyncIfDue_unblocks_after_backward_step", func(t *testing.T) {
		d, ss, exporter := resyncFixture9767(t, transitOpen9767())
		d.userspaceFullResyncOwedWhileDown.Store(true)

		futureWall := time.Now().Round(0).Add(time.Hour)
		d.holdOffFullResync(futureWall)

		d.repayOwedFullResyncIfDue()
		if d.userspaceFullResyncOwedWhileDown.Load() {
			t.Fatal("#19401: backward wall-clock step kept owed FullResync pinned")
		}
		if got := exporter.exports.Load(); got != 1 {
			t.Fatalf("#19401: repayment exports after backward step = %d, want 1", got)
		}
		if got := queuedTypes9767(ss); len(got) != 1 || got[0] != "session_v4" {
			t.Fatalf("repayment queued %v, want [session_v4]", got)
		}
	})

	t.Run("concurrent_waiter_honors_locked_backoff_recheck", func(t *testing.T) {
		d, ss, exporter := resyncFixture9767(t, transitOpen9767())
		d.fullResyncInstallWaitForTest = 20 * time.Millisecond
		ss.FillSendQueueForTesting()
		d.userspaceFullResyncOwedWhileDown.Store(true)

		inExport := make(chan struct{})
		releaseExport := make(chan struct{})
		var releaseOnce atomic.Bool
		exporter.during = func() {
			if releaseOnce.CompareAndSwap(false, true) {
				close(inExport)
				<-releaseExport
			}
		}

		firstDone := make(chan bool, 1)
		go func() {
			firstDone <- d.handleEventStreamFullResync()
		}()
		<-inExport

		// Launch a concurrent repayment caller while the first export holds
		// userspaceDeltaSyncMu (before backoff is armed), so it passes the
		// lock-free fast-path check and blocks on userspaceDeltaSyncMu.Lock().
		secondDone := make(chan struct{})
		go func() {
			defer close(secondDone)
			d.repayOwedFullResyncIfDue()
		}()
		// Wait briefly for the second goroutine to enter the lock wait before
		// releasing the first export to fail and arm backoff under the lock.
		time.Sleep(20 * time.Millisecond)
		close(releaseExport)

		if <-firstDone {
			t.Fatal("setup: first export into full send queue must fail")
		}
		<-secondDone
		if got := exporter.exports.Load(); got != 1 {
			t.Fatalf("#19401: concurrent waiter bypassed freshly armed backoff (exports = %d, want 1)", got)
		}
		if !d.userspaceFullResyncOwedWhileDown.Load() {
			t.Fatal("control: declined repayment must keep owed debt armed")
		}
	})
}

func TestIpsecOverlayRetrySurvivesBackwardClockStep19401(t *testing.T) {
	t.Run("window_boundaries_reanchor_and_monotonic", func(t *testing.T) {
		d := &Daemon{}
		key := testKey(ipsecReadyUnsafe, 4, ipsecTopologyTuple{Kind: "xfrmi", Ifindex: 11, Name: "st0"})
		permit := testClosingRecord(8, 12, key, 4)
		otherGen := testClosingRecord(8, 12, key, 5)
		otherSeq := testClosingRecord(8, 13, key, 4)
		t0 := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)

		if d.ipsecOverlayRetryHeldOff(permit, t0) {
			t.Fatal("unarmed daemon must not hold off IPsec overlay retry")
		}
		d.armIpsecOverlayRetry(permit, t0)

		if !d.ipsecOverlayRetryHeldOff(permit, t0) {
			t.Fatal("just-armed IPsec overlay retry must hold off at t0")
		}
		if !d.ipsecOverlayRetryHeldOff(permit, t0.Add(ipsecOverlayRetryBackoff/2)) {
			t.Fatal("IPsec overlay retry must hold off inside 250ms window")
		}
		if d.ipsecOverlayRetryHeldOff(permit, t0.Add(ipsecOverlayRetryBackoff)) {
			t.Fatal("IPsec overlay retry must expire at 250ms")
		}
		if d.ipsecOverlayRetryHeldOff(otherGen, t0.Add(time.Millisecond)) {
			t.Fatal("newer watch generation must bypass prior generation retry backoff")
		}
		if d.ipsecOverlayRetryHeldOff(otherSeq, t0.Add(time.Millisecond)) {
			t.Fatal("newer closeRequestSeq must bypass prior sequence retry backoff")
		}
		if d.ipsecOverlayRetryHeldOff(permit, t0.Add(-time.Nanosecond)) {
			t.Fatal("#19401: backward wall-clock step (-1ns) must not pin IPsec overlay retry")
		}
		tBack := t0.Add(-time.Hour)
		if d.ipsecOverlayRetryHeldOff(permit, tBack) {
			t.Fatal("#19401: backward wall-clock step (-1h) must not pin IPsec overlay retry")
		}

		// Re-arming after a backward step must re-anchor at tBack and expire
		// cleanly at tBack + ipsecOverlayRetryBackoff.
		d.armIpsecOverlayRetry(permit, tBack)
		if !d.ipsecOverlayRetryHeldOff(permit, tBack.Add(ipsecOverlayRetryBackoff/2)) {
			t.Fatal("control: re-anchored IPsec overlay retry must hold off inside 250ms")
		}
		if d.ipsecOverlayRetryHeldOff(permit, tBack.Add(ipsecOverlayRetryBackoff)) {
			t.Fatal("control: re-anchored IPsec overlay retry must expire at 250ms")
		}

		// Real time.Now() retains Go's monotonic reading across deterministic offsets.
		mono := time.Now()
		d.armIpsecOverlayRetry(permit, mono)
		if !d.ipsecOverlayRetryHeldOff(permit, mono.Add(ipsecOverlayRetryBackoff/2)) {
			t.Fatal("monotonic time.Now() IPsec overlay retry must hold off inside 250ms")
		}
		if d.ipsecOverlayRetryHeldOff(permit, mono.Add(ipsecOverlayRetryBackoff)) {
			t.Fatal("monotonic time.Now() IPsec overlay retry must expire at 250ms")
		}
		d.clearIpsecOverlayRetry()
		if d.ipsecOverlayRetryHeldOff(permit, mono) {
			t.Fatal("cleared IPsec overlay retry must not hold off")
		}
	})

	t.Run("reconcileIpsecHostInputFence_unblocks_and_reanchors_after_backward_step", func(t *testing.T) {
		origInstaller := nftInstallerImpl
		origDelete := conntrackDeleteFilters
		origOverlayDelete := hostInputFenceConntrackDeleteFilters
		origCensus := hostInputFenceAllLocalAddrs
		t.Cleanup(func() {
			nftInstallerImpl = origInstaller
			conntrackDeleteFilters = origDelete
			hostInputFenceConntrackDeleteFilters = origOverlayDelete
			hostInputFenceAllLocalAddrs = origCensus
		})
		hostInputFenceAllLocalAddrs = func() ([]string, error) { return nil, nil }
		conntrackDeleteFilters = func(netlink.InetFamily, ...netlink.CustomConntrackFilter) (uint, error) { return 0, nil }
		hostInputFenceConntrackDeleteFilters = func(netlink.InetFamily, ...netlink.CustomConntrackFilter) (uint, error) { return 0, nil }

		var failReadback atomic.Bool
		failReadback.Store(true)
		var readbackCalls atomic.Int64
		nftInstallerImpl = &fakeNftInstaller{
			overlayReadback: func(xnft.HostInputFenceOverlay) error {
				readbackCalls.Add(1)
				if failReadback.Load() {
					return errors.New("transient overlay readback error")
				}
				return nil
			},
		}

		store := newConfigStore(t, filepath.Join(t.TempDir(), "config.db"))
		if err := store.EnterConfigure(); err != nil {
			t.Fatalf("EnterConfigure: %v", err)
		}
		if err := store.LoadOverride("system { host-name ipsec-backoff-19401; }"); err != nil {
			t.Fatalf("LoadOverride: %v", err)
		}
		if _, err := store.Commit(); err != nil {
			t.Fatalf("Commit: %v", err)
		}
		d := &Daemon{
			store:    store,
			applySem: semaphore.NewWeighted(1),
			ipsecS4:  newIpsecSupervisor(),
		}
		key := testKey(ipsecReadyUnsafe, 4, ipsecTopologyTuple{Kind: "xfrmi", Ifindex: 11, Name: "st0"})
		permit := testClosingRecord(8, 12, key, 4)
		d.ipsecS4.permit.Store(permit)
		d.ipsecS4.watch.Store(&TransitWatchSnapshot{Generation: 4, Ready: ipsecReadyUnsafe, Tuples: key.Tuples})

		// First pass fails readback (plus fallback restore readback) and arms
		// the 250ms retry backoff. Check the armed state deterministically
		// rather than racing real wall-clock 250ms under -race contention.
		d.reconcileIpsecHostInputFence(context.Background())
		afterFail := readbackCalls.Load()
		if afterFail == 0 {
			t.Fatal("setup: expected reconcile to attempt overlay readback")
		}
		retry := d.ipsecOverlayRetry.Load()
		if retry == nil {
			t.Fatal("setup: failed reconcile must arm ipsecOverlayRetry")
		}
		if retry.watchGeneration != permit.watchGeneration || retry.closeRequestSeq != permit.closeRequestSeq {
			t.Fatalf("setup: armed retry (%d,%d), want (%d,%d)",
				retry.watchGeneration, retry.closeRequestSeq, permit.watchGeneration, permit.closeRequestSeq)
		}
		if !d.ipsecOverlayRetryHeldOff(permit, retry.armedAt.Add(ipsecOverlayRetryBackoff/2)) {
			t.Fatal("control: armed retry must hold off inside 250ms window")
		}
		if d.ipsecOverlayRetryHeldOff(permit, retry.armedAt.Add(ipsecOverlayRetryBackoff)) {
			t.Fatal("control: armed retry must expire at 250ms")
		}

		// Simulate a 1h backward wall-clock step while readback is STILL
		// failing: reconcile must run (not stay pinned) and re-anchor retry.
		d.armIpsecOverlayRetry(permit, time.Now().Round(0).Add(time.Hour))
		staleRetry := d.ipsecOverlayRetry.Load()
		d.reconcileIpsecHostInputFence(context.Background())
		afterSecondFail := readbackCalls.Load()
		if afterSecondFail <= afterFail {
			t.Fatalf("#19401: backward wall-clock step pinned IPsec overlay reconcile (readbackCalls = %d, want > %d)",
				afterSecondFail, afterFail)
		}
		reanchored := d.ipsecOverlayRetry.Load()
		if reanchored == nil || reanchored == staleRetry {
			t.Fatal("#19401: failed post-step reconcile did not re-anchor ipsecOverlayRetry")
		}
		if !d.ipsecOverlayRetryHeldOff(permit, reanchored.armedAt.Add(ipsecOverlayRetryBackoff/2)) {
			t.Fatal("control: re-anchored retry must hold off inside 250ms window")
		}

		// Now allow readback to succeed, simulate a backward step, and verify
		// reconcile installs/ACKs the overlay and clears retry.
		failReadback.Store(false)
		d.armIpsecOverlayRetry(permit, time.Now().Round(0).Add(time.Hour))
		d.reconcileIpsecHostInputFence(context.Background())
		if got := readbackCalls.Load(); got != afterSecondFail+1 {
			t.Fatalf("#19401: backward wall-clock step pinned IPsec overlay reconcile (readbackCalls = %d, want %d)",
				got, afterSecondFail+1)
		}
		if d.ipsecOverlayRetry.Load() != nil {
			t.Fatal("successful reconcile must clear ipsecOverlayRetry")
		}
		if !hostInputFenceOverlayAuthorityMatches(d.ipsecOverlayAcked.Load(), permit) {
			t.Fatal("reconcile after backward step did not ACK the desired overlay")
		}
	})
}
