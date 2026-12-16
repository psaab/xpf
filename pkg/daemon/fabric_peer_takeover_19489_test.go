package daemon

import (
	"context"
	"log/slog"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sync/semaphore"

	"github.com/psaab/xpf/pkg/cluster"
	"github.com/psaab/xpf/pkg/config"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
	"github.com/psaab/xpf/pkg/fabricsegment"
)

type capturedLog19489 struct {
	level slog.Level
	msg   string
}

type captureSlogHandler19489 struct {
	mu      sync.Mutex
	records []capturedLog19489
}

func (h *captureSlogHandler19489) Enabled(context.Context, slog.Level) bool { return true }
func (h *captureSlogHandler19489) Handle(_ context.Context, r slog.Record) error {
	h.mu.Lock()
	h.records = append(h.records, capturedLog19489{level: r.Level, msg: r.Message})
	h.mu.Unlock()
	return nil
}
func (h *captureSlogHandler19489) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h *captureSlogHandler19489) WithGroup(string) slog.Handler      { return h }

func (h *captureSlogHandler19489) count(level slog.Level, substr string) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	n := 0
	for _, r := range h.records {
		if r.level == level && strings.Contains(r.msg, substr) {
			n++
		}
	}
	return n
}

// takeoverTestFixture19489 wires a Daemon with live dpuserspace resolver,
// mutable overlay/parent neighbor tables, mutable peer incarnation source, and
// an isolated fabricsegment.Monitor whose armed links mirror SyncFabricState.
type takeoverTestFixture19489 struct {
	d       *Daemon
	rec     *fabricProgramRecorder
	mon     *fabricsegment.Monitor
	logs    *captureSlogHandler19489
	slot    int
	peerIP  string
	parent  string
	overlay string

	mu          sync.Mutex
	overlayV4   []netlink.Neigh
	parentV4    []netlink.Neigh
	incarnation fabricPeerIncarnation
}

func newTakeoverTestFixture19489(t *testing.T, slot int) *takeoverTestFixture19489 {
	t.Helper()
	peerIP := "10.99.13.2"
	parentName := "ge-0-0-0"
	overlayName := "fab0"
	parentIdx, overlayIdx := 11, 12
	if slot == 1 {
		peerIP = "10.99.14.2"
		parentName = "ge-0-0-1"
		overlayName = "fab1"
		parentIdx, overlayIdx = 21, 22
	}
	dpuserspace.RegisterFabricPeerMACConstraint(peerIP, nil)
	t.Cleanup(func() { dpuserspace.RegisterFabricPeerMACConstraint(peerIP, nil) })

	logs := &captureSlogHandler19489{}
	prevLog := slog.Default()
	slog.SetDefault(slog.New(logs))
	t.Cleanup(func() { slog.SetDefault(prevLog) })

	mon := fabricsegment.NewMonitor(nil)
	prevMon := fabricsegment.SwapDefault(mon)
	t.Cleanup(func() {
		mon.Stop()
		fabricsegment.SwapDefault(prevMon)
	})

	f := &takeoverTestFixture19489{
		mon:     mon,
		logs:    logs,
		slot:    slot,
		peerIP:  peerIP,
		parent:  parentName,
		overlay: overlayName,
	}

	parent := &testLink{attrs: netlink.LinkAttrs{
		Name:         parentName,
		Index:        parentIdx,
		OperState:    netlink.OperUp,
		TxQLen:       10000,
		HardwareAddr: mustMAC(t, fabPeerTestLocalMAC),
	}}
	overlay := &testLink{attrs: netlink.LinkAttrs{
		Name:         overlayName,
		Index:        overlayIdx,
		ParentIndex:  parentIdx,
		OperState:    netlink.OperUp,
		TxQLen:       10000,
		HardwareAddr: mustMAC(t, fabPeerTestLocalMAC),
	}}

	neighFn := func(ifindex, family int) ([]netlink.Neigh, error) {
		f.mu.Lock()
		defer f.mu.Unlock()
		switch {
		case ifindex == overlayIdx && family == netlink.FAMILY_V4:
			return append([]netlink.Neigh(nil), f.overlayV4...), nil
		case ifindex == parentIdx && family == netlink.FAMILY_V4:
			return append([]netlink.Neigh(nil), f.parentV4...), nil
		default:
			return nil, nil
		}
	}

	rec := &fabricProgramRecorder{neighFn: neighFn}

	slots := [2]fabricSlot{{name: "fabric"}, {name: "fabric1"}}
	slots[slot].iface = parentName
	slots[slot].overlay = overlayName
	slots[slot].peerIP = net.ParseIP(peerIP)

	d := &Daemon{
		fabricSlots: slots,
		linkByNameFn: mockLinkByName(map[string]*testLink{
			parentName:  parent,
			overlayName: overlay,
		}),
		neighListFn: neighFn,
		fabricPeerIncarnationFn: func() fabricPeerIncarnation {
			f.mu.Lock()
			defer f.mu.Unlock()
			return f.incarnation
		},
	}
	d.setDataplane(&fabricProgramDP{ha: rec})
	f.d = d
	f.rec = rec
	return f
}

func (f *takeoverTestFixture19489) syncToMonitor(t *testing.T) {
	t.Helper()
	parentIdx, overlayIdx := 11, 12
	if f.slot == 1 {
		parentIdx, overlayIdx = 21, 22
	}
	res := dpuserspace.ResolveFabricPeerWithNeighbours(overlayIdx, parentIdx, f.peerIP, mustMAC(t, fabPeerTestLocalMAC), f.d.neighListFn)
	f.mon.Update([]fabricsegment.Link{{
		Name:          f.overlay,
		Parent:        f.parent,
		ParentIfindex: parentIdx,
		LocalMAC:      mustMAC(t, fabPeerTestLocalMAC),
		PeerMAC:       res.PeerMAC,
	}})
}

func (f *takeoverTestFixture19489) refresh() bool {
	return f.d.refreshFabricFwdSlot(
		context.Background(), f.d.clusterCommsGen, f.slot,
		f.parent, f.overlay, net.ParseIP(f.peerIP), false,
	)
}

func (f *takeoverTestFixture19489) setIncarnation(inc fabricPeerIncarnation) {
	f.mu.Lock()
	f.incarnation = inc
	f.mu.Unlock()
}

func (f *takeoverTestFixture19489) setOverlayV4(neighs ...netlink.Neigh) {
	f.mu.Lock()
	f.overlayV4 = neighs
	f.mu.Unlock()
}

func (f *takeoverTestFixture19489) setParentV4(neighs ...netlink.Neigh) {
	f.mu.Lock()
	f.parentV4 = neighs
	f.mu.Unlock()
}

func drainChan19489(ch chan struct{}) int {
	n := 0
	for {
		select {
		case <-ch:
			n++
		default:
			return n
		}
	}
}

// TestFabricPeerTakeoverRejectedPreservesPinRedirectsAndAlarms19489 (#19489):
// primary regression gate across both fab0 (slot 0) and fab1 (slot 1).
// A third speaker claiming peerIP in the kernel neighbor table while the peer's
// control-plane incarnation is unchanged must NOT overwrite the pinned peer MAC,
// must NOT repoint redirects to the intruder, must NOT retire active #18719 or
// #18775 alarms, must NOT add the intruder MAC to the watched peer identity,
// and MUST emit a WARN log and raise the #19489 conflict alarm — including when
// the competing MAC sits on the parent table while overlay is intact.
func TestFabricPeerTakeoverRejectedPreservesPinRedirectsAndAlarms19489(t *testing.T) {
	for _, slot := range []int{0, 1} {
		name := "fab0"
		if slot == 1 {
			name = "fab1"
		}
		t.Run(name, func(t *testing.T) {
			f := newTakeoverTestFixture19489(t, slot)
			f.setIncarnation(fabricPeerIncarnation{
				bootEpoch:        1000,
				bootEpochLatched: true,
				bootInc:          "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			})
			f.setOverlayV4(fabPeerNeigh(t, f.peerIP, fabPeerTestPeerMAC))

			// Step 1: Initial address-matched learn pins the real peer MAC.
			if !f.refresh() {
				t.Fatal("initial refreshFabricFwdSlot returned false")
			}
			f.syncToMonitor(t)
			if got := f.d.fabricPeerMACHint(slot); got == nil || got.String() != fabPeerTestPeerMAC {
				t.Fatalf("pinned MAC = %v, want %s", got, fabPeerTestPeerMAC)
			}

			// Raise #18775 unstamped-ingress alarm on the armed watcher.
			f.mon.ObserveUnstampedIngressDrops(map[string]uint64{f.parent: 0})
			f.mon.ObserveUnstampedIngressDrops(map[string]uint64{f.parent: 5})
			if alarms := f.mon.Alarms(); len(alarms) != 1 || !strings.Contains(alarms[0], "#18775") {
				t.Fatalf("precondition alarms = %v, want #18775 alarm", alarms)
			}

			// Step 2: Third speaker spoofs peerIP on overlay AND parent.
			f.setOverlayV4(fabPeerNeigh(t, f.peerIP, fabPeerTestDecoyMAC))
			f.setParentV4(fabPeerNeigh(t, f.peerIP, fabPeerTestDecoyMAC))
			f.rec.mu.Lock()
			syncsBefore := f.rec.syncs
			f.rec.mu.Unlock()

			if !f.refresh() {
				t.Fatal("refreshFabricFwdSlot returned false; expected retain on populated slot without redirecting to intruder")
			}

			if got := f.d.fabricPeerMACHint(slot); got == nil || got.String() != fabPeerTestPeerMAC {
				t.Fatalf("pinned MAC overwritten on takeover: got %v, want %s", got, fabPeerTestPeerMAC)
			}
			for _, m := range f.rec.programmedPeerMACs() {
				if m == fabPeerTestDecoyMAC {
					t.Fatalf("intruder MAC %s was programmed as fabric peer", fabPeerTestDecoyMAC)
				}
			}
			f.rec.mu.Lock()
			syncsAfter := f.rec.syncs
			f.rec.mu.Unlock()
			if syncsAfter != syncsBefore {
				t.Fatalf("SyncFabricState called on failed/rejected takeover (%d -> %d)", syncsBefore, syncsAfter)
			}

			// Even if SyncFabricState runs, live resolver fails closed ("") so
			// watcher keeps pinned peer MAC and #18775 + #19489 alarms survive.
			f.syncToMonitor(t)
			watched := f.mon.Watched()
			if len(watched) != 1 || watched[0].PeerMAC.String() != fabPeerTestPeerMAC {
				t.Fatalf("Watched() after takeover = %+v, want pinned %s", watched, fabPeerTestPeerMAC)
			}
			alarms := f.mon.Alarms()
			var saw18775, saw19489 bool
			for _, line := range alarms {
				if strings.Contains(line, "#18775") && strings.Contains(line, "5 frame(s)") {
					saw18775 = true
				}
				if strings.Contains(line, "#19489") && strings.Contains(line, fabPeerTestDecoyMAC) && strings.Contains(line, f.peerIP) {
					saw19489 = true
				}
			}
			if !saw18775 || !saw19489 {
				t.Fatalf("expected #18775 preserved and #19489 conflict raised, got alarms=%v", alarms)
			}
			if got := f.logs.count(slog.LevelWarn, "refusing competing MAC claiming pinned"); got != 1 {
				t.Fatalf("daemon WARN count = %d, want 1", got)
			}

			// Step 3: Overlay-only spoof with intact parent still resolves pinned peer.
			f.setParentV4(fabPeerNeigh(t, f.peerIP, fabPeerTestPeerMAC))
			if !f.refresh() {
				t.Fatal("overlay-only spoof with intact parent failed to resolve pinned peer")
			}
			gotMACs := f.rec.programmedPeerMACs()
			if len(gotMACs) == 0 || gotMACs[len(gotMACs)-1] != fabPeerTestPeerMAC {
				t.Fatalf("last programmed MAC = %v, want pinned %s", gotMACs, fabPeerTestPeerMAC)
			}

			// Step 4: Overlay healthy + parent poisoned with a second intruder MAC
			// must still detect and report the parent intruder!
			const parentIntruder = "02:00:00:00:00:88"
			f.setOverlayV4(fabPeerNeigh(t, f.peerIP, fabPeerTestPeerMAC))
			f.setParentV4(fabPeerNeigh(t, f.peerIP, parentIntruder))
			if !f.refresh() {
				t.Fatal("overlay-healthy + parent-poisoned refresh failed")
			}
			foundParentIntruder := false
			for _, line := range f.mon.Alarms() {
				if strings.Contains(line, "#19489") && strings.Contains(line, parentIntruder) {
					foundParentIntruder = true
				}
			}
			if !foundParentIntruder {
				t.Fatalf("parent-only competing MAC %s was hidden behind healthy overlay; alarms=%v", parentIntruder, f.mon.Alarms())
			}

			// Step 5: Zero, multicast, and localMAC entries are rejected cleanly.
			f.setOverlayV4(
				fabPeerNeigh(t, f.peerIP, "00:00:00:00:00:00"),
				fabPeerNeigh(t, f.peerIP, "01:00:5e:00:00:01"),
				fabPeerNeigh(t, f.peerIP, fabPeerTestLocalMAC),
			)
			f.setParentV4()
			f.refresh()
			if got := f.d.fabricPeerMACHint(slot); got == nil || got.String() != fabPeerTestPeerMAC {
				t.Fatalf("invalid/self candidate corrupted pin: got %v, want %s", got, fabPeerTestPeerMAC)
			}
		})
	}
}

// TestFabricPeerTakeoverRejectedDuringBootLearning19489 (#19489):
// pinning before the first heartbeat / BulkStart arrives (unknown -> known)
// is initial learning, NOT a peer restart, so a competing MAC must still be
// rejected after the peer's initial incarnation is learned.
func TestFabricPeerTakeoverRejectedDuringBootLearning19489(t *testing.T) {
	f := newTakeoverTestFixture19489(t, 0)
	f.setOverlayV4(fabPeerNeigh(t, f.peerIP, fabPeerTestPeerMAC))
	if !f.refresh() {
		t.Fatal("initial boot refresh failed")
	}

	f.setIncarnation(fabricPeerIncarnation{
		bootEpoch:        500,
		bootEpochLatched: true,
		bootInc:          "11111111111111111111111111111111",
	})
	f.d.observeFabricPeerIncarnation()

	f.setOverlayV4(fabPeerNeigh(t, f.peerIP, fabPeerTestDecoyMAC))
	f.refresh()
	if got := f.d.fabricPeerMACHint(0); got == nil || got.String() != fabPeerTestPeerMAC {
		t.Fatalf("boot learning (unknown -> known) allowed takeover: got %v, want %s", got, fabPeerTestPeerMAC)
	}
}

// TestFabricPeerLegitimateRotationStaleAndTwoSignalGuards19489 (#19489):
// proves:
//  1. PeerBootEpoch advance rotates to a NUD_REACHABLE new MAC even after a
//     pre-reboot NUD_STALE entry for the old MAC was seen.
//  2. A pre-poisoned NUD_STALE intruder on overlay CANNOT hijack a peer
//     restart (both when parent holds the REACHABLE pinned MAC and when parent
//     is empty — Case 3 requires FabricNeighReachable).
//  3. Two-signal OS reboot race: rotating on PeerBootEpoch clears the stale
//     pre-reboot bootInc so the trailing BulkStart(incB) latches cleanly
//     without opening a second rotation window to an intruder.
//  4. PeerBootIncarnation switch rotates on fabric-transport / unkeyed clusters.
//  5. Same-MAC reboot confirmed NUD_REACHABLE re-locks pin against later spoof.
func TestFabricPeerLegitimateRotationStaleAndTwoSignalGuards19489(t *testing.T) {
	const newPeerMAC = "02:00:00:00:00:cc"

	t.Run("boot epoch advance rotates to REACHABLE new MAC after stale old-MAC refresh", func(t *testing.T) {
		f := newTakeoverTestFixture19489(t, 0)
		f.setIncarnation(fabricPeerIncarnation{bootEpoch: 100, bootEpochLatched: true})
		f.setOverlayV4(fabPeerNeigh(t, f.peerIP, fabPeerTestPeerMAC))
		if !f.refresh() {
			t.Fatal("initial refresh failed")
		}

		f.setIncarnation(fabricPeerIncarnation{bootEpoch: 200, bootEpochLatched: true})
		staleOld := fabPeerNeigh(t, f.peerIP, fabPeerTestPeerMAC)
		staleOld.State = netlink.NUD_STALE
		f.setOverlayV4(staleOld)
		f.refresh()

		// Pre-poisoned NUD_STALE intruder MUST NOT hijack rotation!
		staleIntruder := fabPeerNeigh(t, f.peerIP, fabPeerTestDecoyMAC)
		staleIntruder.State = netlink.NUD_STALE
		f.setOverlayV4(staleIntruder)
		f.refresh()
		if got := f.d.fabricPeerMACHint(0); got == nil || got.String() != fabPeerTestPeerMAC {
			t.Fatalf("NUD_STALE intruder hijacked restart rotation: got %v, want %s", got, fabPeerTestPeerMAC)
		}

		// Replacement chassis answers ARP (NUD_REACHABLE) -> rotates cleanly.
		f.setOverlayV4(fabPeerNeigh(t, f.peerIP, newPeerMAC))
		if !f.refresh() {
			t.Fatal("refresh after peer boot epoch advance failed to rotate to new MAC")
		}
		if got := f.d.fabricPeerMACHint(0); got == nil || got.String() != newPeerMAC {
			t.Fatalf("pinned MAC after boot-epoch rotation = %v, want %s", got, newPeerMAC)
		}

		// Subsequent spoof under the same new epoch (200) must be rejected.
		f.setOverlayV4(fabPeerNeigh(t, f.peerIP, fabPeerTestDecoyMAC))
		f.refresh()
		if got := f.d.fabricPeerMACHint(0); got == nil || got.String() != newPeerMAC {
			t.Fatalf("spoof succeeded after rotation: got %v, want %s", got, newPeerMAC)
		}
	})

	t.Run("parent REACHABLE pinned MAC blocks overlay intruder even on peer restart", func(t *testing.T) {
		f := newTakeoverTestFixture19489(t, 0)
		f.setIncarnation(fabricPeerIncarnation{bootEpoch: 100, bootEpochLatched: true})
		f.setOverlayV4(fabPeerNeigh(t, f.peerIP, fabPeerTestPeerMAC))
		if !f.refresh() {
			t.Fatal("initial refresh failed")
		}

		// Peer restarts with same MAC (REACHABLE on parent), while overlay is
		// poisoned with REACHABLE intruder MAC.
		f.setIncarnation(fabricPeerIncarnation{bootEpoch: 200, bootEpochLatched: true})
		f.setOverlayV4(fabPeerNeigh(t, f.peerIP, fabPeerTestDecoyMAC))
		f.setParentV4(fabPeerNeigh(t, f.peerIP, fabPeerTestPeerMAC))
		if !f.refresh() {
			t.Fatal("refresh with REACHABLE pinned parent failed")
		}
		if got := f.d.fabricPeerMACHint(0); got == nil || got.String() != fabPeerTestPeerMAC {
			t.Fatalf("overlay intruder hijacked restart despite REACHABLE pinned parent: got %v, want %s", got, fabPeerTestPeerMAC)
		}
	})

	t.Run("two-signal OS reboot race epoch-first ignores stale bootInc between signals", func(t *testing.T) {
		f := newTakeoverTestFixture19489(t, 0)
		ch0 := make(chan struct{}, 4)
		f.d.clusterCommsMu.Lock()
		f.d.fabricSlots[0].refreshCh = ch0
		f.d.clusterCommsMu.Unlock()

		f.setIncarnation(fabricPeerIncarnation{
			bootEpoch:        100,
			bootEpochLatched: true,
			bootInc:          "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		})
		f.setOverlayV4(fabPeerNeigh(t, f.peerIP, fabPeerTestPeerMAC))
		if !f.refresh() {
			t.Fatal("initial refresh failed")
		}
		drainChan19489(ch0)

		// Signal 1 of OS reboot: UDP heartbeat arrives FIRST (epoch 100 -> 200),
		// while TCP BulkStart still reports old bootInc "aaaa...".
		f.setIncarnation(fabricPeerIncarnation{
			bootEpoch:        200,
			bootEpochLatched: true,
			bootInc:          "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		})
		f.setOverlayV4(fabPeerNeigh(t, f.peerIP, newPeerMAC))
		if !f.refresh() {
			t.Fatal("first half of OS reboot failed to rotate to newPeerMAC")
		}
		if got := f.d.fabricPeerMACHint(0); got == nil || got.String() != newPeerMAC {
			t.Fatalf("pinned MAC = %v, want %s", got, newPeerMAC)
		}

		// Intermediate ticks BETWEEN signal 1 and signal 2 while cur still
		// carries the stale pre-reboot bootInc "aaaa...": neither
		// observeFabricPeerIncarnation() nor refresh() may re-latch "aaaa...".
		f.d.observeFabricPeerIncarnation()
		if !f.refresh() {
			t.Fatal("intermediate refresh between reboot signals failed")
		}
		f.d.fabricMu.RLock()
		gotBootInc := f.d.fabricSlots[0].pinnedBootInc
		gotAwaitingInc := f.d.fabricSlots[0].awaitingBootIncFrom
		f.d.fabricMu.RUnlock()
		if gotBootInc != "" {
			t.Fatalf("intermediate tick re-latched stale pre-reboot bootInc %q, want empty", gotBootInc)
		}
		if gotAwaitingInc != "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" {
			t.Fatalf("awaitingBootIncFrom = %q, want old bootInc", gotAwaitingInc)
		}
		drainChan19489(ch0)

		// Signal 2 of same OS reboot: trailing TCP BulkStart arrives with new
		// bootInc "bbbb...". Must latch silently without waking refreshCh or
		// opening a second rotation window for an intruder!
		f.setIncarnation(fabricPeerIncarnation{
			bootEpoch:        200,
			bootEpochLatched: true,
			bootInc:          "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		})
		f.d.observeFabricPeerIncarnation()
		if n := drainChan19489(ch0); n != 0 {
			t.Fatalf("signal 2 woke refreshCh %d times, want 0 (silent latch)", n)
		}
		f.d.fabricMu.RLock()
		gotBootInc = f.d.fabricSlots[0].pinnedBootInc
		gotAwaitingInc = f.d.fabricSlots[0].awaitingBootIncFrom
		f.d.fabricMu.RUnlock()
		if gotBootInc != "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" || gotAwaitingInc != "" {
			t.Fatalf("after signal 2: pinnedBootInc=%q awaitingBootIncFrom=%q, want bbbb.../empty", gotBootInc, gotAwaitingInc)
		}

		f.setOverlayV4(fabPeerNeigh(t, f.peerIP, fabPeerTestDecoyMAC))
		f.refresh()
		if got := f.d.fabricPeerMACHint(0); got == nil || got.String() != newPeerMAC {
			t.Fatalf("trailing BulkStart of same OS reboot opened a second rotation window: got %v, want %s", got, newPeerMAC)
		}
	})

	t.Run("two-signal OS reboot race bootInc-first ignores stale bootEpoch between signals", func(t *testing.T) {
		f := newTakeoverTestFixture19489(t, 0)
		ch0 := make(chan struct{}, 4)
		f.d.clusterCommsMu.Lock()
		f.d.fabricSlots[0].refreshCh = ch0
		f.d.clusterCommsMu.Unlock()

		f.setIncarnation(fabricPeerIncarnation{
			bootEpoch:        100,
			bootEpochLatched: true,
			bootInc:          "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		})
		f.setOverlayV4(fabPeerNeigh(t, f.peerIP, fabPeerTestPeerMAC))
		if !f.refresh() {
			t.Fatal("initial refresh failed")
		}
		drainChan19489(ch0)

		// Signal 1 of OS reboot: TCP BulkStart arrives FIRST (bootInc aaaa -> bbbb),
		// while UDP heartbeat still reports old bootEpoch 100.
		f.setIncarnation(fabricPeerIncarnation{
			bootEpoch:        100,
			bootEpochLatched: true,
			bootInc:          "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		})
		f.setOverlayV4(fabPeerNeigh(t, f.peerIP, newPeerMAC))
		if !f.refresh() {
			t.Fatal("first half of OS reboot (bootInc-first) failed to rotate to newPeerMAC")
		}
		if got := f.d.fabricPeerMACHint(0); got == nil || got.String() != newPeerMAC {
			t.Fatalf("pinned MAC = %v, want %s", got, newPeerMAC)
		}

		// Intermediate ticks BETWEEN signal 1 and signal 2 while cur still
		// carries stale pre-reboot bootEpoch 100: neither
		// observeFabricPeerIncarnation() nor refresh() may re-latch 100.
		f.d.observeFabricPeerIncarnation()
		if !f.refresh() {
			t.Fatal("intermediate refresh between reboot signals failed")
		}
		f.d.fabricMu.RLock()
		gotEpochLatched := f.d.fabricSlots[0].pinnedBootEpochLatched
		gotAwaitingPending := f.d.fabricSlots[0].awaitingBootEpochPending
		gotAwaitingFloor := f.d.fabricSlots[0].awaitingBootEpochFloor
		f.d.fabricMu.RUnlock()
		if gotEpochLatched {
			t.Fatal("intermediate tick re-latched stale pre-reboot bootEpoch 100")
		}
		if !gotAwaitingPending || gotAwaitingFloor != 100 {
			t.Fatalf("awaitingBootEpoch pending=%v floor=%d, want true/100", gotAwaitingPending, gotAwaitingFloor)
		}
		drainChan19489(ch0)

		// Signal 2 of same OS reboot: trailing UDP heartbeat arrives with
		// bootEpoch 200. Must latch silently without opening a second window!
		f.setIncarnation(fabricPeerIncarnation{
			bootEpoch:        200,
			bootEpochLatched: true,
			bootInc:          "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		})
		f.d.observeFabricPeerIncarnation()
		if n := drainChan19489(ch0); n != 0 {
			t.Fatalf("signal 2 woke refreshCh %d times, want 0 (silent latch)", n)
		}
		f.d.fabricMu.RLock()
		gotEpoch := f.d.fabricSlots[0].pinnedBootEpoch
		gotEpochLatched = f.d.fabricSlots[0].pinnedBootEpochLatched
		gotAwaitingPending = f.d.fabricSlots[0].awaitingBootEpochPending
		f.d.fabricMu.RUnlock()
		if !gotEpochLatched || gotEpoch != 200 || gotAwaitingPending {
			t.Fatalf("after signal 2: epoch=%d latched=%v awaiting=%v, want 200/true/false", gotEpoch, gotEpochLatched, gotAwaitingPending)
		}

		f.setOverlayV4(fabPeerNeigh(t, f.peerIP, fabPeerTestDecoyMAC))
		f.refresh()
		if got := f.d.fabricPeerMACHint(0); got == nil || got.String() != newPeerMAC {
			t.Fatalf("trailing heartbeat of same OS reboot opened a second rotation window: got %v, want %s", got, newPeerMAC)
		}
	})

	t.Run("boot incarnation change rotates on fabric-transport or unkeyed cluster", func(t *testing.T) {
		f := newTakeoverTestFixture19489(t, 0)
		f.setIncarnation(fabricPeerIncarnation{bootInc: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"})
		f.setOverlayV4(fabPeerNeigh(t, f.peerIP, fabPeerTestPeerMAC))
		if !f.refresh() {
			t.Fatal("initial refresh failed")
		}

		f.setIncarnation(fabricPeerIncarnation{bootInc: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"})
		f.setOverlayV4(fabPeerNeigh(t, f.peerIP, newPeerMAC))
		if !f.refresh() {
			t.Fatal("refresh after boot incarnation change failed")
		}
		if got := f.d.fabricPeerMACHint(0); got == nil || got.String() != newPeerMAC {
			t.Fatalf("pinned MAC after boot-incarnation rotation = %v, want %s", got, newPeerMAC)
		}
	})

	t.Run("same-MAC reboot confirmed REACHABLE re-locks pin against later spoof", func(t *testing.T) {
		f := newTakeoverTestFixture19489(t, 0)
		f.setIncarnation(fabricPeerIncarnation{bootEpoch: 100, bootEpochLatched: true})
		f.setOverlayV4(fabPeerNeigh(t, f.peerIP, fabPeerTestPeerMAC))
		if !f.refresh() {
			t.Fatal("initial refresh failed")
		}

		f.setIncarnation(fabricPeerIncarnation{bootEpoch: 200, bootEpochLatched: true})
		f.setOverlayV4(fabPeerNeigh(t, f.peerIP, fabPeerTestPeerMAC))
		if !f.refresh() {
			t.Fatal("same-MAC reboot refresh failed")
		}

		f.setOverlayV4(fabPeerNeigh(t, f.peerIP, fabPeerTestDecoyMAC))
		f.refresh()
		if got := f.d.fabricPeerMACHint(0); got == nil || got.String() != fabPeerTestPeerMAC {
			t.Fatalf("same-MAC reboot left rotation window open to later spoof: got %v, want %s", got, fabPeerTestPeerMAC)
		}
	})
}

// TestFabricPeerWiredCallbacksAndNoStorm19489 (#19489):
// RED-on-revert coverage for EVERY production wiring site:
//  1. wireSessionSyncPeerCallbacks(ss) -> ss.OnBulkSyncReceived() (no
//     clusterCommsMu self-deadlock, wakes refreshCh with forceReachable,
//     ignores superseded ss);
//  2. d.onSessionSyncPeerConnected() (latches initial incarnation and wakes
//     refreshCh on incarnation change);
//  3. d.reconcileRGState() (wakes refreshCh once on incarnation edge, does NOT
//     storm on repeated 2s ticks within backoff);
//  4. d.reconcileClusterTransportBinding() across active==zero, fab1DebtShape,
//     and newTransport==active branches, including live RG0-primary
//     member-interfaces swap where old MAC stays pinned until peer switches;
//  5. real d.currentFabricPeerIncarnation() with real *cluster.Manager and
//     *cluster.SessionSync (fabricPeerIncarnationFn == nil).
func TestFabricPeerWiredCallbacksAndNoStorm19489(t *testing.T) {
	t.Run("OnBulkSyncReceived wakes refresh without deadlock and ignores superseded ss", func(t *testing.T) {
		f := newTakeoverTestFixture19489(t, 0)
		f.d.cluster = cluster.NewManager(0, 1)
		ch0 := make(chan struct{}, 2)
		ss := cluster.NewSessionSync("127.0.0.1:0", "127.0.0.2:0", nil)
		staleSS := cluster.NewSessionSync("127.0.0.1:0", "127.0.0.2:0", nil)

		f.d.clusterCommsMu.Lock()
		f.d.sessionSync = ss
		f.d.fabricSlots[0].refreshCh = ch0
		f.d.clusterCommsMu.Unlock()

		f.d.wireSessionSyncPeerCallbacks(ss)
		f.d.wireSessionSyncPeerCallbacks(staleSS)

		f.setIncarnation(fabricPeerIncarnation{bootEpoch: 100, bootEpochLatched: true})
		f.setOverlayV4(fabPeerNeigh(t, f.peerIP, fabPeerTestPeerMAC))
		if !f.refresh() {
			t.Fatal("initial refresh failed")
		}
		drainChan19489(ch0)

		// Superseded ss callback must be ignored even when incarnation changed.
		f.setIncarnation(fabricPeerIncarnation{bootEpoch: 200, bootEpochLatched: true})
		staleSS.OnBulkSyncReceived()
		if n := drainChan19489(ch0); n != 0 {
			t.Fatalf("superseded OnBulkSyncReceived woke refreshCh %d times", n)
		}

		// Live ss OnBulkSyncReceived must not deadlock on clusterCommsMu and
		// must wake refreshCh with forceReachableProbePending=true.
		done := make(chan struct{})
		go func() {
			ss.OnBulkSyncReceived()
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("OnBulkSyncReceived deadlocked (clusterCommsMu lock inversion)")
		}
		if n := drainChan19489(ch0); n != 1 {
			t.Fatalf("OnBulkSyncReceived woke refreshCh %d times, want 1", n)
		}
		probe, force := f.d.takeFabricProbePendingWithForce(0)
		if !probe || !force {
			t.Fatalf("probe flags after OnBulkSyncReceived = (%v, %v), want (true, true)", probe, force)
		}
	})

	t.Run("onSessionSyncPeerConnected latches initial incarnation and wakes on change", func(t *testing.T) {
		f := newTakeoverTestFixture19489(t, 0)
		ch0 := make(chan struct{}, 2)
		f.d.clusterCommsMu.Lock()
		f.d.fabricSlots[0].refreshCh = ch0
		f.d.clusterCommsMu.Unlock()

		// Pin with unknown incarnation.
		f.setOverlayV4(fabPeerNeigh(t, f.peerIP, fabPeerTestPeerMAC))
		if !f.refresh() {
			t.Fatal("initial refresh failed")
		}
		drainChan19489(ch0)

		// Peer connects with initial incarnation -> latches without waking.
		f.setIncarnation(fabricPeerIncarnation{bootEpoch: 300, bootEpochLatched: true})
		f.d.onSessionSyncPeerConnected()
		if n := drainChan19489(ch0); n != 0 {
			t.Fatalf("initial learn in onSessionSyncPeerConnected woke refreshCh %d times", n)
		}

		// Peer restarts and reconnects with epoch 400 -> wakes refreshCh.
		f.setIncarnation(fabricPeerIncarnation{bootEpoch: 400, bootEpochLatched: true})
		f.d.onSessionSyncPeerConnected()
		if n := drainChan19489(ch0); n != 1 {
			t.Fatalf("incarnation advance in onSessionSyncPeerConnected woke refreshCh %d times, want 1", n)
		}
	})

	t.Run("reconcileRGState wakes once on incarnation edge without 2s storm", func(t *testing.T) {
		d := noRethHoldDaemon(t)
		d.applySem = semaphore.NewWeighted(1)
		dpuserspace.RegisterFabricPeerMACConstraint("10.99.13.2", nil)
		t.Cleanup(func() { dpuserspace.RegisterFabricPeerMACConstraint("10.99.13.2", nil) })

		var incMu sync.Mutex
		inc := fabricPeerIncarnation{bootEpoch: 100, bootEpochLatched: true}
		d.fabricPeerIncarnationFn = func() fabricPeerIncarnation {
			incMu.Lock()
			defer incMu.Unlock()
			return inc
		}
		ch0 := make(chan struct{}, 4)
		d.clusterCommsMu.Lock()
		d.fabricSlots[0].refreshCh = ch0
		d.clusterCommsMu.Unlock()
		d.fabricMu.Lock()
		d.fabricSlots[0].peerIP = net.ParseIP("10.99.13.2")
		d.fabricSlots[0].populated = true
		d.fabricMu.Unlock()
		d.rememberFabricPeerMAC(context.Background(), d.clusterCommsGen, 0, net.ParseIP("10.99.13.2"), mustMAC(t, fabPeerTestPeerMAC))
		drainChan19489(ch0)

		// Peer restarts (epoch 100 -> 200); repeated reconcileRGState ticks
		// inside the backoff window must wake refreshCh ONCE (no 2s storm).
		incMu.Lock()
		inc = fabricPeerIncarnation{bootEpoch: 200, bootEpochLatched: true}
		incMu.Unlock()

		d.reconcileRGState()
		d.reconcileRGState()
		d.reconcileRGState()
		if n := drainChan19489(ch0); n != 1 {
			t.Fatalf("3 rapid reconcileRGState ticks woke refreshCh %d times, want exactly 1 (bounded backoff)", n)
		}
	})

	t.Run("reconcileClusterTransportBinding live RG0-primary member swap across all branches", func(t *testing.T) {
		const newPeerMAC = "02:00:00:00:00:dd"
		f := newTakeoverTestFixture19489(t, 0)
		f.d.daemonCtx = context.Background()
		f.d.cluster = cluster.NewManager(0, 1)
		ch0 := make(chan struct{}, 2)
		f.d.clusterCommsMu.Lock()
		f.d.fabricSlots[0].refreshCh = ch0
		f.d.clusterCommsMu.Unlock()

		cfgWith := func(members ...string) *config.Config {
			return &config.Config{
				Chassis: config.ChassisConfig{
					Cluster: &config.ClusterConfig{
						FabricInterface:   "fab0",
						FabricPeerAddress: f.peerIP,
					},
				},
				Interfaces: config.InterfacesConfig{
					Interfaces: map[string]*config.InterfaceConfig{
						"fab0": {Name: "fab0", LocalFabricMember: "ge-0/0/0", FabricMembers: members},
					},
				},
			}
		}

		// Branch 1: active == zero (boot apply) seeds baseline memberSig.
		f.d.reconcileClusterTransportBinding(cfgWith("ge-0/0/0", "ge-7/0/0"), false)
		f.setIncarnation(fabricPeerIncarnation{bootEpoch: 100, bootEpochLatched: true})
		f.setOverlayV4(fabPeerNeigh(t, f.peerIP, fabPeerTestPeerMAC))
		if !f.refresh() {
			t.Fatal("initial refresh failed")
		}
		drainChan19489(ch0)

		// Branch 2: newTransport == active with swapped peer fabric member.
		f.d.clusterCommsMu.Lock()
		f.d.activeClusterTransport = clusterTransportKey{
			FabricInterface:   "fab0",
			FabricPeerAddress: f.peerIP,
		}
		f.d.clusterCommsMu.Unlock()
		f.d.reconcileClusterTransportBinding(cfgWith("ge-0/0/0", "ge-7/0/1"), false)
		if n := drainChan19489(ch0); n != 1 {
			t.Fatalf("member-interfaces swap via reconcileClusterTransportBinding woke refreshCh %d times, want 1", n)
		}

		// RG0 primary commits BEFORE config-sync reaches node1: old MAC is STILL
		// in neighbor table — forwarding stays HITLESS on oldMAC and swap window
		// stays open (does NOT self-lock-out!).
		if !f.refresh() {
			t.Fatal("hitless refresh on oldMAC during member swap failed")
		}
		if got := f.d.fabricPeerMACHint(0); got == nil || got.String() != fabPeerTestPeerMAC {
			t.Fatalf("pin during pre-sync swap window = %v, want hitless %s", got, fabPeerTestPeerMAC)
		}

		// Now node1 receives config-sync and switches NIC -> newPeerMAC answers
		// ARP (NUD_REACHABLE) -> rotates cleanly to newPeerMAC!
		f.setOverlayV4(fabPeerNeigh(t, f.peerIP, newPeerMAC))
		if !f.refresh() {
			t.Fatal("refresh after node1 switched NIC failed to rotate")
		}
		if got := f.d.fabricPeerMACHint(0); got == nil || got.String() != newPeerMAC {
			t.Fatalf("pin after node1 member swap = %v, want %s", got, newPeerMAC)
		}

		// Branch 3: fab1DebtShape also triggers reconcileFabricMemberPins.
		f.d.clusterCommsMu.Lock()
		f.d.activeClusterTransport = clusterTransportKey{
			FabricInterface:   "fab0",
			FabricPeerAddress: f.peerIP,
			Fab1Debt:          true,
		}
		f.d.clusterCommsMu.Unlock()
		drainChan19489(ch0)
		f.d.reconcileClusterTransportBinding(cfgWith("ge-0/0/0", "ge-7/0/2"), false)
		if n := drainChan19489(ch0); n != 1 {
			t.Fatalf("fab1DebtShape member swap woke refreshCh %d times, want 1", n)
		}

		// pinGen guard: a stale observation captured BEFORE the member swap
		// cannot mutate slot state once pinGen has advanced.
		stalePinGen := f.d.fabricSlotPinGen(0) - 1
		if f.d.reconcileFabricPeerMACObservations(
			context.Background(), f.d.clusterCommsGen, 0, f.parent, mustMAC(t, fabPeerTestLocalMAC),
			net.ParseIP(f.peerIP), stalePinGen, []fabricNeighCandidate{{mac: mustMAC(t, fabPeerTestDecoyMAC), reachable: true}},
		) {
			t.Fatal("stale pinGen observation was accepted")
		}
	})

	t.Run("live member-interfaces swap NUD_STALE new MAC queues forced probe without false conflict", func(t *testing.T) {
		const newPeerMAC = "02:00:00:00:00:ee"
		f := newTakeoverTestFixture19489(t, 0)
		f.d.daemonCtx = context.Background()
		f.d.cluster = cluster.NewManager(0, 1)
		ch0 := make(chan struct{}, 4)
		f.d.clusterCommsMu.Lock()
		f.d.fabricSlots[0].refreshCh = ch0
		f.d.clusterCommsMu.Unlock()

		cfgWith := func(members ...string) *config.Config {
			return &config.Config{
				Chassis: config.ChassisConfig{
					Cluster: &config.ClusterConfig{
						FabricInterface:   "fab0",
						FabricPeerAddress: f.peerIP,
					},
				},
				Interfaces: config.InterfacesConfig{
					Interfaces: map[string]*config.InterfaceConfig{
						"fab0": {Name: "fab0", LocalFabricMember: "ge-0/0/0", FabricMembers: members},
					},
				},
			}
		}

		f.d.reconcileClusterTransportBinding(cfgWith("ge-0/0/0", "ge-7/0/0"), false)
		f.setIncarnation(fabricPeerIncarnation{bootEpoch: 100, bootEpochLatched: true})
		f.setOverlayV4(fabPeerNeigh(t, f.peerIP, fabPeerTestPeerMAC))
		if !f.refresh() {
			t.Fatal("initial refresh failed")
		}

		// Commit live member-interfaces swap and consume the initial swap probe.
		f.d.clusterCommsMu.Lock()
		f.d.activeClusterTransport = clusterTransportKey{
			FabricInterface:   "fab0",
			FabricPeerAddress: f.peerIP,
		}
		f.d.clusterCommsMu.Unlock()
		f.d.reconcileClusterTransportBinding(cfgWith("ge-0/0/0", "ge-7/0/1"), false)
		drainChan19489(ch0)
		f.d.takeFabricProbePendingWithForce(0)
		f.d.fabricMu.Lock()
		f.d.fabricSlots[0].lastProbe = time.Time{}
		f.d.fabricMu.Unlock()

		// Peer's new NIC MAC arrives via ARP/GARP as NUD_STALE.
		staleNew := fabPeerNeigh(t, f.peerIP, newPeerMAC)
		staleNew.State = netlink.NUD_STALE
		f.setOverlayV4(staleNew)

		warnBefore := f.logs.count(slog.LevelWarn, "refusing competing MAC")
		fabricsegment.Default().Update(nil)
		t.Cleanup(func() { fabricsegment.Default().Update(nil) })

		f.refresh()

		// Must NOT raise a false takeover WARN or #19489 conflict alarm.
		if got := f.logs.count(slog.LevelWarn, "refusing competing MAC"); got != warnBefore {
			t.Fatalf("unexpected false takeover WARN on NUD_STALE member-swap arrival: count=%d want %d", got, warnBefore)
		}
		if alarms := fabricsegment.Default().Alarms(); len(alarms) != 0 {
			t.Fatalf("unexpected false conflict alarm on NUD_STALE member-swap arrival: %+v", alarms)
		}
		// Must have queued a forced reachability probe and woken refreshCh.
		probePending, forceReachable := f.d.takeFabricProbePendingWithForce(0)
		if !probePending || !forceReachable {
			t.Fatalf("probePending=%v forceReachable=%v, want true/true to drive NUD_STALE -> NUD_REACHABLE", probePending, forceReachable)
		}
		if n := drainChan19489(ch0); n != 1 {
			t.Fatalf("NUD_STALE member-swap arrival woke refreshCh %d times, want 1", n)
		}
		if got := f.d.fabricPeerMACHint(0); got == nil || got.String() != fabPeerTestPeerMAC {
			t.Fatalf("pin before probe confirmation = %v, want %s", got, fabPeerTestPeerMAC)
		}

		// Once the forced probe promotes newPeerMAC to NUD_REACHABLE, rotation completes cleanly.
		f.setOverlayV4(fabPeerNeigh(t, f.peerIP, newPeerMAC))
		if !f.refresh() {
			t.Fatal("refresh after forced probe promoted newPeerMAC to NUD_REACHABLE failed")
		}
		if got := f.d.fabricPeerMACHint(0); got == nil || got.String() != newPeerMAC {
			t.Fatalf("pin after NUD_REACHABLE confirmation = %v, want %s", got, newPeerMAC)
		}
	})

	t.Run("production currentFabricPeerIncarnation reads real Manager and SessionSync", func(t *testing.T) {
		mgr := cluster.NewManager(0, 1)
		ss := cluster.NewSessionSync("127.0.0.1:0", "127.0.0.2:0", nil)
		d := &Daemon{cluster: mgr}
		d.clusterCommsMu.Lock()
		d.sessionSync = ss
		d.clusterCommsMu.Unlock()

		// Fresh manager + sessionSync -> unlatched epoch 0 and empty bootInc.
		got := d.currentFabricPeerIncarnation()
		if got != (fabricPeerIncarnation{}) {
			t.Fatalf("fresh real currentFabricPeerIncarnation() = %+v, want zero value", got)
		}
		// Nil-safe bare daemon as well.
		if bare := (&Daemon{}).currentFabricPeerIncarnation(); bare != (fabricPeerIncarnation{}) {
			t.Fatalf("bare.currentFabricPeerIncarnation() = %+v, want zero value", bare)
		}
	})
}

// TestFabricPeerDualFabricSharedPinAndRateLimit19489 (#19489):
// exercises ONE Daemon with simultaneous fab0 + fab1 slots:
//   - boot memberSig seeding from d.store.ActiveConfig() in populateFabricFwdSlot;
//   - shared-peer constraint hygiene (unpinned sibling must NOT leak stale
//     constraint; pinned sibling preserves its constraint);
//   - alternating M1/M2 competing MACs are bounded by per-slot WARN rate limit.
func TestFabricPeerDualFabricSharedPinAndRateLimit19489(t *testing.T) {
	store := newConfigStore(t, filepath.Join(t.TempDir(), "config.db"))
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	for _, line := range []string{
		"chassis cluster cluster-id 1",
		"chassis cluster node 0",
		"chassis cluster authentication-key test-cluster-secret-key-19489",
		"chassis cluster fabric-interface fab0",
		"chassis cluster fabric-peer-address 10.99.13.2",
		"chassis cluster fabric1-interface fab1",
		"chassis cluster fabric1-peer-address 10.99.14.2",
		"interfaces fab0 fabric-options member-interfaces ge-0/0/0",
		"interfaces fab0 fabric-options member-interfaces ge-7/0/0",
		"interfaces fab1 fabric-options member-interfaces ge-0/0/1",
		"interfaces fab1 fabric-options member-interfaces ge-7/0/1",
	} {
		if err := store.SetFromInput(line); err != nil {
			t.Fatalf("set %q: %v", line, err)
		}
	}
	if _, err := store.Commit(); err != nil {
		t.Fatalf("commit: %v", err)
	}

	const sharedIP = "10.99.13.2"
	dpuserspace.RegisterFabricPeerMACConstraint(sharedIP, nil)
	dpuserspace.RegisterFabricPeerMACConstraint("10.99.14.2", nil)
	t.Cleanup(func() {
		dpuserspace.RegisterFabricPeerMACConstraint(sharedIP, nil)
		dpuserspace.RegisterFabricPeerMACConstraint("10.99.14.2", nil)
	})

	f := newTakeoverTestFixture19489(t, 0)
	f.d.store = store
	epoch := &clusterCommsEpoch{generation: f.d.clusterCommsGen}
	f.d.seedFabricMemberSigs(f.d.clusterCommsGen, store.ActiveConfig().Chassis.Cluster)
	populateFabricSlotStateOnly6554(f.d, epoch, 0, "ge-0-0-0", "fab0", sharedIP)
	f.d.fabricMu.RLock()
	gotSig := f.d.fabricSlots[0].memberSig
	gotSig1 := f.d.fabricSlots[1].memberSig
	f.d.fabricMu.RUnlock()
	// #20129: memberSig tracks only the remote peer's fabric members so local-
	// only member edits do not open a peer-MAC rotation window.
	if gotSig != "ge-7/0/0" || gotSig1 != "ge-7/0/1" {
		t.Fatalf("seedFabricMemberSigs boot memberSigs = (%q, %q), want (%q, %q)", gotSig, gotSig1, "ge-7/0/0", "ge-7/0/1")
	}

	// Shared peer IP with UNPINNED slot 1: clearing slot 0 must NOT leak the
	// userspace constraint!
	f.d.fabricMu.Lock()
	f.d.fabricSlots[0].peerIP = net.ParseIP(sharedIP)
	f.d.fabricSlots[1].peerIP = net.ParseIP(sharedIP)
	f.d.fabricSlots[1].peerMAC = nil
	f.d.fabricMu.Unlock()
	f.d.rememberFabricPeerMAC(context.Background(), f.d.clusterCommsGen, 0, net.ParseIP(sharedIP), mustMAC(t, fabPeerTestPeerMAC))
	populateFabricSlotStateOnly6554(f.d, epoch, 0, "ge-0-0-0", "fab0", "10.99.13.9")
	// Slot 1 had no pin -> ResolveFabricPeerWithNeighbours for sharedIP must NOT
	// be pinned to old fabPeerTestPeerMAC anymore.
	res := dpuserspace.ResolveFabricPeerWithNeighbours(12, 11, sharedIP, mustMAC(t, fabPeerTestLocalMAC), func(int, int) ([]netlink.Neigh, error) {
		return []netlink.Neigh{fabPeerNeigh(t, sharedIP, "02:00:00:00:00:cc")}, nil
	})
	if res.PeerMAC.String() != "02:00:00:00:00:cc" {
		t.Fatalf("unpinned sibling leaked stale constraint on shared peer: got %v", res.PeerMAC)
	}

	// Alternating M1/M2 competing MACs must be bounded by per-slot WARN throttle.
	f2 := newTakeoverTestFixture19489(t, 0)
	f2.setIncarnation(fabricPeerIncarnation{bootEpoch: 100, bootEpochLatched: true})
	f2.setOverlayV4(fabPeerNeigh(t, f2.peerIP, fabPeerTestPeerMAC))
	if !f2.refresh() {
		t.Fatal("initial refresh failed")
	}
	for i := 0; i < 6; i++ {
		if i%2 == 0 {
			f2.setOverlayV4(fabPeerNeigh(t, f2.peerIP, "02:00:00:00:00:91"))
		} else {
			f2.setOverlayV4(fabPeerNeigh(t, f2.peerIP, "02:00:00:00:00:92"))
		}
		f2.refresh()
	}
	if warns := f2.logs.count(slog.LevelWarn, "refusing competing MAC claiming pinned"); warns != 1 {
		t.Fatalf("alternating M1/M2 emitted %d WARNs within 5s floor, want 1", warns)
	}
}

// TestFabricPeerTakeoverConcurrentRace19489 (#19489):
// non-vacuous -race stress alternating competing MACs, incarnation advances,
// member-interfaces swaps, and concurrent refreshFabricFwdSlot calls.
func TestFabricPeerTakeoverConcurrentRace19489(t *testing.T) {
	f := newTakeoverTestFixture19489(t, 0)
	ch0 := make(chan struct{}, 1)
	f.d.clusterCommsMu.Lock()
	f.d.fabricSlots[0].refreshCh = ch0
	f.d.clusterCommsMu.Unlock()

	f.setIncarnation(fabricPeerIncarnation{bootEpoch: 100, bootEpochLatched: true})
	f.setOverlayV4(fabPeerNeigh(t, f.peerIP, fabPeerTestPeerMAC))
	if !f.refresh() {
		t.Fatal("initial refresh failed")
	}

	cfgA := &config.Config{
		Chassis: config.ChassisConfig{Cluster: &config.ClusterConfig{FabricInterface: "fab0", FabricPeerAddress: f.peerIP}},
		Interfaces: config.InterfacesConfig{Interfaces: map[string]*config.InterfaceConfig{
			"fab0": {Name: "fab0", LocalFabricMember: "ge-0/0/0", FabricMembers: []string{"ge-0/0/0", "ge-7/0/0"}},
		}},
	}
	cfgB := &config.Config{
		Chassis: config.ChassisConfig{Cluster: &config.ClusterConfig{FabricInterface: "fab0", FabricPeerAddress: f.peerIP}},
		Interfaces: config.InterfacesConfig{Interfaces: map[string]*config.InterfaceConfig{
			"fab0": {Name: "fab0", LocalFabricMember: "ge-0/0/0", FabricMembers: []string{"ge-0/0/0", "ge-7/0/1"}},
		}},
	}

	var wg sync.WaitGroup
	wg.Add(4)
	go func() {
		defer wg.Done()
		for i := 0; i < 40; i++ {
			f.refresh()
		}
	}()
	go func() {
		defer wg.Done()
		macs := []string{fabPeerTestPeerMAC, fabPeerTestDecoyMAC, "02:00:00:00:00:cc"}
		for i := 0; i < 40; i++ {
			f.setOverlayV4(fabPeerNeigh(t, f.peerIP, macs[i%len(macs)]))
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 40; i++ {
			f.setIncarnation(fabricPeerIncarnation{bootEpoch: uint64(100 + i), bootEpochLatched: true})
			f.d.observeFabricPeerIncarnation()
			drainChan19489(ch0)
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 40; i++ {
			if i%2 == 0 {
				f.d.reconcileFabricMemberPins(cfgA)
			} else {
				f.d.reconcileFabricMemberPins(cfgB)
			}
		}
	}()
	wg.Wait()
}
