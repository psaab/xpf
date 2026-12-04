package daemon

import (
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/cluster"
	"github.com/psaab/xpf/pkg/dataplane"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
)

type orderingSessionStore19045 struct {
	dataplane.SessionStore
	mu sync.Mutex
	v4 map[dataplane.SessionKey]dataplane.SessionValue
	v6 map[dataplane.SessionKeyV6]dataplane.SessionValueV6
}

func newOrderingSessionStore19045() *orderingSessionStore19045 {
	return &orderingSessionStore19045{
		v4: make(map[dataplane.SessionKey]dataplane.SessionValue),
		v6: make(map[dataplane.SessionKeyV6]dataplane.SessionValueV6),
	}
}

func (s *orderingSessionStore19045) PutClusterSyncedV4(key dataplane.SessionKey, val dataplane.SessionValue) error {
	s.mu.Lock()
	s.v4[key] = val
	s.mu.Unlock()
	return nil
}

func (s *orderingSessionStore19045) DeleteWithCompanionsV4(key dataplane.SessionKey, _ dataplane.DeleteReason, _ bool) error {
	s.mu.Lock()
	delete(s.v4, key)
	s.mu.Unlock()
	return nil
}

func (s *orderingSessionStore19045) PutClusterSyncedV6(key dataplane.SessionKeyV6, val dataplane.SessionValueV6) error {
	s.mu.Lock()
	s.v6[key] = val
	s.mu.Unlock()
	return nil
}

func (s *orderingSessionStore19045) DeleteWithCompanionsV6(key dataplane.SessionKeyV6, _ dataplane.DeleteReason, _ bool) error {
	s.mu.Lock()
	delete(s.v6, key)
	s.mu.Unlock()
	return nil
}

// TestFallbackSeq0OpenCannotResurrectNewerStreamedClose_19045 verifies #19045
// Item 1 (Codex F2 / R7 R3; #16627 class): an unsequenced (StreamSeq == 0)
// fallback Open/Update drained while the event stream is connected must NEVER
// overtake a newer streamed Close and resurrect the closed session on the peer,
// even when the original Open never reached the stream and a legacy binary Close
// carried RTFlowSessionID == 0. Also verifies stale seq-0 Updates (older ID or
// ID 0) and stale seq-0 Closes cannot clobber or delete a live successor S2,
// and that an admitted seq-0 Close on !found fences a trailing seq-0 Open.
func TestFallbackSeq0OpenCannotResurrectNewerStreamedClose_19045(t *testing.T) {
	for _, tc := range []struct {
		name string
		base func() dpuserspace.SessionDeltaInfo
		isV6 bool
	}{
		{"v4", transitOpen9767, false},
		{"v6", transitOpenV6_9767, true},
	} {
		t.Run(tc.name+"/open_missed_stream_then_close_streamed", func(t *testing.T) {
			d, ss, _ := resyncFixture9767(t)
			cfg := d.store.ActiveConfig()

			// Step 1: Open(S1) failed lossless enqueue on the helper, so only
			// a StreamSeq == 0 fallback copy exists in the binding FIFO.
			staleOpen := tc.base()
			staleOpen.RTFlowSessionID = 101
			staleOpen.StreamSeq = 0
			staleUpdate := staleOpen
			staleUpdate.Event = "update"

			// Step 2: S1 closes on the event stream (testing legacy id=0 close).
			streamClose := tc.base()
			streamClose.Event = "close"
			streamClose.RTFlowSessionID = 0
			streamClose.StreamSeq = 10
			if !d.handleEventStreamDelta(dpuserspace.EventTypeSessionClose, streamClose) {
				t.Fatal("setup: streamed close returned not-ready")
			}

			receiverStore := newOrderingSessionStore19045()
			receiver := cluster.NewSessionSync("127.0.0.1:0", "127.0.0.1:1", nil)
			receiver.SetRuntimeDomains(receiverStore, nil)
			if _, err := ss.ApplyQueuedMessagesForTesting(receiver); err != nil {
				t.Fatalf("apply streamed close: %v", err)
			}

			// Step 3: Connected drain pops the stale StreamSeq == 0 Open and
			// Update from the fallback buffer (plus an unrelated seq-0 Open
			// that must still be admitted).
			unrelated := tc.base()
			unrelated.SrcPort = 42001
			unrelated.RTFlowSessionID = 303
			unrelated.StreamSeq = 0

			drainer := &discardDrainer16627{
				batches: [][]dpuserspace.SessionDeltaInfo{{staleOpen, staleUpdate, unrelated}},
			}
			discarded, err := d.discardUserspaceSessionDeltasLocked(drainer, cfg, 10)
			if err != nil {
				t.Fatalf("connected discard drain: %v", err)
			}
			if discarded != 2 {
				t.Fatalf("#19045: discarded = %d, want 2 (stale seq-0 open + update must be fenced)", discarded)
			}
			if _, err := ss.ApplyQueuedMessagesForTesting(receiver); err != nil {
				t.Fatalf("apply fallback drain: %v", err)
			}

			zoneIDs := buildZoneIDs(cfg)
			if tc.isV6 {
				closedKey, _, ok := userspaceSessionFromDeltaV6(staleOpen, zoneIDs)
				if !ok {
					t.Fatal("setup: v6 closedKey convert failed")
				}
				if _, resurrected := receiverStore.v6[closedKey]; resurrected {
					t.Fatal("#19045: fallback seq-0 Open resurrected a session already closed on the event stream (v6)")
				}
				unrelatedKey, _, ok := userspaceSessionFromDeltaV6(unrelated, zoneIDs)
				if !ok {
					t.Fatal("setup: v6 unrelatedKey convert failed")
				}
				if _, present := receiverStore.v6[unrelatedKey]; !present {
					t.Fatal("#19045 control: unrelated seq-0 Open must still be admitted on the peer (v6)")
				}
			} else {
				closedKey, _, ok := userspaceSessionFromDeltaV4(staleOpen, zoneIDs)
				if !ok {
					t.Fatal("setup: v4 closedKey convert failed")
				}
				if _, resurrected := receiverStore.v4[closedKey]; resurrected {
					t.Fatal("#19045: fallback seq-0 Open resurrected a session already closed on the event stream (v4)")
				}
				unrelatedKey, _, ok := userspaceSessionFromDeltaV4(unrelated, zoneIDs)
				if !ok {
					t.Fatal("setup: v4 unrelatedKey convert failed")
				}
				if _, present := receiverStore.v4[unrelatedKey]; !present {
					t.Fatal("#19045 control: unrelated seq-0 Open must still be admitted on the peer (v4)")
				}
			}
		})

		t.Run(tc.name+"/successor_survives_stale_seq0_open_update_and_close", func(t *testing.T) {
			d, ss, _ := resyncFixture9767(t)
			cfg := d.store.ActiveConfig()

			// Stream delivers S1 open (id=101, egress=12), S1 close, then
			// same-tuple successor S2 open (id=202, egress=13).
			open1 := tc.base()
			open1.RTFlowSessionID = 101
			open1.StreamSeq = 1
			close1 := tc.base()
			close1.Event = "close"
			close1.RTFlowSessionID = 101
			close1.StreamSeq = 2
			open2 := tc.base()
			open2.RTFlowSessionID = 202
			open2.EgressIfindex = 13
			open2.TXIfindex = 13
			open2.StreamSeq = 3

			for _, step := range []struct {
				typ   uint8
				delta dpuserspace.SessionDeltaInfo
			}{
				{dpuserspace.EventTypeSessionOpen, open1},
				{dpuserspace.EventTypeSessionClose, close1},
				{dpuserspace.EventTypeSessionOpen, open2},
			} {
				if !d.handleEventStreamDelta(step.typ, step.delta) {
					t.Fatalf("setup: stream step type=%d returned not-ready", step.typ)
				}
			}

			receiverStore := newOrderingSessionStore19045()
			receiver := cluster.NewSessionSync("127.0.0.1:0", "127.0.0.1:1", nil)
			receiver.SetRuntimeDomains(receiverStore, nil)
			if _, err := ss.ApplyQueuedMessagesForTesting(receiver); err != nil {
				t.Fatalf("apply stream sequence: %v", err)
			}

			// Fallback buffer carries stale S1 open, stale S1 update (id=101),
			// unknown-ID update (id=0), and stale S1 close (all StreamSeq=0),
			// plus a genuine S2 update (same id=202, TCPCloseClass=1, StreamSeq=0).
			staleOpen1 := open1
			staleOpen1.StreamSeq = 0
			staleUpdate1 := open1
			staleUpdate1.Event = "update"
			staleUpdate1.StreamSeq = 0
			staleUpdateZero := open1
			staleUpdateZero.Event = "update"
			staleUpdateZero.RTFlowSessionID = 0
			staleUpdateZero.StreamSeq = 0
			staleClose1 := open1
			staleClose1.Event = "close"
			staleClose1.StreamSeq = 0
			liveUpdate2 := open2
			liveUpdate2.Event = "update"
			liveUpdate2.TCPCloseClass = 1
			liveUpdate2.StreamSeq = 0

			drainer := &discardDrainer16627{
				batches: [][]dpuserspace.SessionDeltaInfo{{staleOpen1, staleUpdate1, staleUpdateZero, staleClose1, liveUpdate2}},
			}
			discarded, err := d.discardUserspaceSessionDeltasLocked(drainer, cfg, 3)
			if err != nil {
				t.Fatalf("connected discard drain: %v", err)
			}
			if discarded != 4 {
				t.Fatalf("#19045: discarded = %d, want 4 (stale S1 open + stale S1 update + id-0 update + stale S1 close)", discarded)
			}
			if _, err := ss.ApplyQueuedMessagesForTesting(receiver); err != nil {
				t.Fatalf("apply fallback batch: %v", err)
			}

			zoneIDs := buildZoneIDs(cfg)
			if tc.isV6 {
				k2, _, _ := userspaceSessionFromDeltaV6(open2, zoneIDs)
				got, ok := receiverStore.v6[k2]
				if !ok {
					t.Fatal("#19045: stale seq-0 Close of S1 deleted live successor S2 (v6)")
				}
				if got.FibIfindex != 13 {
					t.Fatalf("#19045: stale seq-0 Open/Update of S1 overwrote S2: fib=%d want 13 (v6)", got.FibIfindex)
				}
			} else {
				k2, _, _ := userspaceSessionFromDeltaV4(open2, zoneIDs)
				got, ok := receiverStore.v4[k2]
				if !ok {
					t.Fatal("#19045: stale seq-0 Close of S1 deleted live successor S2 (v4)")
				}
				if got.FibIfindex != 13 {
					t.Fatalf("#19045: stale seq-0 Open/Update of S1 overwrote S2: fib=%d want 13 (v4)", got.FibIfindex)
				}
			}

			// A real fallback Close for the live successor S2 (id=202, StreamSeq=0)
			// must still be admitted and retire S2 cleanly.
			realClose2 := open2
			realClose2.Event = "close"
			realClose2.StreamSeq = 0
			drainer2 := &discardDrainer16627{
				batches: [][]dpuserspace.SessionDeltaInfo{{realClose2}},
			}
			discarded2, err := d.discardUserspaceSessionDeltasLocked(drainer2, cfg, 3)
			if err != nil {
				t.Fatalf("connected discard drain (S2 close): %v", err)
			}
			if discarded2 != 0 {
				t.Fatalf("#19045: real fallback Close for live S2 was discarded (%d)", discarded2)
			}
			if _, err := ss.ApplyQueuedMessagesForTesting(receiver); err != nil {
				t.Fatalf("apply S2 close: %v", err)
			}
			if tc.isV6 {
				k2, _, _ := userspaceSessionFromDeltaV6(open2, zoneIDs)
				if _, ok := receiverStore.v6[k2]; ok {
					t.Fatal("#19045: admitted fallback Close of S2 failed to delete S2 (v6)")
				}
			} else {
				k2, _, _ := userspaceSessionFromDeltaV4(open2, zoneIDs)
				if _, ok := receiverStore.v4[k2]; ok {
					t.Fatal("#19045: admitted fallback Close of S2 failed to delete S2 (v4)")
				}
			}
		})

		t.Run(tc.name+"/admitted_seq0_close_on_miss_fences_trailing_seq0_open", func(t *testing.T) {
			d, ss, _ := resyncFixture9767(t)
			cfg := d.store.ActiveConfig()

			// Neither Open nor Close reached the stream; cross-binding fallback
			// FIFO delivers Close(S1, seq=0) ahead of Open(S1, seq=0).
			close1 := tc.base()
			close1.Event = "close"
			close1.RTFlowSessionID = 777
			close1.StreamSeq = 0
			open1 := tc.base()
			open1.RTFlowSessionID = 777
			open1.StreamSeq = 0

			drainer := &discardDrainer16627{
				batches: [][]dpuserspace.SessionDeltaInfo{{close1, open1}},
			}
			discarded, err := d.discardUserspaceSessionDeltasLocked(drainer, cfg, 0)
			if err != nil {
				t.Fatalf("connected discard drain (cross-binding seq-0 close->open): %v", err)
			}
			if discarded != 1 {
				t.Fatalf("#19045: discarded = %d, want 1 (admitted seq-0 Close on !found must fence trailing seq-0 Open)", discarded)
			}
			types := queuedTypes9767(ss)
			if len(types) != 1 || (types[0] != "delete_v4" && types[0] != "delete_v6") {
				t.Fatalf("#19045: queued = %v, want only the delete", types)
			}
		})
	}
}

// TestFallbackSeq0FenceRespectsRoutingDomainAndDiscriminator_19045 ensures the
// streamed-event fallback fence isolates distinct VRFs (routing domains) and
// GRE tunnel discriminators while ordering unstated-domain closes against
// explicit-VRF opens by stream sequence in both directions (IPv4 and IPv6).
func TestFallbackSeq0FenceRespectsRoutingDomainAndDiscriminator_19045(t *testing.T) {
	d, ss, _ := resyncFixture9767(t)
	cfg := d.store.ActiveConfig()

	// Streamed Close in named routing domain 100001.
	closeVRF1 := transitOpen9767()
	closeVRF1.Event = "close"
	closeVRF1.RoutingDomain = 100001
	closeVRF1.StreamSeq = 5
	if !d.handleEventStreamDelta(dpuserspace.EventTypeSessionClose, closeVRF1) {
		t.Fatal("setup: close VRF1 failed")
	}
	queuedTypes9767(ss)

	// Same 5-tuple in VRF 100001 -> fenced; in VRF 100002 -> admitted.
	openVRF1 := transitOpen9767()
	openVRF1.RoutingDomain = 100001
	openVRF2 := transitOpen9767()
	openVRF2.RoutingDomain = 100002
	drainer := &discardDrainer16627{
		batches: [][]dpuserspace.SessionDeltaInfo{{openVRF1, openVRF2}},
	}
	discarded, err := d.discardUserspaceSessionDeltasLocked(drainer, cfg, 5)
	if err != nil {
		t.Fatalf("discard drain (VRF): %v", err)
	}
	if discarded != 1 {
		t.Fatalf("#19045 VRF isolation: discarded = %d, want 1", discarded)
	}
	if types := queuedTypes9767(ss); len(types) != 1 || types[0] != "session_v4" {
		t.Fatalf("#19045 VRF isolation: queued = %v, want [session_v4] for VRF2", types)
	}

	// Explicit default-domain close (wire 1 -> logical 0) fences default-domain
	// opens (wire 0 or 1) without fencing named VRF 100003.
	closeDefault := transitOpen9767()
	closeDefault.SrcPort = 43001
	closeDefault.Event = "close"
	closeDefault.RoutingDomain = 1
	closeDefault.StreamSeq = 6
	if !d.handleEventStreamDelta(dpuserspace.EventTypeSessionClose, closeDefault) {
		t.Fatal("setup: close default domain failed")
	}
	queuedTypes9767(ss)

	openDefaultWire0 := transitOpen9767()
	openDefaultWire0.SrcPort = 43001
	openDefaultWire0.RoutingDomain = 0
	openVRF3 := transitOpen9767()
	openVRF3.SrcPort = 43001
	openVRF3.RoutingDomain = 100003
	drainer2 := &discardDrainer16627{
		batches: [][]dpuserspace.SessionDeltaInfo{{openDefaultWire0, openVRF3}},
	}
	discarded2, err := d.discardUserspaceSessionDeltasLocked(drainer2, cfg, 6)
	if err != nil {
		t.Fatalf("discard drain (default vs VRF): %v", err)
	}
	if discarded2 != 1 {
		t.Fatalf("#19045 default-vs-VRF: discarded = %d, want 1", discarded2)
	}
	queuedTypes9767(ss)

	// Unstated-domain Close vs explicit-VRF Open in BOTH directions (v4 and v6):
	//  (a) older explicit-VRF Open (seq=10) + newer unstated Close (seq=11):
	//      newer unstated Close must override the older explicit-VRF Open so
	//      a seq-0 Update for the old VRF session is fenced (connected + disconnected).
	//  (b) older unstated Close (seq=12) + newer explicit-VRF Open (seq=13):
	//      newer explicit-VRF Open must win over the older unstated Close so
	//      a live seq-0 Update for the new VRF session is admitted.
	for _, fam := range []struct {
		name string
		base func() dpuserspace.SessionDeltaInfo
	}{
		{"v4", transitOpen9767},
		{"v6", transitOpenV6_9767},
	} {
		t.Run(fam.name+"/unstated_close_vs_explicit_vrf_open_ordering", func(t *testing.T) {
			dFam, ssFam, _ := resyncFixture9767(t)
			cfgFam := dFam.store.ActiveConfig()

			// (a) Explicit VRF Open at seq=10, then newer unstated Close at seq=11.
			oldVrfOpen := fam.base()
			oldVrfOpen.SrcPort = 43101
			oldVrfOpen.RoutingDomain = 100004
			oldVrfOpen.RTFlowSessionID = 401
			oldVrfOpen.StreamSeq = 10
			newerUnstatedClose := fam.base()
			newerUnstatedClose.SrcPort = 43101
			newerUnstatedClose.Event = "close"
			newerUnstatedClose.RoutingDomain = 0
			newerUnstatedClose.RTFlowSessionID = 401
			newerUnstatedClose.StreamSeq = 11

			if !dFam.handleEventStreamDelta(dpuserspace.EventTypeSessionOpen, oldVrfOpen) {
				t.Fatal("setup: oldVrfOpen failed")
			}
			if !dFam.handleEventStreamDelta(dpuserspace.EventTypeSessionClose, newerUnstatedClose) {
				t.Fatal("setup: newerUnstatedClose failed")
			}
			queuedTypes9767(ssFam)

			staleVrfUpdate := oldVrfOpen
			staleVrfUpdate.Event = "update"
			staleVrfUpdate.StreamSeq = 0
			staleVrfOpen := oldVrfOpen
			staleVrfOpen.StreamSeq = 0

			// Connected drain must fence BOTH stale update and stale open.
			discA, err := dFam.discardUserspaceSessionDeltasLocked(&discardDrainer16627{
				batches: [][]dpuserspace.SessionDeltaInfo{{staleVrfUpdate, staleVrfOpen}},
			}, cfgFam, 11)
			if err != nil {
				t.Fatalf("connected drain (a): %v", err)
			}
			if discA != 2 {
				t.Fatalf("#19045 (%s): newer unstated Close must override older VRF Open; discarded=%d want 2", fam.name, discA)
			}

			// Disconnected drain must also fence stale VRF Open/Update via checkUnstatedClose=true.
			queuedA, err := dFam.drainUserspaceSessionDeltasLocked(&fakeUserspaceDeltaDrainer{
				batches: [][]dpuserspace.SessionDeltaInfo{{staleVrfOpen, staleVrfUpdate}},
			}, cfgFam)
			if err != nil {
				t.Fatalf("disconnected drain (a): %v", err)
			}
			if queuedA != 0 {
				t.Fatalf("#19045 (%s): disconnected drain must honor newer unstated Close; queued=%d want 0", fam.name, queuedA)
			}

			// (b) Older unstated Close at seq=12, then newer explicit VRF Open at seq=13.
			olderUnstatedClose := fam.base()
			olderUnstatedClose.SrcPort = 43102
			olderUnstatedClose.Event = "close"
			olderUnstatedClose.RoutingDomain = 0
			olderUnstatedClose.RTFlowSessionID = 501
			olderUnstatedClose.StreamSeq = 12
			newerVrfOpen := fam.base()
			newerVrfOpen.SrcPort = 43102
			newerVrfOpen.RoutingDomain = 100005
			newerVrfOpen.RTFlowSessionID = 502
			newerVrfOpen.StreamSeq = 13

			if !dFam.handleEventStreamDelta(dpuserspace.EventTypeSessionClose, olderUnstatedClose) {
				t.Fatal("setup: olderUnstatedClose failed")
			}
			if !dFam.handleEventStreamDelta(dpuserspace.EventTypeSessionOpen, newerVrfOpen) {
				t.Fatal("setup: newerVrfOpen failed")
			}
			queuedTypes9767(ssFam)

			liveVrfUpdate := newerVrfOpen
			liveVrfUpdate.Event = "update"
			liveVrfUpdate.StreamSeq = 0
			discB, err := dFam.discardUserspaceSessionDeltasLocked(&discardDrainer16627{
				batches: [][]dpuserspace.SessionDeltaInfo{{liveVrfUpdate}},
			}, cfgFam, 13)
			if err != nil {
				t.Fatalf("connected drain (b): %v", err)
			}
			if discB != 0 {
				t.Fatalf("#19045 (%s): newer VRF Open (seq=13) must win over older unstated Close (seq=12); discarded=%d want 0", fam.name, discB)
			}
		})
	}

	// Distinct GRE tunnel discriminators sharing one 5-tuple fence independently.
	closeGRE1 := transitOpen9767()
	closeGRE1.Protocol = 47
	closeGRE1.SrcPort = 0
	closeGRE1.DstPort = 0
	closeGRE1.TunnelDiscriminator = 0x1001
	closeGRE1.Event = "close"
	closeGRE1.StreamSeq = 8
	if !d.handleEventStreamDelta(dpuserspace.EventTypeSessionClose, closeGRE1) {
		t.Fatal("setup: close GRE1 failed")
	}
	queuedTypes9767(ss)

	openGRE1 := closeGRE1
	openGRE1.Event = "open"
	openGRE1.StreamSeq = 0
	openGRE2 := openGRE1
	openGRE2.TunnelDiscriminator = 0x1002
	drainer4 := &discardDrainer16627{
		batches: [][]dpuserspace.SessionDeltaInfo{{openGRE1, openGRE2}},
	}
	discarded4, err := d.discardUserspaceSessionDeltasLocked(drainer4, cfg, 8)
	if err != nil {
		t.Fatalf("discard drain (GRE): %v", err)
	}
	if discarded4 != 1 {
		t.Fatalf("#19045 GRE discriminator isolation: discarded = %d, want 1", discarded4)
	}
	if types := queuedTypes9767(ss); len(types) != 1 || types[0] != "session_v4" {
		t.Fatalf("#19045 GRE discriminator isolation: queued = %v, want [session_v4] for GRE2", types)
	}
}

// TestDisconnectedFallbackFenceBlocksExactClosedIncarnationAllowsSuccessor_19045
// verifies all disconnected-drain fencing invariants:
//   - exact closed incarnation blocked (including duplicate id-0 close preserving ID);
//   - missed-Open + streamed-Close (both carrying session_id and legacy id=0) +
//     disconnect NEVER resurrects dead S1;
//   - live streamed successor S2 (id=202) + disconnect rejects stale S1
//     Open/Update/Close (id=101) and id-0 Update without clobbering S2, while
//     admitting live S2 Update/Close and a post-close S3 Open;
//   - StreamSeq <= lastStreamSeq discarded while StreamSeq > lastStreamSeq admitted;
//   - admitted seq-0 Close on !found fences a trailing seq-0 Open.
func TestDisconnectedFallbackFenceBlocksExactClosedIncarnationAllowsSuccessor_19045(t *testing.T) {
	t.Run("exact_closed_incarnation_and_duplicate_id0_close_preserves_id", func(t *testing.T) {
		d, ss, _ := resyncFixture9767(t)
		cfg := d.store.ActiveConfig()

		open1 := transitOpen9767()
		open1.RTFlowSessionID = 501
		open1.StreamSeq = 1
		close1 := transitOpen9767()
		close1.Event = "close"
		close1.RTFlowSessionID = 0 // legacy binary close preserves open1's sessionID=501
		close1.StreamSeq = 2
		dupClose1 := close1
		dupClose1.StreamSeq = 3 // duplicate id-0 binary close must NOT wipe sessionID to 0

		if !d.handleEventStreamDelta(dpuserspace.EventTypeSessionOpen, open1) ||
			!d.handleEventStreamDelta(dpuserspace.EventTypeSessionClose, close1) ||
			!d.handleEventStreamDelta(dpuserspace.EventTypeSessionClose, dupClose1) {
			t.Fatal("setup: stream steps failed")
		}
		queuedTypes9767(ss)

		staleOpen1 := open1
		staleOpen1.StreamSeq = 0
		alreadyApplied := open1
		alreadyApplied.SrcPort = 45001
		alreadyApplied.RTFlowSessionID = 600
		alreadyApplied.StreamSeq = 3 // <= lastStreamSeq(3) -> must be discarded
		newerSequenced := open1
		newerSequenced.SrcPort = 45002
		newerSequenced.RTFlowSessionID = 601
		newerSequenced.StreamSeq = 4 // > lastStreamSeq(3) -> must be admitted
		newOpen2 := open1
		newOpen2.RTFlowSessionID = 502
		newOpen2.EgressIfindex = 13
		newOpen2.TXIfindex = 13
		newOpen2.StreamSeq = 0

		drainer := &fakeUserspaceDeltaDrainer{
			batches: [][]dpuserspace.SessionDeltaInfo{{staleOpen1, alreadyApplied, newerSequenced, newOpen2}},
		}
		queued, err := d.drainUserspaceSessionDeltasLocked(drainer, cfg)
		if err != nil {
			t.Fatalf("disconnected drain: %v", err)
		}
		if queued != 2 {
			t.Fatalf("#19045 disconnected drain: queued = %d, want 2 (newerSequenced seq=4 + newOpen2 id=502)", queued)
		}

		receiverStore := newOrderingSessionStore19045()
		receiver := cluster.NewSessionSync("127.0.0.1:0", "127.0.0.1:1", nil)
		receiver.SetRuntimeDomains(receiverStore, nil)
		if _, err := ss.ApplyQueuedMessagesForTesting(receiver); err != nil {
			t.Fatalf("apply disconnected drain: %v", err)
		}
		zoneIDs := buildZoneIDs(cfg)
		k2, _, _ := userspaceSessionFromDeltaV4(newOpen2, zoneIDs)
		got, ok := receiverStore.v4[k2]
		if !ok || got.FibIfindex != 13 {
			t.Fatalf("#19045 disconnected drain: receiver got ok=%v fib=%d, want ok=true fib=13", ok, got.FibIfindex)
		}
		kApplied, _, _ := userspaceSessionFromDeltaV4(alreadyApplied, zoneIDs)
		if _, present := receiverStore.v4[kApplied]; present {
			t.Fatal("#19045 disconnected drain: StreamSeq <= lastStreamSeq must be discarded")
		}
		kNewerSeq, _, _ := userspaceSessionFromDeltaV4(newerSequenced, zoneIDs)
		if _, present := receiverStore.v4[kNewerSeq]; !present {
			t.Fatal("#19045 disconnected drain: StreamSeq > lastStreamSeq must be admitted")
		}
	})

	t.Run("missed_open_streamed_close_then_disconnect_never_resurrects", func(t *testing.T) {
		for _, closeID := range []uint64{101, 0} {
			d, ss, _ := resyncFixture9767(t)
			cfg := d.store.ActiveConfig()

			// Open(S1, id=101) missed the connected stream (only seq-0 in FIFO).
			// Close(S1) streamed with either session_id=101 (new helper) or 0 (legacy helper).
			streamClose := transitOpen9767()
			streamClose.Event = "close"
			streamClose.RTFlowSessionID = closeID
			streamClose.StreamSeq = 10
			if !d.handleEventStreamDelta(dpuserspace.EventTypeSessionClose, streamClose) {
				t.Fatal("setup: streamed close failed")
			}
			queuedTypes9767(ss)

			// Stream disconnects before the 5s connected drain runs.
			staleOpen1 := transitOpen9767()
			staleOpen1.RTFlowSessionID = 101
			staleOpen1.StreamSeq = 0
			staleUpdate1 := staleOpen1
			staleUpdate1.Event = "update"

			queued, err := d.drainUserspaceSessionDeltasLocked(&fakeUserspaceDeltaDrainer{
				batches: [][]dpuserspace.SessionDeltaInfo{{staleOpen1, staleUpdate1}},
			}, cfg)
			if err != nil {
				t.Fatalf("disconnected drain (closeID=%d): %v", closeID, err)
			}
			if queued != 0 {
				t.Fatalf("#19045 P0 (closeID=%d): disconnected drain resurrected dead S1 (queued=%d want 0)", closeID, queued)
			}
		}
	})

	t.Run("live_successor_S2_survives_stale_S1_open_update_close_after_disconnect", func(t *testing.T) {
		d, ss, _ := resyncFixture9767(t)
		cfg := d.store.ActiveConfig()

		open2 := transitOpen9767()
		open2.RTFlowSessionID = 202
		open2.EgressIfindex = 13
		open2.TXIfindex = 13
		open2.StreamSeq = 5
		if !d.handleEventStreamDelta(dpuserspace.EventTypeSessionOpen, open2) {
			t.Fatal("setup: streamed S2 open failed")
		}

		receiverStore := newOrderingSessionStore19045()
		receiver := cluster.NewSessionSync("127.0.0.1:0", "127.0.0.1:1", nil)
		receiver.SetRuntimeDomains(receiverStore, nil)
		if _, err := ss.ApplyQueuedMessagesForTesting(receiver); err != nil {
			t.Fatalf("apply S2 open: %v", err)
		}

		// Stream disconnects while stale S1 (id=101, seq=0) Open/Update/Close
		// and id-0 Update sit in the fallback FIFO.
		staleOpen1 := transitOpen9767()
		staleOpen1.RTFlowSessionID = 101
		staleOpen1.EgressIfindex = 12
		staleOpen1.TXIfindex = 12
		staleOpen1.StreamSeq = 0
		staleUpdate1 := staleOpen1
		staleUpdate1.Event = "update"
		staleUpdateZero := staleUpdate1
		staleUpdateZero.RTFlowSessionID = 0
		staleClose1 := staleOpen1
		staleClose1.Event = "close"

		queued, err := d.drainUserspaceSessionDeltasLocked(&fakeUserspaceDeltaDrainer{
			batches: [][]dpuserspace.SessionDeltaInfo{{staleOpen1, staleUpdate1, staleUpdateZero, staleClose1}},
		}, cfg)
		if err != nil {
			t.Fatalf("disconnected drain (stale S1 vs live S2): %v", err)
		}
		if queued != 0 {
			t.Fatalf("#19045 P0: stale S1 deltas must all be discarded against live S2 (queued=%d want 0)", queued)
		}
		if _, err := ss.ApplyQueuedMessagesForTesting(receiver); err != nil {
			t.Fatalf("apply stale S1 batch: %v", err)
		}
		k, _, _ := userspaceSessionFromDeltaV4(open2, buildZoneIDs(cfg))
		if got, ok := receiverStore.v4[k]; !ok || got.FibIfindex != 13 {
			t.Fatalf("#19045 P0: live S2 clobbered or deleted after disconnect: ok=%v fib=%d want true/13", ok, got.FibIfindex)
		}

		// Genuine post-disconnect Update(S2), Close(S2), and new Open(S3, id=303)
		// must all be admitted in order.
		liveUpdate2 := open2
		liveUpdate2.Event = "update"
		liveUpdate2.StreamSeq = 0
		liveClose2 := open2
		liveClose2.Event = "close"
		liveClose2.StreamSeq = 0
		newOpen3 := open2
		newOpen3.RTFlowSessionID = 303
		newOpen3.EgressIfindex = 14
		newOpen3.TXIfindex = 14
		newOpen3.StreamSeq = 0

		queued2, err := d.drainUserspaceSessionDeltasLocked(&fakeUserspaceDeltaDrainer{
			batches: [][]dpuserspace.SessionDeltaInfo{{liveUpdate2, liveClose2, newOpen3}},
		}, cfg)
		if err != nil {
			t.Fatalf("disconnected drain (live S2->S3): %v", err)
		}
		if queued2 != 3 {
			t.Fatalf("#19045: genuine post-disconnect S2 update/close + S3 open queued=%d want 3", queued2)
		}
		if _, err := ss.ApplyQueuedMessagesForTesting(receiver); err != nil {
			t.Fatalf("apply S2->S3 batch: %v", err)
		}
		if got, ok := receiverStore.v4[k]; !ok || got.FibIfindex != 14 {
			t.Fatalf("#19045: S3 not installed after post-disconnect S2 close: ok=%v fib=%d want true/14", ok, got.FibIfindex)
		}
	})

	t.Run("disconnected_admitted_seq0_close_on_miss_fences_trailing_seq0_open", func(t *testing.T) {
		d, ss, _ := resyncFixture9767(t)
		cfg := d.store.ActiveConfig()

		close1 := transitOpen9767()
		close1.Event = "close"
		close1.RTFlowSessionID = 888
		close1.StreamSeq = 0
		open1 := transitOpen9767()
		open1.RTFlowSessionID = 888
		open1.StreamSeq = 0

		queued, err := d.drainUserspaceSessionDeltasLocked(&fakeUserspaceDeltaDrainer{
			batches: [][]dpuserspace.SessionDeltaInfo{{close1, open1}},
		}, cfg)
		if err != nil {
			t.Fatalf("disconnected drain (cross-binding seq-0 close->open): %v", err)
		}
		if queued != 1 {
			t.Fatalf("#19045: queued = %d, want 1 (close admitted, trailing stale open fenced)", queued)
		}
		if types := queuedTypes9767(ss); len(types) != 1 || types[0] != "delete_v4" {
			t.Fatalf("#19045: queued types = %v, want [delete_v4]", types)
		}
	})
}

// TestFallbackFenceStreamBindAndReconnectReplay_19045 verifies #19045 P1:
//   - re-wiring callbacks onto the SAME *EventStream (day-2 cluster-comms
//     restart) preserves the fence so stale seq-0 fallback Opens remain blocked;
//   - a transient reconnect of the SAME live helper replays un-ACKed frames
//     (acked_seq+1 < lastStreamSeq): the fence must NOT reset (preserving
//     already-ACKed Close(S1, seq=50)), and replayed older Open(S2, seq=55)
//     must NOT regress a newer fenced Close(S2, seq=58) for either v4 or v6;
//   - wiring a brand-new *EventStream (helper respawn / rollback re-arm) resets
//     the fence cleanly.
func TestFallbackFenceStreamBindAndReconnectReplay_19045(t *testing.T) {
	d, ss, _ := resyncFixture9767(t)
	cfg := d.store.ActiveConfig()
	tmp := t.TempDir()
	es1 := dpuserspace.NewEventStream(filepath.Join(tmp, "es1.sock"))
	es2 := dpuserspace.NewEventStream(filepath.Join(tmp, "es2.sock"))

	// Initial bind onto es1: Close(S1, seq=50) ACKed, Close(S2_v4, seq=58),
	// Close(S2_v6, seq=59), and another event at seq=60 advance lastStreamSeq=60.
	d.installEventStreamCallbacks(es1)
	closeS1 := transitOpen9767()
	closeS1.SrcPort = 46001
	closeS1.Event = "close"
	closeS1.RTFlowSessionID = 101
	closeS1.StreamSeq = 50

	closeS2v4 := transitOpen9767()
	closeS2v4.SrcPort = 46002
	closeS2v4.Event = "close"
	closeS2v4.RTFlowSessionID = 202
	closeS2v4.StreamSeq = 58

	closeS2v6 := transitOpenV6_9767()
	closeS2v6.SrcPort = 46003
	closeS2v6.Event = "close"
	closeS2v6.RTFlowSessionID = 203
	closeS2v6.StreamSeq = 59

	openSeq60 := transitOpen9767()
	openSeq60.SrcPort = 46004
	openSeq60.RTFlowSessionID = 204
	openSeq60.StreamSeq = 60

	for _, step := range []struct {
		typ   uint8
		delta dpuserspace.SessionDeltaInfo
	}{
		{dpuserspace.EventTypeSessionClose, closeS1},
		{dpuserspace.EventTypeSessionClose, closeS2v4},
		{dpuserspace.EventTypeSessionClose, closeS2v6},
		{dpuserspace.EventTypeSessionOpen, openSeq60},
	} {
		if !d.handleEventStreamDelta(step.typ, step.delta) {
			t.Fatalf("setup: stream step seq=%d failed", step.delta.StreamSeq)
		}
	}
	queuedTypes9767(ss)

	// Re-install callbacks onto the SAME es1 (cluster-comms restart): fence must stay intact.
	d.installEventStreamCallbacks(es1)
	staleOpenS1 := closeS1
	staleOpenS1.Event = "open"
	staleOpenS1.StreamSeq = 0
	disc, err := d.discardUserspaceSessionDeltasLocked(&discardDrainer16627{
		batches: [][]dpuserspace.SessionDeltaInfo{{staleOpenS1}},
	}, cfg, 60)
	if err != nil {
		t.Fatalf("drain after same-stream rewire: %v", err)
	}
	if disc != 1 {
		t.Fatalf("#19045 P1: same-*EventStream re-wire must preserve fence (discarded=%d want 1)", disc)
	}

	// Same live helper transiently reconnects and replays un-ACKed frames starting
	// at acked_seq+1 = 51 (< lastStreamSeq=60), including older Open(S2_v4, seq=55)
	// and Open(S2_v6, seq=56) for sessions already closed at seq=58/59.
	replaySeq51 := transitOpen9767()
	replaySeq51.SrcPort = 46005
	replaySeq51.RTFlowSessionID = 205
	replaySeq51.StreamSeq = 51

	replayOpenS2v4 := closeS2v4
	replayOpenS2v4.Event = "open"
	replayOpenS2v4.StreamSeq = 55

	replayOpenS2v6 := closeS2v6
	replayOpenS2v6.Event = "open"
	replayOpenS2v6.StreamSeq = 56

	for _, replay := range []dpuserspace.SessionDeltaInfo{replaySeq51, replayOpenS2v4, replayOpenS2v6} {
		if !d.handleEventStreamDelta(dpuserspace.EventTypeSessionOpen, replay) {
			t.Fatalf("setup: reconnect replay seq=%d failed", replay.StreamSeq)
		}
	}
	queuedTypes9767(ss)

	// 1. Already-ACKed Close(S1, seq=50) must still be fenced (no reset on seq=51 < 60).
	// 2. Newer fenced Close(S2_v4, seq=58) and Close(S2_v6, seq=59) must NOT be
	//    regressed to live by replayed Open(S2, seq=55/56): both stale seq-0 Opens
	//    and stale seq-0 Updates for S2 must still be discarded!
	staleOpenS2v4 := closeS2v4
	staleOpenS2v4.Event = "open"
	staleOpenS2v4.StreamSeq = 0
	staleUpdateS2v4 := closeS2v4
	staleUpdateS2v4.Event = "update"
	staleUpdateS2v4.StreamSeq = 0
	staleUpdateS2v6 := closeS2v6
	staleUpdateS2v6.Event = "update"
	staleUpdateS2v6.StreamSeq = 0

	discReplay, err := d.discardUserspaceSessionDeltasLocked(&discardDrainer16627{
		batches: [][]dpuserspace.SessionDeltaInfo{{staleOpenS1, staleOpenS2v4, staleUpdateS2v4, staleUpdateS2v6}},
	}, cfg, 60)
	if err != nil {
		t.Fatalf("connected drain after reconnect replay: %v", err)
	}
	if discReplay != 4 {
		t.Fatalf("#19045 P1: reconnect replay must preserve S1 close and never regress S2 v4/v6 closes (discarded=%d want 4)", discReplay)
	}

	// Disconnected drain must also still see S1 and S2_v4/S2_v6 as closed (and lastStreamSeq=60 intact).
	queuedDisconn, err := d.drainUserspaceSessionDeltasLocked(&fakeUserspaceDeltaDrainer{
		batches: [][]dpuserspace.SessionDeltaInfo{{staleOpenS1, staleOpenS2v4, staleUpdateS2v4, staleUpdateS2v6}},
	}, cfg)
	if err != nil {
		t.Fatalf("disconnected drain after reconnect replay: %v", err)
	}
	if queuedDisconn != 0 {
		t.Fatalf("#19045 P1: disconnected drain after reconnect replay must keep S1/S2 closed (queued=%d want 0)", queuedDisconn)
	}

	// Replacing es1 with a NEW es2 (helper respawn / rollback re-arm) must reset
	// the fence cleanly.
	d.installEventStreamCallbacks(es2)
	discAfterReplace, err := d.discardUserspaceSessionDeltasLocked(&discardDrainer16627{
		batches: [][]dpuserspace.SessionDeltaInfo{{staleOpenS1}},
	}, cfg, 0)
	if err != nil {
		t.Fatalf("drain after new-stream replace: %v", err)
	}
	if discAfterReplace != 0 {
		t.Fatalf("#19045 P1: replacing *EventStream must reset fence (discarded=%d want 0)", discAfterReplace)
	}
}

// TestFallbackFenceFullResyncRecordsOnlyAdmittedAndCompleted_19045 verifies
// #19045 P1: FullResync must NOT record filtered-out deltas (local_delivery,
// non-primary RG) and must NOT record ANY delta when sink.missed > 0, while
// recording admitted+enqueued deltas on a completed FullResync.
func TestFallbackFenceFullResyncRecordsOnlyAdmittedAndCompleted_19045(t *testing.T) {
	t.Run("failed_full_resync_records_nothing", func(t *testing.T) {
		live := transitOpen9767()
		live.RTFlowSessionID = 901
		d, ss, _ := resyncFixture9767(t, live)
		d.fullResyncInstallWaitForTest = 5 * time.Millisecond
		cfg := d.store.ActiveConfig()

		// Fill the send queue so QueueSessionV4Paced times out (sink.missed > 0).
		ss.FillSendQueueForTesting()
		if _, err := d.queueUserspaceSessionDeltasComplete(buildZoneIDs(cfg), []dpuserspace.SessionDeltaInfo{live}, 5*time.Millisecond); err == nil {
			t.Fatal("setup: expected queueUserspaceSessionDeltasComplete to fail on full queue")
		}
		if got := d.userspaceStreamFallbackFence.len(); got != 0 {
			t.Fatalf("#19045 P1: failed FullResync (sink.missed > 0) must not pollute fence (len=%d want 0)", got)
		}

		// Streaming form must also record nothing when sink.missed > 0.
		if d.handleEventStreamFullResync() {
			t.Fatal("setup: expected handleEventStreamFullResync to fail on full queue")
		}
		if got := d.userspaceStreamFallbackFence.len(); got != 0 {
			t.Fatalf("#19045 P1: failed streaming FullResync must not pollute fence (len=%d want 0)", got)
		}
	})

	t.Run("completed_full_resync_records_only_admitted_deltas", func(t *testing.T) {
		admitted := transitOpen9767()
		admitted.SrcPort = 47001
		admitted.RTFlowSessionID = 902

		localDelivery := transitOpen9767()
		localDelivery.SrcPort = 47002
		localDelivery.Disposition = "local_delivery"
		localDelivery.RTFlowSessionID = 903

		nonPrimaryRG := transitOpen9767()
		nonPrimaryRG.SrcPort = 47003
		nonPrimaryRG.OwnerRGID = 2 // fixture owns only RG 0 and RG 1
		nonPrimaryRG.RTFlowSessionID = 904

		d, ss, _ := resyncFixture9767(t, admitted, localDelivery, nonPrimaryRG)
		if !d.handleEventStreamFullResync() {
			t.Fatal("setup: completed FullResync returned false")
		}
		queuedTypes9767(ss)

		if got := d.userspaceStreamFallbackFence.len(); got != 1 {
			t.Fatalf("#19045 P1: FullResync fence len = %d, want 1 (only admitted delta; local_delivery and non-primary RG excluded)", got)
		}

		// Admitted delta is fenced against stale seq-0 Open; filtered-out deltas
		// are NOT in the fence.
		if !d.userspaceStreamFallbackFence.shouldDiscardConnectedFallback(admitted) {
			t.Fatal("#19045 P1: admitted FullResync delta must be recorded in fence")
		}
		if d.userspaceStreamFallbackFence.shouldDiscardConnectedFallback(localDelivery) {
			t.Fatal("#19045 P1: filtered local_delivery delta must not be in fence")
		}
		if d.userspaceStreamFallbackFence.shouldDiscardConnectedFallback(nonPrimaryRG) {
			t.Fatal("#19045 P1: filtered non-primary RG delta must not be in fence")
		}
	})
}

func TestFallbackFenceBoundedFIFOEviction_19045(t *testing.T) {
	var f userspaceStreamFallbackFence
	f.capOverride = 4
	for i := uint16(0); i < 10; i++ {
		d := transitOpen9767()
		d.SrcPort = 44000 + i
		d.Event = "close"
		d.AddrFamily = dataplane.AFInet
		f.recordDelta(d, uint64(i+1))
	}
	if got := f.len(); got != 4 {
		t.Fatalf("#19045 fence len = %d, want 4 (bounded FIFO cap)", got)
	}
	// Exact boundary: 44000..44005 evicted, 44006..44009 retained.
	for _, port := range []uint16{44000, 44005} {
		evicted := transitOpen9767()
		evicted.SrcPort = port
		if f.shouldDiscardConnectedFallback(evicted) {
			t.Fatalf("#19045 FIFO eviction boundary: port %d should have been evicted", port)
		}
	}
	for _, port := range []uint16{44006, 44009} {
		kept := transitOpen9767()
		kept.SrcPort = port
		if !f.shouldDiscardConnectedFallback(kept) {
			t.Fatalf("#19045 FIFO eviction boundary: port %d must remain fenced", port)
		}
	}

	// MoveToBack refresh on re-record: re-recording 44006 moves it to the back
	// so inserting 44010 evicts 44007 (not 44006).
	refresh := transitOpen9767()
	refresh.SrcPort = 44006
	refresh.Event = "close"
	f.recordDelta(refresh, 11)

	extra := transitOpen9767()
	extra.SrcPort = 44010
	extra.Event = "close"
	f.recordDelta(extra, 12)

	evicted44007 := transitOpen9767()
	evicted44007.SrcPort = 44007
	if f.shouldDiscardConnectedFallback(evicted44007) {
		t.Fatal("#19045 FIFO MoveToBack: 44007 should be evicted after 44006 was refreshed")
	}
	kept44006 := transitOpen9767()
	kept44006.SrcPort = 44006
	if !f.shouldDiscardConnectedFallback(kept44006) {
		t.Fatal("#19045 FIFO MoveToBack: refreshed 44006 must remain fenced")
	}
}
