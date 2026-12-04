package daemon

import (
	"sync"
	"testing"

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
// even when the original Open never reached the stream and the binary Close
// carried RTFlowSessionID == 0.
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

			// Step 2: S1 closes on the event stream (binary SessionClose carries
			// RTFlowSessionID == 0 and a monotonic StreamSeq > 0).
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

		t.Run(tc.name+"/successor_survives_stale_seq0_open_and_close", func(t *testing.T) {
			d, ss, _ := resyncFixture9767(t)
			cfg := d.store.ActiveConfig()

			// Stream delivers S1 open (id=101, egress=12), S1 close, then
			// same-tuple successor S2 open (id=202, egress=13).
			open1 := tc.base()
			open1.RTFlowSessionID = 101
			open1.StreamSeq = 1
			close1 := tc.base()
			close1.Event = "close"
			close1.RTFlowSessionID = 0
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

			// Fallback buffer carries stale S1 open + stale S1 close (both StreamSeq=0),
			// plus a genuine S2 update (same id=202, TCPCloseClass=1, StreamSeq=0).
			staleOpen1 := open1
			staleOpen1.StreamSeq = 0
			staleClose1 := open1
			staleClose1.Event = "close"
			staleClose1.StreamSeq = 0
			liveUpdate2 := open2
			liveUpdate2.Event = "update"
			liveUpdate2.TCPCloseClass = 1
			liveUpdate2.StreamSeq = 0

			drainer := &discardDrainer16627{
				batches: [][]dpuserspace.SessionDeltaInfo{{staleOpen1, staleClose1, liveUpdate2}},
			}
			discarded, err := d.discardUserspaceSessionDeltasLocked(drainer, cfg, 3)
			if err != nil {
				t.Fatalf("connected discard drain: %v", err)
			}
			if discarded != 2 {
				t.Fatalf("#19045: discarded = %d, want 2 (stale S1 open + stale S1 close)", discarded)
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
					t.Fatalf("#19045: stale seq-0 Open of S1 overwrote S2: fib=%d want 13 (v6)", got.FibIfindex)
				}
			} else {
				k2, _, _ := userspaceSessionFromDeltaV4(open2, zoneIDs)
				got, ok := receiverStore.v4[k2]
				if !ok {
					t.Fatal("#19045: stale seq-0 Close of S1 deleted live successor S2 (v4)")
				}
				if got.FibIfindex != 13 {
					t.Fatalf("#19045: stale seq-0 Open of S1 overwrote S2: fib=%d want 13 (v4)", got.FibIfindex)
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
	}
}

// TestFallbackSeq0FenceRespectsRoutingDomainAndDiscriminator_19045 ensures the
// streamed-event fallback fence isolates distinct VRFs (routing domains) and
// GRE tunnel discriminators while keeping unstated-domain legacy closes
// fail-closed.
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

	// Unstated-domain (wire 0) streamed Close conservatively fences named VRF.
	closeUnstated := transitOpen9767()
	closeUnstated.SrcPort = 43002
	closeUnstated.Event = "close"
	closeUnstated.RoutingDomain = 0
	closeUnstated.StreamSeq = 7
	if !d.handleEventStreamDelta(dpuserspace.EventTypeSessionClose, closeUnstated) {
		t.Fatal("setup: close unstated domain failed")
	}
	queuedTypes9767(ss)

	openNamed := transitOpen9767()
	openNamed.SrcPort = 43002
	openNamed.RoutingDomain = 100004
	drainer3 := &discardDrainer16627{
		batches: [][]dpuserspace.SessionDeltaInfo{{openNamed}},
	}
	discarded3, err := d.discardUserspaceSessionDeltasLocked(drainer3, cfg, 7)
	if err != nil {
		t.Fatalf("discard drain (unstated): %v", err)
	}
	if discarded3 != 1 {
		t.Fatalf("#19045 unstated close: discarded = %d, want 1", discarded3)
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
// verifies that after a stream disconnect, a stale seq-0 Open for the exact
// closed incarnation is still blocked while a genuinely new post-disconnect
// incarnation (different RTFlowSessionID) is admitted.
func TestDisconnectedFallbackFenceBlocksExactClosedIncarnationAllowsSuccessor_19045(t *testing.T) {
	d, ss, _ := resyncFixture9767(t)
	cfg := d.store.ActiveConfig()

	open1 := transitOpen9767()
	open1.RTFlowSessionID = 501
	open1.StreamSeq = 1
	close1 := transitOpen9767()
	close1.Event = "close"
	close1.RTFlowSessionID = 0 // binary close preserves open1's sessionID=501 in the fence
	close1.StreamSeq = 2
	if !d.handleEventStreamDelta(dpuserspace.EventTypeSessionOpen, open1) {
		t.Fatal("setup: open1 failed")
	}
	if !d.handleEventStreamDelta(dpuserspace.EventTypeSessionClose, close1) {
		t.Fatal("setup: close1 failed")
	}
	queuedTypes9767(ss)

	// Stream disconnects; fallback drain pops stale open1 (id=501, seq=0) and
	// new post-disconnect successor open2 (id=502, seq=0).
	staleOpen1 := open1
	staleOpen1.StreamSeq = 0
	newOpen2 := open1
	newOpen2.RTFlowSessionID = 502
	newOpen2.EgressIfindex = 13
	newOpen2.TXIfindex = 13
	newOpen2.StreamSeq = 0
	drainer := &fakeUserspaceDeltaDrainer{
		batches: [][]dpuserspace.SessionDeltaInfo{{staleOpen1, newOpen2}},
	}
	queued, err := d.drainUserspaceSessionDeltasLocked(drainer, cfg)
	if err != nil {
		t.Fatalf("disconnected drain: %v", err)
	}
	if queued != 1 {
		t.Fatalf("#19045 disconnected drain: queued = %d, want 1 (only new incarnation id=502)", queued)
	}

	receiverStore := newOrderingSessionStore19045()
	receiver := cluster.NewSessionSync("127.0.0.1:0", "127.0.0.1:1", nil)
	receiver.SetRuntimeDomains(receiverStore, nil)
	if _, err := ss.ApplyQueuedMessagesForTesting(receiver); err != nil {
		t.Fatalf("apply disconnected drain: %v", err)
	}
	k, _, _ := userspaceSessionFromDeltaV4(newOpen2, buildZoneIDs(cfg))
	got, ok := receiverStore.v4[k]
	if !ok || got.FibIfindex != 13 {
		t.Fatalf("#19045 disconnected drain: receiver got ok=%v fib=%d, want ok=true fib=13", ok, got.FibIfindex)
	}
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
	// Oldest (port 44000) was evicted; newest (port 44009) is still fenced.
	old := transitOpen9767()
	old.SrcPort = 44000
	if f.shouldDiscardConnectedFallback(old) {
		t.Fatal("#19045 FIFO eviction: oldest evicted key should no longer be fenced")
	}
	newest := transitOpen9767()
	newest.SrcPort = 44009
	if !f.shouldDiscardConnectedFallback(newest) {
		t.Fatal("#19045 FIFO eviction: newest key must remain fenced")
	}
}
