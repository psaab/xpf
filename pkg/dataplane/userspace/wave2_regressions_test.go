package userspace

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/dataplane"
	"github.com/psaab/xpf/pkg/geoip"
)

// #20609: Standby PBA replay must execute paged imports off m.mu so an
// unrelated Manager read completes while page 2 is paused, and a generation
// change between pages stops later pages and retains retry debt.
func TestStandbyPBAReplayOffLockAllowsConcurrentReadsAndChecksGeneration(t *testing.T) {
	records := make([]PBABlockSyncWire, pbaSyncImportBatchSize+10)
	for i := range records {
		records[i] = PBABlockSyncWire{
			PoolName:     "pool-a",
			SubscriberIP: "10.0.0.1",
			ExternalIP:   "198.51.100.1",
			PortLow:      uint16(1024 + i%60000),
			PortHigh:     uint16(1024 + i%60000 + 63),
			State:        pbaWireStateActive,
		}
	}

	page2Entered := make(chan struct{})
	page2Release := make(chan struct{})
	var rpcCalls atomic.Int32

	m := &Manager{
		proc:               &exec.Cmd{},
		procGen:            1,
		generation:         1,
		publishedSnapshot:  1,
		pbaSyncHasSnapshot: true,
		pbaSyncPending:     true,
		lastPBASyncLeases:  records,
		lastPBASyncAt:      time.Now(),
		controlLockedTransportHook: func(req ControlRequest) (ControlResponse, error) {
			n := rpcCalls.Add(1)
			if n == 2 {
				close(page2Entered)
				<-page2Release
			}
			return ControlResponse{OK: true, PBASyncImported: uint64(len(req.PBASyncImport))}, nil
		},
	}

	replayDone := make(chan struct{})
	go func() {
		m.mu.Lock()
		m.replayCachedPBALeasesLocked()
		m.mu.Unlock()
		close(replayDone)
	}()

	<-page2Entered

	// Unrelated Manager read must acquire m.mu while page 2 is blocked.
	readDone := make(chan struct{})
	go func() {
		m.mu.Lock()
		_ = m.generation
		m.mu.Unlock()
		close(readDone)
	}()
	select {
	case <-readDone:
	case <-time.After(time.Second):
		close(page2Release)
		t.Fatal("Manager.mu was held across standby PBA replay page 2 (#20609)")
	}

	close(page2Release)
	<-replayDone
	if got := rpcCalls.Load(); got != 2 {
		t.Fatalf("expected 2 PBA replay pages, got %d", got)
	}
	m.mu.Lock()
	stillPending := m.pbaSyncPending
	m.mu.Unlock()
	if stillPending {
		t.Fatal("pbaSyncPending should be cleared after unchanged-generation replay")
	}

	// Generation change during page 1 must stop page 2 and retain retry debt.
	page1Entered := make(chan struct{})
	page1Release := make(chan struct{})
	rpcCalls.Store(0)
	m.mu.Lock()
	m.pbaSyncPending = true
	m.controlLockedTransportHook = func(req ControlRequest) (ControlResponse, error) {
		n := rpcCalls.Add(1)
		if n == 1 {
			close(page1Entered)
			<-page1Release
		}
		return ControlResponse{OK: true, PBASyncImported: uint64(len(req.PBASyncImport))}, nil
	}
	m.mu.Unlock()

	replayDone2 := make(chan struct{})
	go func() {
		m.mu.Lock()
		m.replayCachedPBALeasesLocked()
		m.mu.Unlock()
		close(replayDone2)
	}()

	<-page1Entered
	m.mu.Lock()
	m.generation++
	m.mu.Unlock()
	close(page1Release)
	<-replayDone2

	if got := rpcCalls.Load(); got != 1 {
		t.Fatalf("generation change must stop page 2, got %d RPCs", got)
	}
	m.mu.Lock()
	debt := m.pbaSyncPending
	m.mu.Unlock()
	if !debt {
		t.Fatal("generation change mid-replay must retain pbaSyncPending retry debt (#20609)")
	}
}

// #20643 & #20876: Starvation counter for a still-configured queue must survive
// a full-window idle gap, config removal must reclaim it, and pruning expired
// samples must clear discarded backing-array tail maps.
func TestFairnessThroughputStarvationMonotonicAndPruneClearsTail(t *testing.T) {
	w := NewFairnessThroughputWindow(10 * time.Second)
	t0 := time.Date(2026, 12, 17, 1, 0, 0, 0, time.UTC)

	cosIfaces := []CoSInterfaceStatus{{
		Ifindex: 7,
		Queues: []CoSQueueStatus{{
			QueueID:           0,
			TransmitRateBytes: 1_000_000,
		}},
	}}
	q0 := uint8(0)
	mkRow := func(port uint16, bytes uint64) FlowWorkerStatus {
		return FlowWorkerStatus{
			EgressIfindex: 7,
			CoSQueueID:    &q0,
			WorkerID:      0,
			Slot:          uint32(port),
			ObservedBytes: bytes,
			ForwardWireKey: FlowTupleStatus{
				Protocol: 6,
				SrcIP:    "10.0.0.1",
				DstIP:    "10.0.0.2",
				SrcPort:  port,
				DstPort:  5201,
			},
		}
	}

	// Establish baseline at t0, then drive saturation + severe starvation at t0+2s.
	w.Update(t0, ProcessStatus{
		Workers:       1,
		CoSInterfaces: cosIfaces,
		FlowWorkerMap: []FlowWorkerStatus{mkRow(1001, 0), mkRow(1002, 0)},
	})
	rows := w.Update(t0.Add(2*time.Second), ProcessStatus{
		Workers:       1,
		CoSInterfaces: cosIfaces,
		FlowWorkerMap: []FlowWorkerStatus{mkRow(1001, 4_000_000), mkRow(1002, 100)},
	})
	if len(rows) != 1 || rows[0].StarvedFlowsTotal < 1 {
		t.Fatalf("expected starvation >= 1, got %+v", rows)
	}
	wantTotal := rows[0].StarvedFlowsTotal

	// Full-window idle (15s > 10s window) while queue remains configured in CoSInterfaces.
	idleRows := w.Update(t0.Add(17*time.Second), ProcessStatus{
		Workers:       1,
		CoSInterfaces: cosIfaces,
	})
	if len(idleRows) != 0 {
		t.Fatalf("expected 0 active rows while idle, got %d", len(idleRows))
	}
	if len(w.queues) != 0 {
		t.Fatalf("expected drained queue observation state retired, got %d", len(w.queues))
	}

	// Balanced traffic resumes on the same configured queue -> counter must NOT reset to 0.
	w.Update(t0.Add(18*time.Second), ProcessStatus{
		Workers:       1,
		CoSInterfaces: cosIfaces,
		FlowWorkerMap: []FlowWorkerStatus{mkRow(2001, 0), mkRow(2002, 0)},
	})
	resumed := w.Update(t0.Add(20*time.Second), ProcessStatus{
		Workers:       1,
		CoSInterfaces: cosIfaces,
		FlowWorkerMap: []FlowWorkerStatus{mkRow(2001, 500_000), mkRow(2002, 500_000)},
	})
	if len(resumed) != 1 || resumed[0].StarvedFlowsTotal != wantTotal {
		t.Fatalf("resumed StarvedFlowsTotal = %+v, want %d (#20643)", resumed, wantTotal)
	}

	// Config removal + full-window idle must reclaim starvedTotals too.
	w.Update(t0.Add(35*time.Second), ProcessStatus{Workers: 1})
	if len(w.starvedTotals) != 0 {
		t.Fatalf("removed queue should reclaim starvedTotals, got %+v", w.starvedTotals)
	}

	// #20876: prune must zero backing-slice tail map references beyond len.
	q := &fairnessQueueThroughputWindow{}
	for i := 0; i < 6; i++ {
		fKey := fairnessFlowThroughputKey{
			queue: fairnessQueueKey{ifindex: 7, queueID: 0},
			slot:  uint32(i + 1),
		}
		q.addSample(fairnessThroughputSample{
			at:           t0.Add(time.Duration(i) * time.Second),
			duration:     time.Second,
			deltas:       map[fairnessFlowThroughputKey]uint64{fKey: 100},
			workerDeltas: map[uint32]uint64{0: 100},
		})
	}
	q.prune(t0.Add(4 * time.Second))
	if len(q.samples) != 1 {
		t.Fatalf("expected 1 surviving sample, got %d", len(q.samples))
	}
	backing := q.samples[:cap(q.samples)]
	for i := len(q.samples); i < len(backing); i++ {
		if backing[i].deltas != nil || backing[i].workerDeltas != nil {
			t.Fatalf("backing[%d] retained non-nil expired sample maps after prune (#20876)", i)
		}
	}
}

// #20715: UpdateGeoIP must preflight the combined full apply_snapshot size so
// a GeoIP table that fits update_geoip alone cannot poison the next full publish.
func TestUpdateGeoIPRejectsTableThatExceedsCombinedFullSnapshotCap(t *testing.T) {
	prevCap := geoIPControlRequestCap
	t.Cleanup(func() { geoIPControlRequestCap = prevCap })

	prevGeo := &GeoIPTableSnapshot{Generation: 1}
	baseSnap := &ConfigSnapshot{
		Generation: 5,
		Zones: []ZoneSnapshot{
			{ID: 1, Name: strings.Repeat("zone-padding-", 40)},
		},
	}
	candTable := &geoip.TableSnapshot{
		Generation: 2,
		CountryV4: []geoip.CountryPrefixEntry{
			{Prefix: "1.1.1.0/24", Country: "US"},
		},
	}
	candWire := GeoIPSnapshotFromTable(candTable)

	directBody, err := marshalControlRequest(&ControlRequest{Type: "update_geoip", GeoIP: candWire})
	if err != nil {
		t.Fatalf("marshal direct: %v", err)
	}
	combinedSnap := *baseSnap
	combinedSnap.GeoIP = candWire
	combinedSnap.ContentDigest = strings.Repeat("0", 64)
	combinedBody, err := marshalControlRequest(&ControlRequest{Type: "apply_snapshot", Snapshot: &combinedSnap})
	if err != nil {
		t.Fatalf("marshal combined: %v", err)
	}
	if len(combinedBody) <= len(directBody) {
		t.Fatalf("fixture sanity: combined (%d) must exceed direct (%d)", len(combinedBody), len(directBody))
	}

	var sentCount int
	m := &Manager{
		proc:            &exec.Cmd{Process: &os.Process{Pid: os.Getpid()}},
		generation:      5,
		lastSnapshot:    baseSnap,
		lastGeoIP:       prevGeo,
		geoIPDesiredGen: 1,
		controlRequestHook: func(req ControlRequest, _ *ProcessStatus) error {
			sentCount++
			return nil
		},
	}

	// Set cap to combinedBody - 1: update_geoip fits alone, combined apply_snapshot exceeds by 1 byte.
	geoIPControlRequestCap = len(combinedBody) - 1
	err = m.UpdateGeoIP(candTable)
	if !errors.Is(err, errControlRequestTooLarge) {
		t.Fatalf("expected errControlRequestTooLarge for combined-over-cap GeoIP, got %v (#20715)", err)
	}
	if !strings.Contains(err.Error(), "combined_full_snapshot") {
		t.Fatalf("error should identify combined_full_snapshot overflow: %v", err)
	}
	if m.lastGeoIP != prevGeo || m.geoIPDesiredGen != 1 || sentCount != 0 {
		t.Fatalf("over-cap GeoIP mutated manager state or dialed helper: lastGeoIP=%v gen=%d sent=%d",
			m.lastGeoIP, m.geoIPDesiredGen, sentCount)
	}

	// At exact combined boundary, UpdateGeoIP accepts cleanly.
	geoIPControlRequestCap = len(combinedBody)
	if err := m.UpdateGeoIP(candTable); err != nil {
		t.Fatalf("exact combined boundary should succeed, got %v", err)
	}
	if m.geoIPDesiredGen != 2 {
		t.Fatalf("geoIPDesiredGen = %d, want 2", m.geoIPDesiredGen)
	}
}

// #20733: ProcessStatus must decode ipsec_inner_worker_queue_busy_total
// alongside ipsec_inner_worker_queue_full_total for busy-only, full-only,
// mixed, and legacy payloads.
func TestProcessStatusDecodesIpsecInnerWorkerQueueBusyTotal(t *testing.T) {
	cases := []struct {
		name     string
		payload  string
		wantFull uint64
		wantBusy uint64
	}{
		{"busy-only", `{"ipsec_inner_worker_queue_busy_total":17}`, 0, 17},
		{"full-only", `{"ipsec_inner_worker_queue_full_total":9}`, 9, 0},
		{"mixed", `{"ipsec_inner_worker_queue_full_total":4,"ipsec_inner_worker_queue_busy_total":11}`, 4, 11},
		{"legacy", `{"pid":42}`, 0, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var st ProcessStatus
			if err := json.Unmarshal([]byte(tc.payload), &st); err != nil {
				t.Fatalf("unmarshal: %v", err)
			}
			if st.IpsecInnerWorkerQueueFullTotal != tc.wantFull || st.IpsecInnerWorkerQueueBusyTotal != tc.wantBusy {
				t.Fatalf("got (full=%d, busy=%d), want (%d, %d)",
					st.IpsecInnerWorkerQueueFullTotal, st.IpsecInnerWorkerQueueBusyTotal, tc.wantFull, tc.wantBusy)
			}
		})
	}
}

// #20739: Mixed-link PCAPNG captures (Ethernet ID 0 + Raw IP ID 1) must emit
// per-interface ISBs with accurate per-ID delivered counts and never attribute
// ID 1 deliveries or unattributable session drops as per-ID facts on ID 0.
func TestPCAPNGMixedLinkEmitsPerInterfaceISBsWithoutMisattribution(t *testing.T) {
	var buf bytes.Buffer
	w := NewPCAPNGStreamWriter(&buf, 256)
	if err := w.WritePacket(CapturePacketWire{
		Interface: "ge-0-0-0", Ifindex: 5, LinkType: LinkTypeEthernet,
		TsSec: 1700000000, DataHex: "00112233445566778899aabb0800",
	}); err != nil {
		t.Fatalf("write eth packet: %v", err)
	}
	if err := w.WritePacket(CapturePacketWire{
		Interface: "ge-0-0-0", Ifindex: 5, LinkType: LinkTypeRaw,
		TsSec: 1700000001, DataHex: "4500001400000000400100000a0000010a000002",
	}); err != nil {
		t.Fatalf("write raw packet: %v", err)
	}
	if err := w.WriteInterfaceStats(PCAPNGInterfaceStats{
		InterfaceID: 0,
		TimestampNs: 1700000002_000000000,
		Received:    12,
		Dropped:     10,
		Delivered:   2,
	}); err != nil {
		t.Fatalf("WriteInterfaceStats: %v", err)
	}

	type parsedISB struct {
		ifaceID   uint32
		hasRecv   bool
		hasDrop   bool
		delivered uint64
		comment   string
	}
	var isbs []parsedISB
	raw := buf.Bytes()
	for off := 0; off < len(raw); {
		btype := binary.LittleEndian.Uint32(raw[off : off+4])
		blen := int(binary.LittleEndian.Uint32(raw[off+4 : off+8]))
		if btype == pcapngBlockISB {
			body := raw[off+8 : off+blen-4]
			p := parsedISB{ifaceID: binary.LittleEndian.Uint32(body[0:4])}
			for o := 12; o+4 <= len(body); {
				code := binary.LittleEndian.Uint16(body[o : o+2])
				olen := int(binary.LittleEndian.Uint16(body[o+2 : o+4]))
				o += 4
				if code == pcapngOptEnd {
					break
				}
				val := body[o : o+olen]
				switch code {
				case pcapngOptComm:
					p.comment = string(val)
				case pcapngOptIsbIfRecv:
					p.hasRecv = true
				case pcapngOptIsbIfDrop:
					p.hasDrop = true
				case pcapngOptIsbDeliv:
					p.delivered = binary.LittleEndian.Uint64(val)
				}
				o += olen + (4-(olen%4))%4
			}
			isbs = append(isbs, p)
		}
		off += blen
	}
	if len(isbs) != 2 {
		t.Fatalf("expected 2 ISBs (one per link ID), got %d: %+v (#20739)", len(isbs), isbs)
	}
	for id, isb := range isbs {
		if isb.ifaceID != uint32(id) || isb.delivered != 1 {
			t.Fatalf("ISB[%d] = %+v, want ifaceID=%d delivered=1", id, isb, id)
		}
		if isb.hasRecv || isb.hasDrop {
			t.Fatalf("ISB[%d] must not attribute session-wide recv/drop to individual ID: %+v", id, isb)
		}
	}
	if !strings.Contains(isbs[0].comment, "session_totals received=12 dropped=10 delivered=2") {
		t.Fatalf("ISB[0] missing aggregate session metadata comment: %q", isbs[0].comment)
	}
}

// #20761: A partial RG2-only standby neighbor refresh must preserve RG1 in the
// per-RG replay cache until RG1's own 90s TTL expires or an explicit empty RG1
// update supersedes it.
func TestStandbyNeighborsPartialRefreshPreservesOmittedRGAcrossRestart(t *testing.T) {
	now := time.Date(2026, 12, 17, 2, 0, 0, 0, time.UTC)
	var sent []ControlRequest
	m := &Manager{
		clusterHA: true,
		procGen:   1,
		lastSnapshot: &ConfigSnapshot{
			Interfaces: []InterfaceSnapshot{
				{Name: "reth0.10", Ifindex: 10, RedundancyGroup: 1},
				{Name: "reth1.20", Ifindex: 20, RedundancyGroup: 2},
			},
		},
		standbyNeighborsNow: func() time.Time { return now },
		controlRequestHook: func(req ControlRequest, _ *ProcessStatus) error {
			sent = append(sent, req)
			return nil
		},
	}

	nRG1 := NeighborSnapshot{Interface: "reth0.10", Ifindex: 10, Family: "inet", IP: "10.1.0.10", MAC: "02:00:00:00:01:01", State: "reachable"}
	nRG2 := NeighborSnapshot{Interface: "reth1.20", Ifindex: 20, Family: "inet", IP: "10.2.0.20", MAC: "02:00:00:00:02:02", State: "reachable"}

	// Initial RG1 + RG2 sync at t=0.
	if err := m.SyncStandbyNeighbors([]int{1, 2}, []NeighborSnapshot{nRG1, nRG2}); err != nil {
		t.Fatalf("sync RG1+RG2: %v", err)
	}
	// Partial RG2-only sync at t=30s.
	now = now.Add(30 * time.Second)
	if err := m.SyncStandbyNeighbors([]int{2}, []NeighborSnapshot{nRG2}); err != nil {
		t.Fatalf("sync RG2-only: %v", err)
	}
	// Helper restart at RG1 age 30s -> replay MUST contain BOTH RG1 and RG2.
	m.mu.Lock()
	m.procGen = 2
	m.replayStandbyNeighborsLocked()
	m.mu.Unlock()
	replayed := sent[len(sent)-1]
	if len(replayed.StandbyNeighborRGIDs) != 2 || replayed.StandbyNeighborRGIDs[0] != 1 || replayed.StandbyNeighborRGIDs[1] != 2 {
		t.Fatalf("replay at RG1 age 30s RGs = %v, want [1 2] (#20761)", replayed.StandbyNeighborRGIDs)
	}
	if len(replayed.StandbyNeighbors) != 2 {
		t.Fatalf("replay at RG1 age 30s neighbors = %d, want 2", len(replayed.StandbyNeighbors))
	}

	// At t=90s (RG1 age=90s expired, RG2 age=60s still fresh) -> replay ONLY RG2.
	now = now.Add(60 * time.Second)
	m.mu.Lock()
	m.procGen = 3
	m.replayStandbyNeighborsLocked()
	m.mu.Unlock()
	replayed = sent[len(sent)-1]
	if len(replayed.StandbyNeighborRGIDs) != 1 || replayed.StandbyNeighborRGIDs[0] != 2 {
		t.Fatalf("replay at RG1 age 90s RGs = %v, want [2]", replayed.StandbyNeighborRGIDs)
	}
	if len(replayed.StandbyNeighbors) != 1 || replayed.StandbyNeighbors[0].Ifindex != 20 {
		t.Fatalf("replay at RG1 age 90s neighbors = %+v, want only RG2", replayed.StandbyNeighbors)
	}

	// Explicit empty RG2 clears RG2's neighbors before restart (no resurrection).
	if err := m.SyncStandbyNeighbors([]int{2}, nil); err != nil {
		t.Fatalf("explicit empty RG2: %v", err)
	}
	m.mu.Lock()
	m.procGen = 4
	m.replayStandbyNeighborsLocked()
	m.mu.Unlock()
	replayed = sent[len(sent)-1]
	if len(replayed.StandbyNeighbors) != 0 {
		t.Fatalf("explicit empty RG2 resurrected neighbors on replay: %+v", replayed.StandbyNeighbors)
	}
}

// #20786: Persistent-NAT idle-lease chunk planning runs off Manager.mu, encodes
// each lease once into bounded envelopes, preserves exact order, and rejects
// stale plans on mid-batch helper generation change.
func TestImportPersistentNatLeaseBatchPlansOffLockAndEnforcesOrderAndBudget(t *testing.T) {
	prevBudget := idleLeaseImportChunkBudget
	t.Cleanup(func() { idleLeaseImportChunkBudget = prevBudget })
	idleLeaseImportChunkBudget = 420 // force 3 chunks for 3 leases

	mkLease := func(port uint16) IdleLeaseWire {
		rs := uint32(0)
		es := uint32(0)
		return IdleLeaseWire{
			Pool:           "pool-nat",
			Protocol:       6,
			SrcIP:          "10.0.0.10",
			SrcPort:        40000,
			TranslatedIP:   "198.51.100.10",
			TranslatedPort: port,
			RoutingScope:   &rs,
			EgressScope:    &es,
		}
	}
	leases := []IdleLeaseWire{mkLease(1001), mkLease(1002), mkLease(1003)}

	planned, err := planIdleLeaseImportChunks20786(leases, true, idleLeaseImportChunkBudget)
	if err != nil {
		t.Fatalf("planIdleLeaseImportChunks20786: %v", err)
	}
	if len(planned) != 3 {
		t.Fatalf("expected 3 planned chunks, got %d", len(planned))
	}
	for i, ch := range planned {
		if len(ch.body) > idleLeaseImportChunkBudget {
			t.Fatalf("chunk %d body len %d > budget %d", i, len(ch.body), idleLeaseImportChunkBudget)
		}
		var req ControlRequest
		if err := json.Unmarshal(ch.body, &req); err != nil {
			t.Fatalf("chunk %d invalid JSON: %v", i, err)
		}
		if req.Type != "import_idle_leases" || !req.ClearGenerationValidated || len(req.IdleLeases) != 1 || req.IdleLeases[0].TranslatedPort != leases[i].TranslatedPort {
			t.Fatalf("chunk %d decoded unexpectedly: %+v", i, req)
		}
	}

	planEntered := make(chan struct{})
	planRelease := make(chan struct{})
	var mu sync.Mutex
	var gotPorts []uint16

	m := &Manager{
		proc:                               &exec.Cmd{},
		procGen:                            1,
		persistentNatLeaseGenerationPath:   t.TempDir() + "/pnat.json",
		persistentNatLeaseGenerationLoaded: true,
		persistentNatLeaseGeneration:       persistentNatLeaseGenerationState{OriginID: "fedcba9876543210fedcba9876543210", RemoteGenerations: map[string]uint64{}, PendingRemote: map[string]bool{}, LocalClearRemoteGenerations: map[string]uint64{}, LocalClearRemoteGenerationEnds: map[string]int64{}},
		helperStatusObserved:               true,
		lastStatus:                         ProcessStatus{PID: 100, ConfigSnapshotProtocolVersion: MinProtocolPersistentNatLeaseTypedPool},
		idleLeasePlanHook: func() {
			close(planEntered)
			<-planRelease
		},
		controlLockedTransportHook: func(req ControlRequest) (ControlResponse, error) {
			if req.Type == "import_idle_leases" {
				mu.Lock()
				for _, l := range req.IdleLeases {
					gotPorts = append(gotPorts, l.TranslatedPort)
				}
				mu.Unlock()
			}
			return ControlResponse{OK: true}, nil
		},
	}

	importErrCh := make(chan error, 1)
	go func() {
		importErrCh <- m.ImportPersistentNatLeaseBatch(PersistentNatLeaseBatch{
			OriginID:   "0123456789abcdef0123456789abcdef",
			Generation: 0,
			Leases:     leases,
		})
	}()

	select {
	case <-planEntered:
	case err := <-importErrCh:
		t.Fatalf("ImportPersistentNatLeaseBatch exited before planning: %v", err)
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for idle-lease chunk planning")
	}
	// Unrelated Manager read must complete immediately while planning is blocked.
	readDone := make(chan struct{})
	go func() {
		m.mu.Lock()
		_ = m.procGen
		m.mu.Unlock()
		close(readDone)
	}()
	select {
	case <-readDone:
	case <-time.After(time.Second):
		close(planRelease)
		t.Fatal("Manager.mu blocked during idle-lease chunk planning (#20786)")
	}
	close(planRelease)

	if err := <-importErrCh; err != nil {
		t.Fatalf("ImportPersistentNatLeaseBatch: %v", err)
	}
	if len(gotPorts) != 3 || gotPorts[0] != 1001 || gotPorts[1] != 1002 || gotPorts[2] != 1003 {
		t.Fatalf("imported ports order = %v, want [1001 1002 1003]", gotPorts)
	}
}

// #20803: Cstruct must be worker-order invariant and exact on inclusive
// threshold boundaries ([179, 716] and [716, 179] both produce exact 0.75).
func TestCstructExactAndPermutationInvariantOnInclusiveBoundary(t *testing.T) {
	key := cosFairnessRSSKey{ifindex: 1, queueID: 0}
	s1 := summarizeCoSFairnessRSSDistribution(key, []uint32{179, 716}, false)
	s2 := summarizeCoSFairnessRSSDistribution(key, []uint32{716, 179}, false)
	if s1.Cstruct != 0.75 || s2.Cstruct != 0.75 {
		t.Fatalf("Cstruct permutations = (%.17f, %.17f), want exact (0.75, 0.75) (#20803)", s1.Cstruct, s2.Cstruct)
	}
	if !(s1.Cstruct <= 0.75 && s2.Cstruct <= 0.75) {
		t.Fatal("both permutations must pass inclusive 0.75 threshold")
	}
	if s1.Cstruct <= 0.7499 || s2.Cstruct <= 0.7499 {
		t.Fatal("both permutations must fail 0.7499 threshold")
	}
}

// #20901: Complete helper status snapshots atomically replace NAT counter
// offsets so Rust-pruned IDs disappear, while incomplete zero-PID snapshots
// preserve prior offsets.
func TestSyncBPFCountersReplacesNATCounterOffsetsAtomically(t *testing.T) {
	shim := dataplane.New()
	m := &Manager{bpfShim: shim}

	// Set A: counter ID 10.
	m.syncBPFCountersLocked(&ProcessStatus{
		PID: 100,
		NATRuleCounters: []NATRuleCounterStatus{
			{CounterID: 10, Packets: 5, Bytes: 500},
		},
	})
	if v, _ := shim.ReadNATRuleCounter(10); v.Packets != 5 {
		t.Fatalf("set A counter 10 = %+v, want 5", v)
	}

	// Set B: counter ID 20 (ID 10 pruned by Rust) -> ID 10 must disappear.
	m.syncBPFCountersLocked(&ProcessStatus{
		PID: 100,
		NATRuleCounters: []NATRuleCounterStatus{
			{CounterID: 20, Packets: 7, Bytes: 700},
		},
	})
	if v, _ := shim.ReadNATRuleCounter(10); v.Packets != 0 || v.Bytes != 0 {
		t.Fatalf("pruned ID 10 retained %+v, want zero (#20901)", v)
	}
	if v, _ := shim.ReadNATRuleCounter(20); v.Packets != 7 {
		t.Fatalf("set B counter 20 = %+v, want 7", v)
	}

	// Incomplete status (PID=0, empty) preserves ID 20.
	m.syncBPFCountersLocked(&ProcessStatus{})
	if v, _ := shim.ReadNATRuleCounter(20); v.Packets != 7 {
		t.Fatalf("incomplete status wiped counter 20: %+v", v)
	}

	// Authoritative empty status (PID!=0, empty NATRuleCounters) clears ID 20.
	m.syncBPFCountersLocked(&ProcessStatus{PID: 100})
	if v, _ := shim.ReadNATRuleCounter(20); v.Packets != 0 || v.Bytes != 0 {
		t.Fatalf("authoritative empty status retained counter 20: %+v", v)
	}
}

// #20912: Deferred snapshot completion via syncSnapshotLocked must attempt
// forwarding-group replay once (via the #20422 registry), not twice immediately
// on first-RPC failure, and converge on the next steady-state tick.
func TestSnapshotCompletionAttemptsForwardingGroupReplayOnceOnFailure(t *testing.T) {
	var fgAttempts int
	var applyCount int
	m := New()
	m.proc = &exec.Cmd{Process: &os.Process{Pid: os.Getpid()}}
	m.procGen = 1
	m.generation = 1
	m.helperStatusObserved = true
	m.lastStatus.ConfigSnapshotProtocolVersion = ProtocolVersion
	m.lastSnapshot = &ConfigSnapshot{
		Version:    ProtocolVersion,
		Generation: 1,
		Capabilities: UserspaceCapabilities{
			ForwardingSupported: true,
		},
	}
	m.fwdGroupsCache = &forwardingGroupsReplayCache{
		hasProgram:        true,
		programReq:        &ForwardingGroupsInstallRequest{Groups: []ForwardingGroupWire{{Name: "g1"}}},
		programDesiredGen: 1,
		programPending:    true,
	}
	m.controlRequestHook = func(req ControlRequest, status *ProcessStatus) error {
		switch req.Type {
		case "apply_snapshot":
			applyCount++
			if status != nil {
				status.PID = os.Getpid()
				status.ConfigSnapshotProtocolVersion = ProtocolVersion
				status.LastSnapshotGeneration = req.Snapshot.Generation
				status.Capabilities.ForwardingSupported = true
			}
			return nil
		case "forwarding_groups_install", "forwarding_groups_elig":
			fgAttempts++
			if fgAttempts == 1 {
				return errors.New("transient helper busy")
			}
			return nil
		default:
			return nil
		}
	}

	// Drive the REAL deferred snapshot publish path in syncSnapshotLocked().
	m.mu.Lock()
	_ = m.syncSnapshotLocked()
	published := m.publishedSnapshot
	m.mu.Unlock()
	if applyCount != 1 || published != 1 {
		t.Fatalf("expected 1 apply_snapshot landing gen 1, got applyCount=%d published=%d", applyCount, published)
	}
	if fgAttempts != 1 {
		t.Fatalf("first snapshot completion attempts = %d, want 1 (#20912)", fgAttempts)
	}

	// Next steady tick retries once and succeeds.
	m.mu.Lock()
	_ = m.syncSnapshotLocked()
	m.mu.Unlock()
	if fgAttempts != 2 {
		t.Fatalf("after steady tick attempts = %d, want 2", fgAttempts)
	}

	// Subsequent steady tick performs zero attempts.
	m.mu.Lock()
	_ = m.syncSnapshotLocked()
	m.mu.Unlock()
	if fgAttempts != 2 {
		t.Fatalf("after settled tick attempts = %d, want 2", fgAttempts)
	}
}

// #20609: Concurrent pbaSyncSeq advancement during off-lock PBA replay must
// never leak pbaSyncImportInFlight=true, and deferToTickEnd mode reserves the
// replay plan without dropping m.mu during syncSnapshotLocked.
func TestStandbyPBAReplaySeqAdvanceNoLeakAndTickEndDeferral(t *testing.T) {
	records := []PBABlockSyncWire{{
		PoolName:     "pool-a",
		SubscriberIP: "10.0.0.1",
		ExternalIP:   "198.51.100.1",
		PortLow:      1024,
		PortHigh:     1087,
		State:        pbaWireStateActive,
	}}

	entered := make(chan struct{})
	release := make(chan struct{})
	var rpcCalls atomic.Int32
	m := &Manager{
		proc:               &exec.Cmd{Process: &os.Process{Pid: os.Getpid()}},
		procGen:            1,
		generation:         1,
		publishedSnapshot:  1,
		lastSnapshot:       &ConfigSnapshot{Version: ProtocolVersion, Generation: 1},
		pbaSyncHasSnapshot: true,
		pbaSyncPending:     true,
		lastPBASyncLeases:  records,
		lastPBASyncAt:      time.Now(),
		controlLockedTransportHook: func(req ControlRequest) (ControlResponse, error) {
			if req.Type == "pba_sync_import" {
				if rpcCalls.Add(1) == 1 {
					close(entered)
					<-release
				}
				return ControlResponse{OK: true, PBASyncImported: uint64(len(req.PBASyncImport))}, nil
			}
			return ControlResponse{OK: true}, nil
		},
	}

	// 1. deferToTickEnd reserves plan under m.mu without dropping m.mu or doing RPCs.
	m.mu.Lock()
	m.pbaReplay.deferToTickEnd = true
	if err := m.syncSnapshotLocked(); err != nil {
		m.mu.Unlock()
		t.Fatalf("syncSnapshotLocked: %v", err)
	}
	plan := m.pbaReplay.pendingPlan
	m.pbaReplay.pendingPlan = nil
	m.pbaReplay.deferToTickEnd = false
	inFlightAfterReserve := m.pbaSyncImportInFlight
	m.mu.Unlock()
	if plan == nil || !inFlightAfterReserve {
		t.Fatalf("expected reserved plan and inFlight=true, got plan=%v inFlight=%v", plan != nil, inFlightAfterReserve)
	}
	if rpcCalls.Load() != 0 {
		t.Fatalf("deferToTickEnd issued %d RPCs inside syncSnapshotLocked, want 0 (#20609)", rpcCalls.Load())
	}

	// 2. While off-lock replay executes, advance pbaSyncSeq (e.g. standby cache clear/supersession).
	done := make(chan struct{})
	go func() {
		m.executePBASyncReplayOffLock(plan)
		close(done)
	}()
	<-entered
	m.mu.Lock()
	m.pbaSyncSeq++
	m.mu.Unlock()
	close(release)
	<-done

	m.mu.Lock()
	leaked := m.pbaSyncImportInFlight || m.pbaReplay.inFlightCount != 0
	m.mu.Unlock()
	if leaked {
		t.Fatalf("pbaSyncImportInFlight leaked after concurrent pbaSyncSeq++ (#20609)")
	}
}

// #20786: ClearPersistentNATLeasesWithGeneration must serialize under
// persistentNatImportMu so it cannot overtake an in-flight off-lock chunked
// ImportPersistentNatLeaseBatch and have later chunks resurrect cleared leases.
func TestClearPersistentNATLeasesSerializesWithOffLockImportBatch(t *testing.T) {
	prevBudget := idleLeaseImportChunkBudget
	t.Cleanup(func() { idleLeaseImportChunkBudget = prevBudget })
	idleLeaseImportChunkBudget = 420 // force 2 chunks for 2 leases

	rs, es := uint32(0), uint32(0)
	leases := []IdleLeaseWire{
		{Pool: "p1", Protocol: 6, SrcIP: "10.0.0.1", SrcPort: 40001, TranslatedIP: "198.51.100.1", TranslatedPort: 1001, RoutingScope: &rs, EgressScope: &es},
		{Pool: "p1", Protocol: 6, SrcIP: "10.0.0.2", SrcPort: 40002, TranslatedIP: "198.51.100.1", TranslatedPort: 1002, RoutingScope: &rs, EgressScope: &es},
	}

	chunk1Entered := make(chan struct{})
	chunk1Release := make(chan struct{})
	var mu sync.Mutex
	var events []string
	var importCalls int

	m := &Manager{
		proc:                               &exec.Cmd{Process: &os.Process{Pid: os.Getpid()}},
		procGen:                            1,
		persistentNatLeaseGenerationPath:   t.TempDir() + "/pnat.json",
		persistentNatLeaseGenerationLoaded: true,
		persistentNatLeaseGeneration: persistentNatLeaseGenerationState{
			OriginID:                       "fedcba9876543210fedcba9876543210",
			RemoteGenerations:              map[string]uint64{},
			PendingRemote:                  map[string]bool{},
			LocalClearRemoteGenerations:    map[string]uint64{},
			LocalClearRemoteGenerationEnds: map[string]int64{},
		},
		helperStatusObserved: true,
		lastStatus:           ProcessStatus{PID: 100, ConfigSnapshotProtocolVersion: MinProtocolPersistentNatLeaseTypedPool},
		controlLockedTransportHook: func(req ControlRequest) (ControlResponse, error) {
			mu.Lock()
			events = append(events, req.Type)
			if req.Type == "import_idle_leases" {
				importCalls++
				c := importCalls
				mu.Unlock()
				if c == 1 {
					close(chunk1Entered)
					<-chunk1Release
				}
				return ControlResponse{OK: true}, nil
			}
			mu.Unlock()
			return ControlResponse{OK: true}, nil
		},
	}

	importErr := make(chan error, 1)
	go func() {
		importErr <- m.ImportPersistentNatLeaseBatch(PersistentNatLeaseBatch{
			OriginID:   "0123456789abcdef0123456789abcdef",
			Generation: 0,
			Leases:     leases,
		})
	}()

	<-chunk1Entered
	clearDone := make(chan error, 1)
	go func() {
		_, _, _, err := m.ClearPersistentNATLeasesWithGeneration("", 0)
		clearDone <- err
	}()

	// Clear must NOT overtake the in-flight multi-chunk import.
	select {
	case err := <-clearDone:
		close(chunk1Release)
		t.Fatalf("ClearPersistentNATLeasesWithGeneration overtook in-flight off-lock import (err=%v) (#20786)", err)
	case <-time.After(30 * time.Millisecond):
	}

	close(chunk1Release)
	if err := <-importErr; err != nil {
		t.Fatalf("ImportPersistentNatLeaseBatch: %v", err)
	}
	if err := <-clearDone; err != nil {
		t.Fatalf("ClearPersistentNATLeasesWithGeneration: %v", err)
	}

	mu.Lock()
	got := append([]string(nil), events...)
	mu.Unlock()
	if len(got) != 3 || got[0] != "import_idle_leases" || got[1] != "import_idle_leases" || got[2] != "clear_persistent_nat_leases" {
		t.Fatalf("event order = %v, want [import_idle_leases import_idle_leases clear_persistent_nat_leases] (#20786)", got)
	}
}
