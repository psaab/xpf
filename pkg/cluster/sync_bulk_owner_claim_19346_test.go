package cluster

import (
	"bytes"
	"encoding/binary"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/dataplane"
)

type bulkWireResult19346 struct {
	startPayload []byte
	bulkAcks     []uint64
	bulkEndOK    bool
}

// pumpBulkWire19346 drives senderSS.doBulkSync() into receiverSS over a live
// bidirectional net.Pipe, passing the real peer conn to receiverSS.handleMessage
// so any BulkAck sent by handleBulkEnd is observed verbatim on the wire.
func pumpBulkWire19346(t *testing.T, senderSS, receiverSS *SessionSync) bulkWireResult19346 {
	t.Helper()
	local, peer := net.Pipe()
	defer local.Close()
	defer peer.Close()

	senderSS.mu.Lock()
	senderSS.conn0 = local
	senderSS.mu.Unlock()
	senderSS.stats.Connected.Store(true)

	var res bulkWireResult19346
	replyDone := make(chan struct{})
	go func() {
		defer close(replyDone)
		for {
			_ = local.SetReadDeadline(time.Now().Add(5 * time.Second))
			mt, payload, err := readSyncFrame(local)
			if err != nil {
				return
			}
			if mt == syncMsgBulkAck && len(payload) >= 8 {
				res.bulkAcks = append(res.bulkAcks, binary.LittleEndian.Uint64(payload[:8]))
			}
		}
	}()

	errCh := make(chan error, 1)
	go func() { errCh <- senderSS.doBulkSync() }()

	deadline := time.Now().Add(5 * time.Second)
	for {
		if err := peer.SetReadDeadline(deadline); err != nil {
			t.Fatalf("set read deadline: %v", err)
		}
		mt, payload, err := readSyncFrame(peer)
		if err != nil {
			t.Fatalf("reading bulk frame from sender: %v", err)
		}
		if mt == syncMsgBulkStart {
			res.startPayload = append([]byte(nil), payload...)
		}
		ok := receiverSS.handleMessage(peer, mt, payload)
		if mt == syncMsgBulkEnd {
			res.bulkEndOK = ok
			break
		}
	}
	if err := <-errCh; err != nil {
		t.Fatalf("doBulkSync returned error: %v", err)
	}
	// Close peer so the reply reader unblocks cleanly after any synchronous
	// sendBulkAck written during handleBulkEnd has already drained.
	_ = peer.Close()
	<-replyDone
	return res
}

// TestBulkHandoffGapPreservesUnownedRGAndWithholdsAck19346 is the primary
// #19346 acceptance test: RG 1 is non-primary on BOTH sender and receiver
// across an authoritative bulk window (empty sender snapshot, live synced RG-1
// sessions on receiver). Both v4 and v6 rows MUST survive (0 deletions),
// BulkAck MUST be withheld, bulkEverCompleted / OnBulkSyncReceived MUST NOT
// trigger, and BulkIncomplete readiness debt MUST be latched.
func TestBulkHandoffGapPreservesUnownedRGAndWithholdsAck19346(t *testing.T) {
	liveV4 := dataplane.SessionKey{SrcIP: [4]byte{10, 1, 1, 10}, DstIP: [4]byte{198, 51, 100, 10}, Protocol: 6, SrcPort: 40001, DstPort: 443}
	liveV6 := dataplane.SessionKeyV6{SrcIP: [16]byte{0x20, 0x01, 0x0d, 0xb8, 1}, DstIP: [16]byte{0x20, 0x01, 0x0d, 0xb8, 2}, Protocol: 6, SrcPort: 40002, DstPort: 443}

	// Sender: RG 1 just demoted (hand-off gap) — owns 0 RGs, empty table-truth snapshot.
	senderSS := NewSessionSync(":0", "10.0.0.2:4785", &mockSweepDP{})
	senderSS.IsPrimaryFn = func() bool { return false }
	senderSS.IsPrimaryForRGFn = func(int) bool { return false }
	senderSS.SetZoneRGMap(map[uint16]int{1: 1})
	senderSS.BulkSnapshotSource = func() (BulkSnapshot, error) {
		return BulkSnapshot{HasOwnerRGClaim: true, OwnerRGIDs: nil}, nil
	}

	// Receiver: standby for RG 1, holding live peer-synced RG-1 sessions.
	rxDP := &mockSweepDP{
		v4sessions: map[dataplane.SessionKey]dataplane.SessionValue{
			liveV4: {State: dataplane.SessStateEstablished, IngressZone: 1, Flags: dataplane.SessFlagClusterSynced},
		},
		v6sessions: map[dataplane.SessionKeyV6]dataplane.SessionValueV6{
			liveV6: {State: dataplane.SessStateEstablished, IngressZone: 1, Flags: dataplane.SessFlagClusterSynced},
		},
	}
	receiverSS := NewSessionSync(":0", "10.0.0.3:4785", rxDP)
	receiverSS.IsPrimaryFn = func() bool { return false }
	receiverSS.IsPrimaryForRGFn = func(int) bool { return false }
	receiverSS.SetZoneRGMap(map[uint16]int{1: 1})
	receiverSS.testZoneMapSettle = 5 * time.Millisecond
	receiverSS.testBulkRerequestBackoff = 5 * time.Millisecond
	var bulkReceivedCalled atomic.Bool
	receiverSS.OnBulkSyncReceived = func() { bulkReceivedCalled.Store(true) }

	res := pumpBulkWire19346(t, senderSS, receiverSS)

	// Verify BulkStart carried an explicit empty sender claim tail.
	claimed, hasClaim, err := parseBulkStartOwnerClaim(res.startPayload)
	if err != nil || !hasClaim || len(claimed) != 0 {
		t.Fatalf("#19346: BulkStart claim = (claimed=%v, hasClaim=%v, err=%v), want empty explicit claim", claimed, hasClaim, err)
	}
	if _, ok := rxDP.v4sessions[liveV4]; !ok {
		t.Fatal("#19346: live synced RG-1 v4 session was deleted during a hand-off gap")
	}
	if _, ok := rxDP.v6sessions[liveV6]; !ok {
		t.Fatal("#19346: live synced RG-1 v6 session was deleted during a hand-off gap")
	}
	if res.bulkEndOK {
		t.Fatal("#19346: BulkEnd must not succeed when non-local RG 1 was unclaimed by sender")
	}
	if len(res.bulkAcks) != 0 {
		t.Fatalf("#19346: BulkAck must be withheld during hand-off gap, got acks %v", res.bulkAcks)
	}
	if receiverSS.BulkEverCompleted() {
		t.Fatal("#19346: bulkEverCompleted must not latch on a hand-off-gap bulk")
	}
	if got := receiverSS.stats.BulkSyncEndTime.Load(); got != 0 {
		t.Fatalf("#19346: BulkSyncEndTime = %d, want 0", got)
	}
	if readiness := receiverSS.TransferReadiness(); !readiness.BulkIncomplete || !readiness.BulkReceiveInProgress || readiness.ReadyForManualFailover() {
		t.Fatalf("#19346: TransferReadiness = %+v, want BulkIncomplete=true Ready=false", readiness)
	}
	time.Sleep(30 * time.Millisecond)
	if bulkReceivedCalled.Load() {
		t.Fatal("#19346: OnBulkSyncReceived must NOT fire when BulkAck is withheld")
	}
	receiverSS.wg.Wait()
}

// TestBulkActiveActiveSplitPrunesClaimedRGPreservesUnclaimedRG19346 verifies
// an active/active split where sender claims RG 1 (receiver non-primary) while
// RG 2 is unclaimed by BOTH nodes (hand-off gap): stale RG-1 sessions ARE
// pruned, live RG-1 sessions survive, live synced RG-2 sessions SURVIVE, and
// BulkAck is withheld.
func TestBulkActiveActiveSplitPrunesClaimedRGPreservesUnclaimedRG19346(t *testing.T) {
	liveRG1V4 := dataplane.SessionKey{SrcIP: [4]byte{10, 1, 0, 1}, DstIP: [4]byte{198, 51, 100, 1}, Protocol: 6, SrcPort: 41001, DstPort: 443}
	staleRG1V4 := dataplane.SessionKey{SrcIP: [4]byte{10, 1, 0, 2}, DstIP: [4]byte{198, 51, 100, 2}, Protocol: 6, SrcPort: 41002, DstPort: 443}
	liveRG2V4 := dataplane.SessionKey{SrcIP: [4]byte{10, 2, 0, 1}, DstIP: [4]byte{198, 51, 100, 3}, Protocol: 6, SrcPort: 41003, DstPort: 443}
	staleRG1V6 := dataplane.SessionKeyV6{SrcIP: [16]byte{0x20, 0x01, 0x0d, 0xb8, 1, 1}, DstIP: [16]byte{0x20, 0x01, 0x0d, 0xb8, 1, 2}, Protocol: 6, SrcPort: 42001, DstPort: 443}
	liveRG2V6 := dataplane.SessionKeyV6{SrcIP: [16]byte{0x20, 0x01, 0x0d, 0xb8, 2, 1}, DstIP: [16]byte{0x20, 0x01, 0x0d, 0xb8, 2, 2}, Protocol: 6, SrcPort: 42002, DstPort: 443}

	senderSS := NewSessionSync(":0", "10.0.0.2:4785", &mockSweepDP{})
	senderSS.IsPrimaryFn = func() bool { return false }
	senderSS.IsPrimaryForRGFn = func(rg int) bool { return rg == 1 }
	senderSS.SetZoneRGMap(map[uint16]int{1: 1, 2: 2})
	senderSS.BulkSnapshotSource = func() (BulkSnapshot, error) {
		return BulkSnapshot{
			V4: []dataplane.SessionEntryV4{
				{Key: liveRG1V4, Value: establishedIn(1)},
			},
			HasOwnerRGClaim: true,
			OwnerRGIDs:      []int{1},
		}, nil
	}

	rxDP := &mockSweepDP{
		v4sessions: map[dataplane.SessionKey]dataplane.SessionValue{
			liveRG1V4:  {State: dataplane.SessStateEstablished, IngressZone: 1, Flags: dataplane.SessFlagClusterSynced},
			staleRG1V4: {State: dataplane.SessStateEstablished, IngressZone: 1, Flags: dataplane.SessFlagClusterSynced},
			liveRG2V4:  {State: dataplane.SessStateEstablished, IngressZone: 2, Flags: dataplane.SessFlagClusterSynced},
		},
		v6sessions: map[dataplane.SessionKeyV6]dataplane.SessionValueV6{
			staleRG1V6: {State: dataplane.SessStateEstablished, IngressZone: 1, Flags: dataplane.SessFlagClusterSynced},
			liveRG2V6:  {State: dataplane.SessStateEstablished, IngressZone: 2, Flags: dataplane.SessFlagClusterSynced},
		},
	}
	receiverSS := NewSessionSync(":0", "10.0.0.3:4785", rxDP)
	receiverSS.IsPrimaryFn = func() bool { return false }
	receiverSS.IsPrimaryForRGFn = func(int) bool { return false }
	receiverSS.SetZoneRGMap(map[uint16]int{1: 1, 2: 2})
	receiverSS.testZoneMapSettle = 5 * time.Millisecond
	receiverSS.testBulkRerequestBackoff = 5 * time.Millisecond

	res := pumpBulkWire19346(t, senderSS, receiverSS)

	if _, ok := rxDP.v4sessions[liveRG1V4]; !ok {
		t.Fatal("live RG-1 v4 session present in snapshot must survive")
	}
	if _, ok := rxDP.v4sessions[staleRG1V4]; ok {
		t.Fatal("stale RG-1 v4 session (RG 1 claimed by sender) must still be pruned")
	}
	if _, ok := rxDP.v6sessions[staleRG1V6]; ok {
		t.Fatal("stale RG-1 v6 session (RG 1 claimed by sender) must still be pruned")
	}
	if _, ok := rxDP.v4sessions[liveRG2V4]; !ok {
		t.Fatal("#19346: live synced RG-2 v4 session (RG 2 unclaimed by both) must survive")
	}
	if _, ok := rxDP.v6sessions[liveRG2V6]; !ok {
		t.Fatal("#19346: live synced RG-2 v6 session (RG 2 unclaimed by both) must survive")
	}
	if len(res.bulkAcks) != 0 || receiverSS.BulkEverCompleted() {
		t.Fatalf("#19346: BulkAck must be withheld when RG 2 is unclaimed (acks=%v completed=%v)", res.bulkAcks, receiverSS.BulkEverCompleted())
	}
	receiverSS.wg.Wait()
}

// TestBulkSharedMultiRGZoneProtectsUnclaimedRG19346 verifies that in a shared
// multi-RG zone (zone 42 -> {RG 1, RG 2}, #11012/#14357) where the receiver
// owns RG 1 and NEITHER node claims RG 2, both fold-resolved RG-2 rows and
// unattributable peer-synced rows in zone 42 survive and BulkAck is withheld.
func TestBulkSharedMultiRGZoneProtectsUnclaimedRG19346(t *testing.T) {
	const zone uint16 = 42
	const foldRG1 uint32 = 0x1101
	const foldRG2 uint32 = 0x2202

	ownRG1 := dataplane.SessionKey{SrcIP: [4]byte{10, 1, 0, 1}, DstIP: [4]byte{192, 0, 2, 1}, Protocol: 6, SrcPort: 5001, DstPort: 443}
	foldedRG2 := dataplane.SessionKey{SrcIP: [4]byte{10, 2, 0, 1}, DstIP: [4]byte{192, 0, 2, 2}, Protocol: 6, SrcPort: 5002, DstPort: 443}
	unattribSynced := dataplane.SessionKey{SrcIP: [4]byte{10, 2, 0, 2}, DstIP: [4]byte{192, 0, 2, 3}, Protocol: 6, SrcPort: 5003, DstPort: 443}

	senderSS := NewSessionSync(":0", "10.0.0.2:4785", &mockSweepDP{})
	senderSS.IsPrimaryFn = func() bool { return false }
	senderSS.IsPrimaryForRGFn = func(int) bool { return false }
	senderSS.SetZoneOwnership(ZoneRGMap{zone: {1, 2}}, map[uint32]int{foldRG1: 1, foldRG2: 2}, nil)
	senderSS.BulkSnapshotSource = func() (BulkSnapshot, error) {
		return BulkSnapshot{HasOwnerRGClaim: true, OwnerRGIDs: nil}, nil
	}

	rxDP := &mockSweepDP{
		v4sessions: map[dataplane.SessionKey]dataplane.SessionValue{
			ownRG1:         {IngressZone: zone, IngressIfaceFold: foldRG1},
			foldedRG2:      {IngressZone: zone, IngressIfaceFold: foldRG2, Flags: dataplane.SessFlagClusterSynced},
			unattribSynced: {IngressZone: zone, Flags: dataplane.SessFlagClusterSynced},
		},
	}
	receiverSS := NewSessionSync(":0", "10.0.0.3:4785", rxDP)
	receiverSS.IsPrimaryFn = func() bool { return false }
	receiverSS.IsPrimaryForRGFn = func(rg int) bool { return rg == 1 }
	receiverSS.SetZoneOwnership(ZoneRGMap{zone: {1, 2}}, map[uint32]int{foldRG1: 1, foldRG2: 2}, nil)
	receiverSS.testZoneMapSettle = 5 * time.Millisecond
	receiverSS.testBulkRerequestBackoff = 5 * time.Millisecond

	res := pumpBulkWire19346(t, senderSS, receiverSS)

	for name, key := range map[string]dataplane.SessionKey{
		"own RG-1":                     ownRG1,
		"fold-resolved unclaimed RG-2": foldedRG2,
		"unattributable peer-synced":   unattribSynced,
	} {
		if _, ok := rxDP.v4sessions[key]; !ok {
			t.Fatalf("#19346: %s row in shared multi-RG zone was deleted while RG 2 was unclaimed", name)
		}
	}
	if len(res.bulkAcks) != 0 || receiverSS.BulkEverCompleted() {
		t.Fatalf("#19346: BulkAck must be withheld for unclaimed RG 2 in shared zone (acks=%v)", res.bulkAcks)
	}
	receiverSS.wg.Wait()
}

// TestBulkStandbyToPrimaryEmptyClaimAcks6031Control19346 is positive control 1
// (#6031 compatibility): standby sender owns 0 RGs (hasSenderClaim=true,
// claimed=[]), while the active primary receiver owns ALL configured RGs
// (RG 0 and RG 1). Zero non-local-primary RGs remain unclaimed, so the
// receiver's own sessions survive AND BulkAck IS sent.
func TestBulkStandbyToPrimaryEmptyClaimAcks6031Control19346(t *testing.T) {
	ownRG1 := dataplane.SessionKey{SrcIP: [4]byte{10, 1, 1, 1}, DstIP: [4]byte{198, 51, 100, 1}, Protocol: 6, SrcPort: 43001, DstPort: 443}

	// Standby sender owns 0 RGs.
	senderSS := NewSessionSync(":0", "10.0.0.2:4785", &mockSweepDP{})
	senderSS.IsPrimaryFn = func() bool { return false }
	senderSS.IsPrimaryForRGFn = func(int) bool { return false }
	senderSS.SetZoneRGMap(map[uint16]int{1: 1})
	senderSS.BulkSnapshotSource = func() (BulkSnapshot, error) {
		return BulkSnapshot{HasOwnerRGClaim: true, OwnerRGIDs: nil}, nil
	}

	// Active primary receiver owns RG 0 and RG 1 (all configured RGs).
	rxDP := &mockSweepDP{
		v4sessions: map[dataplane.SessionKey]dataplane.SessionValue{
			ownRG1: establishedIn(1),
		},
	}
	receiverSS := NewSessionSync(":0", "10.0.0.3:4785", rxDP)
	receiverSS.IsPrimaryFn = func() bool { return true }
	receiverSS.IsPrimaryForRGFn = func(rg int) bool { return rg == 0 || rg == 1 }
	receiverSS.RGMastershipSnapshotFn = func(rg int) (bool, uint64) {
		if rg == 0 || rg == 1 {
			return true, 1
		}
		return false, 0
	}
	receiverSS.WithRGMastershipSnapshotFn = func(_ map[int]uint64, apply func() error) (bool, error) {
		return true, apply()
	}
	receiverSS.SetZoneRGMap(map[uint16]int{1: 1})

	received := make(chan struct{}, 1)
	receiverSS.OnBulkSyncReceived = func() { received <- struct{}{} }

	res := pumpBulkWire19346(t, senderSS, receiverSS)

	if _, ok := rxDP.v4sessions[ownRG1]; !ok {
		t.Fatal("primary receiver's own RG-1 session must survive empty standby bulk")
	}
	if !res.bulkEndOK || len(res.bulkAcks) != 1 {
		t.Fatalf("#6031 regression: standby-to-primary empty bulk must ACK when receiver owns all RGs (bulkEndOK=%v acks=%v)", res.bulkEndOK, res.bulkAcks)
	}
	if !receiverSS.BulkEverCompleted() {
		t.Fatal("#6031 regression: bulkEverCompleted must latch on standby-to-primary empty bulk")
	}
	select {
	case <-received:
	case <-time.After(2 * time.Second):
		t.Fatal("#6031 regression: OnBulkSyncReceived did not fire")
	}
}

// TestBulkPrimaryToStandbyClaimedRGPrunesAndAcksControl19346 is positive
// control 2: primary sender owns RG 1 (claimed=[1]), standby receiver is
// non-primary for RG 1 (RG 0 unconfigured with gen=0). Stale RG-1 session IS
// pruned, live RG-1 session survives, and BulkAck IS sent.
func TestBulkPrimaryToStandbyClaimedRGPrunesAndAcksControl19346(t *testing.T) {
	liveRG1 := dataplane.SessionKey{SrcIP: [4]byte{10, 1, 1, 10}, DstIP: [4]byte{198, 51, 100, 10}, Protocol: 6, SrcPort: 44001, DstPort: 443}
	staleRG1 := dataplane.SessionKey{SrcIP: [4]byte{10, 1, 1, 11}, DstIP: [4]byte{198, 51, 100, 11}, Protocol: 6, SrcPort: 44002, DstPort: 443}

	senderSS := NewSessionSync(":0", "10.0.0.2:4785", &mockSweepDP{})
	senderSS.IsPrimaryFn = func() bool { return false }
	senderSS.IsPrimaryForRGFn = func(rg int) bool { return rg == 1 }
	senderSS.SetZoneRGMap(map[uint16]int{1: 1})
	senderSS.BulkSnapshotSource = func() (BulkSnapshot, error) {
		return BulkSnapshot{
			V4:              []dataplane.SessionEntryV4{{Key: liveRG1, Value: establishedIn(1)}},
			HasOwnerRGClaim: true,
			OwnerRGIDs:      []int{1},
		}, nil
	}

	rxDP := &mockSweepDP{
		v4sessions: map[dataplane.SessionKey]dataplane.SessionValue{
			liveRG1:  {State: dataplane.SessStateEstablished, IngressZone: 1, Flags: dataplane.SessFlagClusterSynced},
			staleRG1: {State: dataplane.SessStateEstablished, IngressZone: 1, Flags: dataplane.SessFlagClusterSynced},
		},
	}
	receiverSS := NewSessionSync(":0", "10.0.0.3:4785", rxDP)
	// RG 1 configured (gen=1, non-primary); RG 0 unconfigured (gen=0) to verify
	// unconfigured RG 0 does not cause a false withhold.
	receiverSS.RGMastershipSnapshotFn = func(rg int) (bool, uint64) {
		if rg == 1 {
			return false, 1
		}
		return false, 0
	}
	receiverSS.WithRGMastershipSnapshotFn = func(_ map[int]uint64, apply func() error) (bool, error) {
		return true, apply()
	}
	receiverSS.SetZoneRGMap(map[uint16]int{1: 1})

	res := pumpBulkWire19346(t, senderSS, receiverSS)

	if _, ok := rxDP.v4sessions[liveRG1]; !ok {
		t.Fatal("live RG-1 session present in bulk must survive")
	}
	if _, ok := rxDP.v4sessions[staleRG1]; ok {
		t.Fatal("stale RG-1 session absent from bulk must be pruned when sender claimed RG 1")
	}
	if !res.bulkEndOK || len(res.bulkAcks) != 1 || !receiverSS.BulkEverCompleted() {
		t.Fatalf("normal primary-to-standby bulk must ACK and complete (ok=%v acks=%v completed=%v)",
			res.bulkEndOK, res.bulkAcks, receiverSS.BulkEverCompleted())
	}
}

// TestBulkSettledReplacementAfterHandoffGapCompletes19346 verifies recovery:
// after a hand-off-gap bulk is withheld (BulkIncomplete=true, row preserved),
// a subsequent bulk sent once ownership settles reconciles, sends BulkAck, and
// clears BulkIncomplete.
func TestBulkSettledReplacementAfterHandoffGapCompletes19346(t *testing.T) {
	liveRG1 := dataplane.SessionKey{SrcIP: [4]byte{10, 1, 1, 20}, DstIP: [4]byte{198, 51, 100, 20}, Protocol: 6, SrcPort: 45001, DstPort: 443}
	staleRG1 := dataplane.SessionKey{SrcIP: [4]byte{10, 1, 1, 21}, DstIP: [4]byte{198, 51, 100, 21}, Protocol: 6, SrcPort: 45002, DstPort: 443}

	senderPrimary := false
	senderSS := NewSessionSync(":0", "10.0.0.2:4785", &mockSweepDP{})
	senderSS.IsPrimaryFn = func() bool { return false }
	senderSS.IsPrimaryForRGFn = func(rg int) bool { return rg == 1 && senderPrimary }
	senderSS.SetZoneRGMap(map[uint16]int{1: 1})
	senderSS.BulkSnapshotSource = func() (BulkSnapshot, error) {
		if !senderPrimary {
			return BulkSnapshot{HasOwnerRGClaim: true, OwnerRGIDs: nil}, nil
		}
		return BulkSnapshot{
			V4:              []dataplane.SessionEntryV4{{Key: liveRG1, Value: establishedIn(1)}},
			HasOwnerRGClaim: true,
			OwnerRGIDs:      []int{1},
		}, nil
	}

	rxDP := &mockSweepDP{
		v4sessions: map[dataplane.SessionKey]dataplane.SessionValue{
			liveRG1:  {State: dataplane.SessStateEstablished, IngressZone: 1, Flags: dataplane.SessFlagClusterSynced},
			staleRG1: {State: dataplane.SessStateEstablished, IngressZone: 1, Flags: dataplane.SessFlagClusterSynced},
		},
	}
	receiverSS := NewSessionSync(":0", "10.0.0.3:4785", rxDP)
	receiverSS.IsPrimaryFn = func() bool { return false }
	receiverSS.IsPrimaryForRGFn = func(int) bool { return false }
	receiverSS.SetZoneRGMap(map[uint16]int{1: 1})
	receiverSS.testZoneMapSettle = 5 * time.Millisecond
	receiverSS.testBulkRerequestBackoff = 5 * time.Millisecond

	// Bulk #1 during hand-off gap: both rows survive, BulkAck withheld, BulkIncomplete=true.
	res1 := pumpBulkWire19346(t, senderSS, receiverSS)
	if len(res1.bulkAcks) != 0 || !receiverSS.TransferReadiness().BulkIncomplete {
		t.Fatalf("bulk #1 must withhold ACK and latch BulkIncomplete (acks=%v readiness=%+v)", res1.bulkAcks, receiverSS.TransferReadiness())
	}
	if _, ok := rxDP.v4sessions[liveRG1]; !ok {
		t.Fatal("live RG-1 row must survive bulk #1")
	}
	if _, ok := rxDP.v4sessions[staleRG1]; !ok {
		t.Fatal("unclaimed RG-1 row must not be pruned during bulk #1")
	}

	// Ownership settles: sender is now primary for RG 1.
	senderPrimary = true
	res2 := pumpBulkWire19346(t, senderSS, receiverSS)
	if !res2.bulkEndOK || len(res2.bulkAcks) != 1 {
		t.Fatalf("settled bulk #2 must ACK (ok=%v acks=%v)", res2.bulkEndOK, res2.bulkAcks)
	}
	if readiness := receiverSS.TransferReadiness(); readiness.BulkIncomplete || readiness.BulkReceiveInProgress {
		t.Fatalf("settled bulk #2 must clear BulkIncomplete (readiness=%+v)", readiness)
	}
	if _, ok := rxDP.v4sessions[liveRG1]; !ok {
		t.Fatal("live RG-1 row must survive bulk #2")
	}
	if _, ok := rxDP.v4sessions[staleRG1]; ok {
		t.Fatal("stale RG-1 row must be pruned once sender claims RG 1")
	}
	receiverSS.wg.Wait()
}

// TestBulkStoreWalkAbortsBeforeBulkEndOnMidWalkOwnershipLoss19346 verifies
// that a store-mirror BulkSync that loses primaryship of a claimed RG mid-walk
// aborts before writing BulkEnd so the receiver never reconciles against an
// incomplete walk.
func TestBulkStoreWalkAbortsBeforeBulkEndOnMidWalkOwnershipLoss19346(t *testing.T) {
	liveRG1 := dataplane.SessionKey{SrcIP: [4]byte{10, 1, 1, 30}, DstIP: [4]byte{198, 51, 100, 30}, Protocol: 6, SrcPort: 46001, DstPort: 443}
	senderDP := &mockSweepDP{
		v4sessions: map[dataplane.SessionKey]dataplane.SessionValue{
			liveRG1: establishedIn(1),
		},
	}
	var primary atomic.Bool
	var gen atomic.Uint64
	primary.Store(true)
	gen.Store(1)

	senderSS := NewSessionSync(":0", "10.0.0.2:4785", senderDP)
	senderSS.RGMastershipSnapshotFn = func(rg int) (bool, uint64) {
		if rg == 1 {
			return primary.Load(), gen.Load()
		}
		return false, 0
	}
	senderSS.IsPrimaryForRGFn = func(rg int) bool { return rg == 1 && primary.Load() }
	senderSS.SetZoneRGMap(map[uint16]int{1: 1})
	senderSS.testBeforeBulkRows = func() {
		// Simulate RG 1 demotion right after BulkStart was written.
		primary.Store(false)
		gen.Add(1)
	}

	local, peer := net.Pipe()
	defer local.Close()
	defer peer.Close()
	senderSS.mu.Lock()
	senderSS.conn0 = local
	senderSS.mu.Unlock()
	senderSS.stats.Connected.Store(true)

	framesCh := make(chan []uint8, 1)
	go func() {
		var types []uint8
		for {
			_ = peer.SetReadDeadline(time.Now().Add(2 * time.Second))
			mt, _, err := readSyncFrame(peer)
			if err != nil {
				break
			}
			types = append(types, mt)
		}
		framesCh <- types
	}()

	err := senderSS.BulkSync()
	_ = local.Close()
	types := <-framesCh

	if err == nil {
		t.Fatal("#19346: store-walk BulkSync must abort with an error when claimed RG loses ownership mid-walk")
	}
	for _, mt := range types {
		if mt == syncMsgBulkEnd {
			t.Fatalf("#19346: BulkEnd must NOT be written after mid-walk ownership loss (frames=%v)", types)
		}
	}
}

// TestBulkStartOwnerClaimWireCompatAndMalformedFailClosed19346 tests wire
// round-trip, rolling-upgrade backward compatibility (legacy 8B and 24B
// BulkStart payloads), growable trailing bytes, and fail-closed rejection of
// malformed/truncated claim tails.
func TestBulkStartOwnerClaimWireCompatAndMalformedFailClosed19346(t *testing.T) {
	var epochBuf [8]byte
	binary.LittleEndian.PutUint64(epochBuf[:], 42)
	inc := bootIncarnation{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}

	// 1. Legacy 8B and 24B payloads decode with hasClaim=false, err=nil.
	for _, tc := range []struct {
		name    string
		payload []byte
	}{
		{"legacy 8B", epochBuf[:]},
		{"legacy 24B", appendBootIncarnation(append([]byte(nil), epochBuf[:]...), inc)},
	} {
		claimed, hasClaim, err := parseBulkStartOwnerClaim(tc.payload)
		if err != nil || hasClaim || claimed != nil {
			t.Fatalf("%s: got (claimed=%v, hasClaim=%v, err=%v), want (nil, false, nil)", tc.name, claimed, hasClaim, err)
		}
	}

	// 2. Round-trip empty claim, unsorted/duplicate RG IDs, and unreadable local boot ID.
	emptyWire, err := appendBulkStartOwnerClaim(epochBuf[:], inc, nil, true)
	if err != nil {
		t.Fatalf("encode empty claim: %v", err)
	}
	if got := parseBootIncarnation(emptyWire); got != inc {
		t.Fatalf("boot incarnation disturbed by empty claim tail: got %s want %s", got, inc)
	}
	claimed, hasClaim, err := parseBulkStartOwnerClaim(emptyWire)
	if err != nil || !hasClaim || len(claimed) != 0 {
		t.Fatalf("parse empty claim = (%v, %v, %v), want (empty, true, nil)", claimed, hasClaim, err)
	}

	multiWire, err := appendBulkStartOwnerClaim(epochBuf[:], bootIncarnation{}, []int{5, 1, 5, 0, 15}, true)
	if err != nil {
		t.Fatalf("encode multi claim: %v", err)
	}
	if parseBootIncarnation(multiWire).known() {
		t.Fatal("zero local boot ID with claim tail must still parse as unknown boot incarnation")
	}
	claimed, hasClaim, err = parseBulkStartOwnerClaim(multiWire)
	if err != nil || !hasClaim || len(claimed) != 4 {
		t.Fatalf("parse multi claim = (%v, %v, %v), want 4 unique RGs", claimed, hasClaim, err)
	}
	for _, rg := range []int{0, 1, 5, 15} {
		if _, ok := claimed[rg]; !ok {
			t.Fatalf("missing RG %d in parsed claim %v", rg, claimed)
		}
	}
	// Verify extra future trailing bytes past the claim block are tolerated (growable).
	extended := append(append([]byte(nil), multiWire...), 0xDE, 0xAD, 0xBE, 0xEF)
	if c2, ok2, err2 := parseBulkStartOwnerClaim(extended); err2 != nil || !ok2 || len(c2) != 4 {
		t.Fatalf("growable trailing bytes rejected: (%v, %v, %v)", c2, ok2, err2)
	}

	// 3. Encoder rejects negative RG ID and count over cap.
	if _, err := appendBulkStartOwnerClaim(epochBuf[:], inc, []int{-1}, true); err == nil {
		t.Fatal("negative RG ID must fail closed on encode")
	}
	overCap := make([]int, maxBulkStartClaimRGs+1)
	for i := range overCap {
		overCap[i] = i
	}
	if _, err := appendBulkStartOwnerClaim(epochBuf[:], inc, overCap, true); err == nil {
		t.Fatal("RG count over maxBulkStartClaimRGs must fail closed on encode")
	}

	// 4. Malformed/truncated tails fail closed in both parser and handleBulkStart.
	base24 := appendBootIncarnation(append([]byte(nil), epochBuf[:]...), inc)
	badMagic := append(append([]byte(nil), base24...), 'B', 'A', 'D', '!', 1, 0, 0, 0)
	badVersion := append(append([]byte(nil), base24...), 'R', 'G', 'O', 'W', 2, 0, 0, 0)
	badFlags := append(append([]byte(nil), base24...), 'R', 'G', 'O', 'W', 1, 1, 0, 0)
	truncHeader := append(append([]byte(nil), base24...), 'R', 'G', 'O', 'W')
	truncEntry := append(append([]byte(nil), base24...), 'R', 'G', 'O', 'W', 1, 0, 1, 0, 0x01, 0x00)
	overCapCount := append(append([]byte(nil), base24...), 'R', 'G', 'O', 'W', 1, 0, 0x01, 0x01) // 257 > 256

	for _, tc := range []struct {
		name    string
		payload []byte
	}{
		{"bad magic", badMagic},
		{"bad version", badVersion},
		{"bad flags", badFlags},
		{"truncated header", truncHeader},
		{"truncated entry", truncEntry},
		{"count over cap", overCapCount},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, err := parseBulkStartOwnerClaim(tc.payload); err == nil {
				t.Fatalf("%s: expected parse error", tc.name)
			}
			rx := NewSessionSync(":0", "10.0.0.3:4785", &mockSweepDP{})
			rx.SetZoneRGMap(map[uint16]int{1: 1})
			if rx.handleMessage(nil, syncMsgBulkStart, tc.payload) {
				t.Fatalf("%s: handleBulkStart must reject malformed claim tail", tc.name)
			}
			rx.bulkMu.Lock()
			inProgress := rx.bulkInProgress
			rx.bulkMu.Unlock()
			if inProgress {
				t.Fatalf("%s: malformed BulkStart must not open a receive window", tc.name)
			}
		})
	}

	// 5. Legacy 24-byte BulkStart still reconciles normally on a newer receiver
	// (rolling upgrade: old sender -> new receiver).
	staleRG1 := dataplane.SessionKey{SrcIP: [4]byte{10, 1, 1, 99}, DstIP: [4]byte{198, 51, 100, 99}, Protocol: 6, SrcPort: 49001, DstPort: 443}
	rxDP := &mockSweepDP{
		v4sessions: map[dataplane.SessionKey]dataplane.SessionValue{
			staleRG1: {State: dataplane.SessStateEstablished, IngressZone: 1, Flags: dataplane.SessFlagClusterSynced},
		},
	}
	rx := NewSessionSync(":0", "10.0.0.3:4785", rxDP)
	rx.IsPrimaryFn = func() bool { return false }
	rx.IsPrimaryForRGFn = func(int) bool { return false }
	rx.SetZoneRGMap(map[uint16]int{1: 1})
	if !rx.handleMessage(nil, syncMsgBulkStart, base24) {
		t.Fatal("legacy 24-byte BulkStart must be accepted")
	}
	if !rx.handleMessage(nil, syncMsgBulkEnd, base24) {
		t.Fatal("legacy 24-byte BulkEnd must complete")
	}
	if _, ok := rxDP.v4sessions[staleRG1]; ok {
		t.Fatal("legacy 24-byte BulkStart without claim tail must preserve legacy reconcile behavior")
	}
	if !bytes.Equal(base24[:8], epochBuf[:]) {
		t.Fatal("sanity: base24 epoch mutated")
	}
}
