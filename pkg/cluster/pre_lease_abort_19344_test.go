package cluster

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
)

func primaryOwnerFixture19344(t *testing.T, rgIDs ...int) *Manager {
	t.Helper()
	owner := NewManager(1, 1)
	t.Cleanup(owner.Stop)
	rgs := make([]*config.RedundancyGroup, 0, len(rgIDs))
	for _, id := range rgIDs {
		rgs = append(rgs, makeRG(id, false, map[int]int{0: 100, 1: 200}))
	}
	owner.UpdateConfig(makeConfig(rgs...))
	for range rgIDs {
		recvEvent19161(t, owner.Events(), "initial primary event")
	}
	owner.mu.Lock()
	for _, id := range rgIDs {
		owner.setLocalRGStateLocked(owner.groups[id], StatePrimary)
		owner.groups[id].Ready = true
		owner.groups[id].ReadySince = time.Now().Add(-time.Hour)
	}
	owner.mu.Unlock()
	return owner
}

func waitClosed19344(t *testing.T, ch <-chan struct{}, desc string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for %s", desc)
	}
}

func waitErr19344(t *testing.T, ch <-chan error, desc string) error {
	t.Helper()
	select {
	case err := <-ch:
		return err
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for %s", desc)
		return nil
	}
}

func makeHookRelease19344(t *testing.T) (chan struct{}, func()) {
	t.Helper()
	ch := make(chan struct{})
	var once sync.Once
	release := func() { once.Do(func() { close(ch) }) }
	t.Cleanup(release)
	return ch, release
}

func readSyncFrame19344(t *testing.T, conn net.Conn) (uint8, []byte) {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	var hdr [syncHeaderSize]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		t.Fatalf("read sync frame header: %v", err)
	}
	msgType := hdr[4]
	payloadLen := binary.LittleEndian.Uint32(hdr[8:12])
	payload := make([]byte, payloadLen)
	if _, err := io.ReadFull(conn, payload); err != nil {
		t.Fatalf("read sync frame payload: %v", err)
	}
	return msgType, payload
}

// TestPreLeaseAbortDuringPreHookSingleAndWire19344 reproduces #19344 end-to-end
// over SessionSync: owner's pre-hook blocks past the requester's ack timeout,
// AbortRemoteTransferOut arrives before any lease is armed, and the pre-hook
// then completes. Owner must stay Primary, arm NO lease, emit NO demotion
// event, and send failoverAckFailed (NEVER failoverAckApplied).
func TestPreLeaseAbortDuringPreHookSingleAndWire19344(t *testing.T) {
	owner := primaryOwnerFixture19344(t, 0)
	ss := NewSessionSync(":0", "10.0.0.2:4785", nil)
	t.Cleanup(ss.Stop)
	local, peer := net.Pipe()
	defer local.Close()
	defer peer.Close()
	ss.mu.Lock()
	ss.conn0 = local
	ss.stats.Connected.Store(true)
	ss.mu.Unlock()

	ss.OnRemoteFailover = func(rgID int, reqID uint64) error {
		_, err := owner.ManualFailoverForRemoteTransfer(rgID, reqID)
		return err
	}
	ss.OnRemoteFailoverAbort = owner.AbortRemoteTransferOut
	ss.TransferOutStillHeld = owner.RemoteTransferOutStillHeld
	ss.OnRemoteFailoverAcked = owner.MarkRemoteTransferOutAcked

	hookStarted := make(chan struct{})
	hookRelease, releaseHook := makeHookRelease19344(t)
	owner.SetPreManualFailoverHook(func(int) error {
		close(hookStarted)
		<-hookRelease
		return nil
	})

	const reqID = uint64(42)
	ss.handleMessage(local, syncMsgFailover, encodeFailoverSingleReqPayload(0, reqID))
	waitClosed19344(t, hookStarted, "owner pre-hook start")

	// Abort arrives while owner is blocked in pre-hook (no lease armed yet).
	if err := owner.AbortRemoteTransferOut(0, reqID); err != nil {
		t.Fatalf("AbortRemoteTransferOut: %v", err)
	}
	releaseHook()

	msgType, payload := readSyncFrame19344(t, peer)
	if msgType != syncMsgFailoverAck {
		t.Fatalf("wire msgType = %d, want %d (syncMsgFailoverAck)", msgType, syncMsgFailoverAck)
	}
	if len(payload) < 10 {
		t.Fatalf("short ack payload: %d", len(payload))
	}
	gotRG := int(payload[0])
	gotStatus := payload[1]
	gotReqID := binary.LittleEndian.Uint64(payload[2:10])
	if gotRG != 0 || gotReqID != reqID {
		t.Fatalf("ack rg=%d reqID=%d, want 0/%d", gotRG, gotReqID, reqID)
	}
	if gotStatus == failoverAckApplied {
		t.Fatal("owner sent failoverAckApplied after pre-lease abort (#19344)")
	}
	if gotStatus != failoverAckFailed {
		t.Fatalf("ack status = %d, want %d (failoverAckFailed)", gotStatus, failoverAckFailed)
	}

	owner.mu.RLock()
	rg := owner.groups[0]
	state, manual := rg.State, rg.ManualFailover
	_, leased := owner.remoteTransferOutLeaseReqID[0]
	_, inFlight := owner.inFlightRemoteTransferOut[0]
	owner.mu.RUnlock()
	if state != StatePrimary || manual {
		t.Fatalf("owner RG0 state=%s manual=%v, want primary/false (#19344)", state, manual)
	}
	if leased {
		t.Fatal("owner armed remote transfer-out lease after pre-lease abort (#19344)")
	}
	if inFlight {
		t.Fatal("inFlightRemoteTransferOut entry leaked after aborted pre-hook")
	}
	select {
	case ev := <-owner.Events():
		t.Fatalf("unexpected cluster event emitted after pre-lease abort: %+v", ev)
	default:
	}
}

// TestPreLeaseAbortReorderedBeforeRequestSingleAndBatch19344 verifies that an
// abort goroutine beating the request goroutine to Manager.mu fast-rejects
// without running the pre-hook, demoting, or arming any lease.
func TestPreLeaseAbortReorderedBeforeRequestSingleAndBatch19344(t *testing.T) {
	t.Run("single", func(t *testing.T) {
		owner := primaryOwnerFixture19344(t, 0)
		var hookCalls atomic.Int32
		owner.SetPreManualFailoverHook(func(int) error {
			hookCalls.Add(1)
			return nil
		})

		const reqID = uint64(77)
		if err := owner.AbortRemoteTransferOut(0, reqID); err != nil {
			t.Fatalf("AbortRemoteTransferOut: %v", err)
		}
		_, err := owner.ManualFailoverForRemoteTransfer(0, reqID)
		if !errors.Is(err, ErrRemoteTransferOutAborted) {
			t.Fatalf("ManualFailoverForRemoteTransfer err=%v, want ErrRemoteTransferOutAborted", err)
		}
		if hookCalls.Load() != 0 {
			t.Fatalf("pre-hook called %d time(s), want 0 on fast-reject", hookCalls.Load())
		}
		owner.mu.RLock()
		state, manual := owner.groups[0].State, owner.groups[0].ManualFailover
		_, leased := owner.remoteTransferOutLeaseReqID[0]
		remPreAborts := len(owner.preAbortedRemoteTransferOut[0])
		owner.mu.RUnlock()
		if state != StatePrimary || manual || leased {
			t.Fatalf("owner state=%s manual=%v leased=%v, want primary/false/false", state, manual, leased)
		}
		if remPreAborts != 0 {
			t.Fatalf("consumed pre-abort entry remained: count=%d", remPreAborts)
		}
	})

	t.Run("batch", func(t *testing.T) {
		owner := primaryOwnerFixture19344(t, 1, 2)
		var hookCalls atomic.Int32
		owner.SetPreManualFailoverHook(func(int) error {
			hookCalls.Add(1)
			return nil
		})

		const reqID = uint64(78)
		if err := owner.AbortRemoteTransferOutBatch([]int{1, 2}, reqID); err != nil {
			t.Fatalf("AbortRemoteTransferOutBatch: %v", err)
		}
		_, err := owner.ManualFailoverBatchForRemoteTransfer([]int{1, 2}, reqID)
		if !errors.Is(err, ErrRemoteTransferOutAborted) {
			t.Fatalf("ManualFailoverBatchForRemoteTransfer err=%v, want ErrRemoteTransferOutAborted", err)
		}
		if hookCalls.Load() != 0 {
			t.Fatalf("batch pre-hook called %d time(s), want 0 on fast-reject", hookCalls.Load())
		}
		owner.mu.RLock()
		for _, id := range []int{1, 2} {
			if owner.groups[id].State != StatePrimary || owner.groups[id].ManualFailover {
				t.Fatalf("RG%d state=%s manual=%v, want primary/false", id, owner.groups[id].State, owner.groups[id].ManualFailover)
			}
			if _, leased := owner.remoteTransferOutLeaseReqID[id]; leased {
				t.Fatalf("RG%d leased after pre-abort", id)
			}
			if n := len(owner.preAbortedRemoteTransferOut[id]); n != 0 {
				t.Fatalf("RG%d pre-abort not consumed: count=%d", id, n)
			}
		}
		owner.mu.RUnlock()
	})
}

// TestPreLeaseAbortDuringPreHookBatchAndWire19344 verifies that a batch abort
// (or even a single-member abort for the batch's reqID) while runPreHook is
// running aborts ALL members atomically with NO partial demotion, NO leases
// armed, and NO failoverAckApplied sent.
func TestPreLeaseAbortDuringPreHookBatchAndWire19344(t *testing.T) {
	t.Run("batch-abort-over-wire", func(t *testing.T) {
		owner := primaryOwnerFixture19344(t, 1, 2)
		ss := NewSessionSync(":0", "10.0.0.2:4785", nil)
		t.Cleanup(ss.Stop)
		local, peer := net.Pipe()
		defer local.Close()
		defer peer.Close()
		ss.mu.Lock()
		ss.conn0 = local
		ss.stats.Connected.Store(true)
		ss.mu.Unlock()

		ss.OnRemoteFailoverBatch = func(rgIDs []int, reqID uint64) error {
			_, err := owner.ManualFailoverBatchForRemoteTransfer(rgIDs, reqID)
			return err
		}
		ss.OnRemoteFailoverAbortBatch = owner.AbortRemoteTransferOutBatch
		ss.TransferOutStillHeld = owner.RemoteTransferOutStillHeld
		ss.OnRemoteFailoverAcked = owner.MarkRemoteTransferOutAcked

		hookStarted := make(chan struct{})
		hookRelease, releaseHook := makeHookRelease19344(t)
		var once sync.Once
		var hookCalls atomic.Int32
		owner.SetPreManualFailoverHook(func(int) error {
			hookCalls.Add(1)
			once.Do(func() { close(hookStarted) })
			<-hookRelease
			return nil
		})

		const reqID = uint64(88)
		ss.handleMessage(local, syncMsgFailoverBatch, encodeFailoverBatchRequestPayload([]int{1, 2}, reqID))
		waitClosed19344(t, hookStarted, "batch pre-hook start")

		if err := owner.AbortRemoteTransferOutBatch([]int{1, 2}, reqID); err != nil {
			t.Fatalf("AbortRemoteTransferOutBatch: %v", err)
		}
		releaseHook()

		msgType, payload := readSyncFrame19344(t, peer)
		if msgType != syncMsgFailoverBatchAck {
			t.Fatalf("wire msgType = %d, want %d (syncMsgFailoverBatchAck)", msgType, syncMsgFailoverBatchAck)
		}
		rgs, status, gotReqID, _, err := decodeFailoverBatchAckPayload(payload)
		if err != nil {
			t.Fatalf("decode batch ack: %v", err)
		}
		if gotReqID != reqID || len(rgs) != 2 {
			t.Fatalf("batch ack rgs=%v reqID=%d, want [1 2]/%d", rgs, gotReqID, reqID)
		}
		if status == failoverAckApplied {
			t.Fatal("owner sent batch failoverAckApplied after pre-lease abort (#19344)")
		}
		if status != failoverAckFailed {
			t.Fatalf("batch ack status = %d, want %d (failoverAckFailed)", status, failoverAckFailed)
		}
		if hookCalls.Load() != 1 {
			t.Fatalf("batch pre-hook ran %d time(s), want 1 (second member should short-circuit)", hookCalls.Load())
		}
		owner.mu.RLock()
		for _, id := range []int{1, 2} {
			if owner.groups[id].State != StatePrimary || owner.groups[id].ManualFailover {
				t.Fatalf("RG%d state=%s manual=%v, want primary/false", id, owner.groups[id].State, owner.groups[id].ManualFailover)
			}
			if _, leased := owner.remoteTransferOutLeaseReqID[id]; leased {
				t.Fatalf("RG%d leased after batch pre-lease abort", id)
			}
			if _, inFlight := owner.inFlightRemoteTransferOut[id]; inFlight {
				t.Fatalf("RG%d inFlight entry leaked", id)
			}
		}
		owner.mu.RUnlock()
	})

	t.Run("single-member-abort-cancels-entire-batch", func(t *testing.T) {
		owner := primaryOwnerFixture19344(t, 1, 2)
		hookStarted := make(chan struct{})
		hookRelease, releaseHook := makeHookRelease19344(t)
		var once sync.Once
		owner.SetPreManualFailoverHook(func(int) error {
			once.Do(func() { close(hookStarted) })
			<-hookRelease
			return nil
		})

		const reqID = uint64(89)
		errCh := make(chan error, 1)
		go func() {
			_, err := owner.ManualFailoverBatchForRemoteTransfer([]int{1, 2}, reqID)
			errCh <- err
		}()

		waitClosed19344(t, hookStarted, "batch pre-hook start")
		if err := owner.AbortRemoteTransferOut(2, reqID); err != nil {
			t.Fatalf("AbortRemoteTransferOut(2): %v", err)
		}
		releaseHook()

		if err := waitErr19344(t, errCh, "ManualFailoverBatchForRemoteTransfer"); !errors.Is(err, ErrRemoteTransferOutAborted) {
			t.Fatalf("err=%v, want ErrRemoteTransferOutAborted", err)
		}
		for _, id := range []int{1, 2} {
			if !owner.IsLocalPrimary(id) {
				t.Fatalf("RG%d was partially demoted on batch abort", id)
			}
		}
	})
}

// TestPreLeaseAbortPositiveControlAndStaleIsolation19344 verifies:
// (1) stale abort for an older reqID does NOT disturb a live in-flight reqID,
// (2) un-aborted single/batch remote transfer-out demotes atomically, arms the
// lease, sends failoverAckApplied, and
// (3) post-lease AbortRemoteTransferOut{,Batch} still restores Primary cleanly.
func TestPreLeaseAbortPositiveControlAndStaleIsolation19344(t *testing.T) {
	t.Run("single-stale-isolation-and-post-lease-abort", func(t *testing.T) {
		owner := primaryOwnerFixture19344(t, 0)
		ss := NewSessionSync(":0", "10.0.0.2:4785", nil)
		t.Cleanup(ss.Stop)
		local, peer := net.Pipe()
		defer local.Close()
		defer peer.Close()
		ss.mu.Lock()
		ss.conn0 = local
		ss.stats.Connected.Store(true)
		ss.mu.Unlock()

		ss.OnRemoteFailover = func(rgID int, reqID uint64) error {
			_, err := owner.ManualFailoverForRemoteTransfer(rgID, reqID)
			return err
		}
		ss.OnRemoteFailoverAbort = owner.AbortRemoteTransferOut
		ss.TransferOutStillHeld = owner.RemoteTransferOutStillHeld
		ss.OnRemoteFailoverAcked = owner.MarkRemoteTransferOutAcked

		hookStarted := make(chan struct{})
		hookRelease, releaseHook := makeHookRelease19344(t)
		owner.SetPreManualFailoverHook(func(int) error {
			close(hookStarted)
			<-hookRelease
			return nil
		})

		const reqID = uint64(200)
		ss.handleMessage(local, syncMsgFailover, encodeFailoverSingleReqPayload(0, reqID))
		waitClosed19344(t, hookStarted, "pre-hook start")

		// Stale abort for an older reqID must NOT abort in-flight reqID 200.
		if err := owner.AbortRemoteTransferOut(0, reqID-1); err != nil {
			t.Fatalf("stale AbortRemoteTransferOut: %v", err)
		}
		releaseHook()

		msgType, payload := readSyncFrame19344(t, peer)
		if msgType != syncMsgFailoverAck || len(payload) < 2 || payload[1] != failoverAckApplied {
			t.Fatalf("unaborted wire ack = type %d len %d payload=%v, want failoverAckApplied", msgType, len(payload), payload)
		}
		if owner.IsLocalPrimary(0) {
			t.Fatal("unaborted transfer-out did not demote owner")
		}
		if !owner.RemoteTransferOutStillHeld([]int{0}, reqID) {
			t.Fatal("unaborted transfer-out did not arm lease atomically")
		}

		// Post-lease abort must still restore Primary immediately.
		if err := owner.AbortRemoteTransferOut(0, reqID); err != nil {
			t.Fatalf("post-lease AbortRemoteTransferOut: %v", err)
		}
		if !owner.IsLocalPrimary(0) {
			t.Fatal("post-lease AbortRemoteTransferOut did not restore Primary")
		}
		if owner.RemoteTransferOutStillHeld([]int{0}, reqID) {
			t.Fatal("post-lease AbortRemoteTransferOut left lease armed")
		}
	})

	t.Run("batch-unaborted-and-post-lease-abort", func(t *testing.T) {
		owner := primaryOwnerFixture19344(t, 1, 2)
		ss := NewSessionSync(":0", "10.0.0.2:4785", nil)
		t.Cleanup(ss.Stop)
		local, peer := net.Pipe()
		defer local.Close()
		defer peer.Close()
		ss.mu.Lock()
		ss.conn0 = local
		ss.stats.Connected.Store(true)
		ss.mu.Unlock()

		ss.OnRemoteFailoverBatch = func(rgIDs []int, reqID uint64) error {
			_, err := owner.ManualFailoverBatchForRemoteTransfer(rgIDs, reqID)
			return err
		}
		ss.OnRemoteFailoverAbortBatch = owner.AbortRemoteTransferOutBatch
		ss.TransferOutStillHeld = owner.RemoteTransferOutStillHeld
		ss.OnRemoteFailoverAcked = owner.MarkRemoteTransferOutAcked

		const reqID = uint64(201)
		ss.handleMessage(local, syncMsgFailoverBatch, encodeFailoverBatchRequestPayload([]int{1, 2}, reqID))

		msgType, payload := readSyncFrame19344(t, peer)
		if msgType != syncMsgFailoverBatchAck {
			t.Fatalf("msgType = %d, want syncMsgFailoverBatchAck", msgType)
		}
		_, status, gotReqID, _, err := decodeFailoverBatchAckPayload(payload)
		if err != nil || gotReqID != reqID || status != failoverAckApplied {
			t.Fatalf("batch ack err=%v reqID=%d status=%d, want nil/%d/applied", err, gotReqID, status, reqID)
		}
		if !owner.RemoteTransferOutStillHeld([]int{1, 2}, reqID) {
			t.Fatal("unaborted batch transfer-out did not arm leases atomically")
		}
		if err := owner.AbortRemoteTransferOutBatch([]int{1, 2}, reqID); err != nil {
			t.Fatalf("post-lease AbortRemoteTransferOutBatch: %v", err)
		}
		for _, id := range []int{1, 2} {
			if !owner.IsLocalPrimary(id) {
				t.Fatalf("post-lease batch abort did not restore RG%d Primary", id)
			}
		}
	})
}

// TestPreLeaseAbortOwnerlessDuringPreHook19344 verifies that the #18715
// ownerless accept path also honors pre-hook aborts and never installs a hold
// or arms a lease after AbortRemoteTransferOut arrives.
func TestPreLeaseAbortOwnerlessDuringPreHook19344(t *testing.T) {
	owner := ownerlessOwner18715(t)
	t.Cleanup(owner.Stop)
	hookStarted := make(chan struct{})
	hookRelease, releaseHook := makeHookRelease19344(t)
	owner.SetPreManualFailoverHook(func(int) error {
		close(hookStarted)
		<-hookRelease
		return nil
	})

	const reqID = uint64(555)
	errCh := make(chan error, 1)
	go func() {
		_, err := owner.ManualFailoverOwnerless(1, reqID)
		errCh <- err
	}()

	waitClosed19344(t, hookStarted, "ownerless pre-hook start")
	if err := owner.AbortRemoteTransferOut(1, reqID); err != nil {
		t.Fatalf("AbortRemoteTransferOut: %v", err)
	}
	releaseHook()

	if err := waitErr19344(t, errCh, "ManualFailoverOwnerless"); !errors.Is(err, ErrRemoteTransferOutAborted) {
		t.Fatalf("ManualFailoverOwnerless err=%v, want ErrRemoteTransferOutAborted", err)
	}
	owner.mu.RLock()
	held := owner.groups[1].ManualFailover
	_, leased := owner.remoteTransferOutLeaseReqID[1]
	_, prior := owner.ownerlessPriorHolds[1]
	owner.mu.RUnlock()
	if held || leased || prior {
		t.Fatalf("ownerless abort left state: held=%v leased=%v prior=%v, want all false", held, leased, prior)
	}
}

// TestPreLeaseAbortDormantLeaseDoesNotSwallowReusedReqID19344 verifies R1 F1:
// a dormant lease left behind when ManualFailover was cleared without clearing
// the lease maps (or after a peer restart where the peer restarts failoverSeq
// at reqID=1) must NEVER swallow a reused reqID's pre-lease abort.
func TestPreLeaseAbortDormantLeaseDoesNotSwallowReusedReqID19344(t *testing.T) {
	t.Run("peer-restart-clears-lease-and-reused-reqid-aborts-during-prehook", func(t *testing.T) {
		owner := primaryOwnerFixture19344(t, 0)
		// Establish peer session 100.
		owner.handlePeerHeartbeat(&HeartbeatPacket{
			NodeID:            0,
			ClusterID:         1,
			HAProtocolVersion: CurrentHAProtocolVersion,
			HeartbeatSession:  100,
			HeartbeatSequence: 1,
			Groups:            []HeartbeatGroup{{GroupID: 0, Priority: 100, Weight: 255, State: uint8(StateSecondary)}},
		})
		// First incarnation: demote and arm lease for reqID=1.
		if _, err := owner.ManualFailoverForRemoteTransfer(0, 1); err != nil {
			t.Fatalf("initial ManualFailoverForRemoteTransfer(0, 1): %v", err)
		}
		// Peer restarts with new heartbeat session 200 -> clears hold AND lease.
		owner.handlePeerHeartbeat(&HeartbeatPacket{
			NodeID:            0,
			ClusterID:         1,
			HAProtocolVersion: CurrentHAProtocolVersion,
			HeartbeatSession:  200,
			HeartbeatSequence: 1,
			Groups:            []HeartbeatGroup{{GroupID: 0, Priority: 100, Weight: 255, State: uint8(StateSecondary)}},
		})
		owner.mu.RLock()
		_, staleLeased := owner.remoteTransferOutLeaseReqID[0]
		owner.mu.RUnlock()
		if staleLeased {
			t.Fatal("peer restart left dormant remoteTransferOutLeaseReqID for RG0")
		}
		if !owner.IsLocalPrimary(0) {
			t.Fatal("owner should be primary after peer restart cleared old hold")
		}

		// Restarted peer starts fresh failoverSeq at reqID=1; pre-hook blocks and abort lands.
		hookStarted := make(chan struct{})
		hookRelease, releaseHook := makeHookRelease19344(t)
		owner.SetPreManualFailoverHook(func(int) error {
			close(hookStarted)
			<-hookRelease
			return nil
		})
		errCh := make(chan error, 1)
		go func() {
			_, err := owner.ManualFailoverForRemoteTransfer(0, 1)
			errCh <- err
		}()
		waitClosed19344(t, hookStarted, "reused reqID=1 pre-hook start")
		if err := owner.AbortRemoteTransferOut(0, 1); err != nil {
			t.Fatalf("AbortRemoteTransferOut(0, 1): %v", err)
		}
		releaseHook()
		if err := waitErr19344(t, errCh, "ManualFailoverForRemoteTransfer(0, 1)"); !errors.Is(err, ErrRemoteTransferOutAborted) {
			t.Fatalf("reused reqID=1 err=%v, want ErrRemoteTransferOutAborted", err)
		}
		if !owner.IsLocalPrimary(0) || owner.RemoteTransferOutStillHeld([]int{0}, 1) {
			t.Fatal("owner demoted or armed lease on aborted reused reqID=1 after peer restart")
		}
	})

	t.Run("peer-restart-reused-reqid-reordered-before-prehook", func(t *testing.T) {
		owner := primaryOwnerFixture19344(t, 0)
		owner.handlePeerHeartbeat(&HeartbeatPacket{
			NodeID:            0,
			ClusterID:         1,
			HAProtocolVersion: CurrentHAProtocolVersion,
			HeartbeatSession:  100,
			HeartbeatSequence: 1,
			Groups:            []HeartbeatGroup{{GroupID: 0, Priority: 100, Weight: 255, State: uint8(StateSecondary)}},
		})
		if _, err := owner.ManualFailoverForRemoteTransfer(0, 1); err != nil {
			t.Fatalf("initial ManualFailoverForRemoteTransfer: %v", err)
		}
		owner.handlePeerHeartbeat(&HeartbeatPacket{
			NodeID:            0,
			ClusterID:         1,
			HAProtocolVersion: CurrentHAProtocolVersion,
			HeartbeatSession:  200,
			HeartbeatSequence: 1,
			Groups:            []HeartbeatGroup{{GroupID: 0, Priority: 100, Weight: 255, State: uint8(StateSecondary)}},
		})
		var hookCalls atomic.Int32
		owner.SetPreManualFailoverHook(func(int) error {
			hookCalls.Add(1)
			return nil
		})
		if err := owner.AbortRemoteTransferOut(0, 1); err != nil {
			t.Fatalf("reordered AbortRemoteTransferOut(0, 1): %v", err)
		}
		if _, err := owner.ManualFailoverForRemoteTransfer(0, 1); !errors.Is(err, ErrRemoteTransferOutAborted) {
			t.Fatalf("reordered reused reqID=1 err=%v, want ErrRemoteTransferOutAborted", err)
		}
		if hookCalls.Load() != 0 || !owner.IsLocalPrimary(0) {
			t.Fatalf("hookCalls=%d primary=%v, want 0/true", hookCalls.Load(), owner.IsLocalPrimary(0))
		}
	})

	t.Run("dormant-lease-falls-through-to-inflight-and-preabort", func(t *testing.T) {
		// Defense-in-depth: even if a dormant lease (ManualFailover=false)
		// exists directly in remoteTransferOutLeaseReqID for reqID=1,
		// AbortRemoteTransferOut clears it and falls through without swallowing
		// either an in-flight or reordered pre-abort.
		owner := primaryOwnerFixture19344(t, 0)
		owner.mu.Lock()
		owner.remoteTransferOutLeaseReqID[0] = 1
		owner.remoteTransferOutLeaseUntil[0] = time.Now().Add(time.Minute)
		owner.mu.Unlock()

		hookStarted := make(chan struct{})
		hookRelease, releaseHook := makeHookRelease19344(t)
		owner.SetPreManualFailoverHook(func(int) error {
			close(hookStarted)
			<-hookRelease
			return nil
		})
		errCh := make(chan error, 1)
		go func() {
			_, err := owner.ManualFailoverForRemoteTransfer(0, 1)
			errCh <- err
		}()
		waitClosed19344(t, hookStarted, "dormant-lease in-flight pre-hook")
		if err := owner.AbortRemoteTransferOut(0, 1); err != nil {
			t.Fatalf("AbortRemoteTransferOut(0, 1): %v", err)
		}
		releaseHook()
		if err := waitErr19344(t, errCh, "ManualFailoverForRemoteTransfer"); !errors.Is(err, ErrRemoteTransferOutAborted) {
			t.Fatalf("dormant lease swallowed in-flight abort: err=%v, want ErrRemoteTransferOutAborted", err)
		}
		if !owner.IsLocalPrimary(0) {
			t.Fatal("owner demoted after dormant-lease in-flight abort")
		}

		// Same defense-in-depth for pre-arrival reorder.
		owner.SetPreManualFailoverHook(nil)
		owner.mu.Lock()
		owner.remoteTransferOutLeaseReqID[0] = 1
		owner.remoteTransferOutLeaseUntil[0] = time.Now().Add(time.Minute)
		owner.mu.Unlock()
		if err := owner.AbortRemoteTransferOut(0, 1); err != nil {
			t.Fatalf("reordered AbortRemoteTransferOut(0, 1): %v", err)
		}
		if _, err := owner.ManualFailoverForRemoteTransfer(0, 1); !errors.Is(err, ErrRemoteTransferOutAborted) {
			t.Fatalf("dormant lease swallowed pre-arrival abort: err=%v, want ErrRemoteTransferOutAborted", err)
		}
		if !owner.IsLocalPrimary(0) {
			t.Fatal("owner demoted after dormant-lease pre-arrival abort")
		}
	})
}

// TestPreLeaseAbortInFlightAbortedOnPeerLossRestartAndStop19344 verifies that
// peer loss, peer restart, and Manager.Stop() all latch every live
// inFlightRemoteTransferOut entry aborted so a completing pre-hook never
// demotes the owner after the requesting incarnation or manager ended.
func TestPreLeaseAbortInFlightAbortedOnPeerLossRestartAndStop19344(t *testing.T) {
	for _, tc := range []struct {
		name    string
		trigger func(owner *Manager)
	}{
		{"peer-lost", func(owner *Manager) {
			owner.mu.Lock()
			owner.clearPeerIncarnationAuthorityLocked("peer lost")
			owner.mu.Unlock()
		}},
		{"peer-restarted", func(owner *Manager) {
			owner.mu.Lock()
			owner.clearPeerIncarnationAuthorityLocked("peer restarted")
			owner.mu.Unlock()
		}},
		{"manager-stop", func(owner *Manager) {
			owner.Stop()
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			owner := primaryOwnerFixture19344(t, 0)
			hookStarted := make(chan struct{})
			hookRelease, releaseHook := makeHookRelease19344(t)
			owner.SetPreManualFailoverHook(func(int) error {
				close(hookStarted)
				<-hookRelease
				return nil
			})

			const reqID = uint64(300)
			errCh := make(chan error, 1)
			go func() {
				_, err := owner.ManualFailoverForRemoteTransfer(0, reqID)
				errCh <- err
			}()

			waitClosed19344(t, hookStarted, "pre-hook start")
			tc.trigger(owner)
			releaseHook()

			if err := waitErr19344(t, errCh, "ManualFailoverForRemoteTransfer"); !errors.Is(err, ErrRemoteTransferOutAborted) {
				t.Fatalf("%s: err=%v, want ErrRemoteTransferOutAborted", tc.name, err)
			}
			owner.mu.RLock()
			state, manual := owner.groups[0].State, owner.groups[0].ManualFailover
			_, leased := owner.remoteTransferOutLeaseReqID[0]
			_, inFlight := owner.inFlightRemoteTransferOut[0]
			owner.mu.RUnlock()
			if state != StatePrimary || manual || leased || inFlight {
				t.Fatalf("%s: state=%s manual=%v leased=%v inFlight=%v, want primary/false/false/false",
					tc.name, state, manual, leased, inFlight)
			}
			if tc.name == "manager-stop" {
				// Late abort after Stop() must not re-populate pre-abort cache.
				if err := owner.AbortRemoteTransferOut(0, 400); err != nil {
					t.Fatalf("AbortRemoteTransferOut after Stop: %v", err)
				}
				owner.mu.RLock()
				n := len(owner.preAbortedRemoteTransferOut)
				owner.mu.RUnlock()
				if n != 0 {
					t.Fatalf("AbortRemoteTransferOut after Stop populated %d pre-abort entry(ies)", n)
				}
			}
		})
	}
}

// TestPreLeaseAbortZeroReqIDGuard19344 verifies that reqID==0 neither pollutes
// preAbortedRemoteTransferOut nor aborts an in-flight local ManualFailover.
func TestPreLeaseAbortZeroReqIDGuard19344(t *testing.T) {
	owner := primaryOwnerFixture19344(t, 0)
	if err := owner.AbortRemoteTransferOut(0, 0); err != nil {
		t.Fatalf("AbortRemoteTransferOut(0, 0): %v", err)
	}
	owner.mu.RLock()
	n := len(owner.preAbortedRemoteTransferOut)
	owner.mu.RUnlock()
	if n != 0 {
		t.Fatalf("reqID==0 populated %d pre-abort entry(ies), want 0", n)
	}

	hookStarted := make(chan struct{})
	hookRelease, releaseHook := makeHookRelease19344(t)
	owner.SetPreManualFailoverHook(func(int) error {
		close(hookStarted)
		<-hookRelease
		return nil
	})
	errCh := make(chan error, 1)
	go func() {
		_, err := owner.ManualFailover(0)
		errCh <- err
	}()
	waitClosed19344(t, hookStarted, "local ManualFailover pre-hook start")
	if err := owner.AbortRemoteTransferOut(0, 0); err != nil {
		t.Fatalf("AbortRemoteTransferOut(0, 0) during local ManualFailover: %v", err)
	}
	releaseHook()
	if err := waitErr19344(t, errCh, "local ManualFailover"); err != nil {
		t.Fatalf("reqID==0 abort disturbed local ManualFailover: %v", err)
	}
}

// TestPreLeaseAbortPreHookPanicReleasesReservation19344 verifies that a panic
// inside the unlocked pre-hook still releases failoverInProgress and
// inFlightRemoteTransferOut so the RG is never wedged.
func TestPreLeaseAbortPreHookPanicReleasesReservation19344(t *testing.T) {
	t.Run("single", func(t *testing.T) {
		owner := primaryOwnerFixture19344(t, 0)
		owner.SetPreManualFailoverHook(func(int) error { panic("boom-single") })
		var panicked bool
		func() {
			defer func() {
				if recover() != nil {
					panicked = true
				}
			}()
			_, _ = owner.ManualFailoverForRemoteTransfer(0, 601)
		}()
		if !panicked {
			t.Fatal("expected pre-hook panic")
		}
		owner.mu.RLock()
		_, inProg := owner.failoverInProgress[0]
		_, inFlight := owner.inFlightRemoteTransferOut[0]
		owner.mu.RUnlock()
		if inProg || inFlight {
			t.Fatalf("panic leaked reservation: inProg=%v inFlight=%v", inProg, inFlight)
		}
		owner.SetPreManualFailoverHook(nil)
		if _, err := owner.ManualFailoverForRemoteTransfer(0, 602); err != nil {
			t.Fatalf("subsequent transfer after panic failed: %v", err)
		}
	})

	t.Run("batch", func(t *testing.T) {
		owner := primaryOwnerFixture19344(t, 1, 2)
		owner.SetPreManualFailoverHook(func(int) error { panic("boom-batch") })
		var panicked bool
		func() {
			defer func() {
				if recover() != nil {
					panicked = true
				}
			}()
			_, _ = owner.ManualFailoverBatchForRemoteTransfer([]int{1, 2}, 603)
		}()
		if !panicked {
			t.Fatal("expected batch pre-hook panic")
		}
		owner.mu.RLock()
		for _, id := range []int{1, 2} {
			if _, inProg := owner.failoverInProgress[id]; inProg {
				t.Fatalf("RG%d failoverInProgress leaked after panic", id)
			}
			if _, inFlight := owner.inFlightRemoteTransferOut[id]; inFlight {
				t.Fatalf("RG%d inFlightRemoteTransferOut leaked after panic", id)
			}
		}
		owner.mu.RUnlock()
		owner.SetPreManualFailoverHook(nil)
		if _, err := owner.ManualFailoverBatchForRemoteTransfer([]int{1, 2}, 604); err != nil {
			t.Fatalf("subsequent batch transfer after panic failed: %v", err)
		}
	})
}

// TestPreLeaseAbortMemoryBoundFloodTTLAndCleanup19344 verifies:
// (1) flooding unknown reqIDs stays strictly capped at maxPreAbortedRemoteTransferOutPerRG,
// (2) flooding bogus reqIDs while an in-flight request is blocked in runPreHook
//
//	cannot evict the live in-flight abort latch,
//
// (3) TTL expiry prunes old entries,
// (4) Manager.Stop() and peer incarnation reset clear remembered pre-aborts.
func TestPreLeaseAbortMemoryBoundFloodTTLAndCleanup19344(t *testing.T) {
	owner := primaryOwnerFixture19344(t, 0)

	// 1. Flood 500 bogus reqIDs — map length must stay strictly <= cap.
	for i := uint64(1); i <= 500; i++ {
		if err := owner.AbortRemoteTransferOut(0, 1000+i); err != nil {
			t.Fatalf("flood AbortRemoteTransferOut(%d): %v", 1000+i, err)
		}
	}
	owner.mu.RLock()
	gotLen := len(owner.preAbortedRemoteTransferOut[0])
	oldest := owner.preAbortedRemoteTransferOut[0][0].reqID
	newest := owner.preAbortedRemoteTransferOut[0][gotLen-1].reqID
	owner.mu.RUnlock()
	if gotLen != maxPreAbortedRemoteTransferOutPerRG {
		t.Fatalf("preAbortedRemoteTransferOut len = %d, want cap %d", gotLen, maxPreAbortedRemoteTransferOutPerRG)
	}
	wantOldest := uint64(1000 + 500 - maxPreAbortedRemoteTransferOutPerRG + 1)
	if oldest != wantOldest || newest != 1500 {
		t.Fatalf("retained window = [%d..%d], want [%d..1500]", oldest, newest, wantOldest)
	}

	// 2. Flood cannot evict a live in-flight abort latch.
	hookStarted := make(chan struct{})
	hookRelease, releaseHook := makeHookRelease19344(t)
	owner.SetPreManualFailoverHook(func(int) error {
		close(hookStarted)
		<-hookRelease
		return nil
	})
	const liveReq = uint64(9999)
	errCh := make(chan error, 1)
	go func() {
		_, err := owner.ManualFailoverForRemoteTransfer(0, liveReq)
		errCh <- err
	}()
	waitClosed19344(t, hookStarted, "flood-test pre-hook start")
	if err := owner.AbortRemoteTransferOut(0, liveReq); err != nil {
		t.Fatalf("live AbortRemoteTransferOut: %v", err)
	}
	// Flood 200 bogus reqIDs while liveReq is still blocked in runPreHook.
	for i := uint64(1); i <= 200; i++ {
		if err := owner.AbortRemoteTransferOut(0, 20000+i); err != nil {
			t.Fatalf("flood during in-flight: %v", err)
		}
	}
	releaseHook()
	if err := waitErr19344(t, errCh, "flood-contested ManualFailoverForRemoteTransfer"); !errors.Is(err, ErrRemoteTransferOutAborted) {
		t.Fatalf("flood evicted live in-flight abort latch: err=%v, want ErrRemoteTransferOutAborted", err)
	}
	if !owner.IsLocalPrimary(0) {
		t.Fatal("owner demoted after flood-contested in-flight abort")
	}

	// 3. TTL expiry prunes old pre-aborts so a fresh transfer is not blocked.
	owner.SetPreManualFailoverHook(nil)
	owner.SetPreAbortedRemoteTransferOutTTLForTesting(20 * time.Millisecond)
	if err := owner.AbortRemoteTransferOut(0, 7777); err != nil {
		t.Fatalf("AbortRemoteTransferOut(7777): %v", err)
	}
	time.Sleep(40 * time.Millisecond)
	if _, err := owner.ManualFailoverForRemoteTransfer(0, 7777); err != nil {
		t.Fatalf("expired pre-abort falsely blocked reqID 7777: %v", err)
	}
	if err := owner.AbortRemoteTransferOut(0, 7777); err != nil {
		t.Fatalf("restore after TTL control: %v", err)
	}

	// 4. Peer incarnation clear drops old pre-aborts (restarted peer reusing reqID=1).
	owner.SetPreAbortedRemoteTransferOutTTLForTesting(DefaultPreAbortedRemoteTransferOutTTL)
	if err := owner.AbortRemoteTransferOut(0, 1); err != nil {
		t.Fatalf("AbortRemoteTransferOut(1): %v", err)
	}
	owner.mu.Lock()
	owner.clearPeerIncarnationAuthorityLocked("peer restarted")
	remainingAfterPeerRestart := len(owner.preAbortedRemoteTransferOut)
	owner.mu.Unlock()
	if remainingAfterPeerRestart != 0 {
		t.Fatalf("clearPeerIncarnationAuthorityLocked left %d pre-abort map entries", remainingAfterPeerRestart)
	}

	// 5. Manager.Stop() clears remembered pre-aborts.
	if err := owner.AbortRemoteTransferOut(0, 2); err != nil {
		t.Fatalf("AbortRemoteTransferOut(2): %v", err)
	}
	owner.Stop()
	owner.mu.RLock()
	remainingAfterStop := len(owner.preAbortedRemoteTransferOut)
	owner.mu.RUnlock()
	if remainingAfterStop != 0 {
		t.Fatalf("Manager.Stop() left %d pre-abort map entries", remainingAfterStop)
	}
}
