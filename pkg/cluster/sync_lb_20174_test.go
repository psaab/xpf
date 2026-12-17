package cluster

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

func TestSessionSyncLBAgentStateSequencingAndReplayGuard20174(t *testing.T) {
	t.Parallel()

	var received [][]byte
	rejectNext := false
	rec := &SessionSync{
		OnLBAgentStateReceived: func(payload []byte) error {
			if rejectNext {
				return errors.New("malformed snapshot")
			}
			received = append(received, append([]byte(nil), payload...))
			return nil
		},
	}

	b1 := []byte(`{"version":1,"seq":1,"agents":[{"name":"hc-1","ttl_seconds":30,"remaining_ms":25000}]}`)
	b2 := []byte(`{"version":1,"seq":2,"agents":[{"name":"hc-1","ttl_seconds":30,"remaining_ms":20000}]}`)

	// Unsequenced or zero-seq frames must be dropped.
	if rec.handleMessage(nil, syncMsgLBAgentState, b1) {
		t.Fatal("unsequenced LB agent state frame must be rejected")
	}
	if rec.handleMessage(nil, syncMsgLBAgentState, appendFullSetSeq(b1, 0, 1)) {
		t.Fatal("zero-incarnation LB agent state frame must be rejected")
	}
	if rec.handleMessage(nil, syncMsgLBAgentState, appendFullSetSeq(b1, 100, 0)) {
		t.Fatal("zero-seq LB agent state frame must be rejected")
	}

	// Malformed payload rejected BEFORE advancing sequence or returning true (no liveness refresh).
	rejectNext = true
	if rec.handleMessage(nil, syncMsgLBAgentState, appendFullSetSeq([]byte(`{bad`), 100, 5)) {
		t.Fatal("malformed LB agent payload must return false without refreshing liveness")
	}
	rejectNext = false

	// Valid sequenced frame at the SAME seq 5 must still be admitted because malformed frame did not advance seq.
	if !rec.handleMessage(nil, syncMsgLBAgentState, appendFullSetSeq(b1, 100, 5)) {
		t.Fatal("valid sequenced LB agent state frame rejected after malformed rejection at same seq")
	}
	// Replay / lower seq rejected.
	if rec.handleMessage(nil, syncMsgLBAgentState, appendFullSetSeq(b2, 100, 4)) {
		t.Fatal("stale seq 4 after seq 5 must be rejected")
	}
	if rec.handleMessage(nil, syncMsgLBAgentState, appendFullSetSeq(b2, 100, 5)) {
		t.Fatal("duplicate seq 5 must be rejected")
	}
	// Newer seq admitted.
	if !rec.handleMessage(nil, syncMsgLBAgentState, appendFullSetSeq(b2, 100, 6)) {
		t.Fatal("newer seq 6 rejected")
	}

	if len(received) != 2 || !bytes.Equal(received[0], b1) || !bytes.Equal(received[1], b2) {
		t.Fatalf("unexpected received LB agent payloads: len=%d", len(received))
	}
}

func TestSessionSyncLBAgentStateFramesPreValidationAndMultipartDelivery20747(t *testing.T) {
	t.Parallel()

	sender := NewSessionSync("127.0.0.1:0", "127.0.0.1:0", nil)
	localConn, peerConn := net.Pipe()
	defer localConn.Close()
	defer peerConn.Close()
	sender.installConn(0, localConn)

	// Pre-validation must refuse a batch if ANY frame exceeds MaxLBAgentSyncFramePayload
	// without emitting earlier frames on the wire.
	oversize := bytes.Repeat([]byte("a"), MaxLBAgentSyncFramePayload+1)
	if sender.QueueLBAgentStateFrames([][]byte{[]byte(`{"version":1,"seq":1}`), oversize}) {
		t.Fatal("QueueLBAgentStateFrames accepted batch containing oversize frame")
	}
	if sender.stats.MalformedRecordsDropped.Load() == 0 {
		t.Fatal("expected MalformedRecordsDropped to increment on oversize batch refusal")
	}

	// Valid multi-frame batch sends every frame in order with strictly increasing sequences.
	part0 := []byte(`{"version":2,"seq":7,"part_id":99,"part_index":0,"part_total":2,"agents":[]}`)
	part1 := []byte(`{"version":2,"seq":7,"part_id":99,"part_index":1,"part_total":2,"agents":[]}`)

	done := make(chan bool, 1)
	go func() {
		done <- sender.QueueLBAgentStateFrames([][]byte{part0, part1})
	}()

	readFrame := func() (uint8, []byte) {
		t.Helper()
		_ = peerConn.SetReadDeadline(time.Now().Add(2 * time.Second))
		var hdr [syncHeaderSize]byte
		if _, err := io.ReadFull(peerConn, hdr[:]); err != nil {
			t.Fatalf("read frame header: %v", err)
		}
		plen := binary.LittleEndian.Uint32(hdr[8:12])
		payload := make([]byte, plen)
		if _, err := io.ReadFull(peerConn, payload); err != nil {
			t.Fatalf("read frame payload: %v", err)
		}
		return hdr[4], payload
	}

	var got [][]byte
	rec := &SessionSync{
		OnLBAgentStateReceived: func(payload []byte) error {
			got = append(got, append([]byte(nil), payload...))
			return nil
		},
	}
	for i := 0; i < 2; i++ {
		mt, pl := readFrame()
		if mt != syncMsgLBAgentState {
			t.Fatalf("frame[%d] type = %d, want %d", i, mt, syncMsgLBAgentState)
		}
		if !rec.handleMessage(nil, mt, pl) {
			t.Fatalf("receiver rejected valid multipart frame[%d]", i)
		}
	}
	if !<-done {
		t.Fatal("QueueLBAgentStateFrames returned false for valid 2-part batch")
	}
	if len(got) != 2 || !bytes.Equal(got[0], part0) || !bytes.Equal(got[1], part1) {
		t.Fatalf("received frames mismatch: len=%d", len(got))
	}

	// Full disconnect must invoke SetOnLBAgentPeerDisconnected strictly AFTER
	// releasing s.mu and peerSnapshotProtocolWriteMu (verified by locking both
	// inside the callback), and ResetLBAgentPeerState clears + invokes it once.
	resets := 0
	rec.SetOnLBAgentPeerDisconnected(func() {
		rec.mu.Lock()
		rec.peerSnaps.peerSnapshotProtocolWriteMu.Lock()
		rec.peerSnaps.peerSnapshotProtocolWriteMu.Unlock()
		rec.mu.Unlock()
		resets++
	})
	dLocal1, dPeer1 := net.Pipe()
	defer dPeer1.Close()
	rec.installConn(0, dLocal1)
	rec.handleDisconnect(dLocal1)
	dLocal2, dPeer2 := net.Pipe()
	defer dPeer2.Close()
	rec.installConn(0, dLocal2)
	rec.handleDisconnect(dLocal2)
	if resets != 2 {
		t.Fatalf("SetOnLBAgentPeerDisconnected fired %d times across 2 full disconnects, want 2", resets)
	}
	rec.ResetLBAgentPeerState()
	rec.ResetLBAgentPeerState()
	if resets != 3 {
		t.Fatalf("ResetLBAgentPeerState fired %d total resets, want 3 (once then cleared)", resets)
	}
}
