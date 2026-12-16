package cluster

import (
	"bytes"
	"errors"
	"testing"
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
