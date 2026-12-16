package cluster

import (
	"log/slog"
	"net"
)

// Peer LB health-agent overlay sync (#20174).
//
// Replicates locally-registered LB health-agent leases (with remaining lease
// durations and per-VIP backend sets/drains) over the authenticated SessionSync
// channel as a bounded, sequenced full-set frame (`syncMsgLBAgentState = 56`).
// Additive and version-bump-free on the #18621 / #19581 precedent: pre-#20174
// peers ignore unknown post-install message types without tearing down the
// fabric sync link.
const (
	// syncMsgLBAgentState carries a full-set JSON snapshot of locally-managed
	// LB health-agent overlays and remaining lease deadlines (#20174).
	// 56 is the first free post-install message ID after 55 (syncMsgPBABlockLease).
	syncMsgLBAgentState = 56

	// maxLBAgentSyncPayload caps the JSON payload + fullSetSeq trailer at 512 KiB.
	maxLBAgentSyncPayload = 512 * 1024
)

// QueueLBAgentState sends a sequenced full-set LB health-agent snapshot to the
// connected HA peer (#20174). Returns true when the frame was written.
func (s *SessionSync) QueueLBAgentState(base []byte) bool {
	if s == nil || len(base) == 0 {
		return false
	}
	conn := s.getActiveConn()
	if conn == nil {
		return false
	}
	if len(base)+fullSetSeqTrailerLen > maxLBAgentSyncPayload {
		slog.Warn("cluster sync: refusing oversize LB health-agent snapshot",
			"bytes", len(base)+fullSetSeqTrailerLen, "cap", maxLBAgentSyncPayload)
		s.stats.MalformedRecordsDropped.Add(1)
		return false
	}
	seq := s.lbAgentSeqCounter.Add(1)
	payload := appendFullSetSeq(base, s.syncEpoch, seq)
	s.writeMu.Lock()
	err := s.writeFrameLocked(conn, syncMsgLBAgentState, payload, nil)
	s.writeMu.Unlock()
	if err != nil {
		slog.Warn("cluster sync: LB health-agent snapshot send error", "err", err)
		s.stats.Errors.Add(1)
		s.disconnectConn(conn, "lb agent state write failed", err)
		return false
	}
	slog.Debug("cluster sync: LB health-agent snapshot sent", "bytes", len(base), "seq", seq)
	return true
}

func (s *SessionSync) handleLBAgentState(_ net.Conn, payload []byte) bool {
	base, incarnation, seq := stripFullSetSeq(payload)
	if incarnation == 0 || seq == 0 || len(base) == 0 {
		s.stats.MalformedRecordsDropped.Add(1)
		slog.Warn("cluster sync: dropping unsequenced or empty LB health-agent snapshot",
			"incarnation", incarnation, "seq", seq, "bytes", len(payload))
		return false
	}
	s.recvSeqMu.Lock()
	admit := s.lbAgentRecvSeq.newer(incarnation, seq)
	commitEpoch := s.recvEpoch
	s.recvSeqMu.Unlock()
	if !admit {
		slog.Warn("cluster sync: dropping out-of-order LB health-agent snapshot (stale sequence)",
			"incarnation", incarnation, "seq", seq)
		return false
	}
	cp := append([]byte(nil), base...)
	s.lbAgentApplyMu.Lock()
	defer s.lbAgentApplyMu.Unlock()
	s.recvSeqMu.Lock()
	stillNewer := s.recvEpoch == commitEpoch && s.lbAgentRecvSeq.newer(incarnation, seq)
	s.recvSeqMu.Unlock()
	if !stillNewer {
		slog.Warn("cluster sync: dropping out-of-order LB health-agent snapshot (stale sequence)",
			"incarnation", incarnation, "seq", seq)
		return false
	}
	// Validate and hand off BEFORE advancing lbAgentRecvSeq or returning true
	// so malformed payloads never refresh peer liveness (#16041/#20174).
	if s.OnLBAgentStateReceived != nil {
		if err := s.OnLBAgentStateReceived(cp); err != nil {
			s.stats.MalformedRecordsDropped.Add(1)
			slog.Warn("cluster sync: rejecting malformed LB health-agent snapshot",
				"incarnation", incarnation, "seq", seq, "err", err)
			return false
		}
	}
	s.recvSeqMu.Lock()
	applied := s.recvEpoch == commitEpoch && s.lbAgentRecvSeq.advanceIfNewer(incarnation, seq)
	s.recvSeqMu.Unlock()
	return applied
}
