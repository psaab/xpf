package cluster

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/configstore"
	"github.com/psaab/xpf/pkg/dataplane"
	"github.com/psaab/xpf/pkg/dhcpserver"
	"golang.org/x/sys/unix"
)

// monotonicSeconds returns the monotonic clock in seconds.
func monotonicSeconds() uint64 {
	var ts unix.Timespec
	_ = unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts)
	return uint64(ts.Sec)
}

// MonotonicNanos returns the monotonic clock (CLOCK_MONOTONIC) in
// nanoseconds. Liveness timestamps must be stored and compared in this
// domain instead of time.Now().UnixNano(): round-tripping wall-clock
// nanos through time.Unix(0, n) strips Go's monotonic reading, so every
// age computed from the stored value moves with wall-clock steps (NTP
// makestep, manual date -s, VM pause/resume) — a forward step larger
// than the heartbeat timeout falsely declares the peer lost (#1792).
// Exported because pkg/daemon's heartbeat suppression guard lives in
// the same liveness domain.
func MonotonicNanos() int64 {
	var ts unix.Timespec
	_ = unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts)
	return ts.Nano()
}

// rebaseTimestamp adjusts a peer timestamp to the local monotonic clock domain.
//
// Saturating (#9915 F-118): a rebase whose result would fall outside the int64
// range clamps to the far future instead of installing a corrupt-huge value
// (before saturation it wrapped into the past and instantly reaped), where
// explicit deletes, bulk reconcile, and traffic-refresh bound the linger.
// Callers count saturations via rebaseSaturates; this stays pure.
func rebaseTimestamp(peerTS uint64, offset int64) uint64 {
	if rebaseSaturates(peerTS, offset) {
		return ^uint64(0)
	}
	if offset >= 0 {
		return peerTS + uint64(offset)
	}
	neg := uint64(-(offset + 1)) + 1
	if peerTS < neg {
		return 0
	}
	return peerTS - neg
}

// rebaseSaturates reports whether rebasing peerTS by offset would leave the
// int64 range (and thus saturate). It is the single range predicate shared by
// the clamp above and the install-site counter, so counting and clamping can
// never disagree. Nonnegative offsets saturate past MaxInt64; a negative
// offset that underflows clamps toward zero instead (exact, uncounted).
func rebaseSaturates(peerTS uint64, offset int64) bool {
	if offset >= 0 {
		return peerTS > uint64(math.MaxInt64)-uint64(offset)
	}
	neg := uint64(-(offset + 1)) + 1
	if peerTS < neg {
		return false
	}
	return peerTS-neg > uint64(math.MaxInt64)
}

// writeFull loops until all bytes are written or an error occurs, handling
// short writes from TCP backpressure.
//
// writeFull is the single chokepoint through which every outgoing sync frame
// passes (writeMsg builds a frame then calls writeFull; the send loop calls it
// with pre-encoded frames). On an AUTHENTICATED connection (#4107 F23) it seals
// each complete frame with a per-connection sequence + HMAC trailer here, once,
// so the seal covers all writers uniformly. All callers hold s.writeMu, so the
// assigned sequence order equals the on-wire order. #19450: sendSeq advances
// only once bytes hit the wire; a zero-byte failure leaves sendSeq untouched so
// callers that intentionally keep the stream alive on transient errors cannot
// introduce a spurious sequence gap. A partial write or sequence-space
// exhaustion latches ac.writeDesynced so no subsequent writer can emit bytes
// onto a half-written frame, while deferring socket teardown to the caller's
// disconnectConn / disconnectIfWriteDesynced path so #18521 first-writer-wins
// noteDrop attribution and peerClosed receive-drain protection stay intact.
// Frames on an unauthenticated (dual-accept) connection are written unchanged.
func writeFull(conn net.Conn, buf []byte) error {
	ac, isAuth := conn.(*authConn)
	if isAuth && ac.writeDesynced.Load() {
		return net.ErrClosed
	}
	seal := isAuth && ac.writeAuthed()
	var nextSeq uint64
	if seal {
		cur := ac.sendSeq.Load()
		if cur == math.MaxUint64 {
			ac.writeDesynced.Store(true)
			return errSyncFrameSeqExhausted
		}
		nextSeq = cur + 1
	}
	if err := conn.SetWriteDeadline(time.Now().Add(syncWriteDeadline)); err != nil {
		return err
	}
	defer conn.SetWriteDeadline(time.Time{})
	if seal {
		buf = ac.sealFrameWithSeq(buf, nextSeq)
	}
	wrote := 0
	for len(buf) > 0 {
		n, err := conn.Write(buf)
		wrote += n
		if err != nil {
			if wrote > 0 {
				if seal {
					ac.sendSeq.Store(nextSeq)
				}
				if isAuth {
					ac.writeDesynced.Store(true)
				}
			}
			return err
		}
		if n == 0 {
			if wrote > 0 {
				if seal {
					ac.sendSeq.Store(nextSeq)
				}
				if isAuth {
					ac.writeDesynced.Store(true)
				}
			}
			return io.ErrShortWrite
		}
		buf = buf[n:]
	}
	if seal {
		ac.sendSeq.Store(nextSeq)
	}
	return nil
}
func writeMsg(conn net.Conn, msgType uint8, payload []byte) error {
	buf := make([]byte, syncHeaderSize+len(payload))
	copy(buf[:4], syncMagic[:])
	buf[4] = msgType
	binary.LittleEndian.PutUint32(buf[8:12], uint32(len(payload)))
	copy(buf[syncHeaderSize:], payload)
	return writeFull(conn, buf)
}
func encodeSessionV4(key dataplane.SessionKey, val dataplane.SessionValue) []byte {
	payload := encodeSessionV4Payload(key, val)
	return encodeRawMessage(syncMsgSessionV4, payload)
}

// sessionV4GenPayloadOffset and sessionV6GenPayloadOffset are the fixed wire
// payload byte offsets of the #2170 uint64 install Generation in
// syncMsgSessionV4 and syncMsgSessionV6 frames (immediately after the fixed
// key + session value + FIB block, before AppTimeout/PolicyCounterIdx).
const (
	sessionV4GenPayloadOffset = 144
	sessionV6GenPayloadOffset = 216
)

// sessionInstallFrameGeneration inspects a framed sendCh message without
// allocating and reports whether it is a session-install frame
// (syncMsgSessionV4 or syncMsgSessionV6) along with its stamped #2170
// Generation (0 when absent/truncated). Non-session frames (deletes, barriers,
// bulk requests, etc.) return (0, false).
func sessionInstallFrameGeneration(msg []byte) (gen uint64, isSessionInstall bool) {
	if len(msg) < syncHeaderSize {
		return 0, false
	}
	var genOff int
	switch msg[4] {
	case syncMsgSessionV4:
		genOff = syncHeaderSize + sessionV4GenPayloadOffset
	case syncMsgSessionV6:
		genOff = syncHeaderSize + sessionV6GenPayloadOffset
	default:
		return 0, false
	}
	if len(msg) < genOff+8 {
		return 0, true
	}
	return binary.LittleEndian.Uint64(msg[genOff : genOff+8]), true
}

func encodeRawMessage(msgType uint8, payload []byte) []byte {
	hdr := make([]byte, syncHeaderSize)
	copy(hdr[:4], syncMagic[:])
	hdr[4] = msgType
	binary.LittleEndian.PutUint32(hdr[8:12], uint32(len(payload)))
	return append(hdr, payload...)
}
func encodeSessionV4Payload(key dataplane.SessionKey, val dataplane.SessionValue) []byte {
	keySize := 16
	valSize := 160
	// +8 for the #2170 install Generation, +8 for the #3301 trailing
	// AppTimeout(u32)+PolicyCounterIdx(u32), +8 for the #5274 ConfigEpoch, +8 for
	// the #5212 RTFlowSessionID, +4 for the #7095 IngressIfaceFold, +8 for the
	// #7188 TunnelDiscriminator. All length-gated: an old decoder stops after
	// the field it knows and ignores the rest.
	// #7239 RoutingDomain (4) and #9412 TCPCloseClass (1) ride behind the
	// fields above, then #9752 InstallTableDomain+Check (4+4), #10227 high
	// SessionValue.Flags (1), #11064 source-NAT ICMP identity (3), and up to
	// three bytes for the optional rule-ID prefix plus handshake state.
	payloadSize := keySize + valSize + 8 + 8 + 8 + 8 + 4 + 8 + 4 + 1 + 8 + 1 + 3 + 3
	payloadCapacity := payloadSize
	if val.AppTimeoutLogStated {
		payloadCapacity += appTimeoutLogStatedTailLen
	}
	if val.PrimaryLiveness {
		payloadCapacity += primaryLivenessTailLen
	}
	buf := make([]byte, payloadSize, payloadCapacity)
	off := 0
	copy(buf[off:], key.SrcIP[:])
	off += 4
	copy(buf[off:], key.DstIP[:])
	off += 4
	binary.LittleEndian.PutUint16(buf[off:], key.SrcPort)
	off += 2
	binary.LittleEndian.PutUint16(buf[off:], key.DstPort)
	off += 2
	buf[off] = key.Protocol
	off += 4
	buf[off] = val.State
	off++
	// #5460/#10227: SessionValue.Flags is uint16. The fixed-offset wire byte
	// carries bits 0-7; the trailing length-gated byte written below carries
	// bits 8-15. Keep the low byte at this offset for mixed-version peers and
	// append new high-byte flags rather than widening the fixed layout.
	buf[off] = byte(val.Flags)
	off++
	buf[off] = val.TCPState
	off++
	buf[off] = val.IsReverse
	off += 5
	binary.LittleEndian.PutUint64(buf[off:], val.SessionID)
	off += 8
	binary.LittleEndian.PutUint64(buf[off:], val.Created)
	off += 8
	binary.LittleEndian.PutUint64(buf[off:], val.LastSeen)
	off += 8
	binary.LittleEndian.PutUint32(buf[off:], val.Timeout)
	off += 4
	binary.LittleEndian.PutUint32(buf[off:], val.PolicyID)
	off += 4
	binary.LittleEndian.PutUint16(buf[off:], val.IngressZone)
	off += 2
	binary.LittleEndian.PutUint16(buf[off:], val.EgressZone)
	off += 2
	binary.LittleEndian.PutUint32(buf[off:], val.NATSrcIP)
	off += 4
	binary.LittleEndian.PutUint32(buf[off:], val.NATDstIP)
	off += 4
	binary.LittleEndian.PutUint16(buf[off:], val.NATSrcPort)
	off += 2
	binary.LittleEndian.PutUint16(buf[off:], val.NATDstPort)
	off += 2
	binary.LittleEndian.PutUint64(buf[off:], val.FwdPackets)
	off += 8
	binary.LittleEndian.PutUint64(buf[off:], val.FwdBytes)
	off += 8
	binary.LittleEndian.PutUint64(buf[off:], val.RevPackets)
	off += 8
	binary.LittleEndian.PutUint64(buf[off:], val.RevBytes)
	off += 8
	copy(buf[off:], val.ReverseKey.SrcIP[:])
	off += 4
	copy(buf[off:], val.ReverseKey.DstIP[:])
	off += 4
	binary.LittleEndian.PutUint16(buf[off:], val.ReverseKey.SrcPort)
	off += 2
	binary.LittleEndian.PutUint16(buf[off:], val.ReverseKey.DstPort)
	off += 2
	buf[off] = val.ReverseKey.Protocol
	off += 4
	buf[off] = val.ALGType
	off++
	buf[off] = val.LogFlags
	off++
	binary.LittleEndian.PutUint16(buf[off:], uint16(val.AppID))
	off += 2
	binary.LittleEndian.PutUint32(buf[off:], val.FibIfindex)
	off += 4
	binary.LittleEndian.PutUint16(buf[off:], val.FibVlanID)
	off += 2
	copy(buf[off:], val.FibDmac[:])
	off += 6
	copy(buf[off:], val.FibSmac[:])
	off += 6
	binary.LittleEndian.PutUint16(buf[off:], val.FibGen)
	off += 2
	tail := sessionValueTailView{&val}.sessionTail()
	off = encodeSessionTailPreNat64(buf, off, tail)
	payload := encodeSessionTailPostNat64(buf, off, tail)
	if val.PrimaryLiveness {
		payload = appendPrimaryLivenessMarker(payload)
	}
	return payload
}
func encodeSessionV6(key dataplane.SessionKeyV6, val dataplane.SessionValueV6) []byte {
	payload := encodeSessionV6Payload(key, val)
	hdr := make([]byte, syncHeaderSize)
	copy(hdr[:4], syncMagic[:])
	hdr[4] = syncMsgSessionV6
	binary.LittleEndian.PutUint32(hdr[8:12], uint32(len(payload)))
	return append(hdr, payload...)
}

func (s *SessionSync) encodeSessionV4PayloadForPeer(key dataplane.SessionKey, val dataplane.SessionValue) []byte {
	if !s.PrimaryLivenessCapable() {
		val.PrimaryLiveness = false
	}
	return encodeSessionV4Payload(key, val)
}

func (s *SessionSync) encodeSessionV6PayloadForPeer(key dataplane.SessionKeyV6, val dataplane.SessionValueV6) []byte {
	if !s.PrimaryLivenessCapable() {
		val.PrimaryLiveness = false
	}
	return encodeSessionV6Payload(key, val)
}

func (s *SessionSync) encodeSessionV4ForPeer(key dataplane.SessionKey, val dataplane.SessionValue) []byte {
	return encodeRawMessage(syncMsgSessionV4, s.encodeSessionV4PayloadForPeer(key, val))
}

func (s *SessionSync) encodeSessionV6ForPeer(key dataplane.SessionKeyV6, val dataplane.SessionValueV6) []byte {
	return encodeRawMessage(syncMsgSessionV6, s.encodeSessionV6PayloadForPeer(key, val))
}

func encodeSessionV6Payload(key dataplane.SessionKeyV6, val dataplane.SessionValueV6) []byte {
	buf := make([]byte, 512)
	off := 0
	copy(buf[off:], key.SrcIP[:])
	off += 16
	copy(buf[off:], key.DstIP[:])
	off += 16
	binary.LittleEndian.PutUint16(buf[off:], key.SrcPort)
	off += 2
	binary.LittleEndian.PutUint16(buf[off:], key.DstPort)
	off += 2
	buf[off] = key.Protocol
	off += 4
	buf[off] = val.State
	off++
	// #5460/#10227: SessionValue.Flags is uint16. The fixed-offset wire byte
	// carries bits 0-7; the trailing length-gated byte written below carries
	// bits 8-15. Keep the low byte at this offset for mixed-version peers and
	// append new high-byte flags rather than widening the fixed layout.
	buf[off] = byte(val.Flags)
	off++
	buf[off] = val.TCPState
	off++
	buf[off] = val.IsReverse
	off += 5
	binary.LittleEndian.PutUint64(buf[off:], val.SessionID)
	off += 8
	binary.LittleEndian.PutUint64(buf[off:], val.Created)
	off += 8
	binary.LittleEndian.PutUint64(buf[off:], val.LastSeen)
	off += 8
	binary.LittleEndian.PutUint32(buf[off:], val.Timeout)
	off += 4
	binary.LittleEndian.PutUint32(buf[off:], val.PolicyID)
	off += 4
	binary.LittleEndian.PutUint16(buf[off:], val.IngressZone)
	off += 2
	binary.LittleEndian.PutUint16(buf[off:], val.EgressZone)
	off += 2
	copy(buf[off:], val.NATSrcIP[:])
	off += 16
	copy(buf[off:], val.NATDstIP[:])
	off += 16
	binary.LittleEndian.PutUint16(buf[off:], val.NATSrcPort)
	off += 2
	binary.LittleEndian.PutUint16(buf[off:], val.NATDstPort)
	off += 2
	binary.LittleEndian.PutUint64(buf[off:], val.FwdPackets)
	off += 8
	binary.LittleEndian.PutUint64(buf[off:], val.FwdBytes)
	off += 8
	binary.LittleEndian.PutUint64(buf[off:], val.RevPackets)
	off += 8
	binary.LittleEndian.PutUint64(buf[off:], val.RevBytes)
	off += 8
	copy(buf[off:], val.ReverseKey.SrcIP[:])
	off += 16
	copy(buf[off:], val.ReverseKey.DstIP[:])
	off += 16
	binary.LittleEndian.PutUint16(buf[off:], val.ReverseKey.SrcPort)
	off += 2
	binary.LittleEndian.PutUint16(buf[off:], val.ReverseKey.DstPort)
	off += 2
	buf[off] = val.ReverseKey.Protocol
	off += 4
	buf[off] = val.ALGType
	off++
	buf[off] = val.LogFlags
	off++
	binary.LittleEndian.PutUint16(buf[off:], uint16(val.AppID))
	off += 2
	binary.LittleEndian.PutUint32(buf[off:], val.FibIfindex)
	off += 4
	binary.LittleEndian.PutUint16(buf[off:], val.FibVlanID)
	off += 2
	copy(buf[off:], val.FibDmac[:])
	off += 6
	copy(buf[off:], val.FibSmac[:])
	off += 6
	binary.LittleEndian.PutUint16(buf[off:], val.FibGen)
	off += 2
	tail := sessionValueV6TailView{&val}.sessionTail()
	off = encodeSessionTailPreNat64(buf, off, tail)
	// #4565: NAT64 translated pool SOURCE (4-byte IPv4), length-gated,
	// V6-only: spliced between PolicyCounterIdx and ConfigEpoch exactly
	// where the hand-written ladder carried it.
	copy(buf[off:off+4], val.Nat64SnatV4[:])
	off += 4
	payload := encodeSessionTailPostNat64(buf, off, tail)
	if val.PrimaryLiveness {
		payload = appendPrimaryLivenessMarker(payload)
	}
	return payload
}

// appendSessionSyncMetadataTail preserves the optional legacy rule-ID and
// handshake tail. A nonzero egress fold (#12075) extends the tail using an
// explicit handshake byte followed by a u32 fold. The handshake byte is
// present even when its value is zero, so an older decoder reads the correct
// handshake and safely ignores the new trailing fold.
// sessionRuleIDMaxLen is the largest rule ID the session encoder will
// carry (#18116). The wire tail prefixes the ID with a u16 length, so
// 65535 is the format ceiling; emitting that in full would push a
// session payload past the SessionV4/V6 per-type cap (64 KiB) and make
// a #16041 peer drop the connection on our own conforming frame.
// 1024 B is far above any real zone/policy name pair
// (StablePolicyRuleID is "<from>-><to>/<name>") and keeps the worst
// emitted payload at ~1.3 KiB, comfortably under the cap.
const sessionRuleIDMaxLen = 1024

func appendSessionSyncMetadataTail(payload []byte, ruleID string, handshakeState uint8, egressFold uint32, pptpCallIDs uint64, natScopeFold uint32) []byte {
	if len(ruleID) > sessionRuleIDMaxLen {
		// An over-long ID cannot ride this frame; drop it rather than
		// emit a payload the peer's per-type cap will refuse (which
		// drops the whole connection). The session still syncs; only
		// its admitting-rule identity is absent, as for a legacy peer.
		ruleID = ""
	}
	if egressFold != 0 || natScopeFold != 0 {
		var ruleIDLen [2]byte
		binary.LittleEndian.PutUint16(ruleIDLen[:], uint16(len(ruleID)))
		payload = append(payload, ruleIDLen[:]...)
		payload = append(payload, ruleID...)
		payload = append(payload, handshakeState)
		var fold [4]byte
		binary.LittleEndian.PutUint32(fold[:], egressFold)
		payload = append(payload, fold[:]...)
		if natScopeFold != 0 {
			var scopeFold [4]byte
			binary.LittleEndian.PutUint32(scopeFold[:], natScopeFold)
			payload = append(payload, scopeFold[:]...)
		}
		return appendPptpCallIDs(payload, pptpCallIDs)
	}
	if len(ruleID) != 0 || handshakeState != dataplane.TCPHandshakeStateAbsent {
		var ruleIDLen [2]byte
		binary.LittleEndian.PutUint16(ruleIDLen[:], uint16(len(ruleID)))
		payload = append(payload, ruleIDLen[:]...)
		payload = append(payload, ruleID...)
	}
	if handshakeState != dataplane.TCPHandshakeStateAbsent {
		payload = append(payload, handshakeState)
	}
	return appendPptpCallIDs(payload, pptpCallIDs)
}
func appendPptpCallIDs(payload []byte, callIDs uint64) []byte {
	if callIDs == 0 {
		return payload
	}
	var pair [8]byte
	binary.LittleEndian.PutUint64(pair[:], callIDs)
	return append(payload, pair[:]...)
}

const appTimeoutLogStatedTailLen = 9

var appTimeoutLogStatedTailMagic = [8]byte{0x00, 0xff, 'x', 'p', 'f', 'A', 'T', 'L'}

func appendAppTimeoutLogStatedMarker(payload []byte, stated bool) []byte {
	if !stated {
		return payload
	}
	payload = append(payload, appTimeoutLogStatedTailMagic[:]...)
	return append(payload, 1)
}

// stripAppTimeoutLogStatedMarker treats unknown and malformed markers as
// stamp-less. The magic makes the optional byte unambiguous beside legacy
// variable metadata and PPTP tails.
func stripAppTimeoutLogStatedMarker(payload []byte) ([]byte, bool) {
	if len(payload) < appTimeoutLogStatedTailLen {
		return payload, false
	}
	start := len(payload) - appTimeoutLogStatedTailLen
	if !bytes.Equal(payload[start:start+len(appTimeoutLogStatedTailMagic)], appTimeoutLogStatedTailMagic[:]) {
		return payload, false
	}
	flag := payload[len(payload)-1]
	if flag > 1 {
		return payload[:start], false
	}
	return payload[:start], flag == 1
}

const primaryLivenessTailLen = 9

var primaryLivenessTailMagic = [8]byte{0x00, 0xff, 'x', 'p', 'f', 'P', 'L', 'V'}

func appendPrimaryLivenessMarker(payload []byte) []byte {
	payload = append(payload, primaryLivenessTailMagic[:]...)
	return append(payload, 1)
}

func stripPrimaryLivenessMarker(payload []byte) (base []byte, primaryLiveness, valid bool) {
	if len(payload) < primaryLivenessTailLen {
		return payload, false, true
	}
	start := len(payload) - primaryLivenessTailLen
	for i, b := range primaryLivenessTailMagic {
		if payload[start+i] != b {
			return payload, false, true
		}
	}
	flag := payload[len(payload)-1]
	return payload[:start], flag == 1, flag <= 1
}

// sessionTail is the sync-only trailing field set both session value
// types carry past the fixed on-map layout, in wire order (#16173).
// SessionValue and SessionValueV6 hold every field under identical names
// and types; Nat64SnatV4 is V6-only and sits between ConfigEpoch's
// predecessors on the v6 wire (after PolicyCounterIdx, before
// ConfigEpoch) — the family encoders/decoders splice it at exactly that
// point and share everything else through this type. The local views
// below adapt each value type without defining methods on dataplane
// types.
type sessionTail struct {
	Generation          uint64
	AppTimeout          uint32
	PolicyCounterIdx    uint32
	ConfigEpoch         uint64
	RTFlowSessionID     uint64
	IngressIfaceFold    uint32
	TunnelDiscriminator uint64
	RoutingDomain       uint32
	TCPCloseClass       uint8
	InstallTableDomain  uint32
	InstallTableCheck   uint32
	FlagsHigh           uint8 // high SessionValue.Flags byte (#10227)
	SourceNatICMPValid  bool
	SourceNatICMPType   uint8
	SourceNatICMPCode   uint8
	PolicyRuleID        string
	TCPHandshakeState   uint8
	EgressIfaceFold     uint32
	PptpCallIDs         uint64
	NatScopeFold        uint32
	AppTimeoutLogStated bool
}

type sessionTailView interface {
	sessionTail() sessionTail
	setSessionTail(sessionTail)
}

type sessionValueTailView struct{ v *dataplane.SessionValue }

func (w sessionValueTailView) sessionTail() sessionTail {
	v := w.v
	return sessionTail{
		Generation: v.Generation, AppTimeout: v.AppTimeout, PolicyCounterIdx: v.PolicyCounterIdx,
		ConfigEpoch: v.ConfigEpoch, RTFlowSessionID: v.RTFlowSessionID,
		IngressIfaceFold: v.IngressIfaceFold, TunnelDiscriminator: v.TunnelDiscriminator,
		RoutingDomain: v.RoutingDomain, TCPCloseClass: v.TCPCloseClass,
		InstallTableDomain: v.InstallTableDomain, InstallTableCheck: v.InstallTableCheck,
		FlagsHigh:          byte(v.Flags >> 8),
		SourceNatICMPValid: v.SourceNatICMPValid, SourceNatICMPType: v.SourceNatICMPType,
		SourceNatICMPCode: v.SourceNatICMPCode, PolicyRuleID: v.PolicyRuleID,
		TCPHandshakeState: v.TCPHandshakeState, EgressIfaceFold: v.EgressIfaceFold,
		PptpCallIDs: v.PptpCallIDs, NatScopeFold: v.NatScopeFold,
		AppTimeoutLogStated: v.AppTimeoutLogStated,
	}
}

func (w sessionValueTailView) setSessionTail(t sessionTail) {
	v := w.v
	v.Generation, v.AppTimeout, v.PolicyCounterIdx = t.Generation, t.AppTimeout, t.PolicyCounterIdx
	v.ConfigEpoch, v.RTFlowSessionID = t.ConfigEpoch, t.RTFlowSessionID
	v.IngressIfaceFold, v.TunnelDiscriminator = t.IngressIfaceFold, t.TunnelDiscriminator
	v.RoutingDomain, v.TCPCloseClass = t.RoutingDomain, t.TCPCloseClass
	v.InstallTableDomain, v.InstallTableCheck = t.InstallTableDomain, t.InstallTableCheck
	v.Flags = (v.Flags & 0x00FF) | uint16(t.FlagsHigh)<<8
	v.SourceNatICMPValid, v.SourceNatICMPType, v.SourceNatICMPCode = t.SourceNatICMPValid, t.SourceNatICMPType, t.SourceNatICMPCode
	v.PolicyRuleID, v.TCPHandshakeState = t.PolicyRuleID, t.TCPHandshakeState
	v.EgressIfaceFold, v.PptpCallIDs, v.NatScopeFold = t.EgressIfaceFold, t.PptpCallIDs, t.NatScopeFold
	v.AppTimeoutLogStated = t.AppTimeoutLogStated
}

type sessionValueV6TailView struct{ v *dataplane.SessionValueV6 }

func (w sessionValueV6TailView) sessionTail() sessionTail {
	v := w.v
	return sessionTail{
		Generation: v.Generation, AppTimeout: v.AppTimeout, PolicyCounterIdx: v.PolicyCounterIdx,
		ConfigEpoch: v.ConfigEpoch, RTFlowSessionID: v.RTFlowSessionID,
		IngressIfaceFold: v.IngressIfaceFold, TunnelDiscriminator: v.TunnelDiscriminator,
		RoutingDomain: v.RoutingDomain, TCPCloseClass: v.TCPCloseClass,
		InstallTableDomain: v.InstallTableDomain, InstallTableCheck: v.InstallTableCheck,
		FlagsHigh:          byte(v.Flags >> 8),
		SourceNatICMPValid: v.SourceNatICMPValid, SourceNatICMPType: v.SourceNatICMPType,
		SourceNatICMPCode: v.SourceNatICMPCode, PolicyRuleID: v.PolicyRuleID,
		TCPHandshakeState: v.TCPHandshakeState, EgressIfaceFold: v.EgressIfaceFold,
		PptpCallIDs: v.PptpCallIDs, NatScopeFold: v.NatScopeFold,
		AppTimeoutLogStated: v.AppTimeoutLogStated,
	}
}

func (w sessionValueV6TailView) setSessionTail(t sessionTail) {
	v := w.v
	v.Generation, v.AppTimeout, v.PolicyCounterIdx = t.Generation, t.AppTimeout, t.PolicyCounterIdx
	v.ConfigEpoch, v.RTFlowSessionID = t.ConfigEpoch, t.RTFlowSessionID
	v.IngressIfaceFold, v.TunnelDiscriminator = t.IngressIfaceFold, t.TunnelDiscriminator
	v.RoutingDomain, v.TCPCloseClass = t.RoutingDomain, t.TCPCloseClass
	v.InstallTableDomain, v.InstallTableCheck = t.InstallTableDomain, t.InstallTableCheck
	v.Flags = (v.Flags & 0x00FF) | uint16(t.FlagsHigh)<<8
	v.SourceNatICMPValid, v.SourceNatICMPType, v.SourceNatICMPCode = t.SourceNatICMPValid, t.SourceNatICMPType, t.SourceNatICMPCode
	v.PolicyRuleID, v.TCPHandshakeState = t.PolicyRuleID, t.TCPHandshakeState
	v.EgressIfaceFold, v.PptpCallIDs, v.NatScopeFold = t.EgressIfaceFold, t.PptpCallIDs, t.NatScopeFold
	v.AppTimeoutLogStated = t.AppTimeoutLogStated
}

// encodeSessionTailPreNat64 writes the tail fields that precede the
// V6-only Nat64SnatV4 slot: Generation, AppTimeout, PolicyCounterIdx.
// encodeSessionTailPostNat64 writes the rest, in wire order, finishing
// with the variable metadata tail. A family without the Nat64 slot calls
// Pre then Post back-to-back, producing identical bytes to the previous
// hand-written ladders (pinned by TestSessionTailGoldenBytes16173).
func encodeSessionTailPreNat64(buf []byte, off int, t sessionTail) int {
	// #2170: install generation (length-gated trailing field).
	binary.LittleEndian.PutUint64(buf[off:], t.Generation)
	off += 8
	// #3301: per-application idle timeout (seconds) + per-rule hit-counter
	// handle (length-gated trailing fields). Old decoders stop after the
	// generation and ignore these; absent => 0.
	binary.LittleEndian.PutUint32(buf[off:], t.AppTimeout)
	off += 4
	binary.LittleEndian.PutUint32(buf[off:], t.PolicyCounterIdx)
	off += 4
	return off
}

func encodeSessionTailPostNat64(buf []byte, off int, t sessionTail) []byte {
	// #5274: admitting config epoch (length-gated). Old decoders stop
	// after PolicyCounterIdx (v4) / Nat64SnatV4 (v6); absent => 0.
	binary.LittleEndian.PutUint64(buf[off:], t.ConfigEpoch)
	off += 8
	// #5212: originating node's stable RT_FLOW session id (length-gated).
	binary.LittleEndian.PutUint64(buf[off:], t.RTFlowSessionID)
	off += 8
	// #7095: cluster-stable ingress-interface fold (length-gated).
	binary.LittleEndian.PutUint32(buf[off:], t.IngressIfaceFold)
	off += 4
	// #7188: tunnel session-identity discriminator (length-gated);
	// absent => 0, the RESERVED "not carried" tag.
	binary.LittleEndian.PutUint64(buf[off:], t.TunnelDiscriminator)
	off += 8
	// #7239: routing domain (length-gated). Absent => 0 (default RI).
	binary.LittleEndian.PutUint32(buf[off:], t.RoutingDomain)
	off += 4
	// #9412: TCP close class (length-gated u8 after the routing domain).
	buf[off] = t.TCPCloseClass
	off++
	// #9752: installing-table identity (domain u32 + check u32,
	// length-gated after the close class).
	binary.LittleEndian.PutUint32(buf[off:], t.InstallTableDomain)
	off += 4
	binary.LittleEndian.PutUint32(buf[off:], t.InstallTableCheck)
	off += 4
	// #10227: high SessionValue.Flags (length-gated byte).
	buf[off] = t.FlagsHigh
	off++
	// #11064: source-NAT ICMP identity; the valid byte distinguishes an
	// absent identity from (type=0, code=0).
	buf[off] = 0
	if t.SourceNatICMPValid {
		buf[off] = 1
	}
	off++
	buf[off] = t.SourceNatICMPType
	off++
	buf[off] = t.SourceNatICMPCode
	off++
	payload := appendSessionSyncMetadataTail(buf[:off], t.PolicyRuleID, t.TCPHandshakeState, t.EgressIfaceFold, t.PptpCallIDs, t.NatScopeFold)
	return appendAppTimeoutLogStatedMarker(payload, t.AppTimeoutLogStated)
}

// decodeSessionTailPreNat64 reads the tail fields preceding the V6-only
// Nat64 slot, each length-gated (absent => 0 = legacy peer). It returns
// the advanced offset; the caller splices its family-only field, then
// calls decodeSessionTailPostNat64.
func decodeSessionTailPreNat64(payload []byte, off int, t *sessionTail) int {
	// #2170: install generation (length-gated; absent → 0 = legacy peer).
	if off+8 <= len(payload) {
		t.Generation = binary.LittleEndian.Uint64(payload[off:])
		off += 8
	}
	// #3301: app timeout + policy counter (length-gated; absent → 0).
	if off+4 <= len(payload) {
		t.AppTimeout = binary.LittleEndian.Uint32(payload[off:])
		off += 4
	}
	if off+4 <= len(payload) {
		t.PolicyCounterIdx = binary.LittleEndian.Uint32(payload[off:])
		off += 4
	}
	return off
}

// decodeSessionTailPostNat64 reads the common trailing fields after the
// v6-only NAT64 slot. The optional presence marker is removed before parsing
// the legacy variable metadata tail.
func decodeSessionTailPostNat64(payload []byte, off int, t *sessionTail) {
	payload, t.AppTimeoutLogStated = stripAppTimeoutLogStatedMarker(payload)
	if off+8 <= len(payload) {
		t.ConfigEpoch = binary.LittleEndian.Uint64(payload[off:])
		off += 8
	}
	// #5212: RT_FLOW session id (length-gated; absent → 0).
	if off+8 <= len(payload) {
		t.RTFlowSessionID = binary.LittleEndian.Uint64(payload[off:])
		off += 8
	}
	// #7095: ingress-interface fold (length-gated; absent → 0).
	if off+4 <= len(payload) {
		t.IngressIfaceFold = binary.LittleEndian.Uint32(payload[off:])
		off += 4
	}
	// #7188: tunnel discriminator (length-gated; absent → 0 RESERVED).
	if off+8 <= len(payload) {
		t.TunnelDiscriminator = binary.LittleEndian.Uint64(payload[off:])
		off += 8
	}
	// #7239: routing domain (length-gated; absent => 0 default RI).
	if off+4 <= len(payload) {
		t.RoutingDomain = binary.LittleEndian.Uint32(payload[off:])
		off += 4
	}
	// #9412: close class (length-gated; absent => 0 not carried).
	if off+1 <= len(payload) {
		t.TCPCloseClass = payload[off]
		off++
	}
	// #9752 + #10227: installing-table identity, then — only after the
	// complete table trailer — the high Flags byte. A partial legacy
	// tail cannot be reinterpreted as origin bits.
	if off+8 <= len(payload) {
		t.InstallTableDomain = binary.LittleEndian.Uint32(payload[off:])
		t.InstallTableCheck = binary.LittleEndian.Uint32(payload[off+4:])
		off += 8
		if off+1 <= len(payload) {
			t.FlagsHigh = payload[off]
			off++
		}
	}
	// #11064: source-NAT ICMP identity after high Flags.
	if off+3 <= len(payload) {
		t.SourceNatICMPValid = payload[off] != 0
		t.SourceNatICMPType = payload[off+1]
		t.SourceNatICMPCode = payload[off+2]
		off += 3
	}
	// #13965: an optional final u64 carries the PPTP pair after the
	// variable metadata.
	tailEnd := len(payload)
	if t.TunnelDiscriminator>>32 == 2 && tailEnd-off >= 8 {
		callIDs := binary.LittleEndian.Uint64(payload[tailEnd-8:])
		if callIDs>>32 == 1 {
			t.PptpCallIDs = callIDs
			tailEnd -= 8
		}
	}
	if off+2 <= tailEnd {
		ruleIDLen := int(binary.LittleEndian.Uint16(payload[off : off+2]))
		off += 2
		if ruleIDLen <= tailEnd-off {
			if ruleIDLen != 0 {
				t.PolicyRuleID = string(payload[off : off+ruleIDLen])
			}
			off += ruleIDLen
			remaining := tailEnd - off
			if remaining >= 9 {
				t.TCPHandshakeState = dataplane.NormalizeTCPHandshakeState(payload[off])
				off++
				t.EgressIfaceFold = binary.LittleEndian.Uint32(payload[off:])
				t.NatScopeFold = binary.LittleEndian.Uint32(payload[off+4:])
			} else if remaining >= 5 {
				t.TCPHandshakeState = dataplane.NormalizeTCPHandshakeState(payload[off])
				off++
				t.EgressIfaceFold = binary.LittleEndian.Uint32(payload[off:])
			} else if remaining > 0 {
				t.TCPHandshakeState = dataplane.NormalizeTCPHandshakeState(payload[off])
			}
		}
	}
}

// PurgeRetirementOnly is the one cluster-owned interpretation of the
// userspace purge-retirement marker. Daemon delta sinks use this pure
// predicate before handing a close to QueueDeleteV4/V6; keeping the bit
// interpretation here gives the sink-to-cluster seam an observable contract
// instead of four package-private bit expressions.
func PurgeRetirementOnly(logFlags uint8) bool {
	return logFlags&dataplane.LogFlagPurgeRetirementOnly != 0
}

// encodeDeleteV4 emits a bare delete message for a v4 session key (25-byte
// payload: 16-byte 5-tuple + #2170 generation + #9752 forward-only marker).
// Bare layout is frozen: scoped deletes use encodeDeleteScopedV4, which
// appends the #10512 tail only when scoped, so these bytes never change.
func encodeDeleteV4(key dataplane.SessionKey, gen uint64, forwardOnly bool) []byte {
	return encodeDeleteScopedV4(key, gen, forwardOnly, 0, 0)
}

// encodeDeleteScopedV4 emits a delete with the #10512 scoped tail:
// routing_domain u32 + expected_rt_flow_session_id u64 after the forwardOnly
// byte (v4 payload 37 bytes). Appended ONLY when scoped (domain or id
// nonzero); bare deletes stay 25 bytes so legacy bytes are untouched. Old
// decoders stop after forwardOnly (length-tolerant, same discipline as the
// #2170 generation and #9752 marker); new decoders read the tail only at
// full length. A scoped delete is never sent to a peer that did not
// advertise the capability — see suppressScopedDeleteForIncapablePeer.
func encodeDeleteScopedV4(key dataplane.SessionKey, gen uint64, forwardOnly bool, domain uint32, expectedID uint64) []byte {
	size := 25
	if domain != 0 || expectedID != 0 {
		size = 37
	}
	hdr := make([]byte, syncHeaderSize+size)
	copy(hdr[:4], syncMagic[:])
	hdr[4] = syncMsgDeleteV4
	binary.LittleEndian.PutUint32(hdr[8:12], uint32(size))
	off := syncHeaderSize
	copy(hdr[off:], key.SrcIP[:])
	off += 4
	copy(hdr[off:], key.DstIP[:])
	off += 4
	binary.LittleEndian.PutUint16(hdr[off:], key.SrcPort)
	off += 2
	binary.LittleEndian.PutUint16(hdr[off:], key.DstPort)
	off += 2
	hdr[off] = key.Protocol
	off += 4 // 5-tuple block is 16 bytes total (1 proto byte + 3 pad)
	binary.LittleEndian.PutUint64(hdr[off:], gen)
	off += 8
	if forwardOnly {
		hdr[off] = 1
	}
	off++
	if size == 37 {
		binary.LittleEndian.PutUint32(hdr[off:], domain)
		binary.LittleEndian.PutUint64(hdr[off+4:], expectedID)
	}
	return hdr
}

// encodeDeleteV6 is the bare v6 twin of encodeDeleteV4 (49-byte payload,
// frozen); scoped deletes use encodeDeleteScopedV6.
func encodeDeleteV6(key dataplane.SessionKeyV6, gen uint64, forwardOnly bool) []byte {
	return encodeDeleteScopedV6(key, gen, forwardOnly, 0, 0)
}

// encodeDeleteScopedV6 is the v6 twin of encodeDeleteScopedV4: scoped tail
// after the forwardOnly byte (v6 payload 61 bytes), appended only when
// scoped; bare deletes stay 49 bytes.
func encodeDeleteScopedV6(key dataplane.SessionKeyV6, gen uint64, forwardOnly bool, domain uint32, expectedID uint64) []byte {
	size := 49
	if domain != 0 || expectedID != 0 {
		size = 61
	}
	hdr := make([]byte, syncHeaderSize+size)
	copy(hdr[:4], syncMagic[:])
	hdr[4] = syncMsgDeleteV6
	binary.LittleEndian.PutUint32(hdr[8:12], uint32(size))
	off := syncHeaderSize
	copy(hdr[off:], key.SrcIP[:])
	off += 16
	copy(hdr[off:], key.DstIP[:])
	off += 16
	binary.LittleEndian.PutUint16(hdr[off:], key.SrcPort)
	off += 2
	binary.LittleEndian.PutUint16(hdr[off:], key.DstPort)
	off += 2
	hdr[off] = key.Protocol
	off += 4 // 5-tuple block is 40 bytes total (1 proto byte + 3 pad)
	binary.LittleEndian.PutUint64(hdr[off:], gen)
	off += 8
	if forwardOnly {
		hdr[off] = 1
	}
	off++
	if size == 61 {
		binary.LittleEndian.PutUint32(hdr[off:], domain)
		binary.LittleEndian.PutUint64(hdr[off+4:], expectedID)
	}
	return hdr
}

// parseDeleteV4Wire is the ONE parser for a v4 delete payload: the read loop
// (sync_conn_read.go) and the test seam (TakeQueuedMessageForTesting) both
// call it, so a layout change cannot drift one past the other. Length gates
// mirror the encoder: 16-byte 5-tuple required, #2170 generation at [16:24]
// when present (absent on a legacy peer → 0 → unconditional delete in the
// apply guard), #9752 forward-only marker at [24] when present (absent keeps
// the historical derive-and-retract behavior), #10512 scoped tail at full
// 37-byte length (domain [25:29], expected id [29:37]). The scoped bit
// derives from LENGTH, never content; gap lengths (26-36) and a full tail
// with zero expected id (no incarnation to match — corrupt or hostile)
// fail closed (ok=false), never reclassify as bare.
func parseDeleteV4Wire(payload []byte) (key dataplane.SessionKey, gen uint64, forwardOnly bool, domain uint32, expectedID uint64, scoped bool, ok bool) {
	if len(payload) < 16 {
		return key, 0, false, 0, 0, false, false
	}
	copy(key.SrcIP[:], payload[0:4])
	copy(key.DstIP[:], payload[4:8])
	key.SrcPort = binary.LittleEndian.Uint16(payload[8:10])
	key.DstPort = binary.LittleEndian.Uint16(payload[10:12])
	key.Protocol = payload[12]
	if len(payload) >= 24 {
		gen = binary.LittleEndian.Uint64(payload[16:24])
	}
	forwardOnly = len(payload) >= 25 && payload[24] != 0
	if len(payload) >= 26 && len(payload) < 37 {
		// Gap lengths are neither bare nor scoped: a truncated scoped
		// tail must fail closed, never decode as an unconditional bare
		// delete (the §1 downgrade ban). The encoder never emits them.
		return key, 0, false, 0, 0, false, false
	}
	if len(payload) >= 37 {
		scoped = true
		domain = binary.LittleEndian.Uint32(payload[25:29])
		expectedID = binary.LittleEndian.Uint64(payload[29:37])
		if expectedID == 0 {
			return key, 0, false, 0, 0, false, false
		}
	}
	return key, gen, forwardOnly, domain, expectedID, scoped, true
}

// parseDeleteV6Wire is the v6 twin of parseDeleteV4Wire: 40-byte 5-tuple
// required, generation at [40:48] when present, forward-only marker at [48],
// #10512 scoped tail at full 61-byte length (domain [49:53], expected id
// [53:61]). Scoped bit from length; gaps (50-60) and zero-id full tails
// fail closed, never reclassify as bare.
func parseDeleteV6Wire(payload []byte) (key dataplane.SessionKeyV6, gen uint64, forwardOnly bool, domain uint32, expectedID uint64, scoped bool, ok bool) {
	if len(payload) < 40 {
		return key, 0, false, 0, 0, false, false
	}
	copy(key.SrcIP[:], payload[0:16])
	copy(key.DstIP[:], payload[16:32])
	key.SrcPort = binary.LittleEndian.Uint16(payload[32:34])
	key.DstPort = binary.LittleEndian.Uint16(payload[34:36])
	key.Protocol = payload[36]
	if len(payload) >= 48 {
		gen = binary.LittleEndian.Uint64(payload[40:48])
	}
	forwardOnly = len(payload) >= 49 && payload[48] != 0
	if len(payload) >= 50 && len(payload) < 61 {
		// v6 twin of the gap fail-closed above.
		return key, 0, false, 0, 0, false, false
	}
	if len(payload) >= 61 {
		scoped = true
		domain = binary.LittleEndian.Uint32(payload[49:53])
		expectedID = binary.LittleEndian.Uint64(payload[53:61])
		if expectedID == 0 {
			return key, 0, false, 0, 0, false, false
		}
	}
	return key, gen, forwardOnly, domain, expectedID, scoped, true
}

// keepSyncedALGTypeConsistent retains a transmitted tag only when its service
// port is in the direction-appropriate slot. ALG disable state is not carried
// in session sync, so a zero tag remains zero; an unknown future type is
// preserved. This clears source-port-only tags from older peers on the standby.
func keepSyncedALGTypeConsistent(protocol uint8, srcPort, dstPort uint16, isReverse, algType uint8) uint8 {
	if algType == 0 || algType > 3 {
		return algType
	}
	servicePort := dstPort
	if isReverse != 0 {
		servicePort = srcPort
	}
	switch {
	case protocol == 17 && servicePort == 53 && algType == 3:
		return algType
	case protocol == 6 && servicePort == 21 && algType == 1:
		return algType
	case (protocol == 6 || protocol == 17) && servicePort == 5060 && algType == 2:
		return algType
	default:
		return 0
	}
}

// decodeSessionV4Payload decodes a v4 session from wire format. It returns the
// decoded key, value, and an ok flag. The layout must match encodeSessionV4Payload.
func decodeSessionV4Payload(payload []byte) (dataplane.SessionKey, dataplane.SessionValue, bool) {
	var key dataplane.SessionKey
	var val dataplane.SessionValue
	basePayload, primaryLiveness, markerValid := stripPrimaryLivenessMarker(payload)
	if !markerValid {
		return key, val, false
	}
	payload = basePayload

	if len(payload) < 16 {
		return key, val, false
	}
	off := 0
	copy(key.SrcIP[:], payload[off:off+4])
	off += 4
	copy(key.DstIP[:], payload[off:off+4])
	off += 4
	key.SrcPort = binary.LittleEndian.Uint16(payload[off:])
	off += 2
	key.DstPort = binary.LittleEndian.Uint16(payload[off:])
	off += 2
	key.Protocol = payload[off]
	off += 4
	if off+8 > len(payload) {
		return key, val, false
	}
	val.State = payload[off]
	off++
	// #5460/#10227: the fixed-offset byte carries bits 0-7; the optional
	// trailing byte after the complete extension trailer restores bits 8-15.
	val.Flags = uint16(payload[off])
	off++
	val.TCPState = payload[off]
	off++
	val.IsReverse = payload[off]
	off += 5
	// #7175: a payload that stops here is MALFORMED, not a legacy peer. This
	// block carries SessionID, PolicyID, both zone ids and all four NAT fields
	// — the values the session MEANS — and no encoder version has ever omitted
	// them (every length-gated extension sits after the counters block; see
	// encodeSessionV4Payload). Accepting a short read here returned ok=true with
	// all of them left at ZERO, and zero is not "missing": these are values the
	// standby installs and carries, and they become live forwarding state on the
	// next failover.
	//
	// CORRECTION (was wrong in the original #7175 comment): this used to cite
	// #6682 for the claim that zone id 0 against zone id 0 is matched by a
	// `from-zone any to-zone any permit` rule with no zone guard. TWO mechanisms make it false, and both
	// predate #7175: #3110 fenced every rule tier against zone 0, so a wildcard
	// never reaches a zero pair in the first place, and #6682 then made an unzoned
	// INGRESS an explicit deny before the implicit default. `policy.rs`'s own
	// comment records the first — the rule-tier block "is skipped entirely when
	// either zone id is 0, which correctly stops every rule tier ... from
	// matching". The claim I cited was the PROBLEM STATEMENT of a closed issue.
	//
	// The corrected version was already written down in this repo, at
	// compiler_wireguard_plaintext_warn_5618_test.go, before I asserted the
	// superseded one.
	//
	// The fix stands on its own terms without it: a decoder must not report
	// success for input it did not decode, and installing a session whose
	// identity, policy attribution and NAT translation are all fabricated zeros
	// is wrong state regardless of what any one downstream consumer then does
	// with it. What is NOT established — and must not be asserted without
	// measuring — is whether an installed zero-zone session's subsequent packets
	// re-enter policy evaluation at all or take a session fast path.
	if off+48 > len(payload) {
		return key, val, false
	}
	val.SessionID = binary.LittleEndian.Uint64(payload[off:])
	off += 8
	val.Created = binary.LittleEndian.Uint64(payload[off:])
	off += 8
	val.LastSeen = binary.LittleEndian.Uint64(payload[off:])
	off += 8
	val.Timeout = binary.LittleEndian.Uint32(payload[off:])
	off += 4
	val.PolicyID = binary.LittleEndian.Uint32(payload[off:])
	off += 4
	val.IngressZone = binary.LittleEndian.Uint16(payload[off:])
	off += 2
	val.EgressZone = binary.LittleEndian.Uint16(payload[off:])
	off += 2
	val.NATSrcIP = binary.LittleEndian.Uint32(payload[off:])
	off += 4
	val.NATDstIP = binary.LittleEndian.Uint32(payload[off:])
	off += 4
	val.NATSrcPort = binary.LittleEndian.Uint16(payload[off:])
	off += 2
	val.NATDstPort = binary.LittleEndian.Uint16(payload[off:])
	off += 2
	if off+32 > len(payload) {
		return key, val, true
	}
	val.FwdPackets = binary.LittleEndian.Uint64(payload[off:])
	off += 8
	val.FwdBytes = binary.LittleEndian.Uint64(payload[off:])
	off += 8
	val.RevPackets = binary.LittleEndian.Uint64(payload[off:])
	off += 8
	val.RevBytes = binary.LittleEndian.Uint64(payload[off:])
	off += 8
	if off+16 <= len(payload) {
		copy(val.ReverseKey.SrcIP[:], payload[off:off+4])
		off += 4
		copy(val.ReverseKey.DstIP[:], payload[off:off+4])
		off += 4
		val.ReverseKey.SrcPort = binary.LittleEndian.Uint16(payload[off:])
		off += 2
		val.ReverseKey.DstPort = binary.LittleEndian.Uint16(payload[off:])
		off += 2
		val.ReverseKey.Protocol = payload[off]
		off += 4
	}
	if off+2 <= len(payload) {
		// #11672: older peers may tag a forward flow because its client source
		// port is the ALG service port. Revalidate the byte against the session
		// direction before installing it on this HA node.
		val.ALGType = keepSyncedALGTypeConsistent(
			key.Protocol, key.SrcPort, key.DstPort, val.IsReverse, payload[off],
		)
		off++
		val.LogFlags = payload[off]
		off++
		if off+2 <= len(payload) {
			val.AppID = config.AssignedAppID(binary.LittleEndian.Uint16(payload[off:]))
		}
		off += 2
	}
	if off+20 <= len(payload) {
		val.FibIfindex = binary.LittleEndian.Uint32(payload[off:])
		off += 4
		val.FibVlanID = binary.LittleEndian.Uint16(payload[off:])
		off += 2
		copy(val.FibDmac[:], payload[off:off+6])
		off += 6
		copy(val.FibSmac[:], payload[off:off+6])
		off += 6
		val.FibGen = binary.LittleEndian.Uint16(payload[off:])
		off += 2
	}
	var tail sessionTail
	off = decodeSessionTailPreNat64(payload, off, &tail)
	decodeSessionTailPostNat64(payload, off, &tail)
	val.PrimaryLiveness = primaryLiveness

	sessionValueTailView{&val}.setSessionTail(tail)
	return key, val, true
}

// decodeSessionV6Payload decodes a v6 session from wire format. It returns the
// decoded key, value, and an ok flag. The layout must match encodeSessionV6Payload.
func decodeSessionV6Payload(payload []byte) (dataplane.SessionKeyV6, dataplane.SessionValueV6, bool) {
	var key dataplane.SessionKeyV6
	var val dataplane.SessionValueV6
	basePayload, primaryLiveness, markerValid := stripPrimaryLivenessMarker(payload)
	if !markerValid {
		return key, val, false
	}
	payload = basePayload

	if len(payload) < 40 {
		return key, val, false
	}
	off := 0
	copy(key.SrcIP[:], payload[off:off+16])
	off += 16
	copy(key.DstIP[:], payload[off:off+16])
	off += 16
	key.SrcPort = binary.LittleEndian.Uint16(payload[off:])
	off += 2
	key.DstPort = binary.LittleEndian.Uint16(payload[off:])
	off += 2
	key.Protocol = payload[off]
	off += 4
	if off+8 > len(payload) {
		return key, val, false
	}
	val.State = payload[off]
	off++
	// #5460/#10227: the fixed-offset byte carries bits 0-7; the optional
	// trailing byte after the complete extension trailer restores bits 8-15.
	val.Flags = uint16(payload[off])
	off++
	val.TCPState = payload[off]
	off++
	val.IsReverse = payload[off]
	off += 5
	// #7175: mandatory — see decodeSessionV4Payload for the reasoning. SessionID,
	// PolicyID and both zone ids; a short read here zeroed every one of them and
	// still reported success.
	if off+48 > len(payload) {
		return key, val, false
	}
	val.SessionID = binary.LittleEndian.Uint64(payload[off:])
	off += 8
	val.Created = binary.LittleEndian.Uint64(payload[off:])
	off += 8
	val.LastSeen = binary.LittleEndian.Uint64(payload[off:])
	off += 8
	val.Timeout = binary.LittleEndian.Uint32(payload[off:])
	off += 4
	val.PolicyID = binary.LittleEndian.Uint32(payload[off:])
	off += 4
	val.IngressZone = binary.LittleEndian.Uint16(payload[off:])
	off += 2
	val.EgressZone = binary.LittleEndian.Uint16(payload[off:])
	off += 2
	// #7175: mandatory. v6 gives NAT its own block because the addresses are 16
	// bytes; it is the same forwarding-semantic data the v4 48-byte block carries
	// inline, so it gets the same treatment. A short read here left the session
	// with no NAT translation while reporting success.
	if off+36 > len(payload) {
		return key, val, false
	}
	copy(val.NATSrcIP[:], payload[off:off+16])
	off += 16
	copy(val.NATDstIP[:], payload[off:off+16])
	off += 16
	val.NATSrcPort = binary.LittleEndian.Uint16(payload[off:])
	off += 2
	val.NATDstPort = binary.LittleEndian.Uint16(payload[off:])
	off += 2
	if off+32 > len(payload) {
		return key, val, true
	}
	val.FwdPackets = binary.LittleEndian.Uint64(payload[off:])
	off += 8
	val.FwdBytes = binary.LittleEndian.Uint64(payload[off:])
	off += 8
	val.RevPackets = binary.LittleEndian.Uint64(payload[off:])
	off += 8
	val.RevBytes = binary.LittleEndian.Uint64(payload[off:])
	off += 8
	if off+40 <= len(payload) {
		copy(val.ReverseKey.SrcIP[:], payload[off:off+16])
		off += 16
		copy(val.ReverseKey.DstIP[:], payload[off:off+16])
		off += 16
		val.ReverseKey.SrcPort = binary.LittleEndian.Uint16(payload[off:])
		off += 2
		val.ReverseKey.DstPort = binary.LittleEndian.Uint16(payload[off:])
		off += 2
		val.ReverseKey.Protocol = payload[off]
		off += 4
	}
	if off+2 <= len(payload) {
		// #11672: v6 mirrors the v4 direction-aware ALG tag check.
		val.ALGType = keepSyncedALGTypeConsistent(
			key.Protocol, key.SrcPort, key.DstPort, val.IsReverse, payload[off],
		)
		off++
		val.LogFlags = payload[off]
		off++
		if off+2 <= len(payload) {
			val.AppID = config.AssignedAppID(binary.LittleEndian.Uint16(payload[off:]))
		}
		off += 2
	}
	if off+20 <= len(payload) {
		val.FibIfindex = binary.LittleEndian.Uint32(payload[off:])
		off += 4
		val.FibVlanID = binary.LittleEndian.Uint16(payload[off:])
		off += 2
		copy(val.FibDmac[:], payload[off:off+6])
		off += 6
		copy(val.FibSmac[:], payload[off:off+6])
		off += 6
		val.FibGen = binary.LittleEndian.Uint16(payload[off:])
		off += 2
	}
	var tail sessionTail
	off = decodeSessionTailPreNat64(payload, off, &tail)
	// #4565: NAT64 translated pool SOURCE (length-gated; absent => all-zero =
	// not NAT64, the rolling-upgrade-safe default from a legacy peer).
	if off+4 <= len(payload) {
		copy(val.Nat64SnatV4[:], payload[off:off+4])
		off += 4
	}
	decodeSessionTailPostNat64(payload, off, &tail)
	sessionValueV6TailView{&val}.setSessionTail(tail)
	val.PrimaryLiveness = primaryLiveness
	return key, val, true

}

// encodeIPsecSAPayload encodes a list of IPsec SA names (child SA names; the IKE
// connection name only for an IKE SA with no child yet, #9511) as
// newline-separated bytes.
func encodeIPsecSAPayload(names []string) []byte {
	if len(names) == 0 {
		return nil
	}
	joined := ""
	for i, name := range names {
		if i > 0 {
			joined += "\n"
		}
		joined += name
	}
	return []byte(joined)
}

// Bounds on a peer-supplied IPsec SA full set (#9061).
//
// The only bound in the chain was the 16 MiB frame ceiling in sync_conn_read.go,
// and the old decoder was `strings.Split(string(payload), "\n")`. Measured at
// the ceiling:
//
//	16 MiB of "\n"    -> 16,777,217 parts, 272.1 MB transient, 0 names retained
//	16 MiB of "a\n"   -> 8,388,609 parts,  674.8 MB transient, 128 MB RETAINED
//
// The retained set is the sharper end, twice over. Every one-byte name produced
// by strings.Split is a SUBSTRING sharing the payload's backing array, so the
// whole 16 MiB stays reachable for as long as any name does. And
// reinitiateIPsecSAs iterates the retained set ON TAKEOVER, calling
// InitiateConnection per name -- 8.4 M exec-shaped calls on the failover path,
// so the cost lands exactly when the cluster is least able to absorb it.
//
// The listener binds the fabric address and HMAC verification runs before this,
// so a keyed cluster requires authentication on new connections. A stream
// admitted before keying remains a pass-through only during its bounded
// #10717 in-place-upgrade grace; a stream that never authenticates is closed.
const (
	// maxIPsecSANames bounds the element count. A chassis carrying more than
	// four thousand IPsec connections is far outside what this product targets,
	// and the sender is the peer's own live SA list -- not a set an operator
	// grows by accident.
	maxIPsecSANames = 4096
	// maxIPsecSANameLen bounds one name. strongSwan connection names are
	// identifiers; 256 bytes is well past any real one and stops a single
	// enormous "name" standing in for the element bound.
	maxIPsecSANameLen = 256
)

// decodeIPsecSAPayload decodes a newline-separated list of IPsec connection
// names, and reports whether the frame is malformed.
//
// MALFORMED MEANS REFUSE, NOT TRUNCATE, and the arm beside this one in
// sync_conn_read.go already states why for its own full set: "a full set
// REPLACES, so installing a stale or truncated one is worse than installing
// nothing." A truncated SA set would make the standby reinitiate a SUBSET on
// takeover and look like it succeeded. Keeping the previous set is the
// recoverable outcome -- the next good frame replaces it.
//
// Each name is COPIED. strings.Split would hand back substrings of the payload,
// so a single retained one-byte name pins the entire frame; scanning and
// converting per name is what makes the retained size proportional to the names
// rather than to the frame.
func decodeIPsecSAPayload(payload []byte) ([]string, bool) {
	if len(payload) == 0 {
		return nil, false
	}
	var names []string
	for len(payload) > 0 {
		line := payload
		if i := bytes.IndexByte(payload, '\n'); i >= 0 {
			line, payload = payload[:i], payload[i+1:]
		} else {
			payload = nil
		}
		if len(line) == 0 {
			continue
		}
		if len(line) > maxIPsecSANameLen {
			return nil, true
		}
		if len(names) >= maxIPsecSANames {
			return nil, true
		}
		// string(line) copies; the frame's backing array is not retained.
		names = append(names, string(line))
	}
	return names, false
}

// --- #3931 config-sync generation wire codec ------------------------------
//
// The config-sync payload historically was the raw UTF-8 config text with no
// framing. #3931 appends a monotonic config generation so the receiver can
// order a rapid commit pair (C1 then C2) and refuse a reordered older config.
// Because the config text is arbitrary bytes (no fixed layout to length-gate a
// leading field against), the generation is carried as a TRAILING framing:
//
//	[config text bytes][configGenMagic (8)][gen (uint64 LE, 8)]
//
// A NEW receiver (decodeConfigPayload) detects the magic at the tail and peels
// off the trailing 16 bytes; a payload without the magic is a LEGACY sender's
// raw config text and decodes with gen=0 (applied unconditionally, preserving
// the pre-#3931 behavior). The magic bytes are deliberately non-printable so
// they cannot collide with real Junos config text. NOTE the one asymmetric
// direction: a NEW sender's framed payload reaching a LEGACY receiver (only
// possible in the brief mixed-version ISSU window) is treated by that old
// receiver as config text with 16 trailing binary bytes, which its Junos
// parser rejects — the config-sync apply fails and the old node retains its
// current config (fail-safe, no crash, no divergence worse than today). This
// is why #3931 does NOT bump SessionSyncWireVersion: that gate governs whether
// SESSIONS sync at all across a mixed pair, and bumping it would break session
// sync for the whole mixed-base window (the #2239 lesson). Config-gen is
// additive and self-detecting via the magic.
var configGenMagic = [8]byte{0x00, 0xff, 'x', 'p', 'f', 'C', 'G', 0x00}
var configAncestryMagic = [8]byte{0x00, 0xff, 'x', 'p', 'f', 'A', 'N', 0x00}

const maxConfigAncestryPayload = 64 << 10

func encodeConfigPayload(configText string, gen uint64) []byte {
	return encodeConfigPayloadWithAncestry(configText, gen, nil)
}

func encodeConfigPayloadWithAncestry(
	configText string,
	gen uint64,
	ancestry []configstore.RenameDescriptor,
) []byte {
	buf := make([]byte, 0, len(configText)+16)
	buf = append(buf, configText...)
	buf = append(buf, configGenMagic[:]...)
	buf = binary.LittleEndian.AppendUint64(buf, gen)
	if len(ancestry) > 0 {
		raw, err := json.Marshal(ancestry)
		if err == nil && len(raw) <= maxConfigAncestryPayload {
			buf = append(buf, configAncestryMagic[:]...)
			buf = binary.LittleEndian.AppendUint32(buf, uint32(len(raw)))
			buf = append(buf, raw...)
		}
	}
	return buf
}

func decodeConfigPayload(payload []byte) (configText string, gen uint64) {
	configText, gen, _ = decodeConfigPayloadWithAncestry(payload)
	return configText, gen
}

func decodeConfigPayloadWithAncestry(
	payload []byte,
) (configText string, gen uint64, ancestry []configstore.RenameDescriptor) {
	if len(payload) >= len(configAncestryMagic)+4 {
		magicAt := bytes.LastIndex(payload, configAncestryMagic[:])
		if magicAt >= 0 && magicAt+len(configAncestryMagic)+4 <= len(payload) {
			n := int(binary.LittleEndian.Uint32(payload[magicAt+len(configAncestryMagic):]))
			start := magicAt + len(configAncestryMagic) + 4
			if n <= maxConfigAncestryPayload && n >= 0 && start+n == len(payload) {
				var decoded []configstore.RenameDescriptor
				if json.Unmarshal(payload[start:start+n], &decoded) == nil {
					ancestry = decoded
				}
			}
			// A malformed sidecar must not hide the valid generation trailer
			// before it. The magic is non-printable and cannot occur in normal
			// config text, so strip the candidate sidecar even when its JSON or
			// length is invalid and continue decoding the older framing.
			payload = payload[:magicAt]
		}
	}
	if len(payload) >= 16 && bytes.Equal(payload[len(payload)-16:len(payload)-8], configGenMagic[:]) {
		gen = binary.LittleEndian.Uint64(payload[len(payload)-8:])
		payload = payload[:len(payload)-16]
	}
	return string(payload), gen, ancestry
}

// --- #5706 full-set state-sync ordering wire codec ------------------------
//
// IPsec SA and DHCP-server lease sync are FULL-SET pushes: each message
// REPLACES the peer's held set wholesale. Two fabric receiveLoops
// (conn0/conn1) process a peer's frames concurrently, so a full-set can be
// delivered OUT OF ORDER across the redundant streams — a stale older set
// could then overwrite a newer one (a state REGRESSION). To order them, each
// full-set carries a trailing (incarnation, seq) framing analogous to the
// #3931 config-generation trailer:
//
//	[ base payload ][ fullSetSeqMagic (8) ][ incarnation (8 LE) ][ seq (8 LE) ]
//
// incarnation is the SENDER's process epoch (constant for a boot; a restart
// draws a fresh one); seq is a per-type strictly-monotonic counter. The
// receiver admits only a strictly-newer (incarnation, seq) per stream and
// drops a stale reorder (see fullSetSeqGuard).
//
// Backward compatibility (mixed-version ISSU): the trailer is ADDITIVE and
// self-detecting via the magic, so NO SessionSyncWireVersion bump — the same
// reasoning as #2239/#3931 (bumping it would make the #1930 mixed-base gate
// refuse SESSION sync across the pair). A legacy sender emits no trailer, so
// stripFullSetSeq returns (base, 0, 0) and the guard accept-always for that
// peer (a zero incarnation/seq is the legacy sentinel). New sender -> old
// receiver: the DHCP lease decoder reads exactly its record count and IGNORES
// the trailing bytes (fully clean).
//
// The IPsec name payload is newline-JOINED with no terminator, so gluing the
// trailer directly onto it would FUSE the 24-byte trailer onto the LAST
// connection name — an old newline-decoder (no stripFullSetSeq) would recover a
// corrupted final name it can no longer `swanctl --initiate`, silently dropping
// the last tunnel on a mixed-version ISSU takeover. To avoid that, the IPsec
// full-set inserts a single '\n' DELIMITER between the name list and the
// trailer (appendIPsecFullSetSeq): the old decoder then sees the trailer as a
// SEPARATE trailing element (a bogus name it merely warns it cannot initiate —
// harmless) and EVERY real SA name decodes cleanly. A new receiver strips the
// trailer (stripFullSetSeq) and the delimiter (stripIPsecFullSetDelim), so a
// new->new roundtrip decodes to exactly the sent names with no trailing empty
// name. DHCP keeps the delimiter-free appendFullSetSeq (binary count-prefixed;
// its old decoder already ignores the trailer). All of this is confined to the
// brief mixed-version window and self-heals once both nodes are upgraded.
var fullSetSeqMagic = [8]byte{0x00, 0xff, 'x', 'p', 'f', 'F', 'S', 0x00}

const fullSetSeqTrailerLen = 8 + 8 + 8 // magic + incarnation + seq

// appendFullSetSeq appends the (incarnation, seq) ordering trailer to a
// full-set payload. incarnation and seq MUST both be nonzero on a real sender
// so the receiver never mistakes a stamped frame for a legacy one.
func appendFullSetSeq(base []byte, incarnation, seq uint64) []byte {
	out := make([]byte, 0, len(base)+fullSetSeqTrailerLen)
	out = append(out, base...)
	out = append(out, fullSetSeqMagic[:]...)
	out = binary.LittleEndian.AppendUint64(out, incarnation)
	out = binary.LittleEndian.AppendUint64(out, seq)
	return out
}

// stripFullSetSeq splits a full-set payload into its base bytes and the
// trailing (incarnation, seq). A payload WITHOUT the trailer (a legacy
// pre-#5706 sender) yields the whole payload as base and (0, 0), which the
// guard treats as accept-always.
func stripFullSetSeq(payload []byte) (base []byte, incarnation, seq uint64) {
	n := len(payload)
	if n >= fullSetSeqTrailerLen &&
		bytes.Equal(payload[n-fullSetSeqTrailerLen:n-16], fullSetSeqMagic[:]) {
		incarnation = binary.LittleEndian.Uint64(payload[n-16 : n-8])
		seq = binary.LittleEndian.Uint64(payload[n-8:])
		return payload[:n-fullSetSeqTrailerLen], incarnation, seq
	}
	return payload, 0, 0
}

// dhcpLeaseSnapshotMagic marks the #10170 authority trailer. It sits BEFORE
// the existing full-set sequence trailer so pre-#10170 receivers still decode
// every length-prefixed lease and ignore both trailing fields.
var dhcpLeaseSnapshotMagic = [8]byte{0x00, 0xff, 'x', 'p', 'f', 'D', 'H', 'A'}
var dhcpLeaseSnapshotEndMagic = [8]byte{0x00, 0xff, 'x', 'p', 'f', 'D', 'H', 'Z'}

func appendDHCPLeaseSnapshotMeta(base []byte, snapshot dhcpserver.LeaseSyncSnapshot) []byte {
	scopes := make([]dhcpserver.LeaseScopeAuthority, 0, len(snapshot.Scopes))
	for _, scope := range snapshot.Scopes {
		if len(scope.CIDR) <= 0xffff {
			scopes = append(scopes, scope)
		}
	}
	meta := make([]byte, 0, 32)
	meta = append(meta, dhcpLeaseSnapshotMagic[:]...)
	meta = binary.LittleEndian.AppendUint64(meta, snapshot.Generation)
	meta = binary.LittleEndian.AppendUint32(meta, uint32(len(scopes)))
	for _, scope := range scopes {
		meta = append(meta, byte(scope.Family))
		var flags byte
		if scope.Served {
			flags |= 1
		}
		if scope.Applied {
			flags |= 2
		}
		meta = append(meta, flags)
		meta = binary.LittleEndian.AppendUint16(meta, uint16(len(scope.CIDR)))
		meta = binary.LittleEndian.AppendUint32(meta, uint32(int32(scope.RGID)))
		meta = binary.LittleEndian.AppendUint64(meta, scope.Generation)
		meta = append(meta, scope.CIDR...)
	}
	out := make([]byte, 0, len(base)+len(meta)+12)
	out = append(out, base...)
	out = append(out, meta...)
	out = binary.LittleEndian.AppendUint32(out, uint32(len(meta)))
	out = append(out, dhcpLeaseSnapshotEndMagic[:]...)
	return out
}

// stripDHCPLeaseSnapshotMeta removes and decodes the optional authority
// trailer. present=false is a legacy frame; present=true, valid=false is a
// malformed authority frame that must not replace the held set. The
// length+end-marker envelope is parsed from the end so bytes in lease fields
// cannot be mistaken for a trailer marker.
func stripDHCPLeaseSnapshotMeta(payload []byte) (base []byte, snapshot dhcpserver.LeaseSyncSnapshot, present, valid bool) {
	const envelope = 4 + 8
	if len(payload) < envelope ||
		!bytes.Equal(payload[len(payload)-8:], dhcpLeaseSnapshotEndMagic[:]) {
		return payload, dhcpserver.LeaseSyncSnapshot{}, false, true
	}
	metaLen := int(binary.LittleEndian.Uint32(payload[len(payload)-12 : len(payload)-8]))
	metaStart := len(payload) - envelope - metaLen
	if metaLen < 20 || metaStart < 0 || metaStart+metaLen > len(payload) ||
		!bytes.Equal(payload[metaStart:metaStart+8], dhcpLeaseSnapshotMagic[:]) {
		return nil, dhcpserver.LeaseSyncSnapshot{}, true, false
	}
	meta := payload[metaStart : metaStart+metaLen]
	off := 8
	snapshot.Generation = binary.LittleEndian.Uint64(meta[off:])
	off += 8
	count := int(binary.LittleEndian.Uint32(meta[off:]))
	off += 4
	if snapshot.Generation == 0 || count > (len(meta)-off)/16 {
		return nil, dhcpserver.LeaseSyncSnapshot{}, true, false
	}
	scopes := make([]dhcpserver.LeaseScopeAuthority, 0, count)
	seen := make(map[string]struct{}, count)
	for range count {
		if off+16 > len(meta) {
			return nil, dhcpserver.LeaseSyncSnapshot{}, true, false
		}
		family := int(meta[off])
		flags := meta[off+1]
		cidrLen := int(binary.LittleEndian.Uint16(meta[off+2:]))
		rgID := int(int32(binary.LittleEndian.Uint32(meta[off+4:])))
		generation := binary.LittleEndian.Uint64(meta[off+8:])
		off += 16
		if family != 4 && family != 6 || flags&^byte(3) != 0 ||
			rgID < 0 || generation != snapshot.Generation ||
			cidrLen == 0 || cidrLen > len(meta)-off {
			return nil, dhcpserver.LeaseSyncSnapshot{}, true, false
		}
		cidr := string(meta[off : off+cidrLen])
		_, network, err := net.ParseCIDR(cidr)
		if err != nil || network.String() != cidr ||
			(family == 4) != (network.IP.To4() != nil) {
			return nil, dhcpserver.LeaseSyncSnapshot{}, true, false
		}
		key := fmt.Sprintf("%d|%d|%s", family, rgID, cidr)
		if _, duplicate := seen[key]; duplicate {
			return nil, dhcpserver.LeaseSyncSnapshot{}, true, false
		}
		seen[key] = struct{}{}
		scopes = append(scopes, dhcpserver.LeaseScopeAuthority{
			Family: family, CIDR: cidr, RGID: rgID,
			Generation: generation, Served: flags&1 != 0, Applied: flags&2 != 0,
		})
		off += cidrLen
	}
	if off != len(meta) {
		return nil, dhcpserver.LeaseSyncSnapshot{}, true, false
	}
	snapshot.Scopes = scopes
	snapshot.Received = true
	return payload[:metaStart], snapshot, true, true
}
func validDHCPLeaseSnapshotFamily(snapshot dhcpserver.LeaseSyncSnapshot, family int) bool {
	if snapshot.Generation == 0 {
		return false
	}
	for _, scope := range snapshot.Scopes {
		if scope.Family != family || scope.Generation != snapshot.Generation {
			return false
		}
	}
	return true
}

// ipsecFullSetDelim separates the newline-joined IPsec SA name list from its
// trailing (incarnation, seq) full-set trailer. encodeIPsecSAPayload joins
// names with '\n' and appends NO terminator, so without this delimiter
// appendFullSetSeq would glue the 24-byte trailer directly onto the LAST
// connection name. An OLD pre-#5706 receiver has no stripFullSetSeq: it
// newline-splits the whole frame, so a fused last name can no longer be
// `swanctl --initiate`d and that tunnel is silently NOT re-initiated on a
// mixed-version ISSU takeover. With the delimiter the old decoder sees the
// trailer as a SEPARATE trailing element (a bogus name it merely warns it
// cannot initiate — harmless) and EVERY real SA name decodes cleanly.
const ipsecFullSetDelim = '\n'

// appendIPsecFullSetSeq stamps the (incarnation, seq) ordering trailer onto an
// IPsec SA payload, inserting ipsecFullSetDelim between the name list and the
// trailer (see ipsecFullSetDelim). A NEW receiver removes the trailer with
// stripFullSetSeq and the delimiter with stripIPsecFullSetDelim, so a new->new
// roundtrip decodes to exactly the sent names (no trailing empty name). The
// delimiter is inserted only for a non-empty name list — an empty payload has
// no last name to protect, so it stays the bare trailer, matching the DHCP and
// empty-set behavior. DHCP does NOT use this: its payload is binary
// count-prefixed and its old decoder already ignores the trailer, so it keeps
// the delimiter-free appendFullSetSeq.
func appendIPsecFullSetSeq(names []byte, incarnation, seq uint64) []byte {
	base := names
	if len(names) > 0 {
		base = make([]byte, 0, len(names)+1)
		base = append(base, names...)
		base = append(base, ipsecFullSetDelim)
	}
	return appendFullSetSeq(base, incarnation, seq)
}

// stripIPsecFullSetDelim removes the single trailing ipsecFullSetDelim a NEW
// sender inserts between the SA name list and the (already-stripped) trailer.
// It is the receive-side symmetric partner of appendIPsecFullSetSeq so a
// new->new roundtrip leaves no trailing empty connection name. A frame from a
// legacy or #5706-pre-fold sender carries no delimiter — the newline-JOINED
// name list never ends in '\n' — so nothing is trimmed and those frames decode
// unchanged.
func stripIPsecFullSetDelim(base []byte) []byte {
	if n := len(base); n > 0 && base[n-1] == ipsecFullSetDelim {
		return base[:n-1]
	}
	return base
}

// --- #2239 HA DHCP-server lease sync wire codec ---------------------------
//
// A DHCP-lease payload is a full-set push of the active leases this node serves
// for one family. The framing is a 4-byte lease COUNT followed by COUNT
// length-prefixed lease records. Each record is itself length-gated so the
// schema can grow: a decoder reads only the fields the inner length covers,
// tolerating a longer record from a newer peer (trailing fields ignored) and a
// shorter record from an older peer (absent fields default to zero, EXCEPT the
// #5073 PreferredRemaining trailing field which defaults to Remaining so an
// older peer's lease is not wrongly deprecated) — the same length-gated-
// trailing-field discipline as #2170 sessions. The lease wire carries REMAINING
// LIFETIME (not absolute expiry) so the receiver re-anchors to its local clock
// at seed (the #2239 clock invariant). The trailing field order is, after the
// FQDN flags byte: PreferredRemaining (uint32 LE, #5073). Adding a field here is
// append-only and does NOT bump SessionSyncWireVersion.

// putLeaseString appends a uint16-length-prefixed string. It FAILS CLOSED when
// s exceeds the uint16 wire prefix (math.MaxUint16 = 65535 bytes): the prefix
// would otherwise silently narrow (uint16(len(s)) wraps to the low 16 bits) and
// the peer's getLeaseString would read a truncated string, then misread the
// record's trailing bytes as later fields — a cross-node lease-sync misframe
// that corrupts the lease's identity/type/prefix-length/hostname on the standby
// (#4892). The wire format is unchanged (getLeaseString still trusts the uint16
// prefix); the writer simply never emits an oversized field — the encoder
// rejects the whole lease instead. Real DHCP identifiers/DUIDs/hostnames are far
// below 64 KiB, so this is defensive validation, not an expected path.
func putLeaseString(b []byte, s string) ([]byte, error) {
	if len(s) > math.MaxUint16 {
		return nil, fmt.Errorf("lease-sync string field length %d exceeds uint16 wire limit %d", len(s), math.MaxUint16)
	}
	b = binary.LittleEndian.AppendUint16(b, uint16(len(s)))
	return append(b, s...), nil
}

// getLeaseString reads a uint16-length-prefixed string at off, returning the
// value, the new offset, and ok. ok is false if the buffer is too short
// (truncated record — caller stops decoding that record's remaining fields).
func getLeaseString(buf []byte, off int) (string, int, bool) {
	if off+2 > len(buf) {
		return "", off, false
	}
	n := int(binary.LittleEndian.Uint16(buf[off:]))
	off += 2
	if off+n > len(buf) {
		return "", off, false
	}
	return string(buf[off : off+n]), off + n, true
}

// encodeOneLease serializes one SyncLease into a self-describing record body
// (without the outer record-length prefix). Field order is fixed and append-
// only; decoders read what the record length covers. It returns an error when
// any variable-length field exceeds the uint16 wire prefix (#4892): the lease is
// rejected from the sync push rather than emitted misframed. err names the field
// so the caller's warning is actionable.
func encodeOneLease(l dhcpserver.SyncLease) ([]byte, error) {
	b := make([]byte, 0, 96)
	b = append(b, byte(l.Family))
	var err error
	if b, err = putLeaseString(b, l.Address); err != nil {
		return nil, fmt.Errorf("encode lease Address: %w", err)
	}
	b = binary.LittleEndian.AppendUint32(b, uint32(l.SubnetID))
	b = binary.LittleEndian.AppendUint32(b, uint32(l.ValidLife))
	b = binary.LittleEndian.AppendUint32(b, uint32(l.Remaining))
	b = append(b, byte(l.State))
	// identity + naming (variable). v4: hwaddr, clientid. v6: duid, iaid,
	// leasetype, prefixlen. Both families carry all slots; the unused ones
	// are empty/zero so the record layout is family-uniform and append-only.
	if b, err = putLeaseString(b, l.HWAddress); err != nil {
		return nil, fmt.Errorf("encode lease HWAddress: %w", err)
	}
	if b, err = putLeaseString(b, l.ClientID); err != nil {
		return nil, fmt.Errorf("encode lease ClientID: %w", err)
	}
	if b, err = putLeaseString(b, l.DUID); err != nil {
		return nil, fmt.Errorf("encode lease DUID: %w", err)
	}
	b = binary.LittleEndian.AppendUint32(b, l.IAID)
	if b, err = putLeaseString(b, l.LeaseType); err != nil {
		return nil, fmt.Errorf("encode lease LeaseType: %w", err)
	}
	b = binary.LittleEndian.AppendUint32(b, uint32(l.PrefixLen))
	if b, err = putLeaseString(b, l.Hostname); err != nil {
		return nil, fmt.Errorf("encode lease Hostname: %w", err)
	}
	var flags byte
	if l.FQDNFwd {
		flags |= 0x01
	}
	if l.FQDNRev {
		flags |= 0x02
	}
	b = append(b, flags)
	// #5073 APPEND-ONLY trailing field: PreferredRemaining (seconds of preferred
	// lifetime left). It MUST stay last so an older decoder (whose record ends at
	// the FQDN flags byte) simply ignores it, and a newer decoder defaults it to
	// Remaining when an older sender omits it (see decodeOneLease). This is a
	// length-gated trailing field like the #3931 config-gen — it does NOT bump
	// SessionSyncWireVersion.
	b = binary.LittleEndian.AppendUint32(b, uint32(l.PreferredRemaining))
	return b, nil
}

// decodeOneLease parses a record body produced by encodeOneLease. It is
// length-gated: each field read checks bounds and stops at the first short
// read, so a legacy (shorter) record yields zero values for absent trailing
// fields and a future (longer) record's extra fields are ignored.
func decodeOneLease(buf []byte) dhcpserver.SyncLease {
	var l dhcpserver.SyncLease
	off := 0
	if off >= len(buf) {
		return l
	}
	l.Family = int(buf[off])
	off++
	var ok bool
	if l.Address, off, ok = getLeaseString(buf, off); !ok {
		return l
	}
	if off+4 > len(buf) {
		return l
	}
	l.SubnetID = int(binary.LittleEndian.Uint32(buf[off:]))
	off += 4
	if off+4 > len(buf) {
		return l
	}
	l.ValidLife = int(binary.LittleEndian.Uint32(buf[off:]))
	off += 4
	if off+4 > len(buf) {
		return l
	}
	l.Remaining = int(binary.LittleEndian.Uint32(buf[off:]))
	off += 4
	// #5073: default PreferredRemaining to the valid Remaining (preferred==valid,
	// the pre-#5073 behavior). This is LOAD-BEARING and set BEFORE any later
	// early-return: an OLDER peer's record ends at the FQDN flags byte with NO
	// trailing PreferredRemaining, and defaulting to Remaining (NOT 0) avoids
	// wrongly deprecating every lease synced from that peer. The trailing-field
	// read at the tail overrides this only when a newer sender actually supplied
	// the field.
	l.PreferredRemaining = l.Remaining
	if off >= len(buf) {
		return l
	}
	l.State = int(buf[off])
	off++
	if l.HWAddress, off, ok = getLeaseString(buf, off); !ok {
		return l
	}
	if l.ClientID, off, ok = getLeaseString(buf, off); !ok {
		return l
	}
	if l.DUID, off, ok = getLeaseString(buf, off); !ok {
		return l
	}
	if off+4 > len(buf) {
		return l
	}
	l.IAID = binary.LittleEndian.Uint32(buf[off:])
	off += 4
	if l.LeaseType, off, ok = getLeaseString(buf, off); !ok {
		return l
	}
	if off+4 > len(buf) {
		return l
	}
	l.PrefixLen = int(binary.LittleEndian.Uint32(buf[off:]))
	off += 4
	if l.Hostname, off, ok = getLeaseString(buf, off); !ok {
		return l
	}
	if off < len(buf) {
		flags := buf[off]
		l.FQDNFwd = flags&0x01 != 0
		l.FQDNRev = flags&0x02 != 0
		off++ // advance past flags so the #5073 trailing field can follow
	}
	// #5073 append-only trailing field. PRESENT (a newer peer) → read it;
	// ABSENT (an older peer whose record stopped at the FQDN flags byte) → leave
	// the preferred==valid default set above. Guarded by remaining length so a
	// truncated tail never over-reads.
	if off+4 <= len(buf) {
		l.PreferredRemaining = int(binary.LittleEndian.Uint32(buf[off:]))
		off += 4
	}
	return l
}

// validLeaseIdentityForFamily reports whether a decoded lease carries the
// minimal identity its OUTER message family requires (#9915 F-117). Keyed on
// the message family, never the record's untrusted Family byte: a v4 frame
// carrying Family=6 records (corrupt or hostile) must not bypass by matching
// the wrong family's rule. v4 needs HWAddress and/or ClientID (the SyncLease
// contract); v6 needs DUID; anything else (including family mismatch) drops.
func validLeaseIdentityForFamily(msgFamily int, l dhcpserver.SyncLease) bool {
	if l.Family != msgFamily {
		return false
	}
	if l.IsDeclined() {
		return true
	}
	switch msgFamily {
	case 4:
		return l.HWAddress != "" || l.ClientID != ""
	case 6:
		return l.DUID != ""
	default:
		return false
	}
}

// filterDHCPLeasesBySemantics drops decoded records that cannot represent a
// lease the outer DHCP family can serve, and clamps attacker-controlled
// lifetimes before the held set reaches either takeover seed path (#10893).
// Pure: the receiver owns drop accounting and retain-on-empty disposition.
func filterDHCPLeasesBySemantics(msgFamily int, leases []dhcpserver.SyncLease) ([]dhcpserver.SyncLease, int) {
	kept := make([]dhcpserver.SyncLease, 0, len(leases))
	dropped := 0
	for _, lease := range leases {
		// Keep cross-family records for the established identity filter below:
		// it rejects them before the held set/callback and preserves the
		// DHCPLeasesDroppedNoIdentity accounting contract (#9915).
		if lease.Family != msgFamily {
			kept = append(kept, lease)
			continue
		}
		sanitized, ok := dhcpserver.SanitizeSyncLeaseForFamily(msgFamily, lease)
		if !ok {
			dropped++
			continue
		}
		kept = append(kept, sanitized)
	}
	return kept, dropped
}

// filterDHCPLeasesByIdentity drops records lacking minimal identity for the
// OUTER message family, returning survivors and the drop count. Pure: callers
// own counting and the retain-on-empty disposition.
func filterDHCPLeasesByIdentity(msgFamily int, leases []dhcpserver.SyncLease) ([]dhcpserver.SyncLease, int) {
	kept := make([]dhcpserver.SyncLease, 0, len(leases))
	dropped := 0
	for _, l := range leases {
		if validLeaseIdentityForFamily(msgFamily, l) {
			kept = append(kept, l)
		} else {
			dropped++
		}
	}
	return kept, dropped
}

// encodeDHCPLeasePayload serializes a full-set lease push: a 4-byte count
// followed by length-prefixed lease records. An empty set encodes as a 4-byte
// zero count (a legitimate "I serve no leases" message, distinct from a legacy
// peer that never sends this type at all).
func encodeDHCPLeasePayload(leases []dhcpserver.SyncLease) []byte {
	// Encode records first so an oversized field (which encodeOneLease rejects,
	// #4892) DROPS just that lease — fail-closed — while the count prefix stays
	// consistent with the records actually emitted. Dropping one unencodable
	// lease is strictly safer than either misframing the peer's decode or
	// blocking the entire push; the standby simply lacks that one lease (the
	// client re-DHCPs on takeover) instead of seeding a corrupted identity.
	recs := make([][]byte, 0, len(leases))
	for _, l := range leases {
		rec, err := encodeOneLease(l)
		if err != nil {
			slog.Warn("cluster sync: dropping unencodable DHCP lease from sync push",
				"family", l.Family, "address", l.Address, "err", err)
			continue
		}
		recs = append(recs, rec)
	}
	b := make([]byte, 0, 8+len(recs)*64)
	b = binary.LittleEndian.AppendUint32(b, uint32(len(recs)))
	for _, rec := range recs {
		b = binary.LittleEndian.AppendUint32(b, uint32(len(rec)))
		b = append(b, rec...)
	}
	return b
}

// decodeDHCPLeasePayload parses a full-set lease push. A truncated payload
// stops decoding at the last complete record (fail-safe: a partial message
// yields the leases that fully arrived rather than erroring the whole push).
// #7175 (C179-075): the bool reports whether the payload decoded COMPLETELY.
// A full-set push REPLACES the peer lease set, so returning a truncated prefix
// silently deleted every lease past the truncation point on the standby. The
// caller must retain its prior set when this is false rather than storing a
// partial one — the same disposition the stale-sequence guard already applies
// one branch above ("standby retains newer set").
// minDHCPLeaseRecordLen is the smallest record that can carry a real lease
// (#9507): the #2239 layout with a one-byte address and every other string empty.
// That is 1 family, a 2-byte address length plus 1 address byte, 12 bytes of
// SubnetID/ValidLife/Remaining, 1 state, three 2-byte hwaddr/clientid/duid
// lengths, 4 IAID, a 2-byte lease-type length, 4 prefix length, a 2-byte hostname
// length and 1 FQDN flags byte: 36. #5073 later appended PreferredRemaining (4). A
// rolling upgrade can still deliver the #2239 form, so the floor stays there. A
// record with an EMPTY address (35 bytes) is rejected separately, so a shorter
// record could only carry a truncated lease.
const minDHCPLeaseRecordLen = 36

func decodeDHCPLeasePayload(payload []byte) ([]dhcpserver.SyncLease, bool) {
	if len(payload) < 4 {
		return nil, false
	}
	count := int(binary.LittleEndian.Uint32(payload[:4]))
	// count is untrusted on-wire data. Each record consumes at least its 4-byte
	// length prefix, so a frame holds at most len(payload)/4 of them.
	// #7175: a count exceeding what the payload can physically hold is not a
	// short valid set; no encoder produces it, so the frame is malformed.
	// #9507: say so BEFORE allocating anything. The result (nil, false) is the one
	// the pre-#9507 clamp-then-loop reached anyway, after a len/4-sized make().
	if maxRecords := len(payload) / 4; count > maxRecords {
		return nil, false
	}
	// #9507 pass 1: validate the framing of every record the count names, with
	// NO allocation. The old decoder preallocated `count` 168-byte leases before
	// reading a record, and accepted zero-length records, so 4 wire bytes bought
	// a retained lease: 42x the frame, about 672 MiB at the 16 MiB cap.
	whole := 0
	off := 4
	for i := 0; i < count; i++ {
		if off+4 > len(payload) {
			// The buffer ended while the count still expected records. Every
			// record that DID arrive is whole; only the sender's count was
			// wrong. So this stays recoverable, which is the contract
			// TestDHCPLeasePayload_TruncatedStream pins. Deliberately NOT
			// malformed: nothing was lost mid-record.
			break
		}
		recLen := int(binary.LittleEndian.Uint32(payload[off:]))
		off += 4
		if recLen < minDHCPLeaseRecordLen {
			// #9507: shorter than any record an encoder has ever emitted (a
			// zero-length record is the 42x lever). Corrupt data, not a short
			// set.
			return nil, false
		}
		if off+recLen > len(payload) {
			// A record is CUT: its declared length runs past the buffer, so part
			// of a lease is gone. This is the C179-075 case. The full-set push
			// REPLACES the peer set, so returning the prefix would delete every
			// lease after the cut on the standby.
			return nil, false
		}
		// #9507: every encoder writes the lease's address first, after the
		// family byte. A record whose address is empty, or overruns the record,
		// decodes to a lease with no address, which is not a lease.
		if addrLen := int(binary.LittleEndian.Uint16(payload[off+1:])); addrLen == 0 || 3+addrLen > recLen {
			return nil, false
		}
		off += recLen
		whole++
	}
	// Pass 2: decode exactly the records pass 1 validated, into exact capacity.
	// A retained lease therefore costs at least 4+minDHCPLeaseRecordLen wire bytes
	// (168/40, about 4.2x the frame), and an impossible frame allocates nothing.
	// Trailing bytes after the last record are NOT malformed: the #5073 full-set
	// seq trailer is appended exactly so an old decoder walks its records and
	// ignores the remainder (TestFullSetSeqDHCPTrailerIgnoredByOldDecoder).
	out := make([]dhcpserver.SyncLease, 0, whole)
	off = 4
	for i := 0; i < whole; i++ {
		recLen := int(binary.LittleEndian.Uint32(payload[off:]))
		off += 4
		out = append(out, decodeOneLease(payload[off:off+recLen]))
		off += recLen
	}
	return out, true
}
