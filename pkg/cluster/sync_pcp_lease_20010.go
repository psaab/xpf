package cluster

import (
	"encoding/binary"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"sync/atomic"

	"github.com/psaab/xpf/pkg/pcp"
)

const (
	// syncMsgPCPLeaseSync replicates RFC 6887 PCP lease mutations (create,
	// refresh, delete/expire/clear) and bulk lease+epoch snapshots over the
	// authenticated HA SessionSync channel so idle PCP pins and epoch continuity
	// survive failover before client renewal (#20010). Additive post-install
	// message type (58, after #20144 syncMsgPDPIOSync = 57); senders gate
	// transmission on capFlag2PCPLeaseSync without bumping SessionSyncWireVersion.
	syncMsgPCPLeaseSync = 58

	pcpLeaseWireVersion       uint8 = 1
	pcpLeaseHeaderLen               = 10 // version(1) + op(1) + epoch(4) + count(4)
	pcpLeaseChunkMetaLen            = 16 // snapshotID(8) + chunkIndex(4) + chunkTotal(4)
	maxPCPLeaseRecords              = 65536
	maxPCPLeaseSnapshotChunks       = 1024
	maxPCPLeaseStringLen            = 256
	maxPCPLeaseFilters              = 64
	pcpLeaseChunkBudget             = maxSyncPayload - 4096
)

var pcpSnapshotIDGen atomic.Uint64

// PCPLeaseSyncOp classifies a replicated PCP HA sync frame (#20010, #20645, #20628).
const (
	PCPLeaseSyncUpsert            uint8 = 1
	PCPLeaseSyncDelete            uint8 = 2
	PCPLeaseSyncSnapshot          uint8 = 3
	PCPLeaseSyncSnapshotChunk     uint8 = 4 // legacy upsert-only chunk (no metadata)
	PCPLeaseSyncSnapshotChunkMeta uint8 = 5 // metadata-bearing chunk (#20645)
	PCPLeaseSyncSnapshotRequest   uint8 = 6 // standby-initiated authoritative snapshot request (#20628)
)

func validPCPLeaseSyncOp(op uint8) bool {
	return op == PCPLeaseSyncUpsert ||
		op == PCPLeaseSyncDelete ||
		op == PCPLeaseSyncSnapshot ||
		op == PCPLeaseSyncSnapshotChunk ||
		op == PCPLeaseSyncSnapshotChunkMeta ||
		op == PCPLeaseSyncSnapshotRequest
}

// PCPLeaseSyncMsg is one decoded HA PCP lease/epoch replication frame (#20010).
// Multi-frame snapshots (#20645) tag each PCPLeaseSyncSnapshotChunkMeta (op 5)
// with a non-zero SnapshotID and 0-based (ChunkIndex, ChunkTotal) so the
// receiver can accumulate active keys across ordered chunks and prune once on
// complete delivery while discarding interrupted or cross-epoch partial
// censuses. Legacy PCPLeaseSyncSnapshotChunk (op 4) carries no metadata and is
// decoded with zero SnapshotID/ChunkIndex/ChunkTotal for rolling-upgrade compat.
type PCPLeaseSyncMsg struct {
	Op          uint8
	Epoch       uint32
	SnapshotID  uint64
	ChunkIndex  uint32
	ChunkTotal  uint32
	RecvEpoch   uint64 // populated on receive by handlePCPLeaseSync (not encoded on wire)
	Incarnation uint64 // populated on receive by handlePCPLeaseSync (not encoded on wire)
	Leases      []pcp.SyncLease
}

func appendPCPAddr(dst []byte, addr netip.Addr) []byte {
	if !addr.IsValid() {
		return append(dst, 0)
	}
	b := addr.Unmap().AsSlice()
	dst = append(dst, byte(len(b)))
	return append(dst, b...)
}

func appendPCPAddrPort(dst []byte, ap netip.AddrPort) []byte {
	if !ap.IsValid() {
		return append(dst, 0)
	}
	b := ap.Addr().Unmap().AsSlice()
	dst = append(dst, byte(len(b)))
	dst = append(dst, b...)
	var u16 [2]byte
	binary.LittleEndian.PutUint16(u16[:], ap.Port())
	return append(dst, u16[:]...)
}

func decodePCPAddr(data []byte, off int) (netip.Addr, int, bool) {
	if off >= len(data) {
		return netip.Addr{}, off, false
	}
	n := int(data[off])
	off++
	if n == 0 {
		return netip.Addr{}, off, true
	}
	if (n != 4 && n != 16) || off+n > len(data) {
		return netip.Addr{}, off, false
	}
	addr, ok := netip.AddrFromSlice(data[off : off+n])
	if !ok {
		return netip.Addr{}, off, false
	}
	return addr.Unmap(), off + n, true
}

func decodePCPAddrPort(data []byte, off int) (netip.AddrPort, int, bool) {
	if off >= len(data) {
		return netip.AddrPort{}, off, false
	}
	n := int(data[off])
	off++
	if n == 0 {
		return netip.AddrPort{}, off, true
	}
	if (n != 4 && n != 16) || off+n+2 > len(data) {
		return netip.AddrPort{}, off, false
	}
	addr, ok := netip.AddrFromSlice(data[off : off+n])
	if !ok {
		return netip.AddrPort{}, off, false
	}
	port := binary.LittleEndian.Uint16(data[off+n : off+n+2])
	return netip.AddrPortFrom(addr.Unmap(), port), off + n + 2, true
}

func appendEncodedPCPLeaseRecord(dst []byte, rec pcp.SyncLease) ([]byte, bool) {
	if len(rec.Rule) > maxPCPLeaseStringLen || len(rec.Pool) > maxPCPLeaseStringLen || len(rec.Filters) > maxPCPLeaseFilters {
		return dst, false
	}
	if !rec.Internal.IsValid() {
		return dst, false
	}
	var u16 [2]byte
	var u32 [4]byte
	dst = append(dst, rec.Opcode, rec.Proto)
	binary.LittleEndian.PutUint32(u32[:], rec.VRF)
	dst = append(dst, u32[:]...)
	binary.LittleEndian.PutUint32(u32[:], rec.RemainingSec)
	dst = append(dst, u32[:]...)
	binary.LittleEndian.PutUint32(u32[:], rec.Epoch)
	dst = append(dst, u32[:]...)
	dst = append(dst, rec.Nonce[:]...)

	binary.LittleEndian.PutUint16(u16[:], uint16(len(rec.Rule)))
	dst = append(dst, u16[:]...)
	dst = append(dst, rec.Rule...)

	binary.LittleEndian.PutUint16(u16[:], uint16(len(rec.Pool)))
	dst = append(dst, u16[:]...)
	dst = append(dst, rec.Pool...)

	dst = appendPCPAddrPort(dst, rec.Internal)
	dst = appendPCPAddrPort(dst, rec.External)
	dst = appendPCPAddrPort(dst, rec.Remote)
	dst = appendPCPAddr(dst, rec.Client)

	dst = append(dst, byte(len(rec.Filters)))
	for _, f := range rec.Filters {
		dst = append(dst, f.PrefixLen)
		dst = appendPCPAddr(dst, f.RemoteIP)
		binary.LittleEndian.PutUint16(u16[:], f.RemotePort)
		dst = append(dst, u16[:]...)
	}
	return dst, true
}

func encodePCPLeaseSyncMsg(msg PCPLeaseSyncMsg) ([]byte, error) {
	if !validPCPLeaseSyncOp(msg.Op) {
		return nil, fmt.Errorf("invalid PCP sync op %d", msg.Op)
	}
	if msg.Op == PCPLeaseSyncSnapshotRequest {
		if len(msg.Leases) != 0 || msg.Epoch != 0 {
			return nil, fmt.Errorf("invalid PCP snapshot request: epoch=%d leases=%d (want 0)", msg.Epoch, len(msg.Leases))
		}
	}
	if len(msg.Leases) > maxPCPLeaseRecords {
		return nil, fmt.Errorf("too many PCP sync leases: %d > %d", len(msg.Leases), maxPCPLeaseRecords)
	}
	headerLen := pcpLeaseHeaderLen
	if msg.Op == PCPLeaseSyncSnapshotChunkMeta {
		if msg.SnapshotID == 0 || msg.ChunkTotal == 0 || msg.ChunkTotal > maxPCPLeaseSnapshotChunks || msg.ChunkIndex >= msg.ChunkTotal {
			return nil, fmt.Errorf("invalid PCP snapshot chunk metadata: id=%d index=%d total=%d",
				msg.SnapshotID, msg.ChunkIndex, msg.ChunkTotal)
		}
		headerLen += pcpLeaseChunkMetaLen
	}
	buf := make([]byte, headerLen, headerLen+len(msg.Leases)*96)
	buf[0] = pcpLeaseWireVersion
	buf[1] = msg.Op
	binary.LittleEndian.PutUint32(buf[2:6], msg.Epoch)
	if msg.Op == PCPLeaseSyncSnapshotChunkMeta {
		binary.LittleEndian.PutUint64(buf[10:18], msg.SnapshotID)
		binary.LittleEndian.PutUint32(buf[18:22], msg.ChunkIndex)
		binary.LittleEndian.PutUint32(buf[22:26], msg.ChunkTotal)
	}
	var written uint32
	for _, rec := range msg.Leases {
		next, ok := appendEncodedPCPLeaseRecord(buf, rec)
		if !ok {
			continue
		}
		buf = next
		written++
	}
	if msg.Op == PCPLeaseSyncSnapshotChunkMeta && written == 0 {
		return nil, fmt.Errorf("empty PCP snapshot chunk %d/%d", msg.ChunkIndex, msg.ChunkTotal)
	}
	binary.LittleEndian.PutUint32(buf[6:10], written)
	return buf, nil
}

func decodePCPLeaseSyncMsg(data []byte) (PCPLeaseSyncMsg, bool) {
	if len(data) < pcpLeaseHeaderLen {
		return PCPLeaseSyncMsg{}, false
	}
	if data[0] != pcpLeaseWireVersion {
		return PCPLeaseSyncMsg{}, false
	}
	op := data[1]
	if !validPCPLeaseSyncOp(op) {
		return PCPLeaseSyncMsg{}, false
	}
	epoch := binary.LittleEndian.Uint32(data[2:6])
	count := binary.LittleEndian.Uint32(data[6:10])
	if count > maxPCPLeaseRecords {
		return PCPLeaseSyncMsg{}, false
	}
	if op == PCPLeaseSyncSnapshotRequest && (count != 0 || epoch != 0) {
		return PCPLeaseSyncMsg{}, false
	}
	if count == 0 && (op == PCPLeaseSyncUpsert || op == PCPLeaseSyncDelete || op == PCPLeaseSyncSnapshotChunkMeta) {
		return PCPLeaseSyncMsg{}, false
	}
	off := pcpLeaseHeaderLen
	var snapshotID uint64
	var chunkIndex, chunkTotal uint32
	if op == PCPLeaseSyncSnapshotChunkMeta {
		if len(data) < pcpLeaseHeaderLen+pcpLeaseChunkMetaLen {
			return PCPLeaseSyncMsg{}, false
		}
		snapshotID = binary.LittleEndian.Uint64(data[10:18])
		chunkIndex = binary.LittleEndian.Uint32(data[18:22])
		chunkTotal = binary.LittleEndian.Uint32(data[22:26])
		if snapshotID == 0 || chunkTotal == 0 || chunkTotal > maxPCPLeaseSnapshotChunks || chunkIndex >= chunkTotal {
			return PCPLeaseSyncMsg{}, false
		}
		off += pcpLeaseChunkMetaLen
	}
	// Minimum record bytes: 2+4+4+4+12+2+2+1+1+1+1+1 = 35 bytes.
	if uint64(count)*35 > uint64(len(data)-off) {
		return PCPLeaseSyncMsg{}, false
	}
	leases := make([]pcp.SyncLease, 0, count)
	for i := uint32(0); i < count; i++ {
		if off+26 > len(data) {
			return PCPLeaseSyncMsg{}, false
		}
		var rec pcp.SyncLease
		rec.Opcode = data[off]
		if rec.Opcode != pcp.OpMap && rec.Opcode != pcp.OpPeer {
			return PCPLeaseSyncMsg{}, false
		}
		rec.Proto = data[off+1]
		rec.VRF = binary.LittleEndian.Uint32(data[off+2 : off+6])
		rec.RemainingSec = binary.LittleEndian.Uint32(data[off+6 : off+10])
		if op != PCPLeaseSyncDelete && rec.RemainingSec == 0 {
			return PCPLeaseSyncMsg{}, false
		}
		rec.Epoch = binary.LittleEndian.Uint32(data[off+10 : off+14])
		copy(rec.Nonce[:], data[off+14:off+26])
		off += 26

		if off+2 > len(data) {
			return PCPLeaseSyncMsg{}, false
		}
		ruleLen := int(binary.LittleEndian.Uint16(data[off : off+2]))
		off += 2
		if ruleLen > maxPCPLeaseStringLen || off+ruleLen+2 > len(data) {
			return PCPLeaseSyncMsg{}, false
		}
		rec.Rule = string(data[off : off+ruleLen])
		off += ruleLen

		poolLen := int(binary.LittleEndian.Uint16(data[off : off+2]))
		off += 2
		if poolLen > maxPCPLeaseStringLen || off+poolLen > len(data) {
			return PCPLeaseSyncMsg{}, false
		}
		rec.Pool = string(data[off : off+poolLen])
		off += poolLen

		var ok bool
		if rec.Internal, off, ok = decodePCPAddrPort(data, off); !ok || !rec.Internal.IsValid() {
			return PCPLeaseSyncMsg{}, false
		}
		if rec.External, off, ok = decodePCPAddrPort(data, off); !ok {
			return PCPLeaseSyncMsg{}, false
		}
		if op != PCPLeaseSyncDelete && !rec.External.IsValid() {
			return PCPLeaseSyncMsg{}, false
		}
		if rec.Remote, off, ok = decodePCPAddrPort(data, off); !ok {
			return PCPLeaseSyncMsg{}, false
		}
		if rec.Client, off, ok = decodePCPAddr(data, off); !ok {
			return PCPLeaseSyncMsg{}, false
		}
		if off >= len(data) {
			return PCPLeaseSyncMsg{}, false
		}
		filterCount := int(data[off])
		off++
		if filterCount > maxPCPLeaseFilters {
			return PCPLeaseSyncMsg{}, false
		}
		if filterCount > 0 {
			rec.Filters = make([]pcp.Filter, 0, filterCount)
			for j := 0; j < filterCount; j++ {
				if off >= len(data) {
					return PCPLeaseSyncMsg{}, false
				}
				pfxLen := data[off]
				off++
				var remoteIP netip.Addr
				if remoteIP, off, ok = decodePCPAddr(data, off); !ok {
					return PCPLeaseSyncMsg{}, false
				}
				if off+2 > len(data) {
					return PCPLeaseSyncMsg{}, false
				}
				remotePort := binary.LittleEndian.Uint16(data[off : off+2])
				off += 2
				rec.Filters = append(rec.Filters, pcp.Filter{
					PrefixLen:  pfxLen,
					RemoteIP:   remoteIP,
					RemotePort: remotePort,
				})
			}
		}
		leases = append(leases, rec)
	}
	if off != len(data) {
		return PCPLeaseSyncMsg{}, false
	}
	return PCPLeaseSyncMsg{
		Op:         op,
		Epoch:      epoch,
		SnapshotID: snapshotID,
		ChunkIndex: chunkIndex,
		ChunkTotal: chunkTotal,
		Leases:     leases,
	}, true
}

func (s *SessionSync) sendEncodedPCPLeaseSyncOnConn(conn net.Conn, base []byte) bool {
	if s == nil || conn == nil {
		return false
	}
	if len(base)+fullSetSeqTrailerLen > maxSyncPayload {
		slog.Warn("cluster sync: refusing oversize PCP lease sync payload",
			"bytes", len(base)+fullSetSeqTrailerLen, "cap", maxSyncPayload)
		s.stats.MalformedRecordsDropped.Add(1)
		return false
	}
	seq := s.pcpLeaseSeqCounter.Add(1)
	payload := appendFullSetSeq(base, s.syncEpoch, seq)
	s.writeMu.Lock()
	err := s.writeFrameLocked(conn, syncMsgPCPLeaseSync, payload, nil)
	s.writeMu.Unlock()
	if err != nil {
		slog.Warn("cluster sync: PCP lease sync send error", "err", err)
		s.stats.Errors.Add(1)
		s.disconnectConn(conn, "pcp lease sync write failed", err)
		return false
	}
	return true
}

func (s *SessionSync) sendPCPLeaseSyncMsgOnConn(conn net.Conn, msg PCPLeaseSyncMsg) bool {
	if s == nil || conn == nil {
		return false
	}
	base, err := encodePCPLeaseSyncMsg(msg)
	if err != nil {
		slog.Warn("cluster sync: refusing invalid PCP lease sync payload", "err", err)
		s.stats.MalformedRecordsDropped.Add(1)
		return false
	}
	return s.sendEncodedPCPLeaseSyncOnConn(conn, base)
}

func (s *SessionSync) sendPCPLeaseSyncMsg(msg PCPLeaseSyncMsg) bool {
	if s == nil {
		return false
	}
	if !s.peerCapabilitiesLearned() || !s.PCPLeaseSyncCapable() {
		return false
	}
	conn := s.getActiveConn()
	if conn == nil {
		return false
	}
	return s.sendPCPLeaseSyncMsgOnConn(conn, msg)
}

// QueuePCPLeaseUpsert sends a single created/adopted/refreshed PCP lease to
// the HA peer over SessionSync (#20010).
func (s *SessionSync) QueuePCPLeaseUpsert(rec pcp.SyncLease) bool {
	return s.sendPCPLeaseSyncMsg(PCPLeaseSyncMsg{
		Op:     PCPLeaseSyncUpsert,
		Epoch:  rec.Epoch,
		Leases: []pcp.SyncLease{rec},
	})
}

// QueuePCPLeaseDelete sends a single deleted/expired/cleared PCP lease to the
// HA peer over SessionSync (#20010).
func (s *SessionSync) QueuePCPLeaseDelete(rec pcp.SyncLease) bool {
	return s.sendPCPLeaseSyncMsg(PCPLeaseSyncMsg{
		Op:     PCPLeaseSyncDelete,
		Epoch:  rec.Epoch,
		Leases: []pcp.SyncLease{rec},
	})
}

// QueuePCPLeaseSnapshotRequest asks the HA peer to push an authoritative
// PCP lease+epoch snapshot over SessionSync (#20628). Withheld until the peer
// advertises both capFlag2PCPLeaseSync and capFlag3PCPLeaseSnapshotRequest so
// pre-#20628 peers never observe an unknown op or increment
// MalformedRecordsDropped during rolling upgrades.
func (s *SessionSync) QueuePCPLeaseSnapshotRequest() bool {
	if s == nil {
		return false
	}
	if !s.peerCapabilitiesLearned() || !s.PCPLeaseSyncCapable() || !s.PCPLeaseSnapshotRequestCapable() {
		return false
	}
	conn := s.getActiveConn()
	if conn == nil {
		return false
	}
	return s.sendPCPLeaseSyncMsgOnConn(conn, PCPLeaseSyncMsg{
		Op: PCPLeaseSyncSnapshotRequest,
	})
}

// QueuePCPLeaseSnapshot sends the full active PCP lease set and current epoch
// to the HA peer (chunking safely under maxSyncPayload when needed, #20010).
// Single-frame snapshots carry PCPLeaseSyncSnapshot; multi-frame snapshots pin
// a single active connection for all chunks (preventing dual-fabric chunk
// reordering) and emit PCPLeaseSyncSnapshotChunkMeta (op 5) when the peer
// advertises capFlag3PCPLeaseSnapshotChunkMeta, falling back to legacy
// PCPLeaseSyncSnapshotChunk (op 4) during rolling upgrades (#20645).
func (s *SessionSync) QueuePCPLeaseSnapshot(epoch uint32, leases []pcp.SyncLease) bool {
	if s == nil {
		return false
	}
	if !s.peerCapabilitiesLearned() || !s.PCPLeaseSyncCapable() {
		return false
	}
	conn := s.getActiveConn()
	if conn == nil {
		return false
	}
	if len(leases) == 0 {
		return s.sendPCPLeaseSyncMsgOnConn(conn, PCPLeaseSyncMsg{Op: PCPLeaseSyncSnapshot, Epoch: epoch})
	}
	const maxChunkLeases = 4096
	if len(leases) <= maxChunkLeases {
		if probe, err := encodePCPLeaseSyncMsg(PCPLeaseSyncMsg{
			Op:     PCPLeaseSyncSnapshot,
			Epoch:  epoch,
			Leases: leases,
		}); err == nil && len(probe)+fullSetSeqTrailerLen <= maxSyncPayload {
			return s.sendEncodedPCPLeaseSyncOnConn(conn, probe)
		}
	}
	useChunkMeta := s.PCPLeaseSnapshotChunkMetaCapable()
	baseChunkOverhead := pcpLeaseHeaderLen + fullSetSeqTrailerLen
	if useChunkMeta {
		baseChunkOverhead += pcpLeaseChunkMetaLen
	}
	var chunks [][]pcp.SyncLease
	var cur []pcp.SyncLease
	chunkBytes := baseChunkOverhead
	var recBuf []byte
	for _, rec := range leases {
		var ok bool
		recBuf, ok = appendEncodedPCPLeaseRecord(recBuf[:0], rec)
		if !ok {
			continue
		}
		if baseChunkOverhead+len(recBuf) > pcpLeaseChunkBudget {
			slog.Warn("cluster sync: skipping oversize PCP lease record", "bytes", len(recBuf))
			continue
		}
		if len(cur) > 0 && (len(cur) >= maxChunkLeases || chunkBytes+len(recBuf) > pcpLeaseChunkBudget) {
			chunks = append(chunks, cur)
			cur = nil
			chunkBytes = baseChunkOverhead
		}
		cur = append(cur, rec)
		chunkBytes += len(recBuf)
	}
	if len(cur) > 0 {
		chunks = append(chunks, cur)
	}
	if len(chunks) == 0 {
		return s.sendPCPLeaseSyncMsgOnConn(conn, PCPLeaseSyncMsg{Op: PCPLeaseSyncSnapshot, Epoch: epoch})
	}
	if len(chunks) == 1 {
		return s.sendPCPLeaseSyncMsgOnConn(conn, PCPLeaseSyncMsg{
			Op:     PCPLeaseSyncSnapshot,
			Epoch:  epoch,
			Leases: chunks[0],
		})
	}
	if !useChunkMeta {
		for _, chunk := range chunks {
			if !s.sendPCPLeaseSyncMsgOnConn(conn, PCPLeaseSyncMsg{
				Op:     PCPLeaseSyncSnapshotChunk,
				Epoch:  epoch,
				Leases: chunk,
			}) {
				return false
			}
		}
		return true
	}
	if len(chunks) > maxPCPLeaseSnapshotChunks {
		slog.Warn("cluster sync: refusing PCP lease snapshot exceeding chunk cap",
			"chunks", len(chunks), "cap", maxPCPLeaseSnapshotChunks)
		s.stats.MalformedRecordsDropped.Add(1)
		return false
	}
	snapshotID := pcpSnapshotIDGen.Add(1)
	total := uint32(len(chunks))
	for i, chunk := range chunks {
		if !s.sendPCPLeaseSyncMsgOnConn(conn, PCPLeaseSyncMsg{
			Op:         PCPLeaseSyncSnapshotChunkMeta,
			Epoch:      epoch,
			SnapshotID: snapshotID,
			ChunkIndex: uint32(i),
			ChunkTotal: total,
			Leases:     chunk,
		}) {
			return false
		}
	}
	return true
}

func (s *SessionSync) handlePCPLeaseSync(conn net.Conn, payload []byte) bool {
	base, incarnation, seq := stripFullSetSeq(payload)
	if incarnation == 0 || seq == 0 {
		s.stats.MalformedRecordsDropped.Add(1)
		slog.Warn("cluster sync: dropping unsequenced PCP lease sync frame",
			"incarnation", incarnation, "seq", seq, "bytes", len(payload))
		return false
	}
	s.recvSeqMu.Lock()
	admit := s.pcpLeaseRecvSeq.newer(incarnation, seq)
	commitEpoch := s.recvEpoch
	s.recvSeqMu.Unlock()
	if !admit {
		slog.Warn("cluster sync: dropping out-of-order PCP lease sync frame",
			"incarnation", incarnation, "seq", seq)
		return false
	}
	msg, ok := decodePCPLeaseSyncMsg(base)
	if !ok {
		s.stats.MalformedRecordsDropped.Add(1)
		slog.Warn("cluster sync: dropping malformed PCP lease sync frame",
			"incarnation", incarnation, "seq", seq, "bytes", len(base))
		return false
	}
	if s.OnPCPLeaseSync == nil {
		return false
	}
	s.pcpLeaseApplyMu.Lock()
	s.recvSeqMu.Lock()
	applied := s.recvEpoch == commitEpoch && s.pcpLeaseRecvSeq.advanceIfNewer(incarnation, seq)
	s.recvSeqMu.Unlock()
	if !applied {
		s.pcpLeaseApplyMu.Unlock()
		return false
	}
	msg.RecvEpoch = commitEpoch
	msg.Incarnation = incarnation
	s.OnPCPLeaseSync(msg)
	s.pcpLeaseApplyMu.Unlock()
	return true
}
