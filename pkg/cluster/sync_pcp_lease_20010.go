package cluster

import (
	"encoding/binary"
	"fmt"
	"log/slog"
	"net"
	"net/netip"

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

	pcpLeaseWireVersion  uint8 = 1
	pcpLeaseHeaderLen          = 10 // version(1) + op(1) + epoch(4) + count(4)
	maxPCPLeaseRecords         = 65536
	maxPCPLeaseStringLen       = 256
	maxPCPLeaseFilters         = 64
	pcpLeaseChunkBudget        = maxSyncPayload - 4096
)

// PCPLeaseSyncOp classifies a replicated PCP HA sync frame (#20010).
const (
	PCPLeaseSyncUpsert        uint8 = 1
	PCPLeaseSyncDelete        uint8 = 2
	PCPLeaseSyncSnapshot      uint8 = 3
	PCPLeaseSyncSnapshotChunk uint8 = 4
)

func validPCPLeaseSyncOp(op uint8) bool {
	return op == PCPLeaseSyncUpsert ||
		op == PCPLeaseSyncDelete ||
		op == PCPLeaseSyncSnapshot ||
		op == PCPLeaseSyncSnapshotChunk
}

// PCPLeaseSyncMsg is one decoded HA PCP lease/epoch replication frame (#20010).
type PCPLeaseSyncMsg struct {
	Op     uint8
	Epoch  uint32
	Leases []pcp.SyncLease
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
	if len(msg.Leases) > maxPCPLeaseRecords {
		return nil, fmt.Errorf("too many PCP sync leases: %d > %d", len(msg.Leases), maxPCPLeaseRecords)
	}
	buf := make([]byte, pcpLeaseHeaderLen, pcpLeaseHeaderLen+len(msg.Leases)*96)
	buf[0] = pcpLeaseWireVersion
	buf[1] = msg.Op
	binary.LittleEndian.PutUint32(buf[2:6], msg.Epoch)
	var written uint32
	for _, rec := range msg.Leases {
		next, ok := appendEncodedPCPLeaseRecord(buf, rec)
		if !ok {
			continue
		}
		buf = next
		written++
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
	if count == 0 && (op == PCPLeaseSyncUpsert || op == PCPLeaseSyncDelete) {
		return PCPLeaseSyncMsg{}, false
	}
	// Minimum record bytes: 2+4+4+4+12+2+2+1+1+1+1+1 = 35 bytes.
	if uint64(count)*35 > uint64(len(data)-pcpLeaseHeaderLen) {
		return PCPLeaseSyncMsg{}, false
	}
	leases := make([]pcp.SyncLease, 0, count)
	off := pcpLeaseHeaderLen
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
	return PCPLeaseSyncMsg{Op: op, Epoch: epoch, Leases: leases}, true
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
	base, err := encodePCPLeaseSyncMsg(msg)
	if err != nil {
		slog.Warn("cluster sync: refusing invalid PCP lease sync payload", "err", err)
		s.stats.MalformedRecordsDropped.Add(1)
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
	err = s.writeFrameLocked(conn, syncMsgPCPLeaseSync, payload, nil)
	s.writeMu.Unlock()
	if err != nil {
		slog.Warn("cluster sync: PCP lease sync send error", "err", err)
		s.stats.Errors.Add(1)
		s.disconnectConn(conn, "pcp lease sync write failed", err)
		return false
	}
	return true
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

// QueuePCPLeaseSnapshot sends the full active PCP lease set and current epoch
// to the HA peer (chunking safely under maxSyncPayload when needed, #20010).
// Single-frame snapshots carry PCPLeaseSyncSnapshot so a pure standby can
// prune leases deleted during a disconnect; multi-frame snapshots carry
// PCPLeaseSyncSnapshotChunk so earlier chunks never prune later chunks.
func (s *SessionSync) QueuePCPLeaseSnapshot(epoch uint32, leases []pcp.SyncLease) bool {
	if s == nil {
		return false
	}
	if len(leases) == 0 {
		return s.sendPCPLeaseSyncMsg(PCPLeaseSyncMsg{Op: PCPLeaseSyncSnapshot, Epoch: epoch})
	}
	const maxChunkLeases = 4096
	if len(leases) <= maxChunkLeases {
		if probe, err := encodePCPLeaseSyncMsg(PCPLeaseSyncMsg{
			Op:     PCPLeaseSyncSnapshot,
			Epoch:  epoch,
			Leases: leases,
		}); err == nil && len(probe)+fullSetSeqTrailerLen <= maxSyncPayload {
			return s.sendPCPLeaseSyncMsg(PCPLeaseSyncMsg{
				Op:     PCPLeaseSyncSnapshot,
				Epoch:  epoch,
				Leases: leases,
			})
		}
	}
	var chunk []pcp.SyncLease
	chunkBytes := pcpLeaseHeaderLen + fullSetSeqTrailerLen
	var recBuf []byte
	flush := func() bool {
		if len(chunk) == 0 {
			return true
		}
		ok := s.sendPCPLeaseSyncMsg(PCPLeaseSyncMsg{
			Op:     PCPLeaseSyncSnapshotChunk,
			Epoch:  epoch,
			Leases: chunk,
		})
		chunk = chunk[:0]
		chunkBytes = pcpLeaseHeaderLen + fullSetSeqTrailerLen
		return ok
	}
	for _, rec := range leases {
		var ok bool
		recBuf, ok = appendEncodedPCPLeaseRecord(recBuf[:0], rec)
		if !ok {
			continue
		}
		if len(chunk) > 0 && (len(chunk) >= maxChunkLeases || chunkBytes+len(recBuf) > pcpLeaseChunkBudget) {
			if !flush() {
				return false
			}
		}
		chunk = append(chunk, rec)
		chunkBytes += len(recBuf)
	}
	return flush()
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
	s.OnPCPLeaseSync(msg)
	s.pcpLeaseApplyMu.Unlock()
	return true
}
