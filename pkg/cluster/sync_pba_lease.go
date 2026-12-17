package cluster

import (
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"

	"github.com/psaab/xpf/pkg/dataplane/userspace"
)

// ErrPBABlockLeaseNotConnected reports that QueuePBABlockLeases had no active
// peer sync connection to write the PBA snapshot to (#20765).
var ErrPBABlockLeaseNotConnected = errors.New("pba block lease sync: peer not connected")

const (
	// syncMsgPBABlockLease carries a chunked snapshot of active and hold-down
	// dynamic Port Block Allocation (RFC 6888) block leases over the existing
	// HA session-sync channel (#19581). Gated behind peerCapabilitiesLearned()
	// and PeerSnapshotProtocolVersion() >= userspace.MinProtocolPBABlockLease.
	syncMsgPBABlockLease = 55

	pbaLeaseWireVersion = 1
	pbaHeaderLen        = 14 // version(1) + flags(1) + epoch(8) + count(4)
	// Minimum valid encoded record size:
	// nameLen(2) + subLen(1)+4 + routingScope(4) + extLen(1)+4 + ports(4) + gens/timers(24) + state(1) = 45 bytes.
	pbaMinRecordBytes  = 45
	maxPBALeaseRecords = 131072
	// Keep every encoded chunk safely below maxSyncPayload (16 MiB).
	pbaDefaultChunkBudget = maxSyncPayload - 4096

	pbaFlagFullSet   byte = 1 << 0
	pbaFlagChunkMore byte = 1 << 1
)

func appendEncodedPBARecord(dst []byte, l userspace.PBABlockSyncWire) ([]byte, bool) {
	subIP, err := netip.ParseAddr(l.SubscriberIP)
	if err != nil {
		return dst, false
	}
	extIP, err := netip.ParseAddr(l.ExternalIP)
	if err != nil {
		return dst, false
	}
	if len(l.PoolName) > 65535 {
		return dst, false
	}
	subIP = subIP.Unmap()
	extIP = extIP.Unmap()
	var u16 [2]byte
	var u32 [4]byte
	var u64 [8]byte

	binary.LittleEndian.PutUint16(u16[:], uint16(len(l.PoolName)))
	dst = append(dst, u16[:]...)
	dst = append(dst, l.PoolName...)

	subBytes := subIP.AsSlice()
	dst = append(dst, byte(len(subBytes)))
	dst = append(dst, subBytes...)

	binary.LittleEndian.PutUint32(u32[:], l.RoutingScope)
	dst = append(dst, u32[:]...)

	extBytes := extIP.AsSlice()
	dst = append(dst, byte(len(extBytes)))
	dst = append(dst, extBytes...)

	binary.LittleEndian.PutUint16(u16[:], l.PortLow)
	dst = append(dst, u16[:]...)
	binary.LittleEndian.PutUint16(u16[:], l.PortHigh)
	dst = append(dst, u16[:]...)

	binary.LittleEndian.PutUint64(u64[:], l.Generation)
	dst = append(dst, u64[:]...)
	binary.LittleEndian.PutUint64(u64[:], l.RemainingActiveNS)
	dst = append(dst, u64[:]...)
	binary.LittleEndian.PutUint64(u64[:], l.RemainingHoldDownNS)
	dst = append(dst, u64[:]...)
	dst = append(dst, l.State)
	return dst, true
}

// EncodePBABlockLeasePayload encodes PBA block lease records into a single
// compact length-bounded binary payload, backpatching the exact encoded count
// so skipped invalid records never corrupt the batch (#19581).
func EncodePBABlockLeasePayload(leases []userspace.PBABlockSyncWire) ([]byte, error) {
	chunks, err := EncodePBABlockLeaseChunks(leases, 0, pbaDefaultChunkBudget)
	if err != nil {
		return nil, err
	}
	if len(chunks) != 1 {
		return nil, fmt.Errorf("pba lease payload requires %d chunks (exceeds %d bytes)", len(chunks), pbaDefaultChunkBudget)
	}
	return chunks[0], nil
}

// EncodePBABlockLeaseChunks encodes `leases` into one or more payloads each
// strictly <= `chunkBudget` bytes (defaulting to `pbaDefaultChunkBudget` <=
// `maxSyncPayload`), backpatching exact per-chunk counts and setting
// `pbaFlagFullSet` / `pbaFlagChunkMore` (#19581). An empty input produces one
// empty full-set flush payload so standby peers clear stale imported leases.
func EncodePBABlockLeaseChunks(leases []userspace.PBABlockSyncWire, epoch uint64, chunkBudget int) ([][]byte, error) {
	if len(leases) > maxPBALeaseRecords {
		return nil, fmt.Errorf("pba lease batch exceeds max records (%d > %d)", len(leases), maxPBALeaseRecords)
	}
	if chunkBudget <= pbaHeaderLen+pbaMinRecordBytes || chunkBudget > maxSyncPayload {
		chunkBudget = pbaDefaultChunkBudget
	}
	newHeader := func(flags byte) []byte {
		buf := make([]byte, pbaHeaderLen, 256)
		buf[0] = pbaLeaseWireVersion
		buf[1] = flags
		binary.LittleEndian.PutUint64(buf[2:10], epoch)
		// buf[10:14] = count, backpatched when finalizing chunk.
		return buf
	}
	var chunks [][]byte
	cur := newHeader(pbaFlagFullSet)
	var curCount uint32
	for _, l := range leases {
		prevLen := len(cur)
		next, ok := appendEncodedPBARecord(cur, l)
		if !ok {
			cur = cur[:prevLen]
			continue
		}
		if len(next) > chunkBudget && curCount > 0 {
			// Finalize previous chunk with chunkMore set and start a fresh chunk.
			recBytes := append([]byte(nil), next[prevLen:]...)
			cur = cur[:prevLen]
			cur[1] |= pbaFlagChunkMore
			binary.LittleEndian.PutUint32(cur[10:14], curCount)
			chunks = append(chunks, cur)

			cur = newHeader(pbaFlagFullSet)
			cur = append(cur, recBytes...)
			curCount = 1
			if len(cur) > chunkBudget {
				return nil, fmt.Errorf("single pba lease record (%d bytes) exceeds chunk budget %d", len(cur), chunkBudget)
			}
			continue
		}
		if len(next) > chunkBudget {
			return nil, fmt.Errorf("single pba lease record (%d bytes) exceeds chunk budget %d", len(next), chunkBudget)
		}
		cur = next
		curCount++
	}
	binary.LittleEndian.PutUint32(cur[10:14], curCount)
	chunks = append(chunks, cur)
	return chunks, nil
}

// DecodePBABlockLeasePayload decodes a binary PBA block lease payload,
// validating record count against remaining payload bytes BEFORE allocation to
// prevent memory exhaustion on crafted short frames (#19581).
func DecodePBABlockLeasePayload(buf []byte) ([]userspace.PBABlockSyncWire, bool) {
	leases, _, _, ok := DecodePBABlockLeasePayloadMeta(buf)
	return leases, ok
}

// DecodePBABlockLeasePayloadMeta decodes a binary PBA block lease payload and
// returns `(leases, epoch, flags, ok)`.
func DecodePBABlockLeasePayloadMeta(buf []byte) ([]userspace.PBABlockSyncWire, uint64, byte, bool) {
	if len(buf) < pbaHeaderLen || buf[0] != pbaLeaseWireVersion {
		return nil, 0, 0, false
	}
	flags := buf[1]
	epoch := binary.LittleEndian.Uint64(buf[2:10])
	count := binary.LittleEndian.Uint32(buf[10:14])
	if count > maxPBALeaseRecords {
		return nil, 0, 0, false
	}
	// Seat 2 #9 DoS guard: verify payload can physically hold `count` records
	// BEFORE allocating the slice!
	maxPossible := uint64(len(buf)-pbaHeaderLen) / pbaMinRecordBytes
	if uint64(count) > maxPossible {
		return nil, 0, 0, false
	}
	off := pbaHeaderLen
	out := make([]userspace.PBABlockSyncWire, 0, int(count))
	for i := uint32(0); i < count; i++ {
		if off+2 > len(buf) {
			return nil, 0, 0, false
		}
		nameLen := int(binary.LittleEndian.Uint16(buf[off : off+2]))
		off += 2
		if off+nameLen+1 > len(buf) {
			return nil, 0, 0, false
		}
		poolName := string(buf[off : off+nameLen])
		off += nameLen

		subLen := int(buf[off])
		off++
		if (subLen != 4 && subLen != 16) || off+subLen+4+1 > len(buf) {
			return nil, 0, 0, false
		}
		subIP, ok := netip.AddrFromSlice(buf[off : off+subLen])
		if !ok {
			return nil, 0, 0, false
		}
		off += subLen

		routingScope := binary.LittleEndian.Uint32(buf[off : off+4])
		off += 4

		extLen := int(buf[off])
		off++
		if (extLen != 4 && extLen != 16) || off+extLen+2+2+8+8+8+1 > len(buf) {
			return nil, 0, 0, false
		}
		extIP, ok := netip.AddrFromSlice(buf[off : off+extLen])
		if !ok {
			return nil, 0, 0, false
		}
		off += extLen

		portLow := binary.LittleEndian.Uint16(buf[off : off+2])
		portHigh := binary.LittleEndian.Uint16(buf[off+2 : off+4])
		gen := binary.LittleEndian.Uint64(buf[off+4 : off+12])
		remActive := binary.LittleEndian.Uint64(buf[off+12 : off+20])
		remHold := binary.LittleEndian.Uint64(buf[off+20 : off+28])
		state := buf[off+28]
		off += 29

		out = append(out, userspace.PBABlockSyncWire{
			PoolName:            poolName,
			SubscriberIP:        subIP.String(),
			RoutingScope:        routingScope,
			ExternalIP:          extIP.String(),
			PortLow:             portLow,
			PortHigh:            portHigh,
			Generation:          gen,
			RemainingActiveNS:   remActive,
			RemainingHoldDownNS: remHold,
			State:               state,
		})
	}
	if off != len(buf) {
		return nil, 0, 0, false
	}
	return out, epoch, flags, true
}

// PeerSupportsPBABlockLease reports whether the connected HA peer has
// advertised capability for `syncMsgPBABlockLease = 55` (#19581).
func (s *SessionSync) PeerSupportsPBABlockLease() bool {
	if s == nil {
		return false
	}
	return s.peerCapabilitiesLearned() && s.PeerSnapshotProtocolVersion() >= userspace.MinProtocolPBABlockLease
}

// QueuePBABlockLeases sends a chunked snapshot of active/hold-down PBA block
// leases to the connected HA peer over the session-sync channel (#19581).
// Gated strictly on peer capability advertisement so older peers never receive
// unsupported message type 55.
func (s *SessionSync) QueuePBABlockLeases(leases []userspace.PBABlockSyncWire) error {
	if s == nil {
		return ErrPBABlockLeaseNotConnected
	}
	conn := s.getActiveConn()
	if conn == nil {
		return ErrPBABlockLeaseNotConnected
	}
	if !s.peerCapabilitiesLearned() {
		return ErrPBABlockLeaseNotConnected
	}
	if s.PeerSnapshotProtocolVersion() < userspace.MinProtocolPBABlockLease {
		return nil
	}
	epoch := s.pbaSyncEpoch.Add(1)
	chunks, err := EncodePBABlockLeaseChunks(leases, epoch, pbaDefaultChunkBudget)
	if err != nil {
		return err
	}
	s.writeMu.Lock()
	for _, payload := range chunks {
		if err = s.writeFrameLocked(conn, syncMsgPBABlockLease, payload, nil); err != nil {
			break
		}
	}
	s.writeMu.Unlock()
	if err != nil {
		s.stats.Errors.Add(1)
		s.disconnectConn(conn, "pba block lease write failed", err)
	}
	return err
}

func (s *SessionSync) handlePBABlockLease(_ net.Conn, payload []byte) bool {
	leases, epoch, flags, ok := DecodePBABlockLeasePayloadMeta(payload)
	if !ok {
		s.stats.MalformedRecordsDropped.Add(1)
		slog.Warn("cluster sync: dropping malformed PBA block lease payload", "bytes", len(payload))
		return false
	}
	inc := s.peerIncarnationState()
	// Reject stale out-of-order epochs (allow epoch==0 for synthetic unit tests
	// and same-epoch multi-chunk continuations).
	if epoch > 0 {
		for {
			prev := inc.pbaLastRxEpoch.Load()
			if epoch < prev {
				return true
			}
			if epoch == prev || inc.pbaLastRxEpoch.CompareAndSwap(prev, epoch) {
				break
			}
		}
	}

	// Reassemble multi-chunk epochs per peer incarnation before firing
	// OnPBABlockLeasesReceived once with the complete set (Seat 2 #8).
	var fullSet []userspace.PBABlockSyncWire
	more := flags&pbaFlagChunkMore != 0

	s.pbaRxMu.Lock()
	if s.pbaRxIncarnation != inc || (epoch != 0 && s.pbaRxEpoch != epoch) {
		s.pbaRxIncarnation = inc
		s.pbaRxEpoch = epoch
		s.pbaRxBuf = s.pbaRxBuf[:0]
	}
	if len(s.pbaRxBuf)+len(leases) > maxPBALeaseRecords {
		s.pbaRxBuf = s.pbaRxBuf[:0]
		s.pbaRxMu.Unlock()
		s.stats.MalformedRecordsDropped.Add(1)
		slog.Warn("cluster sync: dropping oversized multi-chunk PBA lease snapshot",
			"epoch", epoch, "chunk_len", len(leases))
		return false
	}
	if more {
		s.pbaRxBuf = append(s.pbaRxBuf, leases...)
		s.pbaRxMu.Unlock()
		return true
	}
	if len(s.pbaRxBuf) > 0 {
		fullSet = make([]userspace.PBABlockSyncWire, 0, len(s.pbaRxBuf)+len(leases))
		fullSet = append(fullSet, s.pbaRxBuf...)
		fullSet = append(fullSet, leases...)
		s.pbaRxBuf = s.pbaRxBuf[:0]
	} else {
		fullSet = leases
	}
	s.pbaRxMu.Unlock()

	if s.OnPBABlockLeasesReceived != nil {
		s.OnPBABlockLeasesReceived(fullSet)
	}
	return true
}
