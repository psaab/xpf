package cluster

import (
	"encoding/binary"
	"fmt"
	"log/slog"
	"net"
	"net/netip"

	"github.com/psaab/xpf/pkg/dataplane/userspace"
)

// Peer RFC 2890 GRE TX sequence watermark sync (#20724).
//
// Replicates initialized per-tunnel GRE TX sequence high-water marks from
// locally-primary nodes to the standby peer over the authenticated SessionSync
// channel as a bounded, sequenced full-set frame (`syncMsgGreTxSeq = 59`).
// Additive and version-bump-free on the #20174 precedent: pre-#20724 peers
// ignore unknown post-install message types without tearing down the sync link.
const (
	// syncMsgGreTxSeq carries initialized per-tunnel RFC 2890 GRE TX sequence
	// high-water marks (type 59, after #20010 syncMsgPCPLeaseSync = 58).
	syncMsgGreTxSeq = 59

	greTxSeqWireVersion uint8 = 1
	greTxSeqHeaderLen         = 5 // version(1) + count(4)

	// MaxSyncedGreTxSeqs bounds the number of tunnel watermarks in one frame.
	MaxSyncedGreTxSeqs = 4096

	// maxGreTxSeqTableLen bounds transport_table bytes per record.
	maxGreTxSeqTableLen = 128

	// maxGreTxSeqSyncPayload caps the binary payload + fullSetSeq trailer at 256 KiB.
	maxGreTxSeqSyncPayload = 256 * 1024
)

func encodeGreTxSeqSnapshot(entries []userspace.GreTxSeqWire) ([]byte, error) {
	if len(entries) == 0 {
		return nil, fmt.Errorf("gre tx seq snapshot must be non-empty")
	}
	if len(entries) > MaxSyncedGreTxSeqs {
		return nil, fmt.Errorf("gre tx seq count %d exceeds cap %d", len(entries), MaxSyncedGreTxSeqs)
	}
	// Pass 1: validate and compute exact byte length.
	totalLen := greTxSeqHeaderLen
	type validated struct {
		famByte byte
		src     []byte
		dst     []byte
		key     uint32
		txSeq   uint32
		table   string
	}
	rows := make([]validated, 0, len(entries))
	for _, e := range entries {
		var famByte byte
		switch e.OuterFamily {
		case "inet":
			famByte = 4
		case "inet6":
			famByte = 6
		default:
			return nil, fmt.Errorf("invalid outer_family %q", e.OuterFamily)
		}
		src, err := netip.ParseAddr(e.Source)
		if err != nil {
			return nil, fmt.Errorf("invalid source %q: %w", e.Source, err)
		}
		dst, err := netip.ParseAddr(e.Destination)
		if err != nil {
			return nil, fmt.Errorf("invalid destination %q: %w", e.Destination, err)
		}
		var srcB, dstB []byte
		if famByte == 4 {
			src = src.Unmap()
			dst = dst.Unmap()
			if !src.Is4() || !dst.Is4() {
				return nil, fmt.Errorf("inet outer_family with non-v4 endpoints (%s -> %s)", e.Source, e.Destination)
			}
			a4s := src.As4()
			a4d := dst.As4()
			srcB = a4s[:]
			dstB = a4d[:]
		} else {
			if src.Is4In6() || dst.Is4In6() || !src.Is6() || !dst.Is6() {
				return nil, fmt.Errorf("inet6 outer_family with non-v6 or v4-mapped endpoints (%s -> %s)", e.Source, e.Destination)
			}
			a16s := src.As16()
			a16d := dst.As16()
			srcB = a16s[:]
			dstB = a16d[:]
		}
		if len(e.TransportTable) > maxGreTxSeqTableLen {
			return nil, fmt.Errorf("transport_table len %d exceeds cap %d", len(e.TransportTable), maxGreTxSeqTableLen)
		}
		// fam(1) + src(4|16) + dst(4|16) + key(4) + tx_seq(4) + tblLen(2) + tbl
		totalLen += 1 + len(srcB) + len(dstB) + 4 + 4 + 2 + len(e.TransportTable)
		rows = append(rows, validated{
			famByte: famByte,
			src:     append([]byte(nil), srcB...),
			dst:     append([]byte(nil), dstB...),
			key:     e.Key,
			txSeq:   e.TxSeq,
			table:   e.TransportTable,
		})
	}
	if totalLen+fullSetSeqTrailerLen > maxGreTxSeqSyncPayload {
		return nil, fmt.Errorf("encoded payload %d exceeds cap %d", totalLen+fullSetSeqTrailerLen, maxGreTxSeqSyncPayload)
	}

	// Pass 2: serialize deterministically.
	buf := make([]byte, totalLen)
	buf[0] = greTxSeqWireVersion
	binary.LittleEndian.PutUint32(buf[1:5], uint32(len(rows)))
	off := greTxSeqHeaderLen
	for _, r := range rows {
		buf[off] = r.famByte
		off++
		copy(buf[off:off+len(r.src)], r.src)
		off += len(r.src)
		copy(buf[off:off+len(r.dst)], r.dst)
		off += len(r.dst)
		binary.LittleEndian.PutUint32(buf[off:off+4], r.key)
		off += 4
		binary.LittleEndian.PutUint32(buf[off:off+4], r.txSeq)
		off += 4
		binary.LittleEndian.PutUint16(buf[off:off+2], uint16(len(r.table)))
		off += 2
		copy(buf[off:off+len(r.table)], r.table)
		off += len(r.table)
	}
	return buf, nil
}

func decodeGreTxSeqSnapshot(data []byte) ([]userspace.GreTxSeqWire, bool) {
	if len(data) < greTxSeqHeaderLen || data[0] != greTxSeqWireVersion {
		return nil, false
	}
	count := int(binary.LittleEndian.Uint32(data[1:5]))
	if count == 0 || count > MaxSyncedGreTxSeqs {
		return nil, false
	}
	// Pass 1: validate exact framing and address families before allocating.
	off := greTxSeqHeaderLen
	for i := 0; i < count; i++ {
		if off >= len(data) {
			return nil, false
		}
		famByte := data[off]
		var addrLen int
		switch famByte {
		case 4:
			addrLen = 4
		case 6:
			addrLen = 16
		default:
			return nil, false
		}
		off++
		need := addrLen*2 + 4 + 4 + 2
		if need > len(data)-off {
			return nil, false
		}
		srcAddr, okS := netip.AddrFromSlice(data[off : off+addrLen])
		dstAddr, okD := netip.AddrFromSlice(data[off+addrLen : off+addrLen*2])
		if !okS || !okD {
			return nil, false
		}
		if famByte == 6 {
			if srcAddr.Is4In6() || dstAddr.Is4In6() || !srcAddr.Unmap().Is6() || !dstAddr.Unmap().Is6() {
				return nil, false
			}
		} else if !srcAddr.Unmap().Is4() || !dstAddr.Unmap().Is4() {
			return nil, false
		}
		off += addrLen*2 + 8
		tblLen := int(binary.LittleEndian.Uint16(data[off : off+2]))
		off += 2
		if tblLen > maxGreTxSeqTableLen || tblLen > len(data)-off {
			return nil, false
		}
		off += tblLen
	}
	if off != len(data) {
		return nil, false
	}

	// Pass 2: materialize decoded entries.
	out := make([]userspace.GreTxSeqWire, count)
	off = greTxSeqHeaderLen
	for i := 0; i < count; i++ {
		famByte := data[off]
		off++
		var famStr string
		var addrLen int
		if famByte == 4 {
			famStr = "inet"
			addrLen = 4
		} else {
			famStr = "inet6"
			addrLen = 16
		}
		srcAddr, ok := netip.AddrFromSlice(data[off : off+addrLen])
		if !ok {
			return nil, false
		}
		off += addrLen
		dstAddr, ok := netip.AddrFromSlice(data[off : off+addrLen])
		if !ok {
			return nil, false
		}
		off += addrLen
		if famByte == 6 {
			if srcAddr.Is4In6() || dstAddr.Is4In6() || !srcAddr.Unmap().Is6() || !dstAddr.Unmap().Is6() {
				return nil, false
			}
		} else if !srcAddr.Unmap().Is4() || !dstAddr.Unmap().Is4() {
			return nil, false
		}
		key := binary.LittleEndian.Uint32(data[off : off+4])
		off += 4
		txSeq := binary.LittleEndian.Uint32(data[off : off+4])
		off += 4
		tblLen := int(binary.LittleEndian.Uint16(data[off : off+2]))
		off += 2
		tbl := string(data[off : off+tblLen])
		off += tblLen
		out[i] = userspace.GreTxSeqWire{
			OuterFamily:    famStr,
			Source:         srcAddr.Unmap().String(),
			Destination:    dstAddr.Unmap().String(),
			Key:            key,
			TransportTable: tbl,
			TxSeq:          txSeq,
		}
	}
	return out, true
}

// QueueGreTxSeqs sends a sequenced full-set snapshot of initialized RFC 2890
// GRE TX sequence watermarks to the connected HA peer (#20724). Returns true
// when the frame was written.
func (s *SessionSync) QueueGreTxSeqs(entries []userspace.GreTxSeqWire) bool {
	if s == nil || len(entries) == 0 {
		return false
	}
	conn := s.getActiveConn()
	if conn == nil {
		return false
	}
	base, err := encodeGreTxSeqSnapshot(entries)
	if err != nil {
		slog.Warn("cluster sync: refusing invalid GRE TX sequence snapshot", "err", err)
		s.stats.MalformedRecordsDropped.Add(1)
		return false
	}
	seq := s.greTxSeqCounter.Add(1)
	payload := appendFullSetSeq(base, s.syncEpoch, seq)
	s.writeMu.Lock()
	err = s.writeFrameLocked(conn, syncMsgGreTxSeq, payload, nil)
	s.writeMu.Unlock()
	if err != nil {
		slog.Warn("cluster sync: GRE TX sequence snapshot send error", "err", err)
		s.stats.Errors.Add(1)
		s.disconnectConn(conn, "gre tx seq write failed", err)
		return false
	}
	slog.Debug("cluster sync: GRE TX sequence snapshot sent", "entries", len(entries), "seq", seq)
	return true
}

func (s *SessionSync) handleGreTxSeqs(_ net.Conn, payload []byte) bool {
	base, incarnation, seq := stripFullSetSeq(payload)
	if incarnation == 0 || seq == 0 || len(base) == 0 {
		s.stats.MalformedRecordsDropped.Add(1)
		slog.Warn("cluster sync: dropping unsequenced or empty GRE TX sequence snapshot",
			"incarnation", incarnation, "seq", seq, "bytes", len(payload))
		return false
	}
	entries, ok := decodeGreTxSeqSnapshot(base)
	if !ok {
		s.stats.MalformedRecordsDropped.Add(1)
		slog.Warn("cluster sync: dropping malformed GRE TX sequence snapshot",
			"incarnation", incarnation, "seq", seq, "bytes", len(base))
		return false
	}
	s.recvSeqMu.Lock()
	admit := s.greTxSeqRecvSeq.newer(incarnation, seq)
	commitEpoch := s.recvEpoch
	s.recvSeqMu.Unlock()
	if !admit {
		slog.Warn("cluster sync: dropping out-of-order GRE TX sequence snapshot (stale sequence)",
			"incarnation", incarnation, "seq", seq)
		return false
	}
	s.greTxSeqApplyMu.Lock()
	defer s.greTxSeqApplyMu.Unlock()
	s.recvSeqMu.Lock()
	stillNewer := s.recvEpoch == commitEpoch && s.greTxSeqRecvSeq.newer(incarnation, seq)
	s.recvSeqMu.Unlock()
	if !stillNewer {
		slog.Warn("cluster sync: dropping out-of-order GRE TX sequence snapshot (stale sequence)",
			"incarnation", incarnation, "seq", seq)
		return false
	}
	if s.OnGreTxSeqsReceived != nil {
		if err := s.OnGreTxSeqsReceived(entries); err != nil {
			s.stats.MalformedRecordsDropped.Add(1)
			slog.Warn("cluster sync: rejecting GRE TX sequence snapshot",
				"incarnation", incarnation, "seq", seq, "err", err)
			return false
		}
	}
	s.recvSeqMu.Lock()
	applied := s.recvEpoch == commitEpoch && s.greTxSeqRecvSeq.advanceIfNewer(incarnation, seq)
	s.recvSeqMu.Unlock()
	return applied
}
