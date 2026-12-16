package cluster

import (
	"encoding/binary"
	"fmt"
	"log/slog"
	"net"
)

// Peer RETH neighbor sync (#18621).
//
// A standby HA node does not hold the RETH VIPs or connected prefixes for RGs
// owned by its peer, so its kernel cannot ARP/ND-resolve hosts on those
// segments before takeover (#18617 skips unheld RETH prefixes deliberately).
// As a result every failover started with a cold neighbor cache on the
// promoted node, costing initial packet drops/latency until on-demand ARP/ND
// resolved.
//
// Option B closes this gap by replicating publishable unicast neighbors from
// the owning primary's RETH prefixes over the authenticated SessionSync
// channel as a bounded, sequenced full-set frame (`syncMsgRethNeighbors = 54`,
// gated on `capFlag2RethNeighborSync = 1 << 5`). No SessionSyncWireVersion
// bump is needed: unknown post-install message types are ignored by pre-#18621
// receivers and the sender withholds frames until peer capabilities advertise
// `capFlag2RethNeighborSync`.
const (
	// syncMsgRethNeighbors carries a full-set snapshot of publishable unicast
	// neighbors on the sender's currently primary RETH logical units (#18621).
	// 54 is the first free post-install message id after 53
	// (syncMsgPersistentNatLeaseDeterministicTypedPool).
	syncMsgRethNeighbors = 54

	// MaxSyncedRethNeighbors bounds the number of neighbor entries in a single
	// RETH neighbor snapshot on both encode and decode.
	MaxSyncedRethNeighbors = 4096

	// maxRethNeighborSyncPayload is the per-type payload cap for
	// syncMsgRethNeighbors (registered as growable with syncExtensionReserve
	// headroom in syncMsgDescriptors). Worst-case 4096 IPv6 entries with
	// 64-byte RETH names + 256 owner RGs + fullSetSeqTrailerLen is ~386 KiB,
	// well under 512 KiB.
	maxRethNeighborSyncPayload = 512 * 1024

	rethNeighborWireVersion uint8 = 1
	maxRethNeighborNameLen        = 64
	maxRethOwnerRGIDs             = 256
	rethNeighborHeaderLen         = 8 // version(1) + flags(1) + ownerRGCount(2) + entryCount(4)

	// RethNeighborFlagIncomplete indicates that the sender omitted one or more
	// owned RGs from OwnerRGIDs and Entries because collection failed on at
	// least one unit/family or because the RG exceeded MaxSyncedRethNeighbors
	// (#20345). Omitted RGs must not be pruned on the standby.
	RethNeighborFlagIncomplete uint8 = 1 << 0
)

// SyncedRethNeighbor is one publishable unicast neighbor learned on a
// locally-primary RETH unit, replicated to the HA standby so takeover starts
// warm with zero cold ARP/ND misses (#18621).
type SyncedRethNeighbor struct {
	RethName string
	Unit     uint16
	VlanID   uint16
	RGID     uint16
	Family   uint8            // 4 (IPv4) or 6 (IPv6)
	IP       net.IP           // 4-byte IPv4 or 16-byte IPv6
	MAC      net.HardwareAddr // 6-byte unicast non-zero MAC
}

// RethNeighborSnapshot is one full-set snapshot of publishable RETH neighbors
// owned by the sender. OwnerRGIDs names ONLY the data RGs (> 0) for which the
// sender completed full collection across all units and both IPv4/IPv6
// families and whose complete entry set fit within MaxSyncedRethNeighbors
// without truncation (#20345). This allows the standby to clear stale
// peer-synced hints on completely collected RGs (including genuinely empty
// ones) while preserving warm hints on any RG omitted due to collection
// failure or cap overflow.
type RethNeighborSnapshot struct {
	Flags      uint8
	OwnerRGIDs []int
	Entries    []SyncedRethNeighbor
}

func validSyncedRethName(name []byte) bool {
	if len(name) == 0 || len(name) > maxRethNeighborNameLen {
		return false
	}
	for _, b := range name {
		if b <= 0x20 || b >= 0x7f {
			return false
		}
	}
	return true
}

func validSyncedRethMAC(mac []byte) bool {
	if len(mac) != 6 {
		return false
	}
	// Reject multicast/broadcast MACs (bit 0 of octet 0 set).
	if mac[0]&1 != 0 {
		return false
	}
	// Reject all-zero MAC.
	return (mac[0] | mac[1] | mac[2] | mac[3] | mac[4] | mac[5]) != 0
}

func validSyncedRethIP(family uint8, ip []byte) bool {
	switch family {
	case 4:
		if len(ip) != 4 {
			return false
		}
		// Reject unspecified (0.0.0.0), loopback (127.0.0.0/8),
		// multicast (224.0.0.0/4), and limited broadcast (255.255.255.255).
		if ip[0] == 0 && ip[1] == 0 && ip[2] == 0 && ip[3] == 0 {
			return false
		}
		if ip[0] == 127 {
			return false
		}
		if ip[0]&0xf0 == 0xe0 {
			return false
		}
		if ip[0] == 255 && ip[1] == 255 && ip[2] == 255 && ip[3] == 255 {
			return false
		}
		return true
	case 6:
		if len(ip) != 16 {
			return false
		}
		// Reject multicast (ff00::/8).
		if ip[0] == 0xff {
			return false
		}
		// Reject IPv4-mapped IPv6 (::ffff:0:0/96) on decode to match
		// normalizeSyncedIP(6, ip).
		var or10 byte
		for i := 0; i < 10; i++ {
			or10 |= ip[i]
		}
		if or10 == 0 && ip[10] == 0xff && ip[11] == 0xff {
			return false
		}
		// Reject unspecified (::) and loopback (::1).
		orHead := or10 | ip[10] | ip[11] | ip[12] | ip[13] | ip[14]
		if orHead == 0 && (ip[15] == 0 || ip[15] == 1) {
			return false
		}
		return true
	default:
		return false
	}
}

func normalizeSyncedIP(family uint8, ip net.IP) ([]byte, bool) {
	switch family {
	case 4:
		v4 := ip.To4()
		if v4 == nil || !validSyncedRethIP(4, v4) {
			return nil, false
		}
		return v4, true
	case 6:
		if len(ip) == 0 || ip.To4() != nil {
			return nil, false
		}
		v6 := ip.To16()
		if v6 == nil || !validSyncedRethIP(6, v6) {
			return nil, false
		}
		return v6, true
	default:
		return nil, false
	}
}

// encodeRethNeighborSnapshot performs a strict 2-pass pre-validated binary
// encode of snap. Pass 1 validates every RG ID and neighbor entry and computes
// the exact payload size; pass 2 performs a single allocation and writes the
// wire bytes.
func encodeRethNeighborSnapshot(snap RethNeighborSnapshot) ([]byte, error) {
	if len(snap.OwnerRGIDs) > maxRethOwnerRGIDs {
		return nil, fmt.Errorf("owner RG count %d exceeds cap %d", len(snap.OwnerRGIDs), maxRethOwnerRGIDs)
	}
	if len(snap.Entries) > MaxSyncedRethNeighbors {
		return nil, fmt.Errorf("neighbor count %d exceeds cap %d", len(snap.Entries), MaxSyncedRethNeighbors)
	}
	for i, rg := range snap.OwnerRGIDs {
		if rg <= 0 || rg > 0xffff {
			return nil, fmt.Errorf("owner RG[%d] = %d out of range [1..65535]", i, rg)
		}
	}

	// Pass 1: validate every entry and compute exact encoded length.
	totalLen := rethNeighborHeaderLen + len(snap.OwnerRGIDs)*2
	for i, e := range snap.Entries {
		if !validSyncedRethName([]byte(e.RethName)) {
			return nil, fmt.Errorf("entry[%d]: invalid reth name %q", i, e.RethName)
		}
		if e.VlanID > 4094 {
			return nil, fmt.Errorf("entry[%d]: vlan %d exceeds 4094", i, e.VlanID)
		}
		if e.RGID == 0 {
			return nil, fmt.Errorf("entry[%d]: rg_id must be > 0", i)
		}
		ipBytes, ok := normalizeSyncedIP(e.Family, e.IP)
		if !ok {
			return nil, fmt.Errorf("entry[%d]: invalid IP %v for family %d", i, e.IP, e.Family)
		}
		if !validSyncedRethMAC(e.MAC) {
			return nil, fmt.Errorf("entry[%d]: invalid MAC %v", i, e.MAC)
		}
		// nameLen(1) + name + unit(2) + vlan(2) + rg(2) + family(1) + ip(4|16) + mac(6)
		totalLen += 1 + len(e.RethName) + 2 + 2 + 2 + 1 + len(ipBytes) + 6
	}
	if totalLen+fullSetSeqTrailerLen > maxRethNeighborSyncPayload {
		return nil, fmt.Errorf("encoded payload %d exceeds cap %d", totalLen+fullSetSeqTrailerLen, maxRethNeighborSyncPayload)
	}

	// Pass 2: single allocation, write exact wire layout.
	buf := make([]byte, totalLen)
	buf[0] = rethNeighborWireVersion
	buf[1] = snap.Flags
	binary.LittleEndian.PutUint16(buf[2:4], uint16(len(snap.OwnerRGIDs)))
	binary.LittleEndian.PutUint32(buf[4:8], uint32(len(snap.Entries)))
	off := rethNeighborHeaderLen
	for _, rg := range snap.OwnerRGIDs {
		binary.LittleEndian.PutUint16(buf[off:off+2], uint16(rg))
		off += 2
	}
	for _, e := range snap.Entries {
		buf[off] = uint8(len(e.RethName))
		off++
		copy(buf[off:off+len(e.RethName)], e.RethName)
		off += len(e.RethName)
		binary.LittleEndian.PutUint16(buf[off:off+2], e.Unit)
		off += 2
		binary.LittleEndian.PutUint16(buf[off:off+2], e.VlanID)
		off += 2
		binary.LittleEndian.PutUint16(buf[off:off+2], e.RGID)
		off += 2
		buf[off] = e.Family
		off++
		ipBytes, _ := normalizeSyncedIP(e.Family, e.IP)
		copy(buf[off:off+len(ipBytes)], ipBytes)
		off += len(ipBytes)
		copy(buf[off:off+6], e.MAC)
		off += 6
	}
	return buf, nil
}

// decodeRethNeighborSnapshot performs a strict 2-pass decode. Pass 1 validates
// the entire wire buffer with zero heap allocations (rejecting unsupported
// versions, over-cap counts, truncated frames, family mismatches, invalid
// IPs/MACs/VLANs/RGIDs). Trailing bytes after the last entry are tolerated for
// forward-compatible #2170 extensions. Pass 2 allocates exact-sized output
// slices only after pass 1 succeeds.
func decodeRethNeighborSnapshot(data []byte) (RethNeighborSnapshot, bool) {
	if len(data) < rethNeighborHeaderLen {
		return RethNeighborSnapshot{}, false
	}
	if data[0] != rethNeighborWireVersion {
		return RethNeighborSnapshot{}, false
	}
	ownerCount := int(binary.LittleEndian.Uint16(data[2:4]))
	entryCount := int(binary.LittleEndian.Uint32(data[4:8]))
	if ownerCount > maxRethOwnerRGIDs || entryCount > MaxSyncedRethNeighbors {
		return RethNeighborSnapshot{}, false
	}
	off := rethNeighborHeaderLen
	if ownerCount*2 > len(data)-off {
		return RethNeighborSnapshot{}, false
	}
	for i := 0; i < ownerCount; i++ {
		rg := binary.LittleEndian.Uint16(data[off : off+2])
		if rg == 0 {
			return RethNeighborSnapshot{}, false
		}
		off += 2
	}
	entriesStart := off

	// Pass 1: zero-allocation validation of every entry.
	for i := 0; i < entryCount; i++ {
		if off >= len(data) {
			return RethNeighborSnapshot{}, false
		}
		nameLen := int(data[off])
		off++
		if nameLen == 0 || nameLen > maxRethNeighborNameLen || nameLen > len(data)-off {
			return RethNeighborSnapshot{}, false
		}
		if !validSyncedRethName(data[off : off+nameLen]) {
			return RethNeighborSnapshot{}, false
		}
		off += nameLen
		// unit(2) + vlan(2) + rg(2) + family(1) = 7 bytes
		if 7 > len(data)-off {
			return RethNeighborSnapshot{}, false
		}
		vlanID := binary.LittleEndian.Uint16(data[off+2 : off+4])
		rgID := binary.LittleEndian.Uint16(data[off+4 : off+6])
		family := data[off+6]
		off += 7
		if vlanID > 4094 || rgID == 0 {
			return RethNeighborSnapshot{}, false
		}
		ipLen := 0
		switch family {
		case 4:
			ipLen = 4
		case 6:
			ipLen = 16
		default:
			return RethNeighborSnapshot{}, false
		}
		if ipLen+6 > len(data)-off {
			return RethNeighborSnapshot{}, false
		}
		if !validSyncedRethIP(family, data[off:off+ipLen]) {
			return RethNeighborSnapshot{}, false
		}
		off += ipLen
		if !validSyncedRethMAC(data[off : off+6]) {
			return RethNeighborSnapshot{}, false
		}
		off += 6
	}

	// Pass 2: validated; allocate exact slices and copy fields.
	out := RethNeighborSnapshot{
		Flags:      data[1],
		OwnerRGIDs: make([]int, ownerCount),
		Entries:    make([]SyncedRethNeighbor, entryCount),
	}
	rgOff := rethNeighborHeaderLen
	for i := 0; i < ownerCount; i++ {
		out.OwnerRGIDs[i] = int(binary.LittleEndian.Uint16(data[rgOff : rgOff+2]))
		rgOff += 2
	}
	off = entriesStart
	for i := 0; i < entryCount; i++ {
		nameLen := int(data[off])
		off++
		rethName := string(data[off : off+nameLen])
		off += nameLen
		unit := binary.LittleEndian.Uint16(data[off : off+2])
		vlanID := binary.LittleEndian.Uint16(data[off+2 : off+4])
		rgID := binary.LittleEndian.Uint16(data[off+4 : off+6])
		family := data[off+6]
		off += 7
		ipLen := 4
		if family == 6 {
			ipLen = 16
		}
		ip := make(net.IP, ipLen)
		copy(ip, data[off:off+ipLen])
		off += ipLen
		mac := make(net.HardwareAddr, 6)
		copy(mac, data[off:off+6])
		off += 6
		out.Entries[i] = SyncedRethNeighbor{
			RethName: rethName,
			Unit:     unit,
			VlanID:   vlanID,
			RGID:     rgID,
			Family:   family,
			IP:       ip,
			MAC:      mac,
		}
	}
	return out, true
}

// QueueRethNeighbors sends a full-set snapshot of locally-primary RETH
// neighbors to the peer when the peer is connected and has advertised
// capFlag2RethNeighborSync (#18621). Returns true when a frame was written.
func (s *SessionSync) QueueRethNeighbors(snap RethNeighborSnapshot) bool {
	if s == nil {
		return false
	}
	if !s.peerCapabilitiesLearned() || !s.RethNeighborSyncCapable() {
		return false
	}
	conn := s.getActiveConn()
	if conn == nil {
		return false
	}
	base, err := encodeRethNeighborSnapshot(snap)
	if err != nil {
		slog.Warn("cluster sync: refusing invalid RETH neighbor snapshot", "err", err)
		s.stats.MalformedRecordsDropped.Add(1)
		return false
	}
	if len(base)+fullSetSeqTrailerLen > maxRethNeighborSyncPayload {
		slog.Warn("cluster sync: refusing oversize RETH neighbor snapshot",
			"bytes", len(base)+fullSetSeqTrailerLen, "cap", maxRethNeighborSyncPayload)
		s.stats.MalformedRecordsDropped.Add(1)
		return false
	}
	seq := s.rethNeighSeqCounter.Add(1)
	payload := appendFullSetSeq(base, s.syncEpoch, seq)
	s.writeMu.Lock()
	err = s.writeFrameLocked(conn, syncMsgRethNeighbors, payload, nil)
	s.writeMu.Unlock()
	if err != nil {
		slog.Warn("cluster sync: RETH neighbor snapshot send error", "err", err)
		s.stats.Errors.Add(1)
		s.disconnectConn(conn, "reth neighbors write failed", err)
		return false
	}
	slog.Debug("cluster sync: RETH neighbor snapshot sent",
		"owner_rgs", len(snap.OwnerRGIDs), "entries", len(snap.Entries), "seq", seq)
	return true
}

func (s *SessionSync) handleRethNeighbors(conn net.Conn, payload []byte) bool {
	base, incarnation, seq := stripFullSetSeq(payload)
	if incarnation == 0 || seq == 0 {
		s.stats.MalformedRecordsDropped.Add(1)
		slog.Warn("cluster sync: dropping unsequenced RETH neighbor snapshot",
			"incarnation", incarnation, "seq", seq, "bytes", len(payload))
		return false
	}
	s.recvSeqMu.Lock()
	admit := s.rethNeighRecvSeq.newer(incarnation, seq)
	commitEpoch := s.recvEpoch
	s.recvSeqMu.Unlock()
	if !admit {
		slog.Warn("cluster sync: dropping out-of-order RETH neighbor snapshot (stale sequence)",
			"incarnation", incarnation, "seq", seq)
		return false
	}
	snap, ok := decodeRethNeighborSnapshot(base)
	if !ok {
		s.stats.MalformedRecordsDropped.Add(1)
		slog.Warn("cluster sync: dropping malformed RETH neighbor snapshot",
			"incarnation", incarnation, "seq", seq, "bytes", len(base))
		return false
	}
	s.rethNeighApplyMu.Lock()
	s.recvSeqMu.Lock()
	applied := s.recvEpoch == commitEpoch && s.rethNeighRecvSeq.advanceIfNewer(incarnation, seq)
	s.recvSeqMu.Unlock()
	if !applied {
		s.rethNeighApplyMu.Unlock()
		slog.Warn("cluster sync: dropping out-of-order RETH neighbor snapshot (stale sequence)",
			"incarnation", incarnation, "seq", seq)
		return false
	}
	slog.Debug("cluster sync: received RETH neighbor snapshot",
		"owner_rgs", len(snap.OwnerRGIDs), "entries", len(snap.Entries),
		"incarnation", incarnation, "seq", seq)
	if s.OnRethNeighborsReceived != nil {
		s.OnRethNeighborsReceived(snap)
	}
	s.rethNeighApplyMu.Unlock()
	return true
}
