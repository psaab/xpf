package cluster

import (
	"encoding/binary"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"sort"
	"time"
)

const (
	// syncMsgPDPIOSync carries the sender's currently advertised RG-scoped
	// DHCPv6-PD RA prefixes (keyed by logical RETH RA interface) so the HA peer
	// can emit RFC 7084 L-13 / RFC 9096 §3.5 PreferredLifetime=0 deprecation
	// PIOs on RG failover when each node holds a distinct delegation (#20144).
	// Additive post-install message type (57, after #20174 syncMsgLBAgentState = 56);
	// senders gate transmission on capFlag2PDPIOSync without bumping
	// SessionSyncWireVersion.
	syncMsgPDPIOSync = 57

	pdPIOWireVersion      uint8 = 1
	maxPDPIOSyncPayload         = 64 * 1024
	maxPDPIOEntries             = 512
	maxPDPIOIfaceLen            = 64
	pdPIOHeaderLen              = 4 // version(1) + flags(1) + count(2)
	maxPDPIODeprecateLife       = 7200 * time.Second
)

// PeerPDPIOEntry is one active RG-scoped DHCPv6-PD sub-prefix advertised on a
// logical RA interface by the owning HA primary (#20144). ExpiresAt and
// InitialValid are populated by PeerPDPIOs on the receiving node so buildRAConfigs
// emits a stable RAPrefix digest across 2s reconcile ticks until expiry.
type PeerPDPIOEntry struct {
	RAIface        string
	Prefix         netip.Prefix
	ValidRemaining time.Duration
	InitialValid   time.Duration
	ExpiresAt      time.Time
}

type peerPDPIORecord struct {
	raIface      string
	prefix       netip.Prefix
	initialValid time.Duration
	expiresAt    time.Time
}

func validPDPIOIface(name []byte) bool {
	if len(name) == 0 || len(name) > maxPDPIOIfaceLen {
		return false
	}
	for _, b := range name {
		if b <= 0x20 || b >= 0x7f {
			return false
		}
	}
	return true
}

func encodePeerPDPIOs(entries []PeerPDPIOEntry) ([]byte, error) {
	if len(entries) > maxPDPIOEntries {
		return nil, fmt.Errorf("too many PD PIO entries: %d > %d", len(entries), maxPDPIOEntries)
	}
	totalLen := pdPIOHeaderLen
	for _, e := range entries {
		if !validPDPIOIface([]byte(e.RAIface)) {
			return nil, fmt.Errorf("invalid PD PIO interface name %q", e.RAIface)
		}
		if !e.Prefix.IsValid() || !e.Prefix.Addr().Is6() {
			return nil, fmt.Errorf("invalid IPv6 PD PIO prefix %v", e.Prefix)
		}
		totalLen += 2 + len(e.RAIface) + 16 + 1 + 4
	}
	buf := make([]byte, totalLen)
	buf[0] = pdPIOWireVersion
	buf[1] = 0
	binary.LittleEndian.PutUint16(buf[2:4], uint16(len(entries)))
	off := pdPIOHeaderLen
	for _, e := range entries {
		binary.LittleEndian.PutUint16(buf[off:off+2], uint16(len(e.RAIface)))
		off += 2
		copy(buf[off:off+len(e.RAIface)], e.RAIface)
		off += len(e.RAIface)
		masked := e.Prefix.Masked()
		a16 := masked.Addr().As16()
		copy(buf[off:off+16], a16[:])
		off += 16
		buf[off] = byte(masked.Bits())
		off++
		rem := e.ValidRemaining
		if rem < 0 {
			rem = 0
		}
		if rem > maxPDPIODeprecateLife {
			rem = maxPDPIODeprecateLife
		}
		secs := uint32(rem / time.Second)
		if rem > 0 && secs == 0 {
			secs = 1
		}
		binary.LittleEndian.PutUint32(buf[off:off+4], secs)
		off += 4
	}
	return buf, nil
}

func decodePeerPDPIOs(data []byte) ([]PeerPDPIOEntry, bool) {
	if len(data) < pdPIOHeaderLen {
		return nil, false
	}
	if data[0] != pdPIOWireVersion || data[1] != 0 {
		return nil, false
	}
	count := int(binary.LittleEndian.Uint16(data[2:4]))
	if count > maxPDPIOEntries {
		return nil, false
	}
	out := make([]PeerPDPIOEntry, 0, count)
	off := pdPIOHeaderLen
	for i := 0; i < count; i++ {
		if off+2 > len(data) {
			return nil, false
		}
		ifaceLen := int(binary.LittleEndian.Uint16(data[off : off+2]))
		off += 2
		if ifaceLen == 0 || ifaceLen > maxPDPIOIfaceLen || off+ifaceLen+21 > len(data) {
			return nil, false
		}
		ifaceBytes := data[off : off+ifaceLen]
		if !validPDPIOIface(ifaceBytes) {
			return nil, false
		}
		raIface := string(ifaceBytes)
		off += ifaceLen
		var a16 [16]byte
		copy(a16[:], data[off:off+16])
		off += 16
		bits := int(data[off])
		off++
		if bits <= 0 || bits > 128 {
			return nil, false
		}
		addr := netip.AddrFrom16(a16)
		if addr.IsUnspecified() || addr.IsMulticast() || addr.IsLoopback() {
			return nil, false
		}
		pfx := netip.PrefixFrom(addr, bits).Masked()
		secs := binary.LittleEndian.Uint32(data[off : off+4])
		off += 4
		rem := time.Duration(secs) * time.Second
		if rem > maxPDPIODeprecateLife {
			rem = maxPDPIODeprecateLife
		}
		out = append(out, PeerPDPIOEntry{
			RAIface:        raIface,
			Prefix:         pfx,
			ValidRemaining: rem,
		})
	}
	if off != len(data) {
		return nil, false
	}
	return out, true
}

// QueuePDPIOSnapshot sends the sender's active RG-scoped PD PIOs to the HA peer
// when the peer is connected and has advertised capFlag2PDPIOSync (#20144).
// Returns true when a frame was written on the active sync stream.
func (s *SessionSync) QueuePDPIOSnapshot(entries []PeerPDPIOEntry) bool {
	if s == nil {
		return false
	}
	if !s.peerCapabilitiesLearned() || !s.PDPIOSyncCapable() {
		return false
	}
	conn := s.getActiveConn()
	if conn == nil {
		return false
	}
	base, err := encodePeerPDPIOs(entries)
	if err != nil {
		slog.Warn("cluster sync: refusing invalid PD PIO snapshot", "err", err)
		s.stats.MalformedRecordsDropped.Add(1)
		return false
	}
	if len(base)+fullSetSeqTrailerLen > maxPDPIOSyncPayload {
		slog.Warn("cluster sync: refusing oversize PD PIO snapshot",
			"bytes", len(base)+fullSetSeqTrailerLen, "cap", maxPDPIOSyncPayload)
		s.stats.MalformedRecordsDropped.Add(1)
		return false
	}
	seq := s.pdPIOSeqCounter.Add(1)
	payload := appendFullSetSeq(base, s.syncEpoch, seq)
	s.writeMu.Lock()
	err = s.writeFrameLocked(conn, syncMsgPDPIOSync, payload, nil)
	s.writeMu.Unlock()
	if err != nil {
		slog.Warn("cluster sync: PD PIO snapshot send error", "err", err)
		s.stats.Errors.Add(1)
		s.disconnectConn(conn, "pd pio sync write failed", err)
		return false
	}
	return true
}

// RecordPeerPDPIOs merges peer-advertised PD PIOs into the bounded retention
// table without immediately erasing previously seen prefixes (so graceful
// demotion or crash does not drop the predecessor's prefix before its bounded
// deprecation window completes, #20144).
func (s *SessionSync) RecordPeerPDPIOs(entries []PeerPDPIOEntry, now time.Time) {
	if s == nil {
		return
	}
	s.pdPIOMu.Lock()
	defer s.pdPIOMu.Unlock()
	s.recordPeerPDPIOsLocked(entries, now)
}

func (s *SessionSync) recordPeerPDPIOsLocked(entries []PeerPDPIOEntry, now time.Time) {
	if s.peerPDPIOs == nil {
		s.peerPDPIOs = make(map[string]peerPDPIORecord)
	}
	// Prune already-expired entries first.
	for k, rec := range s.peerPDPIOs {
		if !now.Before(rec.expiresAt) {
			delete(s.peerPDPIOs, k)
		}
	}
	for _, e := range entries {
		if e.RAIface == "" || !e.Prefix.IsValid() || !e.Prefix.Addr().Is6() || e.ValidRemaining <= 0 {
			continue
		}
		rem := e.ValidRemaining
		if rem > maxPDPIODeprecateLife {
			rem = maxPDPIODeprecateLife
		}
		masked := e.Prefix.Masked()
		key := e.RAIface + "|" + masked.String()
		if _, exists := s.peerPDPIOs[key]; !exists && len(s.peerPDPIOs) >= maxPDPIOEntries {
			continue
		}
		// #20621: anchor expiresAt to the untruncated monotonic receive time
		// (now.Truncate strips Go's monotonic reading) so wall-clock steps
		// cannot prematurely expire or extend peer PD PIO deprecation.
		remSec := rem.Truncate(time.Second)
		s.peerPDPIOs[key] = peerPDPIORecord{
			raIface:      e.RAIface,
			prefix:       masked,
			initialValid: remSec,
			expiresAt:    now.Add(remSec),
		}
	}
}

// PeerPDPIOs returns the retained peer-advertised PD PIOs that remain within
// their bounded deprecation window at now, sorted deterministically (#20144).
func (s *SessionSync) PeerPDPIOs(now time.Time) []PeerPDPIOEntry {
	if s == nil {
		return nil
	}
	s.pdPIOMu.Lock()
	defer s.pdPIOMu.Unlock()
	if len(s.peerPDPIOs) == 0 {
		return nil
	}
	out := make([]PeerPDPIOEntry, 0, len(s.peerPDPIOs))
	for k, rec := range s.peerPDPIOs {
		if !now.Before(rec.expiresAt) {
			delete(s.peerPDPIOs, k)
			continue
		}
		rem := rec.expiresAt.Sub(now)
		if rem > maxPDPIODeprecateLife {
			rem = maxPDPIODeprecateLife
		}
		out = append(out, PeerPDPIOEntry{
			RAIface:        rec.raIface,
			Prefix:         rec.prefix,
			ValidRemaining: rem,
			InitialValid:   rec.initialValid,
			ExpiresAt:      rec.expiresAt,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].RAIface != out[j].RAIface {
			return out[i].RAIface < out[j].RAIface
		}
		return out[i].Prefix.String() < out[j].Prefix.String()
	})
	return out
}

func (s *SessionSync) handlePDPIOSync(conn net.Conn, payload []byte) bool {
	base, incarnation, seq := stripFullSetSeq(payload)
	if incarnation == 0 || seq == 0 {
		s.stats.MalformedRecordsDropped.Add(1)
		slog.Warn("cluster sync: dropping unsequenced PD PIO snapshot",
			"incarnation", incarnation, "seq", seq, "bytes", len(payload))
		return false
	}
	s.recvSeqMu.Lock()
	admit := s.pdPIORecvSeq.newer(incarnation, seq)
	commitEpoch := s.recvEpoch
	s.recvSeqMu.Unlock()
	if !admit {
		slog.Warn("cluster sync: dropping out-of-order PD PIO snapshot",
			"incarnation", incarnation, "seq", seq)
		return false
	}
	entries, ok := decodePeerPDPIOs(base)
	if !ok {
		s.stats.MalformedRecordsDropped.Add(1)
		slog.Warn("cluster sync: dropping malformed PD PIO snapshot",
			"incarnation", incarnation, "seq", seq, "bytes", len(base))
		return false
	}
	// Serialize dual-fabric sequence advance + peer table mutation under
	// pdPIOMu -> recvSeqMu so an older fabric-loop frame can never overwrite a
	// newer sequence's retained prefixes (#10018, #20144).
	s.pdPIOMu.Lock()
	s.recvSeqMu.Lock()
	applied := s.recvEpoch == commitEpoch && s.pdPIORecvSeq.advanceIfNewer(incarnation, seq)
	s.recvSeqMu.Unlock()
	if !applied {
		s.pdPIOMu.Unlock()
		return false
	}
	s.recordPeerPDPIOsLocked(entries, time.Now())
	s.pdPIOMu.Unlock()
	if s.OnPeerPDPIOReceived != nil {
		s.OnPeerPDPIOReceived(entries)
	}
	return true
}
