package bmp

// RFC 7854 BGP Monitoring Protocol (BMP) wire format decoder + self-contained
// RFC 4271 / RFC 4760 BGP UPDATE NLRI & withdrawal extractor (IPv4 & IPv6 unicast).
// Also supports RFC 9069 Loc-RIB peer type (PeerTypeLocRIB).
//
// Hardened against malformed or hostile wire input: every length field is
// bounds-checked against strict ceilings before slicing or allocating, and
// DecodeMessage is fuzz-tested via FuzzBMPDecode.

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"time"
)

// Message types (RFC 7854 §4.1).
const (
	TypeRouteMonitoring uint8 = 0
	TypeStatistics      uint8 = 1
	TypePeerDown        uint8 = 2
	TypePeerUp          uint8 = 3
	TypeInitiation      uint8 = 4
	TypeTermination     uint8 = 5
	TypeRouteMirroring  uint8 = 6
)

const (
	// CommonHeaderLen is version(1) + length(4) + type(1) (RFC 7854 §4.1).
	CommonHeaderLen = 6
	// PerPeerHeaderLen is fixed at 42 bytes (RFC 7854 §4.2).
	PerPeerHeaderLen = 42
	// MaxMessageLen bounds the maximum single BMP message frame we will accept.
	MaxMessageLen = 1 << 20 // 1 MiB
	// BMPVersion is RFC 7854 version 3.
	BMPVersion = 3

	// Hardening ceilings for TLV loops inside a single message.
	maxTLVsPerMessage = 256
	maxPrefixesPerUpd = 65535
	bgpHeaderLen      = 19
	bgpMsgTypeOpen    = 1
	bgpMsgTypeUpdate  = 2
	bgpMsgTypeNotif   = 3
	bgpAttrMPReach    = 14
	bgpAttrMPUnreach  = 15
	bgpAttrFlagExtLen = 0x10
	afiIPv4           = 1
	afiIPv6           = 2
	safiUnicast       = 1
)

// Peer flags (RFC 7854 §4.2 + RFC 9069 §4.2).
const (
	peerFlagV uint8 = 0x80 // peer address is IPv6 (non-Loc-RIB)
	peerFlagL uint8 = 0x40 // post-policy Adj-RIB-In (non-Loc-RIB)
	peerFlagA uint8 = 0x20 // 2-byte legacy AS_PATH
	peerFlagF uint8 = 0x80 // Loc-RIB filtered flag (RFC 9069 §4.2)
)

// Peer types (RFC 7854 §4.2 + RFC 9069).
const (
	PeerTypeGlobalInstance uint8 = 0
	PeerTypeRDInstance     uint8 = 1
	PeerTypeLocalInstance  uint8 = 2
	PeerTypeLocRIB         uint8 = 3
)

// Initiation / Termination TLV types (RFC 7854 §4.3, §4.5).
const (
	InfoTLVString   uint16 = 0
	InfoTLVSysDescr uint16 = 1
	InfoTLVSysName  uint16 = 2

	TermTLVString uint16 = 0
	TermTLVReason uint16 = 1
)

// Header is a parsed BMP common header (RFC 7854 §4.1).
type Header struct {
	Version uint8
	Length  uint32
	Type    uint8
}

// ParseHeader validates and parses the 6-byte BMP common header.
func ParseHeader(b []byte) (Header, error) {
	if len(b) < CommonHeaderLen {
		return Header{}, fmt.Errorf("bmp: short common header (%d bytes)", len(b))
	}
	h := Header{
		Version: b[0],
		Length:  binary.BigEndian.Uint32(b[1:5]),
		Type:    b[5],
	}
	if h.Version != BMPVersion {
		return h, fmt.Errorf("bmp: unsupported version %d (want %d)", h.Version, BMPVersion)
	}
	if h.Length < CommonHeaderLen || h.Length > MaxMessageLen {
		return h, fmt.Errorf("bmp: implausible message length %d", h.Length)
	}
	if h.Type > TypeRouteMirroring {
		return h, fmt.Errorf("bmp: unknown message type %d", h.Type)
	}
	return h, nil
}

// PerPeer is a parsed 42-byte RFC 7854 §4.2 / RFC 9069 §4.2 Per-Peer Header.
type PerPeer struct {
	PeerType      uint8
	Flags         uint8
	Distinguisher [8]byte
	Address       netip.Addr
	AS            uint32
	BGPID         [4]byte
	Timestamp     time.Time
	PostPolicy    bool
	LocRIB        bool
	LocRIBFilter  bool
	IPv6          bool
}

// ParsePerPeer parses the 42-byte Per-Peer Header at the front of b.
func ParsePerPeer(b []byte) (PerPeer, error) {
	if len(b) < PerPeerHeaderLen {
		return PerPeer{}, fmt.Errorf("bmp: short per-peer header (%d bytes)", len(b))
	}
	var p PerPeer
	p.PeerType = b[0]
	p.Flags = b[1]
	copy(p.Distinguisher[:], b[2:10])
	if p.PeerType == PeerTypeLocRIB {
		// RFC 9069 §4.2: Loc-RIB Instance Peer redefines bit 0 as the F flag
		// (filtered Loc-RIB), Peer Address is zero-filled, and routes are
		// always post-policy (accepted Loc-RIB).
		p.LocRIB = true
		p.LocRIBFilter = p.Flags&peerFlagF != 0
		p.PostPolicy = true
		p.Address = netip.AddrFrom4([4]byte{})
	} else {
		p.IPv6 = p.Flags&peerFlagV != 0
		p.PostPolicy = p.Flags&peerFlagL != 0
		if p.IPv6 {
			var a [16]byte
			copy(a[:], b[10:26])
			p.Address = netip.AddrFrom16(a).Unmap()
		} else {
			var a [4]byte
			copy(a[:], b[22:26])
			p.Address = netip.AddrFrom4(a)
		}
	}
	p.AS = binary.BigEndian.Uint32(b[26:30])
	copy(p.BGPID[:], b[30:34])
	sec := int64(binary.BigEndian.Uint32(b[34:38]))
	usec := int64(binary.BigEndian.Uint32(b[38:42]))
	if sec > 0 && usec < 1_000_000 {
		p.Timestamp = time.Unix(sec, usec*1000).UTC()
	}
	return p, nil
}

// RouteChange is one prefix advertised or withdrawn by a peer.
type RouteChange struct {
	Prefix   netip.Prefix
	Withdraw bool
}

// InitiationMessage carries parsed Initiation (type 4) TLVs.
type InitiationMessage struct {
	SysDescr string
	SysName  string
	Strings  []string
}

// TerminationMessage carries parsed Termination (type 5) TLVs.
type TerminationMessage struct {
	Reason    uint16
	HasReason bool
	Strings   []string
}

// PeerUpMessage carries parsed Peer Up Notification (type 3) fields.
type PeerUpMessage struct {
	LocalAddress netip.Addr
	LocalPort    uint16
	RemotePort   uint16
}

// PeerDownMessage carries parsed Peer Down Notification (type 2) fields.
type PeerDownMessage struct {
	Reason uint8
}

// StatCounter is one TLV from a Statistics Report (type 1) message.
type StatCounter struct {
	Type  uint16
	Value uint64
}

// StatsReportMessage carries parsed Statistics Report (type 1) counters.
type StatsReportMessage struct {
	Counters []StatCounter
}

// Message is the unified decoded representation of one framed BMP message.
type Message struct {
	Header      Header
	PerPeer     *PerPeer
	Routes      []RouteChange
	EndOfRIB    bool
	Initiation  *InitiationMessage
	Termination *TerminationMessage
	PeerUp      *PeerUpMessage
	PeerDown    *PeerDownMessage
	Stats       *StatsReportMessage
}

// DecodeMessage decodes a complete single BMP message frame (including common header).
func DecodeMessage(frame []byte) (*Message, error) {
	h, err := ParseHeader(frame)
	if err != nil {
		return nil, err
	}
	if len(frame) < int(h.Length) {
		return nil, fmt.Errorf("bmp: truncated frame (%d < %d)", len(frame), h.Length)
	}
	body := frame[CommonHeaderLen:int(h.Length)]
	msg := &Message{Header: h}

	switch h.Type {
	case TypeInitiation:
		initMsg, err := ParseInitiation(body)
		if err != nil {
			return nil, err
		}
		msg.Initiation = initMsg
		return msg, nil

	case TypeTermination:
		termMsg, err := ParseTermination(body)
		if err != nil {
			return nil, err
		}
		msg.Termination = termMsg
		return msg, nil

	case TypeRouteMonitoring:
		pp, err := ParsePerPeer(body)
		if err != nil {
			return nil, err
		}
		res, err := ParseRouteMonitoringDetailed(body[PerPeerHeaderLen:])
		if err != nil {
			return nil, err
		}
		msg.PerPeer = &pp
		msg.Routes = res.Routes
		msg.EndOfRIB = res.EndOfRIB
		return msg, nil

	case TypePeerUp:
		pp, err := ParsePerPeer(body)
		if err != nil {
			return nil, err
		}
		pu, err := ParsePeerUp(body[PerPeerHeaderLen:], pp.IPv6)
		if err != nil {
			return nil, err
		}
		msg.PerPeer = &pp
		msg.PeerUp = pu
		return msg, nil

	case TypePeerDown:
		pp, err := ParsePerPeer(body)
		if err != nil {
			return nil, err
		}
		pd, err := ParsePeerDown(body[PerPeerHeaderLen:])
		if err != nil {
			return nil, err
		}
		msg.PerPeer = &pp
		msg.PeerDown = pd
		return msg, nil

	case TypeStatistics:
		pp, err := ParsePerPeer(body)
		if err != nil {
			return nil, err
		}
		st, err := ParseStatsReport(body[PerPeerHeaderLen:])
		if err != nil {
			return nil, err
		}
		msg.PerPeer = &pp
		msg.Stats = st
		return msg, nil

	case TypeRouteMirroring:
		pp, err := ParsePerPeer(body)
		if err != nil {
			return nil, err
		}
		if err := validateTLVs(body[PerPeerHeaderLen:]); err != nil {
			return nil, err
		}
		msg.PerPeer = &pp
		return msg, nil

	default:
		return nil, fmt.Errorf("bmp: unknown message type %d", h.Type)
	}
}

// ParseInitiation parses RFC 7854 §4.3 Information TLVs.
func ParseInitiation(body []byte) (*InitiationMessage, error) {
	out := &InitiationMessage{}
	off := 0
	count := 0
	for off < len(body) {
		if count >= maxTLVsPerMessage {
			return nil, fmt.Errorf("bmp: initiation TLV count exceeds %d", maxTLVsPerMessage)
		}
		if len(body)-off < 4 {
			return nil, fmt.Errorf("bmp: truncated initiation TLV header at offset %d", off)
		}
		typ := binary.BigEndian.Uint16(body[off : off+2])
		l := int(binary.BigEndian.Uint16(body[off+2 : off+4]))
		off += 4
		if len(body)-off < l {
			return nil, fmt.Errorf("bmp: truncated initiation TLV value (need %d, have %d)", l, len(body)-off)
		}
		val := string(body[off : off+l])
		off += l
		count++
		switch typ {
		case InfoTLVSysDescr:
			out.SysDescr = val
		case InfoTLVSysName:
			out.SysName = val
		case InfoTLVString:
			out.Strings = append(out.Strings, val)
		}
	}
	return out, nil
}

// ParseTermination parses RFC 7854 §4.5 Termination TLVs.
func ParseTermination(body []byte) (*TerminationMessage, error) {
	out := &TerminationMessage{}
	off := 0
	count := 0
	for off < len(body) {
		if count >= maxTLVsPerMessage {
			return nil, fmt.Errorf("bmp: termination TLV count exceeds %d", maxTLVsPerMessage)
		}
		if len(body)-off < 4 {
			return nil, fmt.Errorf("bmp: truncated termination TLV header at offset %d", off)
		}
		typ := binary.BigEndian.Uint16(body[off : off+2])
		l := int(binary.BigEndian.Uint16(body[off+2 : off+4]))
		off += 4
		if len(body)-off < l {
			return nil, fmt.Errorf("bmp: truncated termination TLV value (need %d, have %d)", l, len(body)-off)
		}
		val := body[off : off+l]
		off += l
		count++
		switch typ {
		case TermTLVReason:
			if l != 2 {
				return nil, fmt.Errorf("bmp: termination reason TLV length %d != 2", l)
			}
			out.Reason = binary.BigEndian.Uint16(val)
			out.HasReason = true
		case TermTLVString:
			out.Strings = append(out.Strings, string(val))
		}
	}
	return out, nil
}

// ParsePeerUp parses RFC 7854 §4.10 Peer Up payload (after the Per-Peer Header).
func ParsePeerUp(body []byte, isV6 bool) (*PeerUpMessage, error) {
	if len(body) < 20 {
		return nil, fmt.Errorf("bmp: short peer-up payload (%d bytes)", len(body))
	}
	out := &PeerUpMessage{
		LocalPort:  binary.BigEndian.Uint16(body[16:18]),
		RemotePort: binary.BigEndian.Uint16(body[18:20]),
	}
	if isV6 {
		var a [16]byte
		copy(a[:], body[0:16])
		out.LocalAddress = netip.AddrFrom16(a).Unmap()
	} else {
		var a [4]byte
		copy(a[:], body[12:16])
		out.LocalAddress = netip.AddrFrom4(a)
	}
	rest := body[20:]
	if len(rest) > 0 {
		n1, err := validateBGPFrame(rest, bgpMsgTypeOpen)
		if err != nil {
			return nil, fmt.Errorf("bmp: peer-up sent OPEN: %w", err)
		}
		rest = rest[n1:]
		n2, err := validateBGPFrame(rest, bgpMsgTypeOpen)
		if err != nil {
			return nil, fmt.Errorf("bmp: peer-up received OPEN: %w", err)
		}
		rest = rest[n2:]
		if err := validateTLVs(rest); err != nil {
			return nil, fmt.Errorf("bmp: peer-up trailing TLVs: %w", err)
		}
	}
	return out, nil
}

// ParsePeerDown parses RFC 7854 §4.9 Peer Down payload (after the Per-Peer Header).
func ParsePeerDown(body []byte) (*PeerDownMessage, error) {
	if len(body) < 1 {
		return nil, fmt.Errorf("bmp: short peer-down payload (0 bytes)")
	}
	reason := body[0]
	rest := body[1:]
	switch reason {
	case 1, 3:
		if len(rest) > 0 {
			if _, err := validateBGPFrame(rest, bgpMsgTypeNotif); err != nil {
				return nil, fmt.Errorf("bmp: peer-down notification: %w", err)
			}
		}
	case 2:
		if len(rest) < 2 {
			return nil, fmt.Errorf("bmp: peer-down reason 2 truncated (%d bytes)", len(rest))
		}
	case 4, 5, 6:
		if len(rest) > 0 {
			if err := validateTLVs(rest); err != nil {
				return nil, fmt.Errorf("bmp: peer-down reason %d TLVs: %w", reason, err)
			}
		}
	default:
		return nil, fmt.Errorf("bmp: invalid peer-down reason %d", reason)
	}
	return &PeerDownMessage{Reason: reason}, nil
}

// ParseStatsReport parses RFC 7854 §4.8 Statistics Report payload (after Per-Peer Header).
func ParseStatsReport(body []byte) (*StatsReportMessage, error) {
	if len(body) < 4 {
		return nil, fmt.Errorf("bmp: short stats report (%d bytes)", len(body))
	}
	count := binary.BigEndian.Uint32(body[0:4])
	if count > maxTLVsPerMessage {
		return nil, fmt.Errorf("bmp: stats report count %d exceeds %d", count, maxTLVsPerMessage)
	}
	out := &StatsReportMessage{Counters: make([]StatCounter, 0, count)}
	off := 4
	for i := uint32(0); i < count; i++ {
		if len(body)-off < 4 {
			return nil, fmt.Errorf("bmp: truncated stats TLV %d header", i)
		}
		typ := binary.BigEndian.Uint16(body[off : off+2])
		l := int(binary.BigEndian.Uint16(body[off+2 : off+4]))
		off += 4
		if len(body)-off < l {
			return nil, fmt.Errorf("bmp: truncated stats TLV %d value", i)
		}
		var val uint64
		switch l {
		case 4:
			val = uint64(binary.BigEndian.Uint32(body[off : off+4]))
		case 8:
			val = binary.BigEndian.Uint64(body[off : off+8])
		}
		off += l
		out.Counters = append(out.Counters, StatCounter{Type: typ, Value: val})
	}
	return out, nil
}

func validateTLVs(b []byte) error {
	off := 0
	count := 0
	for off < len(b) {
		if count >= maxTLVsPerMessage {
			return fmt.Errorf("bmp: TLV count exceeds %d", maxTLVsPerMessage)
		}
		if len(b)-off < 4 {
			return fmt.Errorf("bmp: truncated TLV header at %d", off)
		}
		l := int(binary.BigEndian.Uint16(b[off+2 : off+4]))
		off += 4
		if len(b)-off < l {
			return fmt.Errorf("bmp: truncated TLV value at %d", off)
		}
		off += l
		count++
	}
	return nil
}

func validateBGPFrame(b []byte, wantType uint8) (int, error) {
	if len(b) < bgpHeaderLen {
		return 0, fmt.Errorf("short BGP header (%d bytes)", len(b))
	}
	for i := 0; i < 16; i++ {
		if b[i] != 0xff {
			return 0, fmt.Errorf("invalid BGP marker at byte %d", i)
		}
	}
	msgLen := int(binary.BigEndian.Uint16(b[16:18]))
	if msgLen < bgpHeaderLen || msgLen > len(b) {
		return 0, fmt.Errorf("invalid BGP message length %d (buffer %d)", msgLen, len(b))
	}
	msgType := b[18]
	if wantType != 0 && msgType != wantType {
		return 0, fmt.Errorf("unexpected BGP message type %d (want %d)", msgType, wantType)
	}
	return msgLen, nil
}

// RouteMonitoringResult carries the supported IPv4/IPv6 unicast route changes
// alongside explicit RFC 4724 End-of-RIB completion classification (#20647).
// Non-unicast or unsupported AFI/SAFI updates yield empty Routes with
// EndOfRIB=false so ignored address families never trigger premature EOR.
type RouteMonitoringResult struct {
	Routes   []RouteChange
	EndOfRIB bool
}

type pathAttrParseState struct {
	hasMPReach              bool
	hasSupportedMPUnreachER bool
	hasOtherMPUnreach       bool
	hasOtherPathAttrs       bool
}

// ParseRouteMonitoring decodes an embedded BGP UPDATE message (RFC 4271 + RFC 4760)
// carried inside a BMP Route Monitoring message, extracting IPv4 and IPv6 unicast
// NLRI announcements and withdrawals.
func ParseRouteMonitoring(body []byte) ([]RouteChange, error) {
	res, err := ParseRouteMonitoringDetailed(body)
	if err != nil {
		return nil, err
	}
	return res.Routes, nil
}

// ParseRouteMonitoringDetailed decodes an embedded BGP UPDATE message and
// classifies supported-family RFC 4724 End-of-RIB markers explicitly separate
// from filtered unicast route changes (#20647).
func ParseRouteMonitoringDetailed(body []byte) (RouteMonitoringResult, error) {
	msgLen, err := validateBGPFrame(body, bgpMsgTypeUpdate)
	if err != nil {
		return RouteMonitoringResult{}, fmt.Errorf("bmp: route monitoring payload is not a valid BGP UPDATE: %w", err)
	}
	upd := body[bgpHeaderLen:msgLen]
	if len(upd) < 4 {
		return RouteMonitoringResult{}, fmt.Errorf("bmp: short BGP UPDATE body (%d bytes)", len(upd))
	}

	off := 0
	withdrawnLen := int(binary.BigEndian.Uint16(upd[off : off+2]))
	off += 2
	if withdrawnLen > len(upd)-off {
		return RouteMonitoringResult{}, fmt.Errorf("bmp: BGP UPDATE withdrawn length %d exceeds body", withdrawnLen)
	}
	var out []RouteChange
	out, err = parseIPv4NLRI(upd[off:off+withdrawnLen], true, out)
	if err != nil {
		return RouteMonitoringResult{}, fmt.Errorf("bmp: BGP UPDATE withdrawn routes: %w", err)
	}
	off += withdrawnLen

	if len(upd)-off < 2 {
		return RouteMonitoringResult{}, fmt.Errorf("bmp: BGP UPDATE missing total path attribute length")
	}
	paLen := int(binary.BigEndian.Uint16(upd[off : off+2]))
	off += 2
	if paLen > len(upd)-off {
		return RouteMonitoringResult{}, fmt.Errorf("bmp: BGP UPDATE path attribute length %d exceeds body", paLen)
	}

	var paState pathAttrParseState
	out, err = parsePathAttributes(upd[off:off+paLen], out, &paState)
	if err != nil {
		return RouteMonitoringResult{}, err
	}
	off += paLen

	nlriLen := len(upd) - off
	out, err = parseIPv4NLRI(upd[off:], false, out)
	if err != nil {
		return RouteMonitoringResult{}, fmt.Errorf("bmp: BGP UPDATE NLRI: %w", err)
	}

	ipv4EOR := withdrawnLen == 0 && paLen == 0 && nlriLen == 0
	mpEOR := withdrawnLen == 0 && nlriLen == 0 &&
		paState.hasSupportedMPUnreachER &&
		!paState.hasMPReach &&
		!paState.hasOtherMPUnreach &&
		!paState.hasOtherPathAttrs
	return RouteMonitoringResult{
		Routes:   out,
		EndOfRIB: ipv4EOR || mpEOR,
	}, nil
}

func parsePathAttributes(b []byte, out []RouteChange, st *pathAttrParseState) ([]RouteChange, error) {
	off := 0
	for off < len(b) {
		if len(b)-off < 2 {
			return nil, fmt.Errorf("bmp: truncated BGP path attribute header at %d", off)
		}
		flags := b[off]
		code := b[off+1]
		off += 2
		var attrLen int
		if flags&bgpAttrFlagExtLen != 0 {
			if len(b)-off < 2 {
				return nil, fmt.Errorf("bmp: truncated extended BGP path attribute length")
			}
			attrLen = int(binary.BigEndian.Uint16(b[off : off+2]))
			off += 2
		} else {
			if len(b)-off < 1 {
				return nil, fmt.Errorf("bmp: truncated BGP path attribute length")
			}
			attrLen = int(b[off])
			off++
		}
		if attrLen > len(b)-off {
			return nil, fmt.Errorf("bmp: BGP path attribute %d length %d exceeds remaining %d", code, attrLen, len(b)-off)
		}
		val := b[off : off+attrLen]
		off += attrLen

		var err error
		switch code {
		case bgpAttrMPReach:
			st.hasMPReach = true
			out, err = parseMPReach(val, out)
			if err != nil {
				return nil, err
			}
		case bgpAttrMPUnreach:
			out, err = parseMPUnreach(val, out, st)
			if err != nil {
				return nil, err
			}
		default:
			st.hasOtherPathAttrs = true
		}
	}
	return out, nil
}

func parseMPReach(val []byte, out []RouteChange) ([]RouteChange, error) {
	if len(val) < 5 {
		return nil, fmt.Errorf("bmp: short MP_REACH_NLRI (%d bytes)", len(val))
	}
	afi := binary.BigEndian.Uint16(val[0:2])
	safi := val[2]
	nhLen := int(val[3])
	off := 4 + nhLen + 1
	if off > len(val) {
		return nil, fmt.Errorf("bmp: MP_REACH_NLRI next-hop length %d exceeds attribute (%d)", nhLen, len(val))
	}
	if safi != safiUnicast {
		return out, nil
	}
	switch afi {
	case afiIPv4:
		return parseIPv4NLRI(val[off:], false, out)
	case afiIPv6:
		return parseIPv6NLRI(val[off:], false, out)
	default:
		return out, nil
	}
}

func parseMPUnreach(val []byte, out []RouteChange, st *pathAttrParseState) ([]RouteChange, error) {
	if len(val) < 3 {
		return nil, fmt.Errorf("bmp: short MP_UNREACH_NLRI (%d bytes)", len(val))
	}
	afi := binary.BigEndian.Uint16(val[0:2])
	safi := val[2]
	if safi != safiUnicast || (afi != afiIPv4 && afi != afiIPv6) {
		st.hasOtherMPUnreach = true
		return out, nil
	}
	if len(val) == 3 {
		st.hasSupportedMPUnreachER = true
		return out, nil
	}
	st.hasOtherMPUnreach = true
	switch afi {
	case afiIPv4:
		return parseIPv4NLRI(val[3:], true, out)
	case afiIPv6:
		return parseIPv6NLRI(val[3:], true, out)
	default:
		return out, nil
	}
}

func parseIPv4NLRI(b []byte, withdraw bool, out []RouteChange) ([]RouteChange, error) {
	off := 0
	for off < len(b) {
		if len(out) >= maxPrefixesPerUpd {
			return nil, fmt.Errorf("prefix count exceeds %d", maxPrefixesPerUpd)
		}
		bitLen := int(b[off])
		off++
		if bitLen > 32 {
			return nil, fmt.Errorf("invalid IPv4 NLRI prefix length %d", bitLen)
		}
		nBytes := (bitLen + 7) / 8
		if nBytes > len(b)-off {
			return nil, fmt.Errorf("truncated IPv4 NLRI /%d (need %d bytes, have %d)", bitLen, nBytes, len(b)-off)
		}
		var addr [4]byte
		copy(addr[:nBytes], b[off:off+nBytes])
		off += nBytes
		p := netip.PrefixFrom(netip.AddrFrom4(addr), bitLen).Masked()
		out = append(out, RouteChange{Prefix: p, Withdraw: withdraw})
	}
	return out, nil
}

func parseIPv6NLRI(b []byte, withdraw bool, out []RouteChange) ([]RouteChange, error) {
	off := 0
	for off < len(b) {
		if len(out) >= maxPrefixesPerUpd {
			return nil, fmt.Errorf("prefix count exceeds %d", maxPrefixesPerUpd)
		}
		bitLen := int(b[off])
		off++
		if bitLen > 128 {
			return nil, fmt.Errorf("invalid IPv6 NLRI prefix length %d", bitLen)
		}
		nBytes := (bitLen + 7) / 8
		if nBytes > len(b)-off {
			return nil, fmt.Errorf("truncated IPv6 NLRI /%d (need %d bytes, have %d)", bitLen, nBytes, len(b)-off)
		}
		var addr [16]byte
		copy(addr[:nBytes], b[off:off+nBytes])
		off += nBytes
		p := netip.PrefixFrom(netip.AddrFrom16(addr), bitLen).Masked()
		out = append(out, RouteChange{Prefix: p, Withdraw: withdraw})
	}
	return out, nil
}
