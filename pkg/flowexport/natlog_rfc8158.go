package flowexport

import (
	"encoding/binary"
	"net/netip"
	"time"
)

// RFC 8158 IPFIX template IDs for CGNAT Port Block Allocation (PBA) and
// quota/exhaustion attribution logging (#19581). Pinned distinct from the
// flow exporter's 256/257 templates and split by address family (v4 vs v6).
const (
	NATLogTemplateIDBlockV4   uint16 = 260 // block-alloc / block-free / block-active (IPv4)
	NATLogTemplateIDQuotaV4   uint16 = 261 // subscriber quota-exceeded (IPv4)
	NATLogTemplateIDExhaustV4 uint16 = 262 // pool-exhausted (IPv4)
	NATLogTemplateIDBlockV6   uint16 = 263 // block-alloc / block-free / block-active (IPv6)
	NATLogTemplateIDQuotaV6   uint16 = 264 // subscriber quota-exceeded (IPv6)
	NATLogTemplateIDExhaustV6 uint16 = 265 // pool-exhausted (IPv6)

	// Distinct Observation Domain ID for RFC 8158 NAT attribution IPFIX
	// records so sequence numbers and template namespaces never collide with
	// the flow-monitoring IPFIX exporter (ObservationDomainID=1).
	NATLogDefaultObservationDomainID uint32 = 0x4e415401

	// Path-MTU safe IPFIX UDP datagram ceiling (strictly <= 65535 and below
	// 1500-byte Ethernet MTU minus IPv6+UDP headers).
	maxNATLogIPFIXDatagramBytes = 1400
)

// IANA IPFIX Information Element IDs (RFC 8158 / RFC 5102 / RFC 7011).
const (
	ieObservationTimeMs     uint16 = 323 // dateTimeMilliseconds (8B)
	ieNatEvent              uint16 = 230 // unsigned8 (1B)
	ieSourceIPv4Address     uint16 = 8   // ipv4Address (4B)
	iePostNATSourceIPv4Addr uint16 = 225 // ipv4Address (4B)
	ieSourceIPv6Address     uint16 = 27  // ipv6Address (16B)
	iePostNATSourceIPv6Addr uint16 = 281 // ipv6Address (16B)
	iePortRangeStart        uint16 = 361 // unsigned16 (2B)
	iePortRangeEnd          uint16 = 362 // unsigned16 (2B)
	ieIngressVRFID          uint16 = 234 // unsigned32 (4B)
	ieNatQuotaExceededEvent uint16 = 466 // unsigned32 (4B) — RFC 8158 §3 subtype
	ieMaxEntriesPerUser     uint16 = 473 // unsigned32 (4B) — RFC 8158 per-user limit
	ieNatPoolID             uint16 = 283 // unsigned32 (4B)

	// RFC 8158 §3 natQuotaExceededEvent subtype 3: "Maximum entries per user".
	natQuotaSubtypeMaxEntriesPerUser uint32 = 3
)

// RFC 8158 / IANA NAT Event Type (IE 230) codes.
const (
	NATEventPoolExhausted  uint8 = 12 // IANA: NAT Ports Exhausted
	NATEventQuotaExceeded  uint8 = 13 // IANA: Quota Exceeded
	NATEventPortBlockAlloc uint8 = 16 // IANA: Port block allocation (RFC 8158)
	NATEventPortBlockFree  uint8 = 17 // IANA: Port block de-allocation (RFC 8158)
	NATEventBlockActive    uint8 = 16 // interim active-block heartbeat
)

// NATAttributionEvent is one structured CGNAT block / quota / exhaustion event.
type NATAttributionEvent struct {
	Kind         string
	PoolName     string
	SubscriberIP netip.Addr
	ExternalIP   netip.Addr
	RoutingScope uint32
	PortLow      uint16
	PortHigh     uint16
	Limit        uint32
	Timestamp    time.Time
}

func natEventCode(kind string) uint8 {
	switch kind {
	case "block-alloc":
		return NATEventPortBlockAlloc
	case "block-free":
		return NATEventPortBlockFree
	case "block-active":
		return NATEventBlockActive
	case "quota-exceeded":
		return NATEventQuotaExceeded
	case "pool-exhausted":
		return NATEventPoolExhausted
	default:
		return NATEventBlockActive
	}
}

func fnv32aPoolID(name string) uint32 {
	var h uint32 = 2166136261
	for i := 0; i < len(name); i++ {
		h ^= uint32(name[i])
		h *= 16777619
	}
	return h
}

func isIPv6Event(ev NATAttributionEvent) bool {
	return (ev.SubscriberIP.IsValid() && ev.SubscriberIP.Unmap().Is6()) ||
		(ev.ExternalIP.IsValid() && ev.ExternalIP.Unmap().Is6())
}

// BuildNATLogIPFIXTemplates builds an RFC 7011 Template Set packet declaring
// all six RFC 8158 CGNAT attribution templates (260/261/262 IPv4, 263/264/265 IPv6),
// stamped with the exporter's current cumulative sequence number `seq`.
func BuildNATLogIPFIXTemplates(obsDomainID uint32, seq uint32, exportTime time.Time) []byte {
	type fieldSpec struct {
		id  uint16
		len uint16
	}
	templates := []struct {
		id     uint16
		fields []fieldSpec
	}{
		{
			id: NATLogTemplateIDBlockV4,
			fields: []fieldSpec{
				{ieObservationTimeMs, 8},
				{ieNatEvent, 1},
				{ieSourceIPv4Address, 4},
				{iePostNATSourceIPv4Addr, 4},
				{iePortRangeStart, 2},
				{iePortRangeEnd, 2},
				{ieIngressVRFID, 4},
				{ieNatPoolID, 4},
			},
		},
		{
			id: NATLogTemplateIDQuotaV4,
			fields: []fieldSpec{
				{ieObservationTimeMs, 8},
				{ieNatEvent, 1},
				{ieSourceIPv4Address, 4},
				{ieIngressVRFID, 4},
				{ieNatQuotaExceededEvent, 4},
				{ieMaxEntriesPerUser, 4},
				{ieNatPoolID, 4},
			},
		},
		{
			id: NATLogTemplateIDExhaustV4,
			fields: []fieldSpec{
				{ieObservationTimeMs, 8},
				{ieNatEvent, 1},
				{iePostNATSourceIPv4Addr, 4},
				{ieIngressVRFID, 4},
				{ieNatPoolID, 4},
			},
		},
		{
			id: NATLogTemplateIDBlockV6,
			fields: []fieldSpec{
				{ieObservationTimeMs, 8},
				{ieNatEvent, 1},
				{ieSourceIPv6Address, 16},
				{iePostNATSourceIPv6Addr, 16},
				{iePortRangeStart, 2},
				{iePortRangeEnd, 2},
				{ieIngressVRFID, 4},
				{ieNatPoolID, 4},
			},
		},
		{
			id: NATLogTemplateIDQuotaV6,
			fields: []fieldSpec{
				{ieObservationTimeMs, 8},
				{ieNatEvent, 1},
				{ieSourceIPv6Address, 16},
				{ieIngressVRFID, 4},
				{ieNatQuotaExceededEvent, 4},
				{ieMaxEntriesPerUser, 4},
				{ieNatPoolID, 4},
			},
		},
		{
			id: NATLogTemplateIDExhaustV6,
			fields: []fieldSpec{
				{ieObservationTimeMs, 8},
				{ieNatEvent, 1},
				{iePostNATSourceIPv6Addr, 16},
				{ieIngressVRFID, 4},
				{ieNatPoolID, 4},
			},
		},
	}

	var body []byte
	for _, tmpl := range templates {
		body = binary.BigEndian.AppendUint16(body, tmpl.id)
		body = binary.BigEndian.AppendUint16(body, uint16(len(tmpl.fields)))
		for _, f := range tmpl.fields {
			body = binary.BigEndian.AppendUint16(body, f.id)
			body = binary.BigEndian.AppendUint16(body, f.len)
		}
	}
	for len(body)%4 != 0 {
		body = append(body, 0)
	}
	setLen := uint16(4 + len(body))
	totalLen := uint16(16 + int(setLen))

	pkt := make([]byte, 0, totalLen)
	pkt = binary.BigEndian.AppendUint16(pkt, 10) // IPFIX version 10
	pkt = binary.BigEndian.AppendUint16(pkt, totalLen)
	pkt = binary.BigEndian.AppendUint32(pkt, uint32(exportTime.Unix()))
	pkt = binary.BigEndian.AppendUint32(pkt, seq) // RFC 7011 §3.1: current cumulative seq
	pkt = binary.BigEndian.AppendUint32(pkt, obsDomainID)
	pkt = binary.BigEndian.AppendUint16(pkt, 2) // Template Set ID = 2
	pkt = binary.BigEndian.AppendUint16(pkt, setLen)
	pkt = append(pkt, body...)
	return pkt
}

func appendAddrV4(dst []byte, ip netip.Addr) []byte {
	if ip.IsValid() && ip.Unmap().Is4() {
		a4 := ip.Unmap().As4()
		return append(dst, a4[:]...)
	}
	return append(dst, 0, 0, 0, 0)
}

func appendAddrV6(dst []byte, ip netip.Addr) []byte {
	if ip.IsValid() {
		a16 := ip.As16()
		return append(dst, a16[:]...)
	}
	var zero [16]byte
	return append(dst, zero[:]...)
}

func encodeOneNATAttrRecord(ev NATAttributionEvent, fallbackTime time.Time) (uint16, []byte) {
	ts := ev.Timestamp
	if ts.IsZero() {
		ts = fallbackTime
	}
	tsMs := uint64(ts.UnixMilli())
	code := natEventCode(ev.Kind)
	poolID := fnv32aPoolID(ev.PoolName)
	v6 := isIPv6Event(ev)

	var rec []byte
	rec = binary.BigEndian.AppendUint64(rec, tsMs)
	rec = append(rec, code)
	switch ev.Kind {
	case "quota-exceeded":
		if v6 {
			rec = appendAddrV6(rec, ev.SubscriberIP)
		} else {
			rec = appendAddrV4(rec, ev.SubscriberIP)
		}
		rec = binary.BigEndian.AppendUint32(rec, ev.RoutingScope)
		rec = binary.BigEndian.AppendUint32(rec, natQuotaSubtypeMaxEntriesPerUser)
		rec = binary.BigEndian.AppendUint32(rec, ev.Limit)
		rec = binary.BigEndian.AppendUint32(rec, poolID)
		if v6 {
			return NATLogTemplateIDQuotaV6, rec
		}
		return NATLogTemplateIDQuotaV4, rec
	case "pool-exhausted":
		if v6 {
			rec = appendAddrV6(rec, ev.ExternalIP)
		} else {
			rec = appendAddrV4(rec, ev.ExternalIP)
		}
		rec = binary.BigEndian.AppendUint32(rec, ev.RoutingScope)
		rec = binary.BigEndian.AppendUint32(rec, poolID)
		if v6 {
			return NATLogTemplateIDExhaustV6, rec
		}
		return NATLogTemplateIDExhaustV4, rec
	default: // block-alloc, block-free, block-active
		if v6 {
			rec = appendAddrV6(rec, ev.SubscriberIP)
			rec = appendAddrV6(rec, ev.ExternalIP)
		} else {
			rec = appendAddrV4(rec, ev.SubscriberIP)
			rec = appendAddrV4(rec, ev.ExternalIP)
		}
		rec = binary.BigEndian.AppendUint16(rec, ev.PortLow)
		rec = binary.BigEndian.AppendUint16(rec, ev.PortHigh)
		rec = binary.BigEndian.AppendUint32(rec, ev.RoutingScope)
		rec = binary.BigEndian.AppendUint32(rec, poolID)
		if v6 {
			return NATLogTemplateIDBlockV6, rec
		}
		return NATLogTemplateIDBlockV4, rec
	}
}

// EncodeNATAttributionPackets encodes a batch of attribution events into one or
// more Path-MTU-safe IPFIX UDP datagrams (each strictly <= 1400 bytes, never
// overflowing uint16 message length) and returns `(packets, encodedRecordCount)`.
func EncodeNATAttributionPackets(obsDomainID uint32, seqStart uint32, events []NATAttributionEvent, exportTime time.Time) ([][]byte, uint32) {
	if len(events) == 0 {
		return nil, 0
	}
	var packets [][]byte
	var totalEncoded uint32
	seq := seqStart

	// Group contiguous same-template runs into sets, flushing a datagram before
	// it would exceed maxNATLogIPFIXDatagramBytes.
	var pktSets []byte
	var curSetID uint16
	var curSetBody []byte
	var pktRecords uint32

	flushSet := func() {
		if len(curSetBody) == 0 {
			return
		}
		for len(curSetBody)%4 != 0 {
			curSetBody = append(curSetBody, 0)
		}
		pktSets = binary.BigEndian.AppendUint16(pktSets, curSetID)
		pktSets = binary.BigEndian.AppendUint16(pktSets, uint16(4+len(curSetBody)))
		pktSets = append(pktSets, curSetBody...)
		curSetBody = curSetBody[:0]
		curSetID = 0
	}
	flushPacket := func() {
		flushSet()
		if len(pktSets) == 0 {
			return
		}
		totalLen := uint16(16 + len(pktSets))
		pkt := make([]byte, 0, totalLen)
		pkt = binary.BigEndian.AppendUint16(pkt, 10)
		pkt = binary.BigEndian.AppendUint16(pkt, totalLen)
		pkt = binary.BigEndian.AppendUint32(pkt, uint32(exportTime.Unix()))
		pkt = binary.BigEndian.AppendUint32(pkt, seq)
		pkt = binary.BigEndian.AppendUint32(pkt, obsDomainID)
		pkt = append(pkt, pktSets...)
		packets = append(packets, pkt)
		seq += pktRecords
		totalEncoded += pktRecords
		pktSets = pktSets[:0]
		pktRecords = 0
	}

	for _, ev := range events {
		tid, rec := encodeOneNATAttrRecord(ev, exportTime)
		// Compute worst-case padded size if appended to current packet.
		projected := 16 + len(pktSets)
		if curSetID == tid {
			projected += 4 + ((len(curSetBody) + len(rec) + 3) &^ 3)
		} else {
			if len(curSetBody) > 0 {
				projected += 4 + ((len(curSetBody) + 3) &^ 3)
			}
			projected += 4 + ((len(rec) + 3) &^ 3)
		}
		if projected > maxNATLogIPFIXDatagramBytes && (len(pktSets) > 0 || len(curSetBody) > 0) {
			flushPacket()
		}
		if curSetID != tid {
			flushSet()
			curSetID = tid
		}
		curSetBody = append(curSetBody, rec...)
		pktRecords++
	}
	flushPacket()
	return packets, totalEncoded
}

// EncodeNATAttributionPacket encodes a small batch into a single IPFIX datagram
// (returning the first MTU-bounded datagram; callers with large batches should
// use EncodeNATAttributionPackets).
func EncodeNATAttributionPacket(obsDomainID uint32, seq uint32, events []NATAttributionEvent, exportTime time.Time) []byte {
	pkts, _ := EncodeNATAttributionPackets(obsDomainID, seq, events, exportTime)
	if len(pkts) == 0 {
		return nil
	}
	return pkts[0]
}
