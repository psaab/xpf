package trafficgen

import (
	"encoding/binary"
	"fmt"
	"hash/crc32"
)

// Self-validating wire payload layout placed immediately after L4:
//
//	[0..4]   magic  (uint32 BE = 0x58504654 "XPFT")
//	[4..6]   flow   (uint16 BE, 0..65534)
//	[6..10]  seq    (uint32 BE, per-flow monotonic sequence)
//	[10..18] ts     (uint64 BE, unix nanoseconds departure timestamp, or 0)
//	[18..22] crc32  (uint32 BE, IEEE CRC32 over [0..18] + payload[22..])
//	[22..]   deterministic fill bytes (checked by crc32 to detect silent corruption)
const (
	ethLen    = 14
	vlanLen   = 4
	ip4Len    = 20
	ip6Len    = 40
	udpLen    = 8
	tcpLen    = 20
	icmpLen   = 8
	greLen    = 4
	hdrLen    = 22 // magic(4) + flow(2) + seq(4) + ts(8) + crc32(4)
	benchMag  = uint32(0x58504654)
	etherIPv4 = uint16(0x0800)
	etherIPv6 = uint16(0x86dd)
	tpid8021Q = uint16(0x8100)

	ProtoICMP byte = 1
	ProtoTCP  byte = 6
	ProtoUDP  byte = 17
	ProtoGRE  byte = 47

	tcpFIN = 0x01
	tcpSYN = 0x02
	tcpACK = 0x10
)

// DefaultIMIXSizes is the standard 7:4:1 Internet Mix (7x64B, 4x576B, 1x1500B).
var DefaultIMIXSizes = []int{
	64, 64, 64, 64, 64, 64, 64,
	576, 576, 576, 576,
	1500,
}

// ProtoNumber maps a protocol name to its IP protocol number.
func ProtoNumber(name string) (byte, error) {
	switch name {
	case "", "udp", "UDP":
		return ProtoUDP, nil
	case "tcp", "TCP":
		return ProtoTCP, nil
	case "icmp", "ICMP":
		return ProtoICMP, nil
	case "gre", "GRE":
		return ProtoGRE, nil
	default:
		return 0, fmt.Errorf("trafficgen: unknown protocol %q (want udp, tcp, icmp, or gre)", name)
	}
}

// ProtoName returns the canonical lowercase name for an IP protocol number.
func ProtoName(proto byte) string {
	switch proto {
	case ProtoUDP:
		return "udp"
	case ProtoTCP:
		return "tcp"
	case ProtoICMP:
		return "icmp"
	case ProtoGRE:
		return "gre"
	default:
		return fmt.Sprintf("proto-%d", proto)
	}
}

func l4HeaderLen(proto byte) (int, bool) {
	switch proto {
	case ProtoUDP:
		return udpLen, true
	case ProtoTCP:
		return tcpLen, true
	case ProtoICMP:
		return icmpLen, true
	case ProtoGRE:
		// Outer IPv4 -> GRE(4) -> inner IPv4(20) -> inner UDP(8)
		return greLen + ip4Len + udpLen, true
	default:
		return 0, false
	}
}

func l2Len(p []byte) int {
	if len(p) >= ethLen && binary.BigEndian.Uint16(p[12:14]) == tpid8021Q {
		return ethLen + vlanLen
	}
	return ethLen
}

// MinFrameSize returns the smallest valid Ethernet frame length for the given
// family, protocol, and optional VLAN tag.
func MinFrameSize(family, proto byte, vlan uint16) int {
	l2 := ethLen
	if vlan != 0 {
		l2 += vlanLen
	}
	l3 := ip4Len
	l4 := udpLen
	if family == 6 {
		l3 = ip6Len
	} else if n, ok := l4HeaderLen(proto); ok {
		l4 = n
	}
	min := l2 + l3 + l4 + hdrLen
	if min < 64 {
		min = 64
	}
	return min
}

// EffectiveIMIXSizes returns the 12-slot 7:4:1 IMIX schedule adjusted so every
// bin meets MinFrameSize for the given family, protocol, and VLAN tag.
func EffectiveIMIXSizes(family, proto byte, vlan uint16) []int {
	min := MinFrameSize(family, proto, vlan)
	out := make([]int, len(DefaultIMIXSizes))
	for i, sz := range DefaultIMIXSizes {
		if sz < min {
			out[i] = min
		} else {
			out[i] = sz
		}
	}
	return out
}

// UniqueEffectiveSizes returns the distinct effective frame sizes from sched in
// first-seen order.
func UniqueEffectiveSizes(sched []int) []int {
	seen := make(map[int]struct{}, len(sched))
	out := make([]int, 0, len(sched))
	for _, sz := range sched {
		if _, ok := seen[sz]; ok {
			continue
		}
		seen[sz] = struct{}{}
		out = append(out, sz)
	}
	return out
}

// buildTemplateV4 builds an Ethernet[+802.1Q] + IPv4 + L4 (UDP/TCP/ICMP/GRE)
// frame template. Per-packet fields are stamped by stampPacketV4.
func buildTemplateV4(proto byte, size int, dstMAC, srcMAC [6]byte, dstIP uint32, ttl byte, sport, dport, vlan uint16) []byte {
	l4, ok := l4HeaderLen(proto)
	if !ok {
		proto = ProtoUDP
		l4 = udpLen
	}
	l2 := ethLen
	if vlan != 0 {
		l2 += vlanLen
	}
	min := l2 + ip4Len + l4 + hdrLen
	if size < min {
		size = min
	}
	p := make([]byte, size)
	copy(p[0:6], dstMAC[:])
	copy(p[6:12], srcMAC[:])
	if vlan != 0 {
		binary.BigEndian.PutUint16(p[12:14], tpid8021Q)
		binary.BigEndian.PutUint16(p[14:16], vlan&0x0fff)
		binary.BigEndian.PutUint16(p[16:18], etherIPv4)
	} else {
		binary.BigEndian.PutUint16(p[12:14], etherIPv4)
	}

	ip := p[l2:]
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(size-l2))
	ip[6] = 0x40 // DF
	ip[8] = ttl
	ip[9] = proto
	binary.BigEndian.PutUint32(ip[16:20], dstIP)

	l4b := ip[ip4Len:]
	switch proto {
	case ProtoTCP:
		binary.BigEndian.PutUint16(l4b[0:2], sport)
		binary.BigEndian.PutUint16(l4b[2:4], dport)
		l4b[12] = 5 << 4
		l4b[13] = tcpSYN
		binary.BigEndian.PutUint16(l4b[14:16], 65535)
	case ProtoICMP:
		l4b[0] = 8 // echo request
		binary.BigEndian.PutUint16(l4b[4:6], sport)
	case ProtoGRE:
		// RFC 2784 GRE header: flags=0, proto=0x0800 (IPv4)
		binary.BigEndian.PutUint16(l4b[0:2], 0x0000)
		binary.BigEndian.PutUint16(l4b[2:4], etherIPv4)
		inner := l4b[greLen:]
		innerLen := size - l2 - ip4Len - greLen
		inner[0] = 0x45
		binary.BigEndian.PutUint16(inner[2:4], uint16(innerLen))
		inner[6] = 0x40
		inner[8] = ttl
		inner[9] = ProtoUDP
		binary.BigEndian.PutUint32(inner[16:20], dstIP)
		iudp := inner[ip4Len:]
		binary.BigEndian.PutUint16(iudp[0:2], sport)
		binary.BigEndian.PutUint16(iudp[2:4], dport)
		binary.BigEndian.PutUint16(iudp[4:6], uint16(innerLen-ip4Len))
	default: // UDP
		binary.BigEndian.PutUint16(l4b[0:2], sport)
		binary.BigEndian.PutUint16(l4b[2:4], dport)
		binary.BigEndian.PutUint16(l4b[4:6], uint16(size-l2-ip4Len))
	}

	po := l2 + ip4Len + l4
	binary.BigEndian.PutUint32(p[po:po+4], benchMag)
	for i := po + hdrLen; i < len(p); i++ {
		p[i] = byte((i*31 + 0x5a) & 0xff)
	}
	return p
}

// buildTemplateV6 builds an Ethernet[+802.1Q] + IPv6 + UDP frame template.
func buildTemplateV6(size int, dstMAC, srcMAC [6]byte, dstIP [16]byte, hop byte, sport, dport, vlan uint16) []byte {
	l2 := ethLen
	if vlan != 0 {
		l2 += vlanLen
	}
	min := l2 + ip6Len + udpLen + hdrLen
	if size < min {
		size = min
	}
	p := make([]byte, size)
	copy(p[0:6], dstMAC[:])
	copy(p[6:12], srcMAC[:])
	if vlan != 0 {
		binary.BigEndian.PutUint16(p[12:14], tpid8021Q)
		binary.BigEndian.PutUint16(p[14:16], vlan&0x0fff)
		binary.BigEndian.PutUint16(p[16:18], etherIPv6)
	} else {
		binary.BigEndian.PutUint16(p[12:14], etherIPv6)
	}
	ip := p[l2:]
	ip[0] = 0x60
	binary.BigEndian.PutUint16(ip[4:6], uint16(size-l2-ip6Len))
	ip[6] = ProtoUDP
	ip[7] = hop
	copy(ip[24:40], dstIP[:])
	udp := ip[ip6Len:]
	binary.BigEndian.PutUint16(udp[0:2], sport)
	binary.BigEndian.PutUint16(udp[2:4], dport)
	binary.BigEndian.PutUint16(udp[4:6], uint16(size-l2-ip6Len))

	po := l2 + ip6Len + udpLen
	binary.BigEndian.PutUint32(p[po:po+4], benchMag)
	for i := po + hdrLen; i < len(p); i++ {
		p[i] = byte((i*31 + 0x5a) & 0xff)
	}
	return p
}

func payloadOffset(buf []byte) (int, bool) {
	l2 := l2Len(buf)
	if len(buf) < l2 {
		return 0, false
	}
	switch binary.BigEndian.Uint16(buf[l2-2 : l2]) {
	case etherIPv4:
		if len(buf) < l2+ip4Len {
			return 0, false
		}
		ihl := int(buf[l2]&0x0f) * 4
		if ihl < ip4Len || len(buf) < l2+ihl {
			return 0, false
		}
		proto := buf[l2+9]
		if proto == ProtoGRE {
			greOff := l2 + ihl
			if len(buf) < greOff+greLen+ip4Len+udpLen {
				return 0, false
			}
			if binary.BigEndian.Uint16(buf[greOff+2:greOff+4]) != etherIPv4 {
				return 0, false
			}
			innerStart := greOff + greLen
			innerIHL := int(buf[innerStart]&0x0f) * 4
			if innerIHL < ip4Len || len(buf) < innerStart+innerIHL+udpLen {
				return 0, false
			}
			return innerStart + innerIHL + udpLen, true
		}
		l4, ok := l4HeaderLen(proto)
		if !ok {
			return 0, false
		}
		return l2 + ihl + l4, true
	case etherIPv6:
		if len(buf) < l2+ip6Len+udpLen {
			return 0, false
		}
		if buf[l2+6] != ProtoUDP {
			return 0, false
		}
		return l2 + ip6Len + udpLen, true
	default:
		return 0, false
	}
}

func computePayloadCRC(payload []byte) uint32 {
	h := crc32.NewIEEE()
	_, _ = h.Write(payload[:18])
	if len(payload) > hdrLen {
		_, _ = h.Write(payload[hdrLen:])
	}
	return h.Sum32()
}

// finalizePacket writes the departure timestamp, computes the payload CRC32,
// and fills any mandatory L4 checksum (IPv4 TCP, IPv4 ICMP, IPv6 UDP per
// RFC 1071/2460/8200) in a single pass right before transmission.
func finalizePacket(buf []byte, po int, ts uint64) {
	binary.BigEndian.PutUint64(buf[po+10:po+18], ts)
	crc := computePayloadCRC(buf[po:])
	binary.BigEndian.PutUint32(buf[po+18:po+22], crc)

	l2 := l2Len(buf)
	switch binary.BigEndian.Uint16(buf[l2-2 : l2]) {
	case etherIPv4:
		ip := buf[l2:]
		switch ip[9] {
		case ProtoTCP:
			tcp := ip[ip4Len:]
			tcp[16], tcp[17] = 0, 0
			binary.BigEndian.PutUint16(tcp[16:18], l4ChecksumV4(ip[12:16], ip[16:20], ProtoTCP, tcp))
		case ProtoICMP:
			icmp := ip[ip4Len:]
			icmp[2], icmp[3] = 0, 0
			binary.BigEndian.PutUint16(icmp[2:4], ipChecksum(icmp))
		}
	case etherIPv6:
		ip := buf[l2:]
		if ip[6] == ProtoUDP {
			udp := ip[ip6Len:]
			udp[6], udp[7] = 0, 0
			c := l4ChecksumV6(ip[8:24], ip[24:40], ProtoUDP, udp)
			// RFC 8200 §8.1: zero UDP checksum is transmitted as 0xffff.
			if c == 0 {
				c = 0xffff
			}
			binary.BigEndian.PutUint16(udp[6:8], c)
		}
	}
}

func stampPacketV4(buf, tmpl []byte, flow uint16, seq uint32, srcIP, dstIP uint32, sport uint16, tcpFlags byte, finalize bool) (int, int) {
	n := copy(buf, tmpl)
	buf = buf[:n]
	l2 := l2Len(buf)
	ip := buf[l2:]
	proto := ip[9]
	binary.BigEndian.PutUint32(ip[12:16], srcIP)
	binary.BigEndian.PutUint32(ip[16:20], dstIP)
	ip[10], ip[11] = 0, 0
	binary.BigEndian.PutUint16(ip[10:12], ipChecksum(ip[:ip4Len]))

	switch proto {
	case ProtoTCP:
		binary.BigEndian.PutUint16(ip[ip4Len:ip4Len+2], sport)
		ip[ip4Len+13] = tcpFlags
	case ProtoICMP:
		binary.BigEndian.PutUint16(ip[ip4Len+4:ip4Len+6], sport)
	case ProtoGRE:
		inner := ip[ip4Len+greLen:]
		binary.BigEndian.PutUint32(inner[12:16], srcIP)
		binary.BigEndian.PutUint32(inner[16:20], dstIP)
		inner[10], inner[11] = 0, 0
		binary.BigEndian.PutUint16(inner[10:12], ipChecksum(inner[:ip4Len]))
		binary.BigEndian.PutUint16(inner[ip4Len:ip4Len+2], sport)
	default:
		binary.BigEndian.PutUint16(ip[ip4Len:ip4Len+2], sport)
	}

	l4, _ := l4HeaderLen(proto)
	po := l2 + ip4Len + l4
	binary.BigEndian.PutUint16(buf[po+4:po+6], flow)
	binary.BigEndian.PutUint32(buf[po+6:po+10], seq)
	if finalize {
		finalizePacket(buf, po, 0)
	}
	return n, po
}

func stampPacketV6(buf, tmpl []byte, flow uint16, seq uint32, srcIP [16]byte, sport uint16, finalize bool) (int, int) {
	n := copy(buf, tmpl)
	buf = buf[:n]
	l2 := l2Len(buf)
	copy(buf[l2+8:l2+24], srcIP[:])
	binary.BigEndian.PutUint16(buf[l2+ip6Len:l2+ip6Len+2], sport)
	po := l2 + ip6Len + udpLen
	binary.BigEndian.PutUint16(buf[po+4:po+6], flow)
	binary.BigEndian.PutUint32(buf[po+6:po+10], seq)
	if finalize {
		finalizePacket(buf, po, 0)
	}
	return n, po
}

// ParsedPacket holds the validated fields extracted by ParsePacket.
type ParsedPacket struct {
	Magic        uint32
	Flow         uint16
	Seq          uint32
	TTL          byte
	TS           uint64
	Family       byte
	Proto        byte
	IsTrafficgen bool // true when the frame carries the XPFT magic marker
	Valid        bool // true iff IsTrafficgen and IEEE CRC32 integrity matches
}

// ParsePacket extracts and integrity-checks a self-validating trafficgen frame
// (IPv4 UDP/TCP/ICMP/GRE or IPv6 UDP, with or without 802.1Q VLAN tag).
// Non-trafficgen L2/L3 traffic (ARP, NDP, OS chatter) returns IsTrafficgen=false
// so sinks can count it as Foreign rather than Corrupt.
func ParsePacket(p []byte) ParsedPacket {
	l2 := l2Len(p)
	if len(p) < l2 {
		return ParsedPacket{}
	}
	et := binary.BigEndian.Uint16(p[l2-2 : l2])
	var family, proto, ttl byte
	switch et {
	case etherIPv4:
		if len(p) < l2+ip4Len {
			return ParsedPacket{}
		}
		family = 4
		ttl = p[l2+8]
		proto = p[l2+9]
		tot := int(binary.BigEndian.Uint16(p[l2+2 : l2+4]))
		if tot < ip4Len || l2+tot > len(p) {
			return ParsedPacket{}
		}
		p = p[:l2+tot]
	case etherIPv6:
		if len(p) < l2+ip6Len {
			return ParsedPacket{}
		}
		family = 6
		proto = p[l2+6]
		ttl = p[l2+7]
		plen := int(binary.BigEndian.Uint16(p[l2+4 : l2+6]))
		if l2+ip6Len+plen > len(p) {
			return ParsedPacket{}
		}
		p = p[:l2+ip6Len+plen]
	default:
		return ParsedPacket{}
	}

	po, ok := payloadOffset(p)
	if !ok || len(p) < po+hdrLen {
		return ParsedPacket{}
	}
	pay := p[po:]
	magic := binary.BigEndian.Uint32(pay[0:4])
	if magic != benchMag {
		return ParsedPacket{Magic: magic, Family: family, Proto: proto, TTL: ttl}
	}
	wantCRC := binary.BigEndian.Uint32(pay[18:22])
	gotCRC := computePayloadCRC(pay)
	if wantCRC != gotCRC {
		return ParsedPacket{
			Magic:        magic,
			Family:       family,
			Proto:        proto,
			TTL:          ttl,
			IsTrafficgen: true,
			Valid:        false,
		}
	}
	return ParsedPacket{
		Magic:        magic,
		Flow:         binary.BigEndian.Uint16(pay[4:6]),
		Seq:          binary.BigEndian.Uint32(pay[6:10]),
		TS:           binary.BigEndian.Uint64(pay[10:18]),
		TTL:          ttl,
		Family:       family,
		Proto:        proto,
		IsTrafficgen: true,
		Valid:        true,
	}
}

func sumBytes(sum uint32, b []byte) uint32 {
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	return sum
}

func foldChecksum(sum uint32) uint16 {
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

func ipChecksum(h []byte) uint16 {
	return foldChecksum(sumBytes(0, h))
}

func l4ChecksumV4(src, dst []byte, proto byte, l4 []byte) uint16 {
	var sum uint32
	sum = sumBytes(sum, src)
	sum = sumBytes(sum, dst)
	sum += uint32(proto)
	sum += uint32(len(l4))
	sum = sumBytes(sum, l4)
	return foldChecksum(sum)
}

func l4ChecksumV6(src, dst []byte, nextHdr byte, l4 []byte) uint16 {
	var sum uint32
	sum = sumBytes(sum, src)
	sum = sumBytes(sum, dst)
	l := uint32(len(l4))
	sum += (l >> 16) + (l & 0xffff)
	sum += uint32(nextHdr)
	sum = sumBytes(sum, l4)
	return foldChecksum(sum)
}
