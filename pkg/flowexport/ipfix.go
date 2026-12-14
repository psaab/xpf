package flowexport

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"sort"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/psaab/xpf/pkg/logging"
)

// IPFIX field Information Element IDs (IANA-assigned, RFC 5102).
const (
	ipfixOctetDeltaCount          = 1
	ipfixPacketDeltaCount         = 2
	ipfixProtocolIdentifier       = 4
	ipfixIPClassOfService         = 5 // #2749 ipClassOfService (IE 5), unsigned8
	ipfixTCPControlBits           = 6 // #2749 tcpControlBits (IE 6), unsigned16
	ipfixSourceTransportPort      = 7
	ipfixSourceIPv4Address        = 8
	ipfixSourceIPv4PrefixLength   = 9 // #2866 srcMask (IE 9), unsigned8
	ipfixIngressInterface         = 10
	ipfixDestinationTransportPort = 11
	ipfixDestinationIPv4Address   = 12
	ipfixDestIPv4PrefixLength     = 13 // #2866 dstMask (IE 13), unsigned8
	ipfixEgressInterface          = 14 // #2749 egressInterface (IE 14), unsigned32
	ipfixIPNextHopIPv4Address     = 15 // #19588 ipNextHopIPv4Address (IE 15), ipv4Address
	ipfixBGPSourceASNumber        = 16 // #19588 bgpSourceAsNumber (IE 16), unsigned32
	ipfixBGPDestinationASNumber   = 17 // #19588 bgpDestinationAsNumber (IE 17), unsigned32
	ipfixSourceIPv6Address        = 27
	ipfixDestinationIPv6Address   = 28
	ipfixSourceIPv6PrefixLength   = 29  // #2866 srcMask v6 (IE 29), unsigned8
	ipfixDestIPv6PrefixLength     = 30  // #2866 dstMask v6 (IE 30), unsigned8
	ipfixFlowDirection            = 61  // #3270 flowDirection (IE 61), unsigned8
	ipfixIPNextHopIPv6Address     = 62  // #19588 ipNextHopIPv6Address (IE 62), ipv6Address
	ipfixInterfaceName            = 82  // #19588 interfaceName (IE 82), string (32B fixed in Options Template)
	ipfixApplicationID            = 95  // #19588 applicationId (IE 95), octetArray (4B RFC 6759 engine+selector)
	ipfixApplicationName          = 96  // #19588 applicationName (IE 96), string (32B fixed, NUL-padded)
	ipfixFlowEndReason            = 136 // #19588 flowEndReason (IE 136), unsigned8
	ipfixFlowStartMilliseconds    = 152
	ipfixFlowEndMilliseconds      = 153
	// #2749: ipClassOfService (5), tcpControlBits (6), ingressInterface (10) and
	// egressInterface (14) are advertised with real values. #3270: flowDirection
	// (61) is advertised conditionally (opt-in `export-extension flow-dir`),
	// populated from the per-zone sampling-direction.
	// #19588: metadata enrichment IEs (next-hop 15/62, BGP ASNs 16/17,
	// interfaceName 82 Options Template, applicationId 95, applicationName 96,
	// flowEndReason 136, firewallEvent 233, ingressVRFID 234).
	// RFC 5103 post-NAT (translated) tuple elements. IPv4 addresses 225/226
	// (ipv4Address, 4B); transport ports 227/228 (unsigned16, 2B), which are
	// family-agnostic and reused for IPv6. IPv6 addresses 281/282
	// (ipv6Address, 16B) per RFC 8158. Confirmed against the IANA "IP Flow
	// Information Export (IPFIX) Entities" registry (#2526).
	ipfixPostNatSourceIPv4Address      = 225
	ipfixPostNatDestinationIPv4Address = 226
	ipfixPostNapatSourceTransportPort  = 227
	ipfixPostNapatDestTransportPort    = 228
	ipfixFirewallEvent                 = 233 // #19588 firewallEvent (IE 233), unsigned8
	ipfixIngressVRFID                  = 234 // #19588 ingressVRFID (IE 234), unsigned32
	ipfixPostNatSourceIPv6Address      = 281
	ipfixPostNatDestinationIPv6Address = 282
	// #3746: RFC 5103 biflow reverse counters. The reverse of an IANA IE is
	// expressed with the SAME element ID under the reverse Private Enterprise
	// Number 29305, so reverseOctetDeltaCount reuses IE 1 (octetDeltaCount) and
	// reversePacketDeltaCount reuses IE 2 (packetDeltaCount). In the Template
	// Set an enterprise field specifier sets the top (enterprise) bit of the
	// element ID and appends the 4-byte PEN (RFC 7011 §3.2); the Data Record
	// value is a plain 8-byte unsigned64. Confirmed against the IANA "IPFIX
	// Entities" registry and RFC 5103.
	ipfixReverseOctetDeltaCount  = 1
	ipfixReversePacketDeltaCount = 2
)

// ipfixReversePEN is the RFC 5103 reverse Private Enterprise Number. An IPFIX
// enterprise Information Element carries it in the Template Set field
// specifier (RFC 7011 §3.2); a collector that does not grok 29305 skips the
// field using the template-declared length (RFC 7011 §8) — no corruption.
const ipfixReversePEN uint32 = 29305

// ipfixEnterpriseBit is the top bit of an IPFIX Information Element identifier
// that marks a field specifier as enterprise-scoped (RFC 7011 §3.2). When set,
// the field specifier is 8 bytes (2B elementID|bit, 2B length, 4B PEN) instead
// of the 4-byte IANA form.
const ipfixEnterpriseBit uint16 = 0x8000

// #3748/#5312: RFC 7014 (Flow Selection Techniques) FLOW-selection Information
// Elements carried by the Options Data Record that advertises the group's
// 1-in-N sampling configuration to a collector. xpf samples at SESSION-RECORD
// (Flow) granularity — SampledForOpen applies the 1-in-N modulo at SESSION_OPEN,
// selecting whole Flows, not packets. The PSAMP packet-selection IEs
// (selectorAlgorithm 304 / samplingPacketInterval 305 / samplingPacketSpace 306)
// would tell a standards collector this is PACKET sampling and to renormalize
// each record's octet/packet counters by N — inflating the already-complete
// per-session volume (#5312). The RFC 7014 flow-selection IEs describe the
// population the sampler actually ran on: whole Flow records.
const (
	// observationDomainId (IE 149, unsigned32) — the SCOPE field of the
	// sampler Options Template. Its value is the group's stable Observation
	// Domain ID (#3740), which also stamps the message header, so the record
	// scopes the sampling config to this observation domain.
	ipfixObservationDomainID = 149
	// flowSelectorAlgorithm (IE 390, unsigned16, RFC 7014 §5) — the Flow
	// selection algorithm, taken from the IANA "Flow Selector Algorithm"
	// registry. Flow-granularity analog of PSAMP selectorAlgorithm (IE 304).
	ipfixFlowSelectorAlgorithm = 390
	// samplingFlowInterval (IE 396, unsigned64, RFC 7014 §5) — number of Flows
	// consecutively selected (1 for 1-in-N systematic count-based flow sampling).
	ipfixSamplingFlowInterval = 396
	// samplingFlowSpacing (IE 397, unsigned64, RFC 7014 §5) — number of Flows
	// skipped between two sampling intervals (N-1 for 1-in-N).
	ipfixSamplingFlowSpacing = 397
)

// ipfixFlowSelectorAlgorithmSystematicCount is the IANA "Flow Selector
// Algorithm" (RFC 7014) registry value for Systematic count-based Sampling:
// select samplingFlowInterval Flows, then skip samplingFlowSpacing Flows. It
// shares value 1 with the PSAMP "Selection Method" registry, but the
// surrounding RFC 7014 flow-selection IEs make a collector treat it as FLOW
// selection, not packet selection. xpf's 1-in-N is expressed as interval=1,
// space=N-1 (#5312).
const ipfixFlowSelectorAlgorithmSystematicCount uint16 = 1

// IPFIX Set IDs (RFC 7011 Section 3.3.2).
const (
	ipfixSetIDTemplate        = 2
	ipfixSetIDOptionsTemplate = 3
	// Data set IDs >= 256
)

// IANA flowEndReason (IE 136, RFC 5102 §5.11.1) values (#19588).
const (
	FlowEndReasonIdle            uint8 = 1 // idle timeout
	FlowEndReasonActive          uint8 = 2 // active timeout
	FlowEndReasonEndOfFlow       uint8 = 3 // end of flow detected (FIN/RST/close)
	FlowEndReasonForcedEnd       uint8 = 4 // forced end (admin/clear/test)
	FlowEndReasonLackOfResources uint8 = 5 // lack of resources (table eviction)
)

// IANA firewallEvent (IE 233) values (#19588).
const (
	FirewallEventIgnore      uint8 = 0
	FirewallEventFlowCreated uint8 = 1
	FirewallEventFlowDeleted uint8 = 2
	FirewallEventFlowDenied  uint8 = 3
	FirewallEventFlowAlert   uint8 = 4
	FirewallEventFlowUpdate  uint8 = 5
)

// Fixed string widths for RFC 7011 §6.1.6 NUL-padded IPFIX string IEs (#19588).
const (
	ipfixInterfaceNameLen   = 32
	ipfixApplicationNameLen = 32
)

// IPFIX template IDs.
const (
	ipfixTemplateIDv4 = 256
	ipfixTemplateIDv6 = 257
	// #3748: the sampler Options Template ID. Distinct from the 256/257 data
	// template IDs so a collector never confuses the options record with a
	// flow record.
	ipfixOptionsTemplateIDSampler = 258
	// #19588: the interface-name Options Template ID mapping ingressInterface
	// (IE 10, scope) to interfaceName (IE 82, 32B string).
	ipfixOptionsTemplateIDIfNames = 259
)

// ipfixField defines a template field. enterprise is 0 for a standard IANA
// Information Element (4-byte Template Set field specifier) and the Private
// Enterprise Number for an RFC 7011 §3.2 enterprise IE (8-byte specifier:
// elementID|0x8000, length, 4-byte PEN). The Data Record value length is
// `length` in both cases (#3746 added the first enterprise IEs — the RFC 5103
// biflow reverse counters under PEN 29305).
type ipfixField struct {
	elementID  uint16
	length     uint16
	enterprise uint32
}

// #2749: the IPFIX templates advertise ipClassOfService (5), tcpControlBits
// (6), ingressInterface (10) and egressInterface (14) with REAL values from
// the extended SESSION_CLOSE wire frame. #3270: flowDirection (IE 61) is
// advertised CONDITIONALLY — only when `export-extension flow-dir` is set on
// the template — and populated in Go from the per-zone sampling-direction
// (ExportConfig.FlowDirectionIface). The base ipfixTemplateV4/V6 slices below are
// the flow-dir-ABSENT templates; ipfixTemplateFieldsV4/V6 splice IE 61 in
// before the post-NAT trailer when includeDir is set, so a config that did not
// opt in keeps the field absent (no #2613 synthetic-zero regression).

// ipfixTemplateV4 defines the IPv4 IPFIX base template fields (flow-dir absent).
var ipfixTemplateV4 = []ipfixField{
	{ipfixSourceIPv4Address, 4, 0},
	{ipfixDestinationIPv4Address, 4, 0},
	{ipfixSourceTransportPort, 2, 0},
	{ipfixDestinationTransportPort, 2, 0},
	{ipfixProtocolIdentifier, 1, 0},
	{ipfixPacketDeltaCount, 8, 0},
	{ipfixOctetDeltaCount, 8, 0},
	{ipfixFlowStartMilliseconds, 8, 0},
	{ipfixFlowEndMilliseconds, 8, 0},
	// #2866: src/dst route prefix lengths (IE 9 / IE 13) populated with the
	// FIB longest-prefix-match mask. Placed in the same slot as the NetFlow
	// v9 srcMask/dstMask (after FlowEnd, before ingressInterface) so the two
	// protocols keep a parallel record layout.
	{ipfixSourceIPv4PrefixLength, 1, 0},
	{ipfixDestIPv4PrefixLength, 1, 0},
	// #2749: ingressInterface (IE 10) re-introduced with a REAL value — the
	// ingress ifindex on the SESSION_CLOSE frame since #2615. Placed before
	// the post-NAT tuple so the latter stays the trailing block (#2526
	// invariant).
	{ipfixIngressInterface, 4, 0},
	// #2749: class-of-service + egress interface re-introduced with REAL
	// values from the extended SESSION_CLOSE frame ([144:152]).
	// ipClassOfService (IE 5, 1B) = forward DSCP<<2; tcpControlBits (IE 6, 2B,
	// unsigned16) = cumulative TCP control bits; egressInterface (IE 14, 4B) =
	// egress ifindex. Placed after ingressInterface and before the post-NAT
	// tuple so the latter stays the trailing block (#2526). #3270: flowDirection
	// (IE 61) is spliced in here by ipfixTemplateFieldsV4 when flow-dir is
	// enabled; it is NOT in this base slice.
	{ipfixIPClassOfService, 1, 0},
	{ipfixTCPControlBits, 2, 0},
	{ipfixEgressInterface, 4, 0},
	// #3746: RFC 5103 biflow reverse counters (enterprise PEN 29305, 8B each).
	// reversePacketDeltaCount (IE 2) then reverseOctetDeltaCount (IE 1),
	// mirroring the forward packets-then-bytes layout above. Placed after the
	// forward CoS/egress block and before the post-NAT trailing block so #2526
	// keeps the post-NAT tuple last. These are the first enterprise IEs in the
	// template, so each occupies an 8-byte field specifier in the Template Set.
	{ipfixReversePacketDeltaCount, 8, ipfixReversePEN},
	{ipfixReverseOctetDeltaCount, 8, ipfixReversePEN},
	// #19588: RFC 5102 / RFC 6759 metadata enrichment block (next-hop, BGP
	// ASNs, VRF ID, flowEndReason, firewallEvent, applicationId/Name), placed
	// before the conditional flowDirection and trailing post-NAT tuple (#2526).
	{ipfixIPNextHopIPv4Address, 4, 0},
	{ipfixBGPSourceASNumber, 4, 0},
	{ipfixBGPDestinationASNumber, 4, 0},
	{ipfixIngressVRFID, 4, 0},
	{ipfixFlowEndReason, 1, 0},
	{ipfixFirewallEvent, 1, 0},
	{ipfixApplicationID, 4, 0},
	{ipfixApplicationName, ipfixApplicationNameLen, 0},
	// #2526: post-NAT (translated) tuple, appended last.
	{ipfixPostNatSourceIPv4Address, 4, 0},
	{ipfixPostNatDestinationIPv4Address, 4, 0},
	{ipfixPostNapatSourceTransportPort, 2, 0},
	{ipfixPostNapatDestTransportPort, 2, 0},
}

// ipfixTemplateV6 defines the IPv6 IPFIX template fields.
var ipfixTemplateV6 = []ipfixField{
	{ipfixSourceIPv6Address, 16, 0},
	{ipfixDestinationIPv6Address, 16, 0},
	{ipfixSourceTransportPort, 2, 0},
	{ipfixDestinationTransportPort, 2, 0},
	{ipfixProtocolIdentifier, 1, 0},
	{ipfixPacketDeltaCount, 8, 0},
	{ipfixOctetDeltaCount, 8, 0},
	{ipfixFlowStartMilliseconds, 8, 0},
	{ipfixFlowEndMilliseconds, 8, 0},
	// #2866: src/dst route prefix lengths (IPv6 variants IE 29 / IE 30).
	{ipfixSourceIPv6PrefixLength, 1, 0},
	{ipfixDestIPv6PrefixLength, 1, 0},
	// #2749: ingressInterface (IE 10) — see the V4 template note.
	{ipfixIngressInterface, 4, 0},
	// #2749: ipClassOfService (IE 5) / tcpControlBits (IE 6) / egressInterface
	// (IE 14) — see the V4 template note.
	{ipfixIPClassOfService, 1, 0},
	{ipfixTCPControlBits, 2, 0},
	{ipfixEgressInterface, 4, 0},
	// #3746: RFC 5103 biflow reverse counters (PEN 29305, 8B each) — see the
	// V4 template note. Family-agnostic; the same IEs precede the post-NAT
	// trailer here.
	{ipfixReversePacketDeltaCount, 8, ipfixReversePEN},
	{ipfixReverseOctetDeltaCount, 8, ipfixReversePEN},
	// #19588: RFC 5102 / RFC 6759 metadata enrichment block (IPv6 next-hop
	// IE 62 is 16B). Placed before conditional flowDirection and post-NAT.
	{ipfixIPNextHopIPv6Address, 16, 0},
	{ipfixBGPSourceASNumber, 4, 0},
	{ipfixBGPDestinationASNumber, 4, 0},
	{ipfixIngressVRFID, 4, 0},
	{ipfixFlowEndReason, 1, 0},
	{ipfixFirewallEvent, 1, 0},
	{ipfixApplicationID, 4, 0},
	{ipfixApplicationName, ipfixApplicationNameLen, 0},
	// #2526: post-NAT (translated) tuple, appended last. v6 addresses use the
	// 16-byte RFC 8158 elements; ports reuse the family-agnostic 227/228.
	{ipfixPostNatSourceIPv6Address, 16, 0},
	{ipfixPostNatDestinationIPv6Address, 16, 0},
	{ipfixPostNapatSourceTransportPort, 2, 0},
	{ipfixPostNapatDestTransportPort, 2, 0},
}

// ipfixRecordSizeV4 is the byte size of a single IPv4 IPFIX data record.
// #2613 dropped TOS(1)+TCPflags(2)+direction(1)+ingressIf(4)+egressIf(4)=12
// from the former 69-byte record. pre-NAT body = 45; #2526 post-NAT tuple
// (4+4+2+2) = 12 → 57. #2749 re-added ingressInterface (IE 10, 4B) with a
// real value → 61. #2866 added srcMask+dstMask (IE 9/13, 1B each) → 63.
// #2749 re-added ipClassOfService(1)+tcpControlBits(2)+egressInterface(4) = 7
// with real values → 70. #3746 added the RFC 5103 biflow reverse counters
// (reversePacketDeltaCount + reverseOctetDeltaCount, 8B each) → 86.
// #19588 added metadata enrichment: nextHopV4(4) + srcAS(4) + dstAS(4) +
// ingressVRFID(4) + flowEndReason(1) + firewallEvent(1) + applicationId(4) +
// applicationName(32) = 54 → 140.
// 4+4+2+2+1+8+8+8+8 + 1+1 + 4 + 1+2+4 + 8+8 + 4+4+4+4+1+1+4+32 + 4+4+2+2 = 140
const ipfixRecordSizeV4 = 140

// ipfixRecordSizeV6 is the byte size of a single IPv6 IPFIX data record.
// #2613 dropped the same 12 unpopulated bytes from the former 117. pre-NAT
// body = 69; #2526 post-NAT tuple (16+16+2+2) = 36 → 105. #2749 re-added
// ingressInterface (IE 10, 4B) with a real value → 109. #2866 added the IPv6
// srcMask+dstMask (IE 29/30, 1B each) → 111.
// #2749 re-added ipClassOfService(1)+tcpControlBits(2)+egressInterface(4) = 7
// with real values → 118. #3746 added the RFC 5103 biflow reverse counters
// (8B each) → 134.
// #19588 added metadata enrichment: nextHopV6(16) + srcAS(4) + dstAS(4) +
// ingressVRFID(4) + flowEndReason(1) + firewallEvent(1) + applicationId(4) +
// applicationName(32) = 66 → 200.
// 16+16+2+2+1+8+8+8+8 + 1+1 + 4 + 1+2+4 + 8+8 + 16+4+4+4+1+1+4+32 + 16+16+2+2 = 200
const ipfixRecordSizeV6 = 200

// ipfixRecordSizeV4 / V6 must equal the sum of their (base) template field
// lengths. A drift between the template (what the collector parses) and the
// encoder (record size) corrupts every record — pin it at build time (#2526).
var _ = func() struct{} {
	if ipfixSumLen(ipfixTemplateV4) != ipfixRecordSizeV4 {
		panic("ipfixRecordSizeV4 != sum(ipfixTemplateV4)")
	}
	if ipfixSumLen(ipfixTemplateV6) != ipfixRecordSizeV6 {
		panic("ipfixRecordSizeV6 != sum(ipfixTemplateV6)")
	}
	return struct{}{}
}()

func ipfixSumLen(fs []ipfixField) int {
	n := 0
	for _, f := range fs {
		n += int(f.length)
	}
	return n
}

// ipfixSpliceFlowDir returns base with a {ipfixFlowDirection,1} field inserted
// immediately before the trailing post-NAT block (ipfixPostNatSourceIPv4Address
// or ipfixPostNatSourceIPv6Address), keeping the #2526 post-NAT trailer last.
// base is not mutated.
func ipfixSpliceFlowDir(base []ipfixField) []ipfixField {
	idx := len(base)
	for i, f := range base {
		if f.elementID == ipfixPostNatSourceIPv4Address || f.elementID == ipfixPostNatSourceIPv6Address {
			idx = i
			break
		}
	}
	out := make([]ipfixField, 0, len(base)+1)
	out = append(out, base[:idx]...)
	out = append(out, ipfixField{ipfixFlowDirection, 1, 0})
	out = append(out, base[idx:]...)
	return out
}

// ipfixFieldSpecLen returns the encoded Template Set field-specifier width for
// f: 8 bytes for an enterprise IE (elementID|0x8000, length, 4-byte PEN;
// RFC 7011 §3.2), 4 bytes for a standard IANA IE. Note this is the TEMPLATE
// specifier width, not the DATA record value length (which is f.length in both
// cases) — #3746.
func ipfixFieldSpecLen(f ipfixField) int {
	if f.enterprise != 0 {
		return 8
	}
	return 4
}

// ipfixFieldSpecsLen sums the Template Set field-specifier widths of fs.
func ipfixFieldSpecsLen(fs []ipfixField) int {
	n := 0
	for _, f := range fs {
		n += ipfixFieldSpecLen(f)
	}
	return n
}

// encodeIPFIXFieldSpec writes f's Template Set field specifier at b[off:] and
// returns the next offset. An enterprise IE (RFC 7011 §3.2) sets the top bit of
// the Information Element identifier and appends the 4-byte PEN (#3746).
func encodeIPFIXFieldSpec(b []byte, off int, f ipfixField) int {
	if f.enterprise != 0 {
		binary.BigEndian.PutUint16(b[off:off+2], f.elementID|ipfixEnterpriseBit)
		binary.BigEndian.PutUint16(b[off+2:off+4], f.length)
		binary.BigEndian.PutUint32(b[off+4:off+8], f.enterprise)
		return off + 8
	}
	binary.BigEndian.PutUint16(b[off:off+2], f.elementID)
	binary.BigEndian.PutUint16(b[off+2:off+4], f.length)
	return off + 4
}

// ipfixTemplateFieldsV4 returns the IPv4 IPFIX template fields, splicing in
// flowDirection (IE 61) before the post-NAT trailer when includeDir is set
// (#3270).
func ipfixTemplateFieldsV4(includeDir bool) []ipfixField {
	if includeDir {
		return ipfixSpliceFlowDir(ipfixTemplateV4)
	}
	return ipfixTemplateV4
}

// ipfixTemplateFieldsV6 returns the IPv6 IPFIX template fields. See
// ipfixTemplateFieldsV4.
func ipfixTemplateFieldsV6(includeDir bool) []ipfixField {
	if includeDir {
		return ipfixSpliceFlowDir(ipfixTemplateV6)
	}
	return ipfixTemplateV6
}

// ipfixRecordSize returns the encoded record size for the given family and
// flow-dir state (#3270): the base size plus one byte when flowDirection is
// advertised.
func ipfixRecordSize(isV6, includeDir bool) int {
	base := ipfixRecordSizeV4
	if isV6 {
		base = ipfixRecordSizeV6
	}
	if includeDir {
		return base + 1
	}
	return base
}

// ipfixHeader is the 16-byte IPFIX message header (RFC 7011 Section 3.1).
type ipfixHeader struct {
	Version        uint16 // always 10
	Length         uint16 // total message length including header
	ExportTime     uint32 // epoch seconds
	SequenceNumber uint32 // cumulative number of data records
	ObservationID  uint32 // observation domain ID
}

func encodeIPFIXHeader(h ipfixHeader) []byte {
	b := make([]byte, 16)
	encodeIPFIXHeaderInto(b, h)
	return b
}

func encodeIPFIXHeaderInto(b []byte, h ipfixHeader) {
	binary.BigEndian.PutUint16(b[0:2], h.Version)
	binary.BigEndian.PutUint16(b[2:4], h.Length)
	binary.BigEndian.PutUint32(b[4:8], h.ExportTime)
	binary.BigEndian.PutUint32(b[8:12], h.SequenceNumber)
	binary.BigEndian.PutUint32(b[12:16], h.ObservationID)
}

// encodeIPFIXTemplateSet builds an IPFIX template set with the base templates
// (flow-dir absent). Retained for callers/tests that exercise the default
// no-extension template.
func encodeIPFIXTemplateSet() []byte {
	return encodeIPFIXTemplateSetDir(false)
}

// encodeIPFIXTemplateSetDir builds an IPFIX template set containing v4 and v6
// templates, advertising flowDirection (IE 61) when includeDir is set (#3270).
func encodeIPFIXTemplateSetDir(includeDir bool) []byte {
	v4 := ipfixTemplateFieldsV4(includeDir)
	v6 := ipfixTemplateFieldsV6(includeDir)
	// Set header (4 bytes) + 2 template record headers (4 each) + field
	// specifiers (4 bytes each IANA IE, 8 bytes each enterprise IE — #3746).
	// The template record header carries the FIELD COUNT (len), which is
	// unchanged; only the per-specifier byte width differs.
	totalLen := 4 + (4 + ipfixFieldSpecsLen(v4)) + (4 + ipfixFieldSpecsLen(v6))

	b := make([]byte, totalLen)
	off := 0

	// Set header: Set ID = 2 (Template Set), Length
	binary.BigEndian.PutUint16(b[off:off+2], ipfixSetIDTemplate)
	binary.BigEndian.PutUint16(b[off+2:off+4], uint16(totalLen))
	off += 4

	// IPv4 template record header
	binary.BigEndian.PutUint16(b[off:off+2], ipfixTemplateIDv4)
	binary.BigEndian.PutUint16(b[off+2:off+4], uint16(len(v4)))
	off += 4
	for _, f := range v4 {
		off = encodeIPFIXFieldSpec(b, off, f)
	}

	// IPv6 template record header
	binary.BigEndian.PutUint16(b[off:off+2], ipfixTemplateIDv6)
	binary.BigEndian.PutUint16(b[off+2:off+4], uint16(len(v6)))
	off += 4
	for _, f := range v6 {
		off = encodeIPFIXFieldSpec(b, off, f)
	}

	return b
}

// #3748/#5312: the sampler Options Template scope + option fields (RFC 7011 §4 /
// RFC 7014 §5). The single scope field (observationDomainId, IE 149) binds the
// record to an Observation Domain; the option fields carry the FLOW-selection
// sampling configuration. All are standard IANA IEs (4-byte Template Set
// specifiers).
var (
	ipfixOptionsSamplerScope = []ipfixField{
		{ipfixObservationDomainID, 4, 0},
	}
	ipfixOptionsSamplerFields = []ipfixField{
		{ipfixFlowSelectorAlgorithm, 2, 0},
		{ipfixSamplingFlowInterval, 8, 0},
		{ipfixSamplingFlowSpacing, 8, 0},
	}
)

// ipfixOptionsSamplerRecordSize is the byte size of the sampler Options Data
// Record: observationDomainId(4) + flowSelectorAlgorithm(2) + samplingFlowInterval(8)
// + samplingFlowSpacing(8) = 22. Pinned against the field slices at build time so
// a template/encoder drift panics at init (#3748), mirroring the #2526 data-record
// pins.
const ipfixOptionsSamplerRecordSize = 22

var _ = func() struct{} {
	if ipfixSumLen(ipfixOptionsSamplerScope)+ipfixSumLen(ipfixOptionsSamplerFields) != ipfixOptionsSamplerRecordSize {
		panic("ipfixOptionsSamplerRecordSize != sum(scope+option fields)")
	}
	return struct{}{}
}()

// encodeIPFIXOptionsTemplateSet builds the sampler Options Template Set (Set ID
// 3, RFC 7011 §3.4.2.2). The Options Template Record header is 6 bytes —
// Template ID, Field Count, Scope Field Count — unlike the 4-byte Data Template
// Record header. Field Count is scope + option fields; Scope Field Count is the
// number of leading scope fields (#3748).
func encodeIPFIXOptionsTemplateSet() []byte {
	scope := ipfixOptionsSamplerScope
	opts := ipfixOptionsSamplerFields
	// Set header (4) + Options Template Record header (6) + field specifiers.
	totalLen := 4 + 6 + ipfixFieldSpecsLen(scope) + ipfixFieldSpecsLen(opts)

	b := make([]byte, totalLen)
	off := 0

	// Set header: Set ID = 3 (Options Template Set), Length.
	binary.BigEndian.PutUint16(b[off:off+2], ipfixSetIDOptionsTemplate)
	binary.BigEndian.PutUint16(b[off+2:off+4], uint16(totalLen))
	off += 4

	// Options Template Record header: Template ID, Field Count, Scope Field Count.
	binary.BigEndian.PutUint16(b[off:off+2], ipfixOptionsTemplateIDSampler)
	binary.BigEndian.PutUint16(b[off+2:off+4], uint16(len(scope)+len(opts)))
	binary.BigEndian.PutUint16(b[off+4:off+6], uint16(len(scope)))
	off += 6

	for _, f := range scope {
		off = encodeIPFIXFieldSpec(b, off, f)
	}
	for _, f := range opts {
		off = encodeIPFIXFieldSpec(b, off, f)
	}
	return b
}

// encodeIPFIXOptionsSamplerDataSet builds the sampler Options Data Set (a Data
// Set whose Set ID equals the Options Template ID, 258). It carries one record
// scoped to odid, advertising 1-in-N FLOW (session-record) sampling as RFC 7014
// systematic count-based flow selection: flowSelectorAlgorithm=1,
// samplingFlowInterval=1, samplingFlowSpacing=samplingRate-1. samplingRate <= 1
// (unsampled) yields space=0 (1-in-1), but callers only emit this set when
// sampling is active (see IPFIXExporter.emitSampler) (#3748/#5312).
func encodeIPFIXOptionsSamplerDataSet(odid uint32, samplingRate int) []byte {
	var space uint64
	if samplingRate > 1 {
		space = uint64(samplingRate - 1)
	}
	totalLen := 4 + ipfixOptionsSamplerRecordSize
	b := make([]byte, totalLen)
	off := 0

	// Set header: Set ID = Options Template ID (>= 256, so this is a Data Set).
	binary.BigEndian.PutUint16(b[off:off+2], ipfixOptionsTemplateIDSampler)
	binary.BigEndian.PutUint16(b[off+2:off+4], uint16(totalLen))
	off += 4

	// Record: observationDomainId (scope), then the RFC 7014 flow-selection
	// option fields.
	binary.BigEndian.PutUint32(b[off:off+4], odid)
	off += 4
	binary.BigEndian.PutUint16(b[off:off+2], ipfixFlowSelectorAlgorithmSystematicCount)
	off += 2
	binary.BigEndian.PutUint64(b[off:off+8], 1) // samplingFlowInterval = 1
	off += 8
	binary.BigEndian.PutUint64(b[off:off+8], space) // samplingFlowSpacing = N-1
	off += 8
	return b
}

// #19588: Interface-Name Options Template scope + option fields (RFC 7011 §3.4.2.2).
// Maps ingressInterface (IE 10, scope, 4B) to interfaceName (IE 82, 32B NUL-padded).
var (
	ipfixOptionsIfNameScope = []ipfixField{
		{ipfixIngressInterface, 4, 0},
	}
	ipfixOptionsIfNameFields = []ipfixField{
		{ipfixInterfaceName, ipfixInterfaceNameLen, 0},
	}
)

// ipfixOptionsIfNameRecordSize is the byte size of one Interface-Name Options
// Data Record: ingressInterface(4) + interfaceName(32) = 36.
const ipfixOptionsIfNameRecordSize = 36

var _ = func() struct{} {
	if ipfixSumLen(ipfixOptionsIfNameScope)+ipfixSumLen(ipfixOptionsIfNameFields) != ipfixOptionsIfNameRecordSize {
		panic("ipfixOptionsIfNameRecordSize != sum(scope+option fields)")
	}
	return struct{}{}
}()

// encodeIPFIXIfNameOptionsTemplateSet builds the Interface-Name Options Template
// Set (Set ID 3, Template ID 259, RFC 7011 §3.4.2.2).
func encodeIPFIXIfNameOptionsTemplateSet() []byte {
	scope := ipfixOptionsIfNameScope
	opts := ipfixOptionsIfNameFields
	totalLen := 4 + 6 + ipfixFieldSpecsLen(scope) + ipfixFieldSpecsLen(opts)

	b := make([]byte, totalLen)
	off := 0

	binary.BigEndian.PutUint16(b[off:off+2], ipfixSetIDOptionsTemplate)
	binary.BigEndian.PutUint16(b[off+2:off+4], uint16(totalLen))
	off += 4

	binary.BigEndian.PutUint16(b[off:off+2], ipfixOptionsTemplateIDIfNames)
	binary.BigEndian.PutUint16(b[off+2:off+4], uint16(len(scope)+len(opts)))
	binary.BigEndian.PutUint16(b[off+4:off+6], uint16(len(scope)))
	off += 6

	for _, f := range scope {
		off = encodeIPFIXFieldSpec(b, off, f)
	}
	for _, f := range opts {
		off = encodeIPFIXFieldSpec(b, off, f)
	}
	return b
}

// encodeIPFIXIfNameOptionsDataSet builds an IPFIX Options Data Set (Set ID 259)
// carrying one (ingressInterface, interfaceName) record per mapping.
func encodeIPFIXIfNameOptionsDataSet(mappings []InterfaceNameMapping) []byte {
	if len(mappings) == 0 {
		return nil
	}
	totalLen := 4 + len(mappings)*ipfixOptionsIfNameRecordSize
	b := make([]byte, totalLen)
	off := 0

	binary.BigEndian.PutUint16(b[off:off+2], ipfixOptionsTemplateIDIfNames)
	binary.BigEndian.PutUint16(b[off+2:off+4], uint16(totalLen))
	off += 4

	for _, m := range mappings {
		binary.BigEndian.PutUint32(b[off:off+4], m.IfIndex)
		off += 4
		writeFixedIPFIXString(b[off:off+ipfixInterfaceNameLen], m.Name)
		off += ipfixInterfaceNameLen
	}
	return b
}

// writeFixedIPFIXString writes s into dst (truncating at a valid UTF-8 rune
// boundary if longer than len(dst)) and NUL-pads any trailing bytes
// (RFC 7011 §6.1.6).
func writeFixedIPFIXString(dst []byte, s string) {
	if len(s) > len(dst) {
		n := len(dst)
		for n > 0 && !utf8.RuneStart(s[n]) {
			n--
		}
		s = s[:n]
	}
	copied := copy(dst, s)
	clear(dst[copied:])
}

// encodeIPFIXDataSet builds an IPFIX data set from a batch of records with the
// base (flow-dir absent) layout. Retained for callers/tests.
func encodeIPFIXDataSet(records []FlowRecord) []byte {
	return encodeIPFIXDataSetDir(records, false)
}

// encodeIPFIXDataSetDir builds an IPFIX data set, encoding flowDirection
// (IE 61) when includeDir is set (#3270).
func encodeIPFIXDataSetDir(records []FlowRecord, includeDir bool) []byte {
	if len(records) == 0 {
		return nil
	}
	isV6 := records[0].IsIPv6
	var tmplID uint16
	if isV6 {
		tmplID = ipfixTemplateIDv6
	} else {
		tmplID = ipfixTemplateIDv4
	}
	recSize := ipfixRecordSize(isV6, includeDir)

	totalLen := ipfixDataSetLen(len(records), recSize)
	b := make([]byte, totalLen)
	encodeIPFIXDataSetInto(b, records, tmplID, recSize, includeDir)
	return b
}

func ipfixDataSetLen(recordCount, recSize int) int {
	return 4 + recordCount*recSize
}

func encodeIPFIXDataSetInto(b []byte, records []FlowRecord, tmplID uint16, recSize int, includeDir bool) {
	if len(records) == 0 {
		return
	}
	totalLen := ipfixDataSetLen(len(records), recSize)
	binary.BigEndian.PutUint16(b[0:2], tmplID)
	binary.BigEndian.PutUint16(b[2:4], uint16(totalLen))
	off := 4
	isV6 := records[0].IsIPv6
	for _, r := range records {
		if isV6 {
			off = encodeIPFIXRecordV6(b, off, r, includeDir)
		} else {
			off = encodeIPFIXRecordV4(b, off, r, includeDir)
		}
	}
	clear(b[off:totalLen])
}

func encodeIPFIXRecordV4(b []byte, off int, r FlowRecord, includeDir bool) int {
	src4 := r.SrcIP.To4()
	dst4 := r.DstIP.To4()
	if src4 == nil {
		src4 = net.IPv4zero.To4()
	}
	if dst4 == nil {
		dst4 = net.IPv4zero.To4()
	}
	copy(b[off:off+4], src4)
	off += 4
	copy(b[off:off+4], dst4)
	off += 4
	binary.BigEndian.PutUint16(b[off:off+2], r.SrcPort)
	off += 2
	binary.BigEndian.PutUint16(b[off:off+2], r.DstPort)
	off += 2
	b[off] = r.Protocol
	off++
	// #2613: ipClassOfService/tcpControlBits/flowDirection/ingress+egress
	// interface are no longer in the template (no wire data) — go straight to
	// the counters/timestamps the close frame actually carries.
	binary.BigEndian.PutUint64(b[off:off+8], r.Packets)
	off += 8
	binary.BigEndian.PutUint64(b[off:off+8], r.Bytes)
	off += 8
	binary.BigEndian.PutUint64(b[off:off+8], uint64(r.StartTime.UnixMilli()))
	off += 8
	binary.BigEndian.PutUint64(b[off:off+8], uint64(r.EndTime.UnixMilli()))
	off += 8
	// #2866: src/dst route prefix lengths (IE 9 / IE 13).
	b[off] = r.SrcMask
	off++
	b[off] = r.DstMask
	off++
	// #2749: ingressInterface (IE 10) — the SNMP ifIndex of the session's
	// ingress binding (real value via #2615). Written before the post-NAT
	// tuple to match the template field order.
	binary.BigEndian.PutUint32(b[off:off+4], r.InIf)
	off += 4
	// #2749: ipClassOfService (IE 5, 1B) / tcpControlBits (IE 6, 2B) /
	// egressInterface (IE 14, 4B) — real class-of-service + egress attribution.
	b[off] = r.TOS
	off++
	binary.BigEndian.PutUint16(b[off:off+2], uint16(r.TCPFlags))
	off += 2
	binary.BigEndian.PutUint32(b[off:off+4], r.OutIf)
	off += 4
	// #3746: RFC 5103 biflow reverse counters (PEN 29305) — 8-byte unsigned64
	// DATA values (the enterprise bit + PEN live only in the Template Set).
	// reversePacketDeltaCount (IE 2) then reverseOctetDeltaCount (IE 1), matching
	// the template order. Written before the flow-dir byte so the base and
	// flow-dir templates both agree with the encoder.
	binary.BigEndian.PutUint64(b[off:off+8], r.RevPackets)
	off += 8
	binary.BigEndian.PutUint64(b[off:off+8], r.RevBytes)
	off += 8
	// #19588: RFC 5102 / RFC 6759 metadata enrichment block.
	nh4 := r.NextHopIP.To4()
	if nh4 == nil {
		nh4 = net.IPv4zero.To4()
	}
	copy(b[off:off+4], nh4)
	off += 4
	binary.BigEndian.PutUint32(b[off:off+4], r.SrcAS)
	off += 4
	binary.BigEndian.PutUint32(b[off:off+4], r.DstAS)
	off += 4
	binary.BigEndian.PutUint32(b[off:off+4], r.IngressVRFID)
	off += 4
	b[off] = r.FlowEndReason
	off++
	b[off] = r.FirewallEvent
	off++
	binary.BigEndian.PutUint32(b[off:off+4], r.ApplicationID)
	off += 4
	writeFixedIPFIXString(b[off:off+ipfixApplicationNameLen], r.ApplicationName)
	off += ipfixApplicationNameLen
	// #3270: flowDirection (IE 61, unsigned8) — 0 ingress / 1 egress, derived
	// from the per-zone sampling-direction. Written only when the template
	// advertises it (includeDir), before the post-NAT trailer.
	if includeDir {
		b[off] = r.Direction
		off++
	}
	// #2526: post-NAT (translated) tuple — 225/226/227/228.
	natSrc4 := r.NATSrcIP.To4()
	natDst4 := r.NATDstIP.To4()
	if natSrc4 == nil {
		natSrc4 = net.IPv4zero.To4()
	}
	if natDst4 == nil {
		natDst4 = net.IPv4zero.To4()
	}
	copy(b[off:off+4], natSrc4)
	off += 4
	copy(b[off:off+4], natDst4)
	off += 4
	binary.BigEndian.PutUint16(b[off:off+2], r.NATSrcPort)
	off += 2
	binary.BigEndian.PutUint16(b[off:off+2], r.NATDstPort)
	off += 2
	return off
}

func encodeIPFIXRecordV6(b []byte, off int, r FlowRecord, includeDir bool) int {
	src16 := r.SrcIP.To16()
	dst16 := r.DstIP.To16()
	if src16 == nil {
		src16 = net.IPv6zero
	}
	if dst16 == nil {
		dst16 = net.IPv6zero
	}
	copy(b[off:off+16], src16)
	off += 16
	copy(b[off:off+16], dst16)
	off += 16
	binary.BigEndian.PutUint16(b[off:off+2], r.SrcPort)
	off += 2
	binary.BigEndian.PutUint16(b[off:off+2], r.DstPort)
	off += 2
	b[off] = r.Protocol
	off++
	// #2613: dropped class-of-service/TCP flags/direction/interface fields.
	binary.BigEndian.PutUint64(b[off:off+8], r.Packets)
	off += 8
	binary.BigEndian.PutUint64(b[off:off+8], r.Bytes)
	off += 8
	binary.BigEndian.PutUint64(b[off:off+8], uint64(r.StartTime.UnixMilli()))
	off += 8
	binary.BigEndian.PutUint64(b[off:off+8], uint64(r.EndTime.UnixMilli()))
	off += 8
	// #2866: src/dst route prefix lengths (IPv6 variants IE 29 / IE 30).
	b[off] = r.SrcMask
	off++
	b[off] = r.DstMask
	off++
	// #2749: ingressInterface (IE 10) — see encodeIPFIXRecordV4.
	binary.BigEndian.PutUint32(b[off:off+4], r.InIf)
	off += 4
	// #2749: ipClassOfService (IE 5) / tcpControlBits (IE 6) / egressInterface
	// (IE 14) — see encodeIPFIXRecordV4.
	b[off] = r.TOS
	off++
	binary.BigEndian.PutUint16(b[off:off+2], uint16(r.TCPFlags))
	off += 2
	binary.BigEndian.PutUint32(b[off:off+4], r.OutIf)
	off += 4
	// #3746: RFC 5103 biflow reverse counters (PEN 29305) — see
	// encodeIPFIXRecordV4.
	binary.BigEndian.PutUint64(b[off:off+8], r.RevPackets)
	off += 8
	binary.BigEndian.PutUint64(b[off:off+8], r.RevBytes)
	off += 8
	// #19588: RFC 5102 / RFC 6759 metadata enrichment block (IPv6 next-hop 16B).
	nh16 := r.NextHopIP.To16()
	if nh16 == nil {
		nh16 = net.IPv6zero
	}
	copy(b[off:off+16], nh16)
	off += 16
	binary.BigEndian.PutUint32(b[off:off+4], r.SrcAS)
	off += 4
	binary.BigEndian.PutUint32(b[off:off+4], r.DstAS)
	off += 4
	binary.BigEndian.PutUint32(b[off:off+4], r.IngressVRFID)
	off += 4
	b[off] = r.FlowEndReason
	off++
	b[off] = r.FirewallEvent
	off++
	binary.BigEndian.PutUint32(b[off:off+4], r.ApplicationID)
	off += 4
	writeFixedIPFIXString(b[off:off+ipfixApplicationNameLen], r.ApplicationName)
	off += ipfixApplicationNameLen
	// #3270: flowDirection (IE 61, unsigned8) — see encodeIPFIXRecordV4.
	if includeDir {
		b[off] = r.Direction
		off++
	}
	// #2526: post-NAT (translated) tuple — 281/282 (16B) + 227/228 (2B).
	natSrc16 := r.NATSrcIP.To16()
	natDst16 := r.NATDstIP.To16()
	if natSrc16 == nil {
		natSrc16 = net.IPv6zero
	}
	if natDst16 == nil {
		natDst16 = net.IPv6zero
	}
	copy(b[off:off+16], natSrc16)
	off += 16
	copy(b[off:off+16], natDst16)
	off += 16
	binary.BigEndian.PutUint16(b[off:off+2], r.NATSrcPort)
	off += 2
	binary.BigEndian.PutUint16(b[off:off+2], r.NATDstPort)
	off += 2
	return off
}

// IPFIXExporter sends IPFIX (NetFlow v10) messages to configured collectors.
//
// #16126: the shared enrichment/lifecycle state lives in the embedded
// exporterCore (exporter_core.go); the fields below are the IPFIX-only
// stateful-encoder state that must NOT be unified with NetFlow v9 --
// the cumulative data-record sequence counter and the prebuilt template
// / sampler-options bytes.
type IPFIXExporter struct {
	exporterCore
	cfg         *ExportConfig
	sourceID    uint32
	templateSet []byte
	// includeDir mirrors cfg.IncludeFlowDir, resolved once at construction so
	// the template set and every data record agree on whether flowDirection
	// (IE 61) is present (#3270).
	includeDir bool
	// #3748: sampler Options Template (Set ID 3) + Options Data Record (Set ID
	// 258) advertising the group's 1-in-N sampling rate. Precomputed at
	// construction (rate is fixed per group) and re-sent on the template-refresh
	// cadence. emitSampler gates emission on SamplingRate > 1 -- an unsampled
	// group (rate 0/1, export-all) advertises nothing, matching the
	// SampledForOpen sampling gate.
	emitSampler        bool
	optionsTemplateSet []byte
	optionsDataSet     []byte
	samplerRefreshCh   chan struct{}
	// #19588: periodic Interface-Name Options Template (Set ID 3, Template ID
	// 259) + Options Data Records mapping ingressInterface (IE 10) ->
	// interfaceName (IE 82). Precomputed template bytes; data records are built
	// from ifNameProvider on each template refresh and interface change.
	ifNameOptionsTemplateSet []byte
	ifNameProvider           func() []InterfaceNameMapping

	// sendMu serializes packet sequence assignment + wire transmission across
	// Run(), TestExport(), and SendIfNameOptions() so concurrent callers cannot
	// emit out-of-order IPFIX sequence numbers (#19588).
	sendMu sync.Mutex
	mu     sync.Mutex
	seq    uint32 // cumulative data record count (RFC 7011); template msgs do not advance it
}

// NewIPFIXExporter creates a new IPFIX exporter. cfg is held by pointer
// (never copied) for the same reason as NewExporter: ExportConfig
// embeds the live 1-in-N sampleCounter (atomic.Uint64) and copying it
// would fork the counter, re-seeding the sampling cadence (#2224).
func NewIPFIXExporter(cfg *ExportConfig) (*IPFIXExporter, error) {
	// #3740/#12148: stable per-group Observation Domain ID (RFC 7011 §3.1)
	// derived from protocol/instance/template/family, so groups sharing a
	// collector have separate domains. HA-symmetric because every input is
	// config-synced. Also the scope value of the #3748 sampler record.
	sourceID := stableExporterID("ipfix", cfg.InstanceName, cfg.TemplateName, cfg.GroupIsV6)
	e := &IPFIXExporter{
		cfg:                      cfg,
		sourceID:                 sourceID,
		includeDir:               cfg.IncludeFlowDir,
		templateSet:              encodeIPFIXTemplateSetDir(cfg.IncludeFlowDir),
		ifNameOptionsTemplateSet: encodeIPFIXIfNameOptionsTemplateSet(),
		ifNameProvider:           cfg.IfNameProvider,
		samplerRefreshCh:         make(chan struct{}, 1),
	}
	e.MaskResolver = NewRouteMaskResolver(0)
	e.MetadataEnricher = cfg.MetadataEnricher
	e.exporterCore.cfg = cfg
	e.tracker = NewFlowTracker(cfg.FlowActiveTimeout, cfg.FlowInactiveTimeout)

	// #3748: advertise the 1-in-N sampling rate via an Options Template +
	// Options Data Record only when the group is actually sampled (rate > 1),
	// matching the SampledForOpen gate. Precompute both (the rate and ODID are
	// fixed per group) so the refresh path just re-sends the bytes.
	if cfg.SamplingRate > 1 {
		e.emitSampler = true
		e.optionsTemplateSet = encodeIPFIXOptionsTemplateSet()
		e.optionsDataSet = encodeIPFIXOptionsSamplerDataSet(sourceID, cfg.SamplingRate)
	}

	conns, err := dialCollectors(cfg.Collectors)
	if err != nil {
		return nil, err
	}
	e.conns = conns

	return e, nil
}

// Run starts the IPFIX exporter. Blocks until ctx is cancelled.
func (e *IPFIXExporter) Run(ctx context.Context) {
	e.sendTemplates()

	// #4423 M10: clamp a non-positive refresh rate so NewTicker never panics.
	templateTicker := time.NewTicker(templateRefreshInterval(e.cfg.TemplateRefreshRate))
	defer templateTicker.Stop()

	batchTicker := time.NewTicker(100 * time.Millisecond)
	defer batchTicker.Stop()

	for {
		select {
		case <-ctx.Done():
			e.flushBatches()
			return
		case <-templateTicker.C:
			e.sendTemplates()
		case <-e.samplerRefreshCh:
			e.sendMu.Lock()
			e.sendSamplerOptionsLocked()
			e.sendMu.Unlock()
		case <-batchTicker.C:
			e.CollectDueExports(time.Now())
			e.flushBatches()
		}
	}
}

// ExportSessionClose queues a flow record for IPFIX export. The
// enrichment is the shared exporterCore pipeline (#16126);
// includeReverse=true because IPFIX exports the RFC 5103 biflow reverse
// counters (PEN 29305) that NetFlow v9 leaves zero (#3746).
func (e *IPFIXExporter) ExportSessionClose(rec logging.EventRecord, evt SessionCloseData) {
	e.exportSessionClose(rec, evt, true)
}

// ExportSessionCloseRemainder queues the close's unexported remainder
// (lifetime minus prior interim/inactive baselines, biflow included;
// #16303 fold 2, #19377).
func (e *IPFIXExporter) ExportSessionCloseRemainder(rec logging.EventRecord, evt SessionCloseData, base CloseBaseline) {
	e.exportSessionCloseRemainder(rec, evt, true, base)
}

// CloseFlowOrSample is the #16742 close path: recorded open state
// exports without a second slot; absent state makes one close-time
// decision via decide.
func (e *IPFIXExporter) CloseFlowOrSample(key FlowKey, decide func() bool) (bool, CloseBaseline) {
	return e.exporterCore.CloseFlowOrSample(key, decide)
}

// TransferFlowStateTo carries open state to the replacement exporter
// for the same group key (#16742).
func (e *IPFIXExporter) TransferFlowStateTo(dst *IPFIXExporter, key FlowKey) {
	if dst == nil {
		return
	}
	e.exporterCore.TransferFlowStateTo(&dst.exporterCore, key)
}

// AbsorbSampledInto transfers all open state to dst (#16742).
func (e *IPFIXExporter) AbsorbSampledInto(dst *IPFIXExporter) {
	if dst == nil {
		return
	}
	e.exporterCore.AbsorbSampledInto(&dst.exporterCore)
}

func (e *IPFIXExporter) sendTemplates() {
	_ = e.sendTemplatesOutcomes()
}

func (e *IPFIXExporter) sendTemplatesOutcomes() []collectorWriteOutcome {
	e.sendMu.Lock()
	defer e.sendMu.Unlock()
	if e.conns == nil {
		return nil
	}

	// RFC 7011 §3.1 / §10.3.2: the IPFIX Sequence Number is the cumulative
	// count of Data Records sent in all prior Messages for this Observation
	// Domain (the value of the NEXT Data Record's sequence). A Message that
	// carries only (Options) Template Sets contains no Data Records, so it
	// MUST NOT advance the counter — but it MUST carry the current cumulative
	// value, not 0. Emitting 0 on every periodic template refresh rewinds the
	// header sequence, which loss/sequence-tracking collectors (pmacct,
	// Elastiflow) read as packet loss or an exporter restart (#2609). Read
	// e.seq under e.mu WITHOUT incrementing it (no data records are sent).
	e.mu.Lock()
	seq := e.seq
	e.mu.Unlock()

	now := time.Now()
	hdr := ipfixHeader{
		Version:        10,
		Length:         uint16(16 + len(e.templateSet)),
		ExportTime:     uint32(now.Unix()),
		SequenceNumber: seq,
		ObservationID:  e.sourceID,
	}

	pkt := make([]byte, 16+len(e.templateSet))
	encodeIPFIXHeaderInto(pkt[:16], hdr)
	copy(pkt[16:], e.templateSet)
	outcomes := e.conns.writeAllDetailed(pkt, "ipfix template send failed")

	// #3748: on the same refresh cadence, advertise the 1-in-N sampling
	// configuration (Options Template + Options Data Record) for sampled groups.
	e.mu.Lock()
	emitSampler := e.emitSampler
	e.mu.Unlock()
	if emitSampler {
		e.sendSamplerOptionsLocked()
	}

	// #19588: on the same refresh cadence, emit the Interface-Name Options
	// Template + Data Records mapping (ingressInterface IE 10, interfaceName IE 82).
	// Always invoked via sendIfNameOptionsLocked (which reads e.ifNameProvider
	// under e.mu) to avoid an unlocked field read racing SetIfNameProvider.
	e.sendIfNameOptionsLocked()
	return outcomes
}

// SetIfNameProvider installs or replaces the interface-name lookup callback
// used to emit periodic IPFIX Interface-Name Options Data Records (#19588).
func (e *IPFIXExporter) SetIfNameProvider(fn func() []InterfaceNameMapping) {
	e.mu.Lock()
	e.ifNameProvider = fn
	if len(e.ifNameOptionsTemplateSet) == 0 {
		e.ifNameOptionsTemplateSet = encodeIPFIXIfNameOptionsTemplateSet()
	}
	e.mu.Unlock()
}

// SendIfNameOptions immediately emits the Interface-Name Options Template +
// Data Records (e.g. on interface change or diagnostic trigger).
func (e *IPFIXExporter) SendIfNameOptions() {
	e.sendMu.Lock()
	defer e.sendMu.Unlock()
	e.sendIfNameOptionsLocked()
}

func (e *IPFIXExporter) sendIfNameOptionsLocked() {
	if e.conns == nil {
		return
	}
	e.mu.Lock()
	provider := e.ifNameProvider
	tmplSet := e.ifNameOptionsTemplateSet
	e.mu.Unlock()
	if provider == nil {
		return
	}
	mappings := provider()
	if len(mappings) == 0 {
		return
	}
	if len(tmplSet) == 0 {
		tmplSet = encodeIPFIXIfNameOptionsTemplateSet()
	}
	// Stable wire order by IfIndex.
	sorted := make([]InterfaceNameMapping, len(mappings))
	copy(sorted, mappings)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].IfIndex < sorted[j].IfIndex })

	// Reserve 16B IPFIX header + options template set + 4B data set header.
	maxPerMsg := (maxPayload - 16 - len(tmplSet) - 4) / ipfixOptionsIfNameRecordSize
	if maxPerMsg < 1 {
		maxPerMsg = 1
	}

	for i := 0; i < len(sorted); i += maxPerMsg {
		end := i + maxPerMsg
		if end > len(sorted) {
			end = len(sorted)
		}
		chunk := sorted[i:end]
		dataSet := encodeIPFIXIfNameOptionsDataSet(chunk)

		body := make([]byte, 0, len(tmplSet)+len(dataSet))
		body = append(body, tmplSet...)
		body = append(body, dataSet...)

		e.mu.Lock()
		seq := e.seq
		e.seq += uint32(len(chunk)) // each Options Data Record advances seq (RFC 7011 §3.1)
		e.mu.Unlock()

		now := time.Now()
		hdr := ipfixHeader{
			Version:        10,
			Length:         uint16(16 + len(body)),
			ExportTime:     uint32(now.Unix()),
			SequenceNumber: seq,
			ObservationID:  e.sourceID,
		}
		pkt := make([]byte, 16+len(body))
		encodeIPFIXHeaderInto(pkt[:16], hdr)
		copy(pkt[16:], body)
		e.conns.writeAll(pkt, "ipfix interface-name options send failed")
	}
}

// TestExport sends fresh IPFIX templates (including Options Templates) and a
// synthetic RFC 5737/3849 test flow data record synchronously to all configured
// collectors, returning the send status (#19588).
func (e *IPFIXExporter) TestExport() TestExportResult {
	res := TestExportResult{
		Protocol: "ipfix",
		Family:   "inet",
	}
	if e.cfg != nil {
		res.Instance = e.cfg.InstanceName
		res.Template = e.cfg.TemplateName
		if e.cfg.GroupIsV6 {
			res.Family = "inet6"
		}
	}
	if e.conns != nil {
		res.Collectors = len(e.conns.conns)
	}
	if res.Collectors == 0 {
		res.Status = "failed"
		res.Error = "no collectors configured"
		return res
	}
	tmplOutcomes := e.sendTemplatesOutcomes()
	isV6 := e.cfg != nil && e.cfg.GroupIsV6
	rec := syntheticTestRecord(isV6, time.Now())
	dataOutcomes := e.sendRecordsOutcomes([]FlowRecord{rec})
	finalizeTestExportResult(&res, combineTestExportTargets(tmplOutcomes, dataOutcomes))
	return res
}

// SetSamplingRate atomically updates the advertised RFC 7014 sampler options
// (emitSampler, optionsTemplateSet, optionsDataSet) under e.mu without
// acquiring sendMu, keeping retained sibling groups coherent with the
// instance's shared sampling rate during partial rebuilds (#19707). When the
// effective rate changes to a sampled rate (> 1), it signals Run() to emit
// refreshed sampler options promptly without waiting for templateTicker.
func (e *IPFIXExporter) SetSamplingRate(rate int) {
	e.mu.Lock()
	var changed bool
	if rate > 1 {
		newData := encodeIPFIXOptionsSamplerDataSet(e.sourceID, rate)
		changed = !e.emitSampler || !bytes.Equal(e.optionsDataSet, newData)
		e.emitSampler = true
		if len(e.optionsTemplateSet) == 0 {
			e.optionsTemplateSet = encodeIPFIXOptionsTemplateSet()
		}
		e.optionsDataSet = newData
	} else {
		changed = e.emitSampler
		e.emitSampler = false
		e.optionsDataSet = nil
	}
	ch := e.samplerRefreshCh
	e.mu.Unlock()
	if changed && rate > 1 && ch != nil {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}

// sendSamplerOptionsLocked emits the sampler Options Template Set (Set ID 3,
// template ID 258) followed by its Options Data Record (Set ID 258) in one
// IPFIX Message, advertising the group's 1-in-N sampling rate as RFC 7014
// systematic count-based FLOW selection (#3748/#5312). Called under sendMu on
// the template-refresh cadence and on sampling-rate updates for sampled groups.
//
// FLOW-granularity representation (#5312): xpf samples 1-in-N at SESSION-RECORD
// granularity — SampledForOpen applies the modulo at SESSION_OPEN,
// selecting whole Flows, not 1-in-N packets in the datapath as Junos jflow
// does. The record therefore carries the RFC 7014 flow-selection IEs
// (flowSelectorAlgorithm=1 / samplingFlowInterval=1 / samplingFlowSpacing=N-1),
// NOT the PSAMP packet-selection IEs (selectorAlgorithm / samplingPacketInterval
// / samplingPacketSpace). A standards collector reads flow selection as "you
// received 1/N of all Flows" and scales the POPULATION (flow count, aggregate
// volume) by N, while each exported record's octetDeltaCount / packetDeltaCount
// stays the complete per-session volume and is NOT renormalized by N. The
// packet-selection IEs would have wrongly implied the opposite — per-record
// counter renormalization — which is the #5312 defect this replaces.
//
// The Options Data Record is a Data Record (it rides a Set with ID >= 256), so
// it advances the header Sequence Number by one, consistent with the #2609
// convention in sendRecords: capture the current cumulative count for THIS
// message's header, then increment for the record it carries. A collector that
// tracks sequence numbers counts this record too, so skipping the increment
// would look like the loss #2609 fixed.
func (e *IPFIXExporter) sendSamplerOptionsLocked() {
	e.mu.Lock()
	if !e.emitSampler || len(e.optionsTemplateSet) == 0 || len(e.optionsDataSet) == 0 {
		e.mu.Unlock()
		return
	}
	optTmpl := e.optionsTemplateSet
	optData := e.optionsDataSet
	seq := e.seq
	e.seq++ // the Options Data Record counts toward the sequence (RFC 7011 §3.1)
	e.mu.Unlock()

	body := make([]byte, 0, len(optTmpl)+len(optData))
	body = append(body, optTmpl...)
	body = append(body, optData...)

	now := time.Now()
	hdr := ipfixHeader{
		Version:        10,
		Length:         uint16(16 + len(body)),
		ExportTime:     uint32(now.Unix()),
		SequenceNumber: seq,
		ObservationID:  e.sourceID,
	}

	pkt := make([]byte, 16+len(body))
	encodeIPFIXHeaderInto(pkt[:16], hdr)
	copy(pkt[16:], body)
	e.conns.writeAll(pkt, "ipfix options template send failed")
}

func (e *IPFIXExporter) flushBatches() {
	v4, v6 := e.batch.drain()

	if len(v4) > 0 {
		e.sendRecords(v4)
	}
	if len(v6) > 0 {
		e.sendRecords(v6)
	}
}

func (e *IPFIXExporter) sendRecords(records []FlowRecord) {
	_ = e.sendRecordsStatus(records)
}

func (e *IPFIXExporter) sendRecordsStatus(records []FlowRecord) bool {
	outcomes := e.sendRecordsOutcomes(records)
	for _, o := range outcomes {
		if o.sent {
			return true
		}
	}
	return false
}

func (e *IPFIXExporter) sendRecordsOutcomes(records []FlowRecord) []collectorWriteOutcome {
	if len(records) == 0 || e.conns == nil {
		return nil
	}

	e.sendMu.Lock()
	defer e.sendMu.Unlock()

	isV6 := records[0].IsIPv6
	var tmplID uint16
	if isV6 {
		tmplID = ipfixTemplateIDv6
	} else {
		tmplID = ipfixTemplateIDv4
	}
	recSize := ipfixRecordSize(isV6, e.includeDir)

	// Reserve 16 bytes for IPFIX header + 4 bytes for set header
	maxRecords := (maxPayload - 16 - 4) / recSize
	if maxRecords < 1 {
		maxRecords = 1
	}

	var combined []collectorWriteOutcome
	for i := 0; i < len(records); i += maxRecords {
		end := i + maxRecords
		if end > len(records) {
			end = len(records)
		}
		batch := records[i:end]
		dataLen := ipfixDataSetLen(len(batch), recSize)

		e.mu.Lock()
		seq := e.seq
		e.seq += uint32(len(batch))
		e.mu.Unlock()

		now := time.Now()
		hdr := ipfixHeader{
			Version:        10,
			Length:         uint16(16 + dataLen),
			ExportTime:     uint32(now.Unix()),
			SequenceNumber: seq,
			ObservationID:  e.sourceID,
		}

		pkt := make([]byte, 16+dataLen)
		encodeIPFIXHeaderInto(pkt[:16], hdr)
		encodeIPFIXDataSetInto(pkt[16:], batch, tmplID, recSize, e.includeDir)
		outcomes := e.conns.writeAllDetailed(pkt, "ipfix data send failed")
		batchSent := false
		for _, o := range outcomes {
			if o.sent {
				batchSent = true
				break
			}
		}
		if batchSent {
			e.exportedFlows.Add(uint64(len(batch)))
			e.exportedPkts.Add(1)
		}
		if combined == nil {
			combined = outcomes
		} else {
			for idx := 0; idx < len(combined) && idx < len(outcomes); idx++ {
				if !outcomes[idx].sent {
					combined[idx].sent = false
					if combined[idx].err == "" {
						combined[idx].err = outcomes[idx].err
					}
				}
				if outcomes[idx].skipped {
					combined[idx].skipped = true
				}
			}
		}
	}
	return combined
}
