package flowexport

import (
	"net"
	"sort"
	"time"
)

// IPFIXApplicationEnginePANAL7 is the IANA RFC 6759 Classification Engine ID
// for PANA-L7 (13) used to encode 4-byte IPFIX applicationId (IE 95) values
// from xpf's 16-bit L7/L4 AppID selector (#19583).
const IPFIXApplicationEnginePANAL7 uint8 = 13

// EncodeIPFIXApplicationID encodes a non-zero xpf AppID into the 4-byte
// RFC 6759 applicationId (IE 95) format: byte 0 = Classification Engine ID 13
// (PANA-L7), bytes 1..3 = 24-bit Selector ID. Returns 0 when appID is 0.
func EncodeIPFIXApplicationID(appID uint16) uint32 {
	if appID == 0 {
		return 0
	}
	return (uint32(IPFIXApplicationEnginePANAL7) << 24) | uint32(appID)
}

// InterfaceNameMapping pairs an interface SNMP ifIndex (IE 10) with its
// human-readable name (IE 82) for IPFIX Options Data Records (#19588).
type InterfaceNameMapping struct {
	IfIndex uint32
	Name    string
}

// DefaultIfNameProvider enumerates live OS network interfaces as
// InterfaceNameMapping entries sorted by IfIndex.
func DefaultIfNameProvider() []InterfaceNameMapping {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	out := make([]InterfaceNameMapping, 0, len(ifaces))
	for _, ifc := range ifaces {
		if ifc.Index <= 0 || ifc.Name == "" {
			continue
		}
		out = append(out, InterfaceNameMapping{
			IfIndex: uint32(ifc.Index),
			Name:    ifc.Name,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].IfIndex < out[j].IfIndex })
	return out
}

// TestExportResult reports the outcome of an on-demand diagnostic flow export
// triggered via `request services flow-monitoring test-export` or
// `POST /api/v1/flows/export/test` (#19588).
type TestExportResult struct {
	Protocol   string `json:"protocol"`
	Instance   string `json:"instance,omitempty"`
	Template   string `json:"template,omitempty"`
	Family     string `json:"family"`
	Collectors int    `json:"collectors"`
	Sent       bool   `json:"sent"`
	Error      string `json:"error,omitempty"`
}

// syntheticTestRecord constructs a deterministic RFC 5737 / RFC 3849
// documentation-address test flow record so an operator can verify collector
// reachability and template decoding without mistaking it for real traffic.
func syntheticTestRecord(isV6 bool, now time.Time) FlowRecord {
	var src, dst, nh net.IP
	if isV6 {
		src = net.ParseIP("2001:db8::1")
		dst = net.ParseIP("2001:db8::2")
		nh = net.ParseIP("2001:db8::fe")
	} else {
		src = net.IPv4(192, 0, 2, 1).To4()
		dst = net.IPv4(198, 51, 100, 1).To4()
		nh = net.IPv4(192, 0, 2, 254).To4()
	}
	return FlowRecord{
		SrcIP:           src,
		DstIP:           dst,
		SrcPort:         12345,
		DstPort:         443,
		Protocol:        6, // TCP
		TOS:             0,
		TCPFlags:        0x12, // SYN+ACK
		InIf:            1,
		OutIf:           2,
		Packets:         1,
		Bytes:           64,
		RevPackets:      1,
		RevBytes:        64,
		StartTime:       now.Add(-time.Second),
		EndTime:         now,
		SrcMask:         24,
		DstMask:         24,
		IsIPv6:          isV6,
		NATSrcIP:        src,
		NATDstIP:        dst,
		NATSrcPort:      12345,
		NATDstPort:      443,
		NextHopIP:       nh,
		SrcAS:           64512,
		DstAS:           64513,
		IngressVRFID:    0,
		FlowEndReason:   FlowEndReasonForcedEnd,
		FirewallEvent:   FirewallEventFlowDeleted,
		ApplicationID:   0,
		ApplicationName: "xpf-test-export",
	}
}
