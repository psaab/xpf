package flowexport

import (
	"bytes"
	"encoding/binary"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/psaab/xpf/pkg/logging"
)

// decodedIPFIXField is an independently parsed RFC 7011 §3.2 field specifier.
type decodedIPFIXField struct {
	id         uint16
	length     uint16
	enterprise uint32
}

// decodedIPFIXTemplate is an independently parsed Template or Options Template Record.
type decodedIPFIXTemplate struct {
	id         uint16
	scopeCount uint16
	fields     []decodedIPFIXField
}

// decodeIPFIXMessage parses a raw RFC 7011 IPFIX message into its header and
// constituent sets (Set ID -> payload bytes after the 4-byte set header).
type decodedIPFIXSet struct {
	id      uint16
	payload []byte
}

func decodeIPFIXMessage(t *testing.T, pkt []byte) (ipfixHeader, []decodedIPFIXSet) {
	t.Helper()
	if len(pkt) < 16 {
		t.Fatalf("ipfix packet too short: %d bytes", len(pkt))
	}
	hdr := ipfixHeader{
		Version:        binary.BigEndian.Uint16(pkt[0:2]),
		Length:         binary.BigEndian.Uint16(pkt[2:4]),
		ExportTime:     binary.BigEndian.Uint32(pkt[4:8]),
		SequenceNumber: binary.BigEndian.Uint32(pkt[8:12]),
		ObservationID:  binary.BigEndian.Uint32(pkt[12:16]),
	}
	if hdr.Version != 10 {
		t.Fatalf("ipfix version = %d, want 10", hdr.Version)
	}
	if int(hdr.Length) != len(pkt) {
		t.Fatalf("ipfix header length = %d, actual packet len = %d", hdr.Length, len(pkt))
	}
	var sets []decodedIPFIXSet
	off := 16
	for off < len(pkt) {
		if off+4 > len(pkt) {
			t.Fatalf("truncated set header at offset %d", off)
		}
		setID := binary.BigEndian.Uint16(pkt[off : off+2])
		setLen := int(binary.BigEndian.Uint16(pkt[off+2 : off+4]))
		if setLen < 4 || off+setLen > len(pkt) {
			t.Fatalf("invalid set length %d at offset %d (pkt len %d)", setLen, off, len(pkt))
		}
		sets = append(sets, decodedIPFIXSet{
			id:      setID,
			payload: pkt[off+4 : off+setLen],
		})
		off += setLen
	}
	return hdr, sets
}

func decodeIPFIXTemplateRecords(t *testing.T, payload []byte, isOptions bool) map[uint16]decodedIPFIXTemplate {
	t.Helper()
	out := make(map[uint16]decodedIPFIXTemplate)
	off := 0
	for off < len(payload) {
		if isOptions {
			if off+6 > len(payload) {
				t.Fatalf("truncated options template header at %d", off)
			}
			tid := binary.BigEndian.Uint16(payload[off : off+2])
			fcount := int(binary.BigEndian.Uint16(payload[off+2 : off+4]))
			scount := binary.BigEndian.Uint16(payload[off+4 : off+6])
			off += 6
			fields := make([]decodedIPFIXField, 0, fcount)
			for i := 0; i < fcount; i++ {
				if off+4 > len(payload) {
					t.Fatalf("truncated options field %d at %d", i, off)
				}
				rawID := binary.BigEndian.Uint16(payload[off : off+2])
				flen := binary.BigEndian.Uint16(payload[off+2 : off+4])
				off += 4
				var pen uint32
				if rawID&0x8000 != 0 {
					if off+4 > len(payload) {
						t.Fatalf("truncated enterprise PEN at %d", off)
					}
					pen = binary.BigEndian.Uint32(payload[off : off+4])
					off += 4
				}
				fields = append(fields, decodedIPFIXField{id: rawID & 0x7fff, length: flen, enterprise: pen})
			}
			out[tid] = decodedIPFIXTemplate{id: tid, scopeCount: scount, fields: fields}
		} else {
			if off+4 > len(payload) {
				t.Fatalf("truncated template header at %d", off)
			}
			tid := binary.BigEndian.Uint16(payload[off : off+2])
			fcount := int(binary.BigEndian.Uint16(payload[off+2 : off+4]))
			off += 4
			fields := make([]decodedIPFIXField, 0, fcount)
			for i := 0; i < fcount; i++ {
				if off+4 > len(payload) {
					t.Fatalf("truncated field %d at %d", i, off)
				}
				rawID := binary.BigEndian.Uint16(payload[off : off+2])
				flen := binary.BigEndian.Uint16(payload[off+2 : off+4])
				off += 4
				var pen uint32
				if rawID&0x8000 != 0 {
					if off+4 > len(payload) {
						t.Fatalf("truncated enterprise PEN at %d", off)
					}
					pen = binary.BigEndian.Uint32(payload[off : off+4])
					off += 4
				}
				fields = append(fields, decodedIPFIXField{id: rawID & 0x7fff, length: flen, enterprise: pen})
			}
			out[tid] = decodedIPFIXTemplate{id: tid, fields: fields}
		}
	}
	return out
}

// decodeRecordByTemplate uses the wire-decoded template fields (not Go constants)
// to slice a single Data Record into elementID -> raw bytes.
func decodeRecordByTemplate(t *testing.T, tmpl decodedIPFIXTemplate, rec []byte) map[uint16][]byte {
	t.Helper()
	vals := make(map[uint16][]byte, len(tmpl.fields))
	off := 0
	for _, f := range tmpl.fields {
		if off+int(f.length) > len(rec) {
			t.Fatalf("record truncated at IE %d (need %d bytes at %d, len=%d)", f.id, f.length, off, len(rec))
		}
		if f.enterprise == 0 {
			vals[f.id] = rec[off : off+int(f.length)]
		}
		off += int(f.length)
	}
	if off != len(rec) {
		t.Fatalf("record length mismatch: template consumed %d bytes, record has %d", off, len(rec))
	}
	return vals
}

func TestIPFIXMetadataWireDecodeV4AndV6_19588(t *testing.T) {
	now := time.Unix(1_730_000_000, 0).UTC()

	for _, includeDir := range []bool{false, true} {
		ts := encodeIPFIXTemplateSetDir(includeDir)
		// Wrap template set in a minimal IPFIX message for independent RFC 7011 parse.
		tmplMsg := make([]byte, 16+len(ts))
		encodeIPFIXHeaderInto(tmplMsg[:16], ipfixHeader{Version: 10, Length: uint16(len(tmplMsg)), ExportTime: uint32(now.Unix()), ObservationID: 42})
		copy(tmplMsg[16:], ts)

		_, sets := decodeIPFIXMessage(t, tmplMsg)
		if len(sets) != 1 || sets[0].id != 2 {
			t.Fatalf("includeDir=%v: expected single Template Set (ID 2), got %+v", includeDir, sets)
		}
		tmpls := decodeIPFIXTemplateRecords(t, sets[0].payload, false)

		// IPv4 template + data record decode using wire-decoded template.
		v4Tmpl, ok := tmpls[256]
		if !ok {
			t.Fatalf("includeDir=%v: template 256 missing", includeDir)
		}
		recV4 := FlowRecord{
			SrcIP:           net.IPv4(10, 1, 2, 3),
			DstIP:           net.IPv4(198, 51, 100, 9),
			SrcPort:         54321,
			DstPort:         443,
			Protocol:        6,
			Packets:         100,
			Bytes:           150000,
			RevPackets:      80,
			RevBytes:        120000,
			StartTime:       now.Add(-5 * time.Second),
			EndTime:         now,
			SrcMask:         24,
			DstMask:         16,
			InIf:            7,
			OutIf:           9,
			TOS:             0x28,
			TCPFlags:        0x1B,
			Direction:       1,
			NATSrcIP:        net.IPv4(203, 0, 113, 5),
			NATDstIP:        net.IPv4(198, 51, 100, 9),
			NATSrcPort:      40001,
			NATDstPort:      443,
			NextHopIP:       net.IPv4(192, 0, 2, 254),
			SrcAS:           64512,
			DstAS:           13335,
			IngressVRFID:    1001,
			FlowEndReason:   FlowEndReasonEndOfFlow,
			FirewallEvent:   FirewallEventFlowDeleted,
			ApplicationID:   0x030001BB,
			ApplicationName: "https",
		}
		dsV4 := encodeIPFIXDataSetDir([]FlowRecord{recV4}, includeDir)
		dataMsgV4 := make([]byte, 16+len(dsV4))
		encodeIPFIXHeaderInto(dataMsgV4[:16], ipfixHeader{Version: 10, Length: uint16(len(dataMsgV4)), ExportTime: uint32(now.Unix()), ObservationID: 42})
		copy(dataMsgV4[16:], dsV4)
		_, dsetsV4 := decodeIPFIXMessage(t, dataMsgV4)
		if len(dsetsV4) != 1 || dsetsV4[0].id != 256 {
			t.Fatalf("includeDir=%v: v4 data set ID mismatch: %+v", includeDir, dsetsV4)
		}
		fieldsV4 := decodeRecordByTemplate(t, v4Tmpl, dsetsV4[0].payload)

		if got := net.IP(fieldsV4[15]); !got.Equal(net.IPv4(192, 0, 2, 254)) {
			t.Errorf("IE 15 ipNextHopIPv4Address = %v, want 192.0.2.254", got)
		}
		if got := binary.BigEndian.Uint32(fieldsV4[16]); got != 64512 {
			t.Errorf("IE 16 bgpSourceAsNumber = %d, want 64512", got)
		}
		if got := binary.BigEndian.Uint32(fieldsV4[17]); got != 13335 {
			t.Errorf("IE 17 bgpDestinationAsNumber = %d, want 13335", got)
		}
		if got := binary.BigEndian.Uint32(fieldsV4[234]); got != 1001 {
			t.Errorf("IE 234 ingressVRFID = %d, want 1001", got)
		}
		if got := fieldsV4[136][0]; got != FlowEndReasonEndOfFlow {
			t.Errorf("IE 136 flowEndReason = %d, want %d", got, FlowEndReasonEndOfFlow)
		}
		if got := fieldsV4[233][0]; got != FirewallEventFlowDeleted {
			t.Errorf("IE 233 firewallEvent = %d, want %d", got, FirewallEventFlowDeleted)
		}
		if got := binary.BigEndian.Uint32(fieldsV4[95]); got != 0x030001BB {
			t.Errorf("IE 95 applicationId = 0x%08x, want 0x030001BB", got)
		}
		if got := strings.TrimRight(string(fieldsV4[96]), "\x00"); got != "https" {
			t.Errorf("IE 96 applicationName = %q, want %q", got, "https")
		}
		if includeDir {
			if got := fieldsV4[61][0]; got != 1 {
				t.Errorf("IE 61 flowDirection = %d, want 1", got)
			}
		} else if _, present := fieldsV4[61]; present {
			t.Errorf("IE 61 flowDirection unexpectedly present when includeDir=false")
		}
		if got := net.IP(fieldsV4[225]); !got.Equal(net.IPv4(203, 0, 113, 5)) {
			t.Errorf("IE 225 postNatSourceIPv4Address = %v, want 203.0.113.5", got)
		}

		// IPv6 template + data record decode.
		v6Tmpl, ok := tmpls[257]
		if !ok {
			t.Fatalf("includeDir=%v: template 257 missing", includeDir)
		}
		nh6 := net.ParseIP("2001:db8:ffff::1")
		recV6 := FlowRecord{
			SrcIP:           net.ParseIP("2001:db8::10"),
			DstIP:           net.ParseIP("2001:db8::20"),
			SrcPort:         12345,
			DstPort:         53,
			Protocol:        17,
			Packets:         5,
			Bytes:           512,
			StartTime:       now.Add(-time.Second),
			EndTime:         now,
			IsIPv6:          true,
			NATSrcIP:        net.ParseIP("2001:db8::10"),
			NATDstIP:        net.ParseIP("2001:db8::20"),
			NATSrcPort:      12345,
			NATDstPort:      53,
			NextHopIP:       nh6,
			SrcAS:           65001,
			DstAS:           65002,
			IngressVRFID:    42,
			FlowEndReason:   FlowEndReasonIdle,
			FirewallEvent:   FirewallEventFlowDenied,
			ApplicationID:   0x01000035,
			ApplicationName: "dns-over-udp-name-that-is-longer-than-32-bytes",
			Direction:       1,
		}
		dsV6 := encodeIPFIXDataSetDir([]FlowRecord{recV6}, includeDir)
		dataMsgV6 := make([]byte, 16+len(dsV6))
		encodeIPFIXHeaderInto(dataMsgV6[:16], ipfixHeader{Version: 10, Length: uint16(len(dataMsgV6)), ExportTime: uint32(now.Unix()), ObservationID: 42})
		copy(dataMsgV6[16:], dsV6)
		_, dsetsV6 := decodeIPFIXMessage(t, dataMsgV6)
		fieldsV6 := decodeRecordByTemplate(t, v6Tmpl, dsetsV6[0].payload)

		if got := net.IP(fieldsV6[62]); !got.Equal(nh6) {
			t.Errorf("IE 62 ipNextHopIPv6Address = %v, want %v", got, nh6)
		}
		if got := binary.BigEndian.Uint32(fieldsV6[16]); got != 65001 {
			t.Errorf("v6 IE 16 bgpSourceAsNumber = %d, want 65001", got)
		}
		if got := binary.BigEndian.Uint32(fieldsV6[17]); got != 65002 {
			t.Errorf("v6 IE 17 bgpDestinationAsNumber = %d, want 65002", got)
		}
		if got := binary.BigEndian.Uint32(fieldsV6[234]); got != 42 {
			t.Errorf("v6 IE 234 ingressVRFID = %d, want 42", got)
		}
		if got := fieldsV6[136][0]; got != FlowEndReasonIdle {
			t.Errorf("v6 IE 136 flowEndReason = %d, want %d", got, FlowEndReasonIdle)
		}
		if got := fieldsV6[233][0]; got != FirewallEventFlowDenied {
			t.Errorf("v6 IE 233 firewallEvent = %d, want %d", got, FirewallEventFlowDenied)
		}
		if got := binary.BigEndian.Uint32(fieldsV6[95]); got != 0x01000035 {
			t.Errorf("v6 IE 95 applicationId = 0x%08x, want 0x01000035", got)
		}
		if got := string(fieldsV6[96]); got != "dns-over-udp-name-that-is-longer" {
			t.Errorf("v6 IE 96 truncated applicationName = %q", got)
		}
	}
}

func TestIPFIXIfNameOptionsTemplateAndDataWireDecode_19588(t *testing.T) {
	conn := &goldenStubConn{}
	e := &IPFIXExporter{
		cfg:                      &ExportConfig{},
		sourceID:                 0x11223344,
		templateSet:              encodeIPFIXTemplateSetDir(false),
		ifNameOptionsTemplateSet: encodeIPFIXIfNameOptionsTemplateSet(),
		ifNameProvider: func() []InterfaceNameMapping {
			// Deliberately unsorted to verify deterministic wire sort by IfIndex.
			return []InterfaceNameMapping{
				{IfIndex: 12, Name: "ge-0/0/1.100"},
				{IfIndex: 3, Name: "ge-0/0/0.0"},
			}
		},
	}
	e.conns = goldenConns(conn)

	e.sendTemplates()
	pkts := conn.packets()
	if len(pkts) != 2 {
		t.Fatalf("got %d packets (template + ifname options), want 2", len(pkts))
	}

	// Message 1: Data Template Set (seq 0, no advance).
	hdr1, sets1 := decodeIPFIXMessage(t, pkts[0])
	if hdr1.SequenceNumber != 0 || len(sets1) != 1 || sets1[0].id != 2 {
		t.Fatalf("msg 1 unexpected: hdr=%+v sets=%d", hdr1, len(sets1))
	}

	// Message 2: Interface-Name Options Template (Set ID 3) + Data Set (Set ID 259).
	hdr2, sets2 := decodeIPFIXMessage(t, pkts[1])
	if hdr2.SequenceNumber != 0 {
		t.Errorf("msg 2 seq = %d, want 0 (2 options data records advance seq to 2 after)", hdr2.SequenceNumber)
	}
	if len(sets2) != 2 {
		t.Fatalf("msg 2 expected 2 sets (options template + options data), got %d", len(sets2))
	}
	if sets2[0].id != 3 {
		t.Fatalf("msg 2 set 0 ID = %d, want 3 (Options Template Set)", sets2[0].id)
	}
	optTmpls := decodeIPFIXTemplateRecords(t, sets2[0].payload, true)
	ifTmpl, ok := optTmpls[259]
	if !ok {
		t.Fatalf("options template 259 missing")
	}
	if ifTmpl.scopeCount != 1 {
		t.Errorf("scope field count = %d, want 1", ifTmpl.scopeCount)
	}
	if len(ifTmpl.fields) != 2 ||
		ifTmpl.fields[0].id != 10 || ifTmpl.fields[0].length != 4 ||
		ifTmpl.fields[1].id != 82 || ifTmpl.fields[1].length != 32 {
		t.Fatalf("unexpected options template fields: %+v", ifTmpl.fields)
	}

	if sets2[1].id != 259 {
		t.Fatalf("msg 2 set 1 ID = %d, want 259", sets2[1].id)
	}
	if len(sets2[1].payload) != 2*36 {
		t.Fatalf("options data payload len = %d, want %d", len(sets2[1].payload), 2*36)
	}
	r0 := decodeRecordByTemplate(t, ifTmpl, sets2[1].payload[0:36])
	r1 := decodeRecordByTemplate(t, ifTmpl, sets2[1].payload[36:72])
	if binary.BigEndian.Uint32(r0[10]) != 3 || string(bytes.TrimRight(r0[82], "\x00")) != "ge-0/0/0.0" {
		t.Errorf("record 0 mismatch: ifIndex=%d name=%q", binary.BigEndian.Uint32(r0[10]), string(bytes.TrimRight(r0[82], "\x00")))
	}
	if binary.BigEndian.Uint32(r1[10]) != 12 || string(bytes.TrimRight(r1[82], "\x00")) != "ge-0/0/1.100" {
		t.Errorf("record 1 mismatch: ifIndex=%d name=%q", binary.BigEndian.Uint32(r1[10]), string(bytes.TrimRight(r1[82], "\x00")))
	}

	// Next template refresh carries seq=2 (the 2 options data records advanced seq).
	e.sendTemplates()
	pkts = conn.packets()
	hdr3, _ := decodeIPFIXMessage(t, pkts[2])
	if hdr3.SequenceNumber != 2 {
		t.Errorf("subsequent template msg seq = %d, want 2", hdr3.SequenceNumber)
	}
}

func TestIPFIXTestExportUDP_19588(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	defer pc.Close()

	cfg := &ExportConfig{
		InstanceName: "inst1",
		TemplateName: "tmpl1",
		Collectors:   []CollectorConfig{{Address: pc.LocalAddr().String()}},
		IfNameProvider: func() []InterfaceNameMapping {
			return []InterfaceNameMapping{{IfIndex: 1, Name: "ge-0/0/0"}}
		},
	}
	exp, err := NewIPFIXExporter(cfg)
	if err != nil {
		t.Fatalf("NewIPFIXExporter: %v", err)
	}
	defer exp.Close()

	res := exp.TestExport()
	if !res.Sent || res.Error != "" || res.Protocol != "ipfix" || res.Collectors != 1 {
		t.Fatalf("TestExport result = %+v, want Sent=true", res)
	}

	// Read 3 UDP datagrams: Template Set, IfName Options, Synthetic Data Record.
	_ = pc.SetReadDeadline(time.Now().Add(2 * time.Second))
	var gotTemplate, gotIfName, gotData bool
	buf := make([]byte, 2048)
	for i := 0; i < 3; i++ {
		n, _, err := pc.ReadFrom(buf)
		if err != nil {
			t.Fatalf("read datagram %d: %v", i, err)
		}
		_, sets := decodeIPFIXMessage(t, append([]byte(nil), buf[:n]...))
		for _, s := range sets {
			switch s.id {
			case 2:
				gotTemplate = true
			case 259:
				gotIfName = true
			case 256:
				gotData = true
			}
		}
	}
	if !gotTemplate || !gotIfName || !gotData {
		t.Fatalf("TestExport missing sets: template=%v ifname=%v data=%v", gotTemplate, gotIfName, gotData)
	}
}

func TestBuildFlowRecordMetadataAndEnricher_19588(t *testing.T) {
	e := &IPFIXExporter{}
	e.MetadataEnricher = func(r *FlowRecord) {
		r.NextHopIP = net.IPv4(10, 255, 255, 1)
		r.SrcAS = 64500
		r.DstAS = 64501
		r.IngressVRFID = 77
		r.ApplicationID = 42
	}
	rec := logging.EventRecord{
		Time:        time.Unix(1_730_000_000, 0),
		Type:        "SESSION_CLOSE",
		Reason:      "idle timeout",
		AppName:     "junos-https",
		ProtocolNum: 6,
		SessionPkts: 10,
	}
	evt := SessionCloseData{
		SrcIP:   net.IPv4(10, 0, 0, 1),
		DstIP:   net.IPv4(198, 51, 100, 2),
		SrcPort: 50000,
		DstPort: 443,
	}
	fr, _ := e.buildFlowRecord(rec, evt, true)
	if fr.FlowEndReason != FlowEndReasonIdle {
		t.Errorf("FlowEndReason = %d, want %d", fr.FlowEndReason, FlowEndReasonIdle)
	}
	if fr.FirewallEvent != FirewallEventFlowDeleted {
		t.Errorf("FirewallEvent = %d, want %d", fr.FirewallEvent, FirewallEventFlowDeleted)
	}
	if fr.ApplicationName != "junos-https" {
		t.Errorf("ApplicationName = %q, want junos-https", fr.ApplicationName)
	}
	if !fr.NextHopIP.Equal(net.IPv4(10, 255, 255, 1)) || fr.SrcAS != 64500 || fr.DstAS != 64501 || fr.IngressVRFID != 77 || fr.ApplicationID != 42 {
		t.Errorf("MetadataEnricher fields not populated: %+v", fr)
	}
	// "active timeout" must map to FlowEndReasonActive, not FlowEndReasonIdle.
	if got := deriveFlowEndReason("SESSION_CLOSE", "active timeout"); got != FlowEndReasonActive {
		t.Errorf("deriveFlowEndReason(active timeout) = %d, want %d", got, FlowEndReasonActive)
	}
}

func TestWriteFixedIPFIXStringUTF8Safe_19588(t *testing.T) {
	// 30 ASCII bytes + 3-byte UTF-8 rune '€' (0xE2 0x82 0xAC) = 33 bytes ->
	// must truncate cleanly to 30 bytes without splitting '€'.
	s := strings.Repeat("a", 30) + "€"
	buf := make([]byte, 32)
	writeFixedIPFIXString(buf, s)
	trimmed := bytes.TrimRight(buf, "\x00")
	if !utf8.Valid(trimmed) {
		t.Fatalf("truncated string is invalid UTF-8: %x", trimmed)
	}
	if string(trimmed) != strings.Repeat("a", 30) {
		t.Fatalf("got %q, want 30 'a's", string(trimmed))
	}
}

func TestIPFIXConcurrentSendAndCloseSafety_19588(t *testing.T) {
	conn := &goldenStubConn{}
	e := &IPFIXExporter{
		cfg:                      &ExportConfig{},
		sourceID:                 0xABCDEF01,
		templateSet:              encodeIPFIXTemplateSetDir(false),
		ifNameOptionsTemplateSet: encodeIPFIXIfNameOptionsTemplateSet(),
	}
	e.conns = goldenConns(conn)

	var wg sync.WaitGroup
	wg.Add(4)
	go func() {
		defer wg.Done()
		for i := 0; i < 20; i++ {
			e.SetIfNameProvider(func() []InterfaceNameMapping {
				return []InterfaceNameMapping{{IfIndex: 1, Name: "ge-0/0/0"}}
			})
			e.SendIfNameOptions()
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 20; i++ {
			_ = e.TestExport()
		}
	}()
	go func() {
		defer wg.Done()
		rec := syntheticTestRecord(false, time.Now())
		for i := 0; i < 20; i++ {
			e.sendRecords([]FlowRecord{rec})
		}
	}()
	go func() {
		defer wg.Done()
		time.Sleep(2 * time.Millisecond)
		e.Close()
	}()
	wg.Wait()

	// After Close(), further TestExport / SendIfNameOptions must not panic or write.
	before := len(conn.packets())
	res := e.TestExport()
	if res.Sent {
		t.Errorf("TestExport after Close reported Sent=true")
	}
	e.SendIfNameOptions()
	if after := len(conn.packets()); after != before {
		t.Errorf("writes occurred after Close(): before=%d after=%d", before, after)
	}

	// Verify sequence numbers across all emitted packets are non-decreasing.
	pkts := conn.packets()
	var prevSeq uint32
	for i, p := range pkts {
		hdr, _ := decodeIPFIXMessage(t, p)
		if hdr.SequenceNumber < prevSeq {
			t.Fatalf("out-of-order IPFIX sequence at pkt %d: got %d < prev %d", i, hdr.SequenceNumber, prevSeq)
		}
		prevSeq = hdr.SequenceNumber
	}

	// Nil-conns SendIfNameOptions and nil-cfg Exporter.sendRecordsStatus must not panic.
	(&IPFIXExporter{}).SendIfNameOptions()
	(&Exporter{}).sendRecords([]FlowRecord{syntheticTestRecord(false, time.Now())})
}
