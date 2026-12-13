package flowexport

import (
	"bytes"
	"encoding/binary"
	"net"
	"testing"
	"time"
)

func TestEncodeIPFIXApplicationIDPANAL7_19583(t *testing.T) {
	if got := EncodeIPFIXApplicationID(0); got != 0 {
		t.Fatalf("EncodeIPFIXApplicationID(0) = 0x%08x, want 0", got)
	}
	const tlsAppID uint16 = 60001
	got := EncodeIPFIXApplicationID(tlsAppID)
	want := (uint32(13) << 24) | uint32(tlsAppID) // RFC 6759 Engine ID 13 (PANA-L7)
	if got != want {
		t.Fatalf("EncodeIPFIXApplicationID(%d) = 0x%08x, want 0x%08x", tlsAppID, got, want)
	}

	now := time.Unix(1_730_000_000, 0).UTC()
	rec := FlowRecord{
		SrcIP:           net.IPv4(10, 0, 1, 10).To4(),
		DstIP:           net.IPv4(198, 51, 100, 44).To4(),
		SrcPort:         51234,
		DstPort:         443,
		Protocol:        6,
		InIf:            1,
		OutIf:           2,
		Packets:         10,
		Bytes:           12000,
		StartTime:       now.Add(-time.Second),
		EndTime:         now,
		NATSrcIP:        net.IPv4(10, 0, 1, 10).To4(),
		NATDstIP:        net.IPv4(198, 51, 100, 44).To4(),
		NATSrcPort:      51234,
		NATDstPort:      443,
		ApplicationID:   got,
		ApplicationName: "junos:TLS",
	}
	tmplSet := encodeIPFIXTemplateSet()
	dataSet := encodeIPFIXDataSet([]FlowRecord{rec})
	pkt := make([]byte, 16+len(tmplSet)+len(dataSet))
	encodeIPFIXHeaderInto(pkt[:16], ipfixHeader{
		Version:       10,
		Length:        uint16(len(pkt)),
		ExportTime:    uint32(now.Unix()),
		ObservationID: 1,
	})
	copy(pkt[16:], tmplSet)
	copy(pkt[16+len(tmplSet):], dataSet)

	_, sets := decodeIPFIXMessage(t, pkt)
	if len(sets) != 2 {
		t.Fatalf("sets len = %d, want 2", len(sets))
	}
	tmpls := decodeIPFIXTemplateRecords(t, sets[0].payload, false)
	tmpl, ok := tmpls[sets[1].id]
	if !ok {
		t.Fatalf("missing template id %d", sets[1].id)
	}
	fields := decodeRecordByTemplate(t, tmpl, sets[1].payload)
	if appIDWire := binary.BigEndian.Uint32(fields[ipfixApplicationID]); appIDWire != want {
		t.Fatalf("wire IE 95 applicationId = 0x%08x, want 0x%08x (Engine 13 PANA-L7)", appIDWire, want)
	}
	if appName := string(bytes.TrimRight(fields[ipfixApplicationName], "\x00")); appName != "junos:TLS" {
		t.Fatalf("wire IE 96 applicationName = %q, want junos:TLS", appName)
	}
}
