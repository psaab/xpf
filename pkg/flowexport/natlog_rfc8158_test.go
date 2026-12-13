package flowexport

import (
	"encoding/binary"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestRFC8158IPFIXTemplatesAndDataEncodeV4AndV619581(t *testing.T) {
	now := time.Date(2026, 12, 13, 16, 0, 0, 0, time.UTC)
	tmpl := BuildNATLogIPFIXTemplates(NATLogDefaultObservationDomainID, 42, now)
	if len(tmpl) < 20 {
		t.Fatalf("template packet too short: %d", len(tmpl))
	}
	if ver := binary.BigEndian.Uint16(tmpl[0:2]); ver != 10 {
		t.Fatalf("IPFIX version=%d want 10", ver)
	}
	if seq := binary.BigEndian.Uint32(tmpl[8:12]); seq != 42 {
		t.Fatalf("template header seq=%d want 42 (RFC 7011 §3.1)", seq)
	}
	if setID := binary.BigEndian.Uint16(tmpl[16:18]); setID != 2 {
		t.Fatalf("Template Set ID=%d want 2", setID)
	}
	if NATEventPoolExhausted != 12 || NATEventQuotaExceeded != 13 ||
		NATEventPortBlockAlloc != 16 || NATEventPortBlockFree != 17 {
		t.Fatalf("unexpected IANA RFC 8158 natEvent codes: exhaust=%d quota=%d alloc=%d free=%d",
			NATEventPoolExhausted, NATEventQuotaExceeded, NATEventPortBlockAlloc, NATEventPortBlockFree)
	}

	events := []NATAttributionEvent{
		{
			Kind:         "block-alloc",
			PoolName:     "cgnat-v4",
			SubscriberIP: netip.MustParseAddr("100.64.0.10"),
			ExternalIP:   netip.MustParseAddr("203.0.113.10"),
			RoutingScope: 3,
			PortLow:      1024,
			PortHigh:     1087,
			Timestamp:    now,
		},
		{
			Kind:         "block-alloc",
			PoolName:     "cgnat-v6",
			SubscriberIP: netip.MustParseAddr("2001:db8:1::10"),
			ExternalIP:   netip.MustParseAddr("2001:db8:2::10"),
			RoutingScope: 4,
			PortLow:      2048,
			PortHigh:     2111,
			Timestamp:    now,
		},
		{
			Kind:         "quota-exceeded",
			PoolName:     "cgnat-v6",
			SubscriberIP: netip.MustParseAddr("2001:db8:1::10"),
			RoutingScope: 4,
			Limit:        8,
			Timestamp:    now,
		},
		{
			Kind:         "pool-exhausted",
			PoolName:     "cgnat-v4",
			ExternalIP:   netip.MustParseAddr("203.0.113.10"),
			RoutingScope: 3,
			Timestamp:    now,
		},
	}
	pkts, encoded := EncodeNATAttributionPackets(NATLogDefaultObservationDomainID, 1, events, now)
	if encoded != 4 || len(pkts) != 1 {
		t.Fatalf("encoded=%d pkts=%d want 4/1", encoded, len(pkts))
	}
	pkt := pkts[0]
	if gotLen := int(binary.BigEndian.Uint16(pkt[2:4])); gotLen != len(pkt) {
		t.Fatalf("IPFIX length header=%d actual=%d", gotLen, len(pkt))
	}
	// Verify all 4 template IDs (260 v4-block, 263 v6-block, 264 v6-quota, 262 v4-exhaust) appear.
	seen := make(map[uint16]bool)
	for off := 16; off+4 <= len(pkt); {
		sid := binary.BigEndian.Uint16(pkt[off : off+2])
		slen := int(binary.BigEndian.Uint16(pkt[off+2 : off+4]))
		if slen < 4 || off+slen > len(pkt) {
			t.Fatalf("invalid set len=%d at off=%d total=%d", slen, off, len(pkt))
		}
		seen[sid] = true
		// Verify RFC 8158 quota record encodes IE 466 = 3 (max-entries-per-user)
		// and IE 473 = ev.Limit (8) after 8B ts + 1B event + 16B v6 + 4B vrf.
		if sid == NATLogTemplateIDQuotaV6 {
			body := pkt[off+4 : off+slen]
			if evCode := body[8]; evCode != NATEventQuotaExceeded {
				t.Fatalf("quota record natEvent=%d want %d", evCode, NATEventQuotaExceeded)
			}
			subtype := binary.BigEndian.Uint32(body[29:33])
			limit := binary.BigEndian.Uint32(body[33:37])
			if subtype != natQuotaSubtypeMaxEntriesPerUser || limit != 8 {
				t.Fatalf("quota IE466/IE473 = (%d, %d), want (%d, 8)",
					subtype, limit, natQuotaSubtypeMaxEntriesPerUser)
			}
		}
		off += slen
	}
	for _, want := range []uint16{NATLogTemplateIDBlockV4, NATLogTemplateIDBlockV6, NATLogTemplateIDQuotaV6, NATLogTemplateIDExhaustV4} {
		if !seen[want] {
			t.Errorf("missing expected IPFIX template set %d (seen=%v)", want, seen)
		}
	}

	// Path-MTU chunking: 100 IPv6 block events MUST split into multiple datagrams
	// each <= maxNATLogIPFIXDatagramBytes (1400B) with monotonic sequence numbers!
	burst := make([]NATAttributionEvent, 100)
	for i := range burst {
		burst[i] = events[1]
	}
	burstPkts, burstEncoded := EncodeNATAttributionPackets(NATLogDefaultObservationDomainID, 10, burst, now)
	if burstEncoded != 100 || len(burstPkts) < 3 {
		t.Fatalf("expected >=3 MTU-safe datagrams for 100 IPv6 events; got pkts=%d encoded=%d", len(burstPkts), burstEncoded)
	}
	prevSeq := uint32(0)
	for idx, bp := range burstPkts {
		if len(bp) > maxNATLogIPFIXDatagramBytes {
			t.Fatalf("datagram %d exceeds MTU budget: %d > %d", idx, len(bp), maxNATLogIPFIXDatagramBytes)
		}
		if int(binary.BigEndian.Uint16(bp[2:4])) != len(bp) {
			t.Fatalf("datagram %d length mismatch", idx)
		}
		seq := binary.BigEndian.Uint32(bp[8:12])
		if idx > 0 && seq <= prevSeq {
			t.Fatalf("datagram %d sequence did not advance: prev=%d cur=%d", idx, prevSeq, seq)
		}
		prevSeq = seq
	}
}

func TestRFC5424SyslogNPBlockFormatAndEscape19581(t *testing.T) {
	now := time.Date(2026, 12, 13, 16, 0, 0, 0, time.UTC)
	line := FormatNATAttributionSyslog("edge-fw01\x1b[31m", NATAttributionEvent{
		Kind:         "block-alloc",
		PoolName:     "pool\"a\\b]c\x00\x1b\nü",
		SubscriberIP: netip.MustParseAddr("100.64.0.10"),
		ExternalIP:   netip.MustParseAddr("203.0.113.10"),
		RoutingScope: 5,
		PortLow:      1024,
		PortHigh:     1087,
		Timestamp:    now,
	})
	for _, want := range []string{
		"<134>1 2026-12-13T16:00:00.000Z edge-fw01[31m xpf-nat - PBADD [npblock",
		`sub="100.64.0.10"`,
		`ext="203.0.113.10"`,
		`lo="1024" hi="1087"`,
		`pool="pool\"a\\b\]c???ü"`,
		`vrf="5"]`,
	} {
		if !strings.Contains(line, want) {
			t.Errorf("syslog line missing %q:\n%s", want, line)
		}
	}
	if strings.ContainsRune(line, '\x1b') || strings.ContainsRune(line, '\x00') || strings.ContainsRune(line, '\n') {
		t.Errorf("syslog line retained raw control byte: %q", line)
	}
}

func TestNATAttributionExporterUDPDelivery19581(t *testing.T) {
	ipfixConn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen ipfix udp: %v", err)
	}
	defer ipfixConn.Close()
	syslogConn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen syslog udp: %v", err)
	}
	defer syslogConn.Close()

	exp := NewNATAttributionExporter("fw01", NATLogDefaultObservationDomainID, 64)
	exp.SetCollectorsSync([]string{ipfixConn.LocalAddr().String()}, []string{syslogConn.LocalAddr().String()})

	ev := NATAttributionEvent{
		Kind:         "block-alloc",
		PoolName:     "cgnat-pool",
		SubscriberIP: netip.MustParseAddr("100.64.0.1"),
		ExternalIP:   netip.MustParseAddr("198.51.100.1"),
		PortLow:      1024,
		PortHigh:     1087,
		Timestamp:    time.Now().UTC(),
	}
	ipfixSent, syslogSent := exp.FlushBatch([]NATAttributionEvent{ev})
	if ipfixSent != 1 || syslogSent != 1 {
		t.Fatalf("FlushBatch sent ipfix=%d syslog=%d want 1/1", ipfixSent, syslogSent)
	}

	_ = ipfixConn.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 2048)
	n1, _, err := ipfixConn.ReadFrom(buf)
	if err != nil || n1 < 16 {
		t.Fatalf("read ipfix template: n=%d err=%v", n1, err)
	}
	n2, _, err := ipfixConn.ReadFrom(buf)
	if err != nil || n2 < 16 {
		t.Fatalf("read ipfix data: n=%d err=%v", n2, err)
	}

	_ = syslogConn.SetReadDeadline(time.Now().Add(time.Second))
	ns, _, err := syslogConn.ReadFrom(buf)
	if err != nil || !strings.Contains(string(buf[:ns]), "[npblock") {
		t.Fatalf("read syslog: n=%d err=%v payload=%q", ns, err, string(buf[:ns]))
	}
}
