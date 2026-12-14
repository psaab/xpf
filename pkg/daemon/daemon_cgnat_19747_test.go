package daemon

import (
	"encoding/binary"
	"strings"
	"testing"
	"time"

	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
	"github.com/psaab/xpf/pkg/flowexport"
)

func TestWireEventsToAttributionPreservesDistinctWallTimestamps19747(t *testing.T) {
	drainWall := time.Date(2026, 12, 14, 22, 30, 10, 0, time.UTC)
	ev1Time := drainWall.Add(-8 * time.Second)
	ev2Time := drainWall.Add(-5 * time.Second)

	wire := []dpuserspace.NATLogEventWire{
		{
			Kind:         "block-alloc",
			PoolName:     "cgnat-pool",
			SubscriberIP: "100.64.0.10",
			ExternalIP:   "198.51.100.1",
			PortLow:      1024,
			PortHigh:     1087,
			TimestampNS:  uint64(ev1Time.UnixNano()),
		},
		{
			Kind:         "block-free",
			PoolName:     "cgnat-pool",
			SubscriberIP: "100.64.0.10",
			ExternalIP:   "198.51.100.1",
			PortLow:      1024,
			PortHigh:     1087,
			TimestampNS:  uint64(ev2Time.UnixNano()),
		},
	}

	attrs := wireEventsToAttribution(wire)
	if len(attrs) != 2 {
		t.Fatalf("wireEventsToAttribution returned %d events, want 2", len(attrs))
	}
	if !attrs[0].Timestamp.Equal(ev1Time) || !attrs[1].Timestamp.Equal(ev2Time) {
		t.Fatalf("attribution timestamps = (%v, %v), want (%v, %v)",
			attrs[0].Timestamp, attrs[1].Timestamp, ev1Time, ev2Time)
	}

	// Verify IPFIX encoder emits distinct observationTimeMilliseconds (29B IPv4 block records).
	pkts, count := flowexport.EncodeNATAttributionPackets(1, 1, attrs, drainWall)
	if count != 2 || len(pkts) != 1 {
		t.Fatalf("EncodeNATAttributionPackets = (pkts=%d, count=%d), want (1, 2)", len(pkts), count)
	}
	const ipfixHdr = 16
	const setHdr = 4
	const v4BlockRecLen = 29
	if len(pkts[0]) < ipfixHdr+setHdr+2*v4BlockRecLen {
		t.Fatalf("IPFIX packet too short: %d", len(pkts[0]))
	}
	tsMs1 := binary.BigEndian.Uint64(pkts[0][ipfixHdr+setHdr : ipfixHdr+setHdr+8])
	tsMs2 := binary.BigEndian.Uint64(pkts[0][ipfixHdr+setHdr+v4BlockRecLen : ipfixHdr+setHdr+v4BlockRecLen+8])
	if tsMs1 != uint64(ev1Time.UnixMilli()) || tsMs2 != uint64(ev2Time.UnixMilli()) {
		t.Fatalf("IPFIX observationTimeMilliseconds = (%d, %d), want (%d, %d)",
			tsMs1, tsMs2, ev1Time.UnixMilli(), ev2Time.UnixMilli())
	}
	if tsMs2-tsMs1 != 3000 {
		t.Fatalf("IPFIX timestamp delta = %d ms, want 3000 ms", tsMs2-tsMs1)
	}

	// Verify RFC 5424 syslog encoder preserves distinct millisecond headers.
	s1 := flowexport.FormatNATAttributionSyslog("router", attrs[0])
	s2 := flowexport.FormatNATAttributionSyslog("router", attrs[1])
	if !strings.Contains(s1, ev1Time.Format("2006-01-02T15:04:05.000Z")) {
		t.Fatalf("syslog[0] missing expected timestamp %s: %s", ev1Time.Format("2006-01-02T15:04:05.000Z"), s1)
	}
	if !strings.Contains(s2, ev2Time.Format("2006-01-02T15:04:05.000Z")) {
		t.Fatalf("syslog[1] missing expected timestamp %s: %s", ev2Time.Format("2006-01-02T15:04:05.000Z"), s2)
	}
}
