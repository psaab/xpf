package flowexport

import (
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestNATAttributionExporterSetHostnamePreservesStateAndSockets19873 pins
// #19873: updating hostname via SetHostname changes subsequent RFC 5424
// HOSTNAME headers without re-dialing unchanged collector sockets, resetting
// IPFIX sequence numbers, or dropping queued events.
func TestNATAttributionExporterSetHostnamePreservesStateAndSockets19873(t *testing.T) {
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

	exp := NewNATAttributionExporter("router-alpha", NATLogDefaultObservationDomainID, 16)
	defer exp.Close()
	ipfixTargets := []string{ipfixConn.LocalAddr().String()}
	syslogTargets := []string{syslogConn.LocalAddr().String()}
	exp.SetCollectorsSync(ipfixTargets, syslogTargets)

	var mu sync.Mutex
	var lines []string
	exp.SetSyslogHook(func(line string) {
		mu.Lock()
		lines = append(lines, line)
		mu.Unlock()
	})

	ev := NATAttributionEvent{
		Kind:         "block-alloc",
		PoolName:     "cgnat",
		SubscriberIP: netip.MustParseAddr("100.64.0.10"),
		ExternalIP:   netip.MustParseAddr("198.51.100.10"),
		PortLow:      1024,
		PortHigh:     1087,
		Timestamp:    time.Date(2026, 12, 15, 6, 0, 0, 0, time.UTC),
	}

	// Enqueue an unrelated event so we can verify queue preservation across SetHostname.
	if !exp.Enqueue(ev) {
		t.Fatal("Enqueue failed")
	}

	exp.FlushBatch([]NATAttributionEvent{ev})
	seqAfterFirst := exp.seq.Load()
	if seqAfterFirst != 1 {
		t.Fatalf("seq after first flush = %d, want 1", seqAfterFirst)
	}

	exp.mu.RLock()
	genBefore := exp.dialGen
	ipfixBefore := exp.ipfixConns[0]
	syslogBefore := exp.syslogConns[0]
	exp.mu.RUnlock()

	// Update hostname and re-apply identical collector targets.
	exp.SetHostname("router-beta")
	exp.SetCollectors(ipfixTargets, syslogTargets)

	exp.mu.RLock()
	genAfter := exp.dialGen
	ipfixAfter := exp.ipfixConns[0]
	syslogAfter := exp.syslogConns[0]
	exp.mu.RUnlock()
	if genAfter != genBefore || ipfixAfter != ipfixBefore || syslogAfter != syslogBefore {
		t.Fatalf("unchanged collectors re-dialed across hostname update (gen %d->%d)", genBefore, genAfter)
	}
	if got := len(exp.eventsCh); got != 1 {
		t.Fatalf("queued events = %d, want 1 preserved", got)
	}

	exp.FlushBatch([]NATAttributionEvent{ev})
	if seqAfterSecond := exp.seq.Load(); seqAfterSecond != 2 {
		t.Fatalf("seq after second flush = %d, want 2 (monotonic sequence preserved)", seqAfterSecond)
	}

	// Clearing hostname falls back to RFC 5424 NILVALUE "-".
	exp.SetHostname("")
	exp.FlushBatch([]NATAttributionEvent{ev})

	mu.Lock()
	defer mu.Unlock()
	if len(lines) != 3 {
		t.Fatalf("captured %d syslog lines, want 3", len(lines))
	}
	if !strings.Contains(lines[0], " router-alpha xpf-nat ") {
		t.Fatalf("line[0] missing router-alpha hostname: %q", lines[0])
	}
	if !strings.Contains(lines[1], " router-beta xpf-nat ") {
		t.Fatalf("line[1] retained stale hostname after SetHostname: %q", lines[1])
	}
	if !strings.Contains(lines[2], " - xpf-nat ") {
		t.Fatalf("line[2] did not fall back to '-' when hostname cleared: %q", lines[2])
	}
}
