package flowexport

import (
	"context"
	"encoding/binary"
	"net"
	"strings"
	"testing"
	"time"
)

// TestIPFIXSetSamplingRateSignalsImmediateOptionsRefresh_19707 pins the #19707
// review enhancement: calling SetSamplingRate on a running IPFIXExporter with a
// long TemplateRefreshRate immediately emits refreshed RFC 7014 sampler options
// without waiting for templateTicker.
func TestIPFIXSetSamplingRateSignalsImmediateOptionsRefresh_19707(t *testing.T) {
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	defer pc.Close()

	exp, err := NewIPFIXExporter(&ExportConfig{
		Collectors:          []CollectorConfig{{Address: pc.LocalAddr().String()}},
		InstanceName:        "s",
		TemplateName:        "t",
		SamplingRate:        10,
		TemplateRefreshRate: time.Hour, // far beyond test timeout
	})
	if err != nil {
		t.Fatalf("NewIPFIXExporter: %v", err)
	}
	defer exp.Close()

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		exp.Run(ctx)
	}()
	defer func() {
		cancel()
		<-done
	}()

	readSamplerSpacing := func(wantSpacing uint64) {
		t.Helper()
		deadline := time.Now().Add(2 * time.Second)
		buf := make([]byte, 2048)
		for time.Now().Before(deadline) {
			_ = pc.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
			n, _, err := pc.ReadFromUDP(buf)
			if err != nil {
				continue
			}
			off := 16
			for off+4 <= n {
				setID := binary.BigEndian.Uint16(buf[off : off+2])
				setLen := int(binary.BigEndian.Uint16(buf[off+2 : off+4]))
				if setLen < 4 || off+setLen > n {
					break
				}
				if setID == 258 && setLen-4 >= 22 {
					body := buf[off+4 : off+setLen]
					spacing := binary.BigEndian.Uint64(body[14:22])
					if spacing == wantSpacing {
						return
					}
				}
				off += setLen
			}
		}
		t.Fatalf("did not receive sampler options with spacing=%d before timeout", wantSpacing)
	}

	// Initial template refresh sends spacing=9 (rate 10).
	readSamplerSpacing(9)

	// Changing rate to 250 must trigger prompt emission with spacing=249 despite 1h template refresh.
	exp.SetSamplingRate(250)
	readSamplerSpacing(249)
}

// TestWriteAllDetailedStaleRedialFailureNotOverwrittenByBackoff_19702 pins the
// #19702/#19703 review fix: when loop 1 fails stale-source redial for collector
// i, loop 2 must NOT overwrite outcomes[i].err with "in unhealthy backoff" or
// double-count c.skipped.
func TestWriteAllDetailedStaleRedialFailureNotOverwrittenByBackoff_19702(t *testing.T) {
	// Make local address 198.51.100.1 appear renumbered away (not in assignedAddrs),
	// and configure an unbindable srcAddr so redialCollector fails immediately.
	withLocalAddrs(t, assignedAddrs("192.0.2.1"))
	rc := &renumberConn{local: "198.51.100.1:40000"}
	c := &collectorConn{
		addr:    "127.0.0.1:9999",
		srcAddr: "203.0.113.250",
		conn:    rc,
		healthy: true,
	}
	cc := &collectorConns{conns: []*collectorConn{c}}

	outcomes := cc.writeAllDetailed([]byte{1, 2, 3}, "test send")
	if len(outcomes) != 1 {
		t.Fatalf("outcomes len = %d, want 1", len(outcomes))
	}
	if outcomes[0].skipped {
		t.Fatalf("stale redial failure was misclassified as skipped: %+v", outcomes[0])
	}
	if outcomes[0].err == "" || outcomes[0].err == "in unhealthy backoff" {
		t.Fatalf("stale redial error lost or overwritten by backoff: got %q", outcomes[0].err)
	}
	if got := c.failures.Load(); got != 1 {
		t.Fatalf("c.failures = %d, want 1", got)
	}
	// #15073 pins that the parked initial write increments c.skipped while
	// outcomes[0] preserves the redial error without marking Skipped.
	if got := c.skipped.Load(); got != 1 {
		t.Fatalf("c.skipped = %d, want 1 (initial parked write per #15073)", got)
	}
}

// TestDeriveFlowEndReasonZeroAllocAndTestExportSummarySymmetry_19700_19702 pins
// the #19700 and #19702 review refinements.
func TestDeriveFlowEndReasonZeroAllocAndTestExportSummarySymmetry_19700_19702(t *testing.T) {
	cases := map[string]uint8{
		"ACTIVE_TIMEOUT":  FlowEndReasonActive,
		"Idle_Aged":       FlowEndReasonIdle,
		"Admin_Clear":     FlowEndReasonForcedEnd,
		"Resource_Full":   FlowEndReasonLackOfResources,
		"Tcp_Fin_Close":   FlowEndReasonEndOfFlow,
		"Tcp_Rst":         FlowEndReasonEndOfFlow,
		"unrecognized":    0,
	}
	for in, want := range cases {
		if got := deriveFlowEndReasonFromString(in); got != want {
			t.Errorf("deriveFlowEndReasonFromString(%q) = %d, want %d", in, got, want)
		}
	}
	allocs := testing.AllocsPerRun(100, func() {
		_ = deriveFlowEndReasonFromString("Resource_Full")
		_ = deriveFlowEndReasonFromString("Tcp_Fin")
	})
	if allocs != 0 {
		t.Fatalf("deriveFlowEndReasonFromString allocated %.1f times, want 0", allocs)
	}

	// Symmetry in finalizeTestExportResult: 1 ok + 1 skipped -> error mentions skipped,
	// NOT redundant "1 template failed" / "1 data failed".
	res := TestExportResult{Collectors: 2}
	finalizeTestExportResult(&res, []TestExportTargetResult{
		{Collector: "127.0.0.1:2055", TemplateSent: true, DataSent: true},
		{Collector: "127.0.0.1:2056", Skipped: true, Error: "in unhealthy backoff"},
	})
	if !res.Partial || res.Status != "partial" {
		t.Fatalf("unexpected partial status: %+v", res)
	}
	if strings.Contains(res.Error, "template failed") || strings.Contains(res.Error, "data failed") {
		t.Fatalf("skipped collector double-reported as template/data failure: %q", res.Error)
	}
}
