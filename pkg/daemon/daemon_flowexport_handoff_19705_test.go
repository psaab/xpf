package daemon

import (
	"encoding/binary"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/flowexport"
	"github.com/psaab/xpf/pkg/logging"
)

// TestDaemonFlowExportHandoffInterleavedOldTickNoDoubleCount_19705 pins #19705
// at the daemon reconcile boundary: interleaving an old-generation due-export
// tick inside stateCarryTestHook during a same-key rebuild must not duplicate
// unreported bytes across the old and replacement exporters.
func TestDaemonFlowExportHandoffInterleavedOldTickNoDoubleCount_19705(t *testing.T) {
	pc, port := listenUDP(t)
	defer pc.Close()

	mkCfg := func(refreshRate int) *config.Config {
		cfg := flowIPFIXConfigPorts("127.0.0.1", 0, port)
		cfg.ForwardingOptions.Sampling.Instances["s"].FamilyInet.FlowServers = []*config.FlowServer{
			{Address: "127.0.0.1", Port: port, Version: config.FlowServerVersionIPFIX, VersionIPFIXTemplate: "t"},
		}
		cfg.Services.FlowMonitoring.VersionIPFIX.Templates["t"].FlowActiveTimeout = 10
		cfg.Services.FlowMonitoring.VersionIPFIX.Templates["t"].FlowInactiveTimeout = 15
		cfg.Services.FlowMonitoring.VersionIPFIX.Templates["t"].TemplateRefreshRate = refreshRate
		return cfg
	}

	d := newFlowTestDaemon()
	t.Cleanup(d.stopIPFIXExporter)
	t.Cleanup(d.stopFlowExporter)

	if !d.reconcileFlowExporters(mkCfg(60)) {
		t.Fatal("initial reconcile failed")
	}
	oldGroup := d.ipfixFamily().bundle.Load().groups[0]

	t0 := time.Now().Add(-20 * time.Second)
	openRec := logging.EventRecord{
		Time: t0, Type: "SESSION_OPEN",
		SrcAddr: "10.77.0.1:41000", DstAddr: "198.51.100.77:443",
		ProtocolNum: 6, InZone: 1, OutZone: 2,
	}
	d.trackFlowOpen(openRec)
	key := flowexport.FlowKey{
		SrcIP: "10.77.0.1", DstIP: "198.51.100.77",
		SrcPort: 41000, DstPort: 443, Protocol: 6,
	}
	// Advance counters to 100 unreported bytes with recent activity so active
	// timeout (10s) is due at time.Now().
	oldGroup.exp.TouchFlowBidirectional(key, time.Now(), 1, 100, 0, 0)

	// Interleave an old-generation CollectDueExports tick right inside
	// stateCarryTestHook (between carryFlowStateLocked and retireGroups).
	var oldTickRecords int
	d.ipfixFamily().stateCarryTestHook = func() {
		due := oldGroup.exp.CollectDueExports(time.Now())
		oldTickRecords = len(due)
	}
	t.Cleanup(func() { d.ipfixFamily().stateCarryTestHook = nil })

	// Same-key rebuild triggered by template-refresh-rate change.
	if !d.ipfixFamily().reconcile(mkCfg(120)) {
		t.Fatal("replacement reconcile failed")
	}
	if oldTickRecords != 0 {
		t.Fatalf("interleaved old-generation tick emitted %d records after carry, want 0", oldTickRecords)
	}

	// Send final SESSION_CLOSE with exact lifetime 100 bytes; combined wire
	// bytes exported across old + replacement must equal 100 (never 200).
	d.ipfixFamily().closeCallback(logging.EventRecord{
		Time: time.Now(), Type: "SESSION_CLOSE",
		SrcAddr: "10.77.0.1:41000", DstAddr: "198.51.100.77:443",
		ProtocolNum: 6, SessionPkts: 1, SessionBytes: 100,
	}, nil)

	// Drain UDP packets for 400ms and sum all IPFIX data-record bytes for SrcPort 41000.
	var totalBytes uint64
	buf := make([]byte, 4096)
	deadline := time.Now().Add(400 * time.Millisecond)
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
			if setID == 256 {
				body := buf[off+4 : off+setLen]
				for rOff := 0; rOff+140 <= len(body); rOff += 140 {
					rec := body[rOff : rOff+140]
					if binary.BigEndian.Uint16(rec[8:10]) == 41000 {
						// v4 record: src[0:4], dst[4:8], sport[8:10], dport[10:12], proto[12], pkts[13:21], bytes[21:29]
						totalBytes += binary.BigEndian.Uint64(rec[21:29])
					}
				}
			}
			off += setLen
		}
	}
	if totalBytes != 100 {
		t.Fatalf("combined exported bytes across handoff = %d, want exact lifetime 100", totalBytes)
	}
}
