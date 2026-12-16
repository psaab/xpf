package daemon

import (
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/flowexport"
	"github.com/psaab/xpf/pkg/logging"
)

// TestCGNATCollectorSelectionHonorsExclusionVersionSourceAndSyslog20142 pins
// #20142:
//  1. Flow-servers excluded by config.FlowServerExcludedReason (port 0,
//     out-of-range port) are skipped rather than defaulted to :4739.
//  2. Version bindings are honored via flowexport.ResolveFlowServerVersion:
//     v9-only servers and IPFIX servers without a global VersionIPFIX stanza
//     receive no attribution targets.
//  3. Per-server, family, and inline-jflow source-address precedence is
//     preserved on IPFIX targets, and host/default source-address precedence
//     is preserved on syslog targets.
//  4. Syslog host selectors exclude `any none`, `local0 none`, non-matching
//     facilities (`authorization info`), and severities stricter than warning
//     (`local0 error`), while warning-only hosts receive refusals only.
func TestCGNATCollectorSelectionHonorsExclusionVersionSourceAndSyslog20142(t *testing.T) {
	cfg := &config.Config{
		Services: config.ServicesConfig{
			FlowMonitoring: &config.FlowMonitoringConfig{
				Version9:     &config.NetFlowV9Config{},
				VersionIPFIX: &config.NetFlowIPFIXConfig{},
			},
		},
		ForwardingOptions: config.ForwardingOptionsConfig{
			Sampling: &config.SamplingConfig{
				Instances: map[string]*config.SamplingInstance{
					"cgnat": {
						Name: "cgnat",
						FamilyInet: &config.SamplingFamily{
							SourceAddress:            "192.0.2.100",
							InlineJflowSourceAddress: "192.0.2.101",
							FlowServers: []*config.FlowServer{
								// Port 0: excluded by FlowServerExcludedReason.
								{Address: "198.51.100.1", Port: 0, Version: config.FlowServerVersionIPFIX},
								// Out-of-range port: excluded.
								{Address: "198.51.100.2", Port: 70000, Version: config.FlowServerVersionIPFIX},
								// v9-only server: excluded from IPFIX attribution.
								{Address: "198.51.100.3", Port: 2055, Version: config.FlowServerVersion9},
								// Admitted IPFIX server with per-server source override.
								{Address: "198.51.100.10", Port: 4739, Version: config.FlowServerVersionIPFIX, SourceAddress: "192.0.2.50"},
								// Admitted unbound server (resolves to IPFIX when both global stanzas exist), inheriting family source.
								{Address: "198.51.100.11", Port: 4740},
							},
						},
						FamilyInet6: &config.SamplingFamily{
							InlineJflowSourceAddress: "2001:db8::99",
							FlowServers: []*config.FlowServer{
								// Admitted IPv6 IPFIX inheriting inline-jflow source.
								{Address: "2001:db8::10", Port: 4739, Version: config.FlowServerVersionIPFIX},
							},
						},
					},
				},
			},
		},
		System: config.SystemConfig{
			Syslog: &config.SystemSyslogConfig{
				DefaultSourceAddress: "192.0.2.200",
				Hosts: []*config.SyslogHostConfig{
					// Excluded: any none.
					{Address: "198.51.100.20", Port: 514, Facilities: []config.SyslogFacility{{Facility: "any", Severity: "none"}}},
					// Excluded: local0 none.
					{Address: "198.51.100.21", Port: 514, Facilities: []config.SyslogFacility{{Facility: "local0", Severity: "none"}}},
					// Excluded: non-matching facility only.
					{Address: "198.51.100.22", Port: 514, Facilities: []config.SyslogFacility{{Facility: "authorization", Severity: "info"}}},
					// Excluded: local0 error (more restrictive than warning & info).
					{Address: "198.51.100.23", Port: 514, Facilities: []config.SyslogFacility{{Facility: "local0", Severity: "error"}}},
					// Excluded: unknown facility must not fall back to local0 or override `any none`.
					{Address: "198.51.100.24", Port: 514, Facilities: []config.SyslogFacility{
						{Facility: "any", Severity: "none"},
						{Facility: "external", Severity: "info"},
					}},
					// Excluded: standalone unknown facility (`security info`).
					{Address: "198.51.100.25", Port: 514, Facilities: []config.SyslogFacility{{Facility: "security", Severity: "info"}}},
					// Admitted: local0 warning (refusals only) with per-host source override.
					{Address: "198.51.100.30", Port: 5140, SourceAddress: "192.0.2.201", Facilities: []config.SyslogFacility{{Facility: "local0", Severity: "warning"}}},
					// Admitted: genuine local0 overrides `any none`.
					{Address: "198.51.100.33", Port: 5142, Facilities: []config.SyslogFacility{
						{Facility: "any", Severity: "none"},
						{Facility: "local0", Severity: "warning"},
					}},
					// Admitted: any info (both lifecycle & refusals), inheriting default source.
					{Address: "198.51.100.31", Port: 5141, Facilities: []config.SyslogFacility{{Facility: "any", Severity: "info"}}},
					// Admitted: no selectors (send-all), default port 514.
					{Address: "198.51.100.32"},
				},
			},
		},
	}

	ipfixTargets, syslogTargets := collectCGNATCollectorTargets(cfg)
	wantIPFIX := []flowexport.NATCollectorTarget{
		{Address: "198.51.100.10:4739", SourceAddress: "192.0.2.50"},
		{Address: "198.51.100.11:4740", SourceAddress: "192.0.2.100"},
		{Address: "[2001:db8::10]:4739", SourceAddress: "2001:db8::99"},
	}
	if len(ipfixTargets) != len(wantIPFIX) {
		t.Fatalf("ipfixTargets = %+v, want %+v", ipfixTargets, wantIPFIX)
	}
	for i := range wantIPFIX {
		if ipfixTargets[i] != wantIPFIX[i] {
			t.Fatalf("ipfixTargets[%d] = %+v, want %+v", i, ipfixTargets[i], wantIPFIX[i])
		}
	}

	wantSyslog := []flowexport.NATCollectorTarget{
		{Address: "198.51.100.30:5140", SourceAddress: "192.0.2.201", MinSeverity: logging.SyslogWarning},
		{Address: "198.51.100.33:5142", SourceAddress: "192.0.2.200", MinSeverity: logging.SyslogWarning},
		{Address: "198.51.100.31:5141", SourceAddress: "192.0.2.200", MinSeverity: logging.SyslogInfo},
		{Address: "198.51.100.32:514", SourceAddress: "192.0.2.200", MinSeverity: 0},
	}
	if len(syslogTargets) != len(wantSyslog) {
		t.Fatalf("syslogTargets = %+v, want %+v", syslogTargets, wantSyslog)
	}
	for i := range wantSyslog {
		if syslogTargets[i] != wantSyslog[i] {
			t.Fatalf("syslogTargets[%d] = %+v, want %+v", i, syslogTargets[i], wantSyslog[i])
		}
	}

	// Global VersionIPFIX absent: even explicitly IPFIX-bound servers export nothing.
	cfgNoIPFIX := &config.Config{
		Services: config.ServicesConfig{
			FlowMonitoring: &config.FlowMonitoringConfig{
				Version9: &config.NetFlowV9Config{},
			},
		},
		ForwardingOptions: cfg.ForwardingOptions,
	}
	if gotIPFIX, _ := collectCGNATCollectorTargets(cfgNoIPFIX); len(gotIPFIX) != 0 {
		t.Fatalf("expected 0 IPFIX targets when global VersionIPFIX is absent, got %+v", gotIPFIX)
	}
}

// TestNATAttributionExporterSourceBindAndSyslogSeverityDelivery20142 verifies
// end-to-end UDP delivery for #20142:
//  1. A collector with a non-local SourceAddress fails closed (never falls back
//     to an OS-picked source) and sends zero packets.
//  2. A collector with local SourceAddress 127.0.0.1 sends datagrams sourced
//     from 127.0.0.1.
//  3. A warning-only syslog host receives ONLY refusal records (pool-exhausted)
//     and NOT info lifecycle records (block-alloc), while an info host receives
//     both, and SentSyslog matches actual writes.
func TestNATAttributionExporterSourceBindAndSyslogSeverityDelivery20142(t *testing.T) {
	pcIPFIXGood, portIPFIXGood := listenUDP(t)
	defer pcIPFIXGood.Close()
	pcIPFIXBadSrc, portIPFIXBadSrc := listenUDP(t)
	defer pcIPFIXBadSrc.Close()
	pcSyslogWarn, portSyslogWarn := listenUDP(t)
	defer pcSyslogWarn.Close()
	pcSyslogInfo, portSyslogInfo := listenUDP(t)
	defer pcSyslogInfo.Close()

	exp := flowexport.NewNATAttributionExporter("fw-20142", 1, 64)
	defer exp.Close()

	exp.SetCollectorTargetsSync(
		[]flowexport.NATCollectorTarget{
			{Address: net.JoinHostPort("127.0.0.1", itoaSmall(portIPFIXGood)), SourceAddress: "127.0.0.1"},
			{Address: net.JoinHostPort("127.0.0.1", itoaSmall(portIPFIXBadSrc)), SourceAddress: "192.0.2.250"},
		},
		[]flowexport.NATCollectorTarget{
			{Address: net.JoinHostPort("127.0.0.1", itoaSmall(portSyslogWarn)), SourceAddress: "127.0.0.1", MinSeverity: logging.SyslogWarning},
			{Address: net.JoinHostPort("127.0.0.1", itoaSmall(portSyslogInfo)), SourceAddress: "127.0.0.1", MinSeverity: logging.SyslogInfo},
		},
	)

	if st := exp.Stats(); st.DialFailed != 1 {
		t.Fatalf("DialFailed = %d, want 1 for non-local source-address 192.0.2.250", st.DialFailed)
	}

	events := []flowexport.NATAttributionEvent{
		{
			Kind:         "block-alloc", // local0.info
			PoolName:     "cgnat",
			SubscriberIP: netip.MustParseAddr("100.64.0.1"),
			ExternalIP:   netip.MustParseAddr("198.51.100.1"),
			PortLow:      1024,
			PortHigh:     1087,
			Timestamp:    time.Now().UTC(),
		},
		{
			Kind:         "pool-exhausted", // local0.warning
			PoolName:     "cgnat",
			SubscriberIP: netip.MustParseAddr("100.64.0.2"),
			Timestamp:    time.Now().UTC(),
		},
	}

	ipfixSent, syslogSent := exp.FlushBatch(events)
	if ipfixSent == 0 {
		t.Fatal("expected IPFIX datagrams sent to good source-bound collector")
	}
	// Warn-only host receives 1 (pool-exhausted), info host receives 2 (both) => 3 actual writes.
	if syslogSent != 3 {
		t.Fatalf("syslogSent = %d, want 3 (1 to warning host + 2 to info host)", syslogSent)
	}
	if st := exp.Stats(); st.SentSyslog != 3 {
		t.Fatalf("Stats().SentSyslog = %d, want 3", st.SentSyslog)
	}

	drainMessages := func(pc *net.UDPConn) ([]string, []*net.UDPAddr) {
		var msgs []string
		var addrs []*net.UDPAddr
		buf := make([]byte, 4096)
		for {
			_ = pc.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
			n, raddr, err := pc.ReadFromUDP(buf)
			if err != nil {
				return msgs, addrs
			}
			msgs = append(msgs, string(buf[:n]))
			addrs = append(addrs, raddr)
		}
	}

	goodMsgs, goodAddrs := drainMessages(pcIPFIXGood)
	if len(goodMsgs) == 0 {
		t.Fatal("source-bound IPFIX collector received 0 packets")
	}
	for _, a := range goodAddrs {
		if !a.IP.Equal(net.IPv4(127, 0, 0, 1)) {
			t.Fatalf("IPFIX source IP = %v, want 127.0.0.1", a.IP)
		}
	}

	if badMsgs, _ := drainMessages(pcIPFIXBadSrc); len(badMsgs) != 0 {
		t.Fatalf("non-local source-bound IPFIX collector unexpectedly received %d packets", len(badMsgs))
	}

	warnMsgs, _ := drainMessages(pcSyslogWarn)
	if len(warnMsgs) != 1 || !strings.Contains(warnMsgs[0], "POOLEX") || strings.Contains(warnMsgs[0], "PBADD") {
		t.Fatalf("warning-only syslog host got %d messages (%q), want only 1 POOLEX message", len(warnMsgs), warnMsgs)
	}

	infoMsgs, _ := drainMessages(pcSyslogInfo)
	if len(infoMsgs) != 2 {
		t.Fatalf("info syslog host got %d messages, want 2 (PBADD + POOLEX)", len(infoMsgs))
	}
}
