package daemon

import (
	"context"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/cluster"
	"github.com/psaab/xpf/pkg/config"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
)

func TestCGNATUserspaceManagerUnwrapAndAuditUnavailable19581(t *testing.T) {
	d := &Daemon{}

	// Seat 3 #2: when dataplane is not armed / unavailable, AuditNATConsistency
	// MUST return (nil, nil) — NEVER a false Consistent=true report!
	rep, err := d.AuditNATConsistency()
	if err != nil {
		t.Fatalf("AuditNATConsistency err=%v want nil", err)
	}
	if rep != nil {
		t.Fatalf("AuditNATConsistency=%+v want nil when userspace dataplane unavailable", rep)
	}

	// Seat 2 #8: userspaceManagerForCGNAT MUST unwrap *LegacyDataPlaneAdapter
	// (the exact wrapper dpuserspace.Boot() publishes in production).
	mgr := &dpuserspace.Manager{}
	adapter := dpuserspace.NewLegacyDataPlaneAdapter(mgr)
	d.setDataplane(adapter)
	// Disarmed -> still nil.
	if got := d.userspaceManagerForCGNAT(); got != nil {
		t.Fatalf("disarmed daemon returned manager %p, want nil", got)
	}
	d.dataplaneArmed.Store(true)
	if got := d.userspaceManagerForCGNAT(); got != mgr {
		t.Fatalf("armed LegacyDataPlaneAdapter unwrap = %p, want %p", got, mgr)
	}

	// Seat 2 #11: IPv6 flow-server addresses must use net.JoinHostPort brackets.
	cfg := &config.Config{
		Services: config.ServicesConfig{
			FlowMonitoring: &config.FlowMonitoringConfig{
				VersionIPFIX: &config.NetFlowIPFIXConfig{},
			},
		},
		ForwardingOptions: config.ForwardingOptionsConfig{
			Sampling: &config.SamplingConfig{
				Instances: map[string]*config.SamplingInstance{
					"cgnat": {
						FamilyInet: &config.SamplingFamily{
							FlowServers: []*config.FlowServer{{Address: "192.0.2.10", Port: 4739}},
						},
						FamilyInet6: &config.SamplingFamily{
							FlowServers: []*config.FlowServer{{Address: "2001:db8::10", Port: 4739}},
						},
					},
				},
			},
		},
		System: config.SystemConfig{
			Syslog: &config.SystemSyslogConfig{
				Hosts: []*config.SyslogHostConfig{{Address: "2001:db8::20", Port: 514}},
			},
		},
	}
	ipfix, syslog := collectCGNATFlowServerAddrs(cfg)
	if len(ipfix) != 2 || ipfix[0] != "192.0.2.10:4739" || ipfix[1] != "[2001:db8::10]:4739" {
		t.Fatalf("unexpected IPFIX targets: %v", ipfix)
	}
	if len(syslog) != 1 || syslog[0] != "[2001:db8::20]:514" {
		t.Fatalf("unexpected syslog targets: %v", syslog)
	}

	// Seat 2 #13: TestNATLogging refuses cleanly during shutdown.
	d.cgnatShuttingDown.Store(true)
	if _, err := d.TestNATLogging(); err == nil {
		t.Fatal("expected error from TestNATLogging when shutting down")
	}
}

func TestCGNATLoopsStartConsumeAndStopCleanly19581(t *testing.T) {
	// Seats 2 & 3 #7: startCGNATLoops must launch loops, drain pbaImportCh and
	// pbaSyncNudgeCh without blocking, and exit cleanly on stopCGNAT().
	d := &Daemon{}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	d.startCGNATLoops(ctx)
	d.cgnatMu.Lock()
	done := d.cgnatLoopDone
	d.cgnatMu.Unlock()
	if done == nil {
		t.Fatal("startCGNATLoops did not initialize cgnatLoopDone")
	}

	ss := &cluster.SessionSync{}
	d.wirePBABlockLeaseCallbacks(ss)
	if ss.OnPBABlockLeasesReceived == nil {
		t.Fatal("wirePBABlockLeaseCallbacks did not register OnPBABlockLeasesReceived")
	}
	ss.OnPBABlockLeasesReceived([]dpuserspace.PBABlockSyncWire{{
		PoolName:     "cgnat",
		SubscriberIP: "100.64.0.10",
		ExternalIP:   "203.0.113.10",
		PortLow:      1024,
		PortHigh:     1087,
		Generation:   1,
		State:        1,
	}})
	d.nudgePBABlockLeaseSync()

	// Wait briefly for the loop goroutine to drain both buffered channels.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		importCh, nudgeCh := d.ensureCGNATChannels()
		if len(importCh) == 0 && len(nudgeCh) == 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	importCh, nudgeCh := d.ensureCGNATChannels()
	if len(importCh) != 0 || len(nudgeCh) != 0 {
		t.Fatalf("channels not consumed: import=%d nudge=%d", len(importCh), len(nudgeCh))
	}

	d.stopCGNAT()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("cgnatLoopDone did not close after stopCGNAT")
	}
}
