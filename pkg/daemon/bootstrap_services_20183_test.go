package daemon

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/lldp"
	"github.com/psaab/xpf/pkg/pcp"
	"github.com/psaab/xpf/pkg/rpm"
	"github.com/psaab/xpf/pkg/snmp"
	"github.com/psaab/xpf/pkg/tailscale"
)

// TestBootstrapRollbackStopsAndAllowsRestartOfAbandonedServices20183 pins that
// withdrawAbandonedServicesForBootstrap tears down SNMP, PCP, BMP, native
// Tailscale, LLDP, and RPM probes started by an abandoned first confirmed
// commit without latching permanent shutdown, so a subsequent corrected commit
// restarts every owner cleanly in the same process.
func TestBootstrapRollbackStopsAndAllowsRestartOfAbandonedServices20183(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	snmpStarted := 0
	d := &Daemon{
		daemonCtx:        ctx,
		snmpBootReady:    true,
		snmpBootsPath:    filepath.Join(t.TempDir(), "engineboots"),
		snmpEngineIDPath: filepath.Join(t.TempDir(), "snmp-engine-id"),
		snmpServe: func(sctx context.Context, _ *snmp.Agent, ready chan<- error) {
			snmpStarted++
			ready <- nil
			<-sctx.Done()
		},
		lldpMgr: lldp.New(),
		rpm:     rpm.New(),
	}
	t.Cleanup(d.teardownSNMP)

	// 1. Start SNMP.
	snmpCfg := snmpEnabledConfig()
	if !d.reconcileSNMP(snmpCfg) || d.snmpAgent == nil {
		t.Fatal("premise: SNMP agent did not start")
	}

	// 2. Start PCP (in-memory server without requiring privileged sockets).
	d.pcpSrv = pcp.New(pcp.Config{}, nil, time.Now())

	// 3. Start BMP listener on ephemeral loopback port.
	bmpCfg := &config.Config{
		RoutingOptions: config.RoutingOptionsConfig{
			BMP: &config.BMPConfig{
				Listen: "127.0.0.1:0",
			},
		},
	}
	d.reconcileBMPAndForwarding(bmpCfg)
	d.bmpMu.Lock()
	bmpStarted := d.bmpSrv != nil
	d.bmpMu.Unlock()
	if !bmpStarted {
		t.Fatal("premise: BMP listener did not start")
	}

	// 4. Attach a native Tailscale controller with active transport.
	tsCtrl := tailscale.NewController()
	d.tailscale = tsCtrl
	d.getOrCreateTailscaleTransport()
	if _, ok := tailscaleUDPTransports.Load(d); !ok {
		t.Fatal("premise: Tailscale transport did not initialize")
	}

	// 5. Mark LLDP applied so reconcileLLDP(&config.Config{}) drives Stop().
	d.lldpApplyInit = true
	d.lldpApplied = &lldp.LLDPConfig{Interval: 30}

	// 6. Start an RPM probe.
	rpmCfg := &config.Config{
		Services: config.ServicesConfig{
			RPM: &config.RPMConfig{
				Probes: map[string]*config.RPMProbe{
					"owner1": {
						Name: "owner1",
						Tests: map[string]*config.RPMTest{
							"t1": {
								Name:          "t1",
								Target:        "127.0.0.1",
								ProbeType:     "icmp-ping",
								ProbeInterval: 60,
								TestInterval:  60,
								ProbeCount:    1,
							},
						},
					},
				},
			},
		},
	}
	d.reconcileRPM(rpmCfg)
	if len(d.rpm.Results()) == 0 {
		t.Fatal("premise: RPM probe did not register")
	}

	// Execute bootstrap rollback withdrawal.
	steps := d.withdrawAbandonedServicesForBootstrap()
	for _, st := range steps {
		if st.err != nil {
			t.Fatalf("unexpected bootstrap teardown error on %s: %v", st.name, st.err)
		}
	}

	// Assert all 6 owners stopped cleanly without permanent shutdown latches.
	if d.snmpAgent != nil {
		t.Fatal("SNMP agent stayed running after bootstrap rollback")
	}
	d.pcpMu.Lock()
	pcpStillRunning := d.pcpSrv != nil || d.pcpLn != nil
	d.pcpMu.Unlock()
	if pcpStillRunning || d.pcpShuttingDown.Load() {
		t.Fatalf("PCP not cleanly stopped/restartable: running=%v shuttingDown=%v", pcpStillRunning, d.pcpShuttingDown.Load())
	}
	d.bmpMu.Lock()
	bmpStillRunning := d.bmpSrv != nil
	d.bmpMu.Unlock()
	if bmpStillRunning || d.bmpShuttingDown.Load() {
		t.Fatalf("BMP not cleanly stopped/restartable: running=%v shuttingDown=%v", bmpStillRunning, d.bmpShuttingDown.Load())
	}
	d.tailscaleMu.Lock()
	tsStoppedLatch := d.tailscaleStopped
	d.tailscaleMu.Unlock()
	_, tsTransportPresent := tailscaleUDPTransports.Load(d)
	if tsStoppedLatch || tsTransportPresent {
		t.Fatalf("Tailscale not cleanly stopped/restartable: latched=%v transportPresent=%v", tsStoppedLatch, tsTransportPresent)
	}
	if d.lldpApplied != nil {
		t.Fatalf("LLDP applied config not cleared after bootstrap rollback: %+v", d.lldpApplied)
	}
	if got := d.rpm.Results(); len(got) != 0 {
		t.Fatalf("RPM probes still active after bootstrap rollback: %+v", got)
	}

	// Assert a subsequent corrected commit restarts SNMP, BMP, and RPM in the same process.
	if !d.reconcileSNMP(snmpCfg) || d.snmpAgent == nil || snmpStarted != 2 {
		t.Fatalf("SNMP did not restart on post-rollback commit (started=%d agent=%v)", snmpStarted, d.snmpAgent)
	}
	d.reconcileBMPAndForwarding(bmpCfg)
	d.bmpMu.Lock()
	bmpRestarted := d.bmpSrv != nil
	if d.bmpSrv != nil {
		_ = d.bmpSrv.Close()
		d.bmpSrv = nil
	}
	d.bmpMu.Unlock()
	if !bmpRestarted {
		t.Fatal("BMP listener did not restart on post-rollback commit")
	}
	d.reconcileRPM(rpmCfg)
	if len(d.rpm.Results()) == 0 {
		t.Fatal("RPM probes did not restart on post-rollback commit")
	}
	d.reconcileRPM(&config.Config{})
}
