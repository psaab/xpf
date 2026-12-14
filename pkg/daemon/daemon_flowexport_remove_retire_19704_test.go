package daemon

import (
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/logging"
)

func singleInstanceIPFIXConfig19704(instName string, port int, srcAddr string) *config.Config {
	return &config.Config{
		Services: config.ServicesConfig{
			FlowMonitoring: &config.FlowMonitoringConfig{
				VersionIPFIX: &config.NetFlowIPFIXConfig{
					Templates: map[string]*config.NetFlowIPFIXTemplate{
						"t": {Name: "t"},
					},
				},
			},
		},
		ForwardingOptions: config.ForwardingOptionsConfig{
			Sampling: &config.SamplingConfig{
				Instances: map[string]*config.SamplingInstance{
					instName: {
						Name:      instName,
						InputRate: 1,
						FamilyInet: &config.SamplingFamily{
							FlowServers: []*config.FlowServer{
								{
									Address:              "127.0.0.1",
									Port:                 port,
									Version:              config.FlowServerVersionIPFIX,
									VersionIPFIXTemplate: "t",
									SourceAddress:        srcAddr,
								},
							},
						},
					},
				},
			},
		},
	}
}

// TestRemovedGroupRetiredWhenAllReplacementsFail_19704 pins #19704:
// Instance A is running; a commit removes A and introduces only B whose source
// address is not yet local. A must be unpublished and retired immediately (no
// further telemetry reaches A), B's retry error/failedGroups stay recorded
// across repeated failed retries, and B starts cleanly once its source becomes
// available.
func TestRemovedGroupRetiredWhenAllReplacementsFail_19704(t *testing.T) {
	pcA, portA := listenUDP(t)
	defer pcA.Close()
	pcB, portB := listenUDP(t)
	defer pcB.Close()

	d := newFlowTestDaemon()
	t.Cleanup(d.stopFlowExportRetryLoop)
	t.Cleanup(d.stopIPFIXExporter)
	t.Cleanup(d.stopFlowExporter)

	// 1. Start instance A cleanly.
	cfgA := singleInstanceIPFIXConfig19704("inst-a", portA, "")
	if !d.reconcileFlowExporters(cfgA) {
		t.Fatal("initial reconcile for inst-a must succeed")
	}
	if b := d.ipfixFamily().bundle.Load(); b == nil || len(b.groups) != 1 || b.groups[0].ec.InstanceName != "inst-a" {
		t.Fatalf("inst-a not live: %+v", b)
	}

	// Drain initial startup template datagrams from pcA.
	drainUDP := func(pc interface {
		SetReadDeadline(time.Time) error
		Read([]byte) (int, error)
	}) int {
		buf := make([]byte, 2048)
		count := 0
		for {
			_ = pc.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
			if _, err := pc.Read(buf); err != nil {
				return count
			}
			count++
		}
	}
	_ = drainUDP(pcA)

	// 2. Replace A with B whose source address is non-local (constructor fails).
	cfgBFail := singleInstanceIPFIXConfig19704("inst-b", portB, "203.0.113.250")
	if !d.reconcileFlowExporters(cfgBFail) {
		t.Fatal("reconcile replacing A with failing B must report a change")
	}
	if b := d.ipfixFamily().bundle.Load(); b != nil && len(b.groups) != 0 {
		t.Fatalf("removed inst-a remained live in bundle after all-fail replacement: %+v", b.groups)
	}
	if d.IPFIXExportError() == nil {
		t.Fatal("failing inst-b error must be recorded")
	}
	if len(d.FlowExportFailedGroups()) == 0 {
		t.Fatal("failing inst-b must be in FlowExportFailedGroups")
	}

	// Drain any final close flush from A's retirement, then emit a new flow
	// close and verify A receives zero datagrams.
	_ = drainUDP(pcA)
	d.ipfixFamily().closeCallback(logging.EventRecord{
		Time: time.Now(), Type: "SESSION_CLOSE",
		SrcAddr: "10.0.0.1:12345", DstAddr: "198.51.100.1:443",
		ProtocolNum: 6, SessionPkts: 5, SessionBytes: 500,
	}, nil)
	if got := drainUDP(pcA); got != 0 {
		t.Fatalf("removed inst-a received %d UDP datagrams after removal, want 0", got)
	}

	// 3. Repeated failed retry keeps bundle empty and error surfaced.
	if !d.reconcileFlowExporters(cfgBFail) {
		t.Fatal("retry of failing inst-b should re-attempt (hasSet=false)")
	}
	if b := d.ipfixFamily().bundle.Load(); b != nil && len(b.groups) != 0 {
		t.Fatalf("bundle must remain empty on repeated failed retry: %+v", b.groups)
	}
	if d.IPFIXExportError() == nil {
		t.Fatal("error must remain recorded after repeated failed retry")
	}

	// 4. Eventual recovery of inst-b succeeds and publishes only inst-b.
	cfgBOK := singleInstanceIPFIXConfig19704("inst-b", portB, "127.0.0.1")
	if !d.reconcileFlowExporters(cfgBOK) {
		t.Fatal("recovery reconcile for inst-b must succeed")
	}
	b := d.ipfixFamily().bundle.Load()
	if b == nil || len(b.groups) != 1 || b.groups[0].ec.InstanceName != "inst-b" {
		t.Fatalf("recovered bundle = %+v, want only inst-b", b)
	}
	if err := d.IPFIXExportError(); err != nil {
		t.Fatalf("recovered error = %v, want nil", err)
	}
}
