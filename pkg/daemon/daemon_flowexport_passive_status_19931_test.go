package daemon

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/flowexport"
	"github.com/psaab/xpf/pkg/grpcapi"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
)

// TestDaemonFlowCollectorHealthPassiveInventoryStates19931 pins #19931:
// passive collector status (FlowCollectorHealth -> CLI & gRPC statistics) must
// distinguish unconfigured/absent, cold all-failed constructors, and mixed
// live+failed populations WITHOUT invoking TestFlowExport or sending any UDP
// packets.
func TestDaemonFlowCollectorHealthPassiveInventoryStates19931(t *testing.T) {
	d := newFlowTestDaemon()
	t.Cleanup(d.stopFlowExportRetryLoop)
	t.Cleanup(d.stopIPFIXExporter)
	t.Cleanup(d.stopFlowExporter)

	showRemoteStats := func() string {
		t.Helper()
		gs := grpcapi.NewServer("", grpcapi.Config{FlowCollectorHealthFn: d.FlowCollectorHealth})
		resp, err := gs.ShowText(context.Background(), &pb.ShowTextRequest{Topic: "flow-monitoring-statistics"})
		if err != nil {
			t.Fatalf("gRPC ShowText(flow-monitoring-statistics) error: %v", err)
		}
		return resp.Output
	}

	// 1. Absent / unconfigured -> empty slice and "No flow export configured".
	if got := d.FlowCollectorHealth(); len(got) != 0 {
		t.Fatalf("unconfigured FlowCollectorHealth = %+v, want empty", got)
	}
	if out := showRemoteStats(); strings.TrimSpace(out) != "No flow export configured" {
		t.Fatalf("unconfigured remote stats = %q, want No flow export configured", out)
	}

	// 2. Cold all-failed constructor (RFC 5737 non-local bind address).
	coldFailCfg := &config.Config{
		Services: config.ServicesConfig{
			FlowMonitoring: &config.FlowMonitoringConfig{
				VersionIPFIX: &config.NetFlowIPFIXConfig{
					Templates: map[string]*config.NetFlowIPFIXTemplate{
						"t-fail": {Name: "t-fail"},
					},
				},
			},
		},
		ForwardingOptions: config.ForwardingOptionsConfig{
			Sampling: &config.SamplingConfig{
				Instances: map[string]*config.SamplingInstance{
					"ha-sec": {
						Name:      "ha-sec",
						InputRate: 1,
						FamilyInet: &config.SamplingFamily{
							FlowServers: []*config.FlowServer{
								{
									Address:              "127.0.0.1",
									Port:                 4739,
									Version:              config.FlowServerVersionIPFIX,
									VersionIPFIXTemplate: "t-fail",
									SourceAddress:        "203.0.113.250",
								},
							},
						},
					},
				},
			},
		},
	}
	d.reconcileFlowExporters(coldFailCfg)

	coldHealth := d.FlowCollectorHealth()
	if len(coldHealth) != 1 {
		t.Fatalf("cold-fail FlowCollectorHealth len = %d, want 1 (%+v)", len(coldHealth), coldHealth)
	}
	if !coldHealth[0].BuildFailed || coldHealth[0].Healthy || coldHealth[0].LastError == "" || coldHealth[0].Family != "inet" {
		t.Fatalf("cold-fail entry = %+v, want BuildFailed=true Healthy=false Family=inet non-empty LastError", coldHealth[0])
	}
	coldOut := showRemoteStats()
	if strings.Contains(coldOut, "No flow export configured") {
		t.Fatalf("cold-fail passive stats falsely reported unconfigured:\n%s", coldOut)
	}
	for _, want := range []string{"127.0.0.1:4739 (ipfix) family inet", "source 203.0.113.250", "BUILD FAILED", "Last error:"} {
		if !strings.Contains(coldOut, want) {
			t.Fatalf("cold-fail passive stats missing %q:\n%s", want, coldOut)
		}
	}

	// 3. Mixed: one live UDP collector + one unbuilt failed collector.
	// Verify passive reads send ZERO packets to the live UDP collector.
	pc, port := listenUDP(t)
	defer pc.Close()

	mixedCfg := &config.Config{
		Services: config.ServicesConfig{
			FlowMonitoring: &config.FlowMonitoringConfig{
				VersionIPFIX: &config.NetFlowIPFIXConfig{
					Templates: map[string]*config.NetFlowIPFIXTemplate{
						"t-ok":   {Name: "t-ok"},
						"t-fail": {Name: "t-fail"},
					},
				},
			},
		},
		ForwardingOptions: config.ForwardingOptionsConfig{
			Sampling: &config.SamplingConfig{
				Instances: map[string]*config.SamplingInstance{
					"s-mix": {
						Name:      "s-mix",
						InputRate: 1,
						FamilyInet: &config.SamplingFamily{
							FlowServers: []*config.FlowServer{
								{
									Address:              "127.0.0.1",
									Port:                 port,
									Version:              config.FlowServerVersionIPFIX,
									VersionIPFIXTemplate: "t-ok",
								},
								{
									Address:              "127.0.0.1",
									Port:                 4739,
									Version:              config.FlowServerVersionIPFIX,
									VersionIPFIXTemplate: "t-fail",
									SourceAddress:        "203.0.113.250",
								},
							},
						},
					},
				},
			},
		},
	}
	d.reconcileFlowExporters(mixedCfg)

	// Drain any initial startup template datagram emitted by exporter startup,
	// then verify passive reads emit ZERO additional packets.
	drainUDP := func() int {
		n := 0
		buf := make([]byte, 2048)
		for {
			_ = pc.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
			_, _, err := pc.ReadFrom(buf)
			if err != nil {
				if ne, ok := err.(net.Error); ok && ne.Timeout() {
					return n
				}
				return n
			}
			n++
		}
	}
	_ = drainUDP()

	mixHealth := d.FlowCollectorHealth()
	if len(mixHealth) != 2 {
		t.Fatalf("mixed FlowCollectorHealth len = %d, want 2 (%+v)", len(mixHealth), mixHealth)
	}
	var liveEntry, failEntry *flowexport.ExporterCollectorHealth
	for i := range mixHealth {
		if mixHealth[i].BuildFailed {
			failEntry = &mixHealth[i]
		} else {
			liveEntry = &mixHealth[i]
		}
	}
	if liveEntry == nil || failEntry == nil {
		t.Fatalf("mixed FlowCollectorHealth must contain both live and build-failed entries: %+v", mixHealth)
	}
	attemptsBefore := liveEntry.WriteAttempts

	mixOut := showRemoteStats()
	for _, want := range []string{"template t-ok", "State:          up", "template t-fail", "State:          BUILD FAILED"} {
		if !strings.Contains(mixOut, want) {
			t.Fatalf("mixed passive stats missing %q:\n%s", want, mixOut)
		}
	}
	if gotPkts := drainUDP(); gotPkts != 0 {
		t.Fatalf("passive collector status read sent %d UDP packet(s), want 0", gotPkts)
	}
	for _, h := range d.FlowCollectorHealth() {
		if !h.BuildFailed && h.WriteAttempts != attemptsBefore {
			t.Fatalf("passive status read mutated WriteAttempts %d -> %d", attemptsBefore, h.WriteAttempts)
		}
	}

	// 4. Removing flow export clears failed collectors too.
	d.reconcileFlowExporters(&config.Config{})
	if got := d.FlowCollectorHealth(); len(got) != 0 {
		t.Fatalf("after removal FlowCollectorHealth = %+v, want empty", got)
	}
	if out := showRemoteStats(); strings.TrimSpace(out) != "No flow export configured" {
		t.Fatalf("after removal stats = %q, want No flow export configured", out)
	}
}
