package daemon

import (
	"context"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/flowexport"
	"github.com/psaab/xpf/pkg/grpcapi"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
)

// TestDaemonTestFlowExportDistinguishesUnconfiguredColdFailedAndMixed_19706
// pins #19706:
//   - zero configured groups returns empty results (CLI/gRPC say "No flow export collectors configured")
//   - cold all-failed constructor returns failed group result(s) with constructor error
//   - mixed live + failed groups returns both the live test result and the unbuilt failure
//
// Verified across Daemon.TestFlowExport, REST, gRPC, and shared CLI formatter.
func TestDaemonTestFlowExportDistinguishesUnconfiguredColdFailedAndMixed_19706(t *testing.T) {
	d := newFlowTestDaemon()
	t.Cleanup(d.stopFlowExportRetryLoop)
	t.Cleanup(d.stopIPFIXExporter)
	t.Cleanup(d.stopFlowExporter)

	// 1. Zero configured -> empty slice.
	res0, err := d.TestFlowExport()
	if err != nil {
		t.Fatalf("unconfigured TestFlowExport error: %v", err)
	}
	if len(res0) != 0 {
		t.Fatalf("unconfigured TestFlowExport = %+v, want empty", res0)
	}

	// 2. Cold all-failed: bind to a non-local RFC 5737 source address so the constructor fails.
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
									SourceAddress:        "203.0.113.250", // not local -> bind failure
								},
							},
						},
					},
				},
			},
		},
	}
	d.reconcileFlowExporters(coldFailCfg)

	resCold, err := d.TestFlowExport()
	if err != nil {
		t.Fatalf("cold-fail TestFlowExport error: %v", err)
	}
	if len(resCold) != 1 {
		t.Fatalf("cold-fail TestFlowExport len = %d, want 1 (%+v)", len(resCold), resCold)
	}
	if resCold[0].Sent || resCold[0].EffectiveStatus() != "failed" || resCold[0].Error == "" || resCold[0].Collectors != 1 {
		t.Fatalf("cold-fail result = %+v, want Sent=false Status=failed Collectors=1 non-empty Error", resCold[0])
	}
	line := flowexport.FormatTestExportResultLine(resCold[0])
	if !strings.Contains(line, "status=failed (") {
		t.Fatalf("CLI line = %q, want status=failed (...)", line)
	}

	// Verify gRPC SystemAction("flow-export-test") reports the failure instead of "No flow export collectors configured".
	gs := grpcapi.NewServer("", grpcapi.Config{FlowExportTestFn: d.TestFlowExport})
	resp, err := gs.SystemAction(context.Background(), &pb.SystemActionRequest{Action: "flow-export-test"})
	if err != nil {
		t.Fatalf("gRPC SystemAction error: %v", err)
	}
	if strings.Contains(resp.Message, "No flow export collectors configured") || !strings.Contains(resp.Message, "status=failed") {
		t.Fatalf("gRPC cold-fail message = %q, want status=failed", resp.Message)
	}

	// Verify unconfigured gRPC reports "No flow export collectors configured" (distinct from cold-fail).
	dEmpty := newFlowTestDaemon()
	gsEmpty := grpcapi.NewServer("", grpcapi.Config{FlowExportTestFn: dEmpty.TestFlowExport})
	respEmpty, err := gsEmpty.SystemAction(context.Background(), &pb.SystemActionRequest{Action: "flow-export-test"})
	if err != nil {
		t.Fatalf("gRPC unconfigured SystemAction error: %v", err)
	}
	if respEmpty.Message != "No flow export collectors configured" {
		t.Fatalf("gRPC unconfigured message = %q, want No flow export collectors configured", respEmpty.Message)
	}

	// 3. Mixed: one live group + one failed group.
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

	resMix, err := d.TestFlowExport()
	if err != nil {
		t.Fatalf("mixed TestFlowExport error: %v", err)
	}
	if len(resMix) != 2 {
		t.Fatalf("mixed TestFlowExport len = %d, want 2 (%+v)", len(resMix), resMix)
	}
	var sawSent, sawFailed bool
	for _, r := range resMix {
		switch r.EffectiveStatus() {
		case "sent":
			sawSent = true
		case "failed":
			if r.Error != "" {
				sawFailed = true
			}
		}
	}
	if !sawSent || !sawFailed {
		t.Fatalf("mixed results must include both live sent and unbuilt failed: %+v", resMix)
	}
}
