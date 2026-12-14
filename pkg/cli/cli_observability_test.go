package cli

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/cmdtree"
	"github.com/psaab/xpf/pkg/dataplane"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
)

type fakeCLIObsDP struct {
	*dataplane.Manager
	lastTraceAction   string
	lastTraceReq      dpuserspace.TraceControlRequest
	lastProfileAction string
	lastProfileReq    dpuserspace.ProfileControlRequest
}

func (f *fakeCLIObsDP) CaptureStart(req dpuserspace.CaptureControlRequest) (*dpuserspace.CaptureControlResponse, error) {
	return &dpuserspace.CaptureControlResponse{SessionID: 5, Armed: true}, nil
}

func (f *fakeCLIObsDP) CaptureDrain(sessionID uint64, drainMax uint32) (*dpuserspace.CaptureControlResponse, error) {
	return &dpuserspace.CaptureControlResponse{SessionID: sessionID, Armed: false}, nil
}

func (f *fakeCLIObsDP) CaptureStop(sessionID uint64) (*dpuserspace.CaptureControlResponse, error) {
	return &dpuserspace.CaptureControlResponse{SessionID: sessionID, Armed: false}, nil
}

func (f *fakeCLIObsDP) TraceControl(action string, req dpuserspace.TraceControlRequest) (*dpuserspace.TraceControlResponse, error) {
	f.lastTraceAction = action
	f.lastTraceReq = req
	return &dpuserspace.TraceControlResponse{
		SessionID:       9,
		Armed:           action == "start",
		MaxPackets:      req.MaxPackets,
		CapturedPackets: 1,
		Records: []dpuserspace.TraceRecordWire{{
			Seq:              1,
			IngressInterface: "ge-0/0/0",
			IngressZone:      "trust",
			EgressInterface:  "ge-0/0/1",
			EgressZone:       "untrust",
			Protocol:         6,
			PktLen:           128,
			SrcIP:            "10.0.1.5",
			DstIP:            "198.51.100.10",
			SrcPort:          40000,
			DstPort:          443,
			NATApplied:       true,
			NATKind:          "snat",
			NATSrcIP:         "203.0.113.1",
			NATDstIP:         "198.51.100.10",
			NATSrcPort:       50001,
			NATDstPort:       443,
			PolicyID:         11,
			Verdict:          "forward",
			Stages: []dpuserspace.TraceStageWire{
				{Stage: "ingress", Outcome: "pass"},
				{Stage: "nat", Outcome: "applied"},
				{Stage: "egress_tx", Outcome: "pass"},
			},
		}},
	}, nil
}

func (f *fakeCLIObsDP) ProfileControl(action string, req dpuserspace.ProfileControlRequest) (*dpuserspace.ProfileControlResponse, error) {
	f.lastProfileAction = action
	f.lastProfileReq = req
	return &dpuserspace.ProfileControlResponse{
		Armed:                 action == "start",
		Stride:                16,
		ClockSource:           "tsc",
		Unit:                  "tsc-cycles",
		TSCGHz:                2.5,
		BracketOverheadCycles: 20,
		TotalCyclesPerPkt:     45.0,
		TotalNsPerPkt:         18.0,
		Stages: []dpuserspace.ProfileStageWire{{
			Stage:        "session_lookup",
			CyclesPerPkt: 25.0,
			NsPerPkt:     10.0,
			CPUSharePct:  55.6,
			Packets:      1000,
			Calls:        64,
		}},
	}, nil
}

func TestParseDataplaneCaptureArgsAndFilter(t *testing.T) {
	parsed, err := parseDataplaneCaptureArgs([]string{
		"interface", "ge-0/0/0", "dataplane", "direction", "tunnel-inner",
		"snaplen", "512", "count", "20", "timeout", "15", "format", "pcapng",
		"matching", "tcp", "src", "10.0.1.0/24", "dst-port", "443",
	})
	if err != nil {
		t.Fatalf("parseDataplaneCaptureArgs: %v", err)
	}
	if parsed.iface != "ge-0/0/0" || parsed.direction != "tunnel-inner" || parsed.snaplen != 512 || parsed.count != 20 || parsed.timeoutSecs != 15 || parsed.format != "pcapng" {
		t.Fatalf("unexpected parsed args: %+v", parsed)
	}
	var req dpuserspace.CaptureControlRequest
	if err := applyMatchingFilterTokens(&req, parsed.matching); err != nil {
		t.Fatalf("applyMatchingFilterTokens: %v", err)
	}
	if req.Protocol != "tcp" || req.SrcPrefix != "10.0.1.0/24" || req.DstPort != 443 {
		t.Fatalf("unexpected capture request filter: %+v", req)
	}
}

func TestCLIObservabilityPacketTraceAndProfileFormatting(t *testing.T) {
	dp := &fakeCLIObsDP{Manager: dataplane.New()}
	c := &CLI{dp: dp}

	if err := c.handleRequestSecurityPacketTrace([]string{
		"start", "protocol", "tcp", "source-prefix", "10.0.1.0/24", "destination-port", "443", "count", "32", "timeout", "20",
	}); err != nil {
		t.Fatalf("handleRequestSecurityPacketTrace start: %v", err)
	}
	if dp.lastTraceAction != "start" || dp.lastTraceReq.Protocol != "tcp" || dp.lastTraceReq.DstPort != 443 || dp.lastTraceReq.MaxPackets != 32 {
		t.Fatalf("unexpected trace request: action=%q req=%+v", dp.lastTraceAction, dp.lastTraceReq)
	}

	var traceBuf bytes.Buffer
	resp, _ := dp.TraceControl("status", dpuserspace.TraceControlRequest{})
	formatPacketTraceOutput(&traceBuf, resp)
	out := traceBuf.String()
	for _, want := range []string{"Pre-NAT : 10.0.1.5:40000 -> 198.51.100.10:443", "Post-NAT: 203.0.113.1:50001 -> 198.51.100.10:443", "ingress:pass -> nat:applied -> egress_tx:pass"} {
		if !strings.Contains(out, want) {
			t.Fatalf("trace output missing %q:\n%s", want, out)
		}
	}

	if err := c.handleRequestDataplane([]string{"profile", "start", "stride", "16", "timeout", "30", "reset"}); err != nil {
		t.Fatalf("handleRequestDataplane start: %v", err)
	}
	if dp.lastProfileAction != "start" || dp.lastProfileReq.Stride != 16 || !dp.lastProfileReq.Reset {
		t.Fatalf("unexpected profile request: action=%q req=%+v", dp.lastProfileAction, dp.lastProfileReq)
	}

	var profBuf bytes.Buffer
	presp, _ := dp.ProfileControl("status", dpuserspace.ProfileControlRequest{})
	formatDataplaneProfileOutput(&profBuf, presp)
	pout := profBuf.String()
	if !strings.Contains(pout, "session_lookup") || !strings.Contains(pout, "25.00") {
		t.Fatalf("profile output missing expected stage row:\n%s", pout)
	}
}

func TestHasDataplaneMonitorFlagAndCmdtreeOperationalGate(t *testing.T) {
	// Must NOT misfire on an interface literally named `dataplane` or filter values.
	if hasDataplaneMonitorFlag([]string{"interface", "dataplane", "count", "10"}) {
		t.Fatalf("interface value 'dataplane' must not trigger dataplane mode")
	}
	if hasDataplaneMonitorFlag([]string{"interface", "ge-0/0/0", "matching", "host", "dataplane"}) {
		t.Fatalf("matching filter token 'dataplane' must not trigger dataplane mode")
	}
	// Must recognize unambiguous abbreviation `data` as an option keyword.
	if !hasDataplaneMonitorFlag([]string{"interface", "ge-0/0/0", "data", "direction", "rx"}) {
		t.Fatalf("abbreviated 'data' option must trigger dataplane mode")
	}

	// Verify cmdtree.ValidateOperationalGate accepts all new operational commands.
	validLines := [][]string{
		{"monitor", "traffic", "interface", "ge-0/0/0", "dataplane", "direction", "rx", "snaplen", "256", "count", "10", "timeout", "5", "format", "pcapng"},
		{"request", "security", "packet-trace", "start", "interface", "ge-0/0/0", "protocol", "tcp", "count", "32", "timeout", "30"},
		{"request", "security", "packet-trace", "stop"},
		{"show", "security", "packet-trace"},
		{"request", "dataplane", "profile", "start", "stride", "16", "timeout", "30", "reset"},
		{"request", "dataplane", "profile", "stop"},
		{"request", "dataplane", "profile", "reset"},
		{"show", "dataplane", "profile"},
	}
	for _, words := range validLines {
		if err := cmdtree.ValidateOperationalGate(words); err != nil {
			t.Errorf("ValidateOperationalGate(%v) unexpected error: %v", words, err)
		}
	}
}

type scriptedDrainObsDP struct {
	fakeCLIObsDP
	responses []*dpuserspace.CaptureControlResponse
	calls     int
}

func (s *scriptedDrainObsDP) CaptureDrain(sessionID uint64, drainMax uint32) (*dpuserspace.CaptureControlResponse, error) {
	s.calls++
	if s.calls > len(s.responses) {
		return nil, errors.New("capture session already released")
	}
	return s.responses[s.calls-1], nil
}

func TestStreamDataplaneCaptureLoopFinalNonemptyTimeoutAndBacklog19680(t *testing.T) {
	pkt := dpuserspace.CapturePacketWire{
		TsSec: 1700000000, TsNsec: 1, Ifindex: 5, Interface: "ge-0/0/0",
		Direction: "rx", LinkType: dpuserspace.LinkTypeEthernet, OrigLen: 64, DataHex: "00",
	}

	// Case 1: Timeout below count=10 delivers final 1-packet batch with
	// Armed=false and PendingPackets=0. Loop must terminate cleanly without
	// issuing a second poll into the released session.
	dp1 := &scriptedDrainObsDP{
		responses: []*dpuserspace.CaptureControlResponse{{
			SessionID:      5,
			Armed:          false,
			CapturedTotal:  1,
			PendingPackets: 0,
			Packets:        []dpuserspace.CapturePacketWire{pkt},
		}},
	}
	written := 0
	err := streamDataplaneCaptureLoop(
		context.Background(),
		dp1,
		5,
		dataplaneCaptureArgs{count: 10, format: "pcapng"},
		func(dpuserspace.CapturePacketWire) error {
			written++
			return nil
		},
	)
	if err != nil {
		t.Fatalf("final nonempty timeout drain failed: %v", err)
	}
	if written != 1 || dp1.calls != 1 {
		t.Fatalf("got written=%d calls=%d, want 1, 1", written, dp1.calls)
	}

	// Case 2: Multi-drain backlog after timeout (PendingPackets > 0 on batch 1,
	// 0 on batch 2) must drain all packets without truncating or failing.
	dp2 := &scriptedDrainObsDP{
		responses: []*dpuserspace.CaptureControlResponse{
			{
				SessionID:      6,
				Armed:          false,
				CapturedTotal:  3,
				PendingPackets: 1,
				Packets:        []dpuserspace.CapturePacketWire{pkt, pkt},
			},
			{
				SessionID:      6,
				Armed:          false,
				CapturedTotal:  3,
				PendingPackets: 0,
				Packets:        []dpuserspace.CapturePacketWire{pkt},
			},
		},
	}
	written = 0
	err = streamDataplaneCaptureLoop(
		context.Background(),
		dp2,
		6,
		dataplaneCaptureArgs{count: 10, format: "pcapng"},
		func(dpuserspace.CapturePacketWire) error {
			written++
			return nil
		},
	)
	if err != nil {
		t.Fatalf("multi-drain timeout backlog failed: %v", err)
	}
	if written != 3 || dp2.calls != 2 {
		t.Fatalf("got written=%d calls=%d, want 3, 2", written, dp2.calls)
	}

	// Case 3: Armed=false with empty Packets but PendingPackets > 0 (disarm-window race)
	// must NOT terminate prematurely before draining the trailing packet.
	dp3 := &scriptedDrainObsDP{
		responses: []*dpuserspace.CaptureControlResponse{
			{
				SessionID:      7,
				Armed:          false,
				CapturedTotal:  1,
				PendingPackets: 1,
				Packets:        nil,
			},
			{
				SessionID:      7,
				Armed:          false,
				CapturedTotal:  1,
				PendingPackets: 0,
				Packets:        []dpuserspace.CapturePacketWire{pkt},
			},
		},
	}
	written = 0
	err = streamDataplaneCaptureLoop(
		context.Background(),
		dp3,
		7,
		dataplaneCaptureArgs{count: 10, format: "pcapng"},
		func(dpuserspace.CapturePacketWire) error {
			written++
			return nil
		},
	)
	if err != nil {
		t.Fatalf("empty-pending-race drain failed: %v", err)
	}
	if written != 1 || dp3.calls != 2 {
		t.Fatalf("got written=%d calls=%d, want 1, 2", written, dp3.calls)
	}
}
