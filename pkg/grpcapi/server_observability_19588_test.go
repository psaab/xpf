package grpcapi

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/flowexport"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
	"github.com/psaab/xpf/pkg/nicstats"
)

func TestShowTextInterfacesRates_19588(t *testing.T) {
	var gotWindow time.Duration
	s := NewServer("", Config{
		RatesFn: func(window time.Duration, iface string) RatesSnapshot {
			gotWindow = window
			step := 1
			if window > 10*time.Minute {
				step = 60
			}
			return RatesSnapshot{
				Sampled: true,
				Window:  window.String(),
				StepSec: step,
				Total: []RateSample{
					{Time: 100, RxBps: 2_000_000, TxBps: 1_000_000, RxPps: 2000, TxPps: 1000, DropPps: 1, ActiveSessions: 45},
				},
				Interfaces: map[string][]RateSample{
					"ge-0/0/0": {
						{Time: 100, RxBps: 2_000_000, TxBps: 1_000_000, RxPps: 2000, TxPps: 1000, DropPps: 1},
					},
				},
			}
		},
	})

	resp, err := s.ShowText(context.Background(), &pb.ShowTextRequest{Topic: "interfaces-rates"})
	if err != nil {
		t.Fatalf("ShowText(interfaces-rates): %v", err)
	}
	if gotWindow != 10*time.Minute {
		t.Errorf("default window = %v, want 10m", gotWindow)
	}
	if !strings.Contains(resp.Output, "ge-0/0/0") || !strings.Contains(resp.Output, "2.00 Mbps") || !strings.Contains(resp.Output, "Active sessions: 45") {
		t.Errorf("unexpected output:\n%s", resp.Output)
	}

	resp1s, err := s.ShowText(context.Background(), &pb.ShowTextRequest{Topic: "interfaces-rates-1s"})
	if err != nil {
		t.Fatalf("ShowText(interfaces-rates-1s): %v", err)
	}
	if gotWindow != 10*time.Minute || !strings.Contains(resp1s.Output, "10m @ 1s") {
		t.Errorf("unexpected 1s output (window=%v):\n%s", gotWindow, resp1s.Output)
	}

	resp1m, err := s.ShowText(context.Background(), &pb.ShowTextRequest{Topic: "interfaces-rates-1m"})
	if err != nil {
		t.Fatalf("ShowText(interfaces-rates-1m): %v", err)
	}
	if gotWindow != 24*time.Hour || !strings.Contains(resp1m.Output, "24h @ 1m") {
		t.Errorf("unexpected 1m output (window=%v):\n%s", gotWindow, resp1m.Output)
	}
}

func TestSystemActionFlowExportTest_19588(t *testing.T) {
	called := false
	s := NewServer("", Config{
		FlowExportTestFn: func() ([]flowexport.TestExportResult, error) {
			called = true
			return []flowexport.TestExportResult{
				{Protocol: "ipfix", Family: "inet", Instance: "default", Collectors: 1, Sent: true},
			}, nil
		},
	})
	resp, err := s.SystemAction(context.Background(), &pb.SystemActionRequest{Action: "flow-export-test"})
	if err != nil {
		t.Fatalf("SystemAction(flow-export-test): %v", err)
	}
	if !called {
		t.Fatalf("FlowExportTestFn was not called")
	}
	if !strings.Contains(resp.Message, "protocol=ipfix") || !strings.Contains(resp.Message, "status=sent") {
		t.Errorf("unexpected message: %q", resp.Message)
	}

	// Unwired server reports clean message rather than panicking.
	sUnwired := NewServer("", Config{})
	resp2, err := sUnwired.SystemAction(context.Background(), &pb.SystemActionRequest{Action: "flow-export-test"})
	if err != nil {
		t.Fatalf("unwired SystemAction(flow-export-test): %v", err)
	}
	if !strings.Contains(resp2.Message, "No flow export collectors configured") {
		t.Errorf("unexpected unwired message: %q", resp2.Message)
	}
}

func TestWriteExtensiveHWDrops_19588(t *testing.T) {
	var buf strings.Builder
	writeExtensiveHWDrops(&buf, nicstats.HWDrops{
		Driver:         "ice",
		Supported:      true,
		RxOutOfBuffer:  1,
		RxDiscardsPhy:  2,
		RxMissedErrors: 3,
		RxCRCErrors:    4,
		TxDropped:      5,
	})
	out := buf.String()
	for _, want := range []string{"driver ice", "RX out-of-buffer: 1", "RX PHY discards: 2", "RX missed: 3", "RX CRC errors: 4", "TX dropped: 5"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in output:\n%s", want, out)
		}
	}
	var empty strings.Builder
	writeExtensiveHWDrops(&empty, nicstats.HWDrops{Supported: false})
	if empty.Len() != 0 {
		t.Errorf("expected empty output for unsupported NIC, got %q", empty.String())
	}
}
