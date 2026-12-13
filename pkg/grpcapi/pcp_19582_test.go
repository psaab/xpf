package grpcapi

import (
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"

	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
	"github.com/psaab/xpf/pkg/pcp"
)

func TestGRPCPCPShowTextAndClearAction19582(t *testing.T) {
	var clearedTarget netip.Addr
	clearCalls := 0
	srv := NewServer("", Config{
		PCPStatsFn: func() *pcp.Stats {
			var st pcp.Stats
			st.Requests = 5
			st.Map = 4
			st.Announce = 1
			st.Active = 1
			st.Epoch = 42
			st.Responses[pcp.ResultSuccess] = 5
			return &st
		},
		PCPLeasesFn: func() []pcp.LeaseInfo {
			return []pcp.LeaseInfo{{
				Opcode:   pcp.OpMap,
				Proto:    6,
				VRF:      101,
				Pool:     "cgnat",
				Internal: netip.MustParseAddrPort("100.64.1.2:8080"),
				External: netip.MustParseAddrPort("198.51.100.10:41000"),
				Client:   netip.MustParseAddr("100.64.1.2"),
				Expires:  time.Now().Add(time.Minute),
			}}
		},
		PCPClearFn: func(addr netip.Addr) int {
			clearCalls++
			clearedTarget = addr
			return 2
		},
	})

	for _, tc := range []struct {
		topic string
		want  string
	}{
		{"nat-pcp", "PCP Statistics (Epoch: 42s, Active mappings: 1):"},
		{"nat-pcp-mappings", "100.64.1.2:8080"},
		{"nat-pcp-statistics", "SUCCESS=5"},
	} {
		resp, err := srv.ShowText(context.Background(), &pb.ShowTextRequest{Topic: tc.topic})
		if err != nil {
			t.Fatalf("ShowText(%s): %v", tc.topic, err)
		}
		if !strings.Contains(resp.GetOutput(), tc.want) {
			t.Errorf("ShowText(%s) missing %q:\n%s", tc.topic, tc.want, resp.GetOutput())
		}
	}

	resp, err := srv.SystemAction(context.Background(), &pb.SystemActionRequest{
		Action: "clear-nat-pcp",
		Target: "100.64.1.2",
	})
	if err != nil {
		t.Fatalf("SystemAction(clear-nat-pcp): %v", err)
	}
	if clearCalls != 1 || clearedTarget != netip.MustParseAddr("100.64.1.2") {
		t.Fatalf("clearCalls=%d target=%v", clearCalls, clearedTarget)
	}
	if !strings.Contains(resp.GetMessage(), "Cleared 2 PCP mapping(s) for 100.64.1.2") {
		t.Fatalf("unexpected message: %q", resp.GetMessage())
	}

	if _, err := srv.SystemAction(context.Background(), &pb.SystemActionRequest{
		Action: "clear-nat-pcp",
		Target: "not-an-ip",
	}); err == nil {
		t.Fatal("expected InvalidArgument for malformed PCP target IP")
	}
}
