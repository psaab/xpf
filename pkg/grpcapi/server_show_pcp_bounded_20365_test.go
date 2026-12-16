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

// TestShowNATPCPBoundedUnderLargeLeaseTable20365 verifies that `nat-pcp` and
// `nat-pcp-mappings` stay strictly below maxSendMsgSize (17 MiB) even with
// >160k active PCP leases, preserve statistics in `nat-pcp`, select rows in
// canonical sorted order without full-table rendering, and emit an explicit
// truncation notice (#20365).
func TestShowNATPCPBoundedUnderLargeLeaseTable20365(t *testing.T) {
	const totalLeases = 160000
	now := time.Unix(1_700_000_000, 0).UTC()
	leases := make([]pcp.LeaseInfo, totalLeases)
	for i := 0; i < totalLeases; i++ {
		// Populate in reverse order to exercise heap selection and sorting.
		idx := totalLeases - 1 - i
		ip := netip.AddrFrom4([4]byte{100, 64, byte((idx >> 8) & 0xff), byte(idx & 0xff)})
		port := uint16(1024 + (idx % 60000))
		leases[i] = pcp.LeaseInfo{
			Opcode:   pcp.OpMap,
			Proto:    6,
			VRF:      uint32(idx % 4),
			Internal: netip.AddrPortFrom(ip, port),
			External: netip.AddrPortFrom(netip.AddrFrom4([4]byte{198, 51, 100, 1}), port),
			Client:   ip,
			Expires:  now.Add(5 * time.Minute),
		}
	}

	srv := NewServer("", Config{
		PCPStatsFn: func() *pcp.Stats {
			return &pcp.Stats{Epoch: 99, Active: totalLeases, Requests: totalLeases}
		},
		PCPLeasesFn: func() []pcp.LeaseInfo {
			return leases
		},
	})

	sumResp, err := srv.ShowText(context.Background(), &pb.ShowTextRequest{Topic: "nat-pcp"})
	if err != nil {
		t.Fatalf("ShowText(nat-pcp) error = %v", err)
	}
	sumOut := sumResp.GetOutput()
	if len(sumOut) >= maxSendMsgSize {
		t.Fatalf("nat-pcp output length = %d >= maxSendMsgSize (%d)", len(sumOut), maxSendMsgSize)
	}
	for _, want := range []string{
		"PCP Statistics (Epoch: 99s, Active mappings: 160000):",
		"Active PCP Mappings (160000):",
		"... truncated: showing 100 of 160000 active PCP mappings",
	} {
		if !strings.Contains(sumOut, want) {
			t.Errorf("nat-pcp output missing %q", want)
		}
	}

	mapResp, err := srv.ShowText(context.Background(), &pb.ShowTextRequest{Topic: "nat-pcp-mappings"})
	if err != nil {
		t.Fatalf("ShowText(nat-pcp-mappings) error = %v", err)
	}
	mapOut := mapResp.GetOutput()
	if len(mapOut) >= maxSendMsgSize {
		t.Fatalf("nat-pcp-mappings output length = %d >= maxSendMsgSize (%d)", len(mapOut), maxSendMsgSize)
	}
	if !strings.Contains(mapOut, "... truncated: showing 10000 of 160000 active PCP mappings") {
		t.Errorf("nat-pcp-mappings output missing expected truncation notice; tail=%q", mapOut[max(0, len(mapOut)-200):])
	}
	// Smallest entry (VRF 0, 100.64.0.0:1024) must appear first in the sorted selection.
	if !strings.Contains(mapOut, "100.64.0.0:1024") {
		t.Errorf("nat-pcp-mappings missing smallest sorted lease 100.64.0.0:1024")
	}

	// Byte-budget cap stops before exceeding budget even when row limit is larger.
	var tight strings.Builder
	formatPCPLeasesBounded(&tight, leases[:50], now, 50, 600)
	if tight.Len() > 600 {
		t.Errorf("tight byte-budget output length = %d > 600:\n%s", tight.Len(), tight.String())
	}
	if !strings.Contains(tight.String(), "... truncated:") {
		t.Errorf("tight byte-budget output missing truncation notice:\n%s", tight.String())
	}
}
