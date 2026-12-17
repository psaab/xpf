package grpcapi

import (
	"bytes"
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"

	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
	"github.com/psaab/xpf/pkg/pcp"
)

func TestShowNATPCPUsesBoundedAccessorOver160kRows20789(t *testing.T) {
	now := time.Now()
	pcpSrv := pcp.New(pcp.DefaultConfig(), nil, now)

	const total = 160000
	for i := 0; i < total; i++ {
		ip := netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)})
		rec := pcp.SyncLease{
			Opcode:       pcp.OpMap,
			Proto:        17,
			VRF:          0,
			Rule:         "rs1/r1",
			Pool:         "cgnat",
			Nonce:        pcp.Nonce{byte(i), byte(i >> 8), byte(i >> 16), 1},
			Internal:     netip.AddrPortFrom(ip, uint16(1024+(i%50000))),
			External:     netip.AddrPortFrom(netip.AddrFrom4([4]byte{198, 51, 100, byte(i % 250)}), uint16(20000+(i%40000))),
			Filters:      []pcp.Filter{{PrefixLen: 24, RemotePort: 443, RemoteIP: netip.MustParseAddr("203.0.113.0")}},
			Client:       ip,
			RemainingSec: 3600,
			Epoch:        1,
		}
		if !pcpSrv.ImportSyncLease(now, rec) {
			t.Fatalf("ImportSyncLease(%d) failed", i)
		}
	}

	s := NewServer("", Config{
		PCPStatsFn: func() *pcp.Stats {
			st := pcpSrv.Stats(now)
			return &st
		},
		PCPLeasesFn: func() []pcp.LeaseInfo {
			t.Fatalf("unlimited PCPLeasesFn must not be called when PCPLeasesBoundedFn is wired")
			return nil
		},
		PCPLeasesBoundedFn: func(limit int) pcp.LeaseDisplaySnapshot {
			return pcpSrv.LeasesDisplayAt(now, limit)
		},
	})

	// Statistics mode must convert zero lease records.
	statResp, err := s.ShowText(context.Background(), &pb.ShowTextRequest{Topic: "nat-pcp-statistics"})
	if err != nil {
		t.Fatalf("ShowText(nat-pcp-statistics): %v", err)
	}
	if !strings.Contains(statResp.Output, "Active mappings: 160000") {
		t.Fatalf("statistics output missing active total:\n%s", statResp.Output)
	}
	dispConv, fullConv := pcpSrv.DisplaySnapshotCounts()
	if dispConv != 0 || fullConv != 0 {
		t.Fatalf("statistics mode converted leases: display=%d full=%d, want 0/0", dispConv, fullConv)
	}

	// Summary mode must materialize at most 100 display records and zero full LeaseInfo records.
	sumResp, err := s.ShowText(context.Background(), &pb.ShowTextRequest{Topic: "nat-pcp"})
	if err != nil {
		t.Fatalf("ShowText(nat-pcp): %v", err)
	}
	dispConv, fullConv = pcpSrv.DisplaySnapshotCounts()
	if dispConv > maxNATPCPSummaryLeases {
		t.Fatalf("summary mode display conversions = %d, want <= %d", dispConv, maxNATPCPSummaryLeases)
	}
	if fullConv != 0 {
		t.Fatalf("summary mode full LeaseInfo conversions = %d, want 0", fullConv)
	}
	if !strings.Contains(sumResp.Output, "Active PCP Mappings (160000):") {
		t.Fatalf("summary missing exact total header:\n%s", sumResp.Output)
	}
	if !strings.Contains(sumResp.Output, "... truncated: showing 100 of 160000 active PCP mappings") {
		t.Fatalf("summary missing truncation footer:\n%s", sumResp.Output)
	}
}

func TestShowNATPCPLocalRemoteOrderParity20923(t *testing.T) {
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	leases := []pcp.LeaseInfo{
		{
			Opcode:   pcp.OpMap,
			Proto:    6,
			VRF:      0,
			Internal: netip.MustParseAddrPort("10.0.0.10:443"),
			External: netip.MustParseAddrPort("198.51.100.1:40010"),
			Client:   netip.MustParseAddr("10.0.0.10"),
			Expires:  now.Add(60 * time.Second),
		},
		{
			Opcode:   pcp.OpMap,
			Proto:    6,
			VRF:      0,
			Internal: netip.MustParseAddrPort("10.0.0.2:443"),
			External: netip.MustParseAddrPort("198.51.100.1:40002"),
			Client:   netip.MustParseAddr("10.0.0.2"),
			Expires:  now.Add(60 * time.Second),
		},
		{
			Opcode:   pcp.OpMap,
			Proto:    6,
			VRF:      0,
			Internal: netip.MustParseAddrPort("10.0.0.2:80"),
			External: netip.MustParseAddrPort("198.51.100.1:40001"),
			Client:   netip.MustParseAddr("10.0.0.2"),
			Expires:  now.Add(60 * time.Second),
		},
		{
			Opcode:   pcp.OpMap,
			Proto:    17,
			VRF:      0,
			Internal: netip.MustParseAddrPort("[2001:db8::10]:5060"),
			External: netip.MustParseAddrPort("[2001:db8:1::1]:50010"),
			Client:   netip.MustParseAddr("2001:db8::10"),
			Expires:  now.Add(60 * time.Second),
		},
		{
			Opcode:   pcp.OpMap,
			Proto:    17,
			VRF:      0,
			Internal: netip.MustParseAddrPort("[2001:db8::2]:5060"),
			External: netip.MustParseAddrPort("[2001:db8:1::1]:50002"),
			Client:   netip.MustParseAddr("2001:db8::2"),
			Expires:  now.Add(60 * time.Second),
		},
	}

	var localBuf bytes.Buffer
	pcp.FormatLeases(&localBuf, leases, now)

	var remoteBuf strings.Builder
	formatPCPLeasesBounded(&remoteBuf, leases, now, maxNATPCPSummaryLeases, maxNATPCPTextBytes)

	if localBuf.String() != remoteBuf.String() {
		t.Fatalf("untruncated local vs remote PCP table mismatch:\n--- local ---\n%s--- remote ---\n%s",
			localBuf.String(), remoteBuf.String())
	}

	// Truncated first-K preview must match the exact first K rows of local output.
	var previewBuf strings.Builder
	formatPCPLeasesBounded(&previewBuf, leases, now, 3, maxNATPCPTextBytes)
	localLines := strings.Split(strings.TrimSuffix(localBuf.String(), "\n"), "\n")
	previewLines := strings.Split(strings.TrimSuffix(previewBuf.String(), "\n"), "\n")
	if len(previewLines) != 2+3+1 {
		t.Fatalf("preview lines = %d, want 6:\n%s", len(previewLines), previewBuf.String())
	}
	for i := 0; i < 2+3; i++ {
		if previewLines[i] != localLines[i] {
			t.Fatalf("preview line %d mismatch:\n got: %q\nwant: %q", i, previewLines[i], localLines[i])
		}
	}
}
