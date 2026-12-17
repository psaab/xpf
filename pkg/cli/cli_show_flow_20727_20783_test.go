package cli

import (
	"bytes"
	"strings"
	"testing"

	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
)

// TestPrintPeerSessionFooterTruncationNotice20727 verifies #20727:
// when a peer's filtered Total exceeds returned rows (e.g. 10,001 vs 10,000),
// the footer emits an explicit shown-vs-total truncation notice without
// advertising unsupported local limit flags; exact 10,000/10,000 emits no
// notice, and the pre-#5034 Total=-1 fallback is preserved.
func TestPrintPeerSessionFooterTruncationNotice20727(t *testing.T) {
	makeSessions := func(n int) []*pb.SessionEntry {
		out := make([]*pb.SessionEntry, n)
		for i := range out {
			out[i] = &pb.SessionEntry{SessionId: uint64(i + 1)}
		}
		return out
	}

	t.Run("truncated_10000_of_10001_prints_notice", func(t *testing.T) {
		var buf bytes.Buffer
		printPeerSessionFooter(&buf, &pb.GetSessionsResponse{
			Sessions: makeSessions(10000),
			Total:    10001,
		})
		out := buf.String()
		if !strings.Contains(out, "Total sessions: 10001\n") {
			t.Fatalf("missing total line: %q", out)
		}
		if !strings.Contains(out, "Showing 10000 of 10001 sessions") {
			t.Fatalf("missing truncation notice: %q", out)
		}
		if strings.Contains(out, "limit ") {
			t.Fatalf("local peer footer must not advertise unsupported local limit option: %q", out)
		}
	})

	t.Run("exact_10000_of_10000_prints_no_notice", func(t *testing.T) {
		var buf bytes.Buffer
		printPeerSessionFooter(&buf, &pb.GetSessionsResponse{
			Sessions: makeSessions(10000),
			Total:    10000,
		})
		out := buf.String()
		if out != "Total sessions: 10000\n" {
			t.Fatalf("exact match output = %q, want only Total sessions: 10000", out)
		}
	})

	t.Run("legacy_negative_total_fallback_preserved", func(t *testing.T) {
		var buf bytes.Buffer
		printPeerSessionFooter(&buf, &pb.GetSessionsResponse{
			Sessions: makeSessions(5),
			Total:    -1,
		})
		out := buf.String()
		if out != "Total sessions: 5\n" {
			t.Fatalf("legacy fallback output = %q, want Total sessions: 5", out)
		}
	})
}

// TestShouldCollectLocalNATOnlyInClusterDetail20783 verifies #20783:
// standalone detail, brief, and summary modes never retain localNAT tuples,
// while cluster detail mode enables collection for the peer divergence check.
func TestShouldCollectLocalNATOnlyInClusterDetail20783(t *testing.T) {
	cases := []struct {
		name        string
		clusterMode bool
		brief       bool
		summary     bool
		want        bool
	}{
		{name: "standalone_detail", clusterMode: false, brief: false, summary: false, want: false},
		{name: "standalone_brief", clusterMode: false, brief: true, summary: false, want: false},
		{name: "standalone_summary", clusterMode: false, brief: false, summary: true, want: false},
		{name: "cluster_brief", clusterMode: true, brief: true, summary: false, want: false},
		{name: "cluster_summary", clusterMode: true, brief: false, summary: true, want: false},
		{name: "cluster_detail", clusterMode: true, brief: false, summary: false, want: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := shouldCollectLocalNAT(tc.clusterMode, tc.brief, tc.summary); got != tc.want {
				t.Fatalf("shouldCollectLocalNAT(cluster=%v, brief=%v, summary=%v) = %v, want %v",
					tc.clusterMode, tc.brief, tc.summary, got, tc.want)
			}
		})
	}
}
