// #19039: remote `show security flow session` defaults to Limit: 100 (and the
// server caps even explicit limits at 10000). Previously printSessionEntries
// rendered only `Total sessions: <Total>` with no truncation notice when
// Total > len(Sessions), so an operator reading or piping a busy node's table
// could conclude a flow was absent (or unsynced on the peer).
//
// FAIL-ON-REVERT: dropping the truncation notice in printSessionFooter makes
// every truncated-response assertion below go RED while keeping the exact
// `Total sessions: <N>` terminator untouched.
package main

import (
	"context"
	"strings"
	"testing"

	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
	"google.golang.org/grpc"
)

type flowSessionsFakeClient19039 struct {
	pb.BpfrxServiceClient
	resp *pb.GetSessionsResponse
	reqs []*pb.GetSessionsRequest
}

func (f *flowSessionsFakeClient19039) GetSessions(
	_ context.Context, in *pb.GetSessionsRequest, _ ...grpc.CallOption,
) (*pb.GetSessionsResponse, error) {
	f.reqs = append(f.reqs, in)
	return f.resp, nil
}

func sampleSessionEntries19039(n int) []*pb.SessionEntry {
	entries := make([]*pb.SessionEntry, n)
	for i := 0; i < n; i++ {
		entries[i] = &pb.SessionEntry{
			SessionId:       uint64(i + 1),
			SrcAddr:         "10.0.61.2",
			SrcPort:         uint32(40000 + i),
			DstAddr:         "172.16.80.200",
			DstPort:         5201,
			Protocol:        "TCP",
			State:           "ESTABLISHED",
			IngressZoneName: "trust",
			EgressZoneName:  "untrust",
			HaState:         "Active",
			HaActive:        true,
		}
	}
	return entries
}

// TestShowFlowSessionLocalTruncatedNotice19039 verifies that when the local
// response reports Total > len(Sessions), both full and brief renderings
// preserve `Total sessions: <Total>` on its own line AND emit an explicit
// truncation notice showing the exact displayed and total counts.
func TestShowFlowSessionLocalTruncatedNotice19039(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
	}{
		{name: "full", args: nil},
		{name: "brief", args: []string{"brief"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake := &flowSessionsFakeClient19039{
				resp: &pb.GetSessionsResponse{
					NodeId:   0,
					Total:    312,
					Limit:    100,
					Sessions: sampleSessionEntries19039(2),
				},
			}
			c := &ctl{client: fake}
			out := captureStdout(t, func() {
				if err := c.showFlowSession(tc.args); err != nil {
					t.Fatalf("showFlowSession(%v): %v", tc.args, err)
				}
			})

			if len(fake.reqs) != 1 || fake.reqs[0].Limit != 100 || !fake.reqs[0].IncludePeer {
				t.Fatalf("unexpected GetSessions request: %+v", fake.reqs)
			}
			if !hasExactLine19039(out, "Total sessions: 312") {
				t.Errorf("missing exact 'Total sessions: 312' line:\n%s", out)
			}
			wantNotice := "Showing 2 of 312 sessions (truncated); use 'show security flow session limit <n>' or a filter"
			if !strings.Contains(out, wantNotice) {
				t.Errorf("missing truncation notice %q:\n%s", wantNotice, out)
			}
		})
	}
}

// TestShowFlowSessionPeerTruncatedNotice19039 verifies truncation notices are
// evaluated independently for local and peer sections in both full and brief
// modes.
func TestShowFlowSessionPeerTruncatedNotice19039(t *testing.T) {
	for _, tc := range []struct {
		name            string
		args            []string
		localTotal      int32
		localShown      int
		peerTotal       int32
		peerShown       int
		wantLocalNotice string
		wantPeerNotice  string
	}{
		{
			name:            "full_peer_only_truncated",
			args:            nil,
			localTotal:      2,
			localShown:      2,
			peerTotal:       250,
			peerShown:       3,
			wantLocalNotice: "",
			wantPeerNotice:  "Showing 3 of 250 sessions (truncated); use 'show security flow session limit <n>' or a filter",
		},
		{
			name:            "brief_peer_only_truncated",
			args:            []string{"brief"},
			localTotal:      2,
			localShown:      2,
			peerTotal:       250,
			peerShown:       3,
			wantLocalNotice: "",
			wantPeerNotice:  "Showing 3 of 250 sessions (truncated); use 'show security flow session limit <n>' or a filter",
		},
		{
			name:            "full_both_truncated",
			args:            nil,
			localTotal:      312,
			localShown:      2,
			peerTotal:       410,
			peerShown:       1,
			wantLocalNotice: "Showing 2 of 312 sessions (truncated); use 'show security flow session limit <n>' or a filter",
			wantPeerNotice:  "Showing 1 of 410 sessions (truncated); use 'show security flow session limit <n>' or a filter",
		},
		{
			name:            "brief_both_truncated",
			args:            []string{"brief"},
			localTotal:      312,
			localShown:      2,
			peerTotal:       410,
			peerShown:       1,
			wantLocalNotice: "Showing 2 of 312 sessions (truncated); use 'show security flow session limit <n>' or a filter",
			wantPeerNotice:  "Showing 1 of 410 sessions (truncated); use 'show security flow session limit <n>' or a filter",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake := &flowSessionsFakeClient19039{
				resp: &pb.GetSessionsResponse{
					NodeId:   0,
					Total:    tc.localTotal,
					Limit:    100,
					Sessions: sampleSessionEntries19039(tc.localShown),
					Peer: &pb.GetSessionsResponse{
						NodeId:   1,
						Total:    tc.peerTotal,
						Limit:    100,
						Sessions: sampleSessionEntries19039(tc.peerShown),
					},
				},
			}
			c := &ctl{client: fake}
			out := captureStdout(t, func() {
				if err := c.showFlowSession(tc.args); err != nil {
					t.Fatalf("showFlowSession(%v): %v", tc.args, err)
				}
			})

			localSec, peerSec, ok := strings.Cut(out, "\nnode1:\n")
			if !ok {
				t.Fatalf("expected node0 and node1 sections:\n%s", out)
			}

			if tc.wantLocalNotice == "" {
				if strings.Contains(localSec, "Showing ") {
					t.Errorf("unexpected truncation notice in untruncated local section:\n%s", localSec)
				}
			} else if !strings.Contains(localSec, tc.wantLocalNotice) {
				t.Errorf("local section missing notice %q:\n%s", tc.wantLocalNotice, localSec)
			}

			if tc.wantPeerNotice == "" {
				if strings.Contains(peerSec, "Showing ") {
					t.Errorf("unexpected truncation notice in untruncated peer section:\n%s", peerSec)
				}
			} else if !strings.Contains(peerSec, tc.wantPeerNotice) {
				t.Errorf("peer section missing notice %q:\n%s", tc.wantPeerNotice, peerSec)
			}
		})
	}
}

// TestShowFlowSessionUntruncatedNoNotice19039 verifies no truncation notice is
// printed when Total == len(Sessions), when the table is empty, or when a
// legacy pre-#5034 server sends Total == -1.
func TestShowFlowSessionUntruncatedNoNotice19039(t *testing.T) {
	for _, tc := range []struct {
		name  string
		resp  *pb.GetSessionsResponse
		brief bool
	}{
		{
			name:  "full_exact",
			resp:  &pb.GetSessionsResponse{Total: 2, Sessions: sampleSessionEntries19039(2)},
			brief: false,
		},
		{
			name:  "brief_exact",
			resp:  &pb.GetSessionsResponse{Total: 2, Sessions: sampleSessionEntries19039(2)},
			brief: true,
		},
		{
			name:  "full_empty",
			resp:  &pb.GetSessionsResponse{Total: 0},
			brief: false,
		},
		{
			name:  "brief_empty",
			resp:  &pb.GetSessionsResponse{Total: 0},
			brief: true,
		},
		{
			name:  "legacy_negative_total",
			resp:  &pb.GetSessionsResponse{Total: -1, Sessions: sampleSessionEntries19039(2)},
			brief: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := captureStdout(t, func() {
				printSessionEntries(tc.resp, tc.brief)
			})
			if strings.Contains(out, "Showing ") || strings.Contains(out, "truncated") {
				t.Errorf("spurious truncation notice for %s:\n%s", tc.name, out)
			}
		})
	}
}

// TestShowFlowSessionDispatchLimitHonored19039 drives the full c.dispatch path
// (including cmdtree.ValidateOperationalGate) for the exact command advertised
// in the truncation notice, in both full and brief forms.
func TestShowFlowSessionDispatchLimitHonored19039(t *testing.T) {
	for _, tc := range []struct {
		name      string
		cmd       string
		wantLimit int32
		wantBrief bool
	}{
		{
			name:      "full_with_limit",
			cmd:       "show security flow session limit 25",
			wantLimit: 25,
			wantBrief: false,
		},
		{
			name:      "brief_after_limit",
			cmd:       "show security flow session limit 25 brief",
			wantLimit: 25,
			wantBrief: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake := &flowSessionsFakeClient19039{
				resp: &pb.GetSessionsResponse{
					NodeId:   0,
					Total:    50,
					Limit:    25,
					Sessions: sampleSessionEntries19039(25),
				},
			}
			c := &ctl{client: fake}
			out := captureStdout(t, func() {
				if err := c.dispatch(tc.cmd); err != nil {
					t.Fatalf("dispatch(%q) failed: %v", tc.cmd, err)
				}
			})
			if len(fake.reqs) != 1 || fake.reqs[0].Limit != tc.wantLimit {
				t.Fatalf("expected Limit=%d, got %+v", tc.wantLimit, fake.reqs)
			}
			if tc.wantBrief && !strings.Contains(out, "Pkts(f/r)") {
				t.Errorf("expected brief table header for %q:\n%s", tc.cmd, out)
			}
			if !tc.wantBrief && !strings.Contains(out, "Session ID: 1,") {
				t.Errorf("expected full session block for %q:\n%s", tc.cmd, out)
			}
			wantNotice := "Showing 25 of 50 sessions (truncated); use 'show security flow session limit <n>' or a filter"
			if !strings.Contains(out, wantNotice) {
				t.Errorf("missing truncation notice %q:\n%s", wantNotice, out)
			}
			if !hasExactLine19039(out, "Total sessions: 50") {
				t.Errorf("missing exact 'Total sessions: 50' line:\n%s", out)
			}
		})
	}
}

// TestPrintSessionFooterServerCap19039 verifies the boundary at the daemon's
// 10,000-row hard cap (pkg/grpcapi/server_sessions.go): once shown reaches
// maxSessionLimit, the notice stops telling operators to raise `limit <n>`
// and directs them to narrow with a filter instead.
func TestPrintSessionFooterServerCap19039(t *testing.T) {
	t.Run("at_server_cap_truncated", func(t *testing.T) {
		out := captureStdout(t, func() {
			printSessionFooter(&pb.GetSessionsResponse{
				Total:    15000,
				Sessions: make([]*pb.SessionEntry, maxSessionLimit),
			})
		})
		if !hasExactLine19039(out, "Total sessions: 15000") {
			t.Errorf("missing exact Total sessions line:\n%s", out)
		}
		want := "Showing 10000 of 15000 sessions (truncated at server cap); narrow with a filter"
		if !strings.Contains(out, want) {
			t.Errorf("missing server-cap notice %q:\n%s", want, out)
		}
		if strings.Contains(out, "limit <n>") {
			t.Errorf("server-cap notice must not suggest raising limit:\n%s", out)
		}
	})

	t.Run("below_server_cap_truncated", func(t *testing.T) {
		out := captureStdout(t, func() {
			printSessionFooter(&pb.GetSessionsResponse{
				Total:    15000,
				Sessions: make([]*pb.SessionEntry, maxSessionLimit-1),
			})
		})
		want := "Showing 9999 of 15000 sessions (truncated); use 'show security flow session limit <n>' or a filter"
		if !strings.Contains(out, want) {
			t.Errorf("missing below-cap notice %q:\n%s", want, out)
		}
	})

	t.Run("at_server_cap_exact_no_notice", func(t *testing.T) {
		out := captureStdout(t, func() {
			printSessionFooter(&pb.GetSessionsResponse{
				Total:    maxSessionLimit,
				Sessions: make([]*pb.SessionEntry, maxSessionLimit),
			})
		})
		if strings.Contains(out, "Showing ") || strings.Contains(out, "truncated") {
			t.Errorf("spurious notice when Total == maxSessionLimit:\n%s", out)
		}
	})
}

// TestPrintSessionNilSafe19039 verifies printSessionEntries and
// printSessionFooter tolerate nil responses without panicking or emitting
// output.
func TestPrintSessionNilSafe19039(t *testing.T) {
	for _, tc := range []struct {
		name string
		fn   func()
	}{
		{name: "entries_full_nil", fn: func() { printSessionEntries(nil, false) }},
		{name: "entries_brief_nil", fn: func() { printSessionEntries(nil, true) }},
		{name: "footer_nil", fn: func() { printSessionFooter(nil) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := captureStdout(t, tc.fn)
			if out != "" {
				t.Errorf("%s emitted unexpected output %q", tc.name, out)
			}
		})
	}
}

func hasExactLine19039(out, want string) bool {
	for _, line := range strings.Split(out, "\n") {
		if line == want {
			return true
		}
	}
	return false
}
