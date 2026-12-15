package main

import (
	"context"
	"strings"
	"testing"

	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
	"google.golang.org/grpc"
)

type remoteSessionTestClient struct {
	pb.BpfrxServiceClient
	listResp    *pb.GetSessionsResponse
	summaryResp *pb.GetSessionSummaryResponse
}

func (f *remoteSessionTestClient) GetSessions(
	_ context.Context, _ *pb.GetSessionsRequest, _ ...grpc.CallOption,
) (*pb.GetSessionsResponse, error) {
	return f.listResp, nil
}

func (f *remoteSessionTestClient) GetSessionSummary(
	_ context.Context, _ *pb.GetSessionSummaryRequest, _ ...grpc.CallOption,
) (*pb.GetSessionSummaryResponse, error) {
	return f.summaryResp, nil
}

func TestShowFlowSessionPeerStatusRendering_19950(t *testing.T) {
	localRow := &pb.SessionEntry{
		SessionId:       11,
		SrcAddr:         "10.0.1.5",
		SrcPort:         40001,
		DstAddr:         "198.51.100.5",
		DstPort:         443,
		Protocol:        "TCP",
		State:           "ESTABLISHED",
		IngressZoneName: "trust",
		EgressZoneName:  "untrust",
		HaState:         "Active",
		Origin:          "local",
	}

	cases := []struct {
		name          string
		status        pb.PeerFetchStatus
		peerErr       string
		peer          *pb.GetSessionsResponse
		summaryPeer   *pb.GetSessionSummaryResponse
		wantWarning   bool
		wantSubstring string
		forbidSubstr  string
	}{
		{
			name:          "BUSY warns LOCAL-ONLY with busy/concurrency reason",
			status:        pb.PeerFetchStatus_PEER_FETCH_STATUS_BUSY,
			peerErr:       "session scan concurrency limit reached",
			wantWarning:   true,
			wantSubstring: "cluster peer busy",
			forbidSubstr:  "cluster peer unreachable",
		},
		{
			name:          "UNREACHABLE warns LOCAL-ONLY with connectivity reason",
			status:        pb.PeerFetchStatus_PEER_FETCH_STATUS_UNREACHABLE,
			peerErr:       "dial peer node 1: connection refused",
			wantWarning:   true,
			wantSubstring: "cluster peer unreachable",
			forbidSubstr:  "cluster peer busy",
		},
		{
			name:        "NOT_APPLICABLE standalone emits no warning",
			status:      pb.PeerFetchStatus_PEER_FETCH_STATUS_NOT_APPLICABLE,
			wantWarning: false,
		},
		{
			name:        "UNSPECIFIED legacy server emits no warning",
			status:      pb.PeerFetchStatus_PEER_FETCH_STATUS_UNSPECIFIED,
			wantWarning: false,
		},
		{
			name:        "OK with empty peer table emits no warning",
			status:      pb.PeerFetchStatus_PEER_FETCH_STATUS_OK,
			peer:        &pb.GetSessionsResponse{NodeId: 1, Total: 0},
			summaryPeer: &pb.GetSessionSummaryResponse{NodeId: 1, ForwardOnly: 0, MaxSessions: 1000},
			wantWarning: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			client := &remoteSessionTestClient{
				listResp: &pb.GetSessionsResponse{
					NodeId:     0,
					Total:      1,
					Sessions:   []*pb.SessionEntry{localRow},
					Peer:       tc.peer,
					PeerStatus: tc.status,
					PeerError:  tc.peerErr,
				},
				summaryResp: &pb.GetSessionSummaryResponse{
					NodeId:      0,
					ForwardOnly: 1,
					MaxSessions: 1000,
					Peer:        tc.summaryPeer,
					PeerStatus:  tc.status,
					PeerError:   tc.peerErr,
				},
			}
			c := &ctl{client: client}

			for _, mode := range []struct {
				label string
				run   func() error
			}{
				{label: "list", run: func() error { return c.showFlowSession(nil) }},
				{label: "brief", run: func() error { return c.showFlowSession([]string{"brief"}) }},
				{label: "summary", run: func() error { return c.showSessionSummary(&pb.GetSessionSummaryRequest{IncludePeer: true}) }},
			} {
				out := captureStdout(t, func() {
					if err := mode.run(); err != nil {
						t.Fatalf("%s failed: %v", mode.label, err)
					}
				})
				// Local data must always be preserved.
				if mode.label == "summary" {
					if !strings.Contains(out, "Unicast-sessions: 1") {
						t.Errorf("%s lost local summary data:\n%s", mode.label, out)
					}
				} else {
					if !strings.Contains(out, "10.0.1.5/40001") || !strings.Contains(out, "Total sessions: 1") {
						t.Errorf("%s lost local session data:\n%s", mode.label, out)
					}
				}
				if tc.wantWarning {
					if !strings.Contains(out, "LOCAL-ONLY") {
						t.Errorf("%s missing LOCAL-ONLY warning:\n%s", mode.label, out)
					}
					if !strings.Contains(out, tc.wantSubstring) {
						t.Errorf("%s missing %q:\n%s", mode.label, tc.wantSubstring, out)
					}
					if tc.forbidSubstr != "" && strings.Contains(out, tc.forbidSubstr) {
						t.Errorf("%s unexpectedly contained %q:\n%s", mode.label, tc.forbidSubstr, out)
					}
				} else {
					if strings.Contains(out, "LOCAL-ONLY") || strings.Contains(out, "warning:") {
						t.Errorf("%s emitted spurious warning:\n%s", mode.label, out)
					}
				}
			}
		})
	}
}

func TestRemoteBriefNATIndicator_19951(t *testing.T) {
	resp := &pb.GetSessionsResponse{
		Total: 6,
		Sessions: []*pb.SessionEntry{
			{
				SessionId: 1, SrcAddr: "10.0.1.1", SrcPort: 1001, DstAddr: "198.51.100.1", DstPort: 443,
				Protocol: "TCP", State: "ESTABLISHED", IngressZoneName: "trust", EgressZoneName: "untrust",
				Nat: "SNAT 203.0.113.1:5001, DNAT 10.0.2.1:8443", NatSrcAddr: "203.0.113.1", NatDstAddr: "10.0.2.1",
			},
			{
				SessionId: 2, SrcAddr: "2001:db8:1::1", SrcPort: 1002, DstAddr: "2001:db8:2::1", DstPort: 443,
				Protocol: "TCP", State: "ESTABLISHED", IngressZoneName: "trust", EgressZoneName: "untrust",
				Nat: "SNAT 2001:db8:3::1:5002, DNAT 2001:db8:4::1:8443", NatSrcAddr: "2001:db8:3::1", NatDstAddr: "2001:db8:4::1",
			},
			{
				SessionId: 3, SrcAddr: "10.0.1.3", SrcPort: 1003, DstAddr: "198.51.100.3", DstPort: 80,
				Protocol: "TCP", State: "ESTABLISHED", IngressZoneName: "trust", EgressZoneName: "untrust",
				Nat: "SNAT 203.0.113.3:5003", NatSrcAddr: "203.0.113.3",
			},
			{
				SessionId: 4, SrcAddr: "10.0.1.4", SrcPort: 1004, DstAddr: "198.51.100.4", DstPort: 80,
				Protocol: "TCP", State: "ESTABLISHED", IngressZoneName: "trust", EgressZoneName: "untrust",
				Nat: "DNAT 10.0.2.4:8080", NatDstAddr: "10.0.2.4",
			},
			{
				SessionId: 5, SrcAddr: "10.0.1.5", SrcPort: 1005, DstAddr: "198.51.100.5", DstPort: 80,
				Protocol: "TCP", State: "ESTABLISHED", IngressZoneName: "trust", EgressZoneName: "untrust",
				Nat: "dst 10.0.2.5:8080", // legacy destination-NAT text without typed fields
			},
			{
				SessionId: 6, SrcAddr: "10.0.1.6", SrcPort: 1006, DstAddr: "198.51.100.6", DstPort: 80,
				Protocol: "TCP", State: "ESTABLISHED", IngressZoneName: "trust", EgressZoneName: "untrust",
			},
		},
	}

	out := captureStdout(t, func() {
		printSessionEntries(resp, true)
	})

	wantByID := map[string]string{
		"1": "B",
		"2": "B",
		"3": "S",
		"4": "D",
		"5": "D",
		"6": "-",
	}
	seen := 0
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 6 {
			continue
		}
		want, ok := wantByID[fields[0]]
		if !ok {
			continue
		}
		seen++
		if fields[5] != want {
			t.Errorf("row %s NAT column = %q, want %q (line=%q)", fields[0], fields[5], want, line)
		}
	}
	if seen != len(wantByID) {
		t.Fatalf("matched %d rows, want %d:\n%s", seen, len(wantByID), out)
	}
}

func TestRemoteFullSessionOriginRendering_19952(t *testing.T) {
	client := &remoteSessionTestClient{
		listResp: &pb.GetSessionsResponse{
			NodeId: 0,
			Total:  2,
			Sessions: []*pb.SessionEntry{
				{
					SessionId: 101, PolicyName: "allow-web", PolicyId: 5,
					SrcAddr: "10.0.1.10", SrcPort: 50001, DstAddr: "198.51.100.10", DstPort: 443,
					Protocol: "TCP", HaState: "Active", TimeoutSeconds: 1800, Origin: "local",
				},
				{
					SessionId: 102, PolicyName: "allow-web", PolicyId: 5,
					SrcAddr: "10.0.1.11", SrcPort: 50002, DstAddr: "198.51.100.11", DstPort: 443,
					Protocol: "TCP", HaState: "Backup", TimeoutSeconds: 1800, Origin: "cluster-synced",
				},
			},
			Peer: &pb.GetSessionsResponse{
				NodeId: 1,
				Total:  1,
				Sessions: []*pb.SessionEntry{
					{
						SessionId: 201, PolicyName: "allow-web", PolicyId: 5,
						SrcAddr: "10.0.1.12", SrcPort: 50003, DstAddr: "198.51.100.12", DstPort: 443,
						Protocol: "TCP", HaState: "Active", TimeoutSeconds: 1800, Origin: "",
					},
				},
			},
			PeerStatus: pb.PeerFetchStatus_PEER_FETCH_STATUS_OK,
		},
	}
	c := &ctl{client: client}
	out := captureStdout(t, func() {
		if err := c.showFlowSession(nil); err != nil {
			t.Fatalf("showFlowSession: %v", err)
		}
	})

	wants := []string{
		"Session ID: 101, Policy name: allow-web/5, HA State: Active, Timeout: 1800, Origin: local, Session State: Unknown (validity not tracked)",
		"Session ID: 102, Policy name: allow-web/5, HA State: Backup, Timeout: 1800, Origin: cluster-synced, Session State: Unknown (validity not tracked)",
		"Session ID: 201, Policy name: allow-web/5, HA State: Active, Timeout: 1800, Origin: unknown, Session State: Unknown (validity not tracked)",
	}
	for _, want := range wants {
		if !strings.Contains(out, want) {
			t.Errorf("missing expected full-session header %q in:\n%s", want, out)
		}
	}
}
