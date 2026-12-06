package cli

import (
	"context"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"github.com/psaab/xpf/pkg/grpcapi"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
)

// #19501 (#5321 residual on the on-box CLI peer dialer):
// buildPeerShowRequest requests Limit: 10000 from the peer's fabric listener.
// For 10,000 IPv6 SNAT+DNAT SessionEntry rows (~4.5 MiB on the wire), grpc-go's
// 4 MiB default MaxCallRecvMsgSize rejected the response with ResourceExhausted
// until CLI.dialPeerReachedContext aligned its client receive cap with
// grpcapi.FabricPeerMaxRecvMsgSize (17 MiB).

type cliPeerSessionsServer19501 struct {
	pb.UnimplementedBpfrxServiceServer
	resp *pb.GetSessionsResponse
}

func (s *cliPeerSessionsServer19501) GetStatus(context.Context, *pb.GetStatusRequest) (*pb.GetStatusResponse, error) {
	return &pb.GetStatusResponse{DataplaneLoaded: true, ClusterNodeId: 1}, nil
}

func (s *cliPeerSessionsServer19501) GetSessions(context.Context, *pb.GetSessionsRequest) (*pb.GetSessionsResponse, error) {
	return s.resp, nil
}

func buildCLI10kIPv6TwiceNATSessions19501(t *testing.T) *pb.GetSessionsResponse {
	t.Helper()
	const rowCount = 10000
	entries := make([]*pb.SessionEntry, rowCount)
	for i := 0; i < rowCount; i++ {
		src := fmt.Sprintf("2001:db8:1111:2222:3333:4444:5555:%04x", i)
		dst := "2001:db8:aaaa:bbbb:cccc:dddd:eeee:ffff"
		natSrc := "2001:db8:9999:8888:7777:6666:5555:4444"
		natDst := "2001:db8:1234:5678:9abc:def0:1234:5678"
		natSrcPort := uint32(40000 + (i % 20000))
		entries[i] = &pb.SessionEntry{
			SrcAddr:          src,
			DstAddr:          dst,
			SrcPort:          uint32(10000 + (i % 50000)),
			DstPort:          443,
			Protocol:         "TCP",
			State:            "Established",
			PolicyId:         42,
			PolicyName:       "allow-trust-to-untrust-v6-twice-nat",
			IngressZone:      1,
			EgressZone:       2,
			IngressZoneName:  "trust-zone-v6",
			EgressZoneName:   "untrust-zone-v6",
			IngressInterface: "reth0.100",
			EgressInterface:  "reth1.200",
			FwdPackets:       123456,
			FwdBytes:         987654321,
			RevPackets:       654321,
			RevBytes:         123456789,
			AgeSeconds:       100,
			IdleSeconds:      50,
			TimeoutSeconds:   1800,
			SessionId:        uint64(i + 1),
			NatSrcAddr:       natSrc,
			NatSrcPort:       natSrcPort,
			NatDstAddr:       natDst,
			NatDstPort:       8443,
			Nat:              fmt.Sprintf("SNAT [%s]:%d; DNAT [%s]:8443", natSrc, natSrcPort, natDst),
			HaActive:         true,
			HaState:          "Active",
			Origin:           "local",
		}
	}
	resp := &pb.GetSessionsResponse{
		Total:    rowCount,
		Limit:    rowCount,
		NodeId:   1,
		Sessions: entries,
	}

	const grpcDefaultRecv = 4 << 20
	wireSize := proto.Size(resp)
	if wireSize <= grpcDefaultRecv {
		t.Fatalf("PREMISE: 10,000 IPv6 twice-NAT rows encoded to %d bytes, must exceed grpc-go 4 MiB default (%d)",
			wireSize, grpcDefaultRecv)
	}
	if wireSize >= grpcapi.FabricPeerMaxRecvMsgSize {
		t.Fatalf("PREMISE: 10,000 IPv6 twice-NAT rows encoded to %d bytes, must fit under FabricPeerMaxRecvMsgSize (%d)",
			wireSize, grpcapi.FabricPeerMaxRecvMsgSize)
	}
	return resp
}

func startCLIPeerSessionsServer19501(t *testing.T, resp *pb.GetSessionsResponse, sendCap int) int {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	srv := grpc.NewServer(grpc.MaxSendMsgSize(sendCap))
	pb.RegisterBpfrxServiceServer(srv, &cliPeerSessionsServer19501{resp: resp})
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)
	return lis.Addr().(*net.TCPAddr).Port
}

// TestCLIFetchPeerSessions10kIPv6TwiceNAT19501 drives both
// CLI.dialPeerReachedContext and CLI.fetchPeerSessions over loopback TCP
// against a peer returning 10,000 IPv6 SNAT+DNAT rows (> 4 MiB).
//
// RED-on-revert: drop MaxCallRecvMsgSize from pkg/cli/peer.go and both the
// dialPeerReachedContext RPC and fetchPeerSessions fail with ResourceExhausted.
func TestCLIFetchPeerSessions10kIPv6TwiceNAT19501(t *testing.T) {
	bigResp := buildCLI10kIPv6TwiceNATSessions19501(t)
	port := startCLIPeerSessionsServer19501(t, bigResp, grpcapi.FabricPeerMaxRecvMsgSize)

	// CONTROL: default 4 MiB gRPC client fails on the exact same server with
	// client-side ResourceExhausted (not admission busy).
	rawConn, err := grpc.NewClient(peerEndpoint("127.0.0.1", port),
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatalf("control grpc.NewClient: %v", err)
	}
	defer rawConn.Close()
	ctrlCtx, ctrlCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer ctrlCancel()
	_, ctrlErr := pb.NewBpfrxServiceClient(rawConn).GetSessions(ctrlCtx, buildPeerShowRequest(sessionFilter{}))
	if status.Code(ctrlErr) != codes.ResourceExhausted {
		t.Fatalf("CONTROL: default 4 MiB client err = %v (code=%v), want ResourceExhausted",
			ctrlErr, status.Code(ctrlErr))
	}
	if grpcapi.IsPeerAdmissionResourceExhausted(ctrlErr) {
		t.Fatalf("CONTROL: IsPeerAdmissionResourceExhausted(%v) = true, want false", ctrlErr)
	}

	c := &CLI{
		fabricPeerAddrFn: func() []string { return []string{"127.0.0.1"} },
		fabricPeerPort:   port,
	}

	// SUBJECT 1: CLI.dialPeerReachedContext directly.
	conn, reached := c.dialPeerReachedContext(ctrlCtx)
	if !reached || conn == nil {
		t.Fatalf("dialPeerReachedContext = (conn=%v, reached=%v), want connected peer", conn != nil, reached)
	}
	directResp, err := pb.NewBpfrxServiceClient(conn).GetSessions(ctrlCtx, buildPeerShowRequest(sessionFilter{}))
	_ = conn.Close()
	if err != nil {
		t.Fatalf("GetSessions via dialPeerReachedContext failed: %v", err)
	}
	if len(directResp.GetSessions()) != 10000 {
		t.Fatalf("dialPeerReachedContext GetSessions returned %d rows, want 10000", len(directResp.GetSessions()))
	}

	// SUBJECT 2: production CLI.fetchPeerSessions (hardcoded Limit: 10000).
	resp, err := c.fetchPeerSessions(sessionFilter{})
	if err != nil {
		t.Fatalf("CLI.fetchPeerSessions(10k IPv6 twice-NAT) failed: %v", err)
	}
	if len(resp.GetSessions()) != 10000 {
		t.Fatalf("CLI.fetchPeerSessions returned %d rows, want 10000", len(resp.GetSessions()))
	}
	if first := resp.Sessions[0]; !strings.Contains(first.Nat, "SNAT") || !strings.Contains(first.Nat, "DNAT") {
		t.Fatalf("first CLI peer session Nat = %q, want SNAT+DNAT", first.Nat)
	}
}

// TestCLIFetchPeerSessionsEnforcesHardMaxRecvCap19501 verifies the CLI peer
// dialer still enforces the hard 17 MiB DoS ceiling (not unbounded).
func TestCLIFetchPeerSessionsEnforcesHardMaxRecvCap19501(t *testing.T) {
	oversized := &pb.GetSessionsResponse{
		Total:  1,
		NodeId: 1,
		Sessions: []*pb.SessionEntry{
			{
				SrcAddr:    "2001:db8::1",
				DstAddr:    "2001:db8::2",
				PolicyName: strings.Repeat("x", grpcapi.FabricPeerMaxRecvMsgSize+(1<<20)),
			},
		},
	}
	port := startCLIPeerSessionsServer19501(t, oversized, grpcapi.FabricPeerMaxRecvMsgSize+(4<<20))

	c := &CLI{
		fabricPeerAddrFn: func() []string { return []string{"127.0.0.1"} },
		fabricPeerPort:   port,
	}
	_, err := c.fetchPeerSessions(sessionFilter{})
	if status.Code(err) != codes.ResourceExhausted {
		t.Fatalf("oversized (>17 MiB) CLI peer response err = %v (code=%v), want ResourceExhausted",
			err, status.Code(err))
	}
	if grpcapi.IsPeerAdmissionResourceExhausted(err) {
		t.Fatalf("oversized CLI peer response classified as admission busy: %v", err)
	}
	if !strings.Contains(strings.ToLower(err.Error()), "larger than max") {
		t.Fatalf("oversized CLI peer error = %q, want message-size refusal detail", err.Error())
	}
}
