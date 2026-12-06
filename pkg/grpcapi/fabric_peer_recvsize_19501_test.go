package grpcapi

import (
	"context"
	"encoding/binary"
	"errors"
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

	"github.com/psaab/xpf/pkg/cluster"
	"github.com/psaab/xpf/pkg/configstore"
	"github.com/psaab/xpf/pkg/dataplane"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
)

// #19501 (#5321 residual on the fabric peer hop):
// Both fabric servers set grpc.MaxSendMsgSize(maxSendMsgSize) = 17 MiB, and
// GetSessions caps pages at 10,000 rows. A 10,000-row page of IPv6 twice-NAT
// SessionEntry rows built by sessionEntryV6 encodes to ~4.5 MiB on the wire,
// exceeding grpc-go's 4 MiB default client MaxCallRecvMsgSize.
//
// Before #19501:
//   1. Server.dialPeerReached (and pkg/cli's CLI.dialPeerReachedContext)
//      omitted grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(...)), so
//      a legitimate 10,000-row IPv6 twice-NAT peer page failed with client-side
//      codes.ResourceExhausted ("grpc: received message larger than max").
//   2. peerFetchErrorStatus mapped EVERY codes.ResourceExhausted to
//      PEER_FETCH_STATUS_BUSY, misreporting a deterministic frame-size refusal
//      as transient peer admission contention.
//   3. Server.dialPeerReached's GetStatus liveness probe treated ANY
//      codes.ResourceExhausted as "peer alive at scan capacity", rather than
//      only admission refusals.

type peerSessionsFixture19501 struct {
	pb.UnimplementedBpfrxServiceServer
	statusResp   *pb.GetStatusResponse
	statusErr    error
	sessionsResp *pb.GetSessionsResponse
	sessionsErr  error
}

func (f *peerSessionsFixture19501) GetStatus(context.Context, *pb.GetStatusRequest) (*pb.GetStatusResponse, error) {
	if f.statusErr != nil {
		return nil, f.statusErr
	}
	if f.statusResp != nil {
		return f.statusResp, nil
	}
	return &pb.GetStatusResponse{DataplaneLoaded: true, ClusterNodeId: 1}, nil
}

func (f *peerSessionsFixture19501) GetSessions(context.Context, *pb.GetSessionsRequest) (*pb.GetSessionsResponse, error) {
	if f.sessionsErr != nil {
		return nil, f.sessionsErr
	}
	return f.sessionsResp, nil
}

func build10kIPv6TwiceNATSessions19501(t *testing.T) *pb.GetSessionsResponse {
	t.Helper()
	const rowCount = 10000
	srcIP := net.ParseIP("2001:db8:1111:2222:3333:4444:5555:6666").To16()
	dstIP := net.ParseIP("2001:db8:aaaa:bbbb:cccc:dddd:eeee:ffff").To16()
	natSrcIP := net.ParseIP("2001:db8:9999:8888:7777:6666:5555:4444").To16()
	natDstIP := net.ParseIP("2001:db8:1234:5678:9abc:def0:1234:5678").To16()

	zoneNames := map[uint16]string{
		1: "trust-zone-v6",
		2: "untrust-zone-v6",
	}
	policyNames := map[uint32]string{
		42: "allow-trust-to-untrust-v6-twice-nat",
	}
	zoneIfaces := map[uint16][]string{
		1: {"reth0.100"},
		2: {"reth1.200"},
	}

	entries := make([]*pb.SessionEntry, rowCount)
	for i := 0; i < rowCount; i++ {
		var key dataplane.SessionKeyV6
		copy(key.SrcIP[:], srcIP)
		copy(key.DstIP[:], dstIP)
		binary.BigEndian.PutUint16(key.SrcIP[14:16], uint16(i))
		key.SrcPort = htons(uint16(10000 + (i % 50000)))
		key.DstPort = htons(443)
		key.Protocol = 6

		var val dataplane.SessionValueV6
		val.State = dataplane.SessStateEstablished
		val.Flags = dataplane.SessFlagSNAT | dataplane.SessFlagDNAT
		val.SessionID = uint64(i + 1)
		val.Created = 1000
		val.LastSeen = 1050
		val.Timeout = 1800
		val.PolicyID = 42
		val.IngressZone = 1
		val.EgressZone = 2
		copy(val.NATSrcIP[:], natSrcIP)
		copy(val.NATDstIP[:], natDstIP)
		val.NATSrcPort = htons(uint16(40000 + (i % 20000)))
		val.NATDstPort = htons(8443)
		val.FwdPackets = 123456
		val.FwdBytes = 987654321
		val.RevPackets = 654321
		val.RevBytes = 123456789

		entries[i] = sessionEntryV6(key, val, 1100, zoneNames, policyNames, zoneIfaces, nil, true)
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
		t.Fatalf("PREMISE: 10,000 sessionEntryV6 twice-NAT rows encoded to %d bytes, must exceed grpc-go 4 MiB default (%d)",
			wireSize, grpcDefaultRecv)
	}
	if wireSize >= FabricPeerMaxRecvMsgSize {
		t.Fatalf("PREMISE: 10,000 sessionEntryV6 twice-NAT rows encoded to %d bytes, must fit under FabricPeerMaxRecvMsgSize (%d)",
			wireSize, FabricPeerMaxRecvMsgSize)
	}
	return resp
}

func htons(v uint16) uint16 {
	var b [2]byte
	binary.BigEndian.PutUint16(b[:], v)
	return binary.NativeEndian.Uint16(b[:])
}

func startPeerSessionsFixture19501(t *testing.T, svc *peerSessionsFixture19501, sendCap int) (host, port string) {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	srv := grpc.NewServer(
		grpc.MaxRecvMsgSize(fabricMaxRecvMsgSize),
		grpc.MaxSendMsgSize(sendCap),
	)
	pb.RegisterBpfrxServiceServer(srv, svc)
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)

	h, p, err := net.SplitHostPort(lis.Addr().String())
	if err != nil {
		t.Fatalf("split addr %q: %v", lis.Addr(), err)
	}
	return h, p
}

func newPeerAliveServer19501(t *testing.T, host, port string) *Server {
	t.Helper()
	oldPort := peerFabricGRPCPort
	peerFabricGRPCPort = port
	t.Cleanup(func() { peerFabricGRPCPort = oldPort })

	mgr := cluster.NewManager(0, 1)
	mgr.SetPeerGroupStateForTesting(0, cluster.StatePrimary)
	if !mgr.PeerAlive() {
		t.Fatal("PREMISE: cluster.Manager must report PeerAlive()==true for fetchPeerSessions test")
	}

	return &Server{
		cluster:          mgr,
		fabricPeerAddrFn: func() []string { return []string{host} },
	}
}

func TestFabricPeerMaxRecvMsgSizeMatchesServerAndStore19501(t *testing.T) {
	if FabricPeerMaxRecvMsgSize != maxSendMsgSize {
		t.Fatalf("FabricPeerMaxRecvMsgSize = %d, want maxSendMsgSize (%d)",
			FabricPeerMaxRecvMsgSize, maxSendMsgSize)
	}
	want := configstore.MaxConfigSize + (1 << 20)
	if FabricPeerMaxRecvMsgSize != want {
		t.Fatalf("FabricPeerMaxRecvMsgSize = %d, want configstore.MaxConfigSize+1MiB (%d, matching #5321)",
			FabricPeerMaxRecvMsgSize, want)
	}
}

// TestServerFetchPeerSessions10kIPv6TwiceNAT19501 proves end-to-end over real
// loopback TCP + gRPC:
//  1. Negative control (default 4 MiB client): fails with ResourceExhausted
//     ("received message larger than max"), and peerFetchErrorStatus does NOT
//     misclassify that transport size failure as PEER_FETCH_STATUS_BUSY.
//  2. Production Server.dialPeerReached + Server.fetchPeerSessions: cleanly
//     round-trips all 10,000 IPv6 SNAT+DNAT sessionEntryV6 rows with
//     PEER_FETCH_STATUS_OK.
//
// RED-on-revert: drop MaxCallRecvMsgSize from Server.dialPeerReached and
// Server.fetchPeerSessions fails with ResourceExhausted.
func TestServerFetchPeerSessions10kIPv6TwiceNAT19501(t *testing.T) {
	bigResp := build10kIPv6TwiceNATSessions19501(t)
	host, port := startPeerSessionsFixture19501(t, &peerSessionsFixture19501{
		sessionsResp: bigResp,
	}, maxSendMsgSize)

	// CONTROL: a default 4 MiB gRPC client against the exact same server fails
	// with client-side ResourceExhausted, and peerFetchErrorStatus must NOT
	// classify that transport message-size failure as PEER_FETCH_STATUS_BUSY.
	rawConn, err := grpc.NewClient(net.JoinHostPort(host, port),
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatalf("control grpc.NewClient: %v", err)
	}
	defer rawConn.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, ctrlErr := pb.NewBpfrxServiceClient(rawConn).GetSessions(ctx, &pb.GetSessionsRequest{Limit: 10000})
	if status.Code(ctrlErr) != codes.ResourceExhausted {
		t.Fatalf("CONTROL: default 4 MiB client err = %v (code=%v), want ResourceExhausted",
			ctrlErr, status.Code(ctrlErr))
	}
	if IsPeerAdmissionResourceExhausted(ctrlErr) {
		t.Fatalf("CONTROL: IsPeerAdmissionResourceExhausted(%v) = true, want false for transport size refusal", ctrlErr)
	}
	if got := peerFetchErrorStatus(ctrlErr); got != pb.PeerFetchStatus_PEER_FETCH_STATUS_UNREACHABLE {
		t.Fatalf("CONTROL: peerFetchErrorStatus(%v) = %v, want UNREACHABLE (not BUSY)", ctrlErr, got)
	}

	// SUBJECT: production Server.fetchPeerSessions -> Server.dialPeerReached.
	s := newPeerAliveServer19501(t, host, port)
	resp := &pb.GetSessionsResponse{}
	s.fetchPeerSessions(ctx, &pb.GetSessionsRequest{IncludePeer: true, Limit: 10000}, resp)

	if resp.PeerStatus != pb.PeerFetchStatus_PEER_FETCH_STATUS_OK {
		t.Fatalf("fetchPeerSessions PeerStatus = %v (err=%q), want OK", resp.PeerStatus, resp.PeerError)
	}
	if resp.PeerError != "" {
		t.Fatalf("fetchPeerSessions PeerError = %q, want empty", resp.PeerError)
	}
	if resp.Peer == nil || len(resp.Peer.Sessions) != 10000 {
		got := 0
		if resp.Peer != nil {
			got = len(resp.Peer.Sessions)
		}
		t.Fatalf("fetchPeerSessions returned %d peer rows, want 10000", got)
	}
	first := resp.Peer.Sessions[0]
	if !strings.Contains(first.Nat, "SNAT") || !strings.Contains(first.Nat, "DNAT") {
		t.Fatalf("first round-tripped row Nat = %q, want SNAT+DNAT", first.Nat)
	}
	if first.NatSrcAddr == "" || first.NatDstAddr == "" {
		t.Fatalf("first round-tripped row lost translated IPv6 addrs: src=%q dst=%q", first.NatSrcAddr, first.NatDstAddr)
	}
}

// TestServerFetchPeerSessionsOversizedBeyondCapNotBusy19501 verifies the hard
// 17 MiB DoS ceiling still fires when a peer returns > FabricPeerMaxRecvMsgSize
// AND that the resulting client-side ResourceExhausted is NOT misclassified as
// PEER_FETCH_STATUS_BUSY.
func TestServerFetchPeerSessionsOversizedBeyondCapNotBusy19501(t *testing.T) {
	oversized := &pb.GetSessionsResponse{
		Total:  1,
		NodeId: 1,
		Sessions: []*pb.SessionEntry{
			{
				SrcAddr:    "2001:db8::1",
				DstAddr:    "2001:db8::2",
				PolicyName: strings.Repeat("x", FabricPeerMaxRecvMsgSize+(1<<20)),
			},
		},
	}
	host, port := startPeerSessionsFixture19501(t, &peerSessionsFixture19501{
		sessionsResp: oversized,
	}, FabricPeerMaxRecvMsgSize+(4<<20))

	s := newPeerAliveServer19501(t, host, port)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	resp := &pb.GetSessionsResponse{}
	s.fetchPeerSessions(ctx, &pb.GetSessionsRequest{IncludePeer: true, Limit: 1}, resp)

	if resp.Peer != nil {
		t.Fatalf("expected >%d-byte response to be rejected by client MaxCallRecvMsgSize cap", FabricPeerMaxRecvMsgSize)
	}
	if resp.PeerStatus == pb.PeerFetchStatus_PEER_FETCH_STATUS_BUSY {
		t.Fatalf("oversized peer response was misclassified as PEER_FETCH_STATUS_BUSY (err=%q)", resp.PeerError)
	}
	if resp.PeerStatus != pb.PeerFetchStatus_PEER_FETCH_STATUS_UNREACHABLE {
		t.Fatalf("oversized peer response PeerStatus = %v, want UNREACHABLE (err=%q)", resp.PeerStatus, resp.PeerError)
	}
	if !strings.Contains(strings.ToLower(resp.PeerError), "larger than max") {
		t.Fatalf("PeerError = %q, want client message-size refusal detail", resp.PeerError)
	}
}

// TestDialPeerReachedProbeMessageSizeNotTreatedAsBusyAlive19501 verifies that
// Server.dialPeerReached distinguishes an admission ResourceExhausted (#8597)
// from a transport message-size ResourceExhausted on the GetStatus probe:
//   - Oversized GetStatusResponse (> 17 MiB): fails the probe (conn==nil),
//     preserves reached==true (#18559 so untargeted failover does not resign),
//     and classifies as UNREACHABLE (not BUSY).
//   - Positive control: admission ResourceExhausted on GetStatus still treats
//     the peer as alive (#8597), and admission ResourceExhausted on GetSessions
//     still classifies as PEER_FETCH_STATUS_BUSY (#8308).
func TestDialPeerReachedProbeMessageSizeNotTreatedAsBusyAlive19501(t *testing.T) {
	t.Run("oversized_probe_not_alive_and_not_busy", func(t *testing.T) {
		host, port := startPeerSessionsFixture19501(t, &peerSessionsFixture19501{
			statusResp: &pb.GetStatusResponse{
				Uptime: strings.Repeat("u", FabricPeerMaxRecvMsgSize+(1<<20)),
			},
		}, FabricPeerMaxRecvMsgSize+(4<<20))

		s := newPeerAliveServer19501(t, host, port)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		conn, reached, err := s.dialPeerReached(ctx)
		if conn != nil {
			_ = conn.Close()
			t.Fatal("dialPeerReached accepted oversized GetStatusResponse as a healthy/busy peer")
		}
		if !reached {
			t.Fatal("dialPeerReached reported reached=false after TCP accepted (#18559 regression)")
		}
		if status.Code(err) != codes.ResourceExhausted {
			t.Fatalf("dialPeerReached err = %v (code=%v), want ResourceExhausted", err, status.Code(err))
		}
		if got := peerFetchErrorStatus(err); got != pb.PeerFetchStatus_PEER_FETCH_STATUS_UNREACHABLE {
			t.Fatalf("peerFetchErrorStatus(oversized probe err) = %v, want UNREACHABLE (not BUSY)", got)
		}
	})

	t.Run("admission_resource_exhausted_preserved", func(t *testing.T) {
		admissionErr := status.Error(codes.ResourceExhausted, "session scan concurrency limit reached; retry shortly")
		host, port := startPeerSessionsFixture19501(t, &peerSessionsFixture19501{
			statusErr:   admissionErr,
			sessionsErr: admissionErr,
		}, maxSendMsgSize)

		s := newPeerAliveServer19501(t, host, port)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		// #8597 K28: admission ResourceExhausted on GetStatus still succeeds dialPeerReached.
		conn, reached, err := s.dialPeerReached(ctx)
		if err != nil || !reached || conn == nil {
			if conn != nil {
				_ = conn.Close()
			}
			t.Fatalf("admission probe dialPeerReached = (conn=%v, reached=%v, err=%v), want live conn (#8597)", conn != nil, reached, err)
		}
		_ = conn.Close()

		// #8308: admission ResourceExhausted on GetSessions still maps to BUSY.
		resp := &pb.GetSessionsResponse{}
		s.fetchPeerSessions(ctx, &pb.GetSessionsRequest{IncludePeer: true, Limit: 10}, resp)
		if resp.PeerStatus != pb.PeerFetchStatus_PEER_FETCH_STATUS_BUSY {
			t.Fatalf("admission refusal fetchPeerSessions PeerStatus = %v, want BUSY (#8308)", resp.PeerStatus)
		}
	})
}

func TestPeerFetchErrorStatusDistinguishesAdmissionFromMessageSize19501(t *testing.T) {
	sizeCases := []struct {
		name string
		err  error
	}{
		{"client_recv_max", status.Error(codes.ResourceExhausted, "grpc: received message larger than max (4370000 vs. 4194304)")},
		{"client_recv_machine_max", status.Error(codes.ResourceExhausted, "grpc: received message larger than max length allowed on current machine (5000000000 vs. 2147483647)")},
		{"decompressed_max_parens", status.Error(codes.ResourceExhausted, "grpc: message after decompression larger than max (5000000 vs. 4194304)")},
		{"decompressed_max_plain", status.Error(codes.ResourceExhausted, "grpc: received message after decompression larger than max 4194304")},
		{"server_send_max", status.Error(codes.ResourceExhausted, "grpc: trying to send message larger than max (18874368 vs. 17825792)")},
		{"stream_send_max", status.Error(codes.ResourceExhausted, "trying to send message larger than max (18874368 vs. 17825792)")},
		{"encode_too_large", status.Error(codes.ResourceExhausted, "grpc: message too large (4294967296 bytes)")},
		{"wrapped_recv_max", fmt.Errorf("fetch peer sessions: %w", status.Error(codes.ResourceExhausted, "grpc: received message larger than max (4370000 vs. 4194304)"))},
	}
	for _, tc := range sizeCases {
		t.Run("size/"+tc.name, func(t *testing.T) {
			if IsPeerAdmissionResourceExhausted(tc.err) {
				t.Errorf("IsPeerAdmissionResourceExhausted(%v) = true, want false", tc.err)
			}
			if got := peerFetchErrorStatus(tc.err); got != pb.PeerFetchStatus_PEER_FETCH_STATUS_UNREACHABLE {
				t.Errorf("peerFetchErrorStatus(%v) = %v, want UNREACHABLE (not BUSY)", tc.err, got)
			}
		})
	}

	admissionCases := []struct {
		name string
		err  error
	}{
		{"local_remote_limiter", status.Error(codes.ResourceExhausted, "peer session fetch concurrency limit reached; retry shortly")},
		{"local_fanout_limiter", status.Error(codes.ResourceExhausted, "peer session fan-out concurrency limit reached; retry shortly")},
		{"peer_scan_limiter", status.Error(codes.ResourceExhausted, "session scan concurrency limit reached; retry shortly")},
		{"wrapped_admission", fmt.Errorf("peer fetch: %w", status.Error(codes.ResourceExhausted, "session walk limiter at capacity"))},
	}
	for _, tc := range admissionCases {
		t.Run("admission/"+tc.name, func(t *testing.T) {
			if !IsPeerAdmissionResourceExhausted(tc.err) {
				t.Errorf("IsPeerAdmissionResourceExhausted(%v) = false, want true", tc.err)
			}
			if got := peerFetchErrorStatus(tc.err); got != pb.PeerFetchStatus_PEER_FETCH_STATUS_BUSY {
				t.Errorf("peerFetchErrorStatus(%v) = %v, want BUSY", tc.err, got)
			}
		})
	}

	otherCases := []error{
		nil,
		errors.New("dial tcp: connection refused"),
		status.Error(codes.Unavailable, "peer down"),
		status.Error(codes.DeadlineExceeded, "context deadline exceeded"),
		status.Error(codes.Unauthenticated, "invalid auth token"),
	}
	for _, err := range otherCases {
		if IsPeerAdmissionResourceExhausted(err) {
			t.Errorf("IsPeerAdmissionResourceExhausted(%v) = true, want false", err)
		}
		if err != nil {
			if got := peerFetchErrorStatus(err); got != pb.PeerFetchStatus_PEER_FETCH_STATUS_UNREACHABLE {
				t.Errorf("peerFetchErrorStatus(%v) = %v, want UNREACHABLE", err, got)
			}
		}
	}
}
