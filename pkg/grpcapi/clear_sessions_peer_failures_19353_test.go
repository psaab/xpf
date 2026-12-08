// #19353: Server.ClearSessions reports partial/dataplane clear failures in-band
// via ClearSessionsResponse{Failures, FailureSummary} with err == nil (even on
// peer-forwarded calls). Server.clearPeerSessions must inspect the peer's
// ClearSessionsResponse and surface Failures > 0 into the caller's clearErrors
// aggregator instead of discarding the response, so remote CLI and REST callers
// do not report a failed cluster-wide clear as clean success (#2468 residual).
//
// FAIL-ON-REVERT: reverting clearPeerSessions to discard resp (`if _, err :=
// ...; err != nil`) leaves Failures == 0 on both clear-all and filtered peer
// in-band failure cells and turns them RED.
package grpcapi

import (
	"context"
	"fmt"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"unicode/utf8"

	"github.com/psaab/xpf/pkg/cluster"
	"github.com/psaab/xpf/pkg/dataplane"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
	"github.com/psaab/xpf/pkg/termsafe"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

type clearPeerStub19353 struct {
	pb.UnimplementedBpfrxServiceServer

	mu            sync.Mutex
	resp          *pb.ClearSessionsResponse
	err           error
	calls         int
	lastReq       *pb.ClearSessionsRequest
	lastForwarded []string
}

func (p *clearPeerStub19353) GetStatus(context.Context, *pb.GetStatusRequest) (*pb.GetStatusResponse, error) {
	return &pb.GetStatusResponse{}, nil
}

func (p *clearPeerStub19353) ClearSessions(ctx context.Context, req *pb.ClearSessionsRequest) (*pb.ClearSessionsResponse, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.calls++
	if req != nil {
		p.lastReq = proto.Clone(req).(*pb.ClearSessionsRequest)
	}
	if md, ok := metadata.FromIncomingContext(ctx); ok {
		p.lastForwarded = append([]string(nil), md.Get("x-peer-forwarded")...)
	}
	if p.err != nil {
		return nil, p.err
	}
	if p.resp == nil {
		return &pb.ClearSessionsResponse{}, nil
	}
	return p.resp, nil
}

func (p *clearPeerStub19353) snapshot() (calls int, req *pb.ClearSessionsRequest, forwarded []string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.calls, p.lastReq, append([]string(nil), p.lastForwarded...)
}

// startClearPeer19353 serves svc over a loopback gRPC listener and points
// peerFabricGRPCPort at its ephemeral port for the duration of t.
func startClearPeer19353(t *testing.T, svc pb.BpfrxServiceServer, opts ...grpc.ServerOption) string {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	srv := grpc.NewServer(opts...)
	pb.RegisterBpfrxServiceServer(srv, svc)
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = srv.Serve(lis)
	}()
	t.Cleanup(func() {
		srv.Stop()
		<-done
	})

	host, port, err := net.SplitHostPort(lis.Addr().String())
	if err != nil {
		t.Fatalf("split %q: %v", lis.Addr(), err)
	}
	oldPort := peerFabricGRPCPort
	peerFabricGRPCPort = port
	t.Cleanup(func() { peerFabricGRPCPort = oldPort })
	return host
}

func newClusterClearServer19353(t *testing.T, dp grpcRuntime, peerHost string) *Server {
	t.Helper()
	return &Server{
		store:            newConfigStore(t, filepath.Join(t.TempDir(), "xpf.conf")),
		dp:               dp,
		cluster:          cluster.NewManager(0, 1),
		fabricPeerAddrFn: func() []string { return []string{peerHost} },
	}
}

func TestClearSessionsPeerInBandFailuresPropagateClearAll_19353(t *testing.T) {
	peer := &clearPeerStub19353{
		resp: &pb.ClearSessionsResponse{
			Ipv4Cleared:    4,
			Ipv6Cleared:    0,
			Failures:       2,
			FailureSummary: "clear-all: session helper unreachable",
		},
	}
	host := startClearPeer19353(t, peer)
	dp := &clearAllPartialDP{
		Manager: dataplane.New(),
		v4:      5,
		v6:      2,
	}
	s := newClusterClearServer19353(t, dp, host)

	resp, err := s.ClearSessions(context.Background(), allReq())
	if err != nil {
		t.Fatalf("ClearSessions unexpected RPC error: %v", err)
	}
	if resp.Ipv4Cleared != 5 || resp.Ipv6Cleared != 2 {
		t.Fatalf("local counts v4=%d v6=%d, want 5/2", resp.Ipv4Cleared, resp.Ipv6Cleared)
	}
	if resp.Failures != 1 {
		t.Fatalf("Failures = %d, want 1 (peer in-band failure); summary=%q", resp.Failures, resp.FailureSummary)
	}
	for _, want := range []string{
		"peer clear",
		"peer node 1",
		"2 failure(s)",
		"clear-all: session helper unreachable",
	} {
		if !strings.Contains(resp.FailureSummary, want) {
			t.Fatalf("FailureSummary = %q, want substring %q", resp.FailureSummary, want)
		}
	}

	calls, gotReq, fwd := peer.snapshot()
	if calls != 1 {
		t.Fatalf("peer ClearSessions calls = %d, want 1", calls)
	}
	if len(fwd) == 0 || fwd[0] != "1" {
		t.Fatalf("peer x-peer-forwarded = %v, want [1]", fwd)
	}
	if gotReq == nil || gotReq.Protocol != "" || gotReq.SourcePrefix != "" {
		t.Fatalf("peer got unexpected filter on clear-all: %+v", gotReq)
	}
}

func TestClearSessionsPeerInBandFailuresPropagateFiltered_19353(t *testing.T) {
	cases := []struct {
		name           string
		peerResp       *pb.ClearSessionsResponse
		wantSubstrings []string
		forbidSuffix   string
	}{
		{
			name: "with_summary",
			peerResp: &pb.ClearSessionsResponse{
				Ipv4Cleared:    1,
				Failures:       3,
				FailureSummary: "v4 forward delete: kernel map delete EBUSY",
			},
			wantSubstrings: []string{
				"peer clear",
				"peer node 1",
				"3 failure(s)",
				"v4 forward delete: kernel map delete EBUSY",
			},
		},
		{
			name: "empty_summary",
			peerResp: &pb.ClearSessionsResponse{
				Failures:       2,
				FailureSummary: "",
			},
			wantSubstrings: []string{
				"peer clear",
				"peer node 1",
				"2 failure(s)",
				"no summary provided",
			},
			forbidSuffix: ": ",
		},
		{
			name: "whitespace_summary",
			peerResp: &pb.ClearSessionsResponse{
				Failures:       1,
				FailureSummary: "   \t\n",
			},
			wantSubstrings: []string{
				"peer clear",
				"peer node 1",
				"1 failure(s)",
				"no summary provided",
			},
			forbidSuffix: ": ",
		},
		{
			name: "negative_failure_count",
			peerResp: &pb.ClearSessionsResponse{
				Failures: -1,
			},
			wantSubstrings: []string{
				"peer clear",
				"peer node 1",
				"invalid failure count -1",
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			peer := &clearPeerStub19353{resp: tc.peerResp}
			host := startClearPeer19353(t, peer)
			dp := &clearFaultGRPCDP{
				Manager:    dataplane.New(),
				v4Sessions: seedGRPCV4(false),
			}
			s := newClusterClearServer19353(t, dp, host)
			req := &pb.ClearSessionsRequest{Protocol: "tcp"}

			resp, err := s.ClearSessions(context.Background(), req)
			if err != nil {
				t.Fatalf("ClearSessions unexpected RPC error: %v", err)
			}
			if resp.Ipv4Cleared != 1 {
				t.Fatalf("Ipv4Cleared = %d, want 1", resp.Ipv4Cleared)
			}
			if resp.Failures != 1 {
				t.Fatalf("Failures = %d, want 1; summary=%q", resp.Failures, resp.FailureSummary)
			}
			if strings.TrimSpace(resp.FailureSummary) == "" {
				t.Fatal("FailureSummary must not be empty")
			}
			for _, want := range tc.wantSubstrings {
				if !strings.Contains(resp.FailureSummary, want) {
					t.Fatalf("FailureSummary = %q, want substring %q", resp.FailureSummary, want)
				}
			}
			if tc.forbidSuffix != "" && strings.HasSuffix(resp.FailureSummary, tc.forbidSuffix) {
				t.Fatalf("FailureSummary = %q must not end with dangling %q", resp.FailureSummary, tc.forbidSuffix)
			}

			calls, gotReq, fwd := peer.snapshot()
			if calls != 1 {
				t.Fatalf("peer ClearSessions calls = %d, want 1", calls)
			}
			if len(fwd) == 0 || fwd[0] != "1" {
				t.Fatalf("peer x-peer-forwarded = %v, want [1]", fwd)
			}
			if gotReq == nil || gotReq.Protocol != "tcp" {
				t.Fatalf("peer req = %+v, want Protocol=tcp", gotReq)
			}
		})
	}
}

func TestClearSessionsPeerHealthyControl_19353(t *testing.T) {
	t.Run("clear_all", func(t *testing.T) {
		peer := &clearPeerStub19353{
			resp: &pb.ClearSessionsResponse{Ipv4Cleared: 9, Ipv6Cleared: 4, Failures: 0},
		}
		host := startClearPeer19353(t, peer)
		dp := &clearAllPartialDP{Manager: dataplane.New(), v4: 3, v6: 1}
		s := newClusterClearServer19353(t, dp, host)

		resp, err := s.ClearSessions(context.Background(), allReq())
		if err != nil {
			t.Fatalf("ClearSessions unexpected RPC error: %v", err)
		}
		if resp.Failures != 0 || resp.FailureSummary != "" {
			t.Fatalf("healthy peer clear-all reported Failures=%d summary=%q, want 0/empty",
				resp.Failures, resp.FailureSummary)
		}
		if resp.Ipv4Cleared != 3 || resp.Ipv6Cleared != 1 {
			t.Fatalf("local counts v4=%d v6=%d, want 3/1", resp.Ipv4Cleared, resp.Ipv6Cleared)
		}
		if calls, _, _ := peer.snapshot(); calls != 1 {
			t.Fatalf("peer calls = %d, want 1", calls)
		}
	})

	t.Run("filtered", func(t *testing.T) {
		peer := &clearPeerStub19353{
			resp: &pb.ClearSessionsResponse{Ipv4Cleared: 2, Failures: 0},
		}
		host := startClearPeer19353(t, peer)
		dp := &clearFaultGRPCDP{
			Manager:    dataplane.New(),
			v4Sessions: seedGRPCV4(false),
		}
		s := newClusterClearServer19353(t, dp, host)

		resp, err := s.ClearSessions(context.Background(), protoReq())
		if err != nil {
			t.Fatalf("ClearSessions unexpected RPC error: %v", err)
		}
		if resp.Failures != 0 || resp.FailureSummary != "" {
			t.Fatalf("healthy peer filtered clear reported Failures=%d summary=%q, want 0/empty",
				resp.Failures, resp.FailureSummary)
		}
		if resp.Ipv4Cleared != 1 {
			t.Fatalf("Ipv4Cleared = %d, want 1", resp.Ipv4Cleared)
		}
		if calls, _, _ := peer.snapshot(); calls != 1 {
			t.Fatalf("peer calls = %d, want 1", calls)
		}
	})
}

func TestClearSessionsPeerTransportErrorControl_19353(t *testing.T) {
	peer := &clearPeerStub19353{
		err: status.Error(codes.Unavailable, "peer shutting down"),
	}
	host := startClearPeer19353(t, peer)
	dp := &clearAllPartialDP{Manager: dataplane.New(), v4: 2, v6: 1}
	s := newClusterClearServer19353(t, dp, host)

	resp, err := s.ClearSessions(context.Background(), allReq())
	if err != nil {
		t.Fatalf("ClearSessions unexpected RPC error: %v", err)
	}
	if resp.Failures != 1 {
		t.Fatalf("Failures = %d, want 1; summary=%q", resp.Failures, resp.FailureSummary)
	}
	for _, want := range []string{"peer clear", "peer node 1", "peer shutting down"} {
		if !strings.Contains(resp.FailureSummary, want) {
			t.Fatalf("FailureSummary = %q, want substring %q", resp.FailureSummary, want)
		}
	}
}

func TestClearSessionsLocalAndPeerFailuresCombine_19353(t *testing.T) {
	peer := &clearPeerStub19353{
		resp: &pb.ClearSessionsResponse{
			Failures:       1,
			FailureSummary: "clear-all: deadline exceeded",
		},
	}
	host := startClearPeer19353(t, peer)
	dp := &clearAllPartialDP{
		Manager: dataplane.New(),
		v4:      3,
		v6:      0,
		err:     fmt.Errorf("ipv6 chunk delete EIO"),
	}
	s := newClusterClearServer19353(t, dp, host)

	resp, err := s.ClearSessions(context.Background(), allReq())
	if err != nil {
		t.Fatalf("ClearSessions unexpected RPC error: %v", err)
	}
	if resp.Ipv4Cleared != 3 || resp.Ipv6Cleared != 0 {
		t.Fatalf("local counts v4=%d v6=%d, want 3/0", resp.Ipv4Cleared, resp.Ipv6Cleared)
	}
	if resp.Failures != 2 {
		t.Fatalf("Failures = %d, want 2 (local + peer); summary=%q", resp.Failures, resp.FailureSummary)
	}
	for _, want := range []string{
		"clear-all: ipv6 chunk delete EIO",
		"peer clear: peer node 1 ClearSessions reported 1 failure(s): clear-all: deadline exceeded",
	} {
		if !strings.Contains(resp.FailureSummary, want) {
			t.Fatalf("FailureSummary = %q, want substring %q", resp.FailureSummary, want)
		}
	}
}

// peerClearEndToEndDP19353 satisfies both GetStatus (for dialPeer's liveness
// probe) and ClearAllSessions (returning a partial clear failure) on a real
// peer *Server instance.
type peerClearEndToEndDP19353 struct {
	*dataplane.Manager
	v4  int
	v6  int
	err error
}

func (d *peerClearEndToEndDP19353) IsLoaded() bool                      { return true }
func (d *peerClearEndToEndDP19353) ClearAllSessions() (int, int, error) { return d.v4, d.v6, d.err }
func (d *peerClearEndToEndDP19353) IterateSessions(func(dataplane.SessionKey, dataplane.SessionValue) bool) error {
	return nil
}
func (d *peerClearEndToEndDP19353) IterateSessionsV6(func(dataplane.SessionKeyV6, dataplane.SessionValueV6) bool) error {
	return nil
}

func TestClearSessionsPeerRealServerEndToEnd_19353(t *testing.T) {
	peerSrv := &Server{
		store: newConfigStore(t, filepath.Join(t.TempDir(), "peer.conf")),
		dp: &peerClearEndToEndDP19353{
			Manager: dataplane.New(),
			v4:      4,
			v6:      0,
			err:     fmt.Errorf("session helper unreachable"),
		},
		cluster: cluster.NewManager(1, 1),
	}
	// Use the real fabric peer-marker interceptor so the peer Server promotes
	// x-peer-forwarded into the unforgeable forwarded capability and takes its
	// forwarded == true path without re-forwarding back to node 0.
	host := startClearPeer19353(t, peerSrv, grpc.UnaryInterceptor(peerMarkerUnaryInterceptor(true)))

	localDP := &clearAllPartialDP{
		Manager: dataplane.New(),
		v4:      6,
		v6:      2,
	}
	localSrv := newClusterClearServer19353(t, localDP, host)

	resp, err := localSrv.ClearSessions(context.Background(), allReq())
	if err != nil {
		t.Fatalf("ClearSessions unexpected RPC error: %v", err)
	}
	if resp.Ipv4Cleared != 6 || resp.Ipv6Cleared != 2 {
		t.Fatalf("local counts v4=%d v6=%d, want 6/2", resp.Ipv4Cleared, resp.Ipv6Cleared)
	}
	if resp.Failures != 1 {
		t.Fatalf("Failures = %d, want 1 (propagated from real peer Server); summary=%q",
			resp.Failures, resp.FailureSummary)
	}
	for _, want := range []string{
		"peer clear",
		"peer node 1",
		"1 failure(s)",
		"session helper unreachable",
	} {
		if !strings.Contains(resp.FailureSummary, want) {
			t.Fatalf("FailureSummary = %q, want substring %q", resp.FailureSummary, want)
		}
	}
}

func TestClearSessionsPeerSummarySanitized_19353(t *testing.T) {
	injected := "\x1b]52;c;Zm9yZ2Vk\x07\r\nforged line\x1b[31mred"
	peer := &clearPeerStub19353{
		resp: &pb.ClearSessionsResponse{
			Failures:       2,
			FailureSummary: injected,
		},
	}
	host := startClearPeer19353(t, peer)
	dp := &clearAllPartialDP{Manager: dataplane.New(), v4: 2, v6: 1}
	s := newClusterClearServer19353(t, dp, host)

	resp, err := s.ClearSessions(context.Background(), allReq())
	if err != nil {
		t.Fatalf("ClearSessions unexpected RPC error: %v", err)
	}
	if resp.Failures != 1 {
		t.Fatalf("Failures = %d, want 1; summary=%q", resp.Failures, resp.FailureSummary)
	}
	if !utf8.ValidString(resp.FailureSummary) {
		t.Fatalf("FailureSummary is not valid UTF-8: %q", resp.FailureSummary)
	}
	if !termsafe.DisplaySafe(resp.FailureSummary) {
		t.Fatalf("FailureSummary contains unsafe raw terminal control bytes: %q", resp.FailureSummary)
	}
	for _, forbidden := range []string{"\x1b", "\n", "\r", "\x07"} {
		if strings.Contains(resp.FailureSummary, forbidden) {
			t.Fatalf("FailureSummary %q must not contain raw control byte %q", resp.FailureSummary, forbidden)
		}
	}
	for _, want := range []string{
		"peer clear",
		"peer node 1",
		"2 failure(s)",
		`\x1b`,
		`\x07`,
		`\x0d`,
		`\x0a`,
		"forged line",
	} {
		if !strings.Contains(resp.FailureSummary, want) {
			t.Fatalf("FailureSummary = %q, want substring %q", resp.FailureSummary, want)
		}
	}
}

func TestClearSessionsPeerSummaryBoundedAndUTF8Safe_19353(t *testing.T) {
	// Place a 3-byte UTF-8 rune ("€" = E2 82 AC) straddling maxPeerClearSummaryBytes
	// so naive byte slicing would split the rune into invalid UTF-8 bytes.
	oversized := strings.Repeat("a", maxPeerClearSummaryBytes-1) + "€" + strings.Repeat("z", 16*1024)
	peer := &clearPeerStub19353{
		resp: &pb.ClearSessionsResponse{
			Failures:       4,
			FailureSummary: oversized,
		},
	}
	host := startClearPeer19353(t, peer)
	dp := &clearAllPartialDP{Manager: dataplane.New(), v4: 3, v6: 1}
	s := newClusterClearServer19353(t, dp, host)

	resp, err := s.ClearSessions(context.Background(), allReq())
	if err != nil {
		t.Fatalf("ClearSessions unexpected RPC error: %v", err)
	}
	if resp.Ipv4Cleared != 3 || resp.Ipv6Cleared != 1 {
		t.Fatalf("local counts v4=%d v6=%d, want 3/1", resp.Ipv4Cleared, resp.Ipv6Cleared)
	}
	if resp.Failures != 1 {
		t.Fatalf("Failures = %d, want 1; summary len=%d", resp.Failures, len(resp.FailureSummary))
	}
	if !utf8.ValidString(resp.FailureSummary) {
		t.Fatalf("FailureSummary is not valid UTF-8")
	}
	if !termsafe.DisplaySafe(resp.FailureSummary) {
		t.Fatalf("FailureSummary is not display-safe")
	}
	if !strings.HasSuffix(resp.FailureSummary, "... (truncated)") {
		t.Fatalf("FailureSummary suffix = %q, want \"... (truncated)\"", resp.FailureSummary[max(0, len(resp.FailureSummary)-32):])
	}
	if len(resp.FailureSummary) > maxPeerClearSummaryBytes+128 {
		t.Fatalf("FailureSummary len = %d, exceeds bounded limit %d", len(resp.FailureSummary), maxPeerClearSummaryBytes+128)
	}
	if strings.Contains(resp.FailureSummary, `\xe2`) || strings.Contains(resp.FailureSummary, "zzz") {
		t.Fatalf("FailureSummary split UTF-8 rune or failed to truncate tail: suffix=%q",
			resp.FailureSummary[max(0, len(resp.FailureSummary)-40):])
	}
}
