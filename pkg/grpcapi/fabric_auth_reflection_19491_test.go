package grpcapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"net"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/cluster"
	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/configstore"
	"github.com/psaab/xpf/pkg/dataplane"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

// countingClearDP19491 embeds *dataplane.Manager so clear-all, filtered
// ClearSessions, and clear-persistent-nat execute through the real handlers
// and increment exact counters.
type countingClearDP19491 struct {
	*dataplane.Manager
	clearAllCalls           atomic.Int32
	iterV4Calls             atomic.Int32
	iterV6Calls             atomic.Int32
	clearPersistentNATCalls atomic.Int32
}

func (d *countingClearDP19491) IsLoaded() bool { return true }

func (d *countingClearDP19491) ClearAllSessions() (int, int, error) {
	d.clearAllCalls.Add(1)
	return 2, 1, nil
}

func (d *countingClearDP19491) IterateSessions(fn func(dataplane.SessionKey, dataplane.SessionValue) bool) error {
	d.iterV4Calls.Add(1)
	return nil
}

func (d *countingClearDP19491) IterateSessionsFrom(_ *dataplane.SessionKey, fn func(dataplane.SessionKey, dataplane.SessionValue) bool) error {
	d.iterV4Calls.Add(1)
	return nil
}

func (d *countingClearDP19491) IterateSessionsV6(fn func(dataplane.SessionKeyV6, dataplane.SessionValueV6) bool) error {
	d.iterV6Calls.Add(1)
	return nil
}

func (d *countingClearDP19491) IterateSessionsV6From(_ *dataplane.SessionKeyV6, fn func(dataplane.SessionKeyV6, dataplane.SessionValueV6) bool) error {
	d.iterV6Calls.Add(1)
	return nil
}

func (d *countingClearDP19491) ClearPersistentNATLeases() (uint64, error) {
	d.clearPersistentNATCalls.Add(1)
	count := uint64(d.GetPersistentNAT().Len())
	d.GetPersistentNAT().Clear()
	return count, nil
}

// spyFabricService19491 wraps a real *Server registered on a real
// buildFabricServer() so tests count every RPC that actually survives the full
// fabric interceptor chain and enters the handler.
type spyFabricService19491 struct {
	*Server
	clearCalls        atomic.Int32
	systemActionCalls atomic.Int32
}

func (s *spyFabricService19491) ClearSessions(ctx context.Context, req *pb.ClearSessionsRequest) (*pb.ClearSessionsResponse, error) {
	s.clearCalls.Add(1)
	return s.Server.ClearSessions(ctx, req)
}

func (s *spyFabricService19491) SystemAction(ctx context.Context, req *pb.SystemActionRequest) (*pb.SystemActionResponse, error) {
	s.systemActionCalls.Add(1)
	return s.Server.SystemAction(ctx, req)
}

// capturedFabricCall19491 records the exact plaintext wire request and metadata
// captured by an on-segment observer between node0 and node1.
type capturedFabricCall19491 struct {
	method    string
	req       proto.Message
	token     string
	forwarded bool
}

// fabricCaptureProxy19491 acts as a transparent on-segment gRPC MITM between
// node0's dialPeer and node1's real buildFabricServer(): it captures the exact
// request message + xpf-fabric-auth token + x-peer-forwarded header and
// forwards them verbatim to node1 without altering bytes or re-signing.
type fabricCaptureProxy19491 struct {
	pb.UnimplementedBpfrxServiceServer
	upstream pb.BpfrxServiceClient

	mu       sync.Mutex
	captured []capturedFabricCall19491
}

func (p *fabricCaptureProxy19491) forwardMD(ctx context.Context) (context.Context, string, bool) {
	inMD, _ := metadata.FromIncomingContext(ctx)
	outMD := metadata.MD{}
	var token string
	var forwarded bool
	if vals := inMD.Get(fabricAuthMetadataKey); len(vals) > 0 {
		token = vals[0]
		outMD.Set(fabricAuthMetadataKey, vals...)
	}
	if vals := inMD.Get(peerForwardedMetadataKey); len(vals) > 0 {
		forwarded = true
		outMD.Set(peerForwardedMetadataKey, vals...)
	}
	return metadata.NewOutgoingContext(ctx, outMD), token, forwarded
}

func (p *fabricCaptureProxy19491) record(method string, req proto.Message, token string, forwarded bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.captured = append(p.captured, capturedFabricCall19491{
		method:    method,
		req:       proto.Clone(req),
		token:     token,
		forwarded: forwarded,
	})
}

func (p *fabricCaptureProxy19491) snapshot() []capturedFabricCall19491 {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]capturedFabricCall19491, len(p.captured))
	copy(out, p.captured)
	return out
}

func (p *fabricCaptureProxy19491) GetStatus(ctx context.Context, req *pb.GetStatusRequest) (*pb.GetStatusResponse, error) {
	outCtx, _, _ := p.forwardMD(ctx)
	return p.upstream.GetStatus(outCtx, req)
}

func (p *fabricCaptureProxy19491) ClearSessions(ctx context.Context, req *pb.ClearSessionsRequest) (*pb.ClearSessionsResponse, error) {
	outCtx, token, forwarded := p.forwardMD(ctx)
	p.record(pb.BpfrxService_ClearSessions_FullMethodName, req, token, forwarded)
	return p.upstream.ClearSessions(outCtx, req)
}

func (p *fabricCaptureProxy19491) SystemAction(ctx context.Context, req *pb.SystemActionRequest) (*pb.SystemActionResponse, error) {
	outCtx, token, forwarded := p.forwardMD(ctx)
	p.record(pb.BpfrxService_SystemAction_FullMethodName, req, token, forwarded)
	return p.upstream.SystemAction(outCtx, req)
}

type twoNodeFabricHarness19491 struct {
	node0      *Server
	node1      *Server
	spy0       *spyFabricService19491
	spy1       *spyFabricService19491
	dp0        *countingClearDP19491
	dp1        *countingClearDP19491
	proxy      *fabricCaptureProxy19491
	rawClient0 pb.BpfrxServiceClient
	rawClient1 pb.BpfrxServiceClient
	psk        []byte
}

func startTwoNodeFabricHarness19491(t *testing.T) *twoNodeFabricHarness19491 {
	t.Helper()
	isolateClusterState18559(t)

	pskStr := "test-fabric-psk-19491-reflection"
	cfg := &config.ClusterConfig{
		ControlLinkAuthKey: config.NewSecret(pskStr),
		RedundancyGroups: []*config.RedundancyGroup{
			{ID: 0, NodePriorities: map[int]int{0: 100, 1: 90}},
			{ID: 1, NodePriorities: map[int]int{0: 100, 1: 90}},
		},
	}

	store0, err := configstore.New(filepath.Join(t.TempDir(), "node0.conf"))
	if err != nil {
		t.Fatalf("configstore node0: %v", err)
	}
	store1, err := configstore.New(filepath.Join(t.TempDir(), "node1.conf"))
	if err != nil {
		t.Fatalf("configstore node1: %v", err)
	}

	mgr0 := cluster.NewManager(0, 22)
	mgr0.UpdateConfig(cfg)
	mgr0.SetGroupStateForTesting(0, cluster.StatePrimary)
	mgr0.SetGroupStateForTesting(1, cluster.StateSecondary)
	mgr0.SetPeerGroupStateForTesting(1, cluster.StatePrimary)

	mgr1 := cluster.NewManager(1, 22)
	mgr1.UpdateConfig(cfg)
	mgr1.SetGroupStateForTesting(0, cluster.StateSecondary)
	mgr1.SetGroupStateForTesting(1, cluster.StatePrimary)
	mgr1.SetPeerGroupStateForTesting(1, cluster.StateSecondary)

	dp0 := &countingClearDP19491{Manager: dataplane.New()}
	dp1 := &countingClearDP19491{Manager: dataplane.New()}

	node0 := &Server{
		cluster:          mgr0,
		store:            store0,
		dp:               dp0,
		fabricPeerAddrFn: func() []string { return []string{"127.0.0.1"} },
	}
	node1 := &Server{
		cluster: mgr1,
		store:   store1,
		dp:      dp1,
	}
	spy0 := &spyFabricService19491{Server: node0}
	spy1 := &spyFabricService19491{Server: node1}

	// Real buildFabricServer() for node0.
	lis0, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen node0: %v", err)
	}
	t.Cleanup(func() { _ = lis0.Close() })
	srv0 := node0.buildFabricServer()
	pb.RegisterBpfrxServiceServer(srv0, spy0)
	go func() { _ = srv0.Serve(lis0) }()
	t.Cleanup(srv0.Stop)

	// Real buildFabricServer() for node1.
	lis1, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen node1: %v", err)
	}
	t.Cleanup(func() { _ = lis1.Close() })
	srv1 := node1.buildFabricServer()
	pb.RegisterBpfrxServiceServer(srv1, spy1)
	go func() { _ = srv1.Serve(lis1) }()
	t.Cleanup(srv1.Stop)

	// Transparent capture proxy fronting node1 on peerFabricGRPCPort.
	upConn, err := grpc.NewClient(lis1.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatalf("dial node1 upstream: %v", err)
	}
	t.Cleanup(func() { _ = upConn.Close() })

	proxy := &fabricCaptureProxy19491{upstream: pb.NewBpfrxServiceClient(upConn)}
	proxyLis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen proxy: %v", err)
	}
	t.Cleanup(func() { _ = proxyLis.Close() })
	proxySrv := grpc.NewServer()
	pb.RegisterBpfrxServiceServer(proxySrv, proxy)
	go func() { _ = proxySrv.Serve(proxyLis) }()
	t.Cleanup(proxySrv.Stop)

	_, proxyPort, _ := net.SplitHostPort(proxyLis.Addr().String())
	oldPort := peerFabricGRPCPort
	peerFabricGRPCPort = proxyPort
	t.Cleanup(func() { peerFabricGRPCPort = oldPort })

	rawConn0, err := grpc.NewClient(lis0.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatalf("raw dial node0: %v", err)
	}
	t.Cleanup(func() { _ = rawConn0.Close() })

	rawConn1, err := grpc.NewClient(lis1.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatalf("raw dial node1: %v", err)
	}
	t.Cleanup(func() { _ = rawConn1.Close() })

	return &twoNodeFabricHarness19491{
		node0:      node0,
		node1:      node1,
		spy0:       spy0,
		spy1:       spy1,
		dp0:        dp0,
		dp1:        dp1,
		proxy:      proxy,
		rawClient0: pb.NewBpfrxServiceClient(rawConn0),
		rawClient1: pb.NewBpfrxServiceClient(rawConn1),
		psk:        []byte(pskStr),
	}
}

func (h *twoNodeFabricHarness19491) replay(ctx context.Context, client pb.BpfrxServiceClient, cap capturedFabricCall19491, includeForwarded bool) error {
	md := metadata.Pairs(fabricAuthMetadataKey, cap.token)
	if includeForwarded {
		md.Append(peerForwardedMetadataKey, "1")
	}
	callCtx, cancel := context.WithTimeout(metadata.NewOutgoingContext(ctx, md), 5*time.Second)
	defer cancel()
	switch r := cap.req.(type) {
	case *pb.ClearSessionsRequest:
		_, err := client.ClearSessions(callCtx, proto.Clone(r).(*pb.ClearSessionsRequest))
		return err
	case *pb.SystemActionRequest:
		_, err := client.SystemAction(callCtx, proto.Clone(r).(*pb.SystemActionRequest))
		return err
	default:
		return status.Errorf(codes.Internal, "unexpected captured req type %T", cap.req)
	}
}

// TestFabricAuthReflection19491_EndToEndTwoServerBlocksReflectionAndResigning
// reproduces the exact #19491 attack end-to-end across two real Servers sharing
// a control-link PSK and running real buildFabricServer() chains:
//   - Legitimate node0 -> node1 ClearSessions (clear-all and filtered),
//     cluster-failover (RG-specific and data-all), and clear-persistent-nat
//     succeed once.
//   - Replaying the captured bytes + token to node0 WITHOUT x-peer-forwarded is
//     rejected Unauthenticated at node0 with zero second execution at node0 and
//     zero re-signing / second execution at node1.
//   - Replaying WITH x-peer-forwarded intact is also rejected Unauthenticated.
//   - Replaying AFTER resetting node0's replay cache (simulating a daemon
//     restart inside the ±30s window) is STILL rejected Unauthenticated with
//     "different cluster node" for BOTH includeForwarded=true (where ONLY Layer
//     2 target-node binding can reject) and includeForwarded=false.
func TestFabricAuthReflection19491_EndToEndTwoServerBlocksReflectionAndResigning(t *testing.T) {
	cases := []struct {
		name         string
		trigger      func(t *testing.T, h *twoNodeFabricHarness19491)
		wantMethod   string
		checkNode0   func(t *testing.T, h *twoNodeFabricHarness19491)
		checkNode1   func(t *testing.T, h *twoNodeFabricHarness19491)
		checkNoDelta func(t *testing.T, h *twoNodeFabricHarness19491)
	}{
		{
			name: "clear-sessions-all",
			trigger: func(t *testing.T, h *twoNodeFabricHarness19491) {
				resp, err := h.node0.ClearSessions(context.Background(), &pb.ClearSessionsRequest{})
				if err != nil {
					t.Fatalf("legitimate ClearSessions (all): %v", err)
				}
				if resp.GetFailures() != 0 {
					t.Fatalf("legitimate ClearSessions (all) partial failures: %d (%s)", resp.GetFailures(), resp.GetFailureSummary())
				}
			},
			wantMethod: pb.BpfrxService_ClearSessions_FullMethodName,
			checkNode0: func(t *testing.T, h *twoNodeFabricHarness19491) {
				if got := h.dp0.clearAllCalls.Load(); got != 1 {
					t.Fatalf("node0 ClearAllSessions calls after legitimate clear = %d, want 1", got)
				}
			},
			checkNode1: func(t *testing.T, h *twoNodeFabricHarness19491) {
				if got := h.dp1.clearAllCalls.Load(); got != 1 || h.spy1.clearCalls.Load() != 1 {
					t.Fatalf("node1 ClearSessions calls after legitimate clear = dp:%d spy:%d, want 1/1", h.dp1.clearAllCalls.Load(), h.spy1.clearCalls.Load())
				}
			},
			checkNoDelta: func(t *testing.T, h *twoNodeFabricHarness19491) {
				if got := h.spy0.clearCalls.Load(); got != 0 {
					t.Fatalf("reflected ClearSessions reached node0 fabric handler %d times, want 0", got)
				}
				if got := h.dp0.clearAllCalls.Load(); got != 1 {
					t.Fatalf("node0 ClearAllSessions calls after reflection = %d, want 1", got)
				}
				if got := h.dp1.clearAllCalls.Load(); got != 1 || h.spy1.clearCalls.Load() != 1 {
					t.Fatalf("node1 executed reflected ClearSessions again: dp=%d spy=%d, want 1/1", h.dp1.clearAllCalls.Load(), h.spy1.clearCalls.Load())
				}
			},
		},
		{
			name: "clear-sessions-filtered",
			trigger: func(t *testing.T, h *twoNodeFabricHarness19491) {
				resp, err := h.node0.ClearSessions(context.Background(), &pb.ClearSessionsRequest{Protocol: "tcp"})
				if err != nil {
					t.Fatalf("legitimate ClearSessions (filtered): %v", err)
				}
				if resp.GetFailures() != 0 {
					t.Fatalf("legitimate ClearSessions (filtered) partial failures: %d (%s)", resp.GetFailures(), resp.GetFailureSummary())
				}
			},
			wantMethod: pb.BpfrxService_ClearSessions_FullMethodName,
			checkNode0: func(t *testing.T, h *twoNodeFabricHarness19491) {
				if got := h.dp0.iterV4Calls.Load(); got != 1 {
					t.Fatalf("node0 filtered IterateSessions calls after legitimate clear = %d, want 1", got)
				}
			},
			checkNode1: func(t *testing.T, h *twoNodeFabricHarness19491) {
				if got := h.dp1.iterV4Calls.Load(); got != 1 || h.spy1.clearCalls.Load() != 1 {
					t.Fatalf("node1 filtered ClearSessions calls after legitimate clear = dp:%d spy:%d, want 1/1", h.dp1.iterV4Calls.Load(), h.spy1.clearCalls.Load())
				}
			},
			checkNoDelta: func(t *testing.T, h *twoNodeFabricHarness19491) {
				if got := h.spy0.clearCalls.Load(); got != 0 {
					t.Fatalf("reflected filtered ClearSessions reached node0 fabric handler %d times, want 0", got)
				}
				if got := h.dp0.iterV4Calls.Load(); got != 1 {
					t.Fatalf("node0 filtered IterateSessions calls after reflection = %d, want 1", got)
				}
				if got := h.dp1.iterV4Calls.Load(); got != 1 || h.spy1.clearCalls.Load() != 1 {
					t.Fatalf("node1 executed reflected filtered ClearSessions again: dp=%d spy=%d, want 1/1", h.dp1.iterV4Calls.Load(), h.spy1.clearCalls.Load())
				}
			},
		},
		{
			name: "cluster-failover-rg1-node1",
			trigger: func(t *testing.T, h *twoNodeFabricHarness19491) {
				resp, err := h.node0.SystemAction(context.Background(), &pb.SystemActionRequest{Action: "cluster-failover:1:node1"})
				if err != nil {
					t.Fatalf("legitimate cluster-failover:1:node1: %v", err)
				}
				if resp == nil || resp.GetMessage() == "" {
					t.Fatal("legitimate cluster-failover:1:node1 returned empty response")
				}
			},
			wantMethod: pb.BpfrxService_SystemAction_FullMethodName,
			checkNode0: func(t *testing.T, h *twoNodeFabricHarness19491) {},
			checkNode1: func(t *testing.T, h *twoNodeFabricHarness19491) {
				if got := h.spy1.systemActionCalls.Load(); got != 1 {
					t.Fatalf("node1 SystemAction calls after legitimate failover = %d, want 1", got)
				}
			},
			checkNoDelta: func(t *testing.T, h *twoNodeFabricHarness19491) {
				if got := h.spy0.systemActionCalls.Load(); got != 0 {
					t.Fatalf("reflected cluster-failover reached node0 fabric handler %d times, want 0", got)
				}
				if got := h.spy1.systemActionCalls.Load(); got != 1 {
					t.Fatalf("node1 executed reflected cluster-failover again: calls=%d, want 1", got)
				}
			},
		},
		{
			name: "cluster-failover-data-node1",
			trigger: func(t *testing.T, h *twoNodeFabricHarness19491) {
				resp, err := h.node0.SystemAction(context.Background(), &pb.SystemActionRequest{Action: "cluster-failover-data:node1"})
				if err != nil {
					t.Fatalf("legitimate cluster-failover-data:node1: %v", err)
				}
				if resp == nil || resp.GetMessage() == "" {
					t.Fatal("legitimate cluster-failover-data:node1 returned empty response")
				}
			},
			wantMethod: pb.BpfrxService_SystemAction_FullMethodName,
			checkNode0: func(t *testing.T, h *twoNodeFabricHarness19491) {},
			checkNode1: func(t *testing.T, h *twoNodeFabricHarness19491) {
				if got := h.spy1.systemActionCalls.Load(); got != 1 {
					t.Fatalf("node1 SystemAction calls after legitimate data failover = %d, want 1", got)
				}
			},
			checkNoDelta: func(t *testing.T, h *twoNodeFabricHarness19491) {
				if got := h.spy0.systemActionCalls.Load(); got != 0 {
					t.Fatalf("reflected data failover reached node0 fabric handler %d times, want 0", got)
				}
				if got := h.spy1.systemActionCalls.Load(); got != 1 {
					t.Fatalf("node1 executed reflected data failover again: calls=%d, want 1", got)
				}
			},
		},
		{
			name: "clear-persistent-nat",
			trigger: func(t *testing.T, h *twoNodeFabricHarness19491) {
				binding := &dataplane.PersistentNATBinding{
					SrcIP: netip.MustParseAddr("10.0.0.10"), SrcPort: 40000,
					NatIP: netip.MustParseAddr("192.0.2.10"), NatPort: 50000, PoolName: "pool-a",
				}
				h.dp0.GetPersistentNAT().Save(binding)
				h.dp1.GetPersistentNAT().Save(binding)
				resp, err := h.node0.SystemAction(context.Background(), &pb.SystemActionRequest{Action: "clear-persistent-nat"})
				if err != nil {
					t.Fatalf("legitimate clear-persistent-nat: %v", err)
				}
				if resp == nil || strings.Contains(resp.GetMessage(), "WARNING:") {
					t.Fatalf("legitimate clear-persistent-nat unexpected response: %v", resp)
				}
			},
			wantMethod: pb.BpfrxService_SystemAction_FullMethodName,
			checkNode0: func(t *testing.T, h *twoNodeFabricHarness19491) {
				if got := h.dp0.clearPersistentNATCalls.Load(); got != 1 {
					t.Fatalf("node0 ClearPersistentNATLeases calls after legitimate clear = %d, want 1", got)
				}
			},
			checkNode1: func(t *testing.T, h *twoNodeFabricHarness19491) {
				if got := h.dp1.clearPersistentNATCalls.Load(); got != 1 || h.spy1.systemActionCalls.Load() != 1 {
					t.Fatalf("node1 clear-persistent-nat calls after legitimate clear = dp:%d spy:%d, want 1/1",
						h.dp1.clearPersistentNATCalls.Load(), h.spy1.systemActionCalls.Load())
				}
			},
			checkNoDelta: func(t *testing.T, h *twoNodeFabricHarness19491) {
				if got := h.spy0.systemActionCalls.Load(); got != 0 {
					t.Fatalf("reflected clear-persistent-nat reached node0 fabric handler %d times, want 0", got)
				}
				if got := h.dp0.clearPersistentNATCalls.Load(); got != 1 {
					t.Fatalf("node0 ClearPersistentNATLeases calls after reflection = %d, want 1", got)
				}
				if got := h.dp1.clearPersistentNATCalls.Load(); got != 1 || h.spy1.systemActionCalls.Load() != 1 {
					t.Fatalf("node1 executed reflected clear-persistent-nat again: dp=%d spy=%d, want 1/1",
						h.dp1.clearPersistentNATCalls.Load(), h.spy1.systemActionCalls.Load())
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := startTwoNodeFabricHarness19491(t)

			// 1. Legitimate node0 -> node1 mutation.
			tc.trigger(t, h)
			tc.checkNode0(t, h)
			tc.checkNode1(t, h)

			caps := h.proxy.snapshot()
			if len(caps) != 1 {
				t.Fatalf("captured node0->node1 fabric mutations = %d, want 1", len(caps))
			}
			capCall := caps[0]
			if capCall.method != tc.wantMethod || capCall.token == "" || !capCall.forwarded {
				t.Fatalf("captured call = {method:%q token:%q forwarded:%v}, want method=%q non-empty token forwarded=true",
					capCall.method, capCall.token, capCall.forwarded, tc.wantMethod)
			}

			// Verify outbound nonce carries signed target=1 and forwarded=1.
			target, flags, bound := parseFabricNonceTargetBinding(fabricMutationNonce(capCall.req))
			if !bound || target != 1 || flags != fabricNonceFlagForwarded {
				t.Fatalf("outbound nonce binding = (target=%d, flags=%#x, bound=%v), want (1, %#x, true)",
					target, flags, bound, fabricNonceFlagForwarded)
			}

			// 2. Exact #19491 attack: reflect captured bytes+token to node0 WITHOUT x-peer-forwarded.
			err := h.replay(context.Background(), h.rawClient0, capCall, false)
			if status.Code(err) != codes.Unauthenticated {
				t.Fatalf("reflected replay without x-peer-forwarded status = %s (%v), want Unauthenticated", status.Code(err), err)
			}
			tc.checkNoDelta(t, h)
			if got := len(h.proxy.snapshot()); got != 1 {
				t.Fatalf("node0 re-forwarded reflected mutation to node1: proxy calls = %d, want 1", got)
			}

			// 3. Variant: reflect WITH x-peer-forwarded preserved against node0.
			err = h.replay(context.Background(), h.rawClient0, capCall, true)
			if status.Code(err) != codes.Unauthenticated {
				t.Fatalf("reflected replay with x-peer-forwarded status = %s (%v), want Unauthenticated", status.Code(err), err)
			}
			tc.checkNoDelta(t, h)

			// 4. Post-restart cold-cache variant: lock-safely reset node0's replay
			// cache (simulating a daemon restart inside the ±30s window) and replay
			// with BOTH includeForwarded=true (where ONLY targetNodeID != localNodeID
			// rejects) and includeForwarded=false.
			h.node0.fabricMutationReplay.reset()
			for _, includeForwarded := range []bool{true, false} {
				err = h.replay(context.Background(), h.rawClient0, capCall, includeForwarded)
				if status.Code(err) != codes.Unauthenticated || !strings.Contains(err.Error(), "different cluster node") {
					t.Fatalf("post-restart cold-cache reflection (includeForwarded=%v) status = %s (%v), want Unauthenticated containing 'different cluster node'",
						includeForwarded, status.Code(err), err)
				}
				tc.checkNoDelta(t, h)
				if got := len(h.proxy.snapshot()); got != 1 {
					t.Fatalf("cold-cache node0 re-forwarded reflected mutation to node1: proxy calls = %d, want 1", got)
				}
			}
		})
	}
}

// TestFabricAuthReflection19491_InTransitBidirectionalForwardedBindingAndUnsupportedFlags
// verifies Layer 2 metadata and flag checks independently on the legitimate
// target node (node1):
//   - Stripping x-peer-forwarded when signed flag=1 fails Unauthenticated without
//     burning the nonce, so the genuine copy with x-peer-forwarded=1 still succeeds.
//   - Injecting x-peer-forwarded when signed flag=0 fails Unauthenticated without
//     burning the nonce, so the genuine copy without x-peer-forwarded still succeeds.
//   - Setting an unsupported flag bit (e.g. 0x02) with a valid PSK HMAC fails
//     Unauthenticated ("unsupported nonce binding flags") without consuming the
//     replay cache slot.
func TestFabricAuthReflection19491_InTransitBidirectionalForwardedBindingAndUnsupportedFlags(t *testing.T) {
	h := startTwoNodeFabricHarness19491(t)
	method := pb.BpfrxService_ClearSessions_FullMethodName
	creds := NewFabricAuthCreds(func() []byte { return h.psk })

	mintForNode1 := func(ctx context.Context, protoFilter string) capturedFabricCall19491 {
		var signedReq *pb.ClearSessionsRequest
		var token string
		invoker := func(c context.Context, _ string, req, _ interface{}, _ *grpc.ClientConn, _ ...grpc.CallOption) error {
			md, err := creds.GetRequestMetadata(c)
			if err != nil {
				return err
			}
			signedReq = proto.Clone(req.(*pb.ClearSessionsRequest)).(*pb.ClearSessionsRequest)
			token = md[fabricAuthMetadataKey]
			return nil
		}
		if err := h.node0.fabricAuthUnaryClientInterceptor(
			ctx, method, &pb.ClearSessionsRequest{Protocol: protoFilter}, nil, nil, invoker,
		); err != nil {
			t.Fatalf("client interceptor: %v", err)
		}
		return capturedFabricCall19491{
			method:    method,
			req:       signedReq,
			token:     token,
			forwarded: outgoingPeerForwarded(ctx),
		}
	}

	// Direction A: signed flag=1, attacker strips x-peer-forwarded in transit to node1.
	fwdCtx := metadata.AppendToOutgoingContext(context.Background(), peerForwardedMetadataKey, "1")
	capFwd := mintForNode1(fwdCtx, "tcp")
	err := h.replay(context.Background(), h.rawClient1, capFwd, false)
	if status.Code(err) != codes.Unauthenticated || !strings.Contains(err.Error(), "x-peer-forwarded") {
		t.Fatalf("stripped-marker delivery to node1 status = %s (%v), want Unauthenticated naming x-peer-forwarded", status.Code(err), err)
	}
	if got := h.spy1.clearCalls.Load(); got != 0 {
		t.Fatalf("stripped-marker delivery reached node1 handler %d times, want 0", got)
	}
	if err := h.replay(context.Background(), h.rawClient1, capFwd, true); err != nil {
		t.Fatalf("genuine forwarded copy rejected after stripped attempt: %v", err)
	}
	if got := h.spy1.clearCalls.Load(); got != 1 {
		t.Fatalf("genuine forwarded delivery node1 handler calls = %d, want 1", got)
	}
	if err := h.replay(context.Background(), h.rawClient1, capFwd, true); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("second delivery to node1 status = %s (%v), want Unauthenticated", status.Code(err), err)
	}

	// Direction B: signed flag=0, attacker injects x-peer-forwarded: 1 in transit to node1.
	capNoFwd := mintForNode1(context.Background(), "udp")
	err = h.replay(context.Background(), h.rawClient1, capNoFwd, true)
	if status.Code(err) != codes.Unauthenticated || !strings.Contains(err.Error(), "x-peer-forwarded") {
		t.Fatalf("injected-marker delivery to node1 status = %s (%v), want Unauthenticated naming x-peer-forwarded", status.Code(err), err)
	}
	if got := h.spy1.clearCalls.Load(); got != 1 {
		t.Fatalf("injected-marker delivery reached node1 handler: calls=%d, want 1", got)
	}
	if err := h.replay(context.Background(), h.rawClient1, capNoFwd, false); err != nil {
		t.Fatalf("genuine non-forwarded copy rejected after injected attempt: %v", err)
	}
	if got := h.spy1.clearCalls.Load(); got != 2 {
		t.Fatalf("genuine non-forwarded delivery node1 handler calls = %d, want 2", got)
	}

	// Unsupported flag bit (0x02) with a valid PSK HMAC must fail closed without
	// consuming the nonce in node1's replay cache.
	badNonce := make([]byte, fabricNonceTargetLen)
	copy(badNonce, fabricNonceTargetMagic)
	badNonce[len(fabricNonceTargetMagic)] = 1      // target = node1
	badNonce[len(fabricNonceTargetMagic)+1] = 0x02 // unsupported flag bit
	copy(badNonce[fabricNonceTargetPrefix:], bytes.Repeat([]byte{0x5a}, fabricNonceTargetLen-fabricNonceTargetPrefix))
	badReq := &pb.ClearSessionsRequest{Protocol: "icmp", FabricNonce: badNonce}
	badDigest, err := fabricRequestDigest(badReq)
	if err != nil {
		t.Fatalf("digest: %v", err)
	}
	badTok := fabricAuthTokenHexForDigest(h.psk, time.Now(), method, badDigest)
	err = h.replay(context.Background(), h.rawClient1, capturedFabricCall19491{
		method: method,
		req:    badReq,
		token:  badTok,
	}, false)
	if status.Code(err) != codes.Unauthenticated || !strings.Contains(err.Error(), "unsupported nonce binding flags") {
		t.Fatalf("unsupported nonce flags status = %s (%v), want Unauthenticated containing 'unsupported nonce binding flags'", status.Code(err), err)
	}
	if got := h.spy1.clearCalls.Load(); got != 2 {
		t.Fatalf("unsupported flags request reached node1 handler: calls=%d, want 2", got)
	}
	badID := sha256.Sum256(badNonce)
	h.node1.fabricMutationReplay.mu.Lock()
	_, burned := h.node1.fabricMutationReplay.seen[badID]
	h.node1.fabricMutationReplay.mu.Unlock()
	if burned {
		t.Fatal("unsupported flags rejection unexpectedly consumed a replay cache slot on node1")
	}
}

// TestFabricAuthReflection19491_Layer1OutboundNonceBlocksUntargetedReflection
// verifies Layer 1 independently: even on a Server with no cluster manager
// (so no target-node tag is stamped in FabricNonce), Server.fabricAuthUnaryClientInterceptor
// pre-consumes the outbound nonce in s.fabricMutationReplay before transmit, so
// reflecting the packet back to the sender fails Unauthenticated ("already used").
// Also verifies fail-closed ResourceExhausted when the sender's cache is full.
func TestFabricAuthReflection19491_Layer1OutboundNonceBlocksUntargetedReflection(t *testing.T) {
	now := time.Unix(1_800_000_000, 0).UTC()
	s := keyedServer(fabricTestKey)
	s.fabricAuthNowFn = func() time.Time { return now }
	s.fabricMutationReplay.nowFn = func() time.Time { return now }

	creds := fabricAuthCreds{keyFn: s.fabricAuthKey}
	var signedReq *pb.ClearSessionsRequest
	var token string
	invoker := func(ctx context.Context, _ string, req, _ interface{}, _ *grpc.ClientConn, _ ...grpc.CallOption) error {
		md, err := creds.GetRequestMetadata(ctx)
		if err != nil {
			return err
		}
		signedReq = proto.Clone(req.(*pb.ClearSessionsRequest)).(*pb.ClearSessionsRequest)
		token = md[fabricAuthMetadataKey]
		return nil
	}
	method := pb.BpfrxService_ClearSessions_FullMethodName
	if err := s.fabricAuthUnaryClientInterceptor(context.Background(), method, &pb.ClearSessionsRequest{Protocol: "udp"}, nil, nil, invoker); err != nil {
		t.Fatalf("outbound client interceptor: %v", err)
	}
	if _, _, bound := parseFabricNonceTargetBinding(signedReq.GetFabricNonce()); bound {
		t.Fatal("expected untagged nonce when s.cluster == nil")
	}

	var calls atomic.Int32
	_, err := s.fabricAuthUnaryInterceptor(ctxWithToken(token), signedReq,
		&grpc.UnaryServerInfo{FullMethod: method},
		func(context.Context, interface{}) (interface{}, error) {
			calls.Add(1)
			return "ok", nil
		})
	if status.Code(err) != codes.Unauthenticated || !strings.Contains(err.Error(), "already used") {
		t.Fatalf("reflected untargeted outbound mutation status = %s (%v), want Unauthenticated already-used", status.Code(err), err)
	}
	if calls.Load() != 0 {
		t.Fatalf("reflected mutation entered handler %d times, want 0", calls.Load())
	}

	// Fill sender replay cache to capacity and verify outbound mutation fails closed
	// BEFORE invoking the network invoker.
	window := fabricAuthWindow(now)
	for i := range fabricMutationReplayCacheCapacity {
		var key [sha256.Size]byte
		key[0] = byte(i)
		key[1] = byte(i >> 8)
		key[2] = 0xee
		_ = s.fabricMutationReplay.consumeAt(key, window, window)
	}
	invoked := false
	err = s.fabricAuthUnaryClientInterceptor(context.Background(), method, &pb.ClearSessionsRequest{Protocol: "icmp"}, nil, nil,
		func(context.Context, string, interface{}, interface{}, *grpc.ClientConn, ...grpc.CallOption) error {
			invoked = true
			return nil
		})
	if status.Code(err) != codes.ResourceExhausted {
		t.Fatalf("outbound mutation with full replay cache status = %s (%v), want ResourceExhausted", status.Code(err), err)
	}
	if invoked {
		t.Fatal("outbound mutation transmitted despite full sender replay cache")
	}
}

// TestFabricAuthReflection19491_Layer3LegacyUntaggedFabricCallNeverReforwards
// verifies Layer 3 independently: even if a legacy pre-#19491 (untagged) nonce
// arrives on node0's real buildFabricServer() WITHOUT x-peer-forwarded and with
// a cold replay cache, fabricAuthUnaryContext ensures peerForwardedFromContext
// is true so node0 NEVER re-signs or re-forwards cluster-failover,
// ClearSessions, or clear-persistent-nat to node1.
func TestFabricAuthReflection19491_Layer3LegacyUntaggedFabricCallNeverReforwards(t *testing.T) {
	h := startTwoNodeFabricHarness19491(t)

	// 1. Legacy untagged cluster-failover:1:node1 without x-peer-forwarded against node0:
	// must fail FailedPrecondition ("not local") and NEVER re-forward to node1.
	failReq := &pb.SystemActionRequest{
		Action:      "cluster-failover:1:node1",
		FabricNonce: bytes.Repeat([]byte{0x33}, sha256.Size), // untagged legacy nonce
	}
	failDigest, err := fabricRequestDigest(failReq)
	if err != nil {
		t.Fatalf("digest: %v", err)
	}
	failToken := fabricAuthTokenHexForDigest(h.psk, time.Now(), pb.BpfrxService_SystemAction_FullMethodName, failDigest)
	err = h.replay(context.Background(), h.rawClient0, capturedFabricCall19491{
		method: pb.BpfrxService_SystemAction_FullMethodName,
		req:    failReq,
		token:  failToken,
	}, false)
	if status.Code(err) != codes.FailedPrecondition || !strings.Contains(err.Error(), "not local") {
		t.Fatalf("legacy untagged failover without x-peer-forwarded status = %s (%v), want FailedPrecondition not-local", status.Code(err), err)
	}
	if got := len(h.proxy.snapshot()); got != 0 {
		t.Fatalf("node0 re-forwarded legacy untagged failover to node1: proxy calls = %d, want 0", got)
	}

	// 2. Legacy untagged ClearSessions without x-peer-forwarded against node0:
	// must NEVER call clearPeerSessions / re-forward to node1.
	clearReq := &pb.ClearSessionsRequest{
		Protocol:    "tcp",
		FabricNonce: bytes.Repeat([]byte{0x44}, sha256.Size), // untagged legacy nonce
	}
	clearDigest, err := fabricRequestDigest(clearReq)
	if err != nil {
		t.Fatalf("digest: %v", err)
	}
	clearToken := fabricAuthTokenHexForDigest(h.psk, time.Now(), pb.BpfrxService_ClearSessions_FullMethodName, clearDigest)
	if err := h.replay(context.Background(), h.rawClient0, capturedFabricCall19491{
		method: pb.BpfrxService_ClearSessions_FullMethodName,
		req:    clearReq,
		token:  clearToken,
	}, false); err != nil {
		t.Fatalf("legacy untagged ClearSessions: %v", err)
	}
	if got := len(h.proxy.snapshot()); got != 0 {
		t.Fatalf("node0 re-forwarded legacy untagged ClearSessions to node1: proxy calls = %d, want 0", got)
	}
	if got := h.spy1.clearCalls.Load(); got != 0 {
		t.Fatalf("node1 received re-forwarded ClearSessions: calls = %d, want 0", got)
	}

	// 3. Legacy untagged clear-persistent-nat without x-peer-forwarded against node0:
	// must NEVER call proxyPeerSystemAction / re-forward to node1.
	natReq := &pb.SystemActionRequest{
		Action:      "clear-persistent-nat",
		FabricNonce: bytes.Repeat([]byte{0x55}, sha256.Size), // untagged legacy nonce
	}
	natDigest, err := fabricRequestDigest(natReq)
	if err != nil {
		t.Fatalf("digest: %v", err)
	}
	natToken := fabricAuthTokenHexForDigest(h.psk, time.Now(), pb.BpfrxService_SystemAction_FullMethodName, natDigest)
	if err := h.replay(context.Background(), h.rawClient0, capturedFabricCall19491{
		method: pb.BpfrxService_SystemAction_FullMethodName,
		req:    natReq,
		token:  natToken,
	}, false); err != nil {
		t.Fatalf("legacy untagged clear-persistent-nat: %v", err)
	}
	if got := len(h.proxy.snapshot()); got != 0 {
		t.Fatalf("node0 re-forwarded legacy untagged clear-persistent-nat to node1: proxy calls = %d, want 0", got)
	}
	if got := h.spy1.systemActionCalls.Load(); got != 0 {
		t.Fatalf("node1 received re-forwarded clear-persistent-nat: calls = %d, want 0", got)
	}
}

// TestFabricAuthReflection19491_Layer3NoPeerReadOnlyFabricCallNeverReproxies
// verifies that fabric-admitted read-only ShowText(chassis-forwarding) and
// MonitorInterface streams are structurally treated as peer-forwarded even when
// xpf-no-peer metadata is stripped on the wire.
func TestFabricAuthReflection19491_Layer3NoPeerReadOnlyFabricCallNeverReproxies(t *testing.T) {
	mgr0 := cluster.NewManager(0, 22)
	dialed := false
	s := &Server{
		cluster: mgr0,
		fabricPeerAddrFn: func() []string {
			dialed = true
			return []string{"127.0.0.1"}
		},
	}

	// Fabric-admitted unary context with NO xpf-no-peer marker must render local-only
	// and never call fabricPeerAddrFn / dialPeer.
	var buf strings.Builder
	s.showChassisForwarding(withFabricAuthUnaryContext(context.Background()), &buf)
	if dialed {
		t.Fatal("showChassisForwarding dialed peer for a fabric-admitted unary context without xpf-no-peer")
	}
	if strings.Contains(buf.String(), "node0:") {
		t.Fatalf("showChassisForwarding composed multi-node cluster blocks on fabric context: %q", buf.String())
	}

	// Fabric-admitted stream context with NO xpf-no-peer marker must report peer-forwarded;
	// bare loopback context remains false.
	if !monitorRequestForwardedFromPeer(withFabricAuthStreamContext(context.Background())) {
		t.Fatal("monitorRequestForwardedFromPeer returned false for a fabric-admitted stream context")
	}
	if monitorRequestForwardedFromPeer(context.Background()) {
		t.Fatal("monitorRequestForwardedFromPeer returned true for a bare loopback context")
	}
}

// TestFabricAuthReflection19491_RollingUpgradeInteropBothDirections verifies
// mixed-version rolling upgrades (xpfd upgrade --rolling) in both directions:
//   - Old client (0.0.30606 untagged 32-byte nonce OR pre-#18999 empty nonce)
//     -> New server: accepted, and verbatim replay still rejected.
//   - New client (target-bound 32-byte nonce) -> Old server (v1 HMAC +
//     sha256(nonce) replay cache): verified accepted, exact 32-byte nonce,
//     and verbatim replay rejected.
func TestFabricAuthReflection19491_RollingUpgradeInteropBothDirections(t *testing.T) {
	h := startTwoNodeFabricHarness19491(t)

	// Direction 1: Old client (untagged nonce & empty nonce) -> New server (node1).
	for _, tc := range []struct {
		name  string
		nonce []byte
	}{
		{name: "old-30606-untagged-nonce", nonce: bytes.Repeat([]byte{0x7a}, sha256.Size)},
		{name: "old-pre-18999-empty-nonce", nonce: nil},
	} {
		t.Run("old-client-to-new-server/"+tc.name, func(t *testing.T) {
			req := &pb.SystemActionRequest{
				Action:      "cluster-failover:1:node1",
				FabricNonce: tc.nonce,
			}
			digest, err := fabricRequestDigest(req)
			if err != nil {
				t.Fatalf("digest: %v", err)
			}
			tok := fabricAuthTokenHexForDigest(h.psk, time.Now(), pb.BpfrxService_SystemAction_FullMethodName, digest)
			capCall := capturedFabricCall19491{
				method:    pb.BpfrxService_SystemAction_FullMethodName,
				req:       req,
				token:     tok,
				forwarded: true,
			}
			if err := h.replay(context.Background(), h.rawClient1, capCall, true); err != nil {
				t.Fatalf("old client -> new server rejected: %v", err)
			}
			if err := h.replay(context.Background(), h.rawClient1, capCall, true); status.Code(err) != codes.Unauthenticated {
				t.Fatalf("old client replay status = %s (%v), want Unauthenticated", status.Code(err), err)
			}
		})
	}

	// Direction 2: New client (NewFabricAuthUnaryClientInterceptor targeting node1)
	// -> Old 0.0.30606 server verifier (v1 HMAC + sha256(nonce) replay cache).
	t.Run("new-client-to-old-server", func(t *testing.T) {
		interceptor := NewFabricAuthUnaryClientInterceptor(func() (int, bool) { return 1, true })
		creds := NewFabricAuthCreds(func() []byte { return h.psk })
		oldCache := fabricMutationReplayCache{}
		now := time.Now()
		window := fabricAuthWindow(now)

		method := pb.BpfrxService_ClearSessions_FullMethodName
		var firstReq *pb.ClearSessionsRequest
		var firstTok string
		for i := range 2 {
			var signed *pb.ClearSessionsRequest
			var tok string
			invoker := func(ctx context.Context, _ string, req, _ interface{}, _ *grpc.ClientConn, _ ...grpc.CallOption) error {
				md, err := creds.GetRequestMetadata(ctx)
				if err != nil {
					return err
				}
				signed = proto.Clone(req.(*pb.ClearSessionsRequest)).(*pb.ClearSessionsRequest)
				tok = md[fabricAuthMetadataKey]
				return nil
			}
			outCtx := metadata.AppendToOutgoingContext(context.Background(), peerForwardedMetadataKey, "1")
			if err := interceptor(outCtx, method, &pb.ClearSessionsRequest{Protocol: "tcp"}, nil, nil, invoker); err != nil {
				t.Fatalf("new client interceptor #%d: %v", i+1, err)
			}
			if len(signed.GetFabricNonce()) != sha256.Size {
				t.Fatalf("new client nonce length = %d, want %d", len(signed.GetFabricNonce()), sha256.Size)
			}
			// Simulate 0.0.30606 server verification: v1 HMAC over request digest + sha256(nonce) replay cache.
			digest, err := fabricRequestDigest(signed)
			if err != nil {
				t.Fatalf("old server digest: %v", err)
			}
			tokBytes, ok := decodeFabricAuthToken(tok)
			if !ok {
				t.Fatal("malformed token hex")
			}
			if _, valid := verifyFabricAuthTokenBytesForDigestAt(h.psk, tokBytes, method, digest, now); !valid {
				t.Fatalf("old 0.0.30606 server could not verify new client token #%d", i+1)
			}
			if got := oldCache.consumeAt(sha256.Sum256(signed.GetFabricNonce()), window, window); got != fabricReplayAccepted {
				t.Fatalf("old server replay cache #%d = %v, want accepted", i+1, got)
			}
			if i == 0 {
				firstReq = signed
				firstTok = tok
			}
		}
		// Old server still rejects replay of the first request.
		if got := oldCache.consumeAt(sha256.Sum256(firstReq.GetFabricNonce()), window, window); got != fabricReplayDuplicate {
			t.Fatalf("old server accepted verbatim replay: %v", got)
		}

		// Meanwhile, reflecting that CLI-style NewFabricAuthUnaryClientInterceptor
		// request back to node0 (which has NO shared replay cache with CLI) is
		// STILL rejected Unauthenticated with "different cluster node" for BOTH
		// includeForwarded=true and includeForwarded=false.
		for _, includeForwarded := range []bool{true, false} {
			err := h.replay(context.Background(), h.rawClient0, capturedFabricCall19491{
				method:    method,
				req:       firstReq,
				token:     firstTok,
				forwarded: true,
			}, includeForwarded)
			if status.Code(err) != codes.Unauthenticated || !strings.Contains(err.Error(), "different cluster node") {
				t.Fatalf("reflected CLI-originated mutation to node0 (includeForwarded=%v) status = %s (%v), want Unauthenticated containing 'different cluster node'",
					includeForwarded, status.Code(err), err)
			}
		}

		// Tampering targetNodeID or flags inside FabricNonce without the PSK fails HMAC.
		tamperedTarget := proto.Clone(firstReq).(*pb.ClearSessionsRequest)
		tamperedTarget.FabricNonce[len(fabricNonceTargetMagic)] = 0 // flip target 1 -> 0
		err := h.replay(context.Background(), h.rawClient0, capturedFabricCall19491{
			method: method,
			req:    tamperedTarget,
			token:  firstTok,
		}, false)
		if status.Code(err) != codes.Unauthenticated || !strings.Contains(err.Error(), "invalid auth token") {
			t.Fatalf("tampered targetNodeID status = %s (%v), want Unauthenticated invalid auth token", status.Code(err), err)
		}
		tamperedFlags := proto.Clone(firstReq).(*pb.ClearSessionsRequest)
		tamperedFlags.FabricNonce[len(fabricNonceTargetMagic)+1] = 0 // clear forwarded flag
		err = h.replay(context.Background(), h.rawClient1, capturedFabricCall19491{
			method: method,
			req:    tamperedFlags,
			token:  firstTok,
		}, false)
		if status.Code(err) != codes.Unauthenticated || !strings.Contains(err.Error(), "invalid auth token") {
			t.Fatalf("tampered flags status = %s (%v), want Unauthenticated invalid auth token", status.Code(err), err)
		}
	})
}
