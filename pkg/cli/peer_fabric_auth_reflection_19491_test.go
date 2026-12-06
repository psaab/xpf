package cli

import (
	"context"
	"crypto/sha256"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/cluster"
	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/configstore"
	"github.com/psaab/xpf/pkg/grpcapi"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

func TestCLIPeerTargetNodeID19491(t *testing.T) {
	t.Run("nil-cluster", func(t *testing.T) {
		c := &CLI{}
		if id, ok := c.peerTargetNodeID(); ok || id != 0 {
			t.Fatalf("peerTargetNodeID() = (%d, %v), want (0, false)", id, ok)
		}
	})

	t.Run("peer-alive-uses-peer-node-id", func(t *testing.T) {
		mgr := cluster.NewManager(0, 22)
		mgr.HandlePeerHeartbeatForTesting(&cluster.HeartbeatPacket{
			ClusterID: 22,
			NodeID:    5,
		})
		if !mgr.PeerAlive() {
			t.Fatal("expected PeerAlive() == true after heartbeat")
		}
		c := &CLI{cluster: mgr}
		if id, ok := c.peerTargetNodeID(); !ok || id != 5 {
			t.Fatalf("peerTargetNodeID() = (%d, %v), want (5, true)", id, ok)
		}
	})

	t.Run("peer-not-alive-falls-back-for-two-node-cluster", func(t *testing.T) {
		for _, tc := range []struct {
			local int
			want  int
		}{
			{local: 0, want: 1},
			{local: 1, want: 0},
		} {
			mgr := cluster.NewManager(tc.local, 22)
			if mgr.PeerAlive() {
				t.Fatalf("local=%d unexpectedly PeerAlive before heartbeat", tc.local)
			}
			c := &CLI{cluster: mgr}
			if id, ok := c.peerTargetNodeID(); !ok || id != tc.want {
				t.Fatalf("local=%d peerTargetNodeID() = (%d, %v), want (%d, true)", tc.local, id, ok, tc.want)
			}
		}
	})

	t.Run("peer-not-alive-out-of-range-node-id-returns-false", func(t *testing.T) {
		mgr := cluster.NewManager(3, 22)
		if mgr.PeerAlive() {
			t.Fatal("expected PeerAlive() == false before heartbeat")
		}
		c := &CLI{cluster: mgr}
		if id, ok := c.peerTargetNodeID(); ok || id != 0 {
			t.Fatalf("local=3 peerTargetNodeID() = (%d, %v), want (0, false)", id, ok)
		}
	})
}

type cliCapturedMutation19491 struct {
	req       *pb.SystemActionRequest
	token     string
	forwarded bool
}

type cliCaptureProxy19491 struct {
	pb.UnimplementedBpfrxServiceServer
	upstream pb.BpfrxServiceClient

	mu       sync.Mutex
	captured []cliCapturedMutation19491
}

func (p *cliCaptureProxy19491) SystemAction(ctx context.Context, req *pb.SystemActionRequest) (*pb.SystemActionResponse, error) {
	inMD, _ := metadata.FromIncomingContext(ctx)
	outMD := metadata.MD{}
	var token string
	var forwarded bool
	if vals := inMD.Get(fabricAuthMetadataKeyTest); len(vals) > 0 {
		token = vals[0]
		outMD.Set(fabricAuthMetadataKeyTest, vals...)
	}
	if vals := inMD.Get("x-peer-forwarded"); len(vals) > 0 {
		forwarded = true
		outMD.Set("x-peer-forwarded", vals...)
	}
	p.mu.Lock()
	p.captured = append(p.captured, cliCapturedMutation19491{
		req:       proto.Clone(req).(*pb.SystemActionRequest),
		token:     token,
		forwarded: forwarded,
	})
	p.mu.Unlock()
	return p.upstream.SystemAction(metadata.NewOutgoingContext(ctx, outMD), req)
}

func reserveFreeLoopbackAddr19491(t *testing.T) string {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve loopback port: %v", err)
	}
	addr := lis.Addr().String()
	_ = lis.Close()
	return addr
}

func startRealFabricListener19491(t *testing.T, srv *grpcapi.Server) string {
	t.Helper()
	addr := reserveFreeLoopbackAddr19491(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		srv.RunFabricListener(ctx, addr, "")
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if srv.FabricListenerUp(addr) {
			return addr
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("fabric listener on %s did not come up in time", addr)
	return ""
}

// TestCLIDialPeerBindsTargetNodeAndBlocksReflection19491 drives real
// CLI.requestPeerSystemAction through CLI.dialPeerReachedContext over loopback
// gRPC against real grpcapi.Server fabric listeners for node0 and node1:
//   - Wire SystemAction carries a 32-byte FabricNonce prefixed with "xpftgt1\x00",
//     targetNodeID=1, and flag=0x01 (x-peer-forwarded).
//   - Legitimate peer execution on node1 succeeds.
//   - Reflecting the captured wire request+token back to originating node0's
//     real fabric listener fails codes.Unauthenticated ("different cluster node")
//     both WITH and WITHOUT x-peer-forwarded, even though CLI shares no replay
//     cache pointer with node0's grpcapi.Server.
func TestCLIDialPeerBindsTargetNodeAndBlocksReflection19491(t *testing.T) {
	t.Setenv("XPF_HA_STATE_DIR", t.TempDir())
	psk := config.NewSecret("cli-fabric-reflection-psk-19491")
	cfg := &config.ClusterConfig{
		ControlLinkAuthKey: psk,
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

	node0Srv := grpcapi.NewServer("127.0.0.1:0", grpcapi.Config{
		Store:   store0,
		Cluster: mgr0,
	})
	node1Srv := grpcapi.NewServer("127.0.0.1:0", grpcapi.Config{
		Store:   store1,
		Cluster: mgr1,
	})

	addr0 := startRealFabricListener19491(t, node0Srv)
	addr1 := startRealFabricListener19491(t, node1Srv)

	upConn, err := grpc.NewClient(addr1, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatalf("dial node1 fabric: %v", err)
	}
	t.Cleanup(func() { _ = upConn.Close() })

	proxy := &cliCaptureProxy19491{upstream: pb.NewBpfrxServiceClient(upConn)}
	proxyLis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen proxy: %v", err)
	}
	t.Cleanup(func() { _ = proxyLis.Close() })
	proxySrv := grpc.NewServer()
	pb.RegisterBpfrxServiceServer(proxySrv, proxy)
	go func() { _ = proxySrv.Serve(proxyLis) }()
	t.Cleanup(proxySrv.Stop)

	c := &CLI{
		cluster:          mgr0,
		fabricPeerAddrFn: func() []string { return []string{"127.0.0.1"} },
		fabricPeerPort:   proxyLis.Addr().(*net.TCPAddr).Port,
	}

	msg, err := c.requestPeerSystemAction(context.Background(), "cluster-failover:1:node1")
	if err != nil {
		t.Fatalf("legitimate CLI peer failover failed: %v", err)
	}
	if !strings.Contains(msg, "already primary on node 1") {
		t.Fatalf("unexpected CLI peer failover reply: %q", msg)
	}

	proxy.mu.Lock()
	if len(proxy.captured) != 1 {
		proxy.mu.Unlock()
		t.Fatalf("captured CLI peer mutations = %d, want 1", len(proxy.captured))
	}
	capCall := proxy.captured[0]
	proxy.mu.Unlock()

	nonce := capCall.req.GetFabricNonce()
	if len(nonce) != sha256.Size {
		t.Fatalf("CLI FabricNonce length = %d, want %d", len(nonce), sha256.Size)
	}
	if gotMagic := string(nonce[:8]); gotMagic != "xpftgt1\x00" {
		t.Fatalf("CLI FabricNonce magic = %q, want %q", gotMagic, "xpftgt1\x00")
	}
	if nonce[8] != 1 || nonce[9] != 0x01 || !capCall.forwarded || capCall.token == "" {
		t.Fatalf("CLI FabricNonce binding = target:%d flags:%#x forwarded:%v token_len:%d, want 1/0x01/true/>0",
			nonce[8], nonce[9], capCall.forwarded, len(capCall.token))
	}

	// Reflect captured CLI wire mutation back to originating node0's real fabric
	// listener both WITH and WITHOUT x-peer-forwarded.
	rawConn0, err := grpc.NewClient(addr0, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatalf("raw dial node0 fabric: %v", err)
	}
	t.Cleanup(func() { _ = rawConn0.Close() })
	rawClient0 := pb.NewBpfrxServiceClient(rawConn0)

	for _, includeForwarded := range []bool{true, false} {
		md := metadata.Pairs(fabricAuthMetadataKeyTest, capCall.token)
		if includeForwarded {
			md.Append("x-peer-forwarded", "1")
		}
		ctx, cancel := context.WithTimeout(metadata.NewOutgoingContext(context.Background(), md), 5*time.Second)
		_, err := rawClient0.SystemAction(ctx, proto.Clone(capCall.req).(*pb.SystemActionRequest))
		cancel()
		if status.Code(err) != codes.Unauthenticated || !strings.Contains(err.Error(), "different cluster node") {
			t.Fatalf("reflected CLI mutation to node0 (includeForwarded=%v) status = %s (%v), want Unauthenticated containing 'different cluster node'",
				includeForwarded, status.Code(err), err)
		}
	}
}
