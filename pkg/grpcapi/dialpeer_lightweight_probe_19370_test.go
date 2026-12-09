package grpcapi

import (
	"context"
	"net"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/psaab/xpf/pkg/cluster"
	"github.com/psaab/xpf/pkg/clusterfailover"
	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/configstore"
	"github.com/psaab/xpf/pkg/dataplane"
	"github.com/psaab/xpf/pkg/diagcmd"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

// slowSessionCountDP19370 models a loaded dataplane whose v4+v6 BPF session
// table walk either blocks longer than dialPeer's 2s probe timeout or aborts
// under concurrent delete churn (ebpf.ErrIterationAborted).
type slowSessionCountDP19370 struct {
	*dataplane.Manager
	delay      time.Duration
	countErr   error
	v4, v6     int
	countCalls atomic.Int32
	clearCalls atomic.Int32
}

func (*slowSessionCountDP19370) IsLoaded() bool { return true }

func (d *slowSessionCountDP19370) SessionCount() (int, int) {
	d.countCalls.Add(1)
	if d.delay > 0 {
		time.Sleep(d.delay)
	}
	return d.v4, d.v6
}

func (d *slowSessionCountDP19370) SessionCountContext(ctx context.Context) (int, int, error) {
	d.countCalls.Add(1)
	if d.delay > 0 {
		timer := time.NewTimer(d.delay)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return 0, 0, ctx.Err()
		case <-timer.C:
		}
	}
	if d.countErr != nil {
		return 0, 0, d.countErr
	}
	return d.v4, d.v6, nil
}

func (d *slowSessionCountDP19370) ClearAllSessions() (int, int, error) {
	d.clearCalls.Add(1)
	return d.v4, d.v6, nil
}

func (*slowSessionCountDP19370) IterateSessions(func(dataplane.SessionKey, dataplane.SessionValue) bool) error {
	return nil
}

func (*slowSessionCountDP19370) IterateSessionsV6(func(dataplane.SessionKeyV6, dataplane.SessionValueV6) bool) error {
	return nil
}

func startRealFabricPeer19370(t *testing.T, peerSrv *Server) (host, port string) {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	fabricSrv := peerSrv.buildFabricServer()
	pb.RegisterBpfrxServiceServer(fabricSrv, peerSrv)
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = fabricSrv.Serve(lis)
	}()
	t.Cleanup(func() {
		fabricSrv.Stop()
		<-done
	})

	h, p, err := net.SplitHostPort(lis.Addr().String())
	if err != nil {
		t.Fatalf("split addr %q: %v", lis.Addr(), err)
	}
	oldPort := peerFabricGRPCPort
	peerFabricGRPCPort = p
	t.Cleanup(func() { peerFabricGRPCPort = oldPort })
	return h, p
}

func newClusterManagers19370(t *testing.T, psk string) (*cluster.Manager, *cluster.Manager) {
	t.Helper()
	isolateClusterState18559(t)
	cfg := &config.ClusterConfig{
		ControlLinkAuthKey: config.NewSecret(psk),
		RedundancyGroups: []*config.RedundancyGroup{
			{ID: 0, NodePriorities: map[int]int{0: 100, 1: 90}},
			{ID: 1, NodePriorities: map[int]int{0: 100, 1: 90}},
		},
	}
	n0 := cluster.NewManager(0, 22)
	n0.UpdateConfig(cfg)
	n0.SetGroupStateForTesting(0, cluster.StatePrimary)
	n0.SetGroupStateForTesting(1, cluster.StatePrimary)
	n0.SetPeerGroupStateForTesting(0, cluster.StateSecondary)
	n0.SetPeerGroupStateForTesting(1, cluster.StatePrimary)

	n1 := cluster.NewManager(1, 22)
	n1.UpdateConfig(cfg)
	n1.SetGroupStateForTesting(0, cluster.StateSecondary)
	n1.SetGroupStateForTesting(1, cluster.StatePrimary)
	n1.SetPeerGroupStateForTesting(0, cluster.StatePrimary)
	n1.SetPeerGroupStateForTesting(1, cluster.StatePrimary)
	return n0, n1
}

// #19370: Server.dialPeerReached must verify peer reachability over the fabric
// listener WITHOUT walking the peer's v4+v6 BPF session table or touching
// sessionWalkLimiter — both for upgraded peers (sending xpf-no-peer) and for
// pre-#19370 peers sending bare GetStatus over the fabric listener.
//
// FAIL-ON-REVERT: reverting the fabric-probe skip in GetStatus causes
// SessionCountContext (blocking 2.6s > 2s probe timeout, or returning
// ErrIterationAborted) to run on every dialPeer probe and turns all three
// subtests RED.
func TestDialPeerSkipsSessionWalkWhenPeerSessionCountBlocks_19370(t *testing.T) {
	t.Run("blocking_session_count_exceeds_2s_probe", func(t *testing.T) {
		n0, n1 := newClusterManagers19370(t, "test-fabric-psk-19370-dial")
		peerStore, err := configstore.New(filepath.Join(t.TempDir(), "peer.conf"))
		if err != nil {
			t.Fatalf("configstore.New: %v", err)
		}
		peerDP := &slowSessionCountDP19370{
			Manager: dataplane.New(),
			delay:   2600 * time.Millisecond,
			v4:      12,
			v6:      4,
		}
		peerSrv := &Server{
			startTime: time.Now().Add(-time.Minute),
			cluster:   n1,
			store:     peerStore,
			dp:        peerDP,
		}
		host, _ := startRealFabricPeer19370(t, peerSrv)

		localSrv := &Server{
			cluster:          n0,
			fabricPeerAddrFn: func() []string { return []string{host} },
		}

		start := time.Now()
		conn, reached, err := localSrv.dialPeerReached(context.Background())
		elapsed := time.Since(start)
		if conn != nil {
			_ = conn.Close()
		}
		if err != nil || !reached || conn == nil {
			t.Fatalf("dialPeerReached against peer with 2.6s SessionCountContext = (conn=%v, reached=%v, err=%v) after %v, want prompt success",
				conn != nil, reached, err, elapsed)
		}
		if elapsed >= time.Second {
			t.Fatalf("dialPeerReached took %v, want <1s (must not block on SessionCountContext)", elapsed)
		}
		if got := peerDP.countCalls.Load(); got != 0 {
			t.Fatalf("peer SessionCountContext called %d times during dialPeer probe, want 0", got)
		}
	})

	t.Run("saturated_limiter_not_charged_by_fabric_probe", func(t *testing.T) {
		n0, n1 := newClusterManagers19370(t, "test-fabric-psk-19370-limiter")
		peerStore, err := configstore.New(filepath.Join(t.TempDir(), "peer.conf"))
		if err != nil {
			t.Fatalf("configstore.New: %v", err)
		}
		peerDP := &slowSessionCountDP19370{
			Manager: dataplane.New(),
			v4:      12,
			v6:      4,
		}
		peerSrv := &Server{
			startTime: time.Now().Add(-time.Minute),
			cluster:   n1,
			store:     peerStore,
			dp:        peerDP,
		}
		host, _ := startRealFabricPeer19370(t, peerSrv)

		var releases []func()
		t.Cleanup(func() {
			for _, r := range releases {
				r()
			}
		})
		for i := 0; i < diagcmd.MaxConcurrentSessionWalks; i++ {
			rel, aerr := diagcmd.SessionWalkLimiter.Acquire()
			if aerr != nil {
				t.Fatalf("pre-acquire limiter slot %d: %v", i+1, aerr)
			}
			releases = append(releases, rel)
		}
		refusalsBefore := diagcmd.SessionWalkLimiter.Refusals()

		localSrv := &Server{
			cluster:          n0,
			fabricPeerAddrFn: func() []string { return []string{host} },
		}
		conn, reached, err := localSrv.dialPeerReached(context.Background())
		if conn != nil {
			_ = conn.Close()
		}
		if err != nil || !reached || conn == nil {
			t.Fatalf("dialPeerReached under saturated limiter = (conn=%v, reached=%v, err=%v), want live conn",
				conn != nil, reached, err)
		}
		if got := peerDP.countCalls.Load(); got != 0 {
			t.Fatalf("peer SessionCountContext called %d times during saturated fabric probe, want 0", got)
		}
		if got := diagcmd.SessionWalkLimiter.Refusals(); got != refusalsBefore {
			t.Fatalf("SessionWalkLimiter.Refusals() bumped from %d to %d during fabric probe, want unchanged", refusalsBefore, got)
		}
	})

	t.Run("iteration_aborted_churn_does_not_fail_dialPeer", func(t *testing.T) {
		n0, n1 := newClusterManagers19370(t, "test-fabric-psk-19370-abort")
		peerStore, err := configstore.New(filepath.Join(t.TempDir(), "peer.conf"))
		if err != nil {
			t.Fatalf("configstore.New: %v", err)
		}
		peerDP := &slowSessionCountDP19370{
			Manager:  dataplane.New(),
			countErr: ebpf.ErrIterationAborted,
		}
		peerSrv := &Server{
			startTime: time.Now().Add(-time.Minute),
			cluster:   n1,
			store:     peerStore,
			dp:        peerDP,
		}
		host, _ := startRealFabricPeer19370(t, peerSrv)

		localSrv := &Server{
			cluster:          n0,
			fabricPeerAddrFn: func() []string { return []string{host} },
		}
		conn, reached, err := localSrv.dialPeerReached(context.Background())
		if conn != nil {
			_ = conn.Close()
		}
		if err != nil || !reached || conn == nil {
			t.Fatalf("dialPeerReached against peer with ErrIterationAborted = (conn=%v, reached=%v, err=%v), want live conn",
				conn != nil, reached, err)
		}
		if got := peerDP.countCalls.Load(); got != 0 {
			t.Fatalf("peer SessionCountContext called %d times, want 0", got)
		}
	})

	t.Run("rolling_upgrade_legacy_client_without_metadata_still_skips_walk", func(t *testing.T) {
		n0, n1 := newClusterManagers19370(t, "test-fabric-psk-19370-legacy")
		peerStore, err := configstore.New(filepath.Join(t.TempDir(), "peer.conf"))
		if err != nil {
			t.Fatalf("configstore.New: %v", err)
		}
		peerDP := &slowSessionCountDP19370{
			Manager: dataplane.New(),
			delay:   2600 * time.Millisecond,
		}
		peerSrv := &Server{
			startTime: time.Now().Add(-time.Minute),
			cluster:   n1,
			store:     peerStore,
			dp:        peerDP,
		}
		// Pre-arm enforcement so this cell genuinely verifies #4107/#19221
		// PSK HMAC authentication (not #11487 unarmed rollout grace).
		peerSrv.fabricPeerAuthSeen.Store(true)
		host, port := startRealFabricPeer19370(t, peerSrv)

		// Dial like a pre-#19370 peer: authenticated fabric GetStatus with
		// FabricAuthUnaryClientInterceptor and NO xpf-no-peer metadata.
		// fabricAuthUnaryContext on the upgraded fabric listener must still
		// skip the session walk.
		rawConn, err := grpc.NewClient(
			net.JoinHostPort(host, port),
			grpc.WithTransportCredentials(insecure.NewCredentials()),
			grpc.WithPerRPCCredentials(fabricAuthCreds{keyFn: n0.ControlLinkAuthKey}),
			grpc.WithUnaryInterceptor(FabricAuthUnaryClientInterceptor),
		)
		if err != nil {
			t.Fatalf("grpc.NewClient: %v", err)
		}
		defer rawConn.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		start := time.Now()
		resp, err := pb.NewBpfrxServiceClient(rawConn).GetStatus(ctx, &pb.GetStatusRequest{})
		elapsed := time.Since(start)
		if err != nil {
			t.Fatalf("legacy fabric GetStatus without metadata failed after %v: %v", elapsed, err)
		}
		if !resp.DataplaneLoaded || resp.ClusterNodeId != 1 {
			t.Fatalf("legacy fabric GetStatus response = %+v, want DataplaneLoaded=true ClusterNodeId=1", resp)
		}
		if resp.SessionCount != 0 {
			t.Fatalf("fabric GetStatus SessionCount = %d, want 0 (no session walk)", resp.SessionCount)
		}
		if elapsed >= time.Second {
			t.Fatalf("legacy fabric GetStatus took %v, want <1s", elapsed)
		}
		if got := peerDP.countCalls.Load(); got != 0 {
			t.Fatalf("peer SessionCountContext called %d times for legacy fabric GetStatus, want 0", got)
		}
	})

	// FAIL-ON-REVERT for server_diag.go's xpf-no-peer wire attachment:
	// serve peerSrv with peerMarkerUnaryInterceptor(true) ONLY (no
	// fabricAuthUnaryInterceptor, mirroring clear_sessions_peer_failures_19353_test.go)
	// so fabricAuthUnaryContext(ctx) is false and ONLY the promoted xpf-no-peer
	// marker attached by dialPeerReached skips the 2.6s SessionCountContext walk.
	t.Run("dialPeer_attaches_no_peer_marker_for_peer_marker_only_server", func(t *testing.T) {
		n0, n1 := newClusterManagers19370(t, "test-fabric-psk-19370-marker")
		peerStore, err := configstore.New(filepath.Join(t.TempDir(), "peer.conf"))
		if err != nil {
			t.Fatalf("configstore.New: %v", err)
		}
		peerDP := &slowSessionCountDP19370{
			Manager: dataplane.New(),
			delay:   2600 * time.Millisecond,
		}
		peerSrv := &Server{
			startTime: time.Now().Add(-time.Minute),
			cluster:   n1,
			store:     peerStore,
			dp:        peerDP,
		}

		var observedNoPeer atomic.Bool
		var observedFabricAuth atomic.Bool
		observeInterceptor := func(ctx context.Context, req interface{}, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (interface{}, error) {
			if info.FullMethod == pb.BpfrxService_GetStatus_FullMethodName {
				observedNoPeer.Store(peerMarkersFromContext(ctx).noPeer)
				observedFabricAuth.Store(fabricAuthUnaryContext(ctx))
			}
			return handler(ctx, req)
		}

		lis, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		srv := grpc.NewServer(grpc.ChainUnaryInterceptor(peerMarkerUnaryInterceptor(true), observeInterceptor))
		pb.RegisterBpfrxServiceServer(srv, peerSrv)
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
			t.Fatalf("split addr %q: %v", lis.Addr(), err)
		}
		oldPort := peerFabricGRPCPort
		peerFabricGRPCPort = port
		t.Cleanup(func() { peerFabricGRPCPort = oldPort })

		localSrv := &Server{
			cluster:          n0,
			fabricPeerAddrFn: func() []string { return []string{host} },
		}
		start := time.Now()
		conn, reached, err := localSrv.dialPeerReached(context.Background())
		elapsed := time.Since(start)
		if conn != nil {
			_ = conn.Close()
		}
		if err != nil || !reached || conn == nil {
			t.Fatalf("dialPeerReached against peer-marker-only server = (conn=%v, reached=%v, err=%v) after %v, want prompt success",
				conn != nil, reached, err, elapsed)
		}
		if elapsed >= time.Second {
			t.Fatalf("dialPeerReached took %v, want <1s", elapsed)
		}
		if !observedNoPeer.Load() {
			t.Fatal("dialPeerReached did not attach xpf-no-peer metadata on its GetStatus probe")
		}
		if observedFabricAuth.Load() {
			t.Fatal("PREMISE: peer-marker-only test server unexpectedly set fabricAuthUnaryContext")
		}
		if got := peerDP.countCalls.Load(); got != 0 {
			t.Fatalf("peer SessionCountContext called %d times, want 0", got)
		}
	})
}

// #19370: proxyClusterFailover and untargetedPeerTransfer (including #19029
// Phase 1 pin + Phase 2 confirm) must succeed promptly against a peer whose
// SessionCountContext blocks >2.5s.
//
// FAIL-ON-REVERT: before #19370, dialPeerReached times out at 2s on GetStatus,
// returns Unavailable ("cannot connect to peer on any fabric address") with
// reached=true, breaks proxyClusterFailover, and suppresses #18559 local resign.
func TestProxyClusterFailoverAndUntargetedTransferBypassSlowSessionWalk_19370(t *testing.T) {
	t.Run("proxyClusterFailover", func(t *testing.T) {
		n0, n1 := newClusterManagers19370(t, "test-fabric-psk-19370-failover")
		peerStore, err := configstore.New(filepath.Join(t.TempDir(), "peer.conf"))
		if err != nil {
			t.Fatalf("configstore.New: %v", err)
		}
		peerDP := &slowSessionCountDP19370{
			Manager: dataplane.New(),
			delay:   2600 * time.Millisecond,
		}
		peerSrv := &Server{
			startTime: time.Now().Add(-time.Minute),
			cluster:   n1,
			store:     peerStore,
			dp:        peerDP,
		}
		host, _ := startRealFabricPeer19370(t, peerSrv)

		localSrv := &Server{
			cluster:          n0,
			fabricPeerAddrFn: func() []string { return []string{host} },
		}
		op, err := clusterfailover.ParseAction("cluster-failover:1:node1")
		if err != nil {
			t.Fatalf("ParseAction: %v", err)
		}
		start := time.Now()
		resp, err := localSrv.proxyClusterFailover(context.Background(), &pb.SystemActionRequest{
			Action: "cluster-failover:1:node1",
		}, op)
		elapsed := time.Since(start)
		if err != nil {
			t.Fatalf("proxyClusterFailover against peer with 2.6s SessionCountContext failed after %v: %v", elapsed, err)
		}
		if resp == nil || !strings.Contains(resp.GetMessage(), "already primary") {
			t.Fatalf("proxyClusterFailover reply = %q, want peer failover confirmation", resp.GetMessage())
		}
		if elapsed >= 1500*time.Millisecond {
			t.Fatalf("proxyClusterFailover took %v, want <1.5s", elapsed)
		}
		if got := peerDP.countCalls.Load(); got != 0 {
			t.Fatalf("peer SessionCountContext called %d times during proxyClusterFailover, want 0", got)
		}
	})

	t.Run("untargetedPeerTransfer_with_19029_pin_and_confirm", func(t *testing.T) {
		n0, n1 := newClusterManagers19370(t, "test-fabric-psk-19370-untargeted")
		peerStore, err := configstore.New(filepath.Join(t.TempDir(), "peer.conf"))
		if err != nil {
			t.Fatalf("configstore.New: %v", err)
		}
		peerDP := &slowSessionCountDP19370{
			Manager: dataplane.New(),
			delay:   2600 * time.Millisecond,
		}
		peerSrv := &Server{
			startTime: time.Now().Add(-time.Minute),
			cluster:   n1,
			store:     peerStore,
			dp:        peerDP,
		}
		host, _ := startRealFabricPeer19370(t, peerSrv)

		localSrv := &Server{
			cluster:          n0,
			fabricPeerAddrFn: func() []string { return []string{host} },
		}
		start := time.Now()
		resp, err := localSrv.SystemAction(context.Background(), &pb.SystemActionRequest{
			Action: "cluster-failover:1",
		})
		elapsed := time.Since(start)
		if err != nil {
			t.Fatalf("untargeted failover against peer with 2.6s SessionCountContext failed after %v: %v", elapsed, err)
		}
		if want := clusterfailover.LocalResignMessage(1, clusterfailover.ResignNoteDualActive); resp.GetMessage() != want {
			t.Fatalf("reply = %q, want %q", resp.GetMessage(), want)
		}
		if n0.IsLocalPrimary(1) || !n1.IsLocalPrimary(1) {
			t.Fatalf("post-failover ownership wrong: n0=%v n1=%v", n0.IsLocalPrimary(1), n1.IsLocalPrimary(1))
		}
		if elapsed >= 1500*time.Millisecond {
			t.Fatalf("untargeted failover took %v, want <1.5s", elapsed)
		}
		if got := peerDP.countCalls.Load(); got != 0 {
			t.Fatalf("peer SessionCountContext called %d times during untargeted failover, want 0", got)
		}
	})
}

// #19370: cluster-wide ClearSessions (clearPeerSessions) must succeed promptly
// against a peer whose SessionCountContext blocks >2.5s.
//
// FAIL-ON-REVERT: before #19370, clearPeerSessions fails in dialPeer after 2s
// with Unavailable and reports peer clear failure while peer sessions survive.
func TestClearPeerSessionsBypassesSlowSessionWalk_19370(t *testing.T) {
	n0, n1 := newClusterManagers19370(t, "test-fabric-psk-19370-clear")
	peerStore, err := configstore.New(filepath.Join(t.TempDir(), "peer.conf"))
	if err != nil {
		t.Fatalf("configstore.New peer: %v", err)
	}
	localStore, err := configstore.New(filepath.Join(t.TempDir(), "local.conf"))
	if err != nil {
		t.Fatalf("configstore.New local: %v", err)
	}
	peerDP := &slowSessionCountDP19370{
		Manager: dataplane.New(),
		delay:   2600 * time.Millisecond,
		v4:      9,
		v6:      3,
	}
	peerSrv := &Server{
		startTime: time.Now().Add(-time.Minute),
		cluster:   n1,
		store:     peerStore,
		dp:        peerDP,
	}
	host, _ := startRealFabricPeer19370(t, peerSrv)

	localDP := &slowSessionCountDP19370{
		Manager: dataplane.New(),
		v4:      5,
		v6:      1,
	}
	localSrv := &Server{
		store:            localStore,
		dp:               localDP,
		cluster:          n0,
		fabricPeerAddrFn: func() []string { return []string{host} },
	}

	start := time.Now()
	resp, err := localSrv.ClearSessions(context.Background(), &pb.ClearSessionsRequest{})
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("ClearSessions RPC error after %v: %v", elapsed, err)
	}
	if resp.Failures != 0 {
		t.Fatalf("ClearSessions Failures = %d (%q), want 0", resp.Failures, resp.FailureSummary)
	}
	if peerDP.clearCalls.Load() != 1 {
		t.Fatalf("peer ClearAllSessions called %d times, want 1", peerDP.clearCalls.Load())
	}
	if elapsed >= 1500*time.Millisecond {
		t.Fatalf("ClearSessions took %v, want <1.5s", elapsed)
	}
	if got := peerDP.countCalls.Load(); got != 0 {
		t.Fatalf("peer SessionCountContext called %d times during clearPeerSessions, want 0", got)
	}
}

// #19370 negative controls:
//  1. Unreachable/dead fabric peer still fails cleanly with reached=false,
//     Unavailable, untargeted local-resign fallback (#18559), and ClearSessions
//     peer-failure reporting.
//  2. Fabric peer with mismatched PSK still fails Unauthenticated with
//     reached=true (#4107/#18559).
//  3. Loopback GetStatus (even with a forged xpf-no-peer header) still walks
//     SessionCountContext and reports live SessionCount (#3929/#5883).
func TestDialPeerUnreachableAndAuthFailureNegativeControls_19370(t *testing.T) {
	t.Run("unreachable_dead_peer_fails_and_falls_back", func(t *testing.T) {
		lis, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		_, deadPort, _ := net.SplitHostPort(lis.Addr().String())
		_ = lis.Close()
		oldPort := peerFabricGRPCPort
		peerFabricGRPCPort = deadPort
		t.Cleanup(func() { peerFabricGRPCPort = oldPort })

		n0, _ := newClusterManagers19370(t, "test-fabric-psk-19370-dead")
		localStore, err := configstore.New(filepath.Join(t.TempDir(), "local.conf"))
		if err != nil {
			t.Fatalf("configstore.New: %v", err)
		}
		localDP := &slowSessionCountDP19370{Manager: dataplane.New(), v4: 2, v6: 1}
		localSrv := &Server{
			store:            localStore,
			dp:               localDP,
			cluster:          n0,
			fabricPeerAddrFn: func() []string { return []string{"127.0.0.1"} },
		}

		conn, reached, derr := localSrv.dialPeerReached(context.Background())
		if conn != nil {
			_ = conn.Close()
		}
		if reached || status.Code(derr) != codes.Unavailable {
			t.Fatalf("dialPeerReached(dead) = (conn=%v, reached=%v, err=%v), want (nil, false, Unavailable)",
				conn != nil, reached, derr)
		}

		// ClearSessions surfaces the peer unreachable failure.
		clearResp, cerr := localSrv.ClearSessions(context.Background(), &pb.ClearSessionsRequest{})
		if cerr != nil {
			t.Fatalf("ClearSessions unexpected RPC err: %v", cerr)
		}
		if clearResp.Failures == 0 || !strings.Contains(clearResp.FailureSummary, "peer clear") {
			t.Fatalf("ClearSessions on dead peer = (Failures=%d, Summary=%q), want peer clear failure",
				clearResp.Failures, clearResp.FailureSummary)
		}

		// Untargeted failover falls back to local resign (#18559) on transport absence.
		resp, ferr := localSrv.SystemAction(context.Background(), &pb.SystemActionRequest{Action: "cluster-failover:1"})
		if ferr != nil {
			t.Fatalf("untargeted failover on dead peer must fall back to local resign: %v", ferr)
		}
		if want := clusterfailover.LocalResignMessage(1, clusterfailover.ResignNoteUnreachable); resp.GetMessage() != want || n0.IsLocalPrimary(1) {
			t.Fatalf("fallback did not run: msg=%q primary=%v", resp.GetMessage(), n0.IsLocalPrimary(1))
		}
	})

	t.Run("mismatched_psk_fails_unauthenticated_with_reached_true", func(t *testing.T) {
		n0, _ := newClusterManagers19370(t, "test-fabric-psk-19370-local-key")
		_, n1 := newClusterManagers19370(t, "test-fabric-psk-19370-peer-different-key")
		peerStore, err := configstore.New(filepath.Join(t.TempDir(), "peer.conf"))
		if err != nil {
			t.Fatalf("configstore.New: %v", err)
		}
		peerDP := &slowSessionCountDP19370{Manager: dataplane.New(), delay: 2600 * time.Millisecond}
		peerSrv := &Server{
			cluster: n1,
			store:   peerStore,
			dp:      peerDP,
		}
		host, _ := startRealFabricPeer19370(t, peerSrv)

		localSrv := &Server{
			cluster:          n0,
			fabricPeerAddrFn: func() []string { return []string{host} },
		}
		conn, reached, derr := localSrv.dialPeerReached(context.Background())
		if conn != nil {
			_ = conn.Close()
		}
		if conn != nil || !reached || status.Code(derr) != codes.Unauthenticated {
			t.Fatalf("dialPeerReached(wrong PSK) = (conn=%v, reached=%v, err=%v), want (nil, true, Unauthenticated)",
				conn != nil, reached, derr)
		}
		if got := peerDP.countCalls.Load(); got != 0 {
			t.Fatalf("unauthenticated probe walked SessionCountContext %d times, want 0", got)
		}
	})

	t.Run("armed_keyed_peer_rejects_tokenless_probe_despite_no_peer", func(t *testing.T) {
		n0, _ := newClusterManagers19370(t, "")
		_, n1 := newClusterManagers19370(t, "test-fabric-psk-19370-armed-peer")
		peerStore, err := configstore.New(filepath.Join(t.TempDir(), "peer.conf"))
		if err != nil {
			t.Fatalf("configstore.New: %v", err)
		}
		peerDP := &slowSessionCountDP19370{Manager: dataplane.New(), delay: 2600 * time.Millisecond}
		peerSrv := &Server{
			cluster: n1,
			store:   peerStore,
			dp:      peerDP,
		}
		peerSrv.fabricPeerAuthSeen.Store(true)
		host, _ := startRealFabricPeer19370(t, peerSrv)

		localSrv := &Server{
			cluster:          n0,
			fabricPeerAddrFn: func() []string { return []string{host} },
		}
		conn, reached, derr := localSrv.dialPeerReached(context.Background())
		if conn != nil {
			_ = conn.Close()
		}
		if conn != nil || !reached || status.Code(derr) != codes.Unauthenticated {
			t.Fatalf("dialPeerReached(armed peer, tokenless local) = (conn=%v, reached=%v, err=%v), want (nil, true, Unauthenticated)",
				conn != nil, reached, derr)
		}
		if got := peerDP.countCalls.Load(); got != 0 {
			t.Fatalf("rejected tokenless probe walked SessionCountContext %d times, want 0", got)
		}
	})

	t.Run("unkeyed_10698_peer_allows_fast_getstatus_but_denies_other_rpcs", func(t *testing.T) {
		n0, n1 := newClusterManagers19370(t, "")
		peerStore, err := configstore.New(filepath.Join(t.TempDir(), "peer.conf"))
		if err != nil {
			t.Fatalf("configstore.New: %v", err)
		}
		peerDP := &slowSessionCountDP19370{Manager: dataplane.New(), delay: 2600 * time.Millisecond}
		peerSrv := &Server{
			startTime: time.Now().Add(-time.Minute),
			cluster:   n1,
			store:     peerStore,
			dp:        peerDP,
		}
		host, _ := startRealFabricPeer19370(t, peerSrv)

		localSrv := &Server{
			cluster:          n0,
			fabricPeerAddrFn: func() []string { return []string{host} },
		}
		start := time.Now()
		conn, reached, derr := localSrv.dialPeerReached(context.Background())
		elapsed := time.Since(start)
		if derr != nil || !reached || conn == nil {
			if conn != nil {
				_ = conn.Close()
			}
			t.Fatalf("dialPeerReached(unkeyed #10698) = (conn=%v, reached=%v, err=%v) after %v, want fast GetStatus probe success",
				conn != nil, reached, derr, elapsed)
		}
		defer conn.Close()
		if elapsed >= time.Second {
			t.Fatalf("unkeyed dialPeerReached took %v, want <1s", elapsed)
		}
		if got := peerDP.countCalls.Load(); got != 0 {
			t.Fatalf("unkeyed fabric GetStatus walked SessionCountContext %d times, want 0", got)
		}

		// #10698 invariant: non-GetStatus RPCs stay Unauthenticated until a PSK is committed.
		client := pb.NewBpfrxServiceClient(conn)
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if _, err := client.ClearSessions(ctx, &pb.ClearSessionsRequest{}); status.Code(err) != codes.Unauthenticated {
			t.Fatalf("unkeyed ClearSessions err = %v, want Unauthenticated (#10698)", err)
		}
		if _, err := client.SystemAction(ctx, &pb.SystemActionRequest{Action: "cluster-failover:1:node1"}); status.Code(err) != codes.Unauthenticated {
			t.Fatalf("unkeyed SystemAction err = %v, want Unauthenticated (#10698)", err)
		}
	})

	t.Run("loopback_getstatus_still_counts_sessions_even_with_forged_no_peer", func(t *testing.T) {
		store, err := configstore.New(filepath.Join(t.TempDir(), "loopback.conf"))
		if err != nil {
			t.Fatalf("configstore.New: %v", err)
		}
		dp := &slowSessionCountDP19370{Manager: dataplane.New(), v4: 7, v6: 4}
		s := &Server{
			startTime:    time.Now().Add(-time.Minute),
			store:        store,
			dp:           dp,
			peerLookupFn: fixedPeerUID5278(0),
		}

		// 1. Real buildPrimaryServer() over loopback TCP with a forged
		// xpf-no-peer: 1 header: pins that buildPrimaryServer installs
		// loopbackServerInterceptors() (strip without promoting).
		lis, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		primarySrv := s.buildPrimaryServer()
		pb.RegisterBpfrxServiceServer(primarySrv, s)
		done := make(chan struct{})
		go func() {
			defer close(done)
			_ = primarySrv.Serve(lis)
		}()
		t.Cleanup(func() {
			primarySrv.Stop()
			<-done
		})

		conn, err := grpc.NewClient(lis.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
		if err != nil {
			t.Fatalf("grpc.NewClient: %v", err)
		}
		defer conn.Close()

		callCtx, cancel := context.WithTimeout(
			metadata.AppendToOutgoingContext(context.Background(), peerNoPeerMetadataKey, "1"),
			2*time.Second,
		)
		defer cancel()
		resp, err := pb.NewBpfrxServiceClient(conn).GetStatus(callCtx, &pb.GetStatusRequest{})
		if err != nil {
			t.Fatalf("buildPrimaryServer loopback GetStatus failed: %v", err)
		}
		if resp.SessionCount != 11 {
			t.Fatalf("buildPrimaryServer loopback GetStatus SessionCount = %d, want 11 (forged xpf-no-peer must not suppress local count)", resp.SessionCount)
		}
		if got := dp.countCalls.Load(); got != 1 {
			t.Fatalf("buildPrimaryServer loopback GetStatus countCalls = %d, want 1", got)
		}

		// 2. Direct GetStatus call with raw incoming xpf-no-peer metadata (no
		// interceptor): pins that GetStatus itself never reads raw incoming
		// metadata, only the promoted #5883 context capability.
		forgedCtx := metadata.NewIncomingContext(context.Background(), metadata.MD{
			peerNoPeerMetadataKey: []string{"1"},
		})
		directResp, err := s.GetStatus(forgedCtx, &pb.GetStatusRequest{})
		if err != nil {
			t.Fatalf("direct GetStatus with raw incoming metadata failed: %v", err)
		}
		if directResp.SessionCount != 11 {
			t.Fatalf("direct GetStatus SessionCount = %d, want 11 (raw metadata must not be honored)", directResp.SessionCount)
		}
		if got := dp.countCalls.Load(); got != 2 {
			t.Fatalf("direct GetStatus countCalls = %d, want 2", got)
		}
	})
}
