package grpcapi

import (
	"context"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/cluster"
	"github.com/psaab/xpf/pkg/clusterfailover"
	"github.com/psaab/xpf/pkg/config"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func twoNode19029(t *testing.T, preempt bool, prio0, prio1 int, node1Primary bool) (*Server, *Server, *cluster.Manager, *cluster.Manager, *atomic.Int32) {
	t.Helper()
	isolateClusterState18559(t)
	cfg := &config.ClusterConfig{RedundancyGroups: []*config.RedundancyGroup{
		{ID: 0, Preempt: preempt, NodePriorities: map[int]int{0: 100, 1: 90}},
		{ID: 1, Preempt: preempt, NodePriorities: map[int]int{0: prio0, 1: prio1}},
	}}
	n0 := cluster.NewManager(0, 22)
	n0.UpdateConfig(cfg)
	n0.SetGroupStateForTesting(0, cluster.StatePrimary)
	n0.SetGroupStateForTesting(1, cluster.StatePrimary)
	n0.SetPeerGroupStateForTesting(1, cluster.StatePrimary)

	n1 := cluster.NewManager(1, 22)
	n1.UpdateConfig(cfg)
	n1.SetGroupStateForTesting(0, cluster.StateSecondary)
	role1 := cluster.StateSecondary
	if node1Primary {
		role1 = cluster.StatePrimary
	}
	n1.SetGroupStateForTesting(1, role1)
	n1.SetPeerGroupStateForTesting(1, cluster.StatePrimary)

	calls := &atomic.Int32{}
	s0 := &Server{cluster: n0}
	s1 := &Server{cluster: n1}
	s0.peerSystemActionFn = func(ctx context.Context, req *pb.SystemActionRequest) (*pb.SystemActionResponse, error) {
		calls.Add(1)
		return s1.SystemAction(withPeerMarkers(ctx, peerMarkers{forwarded: true}), req)
	}
	s1.peerSystemActionFn = func(ctx context.Context, req *pb.SystemActionRequest) (*pb.SystemActionResponse, error) {
		calls.Add(1)
		return s0.SystemAction(withPeerMarkers(ctx, peerMarkers{forwarded: true}), req)
	}
	return s0, s1, n0, n1, calls
}

// #19029: In both non-preempt and preempt dual-active modes, when node1 truly
// holds primaryship, untargeted failover on node0 pins node1 (Phase 1),
// survives an intervening node0 PRIMARY heartbeat, confirms node1 under lock
// (Phase 2), and demotes node0 — ZERO ownerless window at every step.
func TestUntargetedFailoverDualActiveCoordinatedPreemptAndNonPreempt19029(t *testing.T) {
	for _, preempt := range []bool{false, true} {
		name := "non-preempt"
		if preempt {
			name = "preempt"
		}
		t.Run(name, func(t *testing.T) {
			s0, s1, n0, n1, _ := twoNode19029(t, preempt, 100, 90, true)
			var calls atomic.Int32
			s0.peerSystemActionFn = func(ctx context.Context, req *pb.SystemActionRequest) (*pb.SystemActionResponse, error) {
				calls.Add(1)
				resp, err := s1.SystemAction(withPeerMarkers(ctx, peerMarkers{forwarded: true}), req)
				if err != nil {
					return nil, err
				}
				// Deliver node0's still-PRIMARY heartbeat right after the peer
				// replies (the exact #19029 race window).
				n1.HandlePeerHeartbeatForTesting(n0.BuildHeartbeatForTesting())
				if !n0.IsLocalPrimary(1) && !n1.IsLocalPrimary(1) {
					t.Fatal("ownerless window observed mid-handoff")
				}
				if !n1.IsLocalPrimary(1) {
					t.Fatalf("peer yielded on lower priority despite #19029 pin (preempt=%v)", preempt)
				}
				return resp, nil
			}
			resp, err := s0.SystemAction(context.Background(), &pb.SystemActionRequest{Action: "cluster-failover:1"})
			if err != nil {
				t.Fatalf("untargeted failover failed: %v", err)
			}
			if want := clusterfailover.LocalResignMessage(1, clusterfailover.ResignNoteDualActive); resp.GetMessage() != want {
				t.Fatalf("reply = %q, want %q", resp.GetMessage(), want)
			}
			if calls.Load() != 2 {
				t.Fatalf("peer calls = %d, want 2 (pin + confirm)", calls.Load())
			}
			// Immediately after return (before any post-demotion heartbeat):
			// exactly one owner (node1).
			if n0.IsLocalPrimary(1) || !n1.IsLocalPrimary(1) {
				t.Fatalf("immediate post-resign ownership wrong: n0=%v n1=%v", n0.IsLocalPrimary(1), n1.IsLocalPrimary(1))
			}
			// Heartbeat exchange converges cleanly with zero ownerless gap.
			n1.HandlePeerHeartbeatForTesting(n0.BuildHeartbeatForTesting())
			n0.HandlePeerHeartbeatForTesting(n1.BuildHeartbeatForTesting())
			if n0.IsLocalPrimary(1) || !n1.IsLocalPrimary(1) {
				t.Fatalf("post-heartbeat ownership wrong: n0=%v n1=%v", n0.IsLocalPrimary(1), n1.IsLocalPrimary(1))
			}
		})
	}
}

// #19029: If the peer yields on lower priority right BEFORE Phase 1 locks on
// the peer, the peer does NOT return bare "already primary" — it falls through
// to normal RequestPeerFailover (planned transfer-in). When sync is wired, the
// transfer commits hitlessly; when sync is not wired, the peer refuses and
// node0 retains sole ownership (ZERO ownerless window in both cases).
func TestUntargetedFailoverPeerYieldsBeforePhase1RunsPlannedTransfer19029(t *testing.T) {
	t.Run("no sync: refusal preserves node0 ownership", func(t *testing.T) {
		s0, s1, n0, n1, _ := twoNode19029(t, false, 100, 90, true)
		s0.peerSystemActionFn = func(ctx context.Context, req *pb.SystemActionRequest) (*pb.SystemActionResponse, error) {
			// Peer yields to node0's heartbeat right before handling Phase 1.
			n1.HandlePeerHeartbeatForTesting(n0.BuildHeartbeatForTesting())
			if n1.IsLocalPrimary(1) {
				t.Fatal("setup: peer should have yielded before Phase 1")
			}
			return s1.SystemAction(withPeerMarkers(ctx, peerMarkers{forwarded: true}), req)
		}
		_, err := s0.SystemAction(context.Background(), &pb.SystemActionRequest{Action: "cluster-failover:1"})
		if status.Code(err) != codes.FailedPrecondition || !strings.Contains(err.Error(), "no local resign") {
			t.Fatalf("err = %v, want FailedPrecondition refusal without local resign", err)
		}
		if !n0.IsLocalPrimary(1) || n1.IsLocalPrimary(1) {
			t.Fatalf("ownerless window: n0=%v n1=%v, want n0=true n1=false", n0.IsLocalPrimary(1), n1.IsLocalPrimary(1))
		}
	})

	t.Run("sync wired: executes normal planned transfer-in", func(t *testing.T) {
		s0, s1, n0, n1, _ := twoNode19029(t, false, 100, 90, true)
		n1.SetRGReady(1, true, nil)
		n1.SetPeerFailoverFunc(func(rgID int) (uint64, error) {
			if _, err := n0.ManualFailover(rgID); err != nil {
				return 0, err
			}
			return 1, nil
		})
		n1.SetPeerFailoverCommitFunc(func(rgID int, reqID uint64) error {
			return n0.FinalizePeerTransferOut(rgID)
		})
		s0.peerSystemActionFn = func(ctx context.Context, req *pb.SystemActionRequest) (*pb.SystemActionResponse, error) {
			// Peer yields right before Phase 1 locks -> falls through to RequestPeerFailover.
			n1.HandlePeerHeartbeatForTesting(n0.BuildHeartbeatForTesting())
			if n1.IsLocalPrimary(1) {
				t.Fatal("setup: peer should have yielded before Phase 1")
			}
			return s1.SystemAction(withPeerMarkers(ctx, peerMarkers{forwarded: true}), req)
		}
		resp, err := s0.SystemAction(context.Background(), &pb.SystemActionRequest{Action: "cluster-failover:1"})
		if err != nil {
			t.Fatalf("planned transfer after pre-Phase-1 yield failed: %v", err)
		}
		if !strings.Contains(resp.GetMessage(), "transfer committed") {
			t.Fatalf("reply = %q, want transfer committed", resp.GetMessage())
		}
		if n0.IsLocalPrimary(1) || !n1.IsLocalPrimary(1) {
			t.Fatalf("post-transfer ownership wrong: n0=%v n1=%v", n0.IsLocalPrimary(1), n1.IsLocalPrimary(1))
		}
	})
}

// #19029: If the peer loses primaryship mid-handoff (between Phase 1 Pin and
// Phase 2 Confirm) due to a genuine fault (monitor weight=0, ResetFailover,
// forced secondary), Phase 2 Confirm rejects and node0 does NOT demote (ZERO
// ownerless window).
func TestUntargetedFailoverPeerLosesPrimaryMidHandoffDoesNotDemote19029(t *testing.T) {
	faults := []struct {
		name  string
		fault func(n0, n1 *cluster.Manager)
	}{
		{"monitor drops weight to 0", func(n0, n1 *cluster.Manager) {
			n1.SetMonitorWeight(1, "ge-0/0/0", true, 255)
			n1.HandlePeerHeartbeatForTesting(n0.BuildHeartbeatForTesting())
		}},
		{"peer ResetFailover clears hold and yields", func(n0, n1 *cluster.Manager) {
			_ = n1.ResetFailover(1)
			n1.HandlePeerHeartbeatForTesting(n0.BuildHeartbeatForTesting())
		}},
		{"peer loses primary directly", func(_, n1 *cluster.Manager) {
			n1.SetGroupStateForTesting(1, cluster.StateSecondary)
		}},
	}
	for _, tc := range faults {
		t.Run(tc.name, func(t *testing.T) {
			s0, s1, n0, n1, _ := twoNode19029(t, false, 100, 90, true)
			s0.peerSystemActionFn = func(ctx context.Context, req *pb.SystemActionRequest) (*pb.SystemActionResponse, error) {
				resp, err := s1.SystemAction(withPeerMarkers(ctx, peerMarkers{forwarded: true}), req)
				if err == nil && req.Target == clusterfailover.DualActivePinTarget {
					// Inject mid-handoff primaryship loss after Phase 1 returns.
					tc.fault(n0, n1)
				}
				return resp, err
			}
			_, err := s0.SystemAction(context.Background(), &pb.SystemActionRequest{Action: "cluster-failover:1"})
			if status.Code(err) != codes.FailedPrecondition || !strings.Contains(err.Error(), "no local resign") {
				t.Fatalf("err = %v, want FailedPrecondition refusing local resign", err)
			}
			if !n0.IsLocalPrimary(1) || failoverCount18559(n0, 1) != 0 {
				t.Fatalf("node0 demoted after peer lost primary mid-handoff: n0=%v n1=%v failovers=%d",
					n0.IsLocalPrimary(1), n1.IsLocalPrimary(1), failoverCount18559(n0, 1))
			}
		})
	}
}

// #19029: If Phase 2 Confirm fails with peer timeout or transport error,
// node0 fails closed (does NOT demote; never reconciled into OK even when
// cached peer view says primary), and node1's bounded hold expires cleanly
// without deadlocking dual-active.
func TestUntargetedFailoverConfirmTimeoutOrUnreachableFailsClosed19029(t *testing.T) {
	for _, confirmErr := range []error{
		status.Error(codes.DeadlineExceeded, "context deadline exceeded"),
		status.Error(codes.Unavailable, "transport is closing"),
	} {
		t.Run(status.Code(confirmErr).String(), func(t *testing.T) {
			s0, s1, n0, n1, _ := twoNode19029(t, false, 100, 90, true)
			n1.SetDualActiveHoldDurationForTesting(25 * time.Millisecond)
			s0.peerSystemActionFn = func(ctx context.Context, req *pb.SystemActionRequest) (*pb.SystemActionResponse, error) {
				if strings.HasPrefix(req.Target, "dual-active-confirm:") {
					return nil, confirmErr
				}
				if strings.HasPrefix(req.Target, "dual-active-release:") {
					// Simulate peer still unreachable during release too so
					// we also verify bounded expiry resolves dual-active.
					return nil, status.Error(codes.Unavailable, "peer unreachable")
				}
				return s1.SystemAction(withPeerMarkers(ctx, peerMarkers{forwarded: true}), req)
			}
			_, err := s0.SystemAction(context.Background(), &pb.SystemActionRequest{Action: "cluster-failover:1"})
			if err == nil || !strings.Contains(err.Error(), "no local resign") {
				t.Fatalf("err = %v, want error naming no local resign", err)
			}
			if !n0.IsLocalPrimary(1) || failoverCount18559(n0, 1) != 0 {
				t.Fatalf("node0 demoted despite Phase 2 confirm failure: primary=%v failovers=%d",
					n0.IsLocalPrimary(1), failoverCount18559(n0, 1))
			}
			// After the bounded hold expires on node1, dual-active resolves cleanly.
			time.Sleep(40 * time.Millisecond)
			n1.HandlePeerHeartbeatForTesting(n0.BuildHeartbeatForTesting())
			if n1.IsLocalPrimary(1) || !n0.IsLocalPrimary(1) {
				t.Fatalf("peer hold deadlocked after expiry: n0=%v n1=%v", n0.IsLocalPrimary(1), n1.IsLocalPrimary(1))
			}
		})
	}
}

// #19029: Rolling-upgrade compatibility in BOTH directions:
//   - New node0 -> legacy node1 returning bare "already primary" (no pin):
//     fail-closed (node0 retains ownership; NEVER resigns uncoordinated).
//   - New node0 -> legacy node1 when legacy node1 is secondary (normal move):
//     legacy peer ignores Target and commits normally.
//   - Legacy node0 (empty Target) -> new node1 when new node1 is primary:
//     new node1 returns exact legacy "already primary" text and does NOT arm
//     a dual-active hold (zero deadlock on legacy targeted commands).
func TestUntargetedFailoverRollingUpgradeCompatibility19029(t *testing.T) {
	t.Run("new node0 to legacy node1 bare already-primary fails closed", func(t *testing.T) {
		s0, n0 := untargetedServer18559(t, true, true, func(ctx context.Context, req *pb.SystemActionRequest) (*pb.SystemActionResponse, error) {
			if req.Target != clusterfailover.DualActivePinTarget {
				t.Fatalf("Target = %q, want %q", req.Target, clusterfailover.DualActivePinTarget)
			}
			// Legacy peer ignores Target and returns bare "already primary".
			return &pb.SystemActionResponse{Message: "Redundancy group 1 is already primary on node 1"}, nil
		})
		_, err := s0.SystemAction(context.Background(), &pb.SystemActionRequest{Action: "cluster-failover:1"})
		if status.Code(err) != codes.FailedPrecondition ||
			!strings.Contains(err.Error(), "without confirming a coordinated dual-active primaryship hold") ||
			!strings.Contains(err.Error(), "no local resign") {
			t.Fatalf("err = %v, want FailedPrecondition refusing uncoordinated bare already-primary resign", err)
		}
		if !n0.IsLocalPrimary(1) || failoverCount18559(n0, 1) != 0 {
			t.Fatalf("node0 resigned on bare legacy already-primary: primary=%v failovers=%d",
				n0.IsLocalPrimary(1), failoverCount18559(n0, 1))
		}
	})

	t.Run("new node0 to legacy node1 normal secondary move commits", func(t *testing.T) {
		var n0 *cluster.Manager
		s0, m := untargetedServer18559(t, true, true, func(ctx context.Context, req *pb.SystemActionRequest) (*pb.SystemActionResponse, error) {
			// Legacy peer ignores Target and completes normal RequestPeerFailover.
			n0.SetGroupStateForTesting(1, cluster.StateSecondary)
			return &pb.SystemActionResponse{Message: untargetedTransferOK18559}, nil
		})
		n0 = m
		resp, err := s0.SystemAction(context.Background(), &pb.SystemActionRequest{Action: "cluster-failover:1"})
		if err != nil || resp.GetMessage() != untargetedTransferOK18559 {
			t.Fatalf("normal rolling-upgrade transfer failed: resp=%q err=%v", resp.GetMessage(), err)
		}
	})

	t.Run("legacy node0 empty Target to new node1 keeps legacy reply without hold", func(t *testing.T) {
		_, s1, n0, n1, _ := twoNode19029(t, false, 100, 90, true)
		resp, err := s1.SystemAction(
			withPeerMarkers(context.Background(), peerMarkers{forwarded: true}),
			&pb.SystemActionRequest{Action: "cluster-failover:1:node1"},
		)
		if err != nil {
			t.Fatalf("legacy forwarded request failed: %v", err)
		}
		if want := "Redundancy group 1 is already primary on node 1"; resp.GetMessage() != want {
			t.Fatalf("reply = %q, want exact legacy %q", resp.GetMessage(), want)
		}
		// No dual-active hold was installed, so normal dual-active election
		// still resolves on the next heartbeat (no deadlock).
		n1.HandlePeerHeartbeatForTesting(n0.BuildHeartbeatForTesting())
		if n1.IsLocalPrimary(1) {
			t.Fatal("legacy empty-Target request unexpectedly pinned node1")
		}
	})
}

// #19029: Simultaneous untargeted failover issued on BOTH dual-active owners
// at the same time must NEVER demote both nodes (strict happens-before mutual
// exclusion on failoverInProgress + inbound dualActiveHold).
func TestUntargetedFailoverSimultaneousDualActiveNeverOwnerless19029(t *testing.T) {
	for iter := 0; iter < 20; iter++ {
		s0, s1, n0, n1, _ := twoNode19029(t, false, 100, 90, true)
		start := make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			_, _ = s0.SystemAction(context.Background(), &pb.SystemActionRequest{Action: "cluster-failover:1"})
		}()
		go func() {
			defer wg.Done()
			<-start
			_, _ = s1.SystemAction(context.Background(), &pb.SystemActionRequest{Action: "cluster-failover:1"})
		}()
		close(start)
		wg.Wait()
		if !n0.IsLocalPrimary(1) && !n1.IsLocalPrimary(1) {
			t.Fatalf("iter %d: BOTH nodes demoted on simultaneous dual-active untargeted failover!", iter)
		}
	}
}

// #19029: Caller cancellation after Phase 1 Pin does NOT demote node0 and
// releases node1's pin immediately so dual-active resolves on the next heartbeat.
func TestUntargetedFailoverCanceledAfterPinReleasesPeerHold19029(t *testing.T) {
	s0, s1, n0, n1, _ := twoNode19029(t, false, 100, 90, true)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var released atomic.Bool
	s0.peerSystemActionFn = func(callCtx context.Context, req *pb.SystemActionRequest) (*pb.SystemActionResponse, error) {
		resp, err := s1.SystemAction(withPeerMarkers(callCtx, peerMarkers{forwarded: true}), req)
		if req.Target == clusterfailover.DualActivePinTarget {
			cancel()
		}
		if strings.HasPrefix(req.Target, "dual-active-release:") {
			released.Store(true)
		}
		return resp, err
	}
	_, err := s0.SystemAction(ctx, &pb.SystemActionRequest{Action: "cluster-failover:1"})
	if status.Code(err) != codes.Canceled {
		t.Fatalf("err = %v, want Canceled", err)
	}
	if !n0.IsLocalPrimary(1) {
		t.Fatal("cancelled caller demoted node0")
	}
	if !released.Load() {
		t.Fatal("cancelled caller did not send best-effort release for peer dual-active hold")
	}
	// Peer's hold is already released: next heartbeat resolves dual-active cleanly.
	n1.HandlePeerHeartbeatForTesting(n0.BuildHeartbeatForTesting())
	if n1.IsLocalPrimary(1) {
		t.Fatal("peer remained pinned after release")
	}
}

// #19029: Security / validation — non-forwarded local callers cannot smuggle
// dual-active coordination targets, and malformed or RG0 targets fail closed.
func TestDualActiveCoordTargetValidation19029(t *testing.T) {
	_, s1, _, _, _ := twoNode19029(t, false, 100, 90, true)

	// Non-forwarded local call smuggling Target must be rejected.
	_, err := s1.SystemAction(context.Background(), &pb.SystemActionRequest{
		Action: "cluster-failover:1:node1",
		Target: clusterfailover.DualActivePinTarget,
	})
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("non-forwarded target err = %v, want InvalidArgument", err)
	}

	// Forwarded malformed target must be rejected.
	_, err = s1.SystemAction(
		withPeerMarkers(context.Background(), peerMarkers{forwarded: true}),
		&pb.SystemActionRequest{Action: "cluster-failover:1:node1", Target: "dual-active-confirm:0"},
	)
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("malformed target err = %v, want InvalidArgument", err)
	}

	// Forwarded RG0 target must be rejected.
	_, err = s1.SystemAction(
		withPeerMarkers(context.Background(), peerMarkers{forwarded: true}),
		&pb.SystemActionRequest{Action: "cluster-failover:0:node1", Target: clusterfailover.DualActivePinTarget},
	)
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("RG0 target err = %v, want InvalidArgument", err)
	}
}

// #19029: End-to-end over the real loopback gRPC fabric transport.
func TestUntargetedFailoverRealPathCoordinatedDualActive19029(t *testing.T) {
	isolateClusterState18559(t)
	cfg := &config.ClusterConfig{RedundancyGroups: []*config.RedundancyGroup{
		{ID: 0, NodePriorities: map[int]int{0: 100, 1: 90}},
		{ID: 1, NodePriorities: map[int]int{0: 100, 1: 90}},
	}}
	n1 := cluster.NewManager(1, 22)
	n1.UpdateConfig(cfg)
	n1.SetGroupStateForTesting(0, cluster.StateSecondary)
	n1.SetGroupStateForTesting(1, cluster.StatePrimary)
	n1.SetPeerGroupStateForTesting(1, cluster.StatePrimary)
	peerSrv := &Server{cluster: n1}

	var n0 *cluster.Manager
	peer := &realPeer18559{action: func(req *pb.SystemActionRequest) (*pb.SystemActionResponse, error) {
		resp, err := peerSrv.SystemAction(withPeerMarkers(context.Background(), peerMarkers{forwarded: true}), req)
		if err == nil && req.Target == clusterfailover.DualActivePinTarget {
			n1.HandlePeerHeartbeatForTesting(n0.BuildHeartbeatForTesting())
		}
		return resp, err
	}}
	s0, m0 := realPathServer18559(t, peer)
	n0 = m0
	n0.SetPeerGroupStateForTesting(1, cluster.StatePrimary)

	resp, err := s0.SystemAction(context.Background(), &pb.SystemActionRequest{Action: "cluster-failover:1"})
	if err != nil {
		t.Fatalf("real-path coordinated dual-active failover failed: %v", err)
	}
	if want := clusterfailover.LocalResignMessage(1, clusterfailover.ResignNoteDualActive); resp.GetMessage() != want {
		t.Fatalf("reply = %q, want %q", resp.GetMessage(), want)
	}
	if peer.calls.Load() != 2 {
		t.Fatalf("real-path peer calls = %d, want 2 (pin + confirm)", peer.calls.Load())
	}
	if n0.IsLocalPrimary(1) || !n1.IsLocalPrimary(1) {
		t.Fatalf("real-path post-resign ownership wrong: n0=%v n1=%v", n0.IsLocalPrimary(1), n1.IsLocalPrimary(1))
	}
}
