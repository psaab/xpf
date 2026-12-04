package cli

import (
	"context"
	"errors"
	"net"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/cluster"
	"github.com/psaab/xpf/pkg/clusterfailover"
	"github.com/psaab/xpf/pkg/config"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func isolateCLIClusterState19029(t *testing.T) {
	t.Helper()
	d := t.TempDir()
	t.Cleanup(cluster.SetUnkeyedAuthorityGraceStatePathForTesting(filepath.Join(d, "unkeyed")))
	t.Cleanup(cluster.SetFabricAuthGraceStatePathForTesting(filepath.Join(d, "fabric")))
	t.Cleanup(cluster.SetPeerEpochStatePathForTesting(filepath.Join(d, "epoch")))
}

// peerCoordHandler19029 drives a real peer cluster.Manager's #19029
// pin/confirm/release state machine, matching grpcapi's executeClusterFailover
// KindRGFailoverNode branch.
func peerCoordHandler19029(n1 *cluster.Manager, req *pb.SystemActionRequest) (string, error) {
	op, err := clusterfailover.ParseAction(req.GetAction())
	if err != nil {
		return "", status.Errorf(codes.InvalidArgument, "%v", err)
	}
	kind, tok, err := clusterfailover.ParseDualActiveTarget(req.GetTarget())
	if err != nil {
		return "", status.Errorf(codes.InvalidArgument, "%v", err)
	}
	switch kind {
	case clusterfailover.DualActiveCoordPin:
		token, pinned, err := n1.PinDualActiveTakeoverPrimary(op.RG)
		if err != nil {
			return "", status.Errorf(codes.FailedPrecondition, "%v", err)
		}
		if pinned {
			return clusterfailover.DualActivePinnedReply(op.RG, op.Node, token), nil
		}
		if err := n1.RequestPeerFailover(op.RG); err != nil {
			return "", status.Errorf(codes.FailedPrecondition, "%v", err)
		}
		return "Manual failover completed for redundancy group 1 (transfer committed)", nil
	case clusterfailover.DualActiveCoordConfirm:
		if err := n1.ConfirmDualActiveTakeoverPrimary(op.RG, tok); err != nil {
			return "", status.Errorf(codes.FailedPrecondition, "%v", err)
		}
		return clusterfailover.DualActiveConfirmedReply(op.RG, op.Node, tok), nil
	case clusterfailover.DualActiveCoordRelease:
		n1.ReleaseDualActiveTakeoverPrimary(op.RG, tok)
		return clusterfailover.DualActiveReleasedReply(op.RG, op.Node, tok), nil
	default:
		if n1.IsLocalPrimary(op.RG) {
			return "Redundancy group 1 is already primary on node 1", nil
		}
		if err := n1.RequestPeerFailover(op.RG); err != nil {
			return "", status.Errorf(codes.FailedPrecondition, "%v", err)
		}
		return "Manual failover completed for redundancy group 1 (transfer committed)", nil
	}
}

func newCLIDualActivePair19029(t *testing.T, preempt bool) (*CLI, *cluster.Manager, *cluster.Manager) {
	t.Helper()
	isolateCLIClusterState19029(t)
	cfg := &config.ClusterConfig{RedundancyGroups: []*config.RedundancyGroup{
		{ID: 0, Preempt: preempt, NodePriorities: map[int]int{0: 100, 1: 90}},
		{ID: 1, Preempt: preempt, NodePriorities: map[int]int{0: 100, 1: 90}},
	}}
	n0 := cluster.NewManager(0, 1)
	n0.UpdateConfig(cfg)
	n0.SetGroupStateForTesting(0, cluster.StatePrimary)
	n0.SetGroupStateForTesting(1, cluster.StatePrimary)
	n0.SetPeerGroupStateForTesting(1, cluster.StatePrimary)

	n1 := cluster.NewManager(1, 1)
	n1.UpdateConfig(cfg)
	n1.SetGroupStateForTesting(0, cluster.StateSecondary)
	n1.SetGroupStateForTesting(1, cluster.StatePrimary)
	n1.SetPeerGroupStateForTesting(1, cluster.StatePrimary)

	c := &CLI{cluster: n0}
	return c, n0, n1
}

// #19029 CLI twin: peer receives node0's PRIMARY heartbeat right after Phase 1
// Pin returns. Because node1 is pinned under lock, it does NOT yield; Phase 2
// confirms primaryship before node0 demotes — ZERO ownerless window.
func TestCLIUntargetedFailoverPeerHeartbeatAfterPinZeroOwnerless19029(t *testing.T) {
	c, n0, n1 := newCLIDualActivePair19029(t, false)
	var calls atomic.Int32
	c.peerSystemActionFn = func(ctx context.Context, req *pb.SystemActionRequest) (string, error) {
		calls.Add(1)
		msg, err := peerCoordHandler19029(n1, req)
		if err != nil {
			return "", err
		}
		n1.HandlePeerHeartbeatForTesting(n0.BuildHeartbeatForTesting())
		if !n1.IsLocalPrimary(1) {
			t.Fatal("CLI path: pinned peer yielded on lower-priority heartbeat")
		}
		return msg, nil
	}
	var callErr error
	out := captureStdout(t, func() {
		callErr = c.handleRequestChassisClusterFailover([]string{"redundancy-group", "1"})
	})
	if callErr != nil {
		t.Fatalf("CLI coordinated dual-active failover failed: %v", callErr)
	}
	if want := clusterfailover.LocalResignMessage(1, clusterfailover.ResignNoteDualActive); strings.TrimSpace(out) != want {
		t.Fatalf("stdout = %q, want %q", out, want)
	}
	if calls.Load() != 2 {
		t.Fatalf("peer calls = %d, want 2 (pin + confirm)", calls.Load())
	}
	if n0.IsLocalPrimary(1) || !n1.IsLocalPrimary(1) {
		t.Fatalf("ownerless or dual-active immediately after CLI resign: n0=%v n1=%v", n0.IsLocalPrimary(1), n1.IsLocalPrimary(1))
	}
	n1.HandlePeerHeartbeatForTesting(n0.BuildHeartbeatForTesting())
	n0.HandlePeerHeartbeatForTesting(n1.BuildHeartbeatForTesting())
	if n0.IsLocalPrimary(1) || !n1.IsLocalPrimary(1) {
		t.Fatalf("post-heartbeat ownership wrong: n0=%v n1=%v", n0.IsLocalPrimary(1), n1.IsLocalPrimary(1))
	}
}

// #19029 CLI twin: if the peer loses primaryship mid-handoff (between Phase 1
// and Phase 2), Phase 2 Confirm rejects and node0 retains ownership.
func TestCLIUntargetedFailoverPeerLosesPrimaryMidHandoffDoesNotDemote19029(t *testing.T) {
	c, n0, n1 := newCLIDualActivePair19029(t, false)
	c.peerSystemActionFn = func(ctx context.Context, req *pb.SystemActionRequest) (string, error) {
		msg, err := peerCoordHandler19029(n1, req)
		if err == nil && req.Target == clusterfailover.DualActivePinTarget {
			n1.SetGroupStateForTesting(1, cluster.StateSecondary)
		}
		return msg, err
	}
	err := c.handleRequestChassisClusterFailover([]string{"redundancy-group", "1"})
	if status.Code(err) != codes.FailedPrecondition || !strings.Contains(err.Error(), "no local resign") {
		t.Fatalf("err = %v, want FailedPrecondition refusing local resign", err)
	}
	if !n0.IsLocalPrimary(1) || n0.GroupState(1).FailoverCount != 0 {
		t.Fatalf("CLI demoted node0 after peer lost primary mid-handoff: n0=%v failovers=%d",
			n0.IsLocalPrimary(1), n0.GroupState(1).FailoverCount)
	}
}

// #19029 CLI twin: Phase 2 Confirm timeout must fail closed (NEVER reconciled
// into synthetic OK even when cached peer view reports primary), and peer hold
// expires cleanly without deadlock.
func TestCLIUntargetedFailoverConfirmTimeoutFailsClosed19029(t *testing.T) {
	c, n0, n1 := newCLIDualActivePair19029(t, false)
	n1.SetDualActiveHoldDurationForTesting(25 * time.Millisecond)
	c.peerSystemActionFn = func(ctx context.Context, req *pb.SystemActionRequest) (string, error) {
		if strings.HasPrefix(req.Target, "dual-active-confirm:") {
			return "", status.Error(codes.DeadlineExceeded, "context deadline exceeded")
		}
		if strings.HasPrefix(req.Target, "dual-active-release:") {
			return "", status.Error(codes.Unavailable, "peer unreachable")
		}
		return peerCoordHandler19029(n1, req)
	}
	err := c.handleRequestChassisClusterFailover([]string{"redundancy-group", "1"})
	if err == nil || !strings.Contains(err.Error(), "no local resign") {
		t.Fatalf("err = %v, want fail-closed error naming no local resign", err)
	}
	if !n0.IsLocalPrimary(1) || n0.GroupState(1).FailoverCount != 0 {
		t.Fatalf("CLI demoted node0 on Phase 2 confirm timeout: n0=%v failovers=%d",
			n0.IsLocalPrimary(1), n0.GroupState(1).FailoverCount)
	}
	time.Sleep(40 * time.Millisecond)
	n1.HandlePeerHeartbeatForTesting(n0.BuildHeartbeatForTesting())
	if n1.IsLocalPrimary(1) {
		t.Fatal("peer hold deadlocked after expiry")
	}
}

// #19029 CLI twin: legacy peer returning bare "already primary" without pin
// confirmation must fail closed (never resign uncoordinated).
func TestCLIUntargetedFailoverLegacyPeerBareAlreadyPrimaryFailsClosed19029(t *testing.T) {
	isolateCLIClusterState19029(t)
	c, n0 := untargetedCLI18559(t, true, func(ctx context.Context, req *pb.SystemActionRequest) (string, error) {
		if req.Target != clusterfailover.DualActivePinTarget {
			t.Fatalf("Target = %q, want %q", req.Target, clusterfailover.DualActivePinTarget)
		}
		return "Redundancy group 1 is already primary on node 1", nil
	})
	err := c.handleRequestChassisClusterFailover([]string{"redundancy-group", "1"})
	if status.Code(err) != codes.FailedPrecondition ||
		!strings.Contains(err.Error(), "without confirming a coordinated dual-active primaryship hold") ||
		!strings.Contains(err.Error(), "no local resign") {
		t.Fatalf("err = %v, want FailedPrecondition refusing bare legacy already-primary", err)
	}
	if !n0.IsLocalPrimary(1) || n0.GroupState(1).FailoverCount != 0 {
		t.Fatalf("CLI resigned on bare legacy already-primary: n0=%v failovers=%d",
			n0.IsLocalPrimary(1), n0.GroupState(1).FailoverCount)
	}
}

type realCLICoordPeer19029 struct {
	pb.UnimplementedBpfrxServiceServer
	n0, n1 *cluster.Manager
	calls  atomic.Int32
}

func (p *realCLICoordPeer19029) SystemAction(_ context.Context, req *pb.SystemActionRequest) (*pb.SystemActionResponse, error) {
	p.calls.Add(1)
	msg, err := peerCoordHandler19029(p.n1, req)
	if err != nil {
		return nil, err
	}
	if req.Target == clusterfailover.DualActivePinTarget {
		p.n1.HandlePeerHeartbeatForTesting(p.n0.BuildHeartbeatForTesting())
	}
	return &pb.SystemActionResponse{Message: msg}, nil
}

// #19029 CLI twin: end-to-end over real loopback gRPC transport.
func TestCLIUntargetedFailoverRealPathCoordinatedDualActive19029(t *testing.T) {
	c, n0, n1 := newCLIDualActivePair19029(t, false)
	peer := &realCLICoordPeer19029{n0: n0, n1: n1}
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := grpc.NewServer()
	pb.RegisterBpfrxServiceServer(srv, peer)
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)

	c.fabricPeerAddrFn = func() []string { return []string{"127.0.0.1"} }
	c.fabricPeerPort = lis.Addr().(*net.TCPAddr).Port

	var callErr error
	out := captureStdout(t, func() {
		callErr = c.handleRequestChassisClusterFailover([]string{"redundancy-group", "1"})
	})
	if callErr != nil {
		t.Fatalf("real-path CLI coordinated dual-active failover failed: %v", callErr)
	}
	if want := clusterfailover.LocalResignMessage(1, clusterfailover.ResignNoteDualActive); strings.TrimSpace(out) != want {
		t.Fatalf("stdout = %q, want %q", out, want)
	}
	if peer.calls.Load() != 2 {
		t.Fatalf("real-path peer calls = %d, want 2 (pin + confirm)", peer.calls.Load())
	}
	if n0.IsLocalPrimary(1) || !n1.IsLocalPrimary(1) {
		t.Fatalf("real-path CLI post-resign ownership wrong: n0=%v n1=%v", n0.IsLocalPrimary(1), n1.IsLocalPrimary(1))
	}
}

// #19029 CLI twin (P0): Phase 2 confirm RPC deadline is strictly bounded
// (<= DualActiveConfirmBudget, NOT 46s), and a stalled confirm exceeding the
// monotonic hold budget aborts without demoting and sends dual-active-release.
func TestCLIUntargetedFailoverConfirmDeadlineAndLeaseBudget19029(t *testing.T) {
	t.Run("confirm RPC context deadline is strictly capped below half hold grace", func(t *testing.T) {
		c, n0, n1 := newCLIDualActivePair19029(t, false)
		var confirmRemaining time.Duration
		c.peerSystemActionFn = func(ctx context.Context, req *pb.SystemActionRequest) (string, error) {
			if strings.HasPrefix(req.Target, "dual-active-confirm:") {
				dl, ok := ctx.Deadline()
				if !ok {
					t.Fatal("CLI Phase 2 confirm context has no deadline")
				}
				confirmRemaining = time.Until(dl)
			}
			return peerCoordHandler19029(n1, req)
		}
		var callErr error
		_ = captureStdout(t, func() {
			callErr = c.handleRequestChassisClusterFailover([]string{"redundancy-group", "1"})
		})
		if callErr != nil {
			t.Fatalf("CLI coordinated failover failed: %v", callErr)
		}
		if confirmRemaining <= 0 || confirmRemaining > 3*time.Second+50*time.Millisecond {
			t.Fatalf("CLI confirm deadline remaining = %v, want (0, 3s]", confirmRemaining)
		}
		if n0.IsLocalPrimary(1) || !n1.IsLocalPrimary(1) {
			t.Fatalf("unexpected ownership: n0=%v n1=%v", n0.IsLocalPrimary(1), n1.IsLocalPrimary(1))
		}
	})

	t.Run("stalled confirm exceeding hold budget aborts without demoting and releases pin", func(t *testing.T) {
		c, n0, n1 := newCLIDualActivePair19029(t, false)
		n0.SetDualActiveHoldDurationForTesting(80 * time.Millisecond)
		n1.SetDualActiveHoldDurationForTesting(80 * time.Millisecond)
		var released atomic.Bool
		c.peerSystemActionFn = func(ctx context.Context, req *pb.SystemActionRequest) (string, error) {
			if strings.HasPrefix(req.Target, "dual-active-confirm:") {
				msg, err := peerCoordHandler19029(n1, req)
				time.Sleep(90 * time.Millisecond)
				n1.HandlePeerHeartbeatForTesting(n0.BuildHeartbeatForTesting())
				return msg, err
			}
			if strings.HasPrefix(req.Target, "dual-active-release:") {
				released.Store(true)
			}
			return peerCoordHandler19029(n1, req)
		}
		err := c.handleRequestChassisClusterFailover([]string{"redundancy-group", "1"})
		if status.Code(err) != codes.DeadlineExceeded || !strings.Contains(err.Error(), "no local resign") {
			t.Fatalf("CLI err = %v, want DeadlineExceeded naming no local resign", err)
		}
		if !n0.IsLocalPrimary(1) || n0.GroupState(1).FailoverCount != 0 {
			t.Fatalf("CLI demoted node0 after stalled confirm: n0=%v failovers=%d", n0.IsLocalPrimary(1), n0.GroupState(1).FailoverCount)
		}
		if !released.Load() {
			t.Fatal("CLI stalled confirm abort did not send dual-active-release")
		}
	})
}

// #19029 CLI twin (P2): if node0 leaves primary while Phase 1 pins the peer,
// the CLI never prints "(dual-active hold pinned: N)", releases the pin, and
// returns untargetedNoLongerPrimaryReply (OK when peer owns, Unknown when ownerless).
func TestCLIUntargetedFailoverLeftPrimaryDuringPhase1PinNoTokenLeak19029(t *testing.T) {
	for _, peerOwns := range []bool{true, false} {
		name := "peer owns"
		if !peerOwns {
			name = "ownerless returns Unknown"
		}
		t.Run(name, func(t *testing.T) {
			c, n0, n1 := newCLIDualActivePair19029(t, false)
			var pinTok uint64
			var releasedTok atomic.Uint64
			c.peerSystemActionFn = func(ctx context.Context, req *pb.SystemActionRequest) (string, error) {
				msg, err := peerCoordHandler19029(n1, req)
				if err == nil && req.Target == clusterfailover.DualActivePinTarget {
					pinTok, _ = clusterfailover.ParseDualActivePinnedReply(msg, 1, 1)
					n0.SetGroupStateForTesting(1, cluster.StateSecondary)
					if peerOwns {
						n0.SetPeerGroupStateForTesting(1, cluster.StatePrimary)
					} else {
						n0.SetPeerGroupStateForTesting(1, cluster.StateSecondary)
					}
				}
				if kind, tok, perr := clusterfailover.ParseDualActiveTarget(req.Target); perr == nil && kind == clusterfailover.DualActiveCoordRelease {
					releasedTok.Store(tok)
				}
				return msg, err
			}
			var callErr error
			out := captureStdout(t, func() {
				callErr = c.handleRequestChassisClusterFailover([]string{"redundancy-group", "1"})
			})
			if strings.Contains(out, "dual-active hold pinned") {
				t.Fatalf("CLI leaked internal pin token: %q", out)
			}
			if peerOwns {
				if callErr != nil {
					t.Fatalf("peerOwns=true err = %v, want nil", callErr)
				}
				if want := clusterfailover.UntargetedNoLongerPrimaryMessage(1, "secondary", 1); strings.TrimSpace(out) != want {
					t.Fatalf("stdout = %q, want %q", out, want)
				}
			} else if status.Code(callErr) != codes.Unknown {
				t.Fatalf("peerOwns=false err = %v, want codes.Unknown", callErr)
			}
			if releasedTok.Load() != pinTok || pinTok == 0 {
				t.Fatalf("CLI released token = %d, want %d", releasedTok.Load(), pinTok)
			}
		})
	}
}

// #19029 CLI twin (P1 Seat 3 mutation-resistance): verify
// dual-active-release:<token> IS actually sent on confirm failure, pre-hook
// failure, epoch change, and post-confirm ResetFailover supersede.
func TestCLIUntargetedFailoverReleaseSentOnAllAbortPaths19029(t *testing.T) {
	t.Run("confirm failure sends release", func(t *testing.T) {
		c, _, n1 := newCLIDualActivePair19029(t, false)
		var pinTok uint64
		var releasedTok atomic.Uint64
		c.peerSystemActionFn = func(ctx context.Context, req *pb.SystemActionRequest) (string, error) {
			if strings.HasPrefix(req.Target, "dual-active-confirm:") {
				return "", status.Error(codes.Unavailable, "transient confirm error")
			}
			if kind, tok, err := clusterfailover.ParseDualActiveTarget(req.Target); err == nil && kind == clusterfailover.DualActiveCoordRelease {
				releasedTok.Store(tok)
			}
			msg, err := peerCoordHandler19029(n1, req)
			if err == nil && req.Target == clusterfailover.DualActivePinTarget {
				pinTok, _ = clusterfailover.ParseDualActivePinnedReply(msg, 1, 1)
			}
			return msg, err
		}
		if err := c.handleRequestChassisClusterFailover([]string{"redundancy-group", "1"}); err == nil {
			t.Fatal("expected confirm failure")
		}
		if releasedTok.Load() != pinTok || pinTok == 0 {
			t.Fatalf("CLI releasedTok = %d, want %d", releasedTok.Load(), pinTok)
		}
	})

	t.Run("pre-hook failure sends release", func(t *testing.T) {
		c, n0, n1 := newCLIDualActivePair19029(t, false)
		n0.SetPreManualFailoverHook(func(int) error { return errors.New("sync barrier failed") })
		var pinTok uint64
		var releasedTok atomic.Uint64
		c.peerSystemActionFn = func(ctx context.Context, req *pb.SystemActionRequest) (string, error) {
			if kind, tok, err := clusterfailover.ParseDualActiveTarget(req.Target); err == nil && kind == clusterfailover.DualActiveCoordRelease {
				releasedTok.Store(tok)
			}
			msg, err := peerCoordHandler19029(n1, req)
			if err == nil && req.Target == clusterfailover.DualActivePinTarget {
				pinTok, _ = clusterfailover.ParseDualActivePinnedReply(msg, 1, 1)
			}
			return msg, err
		}
		if err := c.handleRequestChassisClusterFailover([]string{"redundancy-group", "1"}); err == nil {
			t.Fatal("expected pre-hook failure")
		}
		if !n0.IsLocalPrimary(1) {
			t.Fatal("CLI demoted node0 despite pre-hook failure")
		}
		if releasedTok.Load() != pinTok || pinTok == 0 {
			t.Fatalf("CLI releasedTok = %d, want %d", releasedTok.Load(), pinTok)
		}
	})

	t.Run("epoch change after Phase 1 sends release", func(t *testing.T) {
		c, n0, n1 := newCLIDualActivePair19029(t, false)
		var pinTok uint64
		var releasedTok atomic.Uint64
		c.peerSystemActionFn = func(ctx context.Context, req *pb.SystemActionRequest) (string, error) {
			if kind, tok, err := clusterfailover.ParseDualActiveTarget(req.Target); err == nil && kind == clusterfailover.DualActiveCoordRelease {
				releasedTok.Store(tok)
			}
			msg, err := peerCoordHandler19029(n1, req)
			if err == nil && req.Target == clusterfailover.DualActivePinTarget {
				pinTok, _ = clusterfailover.ParseDualActivePinnedReply(msg, 1, 1)
				n0.SetGroupStateForTesting(1, cluster.StateSecondary)
				n0.SetGroupStateForTesting(1, cluster.StatePrimary)
			}
			return msg, err
		}
		err := c.handleRequestChassisClusterFailover([]string{"redundancy-group", "1"})
		if status.Code(err) != codes.Aborted {
			t.Fatalf("CLI err = %v, want Aborted", err)
		}
		if releasedTok.Load() != pinTok || pinTok == 0 {
			t.Fatalf("CLI releasedTok = %d, want %d", releasedTok.Load(), pinTok)
		}
	})

	t.Run("post-confirm ResetFailover supersede sends release", func(t *testing.T) {
		c, n0, n1 := newCLIDualActivePair19029(t, false)
		var pinTok uint64
		var releasedTok atomic.Uint64
		c.peerSystemActionFn = func(ctx context.Context, req *pb.SystemActionRequest) (string, error) {
			if kind, tok, err := clusterfailover.ParseDualActiveTarget(req.Target); err == nil && kind == clusterfailover.DualActiveCoordRelease {
				releasedTok.Store(tok)
			}
			msg, err := peerCoordHandler19029(n1, req)
			if err == nil && req.Target == clusterfailover.DualActivePinTarget {
				pinTok, _ = clusterfailover.ParseDualActivePinnedReply(msg, 1, 1)
			}
			if err == nil && strings.HasPrefix(req.Target, "dual-active-confirm:") {
				if rerr := n0.ResetFailover(1); rerr != nil {
					t.Fatalf("ResetFailover: %v", rerr)
				}
			}
			return msg, err
		}
		var callErr error
		out := captureStdout(t, func() {
			callErr = c.handleRequestChassisClusterFailover([]string{"redundancy-group", "1"})
		})
		if callErr != nil || !strings.Contains(out, "superseded by a concurrent reset") {
			t.Fatalf("CLI out=%q err=%v, want superseded reply", out, callErr)
		}
		if !n0.IsLocalPrimary(1) {
			t.Fatal("CLI demoted node0 despite post-confirm ResetFailover")
		}
		if releasedTok.Load() != pinTok || pinTok == 0 {
			t.Fatalf("CLI releasedTok = %d, want %d", releasedTok.Load(), pinTok)
		}
	})
}
