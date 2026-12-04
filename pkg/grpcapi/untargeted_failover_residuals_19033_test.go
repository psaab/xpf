package grpcapi

import (
	"context"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/cluster"
	"github.com/psaab/xpf/pkg/clusterfailover"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// #19033 item 1: a proxy deadline reconciled from a stale cached "peer is
// primary" view while THIS node is still primary must return codes.Unknown
// with verify-before-retry text — never OK / "transfer committed" — in BOTH
// targeted (RG and data) and untargeted forms, and must not resign.
func TestFailoverReconciledWhileStillPrimaryReturnsUnknown19033(t *testing.T) {
	deadlineErr := status.Error(codes.DeadlineExceeded, "context deadline exceeded")

	t.Run("targeted RG", func(t *testing.T) {
		s := failoverProxyServer15081(t)
		// Local RG1 stays primary (default from UpdateConfig) while cached
		// peer view also reports primary.
		s.cluster.SetPeerGroupStateForTesting(1, cluster.StatePrimary)
		s.peerSystemActionFn = func(context.Context, *pb.SystemActionRequest) (*pb.SystemActionResponse, error) {
			return nil, deadlineErr
		}
		resp, err := s.SystemAction(context.Background(), &pb.SystemActionRequest{Action: "cluster-failover:1:node1"})
		if status.Code(err) != codes.Unknown {
			t.Fatalf("err = %v (code %s), resp = %v; want codes.Unknown", err, status.Code(err), resp)
		}
		if !strings.Contains(err.Error(), "this node is still primary") ||
			!strings.Contains(err.Error(), "verify ownership before retrying") ||
			strings.Contains(err.Error(), "transfer committed") {
			t.Fatalf("error = %q, want still-primary unknown verify text", err.Error())
		}
	})

	t.Run("targeted data", func(t *testing.T) {
		s := failoverProxyServer15081(t)
		s.cluster.SetGroupStateForTesting(1, cluster.StateSecondary)
		// RG2 is still primary locally while cached peer view reports [1 2].
		s.cluster.SetPeerGroupStateForTesting(1, cluster.StatePrimary)
		s.cluster.SetPeerGroupStateForTesting(2, cluster.StatePrimary)
		s.peerSystemActionFn = func(context.Context, *pb.SystemActionRequest) (*pb.SystemActionResponse, error) {
			return nil, deadlineErr
		}
		resp, err := s.SystemAction(context.Background(), &pb.SystemActionRequest{Action: "cluster-failover-data:node1"})
		if status.Code(err) != codes.Unknown {
			t.Fatalf("err = %v (code %s), resp = %v; want codes.Unknown", err, status.Code(err), resp)
		}
		if !strings.Contains(err.Error(), "this node is still primary for data redundancy groups [2]") ||
			!strings.Contains(err.Error(), "verify ownership before retrying") ||
			strings.Contains(err.Error(), "transfer committed") {
			t.Fatalf("error = %q, want still-primary data unknown verify text", err.Error())
		}
	})

	t.Run("untargeted RG", func(t *testing.T) {
		s, mgr := untargetedServer18559(t, true, true, func(context.Context, *pb.SystemActionRequest) (*pb.SystemActionResponse, error) {
			return nil, deadlineErr
		})
		mgr.SetPeerGroupStateForTesting(1, cluster.StatePrimary)
		resp, err := s.SystemAction(context.Background(), &pb.SystemActionRequest{Action: "cluster-failover:1"})
		if status.Code(err) != codes.Unknown {
			t.Fatalf("err = %v (code %s), resp = %v; want codes.Unknown", err, status.Code(err), resp)
		}
		if !strings.Contains(err.Error(), "this node is still primary") ||
			!strings.Contains(err.Error(), "verify ownership before retrying") ||
			strings.Contains(err.Error(), "transfer committed") {
			t.Fatalf("error = %q, want still-primary unknown verify text", err.Error())
		}
		if !mgr.IsLocalPrimary(1) || failoverCount18559(mgr, 1) != 0 {
			t.Fatalf("must not resign on reconciled deadline: primary=%v failovers=%d", mgr.IsLocalPrimary(1), failoverCount18559(mgr, 1))
		}
	})

	t.Run("untargeted RG committed after local demotion stays OK", func(t *testing.T) {
		var mgr *cluster.Manager
		s, m := untargetedServer18559(t, true, true, func(context.Context, *pb.SystemActionRequest) (*pb.SystemActionResponse, error) {
			// Simulate transfer committing right before proxy timed out:
			// local demoted and peer promoted.
			mgr.SetGroupStateForTesting(1, cluster.StateSecondary)
			mgr.SetPeerGroupStateForTesting(1, cluster.StatePrimary)
			return nil, deadlineErr
		})
		mgr = m
		resp, err := s.SystemAction(context.Background(), &pb.SystemActionRequest{Action: "cluster-failover:1"})
		if err != nil {
			t.Fatalf("genuine committed-after-timeout must stay OK: err=%v", err)
		}
		if !strings.Contains(resp.GetMessage(), "transfer committed on node 1") {
			t.Fatalf("message = %q, want committed-after-timeout text", resp.GetMessage())
		}
	})
}

// #19033 item 2: RefusalInProgress names the node that actually holds the
// failover reservation — node 1 when the peer holds it, and node 0 (this node)
// when the peer relayed back a SessionSync refusal from this node.
func TestUntargetedFailoverInProgressNamesHolderNode19033(t *testing.T) {
	t.Run("peer holds reservation", func(t *testing.T) {
		s, mgr := untargetedServer18559(t, true, true, func(context.Context, *pb.SystemActionRequest) (*pb.SystemActionResponse, error) {
			return nil, status.Error(codes.FailedPrecondition,
				"failover already in progress for redundancy group 1, please wait")
		})
		_, err := s.SystemAction(context.Background(), &pb.SystemActionRequest{Action: "cluster-failover:1"})
		if status.Code(err) != codes.FailedPrecondition {
			t.Fatalf("err = %v, want FailedPrecondition", err)
		}
		if !strings.Contains(err.Error(), "already running on node 1.") || strings.Contains(err.Error(), "this node") {
			t.Fatalf("err = %q, want holder named as node 1", err.Error())
		}
		if !mgr.IsLocalPrimary(1) {
			t.Fatal("owner must not resign on in-progress refusal")
		}
	})

	t.Run("local reservation relayed back by peer", func(t *testing.T) {
		s, mgr := untargetedServer18559(t, true, true, func(context.Context, *pb.SystemActionRequest) (*pb.SystemActionResponse, error) {
			return nil, status.Error(codes.FailedPrecondition,
				"peer failed failover request for redundancy group 1: failover already in progress for redundancy group 1, please wait")
		})
		_, err := s.SystemAction(context.Background(), &pb.SystemActionRequest{Action: "cluster-failover:1"})
		if status.Code(err) != codes.FailedPrecondition {
			t.Fatalf("err = %v, want FailedPrecondition", err)
		}
		if !strings.Contains(err.Error(), "already running on node 0 (this node).") ||
			strings.Contains(err.Error(), "already running on node 1") {
			t.Fatalf("err = %q, want holder named as node 0 (this node)", err.Error())
		}
		if !mgr.IsLocalPrimary(1) {
			t.Fatal("owner must not resign on relayed in-progress refusal")
		}
	})
}

// #19033 item 3: on the fallback path where this node is no longer primary and
// no node reports primary yet (ownerless / mid-election), return codes.Unknown
// instead of OK so status-checking clients do not treat an ownerless group as
// moved. When the peer reports primary, OK is preserved.
func TestUntargetedFailoverFallbackOwnerlessReturnsUnknown19033(t *testing.T) {
	s, mgr := untargetedServer18559(t, true, true, nil)
	s.fabricPeerAddrFn = func() []string {
		// Group left this node, but peer is still secondary (ownerless).
		mgr.SetGroupStateForTesting(1, cluster.StateSecondary)
		mgr.SetPeerGroupStateForTesting(1, cluster.StateSecondary)
		return nil
	}
	resp, err := s.SystemAction(context.Background(), &pb.SystemActionRequest{Action: "cluster-failover:1"})
	if status.Code(err) != codes.Unknown {
		t.Fatalf("err = %v (code %s), resp = %v; want codes.Unknown when no node owns the group", err, status.Code(err), resp)
	}
	want := clusterfailover.UntargetedNoLongerPrimaryMessage(1, "secondary", -1)
	if got := status.Convert(err).Message(); got != want {
		t.Fatalf("message = %q, want %q", got, want)
	}
	if g := mgr.GroupState(1); g.ManualFailover || failoverCount18559(mgr, 1) != 0 {
		t.Fatal("a node that was no longer primary still ran the resign")
	}
}
