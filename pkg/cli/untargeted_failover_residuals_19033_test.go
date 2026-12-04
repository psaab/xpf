package cli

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

// #19033 item 1 (CLI surface): a proxy deadline reconciled from a stale cached
// "peer is primary" view while THIS node is still primary must return
// codes.Unknown with verify-before-retry text and no stdout — never OK /
// "transfer committed" — in BOTH targeted (RG and data) and untargeted forms.
func TestCLIFailoverReconciledWhileStillPrimaryReturnsUnknown19033(t *testing.T) {
	deadlineErr := status.Error(codes.DeadlineExceeded, "context deadline exceeded")

	t.Run("targeted RG", func(t *testing.T) {
		c := failoverCLI15081(t)
		// Local RG1 stays primary while cached peer view also reports primary.
		c.cluster.SetPeerGroupStateForTesting(1, cluster.StatePrimary)
		c.peerSystemActionFn = func(context.Context, *pb.SystemActionRequest) (string, error) {
			return "", deadlineErr
		}
		var callErr error
		out := captureStdout(t, func() {
			callErr = c.handleRequestChassisClusterFailover([]string{"redundancy-group", "1", "node", "1"})
		})
		if status.Code(callErr) != codes.Unknown || out != "" {
			t.Fatalf("err = %v (code %s), out = %q; want codes.Unknown with no stdout", callErr, status.Code(callErr), out)
		}
		if !strings.Contains(callErr.Error(), "this node is still primary") ||
			!strings.Contains(callErr.Error(), "verify ownership before retrying") ||
			strings.Contains(callErr.Error(), "transfer committed") {
			t.Fatalf("error = %q, want still-primary unknown verify text", callErr.Error())
		}
	})

	t.Run("targeted data", func(t *testing.T) {
		c := failoverCLI15081(t)
		c.cluster.SetGroupStateForTesting(1, cluster.StateSecondary)
		// RG2 stays primary locally while cached peer view reports [1 2].
		c.cluster.SetPeerGroupStateForTesting(1, cluster.StatePrimary)
		c.cluster.SetPeerGroupStateForTesting(2, cluster.StatePrimary)
		c.peerSystemActionFn = func(context.Context, *pb.SystemActionRequest) (string, error) {
			return "", deadlineErr
		}
		var callErr error
		out := captureStdout(t, func() {
			callErr = c.handleRequestChassisClusterFailover([]string{"data", "node", "1"})
		})
		if status.Code(callErr) != codes.Unknown || out != "" {
			t.Fatalf("err = %v (code %s), out = %q; want codes.Unknown with no stdout", callErr, status.Code(callErr), out)
		}
		if !strings.Contains(callErr.Error(), "this node is still primary for data redundancy groups [2]") ||
			!strings.Contains(callErr.Error(), "verify ownership before retrying") ||
			strings.Contains(callErr.Error(), "transfer committed") {
			t.Fatalf("error = %q, want still-primary data unknown verify text", callErr.Error())
		}
	})

	t.Run("untargeted RG committed after local demotion stays OK", func(t *testing.T) {
		var mgr *cluster.Manager
		c, m := untargetedCLI18559(t, true, func(context.Context, *pb.SystemActionRequest) (string, error) {
			mgr.SetGroupStateForTesting(1, cluster.StateSecondary)
			mgr.SetPeerGroupStateForTesting(1, cluster.StatePrimary)
			return "", deadlineErr
		})
		mgr = m
		var callErr error
		out := captureStdout(t, func() {
			callErr = c.handleRequestChassisClusterFailover([]string{"redundancy-group", "1"})
		})
		if callErr != nil {
			t.Fatalf("genuine committed-after-timeout must stay OK: err=%v", callErr)
		}
		if !strings.Contains(out, "transfer committed on node 1") {
			t.Fatalf("stdout = %q, want committed-after-timeout text", out)
		}
	})
}

// #19033 item 2 (CLI surface): RefusalInProgress names the node holding the
// reservation — node 1 when the peer holds it, node 0 (this node) when the
// peer relayed back a SessionSync refusal from this node.
func TestCLIUntargetedFailoverInProgressNamesHolderNode19033(t *testing.T) {
	t.Run("peer holds reservation", func(t *testing.T) {
		c, mgr := untargetedCLI18559(t, true, func(context.Context, *pb.SystemActionRequest) (string, error) {
			return "", status.Error(codes.FailedPrecondition,
				"failover already in progress for redundancy group 1, please wait")
		})
		err := c.handleRequestChassisClusterFailover([]string{"redundancy-group", "1"})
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
		c, mgr := untargetedCLI18559(t, true, func(context.Context, *pb.SystemActionRequest) (string, error) {
			return "", status.Error(codes.FailedPrecondition,
				"peer failed failover request for redundancy group 1: failover already in progress for redundancy group 1, please wait")
		})
		err := c.handleRequestChassisClusterFailover([]string{"redundancy-group", "1"})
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

// #19033 item 3 (CLI surface): on the fallback path where this node is no
// longer primary and no node reports primary yet (ownerless / mid-election),
// return codes.Unknown with no stdout instead of OK.
func TestCLIUntargetedFailoverFallbackOwnerlessReturnsUnknown19033(t *testing.T) {
	c, mgr := untargetedCLI18559(t, true, nil)
	c.fabricPeerAddrFn = func() []string {
		mgr.SetGroupStateForTesting(1, cluster.StateSecondary)
		mgr.SetPeerGroupStateForTesting(1, cluster.StateSecondary)
		return nil
	}
	var callErr error
	out := captureStdout(t, func() {
		callErr = c.handleRequestChassisClusterFailover([]string{"redundancy-group", "1"})
	})
	if status.Code(callErr) != codes.Unknown || out != "" {
		t.Fatalf("err = %v (code %s), out = %q; want codes.Unknown with no stdout", callErr, status.Code(callErr), out)
	}
	want := clusterfailover.UntargetedNoLongerPrimaryMessage(1, "secondary", -1)
	if got := status.Convert(callErr).Message(); got != want {
		t.Fatalf("message = %q, want %q", got, want)
	}
	if g := mgr.GroupState(1); g.ManualFailover || g.FailoverCount != 0 {
		t.Fatal("a node that was no longer primary still ran the resign")
	}
}
