package cli

import (
	"context"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/cluster"
	"github.com/psaab/xpf/pkg/config"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// #15081 (A43-02), CLI surface: pkg/cli/peer.go applied the same flat 5s
// deadline to forwarded node-targeted failovers as the gRPC proxy, so
// `request chassis cluster failover ... node <peer>` printed a bare
// DeadlineExceeded while the peer completed the move. The CLI now
// sizes the forwarded failover from the cluster budget and reconciles
// a deadline outcome against RG ownership. Since #16154 that sizing
// and reconciliation live in the shared pkg/peerclient table (byte-
// golden there); these tests keep exercising the CLI frontend
// end-to-end through handleRequestChassisClusterFailover.
//
// RED-on-revert: restoring the 5s deadline fails the deadline-capture
// test; removing the reconciliation fails the committed/unknown tests
// (handleRequestChassisClusterFailover returns the bare error).

func failoverCLI15081(t *testing.T) *CLI {
	t.Helper()
	mgr := cluster.NewManager(0, 1)
	mgr.UpdateConfig(&config.ClusterConfig{
		RedundancyGroups: []*config.RedundancyGroup{
			{ID: 1, NodePriorities: map[int]int{0: 100, 1: 90}},
			{ID: 2, NodePriorities: map[int]int{0: 100, 1: 90}},
		},
	})
	return &CLI{cluster: mgr}
}

// #16154 fold: the CLI timeout sizing is NOT pinned here by calling
// the shared peerclient.TimeoutFor helper directly — that would pass
// even if the CLI's own context site stopped consulting it. The
// decisive cells are the dial-path goldens in
// peerclient_frontend_golden_16154_test.go, which observe the
// deadline the real loopback peer server receives through
// dialPeer + context.WithTimeout(ctx, peerclient.TimeoutFor(action)).
// This cell is retained only as the fast seam-level control that the
// reconciled wording still flows through handleRequestChassis-
// ClusterFailover; byte-exact wording is pinned there and in
// pkg/peerclient.

func TestCLIFailoverTimeoutAfterPeerCommitReportsSuccess15081(t *testing.T) {
	c := failoverCLI15081(t)
	c.cluster.SetGroupStateForTesting(1, cluster.StateSecondary)
	c.cluster.SetPeerGroupStateForTesting(1, cluster.StatePrimary)
	c.peerSystemActionFn = func(ctx context.Context, req *pb.SystemActionRequest) (string, error) {
		return "", status.Error(codes.DeadlineExceeded, "context deadline exceeded")
	}
	var callErr error
	out := captureStdout(t, func() {
		callErr = c.handleRequestChassisClusterFailover([]string{"redundancy-group", "1", "node", "1"})
	})
	if callErr != nil {
		t.Fatalf("handleRequestChassisClusterFailover() error = %v, want reconciled success (bare DeadlineExceeded pre-fix)", callErr)
	}
	if !strings.Contains(out, "transfer committed") || !strings.Contains(out, "proxy response timed out") {
		t.Fatalf("stdout = %q, want committed-after-timeout success", out)
	}
}

func TestCLIFailoverTimeoutNotCommittedReportsUnknown15081(t *testing.T) {
	c := failoverCLI15081(t)
	c.cluster.SetPeerGroupStateForTesting(1, cluster.StateSecondary)
	c.peerSystemActionFn = func(ctx context.Context, req *pb.SystemActionRequest) (string, error) {
		return "", context.DeadlineExceeded
	}
	var callErr error
	out := captureStdout(t, func() {
		callErr = c.handleRequestChassisClusterFailover([]string{"redundancy-group", "1", "node", "1"})
	})
	// #16432: unknown must be a distinct non-OK outcome, not a printed
	// success message. The CLI loop prints it as "error: ..." on stderr.
	if status.Code(callErr) != codes.Unknown {
		t.Fatalf("handleRequestChassisClusterFailover() error = %v (code %s), want codes.Unknown outcome-unknown (stdout=%q)", callErr, status.Code(callErr), out)
	}
	if !strings.Contains(callErr.Error(), "outcome unknown") || !strings.Contains(callErr.Error(), "verify") {
		t.Fatalf("error = %q, want outcome-unknown with verify guidance (stdout=%q)", callErr.Error(), out)
	}
	if out != "" {
		t.Fatalf("stdout = %q, want no success stdout for unknown outcome", out)
	}
}

func TestCLIDataFailoverTimeoutPartialReportsUnknown15081(t *testing.T) {
	c := failoverCLI15081(t)
	c.cluster.SetPeerGroupStateForTesting(1, cluster.StatePrimary)
	c.cluster.SetPeerGroupStateForTesting(2, cluster.StateSecondary)
	c.peerSystemActionFn = func(ctx context.Context, req *pb.SystemActionRequest) (string, error) {
		return "", status.Error(codes.DeadlineExceeded, "context deadline exceeded")
	}
	var callErr error
	out := captureStdout(t, func() {
		callErr = c.handleRequestChassisClusterFailover([]string{"data", "node", "1"})
	})
	if status.Code(callErr) != codes.Unknown {
		t.Fatalf("handleRequestChassisClusterFailover() error = %v (code %s), want codes.Unknown outcome-unknown (stdout=%q)", callErr, status.Code(callErr), out)
	}
	if !strings.Contains(callErr.Error(), "outcome unknown") || !strings.Contains(callErr.Error(), "[1]") {
		t.Fatalf("error = %q, want outcome-unknown naming peer-primary [1] (stdout=%q)", callErr.Error(), out)
	}
	if out != "" {
		t.Fatalf("stdout = %q, want no success stdout for unknown outcome", out)
	}
}

// Control: non-deadline proxy errors relay verbatim; successes pass through.
func TestCLIFailoverProxyControls15081(t *testing.T) {
	c := failoverCLI15081(t)
	c.cluster.SetPeerGroupStateForTesting(1, cluster.StatePrimary)
	c.peerSystemActionFn = func(ctx context.Context, req *pb.SystemActionRequest) (string, error) {
		return "", status.Error(codes.FailedPrecondition, "not ready for takeover")
	}
	err := c.handleRequestChassisClusterFailover([]string{"redundancy-group", "1", "node", "1"})
	if err == nil || !strings.Contains(err.Error(), "not ready for takeover") {
		t.Fatalf("error = %v, want verbatim relay", err)
	}

	c2 := failoverCLI15081(t)
	c2.peerSystemActionFn = func(ctx context.Context, req *pb.SystemActionRequest) (string, error) {
		return "proxied manual failover", nil
	}
	var callErr error
	out := captureStdout(t, func() {
		callErr = c2.handleRequestChassisClusterFailover([]string{"redundancy-group", "1", "node", "1"})
	})
	if callErr != nil || strings.TrimSpace(out) != "proxied manual failover" {
		t.Fatalf("err = %v stdout = %q, want untouched peer response", callErr, out)
	}
}
