package upgrade

import (
	"context"
	"testing"
	"time"

	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
	"google.golang.org/grpc"
)

type captureForceSecondaryClient19451 struct {
	gotAction string
	gotTarget string
	gotRem    time.Duration
}

func (c *captureForceSecondaryClient19451) GetClusterHAState(context.Context, *pb.GetClusterHAStateRequest, ...grpc.CallOption) (*pb.GetClusterHAStateResponse, error) {
	return &pb.GetClusterHAStateResponse{}, nil
}

func (c *captureForceSecondaryClient19451) ShowText(context.Context, *pb.ShowTextRequest, ...grpc.CallOption) (*pb.ShowTextResponse, error) {
	return &pb.ShowTextResponse{}, nil
}

func (c *captureForceSecondaryClient19451) SystemAction(ctx context.Context, req *pb.SystemActionRequest, _ ...grpc.CallOption) (*pb.SystemActionResponse, error) {
	c.gotAction = req.GetAction()
	c.gotTarget = req.GetTarget()
	if dl, ok := ctx.Deadline(); ok {
		c.gotRem = time.Until(dl)
	}
	return &pb.SystemActionResponse{Message: "ok"}, nil
}

func TestGRPCClusterForceSecondaryForwardsDrainDeadline19451(t *testing.T) {
	capCli := &captureForceSecondaryClient19451{}
	g := &grpcCluster{
		addr:        "in-process",
		dialTimeout: 5 * time.Second,
		dialFn: func() (clusterActionClient, func(), error) {
			return capCli, func() {}, nil
		},
	}

	// Without SetDrainDeadline: Target stays empty (10s server default).
	if err := g.ForceSecondary(); err != nil {
		t.Fatalf("ForceSecondary (default): %v", err)
	}
	if capCli.gotAction != "in-service-upgrade" || capCli.gotTarget != "" {
		t.Fatalf("default ForceSecondary sent action=%q target=%q, want in-service-upgrade / empty",
			capCli.gotAction, capCli.gotTarget)
	}

	// With SetDrainDeadline(45s): Target carries handoff-timeout=45s and RPC
	// deadline expands by the extra 35s over the 10s default.
	setClusterDrainDeadline(g, 45*time.Second)
	if err := g.ForceSecondary(); err != nil {
		t.Fatalf("ForceSecondary (45s deadline): %v", err)
	}
	if capCli.gotAction != "in-service-upgrade" || capCli.gotTarget != "handoff-timeout=45s" {
		t.Fatalf("ForceSecondary(45s) sent action=%q target=%q, want in-service-upgrade / handoff-timeout=45s",
			capCli.gotAction, capCli.gotTarget)
	}
	wantMin := rollingForceSecondaryActionTimeoutForRGsWithHandoff(16, 45*time.Second) - 2*time.Second
	if capCli.gotRem < wantMin {
		t.Fatalf("ForceSecondary(45s) RPC remaining=%v, want >= %v", capCli.gotRem, wantMin)
	}

	// Deadlines exceeding maxRollingUpgradeHandoffTimeout (10m) clamp cleanly
	// so the server never rejects with InvalidArgument.
	setClusterDrainDeadline(g, 30*time.Minute)
	if err := g.ForceSecondary(); err != nil {
		t.Fatalf("ForceSecondary (30m clamped): %v", err)
	}
	if capCli.gotTarget != "handoff-timeout=10m0s" {
		t.Fatalf("ForceSecondary(30m) target=%q, want handoff-timeout=10m0s", capCli.gotTarget)
	}
}
