package grpcapi

import (
	"context"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/dataplane"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
	"github.com/psaab/xpf/pkg/nat"
)

// #19446: GetNATDeterministic must fail closed with ErrCodeNotDeterministic
// when an IPv4-host deterministic pool is referenced by a nat64 rule-set
// instead of fabricating IPv4 subscriber attributions for round-robin NAT64
// flows.
func TestGetNATDeterministicRefusesNAT64OnlyIPv4Pool19446(t *testing.T) {
	view := deterministicV4AppliedView(11)
	view.Config.Security.NAT.NAT64 = []*config.NAT64RuleSet{{
		Name:       "rs64",
		Prefix:     "64:ff9b::/96",
		SourcePool: "cgn-pool",
	}}
	s := &Server{dp: &appliedViewGRPCDP{Manager: dataplane.New(), view: view}}

	fwd, err := s.GetNATDeterministic(context.Background(), &pb.GetNATDeterministicRequest{
		Direction:    pb.NATDeterministicDirection_NAT_DETERMINISTIC_DIRECTION_FORWARD,
		Pool:         "cgn-pool",
		InternalHost: "100.64.0.5",
	})
	if err != nil {
		t.Fatalf("forward RPC error: %v", err)
	}
	if fwd.Found || fwd.ErrorCode != nat.ErrCodeNotDeterministic {
		t.Fatalf("#19446 gRPC forward: got found=%v code=%q detail=%q, want not-deterministic",
			fwd.Found, fwd.ErrorCode, fwd.ErrorDetail)
	}

	rev, err := s.GetNATDeterministic(context.Background(), &pb.GetNATDeterministicRequest{
		Direction: pb.NATDeterministicDirection_NAT_DETERMINISTIC_DIRECTION_REVERSE,
		Pool:      "cgn-pool",
		NatIp:     "203.0.113.1",
		NatPort:   3900,
	})
	if err != nil {
		t.Fatalf("reverse RPC error: %v", err)
	}
	if rev.Found || rev.ErrorCode != nat.ErrCodeNotDeterministic {
		t.Fatalf("#19446 gRPC reverse: got found=%v code=%q detail=%q, want not-deterministic",
			rev.Found, rev.ErrorCode, rev.ErrorDetail)
	}
}
