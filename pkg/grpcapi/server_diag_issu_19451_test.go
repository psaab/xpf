package grpcapi

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/cluster"
	"github.com/psaab/xpf/pkg/config"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func newGRPCISSUTestManager19451(t *testing.T) *cluster.Manager {
	t.Helper()
	m := cluster.NewManager(0, 1)
	m.UpdateConfig(&config.ClusterConfig{
		ClusterID: 1,
		NodeID:    0,
		RedundancyGroups: []*config.RedundancyGroup{
			{ID: 0, NodePriorities: map[int]int{0: 200, 1: 100}},
			{ID: 1, NodePriorities: map[int]int{0: 200, 1: 100}},
		},
	})
	for drained := true; drained; {
		select {
		case <-m.Events():
		default:
			drained = false
		}
	}
	return m
}

func TestSystemActionISSURefusesUnreadyPeer19451(t *testing.T) {
	m := newGRPCISSUTestManager19451(t)
	// Peer reports RG0 healthy, RG1 missing.
	m.SetPeerGroupStateForTesting(0, cluster.StateSecondary)
	s := NewServer("", Config{Cluster: m})

	_, err := s.SystemAction(context.Background(), &pb.SystemActionRequest{Action: "in-service-upgrade"})
	if status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("SystemAction(in-service-upgrade) code = %v (err=%v), want FailedPrecondition", status.Code(err), err)
	}
	if !strings.Contains(err.Error(), "not ready to take over") {
		t.Fatalf("err = %v, want peer takeover readiness refusal", err)
	}
	for _, rg := range m.GroupStates() {
		if rg.State != cluster.StatePrimary || rg.Weight == 0 || rg.ManualFailover {
			t.Errorf("RG %d mutated despite refusal: %+v", rg.GroupID, rg)
		}
	}
}

func TestSystemActionISSUUnconfirmedTimeoutRollsBackPin19451(t *testing.T) {
	m := newGRPCISSUTestManager19451(t)
	m.SetPeerGroupStateForTesting(0, cluster.StateSecondary)
	m.SetPeerGroupStateForTesting(1, cluster.StateSecondary)
	s := NewServer("", Config{Cluster: m})

	// Short RPC deadline simulates unconfirmed WaitForUpgradeHandoff timeout.
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()

	resp, err := s.SystemAction(ctx, &pb.SystemActionRequest{Action: "in-service-upgrade"})
	if err == nil {
		t.Fatalf("expected error on unconfirmed handoff timeout, got response %q", resp.GetMessage())
	}
	if status.Code(err) != codes.DeadlineExceeded {
		t.Fatalf("code = %v (err=%v), want DeadlineExceeded", status.Code(err), err)
	}
	msg := err.Error()
	for _, want := range []string{
		"NOT confirmed",
		"rolled back",
		"Do NOT stop xpfd yet",
		"request chassis cluster failover reset redundancy-group <id>",
	} {
		if !strings.Contains(msg, want) {
			t.Errorf("error message missing %q:\n%s", want, msg)
		}
	}
	if strings.Contains(msg, "systemctl stop") {
		t.Errorf("unconfirmed error message must not contain systemctl stop:\n%s", msg)
	}

	// Drain pin must be rolled back and local node must reclaim primary.
	for _, rg := range m.GroupStates() {
		if rg.ManualFailover || rg.Weight == 0 || rg.State != cluster.StatePrimary {
			t.Errorf("RG %d left pinned/demoted after unconfirmed timeout rollback: %+v", rg.GroupID, rg)
		}
	}
}

func TestSystemActionISSUCanceledRollsBackPin19451(t *testing.T) {
	m := newGRPCISSUTestManager19451(t)
	m.SetPeerGroupStateForTesting(0, cluster.StateSecondary)
	m.SetPeerGroupStateForTesting(1, cluster.StateSecondary)
	s := NewServer("", Config{Cluster: m})

	ctx, cancel := context.WithCancel(context.Background())
	m.SetPreManualFailoverHook(func(rgID int) error {
		if rgID == 1 {
			go func() {
				time.Sleep(15 * time.Millisecond)
				cancel()
			}()
		}
		return nil
	})

	_, err := s.SystemAction(ctx, &pb.SystemActionRequest{Action: "in-service-upgrade"})
	if status.Code(err) != codes.Canceled {
		t.Fatalf("code = %v (err=%v), want Canceled", status.Code(err), err)
	}
	for _, rg := range m.GroupStates() {
		if rg.ManualFailover || rg.Weight == 0 || rg.State != cluster.StatePrimary {
			t.Errorf("RG %d left pinned/demoted after cancel rollback: %+v", rg.GroupID, rg)
		}
	}
}

func TestSystemActionISSUConfirmedHandoffSucceeds19451(t *testing.T) {
	m := newGRPCISSUTestManager19451(t)
	m.SetPeerGroupStateForTesting(0, cluster.StateSecondary)
	m.SetPeerGroupStateForTesting(1, cluster.StateSecondary)
	s := NewServer("", Config{Cluster: m})

	m.SetPreManualFailoverHook(func(rgID int) error {
		if rgID == 1 {
			go func() {
				time.Sleep(15 * time.Millisecond)
				m.SetPeerGroupStateForTesting(0, cluster.StatePrimary)
				m.SetPeerGroupStateForTesting(1, cluster.StatePrimary)
			}()
		}
		return nil
	})

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	resp, err := s.SystemAction(ctx, &pb.SystemActionRequest{Action: "in-service-upgrade"})
	if err != nil {
		t.Fatalf("SystemAction(in-service-upgrade) on confirmed handoff failed: %v", err)
	}
	if !strings.Contains(resp.GetMessage(), "traffic drained to peer") ||
		!strings.Contains(resp.GetMessage(), "systemctl stop xpfd") {
		t.Errorf("confirmed response missing drain certification:\n%s", resp.GetMessage())
	}
	for _, rg := range m.GroupStates() {
		if rg.State != cluster.StateSecondary || rg.Weight != 0 || !rg.ManualFailover {
			t.Errorf("RG %d should remain drained secondary after confirmed handoff: %+v", rg.GroupID, rg)
		}
	}
}

func TestSystemActionISSUPreCanceledContextDoesNotDemote19451(t *testing.T) {
	m := newGRPCISSUTestManager19451(t)
	m.SetPeerGroupStateForTesting(0, cluster.StateSecondary)
	m.SetPeerGroupStateForTesting(1, cluster.StateSecondary)
	s := NewServer("", Config{Cluster: m})

	preHookCalls := 0
	m.SetPreManualFailoverHook(func(int) error {
		preHookCalls++
		return nil
	})

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err := s.SystemAction(ctx, &pb.SystemActionRequest{Action: "in-service-upgrade"})
	if status.Code(err) != codes.Canceled {
		t.Fatalf("pre-canceled SystemAction code = %v (err=%v), want Canceled", status.Code(err), err)
	}
	if preHookCalls != 0 {
		t.Errorf("pre-hook ran %d times on pre-canceled ctx, want 0", preHookCalls)
	}
	for _, rg := range m.GroupStates() {
		if rg.State != cluster.StatePrimary || rg.Weight == 0 || rg.ManualFailover {
			t.Errorf("RG %d mutated despite pre-canceled ctx: %+v", rg.GroupID, rg)
		}
	}
}

func TestSystemActionISSUCustomHandoffTimeoutAndValidation19451(t *testing.T) {
	m := newGRPCISSUTestManager19451(t)
	m.SetPeerGroupStateForTesting(0, cluster.StateSecondary)
	m.SetPeerGroupStateForTesting(1, cluster.StateSecondary)
	s := NewServer("", Config{Cluster: m})

	for _, badTarget := range []string{"bogus", "handoff-timeout=", "handoff-timeout=0s", "handoff-timeout=-5s", "handoff-timeout=99h"} {
		_, err := s.SystemAction(context.Background(), &pb.SystemActionRequest{
			Action: "in-service-upgrade",
			Target: badTarget,
		})
		if status.Code(err) != codes.InvalidArgument {
			t.Fatalf("target=%q: code = %v (err=%v), want InvalidArgument", badTarget, status.Code(err), err)
		}
	}

	// Short custom handoff-timeout via Target triggers timeout+rollback cleanly
	// even when ctx itself has a long deadline (mirroring grpcCluster's barrier deadline).
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	start := time.Now()
	_, err := s.SystemAction(ctx, &pb.SystemActionRequest{
		Action: "in-service-upgrade",
		Target: "handoff-timeout=40ms",
	})
	elapsed := time.Since(start)
	if status.Code(err) != codes.DeadlineExceeded {
		t.Fatalf("handoff-timeout=40ms: code = %v (err=%v), want DeadlineExceeded", status.Code(err), err)
	}
	if elapsed > time.Second {
		t.Fatalf("handoff-timeout=40ms took %v, expected prompt rollback well under 1s", elapsed)
	}
	for _, rg := range m.GroupStates() {
		if rg.State != cluster.StatePrimary || rg.Weight == 0 || rg.ManualFailover {
			t.Errorf("RG %d left pinned after custom handoff-timeout rollback: %+v", rg.GroupID, rg)
		}
	}
}

func TestSystemActionISSUNoEnabledRGsFailsFast19451(t *testing.T) {
	m := newGRPCISSUTestManager19451(t)
	m.SetGroupStateForTesting(0, cluster.StateDisabled)
	m.SetGroupStateForTesting(1, cluster.StateDisabled)
	m.SetPeerGroupStateForTesting(0, cluster.StateSecondary)
	m.SetPeerGroupStateForTesting(1, cluster.StateSecondary)
	s := NewServer("", Config{Cluster: m})

	start := time.Now()
	_, err := s.SystemAction(context.Background(), &pb.SystemActionRequest{Action: "in-service-upgrade"})
	if status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("all-disabled SystemAction code = %v (err=%v), want FailedPrecondition", status.Code(err), err)
	}
	if time.Since(start) > time.Second {
		t.Fatalf("all-disabled SystemAction hung for %v instead of failing fast", time.Since(start))
	}
}
