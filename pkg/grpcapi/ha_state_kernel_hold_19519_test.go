package grpcapi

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

func TestGetClusterHAStateExposesKernelUpgradeHold19519(t *testing.T) {
	m := cluster.NewManager(0, 1)
	m.UpdateConfig(&config.ClusterConfig{
		ClusterID: 1,
		NodeID:    0,
		RedundancyGroups: []*config.RedundancyGroup{
			{ID: 0, NodePriorities: map[int]int{0: 200, 1: 100}},
		},
	})
	s := &Server{cluster: m}

	assertState := func(wantHeld bool, wantReason string) {
		t.Helper()
		resp, err := s.GetClusterHAState(context.Background(), &pb.GetClusterHAStateRequest{})
		if err != nil {
			t.Fatalf("GetClusterHAState: %v", err)
		}
		if resp.KernelUpgradeHeld == nil {
			t.Fatal("GetClusterHAState left optional kernel_upgrade_held unset; new server must always carry explicit presence")
		}
		if resp.GetKernelUpgradeHeld() != wantHeld {
			t.Fatalf("KernelUpgradeHeld = %v, want %v", resp.GetKernelUpgradeHeld(), wantHeld)
		}
		if resp.GetKernelUpgradeHoldReason() != wantReason {
			t.Fatalf("KernelUpgradeHoldReason = %q, want %q", resp.GetKernelUpgradeHoldReason(), wantReason)
		}
	}

	assertState(false, "")
	m.SetKernelUpgradeHold(cluster.KernelUpgradeHoldCandidate)
	assertState(true, cluster.KernelUpgradeHoldCandidate)
	m.SetKernelUpgradeHold(cluster.KernelUpgradeHoldUnreadableJournal)
	assertState(true, cluster.KernelUpgradeHoldUnreadableJournal)
	m.ClearKernelUpgradeHold()
	assertState(false, "")
}

func TestSystemActionForceSecondaryRefusesKernelUpgradeHold19519(t *testing.T) {
	m := rejoinManager15239(t)
	s := &Server{cluster: m}
	// Make peer alive so refusal comes from kernelUpgradeHold, not dead peer.
	m.SetPeerGroupStateForTesting(0, cluster.StatePrimary)
	m.SetPeerGroupStateForTesting(1, cluster.StatePrimary)

	_, err := s.SystemAction(context.Background(), &pb.SystemActionRequest{Action: "in-service-upgrade"})
	if status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("SystemAction(in-service-upgrade) on held node: code=%v err=%v, want FailedPrecondition", status.Code(err), err)
	}
	if !strings.Contains(err.Error(), "kernel-upgrade election hold active") {
		t.Fatalf("error = %v, want kernel-upgrade hold message", err)
	}
	if !m.KernelUpgradeHeld() {
		t.Fatal("in-service-upgrade refusal cleared kernelUpgradeHold")
	}
}

func TestSystemActionPerRGResetPreservesHoldVsClusterRejoin19519(t *testing.T) {
	m := rejoinManager15239(t)
	s := &Server{cluster: m}
	for _, action := range []string{"cluster-failover-reset:0", "cluster-failover-reset:1"} {
		if _, err := s.SystemAction(context.Background(), &pb.SystemActionRequest{Action: action}); err != nil {
			t.Fatalf("SystemAction(%s): %v", action, err)
		}
	}
	resp, err := s.GetClusterHAState(context.Background(), &pb.GetClusterHAStateRequest{})
	if err != nil {
		t.Fatalf("GetClusterHAState: %v", err)
	}
	if !resp.GetKernelUpgradeHeld() {
		t.Fatal("per-RG cluster-failover-reset cleared kernelUpgradeHold")
	}
	if m.IsLocalPrimary(0) || m.IsLocalPrimary(1) {
		t.Fatal("held node claimed primary after per-RG cluster-failover-reset")
	}

	// Control: explicit kernel rejoin clears the hold and reports unheld.
	if _, err := s.SystemAction(context.Background(), &pb.SystemActionRequest{Action: "cluster-rejoin"}); err != nil {
		t.Fatalf("SystemAction(cluster-rejoin): %v", err)
	}
	resp, err = s.GetClusterHAState(context.Background(), &pb.GetClusterHAStateRequest{})
	if err != nil {
		t.Fatalf("GetClusterHAState after cluster-rejoin: %v", err)
	}
	if resp.GetKernelUpgradeHeld() {
		t.Fatal("cluster-rejoin left kernelUpgradeHold set")
	}
}
