package daemon

import (
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/cluster"
	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/vrrp"
)

func isolatedDaemonCluster19116(t *testing.T) *cluster.Manager {
	t.Helper()
	// Register restore FIRST so LIFO cleanup runs mgr.Stop() BEFORE restoring
	// package state paths (obeying SetStateDirForTesting's contract).
	restore := cluster.SetStateDirForTesting(t.TempDir())
	t.Cleanup(restore)
	mgr := cluster.NewManager(0, 1)
	t.Cleanup(mgr.Stop)
	return mgr
}

func TestPeerConfirmedAbsentReleasesNoRethSyncHold19116(t *testing.T) {
	mgr := isolatedDaemonCluster19116(t)

	reconcileCh := make(chan struct{}, 1)
	d := &Daemon{
		cluster:        mgr,
		reconcileNowCh: reconcileCh,
	}
	cbDone := make(chan struct{}, 1)
	mgr.SetOnPeerConfirmedAbsent(func() {
		d.onClusterPeerConfirmedAbsent()
		select {
		case cbDone <- struct{}{}:
		default:
		}
	})
	mgr.UpdateConfig(&config.ClusterConfig{
		ClusterID:        1,
		NodeID:           0,
		ControlInterface: "em0",
		RedundancyGroups: []*config.RedundancyGroup{
			{ID: 0, NodePriorities: map[int]int{0: 200, 1: 100}},
			{ID: 1, NodePriorities: map[int]int{0: 200, 1: 100}},
		},
	})

	d.armNoRethSyncHold(time.Hour)
	t.Cleanup(func() { d.releaseNoRethSyncHold("test-cleanup") })
	if !d.inNoRethSyncHold() {
		t.Fatal("precondition: no-RETH startup sync hold must be active")
	}

	// Calling before PeerConfirmedAbsent is true must be a no-op.
	d.onClusterPeerConfirmedAbsent()
	if !d.inNoRethSyncHold() {
		t.Fatal("must not release startup sync hold before PeerConfirmedAbsent is true")
	}

	// Drive real PeerConfirmedAbsent transition via Manager.
	mgr.TriggerPeerNeverSeenForTesting()
	select {
	case <-cbDone:
	case <-time.After(2 * time.Second):
		t.Fatal("OnPeerConfirmedAbsent callback did not complete")
	}

	if d.inNoRethSyncHold() {
		t.Fatal("expected PeerConfirmedAbsent to release no-RETH startup sync hold")
	}
	if got := d.noRethSyncHoldEndReason(); got != "peer-confirmed-absent" {
		t.Fatalf("noRethSyncHoldEndReason = %q, want %q", got, "peer-confirmed-absent")
	}
	mode, active, reason := mgr.StartupSyncHoldStatus()
	if mode != "no-reth" || active || reason != "peer-confirmed-absent" {
		t.Fatalf("StartupSyncHoldStatus = (%q, %v, %q), want (%q, false, %q)",
			mode, active, reason, "no-reth", "peer-confirmed-absent")
	}
	select {
	case <-reconcileCh:
	default:
		t.Fatal("expected releasing startup sync hold to trigger reconcile")
	}
}

func TestPeerConfirmedAbsentKeepsSyncHoldWhenSyncConnected19116(t *testing.T) {
	mgr := isolatedDaemonCluster19116(t)

	d := &Daemon{
		cluster:        mgr,
		reconcileNowCh: make(chan struct{}, 1),
	}
	d.syncPeerConnected.Store(true)
	cbDone := make(chan struct{}, 1)
	mgr.SetOnPeerConfirmedAbsent(func() {
		d.onClusterPeerConfirmedAbsent()
		select {
		case cbDone <- struct{}{}:
		default:
		}
	})
	mgr.UpdateConfig(&config.ClusterConfig{
		ClusterID:        1,
		NodeID:           0,
		ControlInterface: "em0",
		RedundancyGroups: []*config.RedundancyGroup{
			{ID: 0, NodePriorities: map[int]int{0: 200, 1: 100}},
		},
	})

	d.armNoRethSyncHold(time.Hour)
	t.Cleanup(func() { d.releaseNoRethSyncHold("test-cleanup") })

	mgr.TriggerPeerNeverSeenForTesting()
	select {
	case <-cbDone:
	case <-time.After(2 * time.Second):
		t.Fatal("OnPeerConfirmedAbsent callback did not run")
	}
	if !d.inNoRethSyncHold() {
		t.Fatal("startup sync hold must stay active when session sync is connected to peer")
	}
}

func TestPeerConfirmedAbsentReleasesVRRPSyncHold19116(t *testing.T) {
	mgr := isolatedDaemonCluster19116(t)

	vm := vrrp.NewManager()
	t.Cleanup(vm.Stop)

	reconcileCh := make(chan struct{}, 2)
	d := &Daemon{
		cluster:        mgr,
		vrrpMgr:        vm,
		reconcileNowCh: reconcileCh,
	}
	cbDone := make(chan struct{}, 1)
	mgr.SetOnPeerConfirmedAbsent(func() {
		d.onClusterPeerConfirmedAbsent()
		select {
		case cbDone <- struct{}{}:
		default:
		}
	})
	mgr.UpdateConfig(&config.ClusterConfig{
		ClusterID:        1,
		NodeID:           0,
		ControlInterface: "em0",
		RedundancyGroups: []*config.RedundancyGroup{
			{ID: 0, NodePriorities: map[int]int{0: 200, 1: 100}},
		},
	})

	vm.SetSyncHold(time.Hour)
	mgr.SetStartupSyncHoldStatus("reth-vrrp", true, "")
	mgr.SetStartupSyncHold(true)
	vm.SetOnSyncHoldRelease(func() {
		mgr.SetStartupSyncHold(false)
		d.triggerReconcile()
	})
	if !vm.InSyncHold() {
		t.Fatal("precondition: VRRP startup sync hold must be active")
	}

	mgr.TriggerPeerNeverSeenForTesting()
	select {
	case <-cbDone:
	case <-time.After(2 * time.Second):
		t.Fatal("OnPeerConfirmedAbsent callback did not complete")
	}

	if vm.InSyncHold() {
		t.Fatal("expected PeerConfirmedAbsent to release VRRP startup sync hold synchronously")
	}
	if got := vm.SyncHoldReason(); got != "peer-confirmed-absent" {
		t.Fatalf("vm.SyncHoldReason() = %q, want %q", got, "peer-confirmed-absent")
	}
	mode, active, reason := mgr.StartupSyncHoldStatus()
	if mode != "reth-vrrp" || active || reason != "peer-confirmed-absent" {
		t.Fatalf("StartupSyncHoldStatus = (%q, %v, %q), want (%q, false, %q)",
			mode, active, reason, "reth-vrrp", "peer-confirmed-absent")
	}
	select {
	case <-reconcileCh:
	default:
		t.Fatal("expected VRRP sync-hold release to trigger reconcile")
	}

	// Stopping vrrpMgr and re-invoking onClusterPeerConfirmedAbsent must be a safe no-op.
	vm.Stop()
	d.onClusterPeerConfirmedAbsent()
	if vm.InSyncHold() {
		t.Fatal("onClusterPeerConfirmedAbsent after vrrpMgr.Stop must not re-arm sync hold")
	}
}
