package upgrade

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/cluster"
	"github.com/psaab/xpf/pkg/config"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
)

var pairOctetUpgrade19396 atomic.Int32

// haStateToProto19396 mirrors grpcapi.HAStateToProto so pkg/upgrade tests
// exercise the exact typed proto conversion without creating a pkg/upgrade ->
// pkg/grpcapi import cycle.
func haStateToProto19396(st cluster.HAState, synced bool) *pb.GetClusterHAStateResponse {
	localProto := uint32(st.LocalHAProtocol)
	peerWire := uint32(cluster.SessionSyncWireVersion)
	resp := &pb.GetClusterHAStateResponse{
		LocalNodeId:             int32(st.LocalNodeID),
		ClusterId:               int32(st.ClusterID),
		PeerAlive:               st.PeerAlive,
		PeerNodeId:              int32(st.PeerNodeID),
		SyncEstablished:         st.PeerAlive && synced,
		BulkPrimed:              st.PeerAlive && synced,
		LocalHaProtocol:         &localProto,
		SessionSyncWirePresent:  st.PeerSessionSyncWirePresent,
		LocalSessionSyncWire:    uint32(st.LocalSessionSyncWire),
		RedundancyGroups:        make([]*pb.ClusterRGState, 0, len(st.Groups)),
		KernelUpgradeHoldReason: st.KernelUpgradeHoldReason,
	}
	held := st.KernelUpgradeHeld
	resp.KernelUpgradeHeld = &held
	if st.PeerHAProtocol != nil {
		p := uint32(*st.PeerHAProtocol)
		resp.PeerHaProtocol = &p
	}
	if st.PeerAlive {
		resp.PeerSessionSyncWire = &peerWire
	}
	for _, g := range st.Groups {
		rg := &pb.ClusterRGState{
			Id:                  int32(g.ID),
			LocalState:          clusterNodeStateToProto19519(g.LocalState),
			PeerState:           pb.RGNodeState_RG_NODE_STATE_UNKNOWN,
			TakeoverReady:       g.TakeoverReady,
			TakeoverReasons:     g.TakeoverReasons,
			TransferReady:       g.TransferReady,
			TransferReasons:     g.TransferReasons,
			Weight:              int32(g.Weight),
			FailoverCount:       int32(g.FailoverCount),
			LocalPriority:       int32(g.LocalPriority),
			PeerPriority:        int32(g.PeerPriority),
			MonitorFailures:     g.MonitorFailures,
			PeerMonitorFailures: g.PeerMonitorFailures,
		}
		if g.PeerStateKnown {
			rg.PeerState = clusterNodeStateToProto19519(g.PeerState)
			pw := int32(g.PeerWeight)
			rg.PeerWeight = &pw
		}
		if g.PeerTakeoverReadyKnown {
			ptr := g.PeerTakeoverReady
			rg.PeerTakeoverReady = &ptr
		}
		resp.RedundancyGroups = append(resp.RedundancyGroups, rg)
	}
	return resp
}

func waitCond19396(t *testing.T, timeout time.Duration, desc string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		if cond() {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", desc)
		}
		time.Sleep(15 * time.Millisecond)
	}
}

// twoManagerClusterModePair19396 launches nodeB (node 0, primary/ready) and
// nodeA (node 1, secondary) on real loopback UDP heartbeats with
// ControlInterface configured so the cluster readiness gate and #18731 XPFR
// wire advertisement are active.
func twoManagerClusterModePair19396(t *testing.T) (nodeB, nodeA *cluster.Manager) {
	t.Helper()
	mkCfg := func(node int) *config.ClusterConfig {
		return &config.ClusterConfig{
			ClusterID:          1,
			NodeID:             node,
			ControlInterface:   "lo",
			HeartbeatInterval:  50,
			HeartbeatThreshold: 20,
			RedundancyGroups: []*config.RedundancyGroup{
				{ID: 0, Preempt: false, NodePriorities: map[int]int{0: 200, 1: 100}},
				{ID: 1, Preempt: false, NodePriorities: map[int]int{0: 200, 1: 100}},
			},
		}
	}
	nodeB = cluster.NewManager(0, 1)
	nodeA = cluster.NewManager(1, 1)
	nodeB.UpdateConfig(mkCfg(0))
	nodeA.UpdateConfig(mkCfg(1))
	for _, id := range []int{0, 1} {
		nodeB.SetMonitorWeight(id, cluster.DataplaneArmMonitorIface, false, cluster.DataplaneArmMonitorCost)
		nodeA.SetMonitorWeight(id, cluster.DataplaneArmMonitorIface, false, cluster.DataplaneArmMonitorCost)
		nodeB.SetRGReady(id, true, nil)
		nodeA.SetRGReady(id, true, nil)
	}
	seq := int(pairOctetUpgrade19396.Add(1))
	pid := os.Getpid()
	bAddr := fmt.Sprintf("127.%d.%d.1", 30+((pid+seq*11)>>8)%200, (pid+seq*17)%250+1)
	aAddr := fmt.Sprintf("127.%d.%d.2", 30+((pid+seq*11)>>8)%200, (pid+seq*17)%250+1)
	if err := nodeB.StartHeartbeat(bAddr, aAddr, "", "lo"); err != nil {
		t.Fatalf("nodeB StartHeartbeat: %v", err)
	}
	t.Cleanup(nodeB.StopHeartbeat)
	if err := nodeA.StartHeartbeat(aAddr, bAddr, "", "lo"); err != nil {
		t.Fatalf("nodeA StartHeartbeat: %v", err)
	}
	t.Cleanup(nodeA.StopHeartbeat)

	waitCond19396(t, 5*time.Second, "nodeB/nodeA convergence", func() bool {
		stB := nodeB.HAState()
		if !stB.PeerAlive || len(stB.Groups) != 2 {
			return false
		}
		for _, g := range stB.Groups {
			if g.LocalState != cluster.StatePrimary || !g.TakeoverReady || !g.TransferReady ||
				!g.PeerStateKnown || g.PeerState != cluster.StateSecondary ||
				!g.PeerTakeoverReadyKnown || !g.PeerTakeoverReady {
				return false
			}
		}
		return true
	})
	return nodeB, nodeA
}

// TestTwoManagerUnreadyPeerRefusesCutAndDegradedDrain19396 is the #19396
// acceptance cell: node B is primary/ready, node A is secondary with
// SetRGReady(1, false, ...), sync connected. It verifies:
//  1. peerTakeoverReadyFromState(HAStateToProto(B.HAState())) is false.
//  2. B.ForceSecondary() refuses demotion with ErrPeerNotTakeoverReady rather
//     than triggering #9452 DEGRADED promotion on A.
//  3. Forward rolling (runRollingWith), rolling rollback
//     (runRollingRollbackWith), and kernel drain (DrainAndConfirm) all refuse
//     BEFORE sending ForceSecondary or stopping xpfd.
//  4. Even if A promotes DEGRADED via #9452 while SetRGReady(1, false, ...),
//     drainCompleteFromState(HAStateToProto(B.HAState())) is false.
//  5. localRejoinCompleteFromState requires local TakeoverReady AND weight
//     above ArmFloorWeight (rejects weight-1 arm debt and weight-255 unready).
//  6. Positive control: once A becomes takeover-ready, PeerTakeoverReady,
//     ForceSecondary, DrainComplete, and runRollingWith all succeed cleanly.
func TestTwoManagerUnreadyPeerRefusesCutAndDegradedDrain19396(t *testing.T) {
	nodeB, nodeA := twoManagerClusterModePair19396(t)

	// Make secondary node A unready on RG1 (weight stays 255).
	nodeA.SetRGReady(1, false, []string{"helper restarting"})
	waitCond19396(t, 5*time.Second, "nodeB sees peer A RG1 not takeover-ready", func() bool {
		st := nodeB.HAState()
		return len(st.Groups) == 2 && st.Groups[1].PeerTakeoverReadyKnown && !st.Groups[1].PeerTakeoverReady
	})

	// 1. Pre-demotion PeerTakeoverReady gate MUST return false on B's state
	//    even though B's own local TakeoverReady/TransferReady are true!
	protoB := haStateToProto19396(nodeB.HAState(), true)
	for _, rg := range protoB.GetRedundancyGroups() {
		if !rg.GetTakeoverReady() || !rg.GetTransferReady() {
			t.Fatalf("fixture: local nodeB RG %d must be locally ready: %+v", rg.GetId(), rg)
		}
	}
	if peerTakeoverReadyFromState(protoB) {
		t.Fatal("peerTakeoverReadyFromState(B.HAState) = true while peer A has SetRGReady(1, false), want false")
	}

	// 2. ForceSecondary on B MUST refuse rather than triggering #9452 DEGRADED
	//    promotion on A.
	if err := nodeB.ForceSecondary(); !errors.Is(err, cluster.ErrPeerNotTakeoverReady) {
		t.Fatalf("nodeB.ForceSecondary() err = %v, want ErrPeerNotTakeoverReady", err)
	}
	if !nodeB.IsLocalPrimary(0) || !nodeB.IsLocalPrimary(1) {
		t.Fatal("nodeB demoted despite ErrPeerNotTakeoverReady")
	}
	if nodeA.IsLocalPrimary(0) || nodeA.IsLocalPrimary(1) {
		t.Fatal("unready nodeA promoted DEGRADED despite refused ForceSecondary")
	}

	// 3. All three planned-drain callers MUST refuse before ForceSecondary/STOP.
	t.Run("forward-rolling-refuses", func(t *testing.T) {
		cli := &realManagerActionClient19519{m: nodeB, synced: true}
		cl := newTestGRPCCluster19519(cli)
		fs := newFakeSystem(t, "2.0.0")
		fs.protocolVersionsByDir = map[string]*ImageVersions{
			"staged": {
				HAProtocol:          1,
				HAProtocolMinCompat: 1,
				SessionSyncProtocol: int(cluster.SessionSyncWireVersion),
				present: map[string]bool{
					"ha-protocol-version":           true,
					"ha-protocol-min-compat":        true,
					"session-sync-protocol-version": true,
				},
			},
		}
		r, cfg := testEnv(t, fs)
		seedInitialCurrent(t, r, cfg, "1.0.0")
		err := runRollingWith(r, cl, fastRC())
		if err == nil || !strings.Contains(err.Error(), "NOT takeover-ready") {
			t.Fatalf("runRollingWith err = %v, want peer NOT takeover-ready refusal", err)
		}
		if acts := cli.recordedActions(); len(acts) != 0 {
			t.Fatalf("runRollingWith sent mutating SystemActions against unready peer: %v", acts)
		}
		assertNoDestructiveCalls(t, fs)
	})

	t.Run("rolling-rollback-refuses", func(t *testing.T) {
		cli := &realManagerActionClient19519{m: nodeB, synced: true}
		cl := newTestGRPCCluster19519(cli)
		fx := setupRollback(t, "2.0.0", "1.0.0", rollbackV1Snap)
		fx.fs.protocolVersionsByDir = map[string]*ImageVersions{
			"1.0.0": {
				HAProtocol:          1,
				HAProtocolMinCompat: 1,
				SessionSyncProtocol: int(cluster.SessionSyncWireVersion),
				present: map[string]bool{
					"ha-protocol-version":           true,
					"ha-protocol-min-compat":        true,
					"session-sync-protocol-version": true,
				},
			},
		}
		err := runRollingRollbackWith(fx.r, cl, fastRC(), "")
		if err == nil || !strings.Contains(err.Error(), "NOT takeover-ready") {
			t.Fatalf("runRollingRollbackWith err = %v, want peer NOT takeover-ready refusal", err)
		}
		if acts := cli.recordedActions(); len(acts) != 0 {
			t.Fatalf("runRollingRollbackWith sent mutating SystemActions against unready peer: %v", acts)
		}
		assertNoDestructiveCalls(t, fx.fs)
	})

	t.Run("kernel-drain-refuses", func(t *testing.T) {
		cli := &realManagerActionClient19519{m: nodeB, synced: true}
		cl := newTestGRPCCluster19519(cli)
		err := DrainAndConfirm(cl, 100*time.Millisecond, false)
		if err == nil || !strings.Contains(err.Error(), "not takeover-ready") {
			t.Fatalf("DrainAndConfirm err = %v, want peer not takeover-ready refusal", err)
		}
		if acts := cli.recordedActions(); len(acts) != 0 {
			t.Fatalf("DrainAndConfirm sent mutating SystemActions against unready peer: %v", acts)
		}
	})

	// 4. LocalRejoinComplete on A MUST refuse while A is unready (weight 255,
	//    Ready=false) AND while A has arm-debt (weight 1, Ready=true).
	if ok, err := localRejoinCompleteFromState(haStateToProto19396(nodeA.HAState(), true), nil); err != nil || ok {
		t.Fatalf("LocalRejoinComplete(A with SetRGReady=false, weight=255) = (%v,%v), want (false,nil)", ok, err)
	}
	nodeA.SetRGReady(1, true, nil)
	nodeA.SetMonitorWeight(1, cluster.DataplaneArmMonitorIface, true, cluster.DataplaneArmMonitorCost)
	if ok, err := localRejoinCompleteFromState(haStateToProto19396(nodeA.HAState(), true), nil); err != nil || ok {
		t.Fatalf("LocalRejoinComplete(A with arm-debt weight 1) = (%v,%v), want (false,nil)", ok, err)
	}
	// Restore A to unready (weight 255) for the DEGRADED-promotion check below.
	nodeA.SetMonitorWeight(1, cluster.DataplaneArmMonitorIface, false, cluster.DataplaneArmMonitorCost)
	nodeA.SetRGReady(1, false, []string{"helper restarting"})
	waitCond19396(t, 5*time.Second, "nodeB sees peer A unready at weight 255", func() bool {
		st := nodeB.HAState()
		return len(st.Groups) == 2 && st.Groups[1].PeerWeight == 255 && !st.Groups[1].PeerTakeoverReady
	})

	// 5. Simulate #9452 DEGRADED promotion on A (e.g. peer loses readiness
	//    after ForceSecondary or against an older daemon): DrainComplete MUST
	//    NOT be satisfied by A's DEGRADED primary promotion!
	nodeB.SetKernelUpgradeHold(cluster.KernelUpgradeHoldCandidate)
	// kernelUpgradeHold advertises wire weight 0 from B without mutating local
	// weight; nodeA promotes DEGRADED on RG1 via #9452 peerYieldedOwnership.
	waitCond19396(t, 5*time.Second, "nodeA promotes DEGRADED and nodeB observes PeerState=PRIMARY", func() bool {
		st := nodeB.HAState()
		return len(st.Groups) == 2 &&
			st.Groups[0].LocalState == cluster.StateSecondary &&
			st.Groups[1].LocalState == cluster.StateSecondary &&
			st.Groups[0].PeerState == cluster.StatePrimary &&
			st.Groups[1].PeerState == cluster.StatePrimary
	})
	protoDegraded := haStateToProto19396(nodeB.HAState(), true)
	if drainCompleteFromState(protoDegraded) {
		t.Fatal("drainCompleteFromState returned true on peer A's #9452 DEGRADED promotion (SetRGReady=false), want false")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel()
	if nodeB.WaitForUpgradeHandoff(ctx, 5*time.Millisecond) {
		t.Fatal("WaitForUpgradeHandoff confirmed on peer A's #9452 DEGRADED promotion, want false")
	}

	// 6. Positive control: recover A readiness, verify LocalRejoinComplete(A),
	//    DrainComplete(B), and full end-to-end runRollingWith succeed cleanly!
	nodeA.SetRGReady(1, true, nil)
	if ok, err := localRejoinCompleteFromState(haStateToProto19396(nodeA.HAState(), true), nil); err != nil || !ok {
		t.Fatalf("LocalRejoinComplete(ready A) = (%v,%v), want (true,nil)", ok, err)
	}
	waitCond19396(t, 5*time.Second, "nodeB sees peer A RG1 ready as primary", func() bool {
		return drainCompleteFromState(haStateToProto19396(nodeB.HAState(), true))
	})

	// Clear the test hold on B and run a full positive rolling upgrade on a
	// fresh healthy pair so both PeerTakeoverReady, ForceSecondary,
	// DrainComplete, and LocalRejoinComplete succeed end-to-end.
	nodeB.ClearKernelUpgradeHold()
	healthyB, healthyA := twoManagerClusterModePair19396(t)
	cli := &realManagerActionClient19519{m: healthyB, synced: true}
	cl := newTestGRPCCluster19519(cli)
	fs := newFakeSystem(t, "2.0.0")
	fs.protocolVersionsByDir = map[string]*ImageVersions{
		"staged": {
			HAProtocol:          1,
			HAProtocolMinCompat: 1,
			SessionSyncProtocol: int(cluster.SessionSyncWireVersion),
			present: map[string]bool{
				"ha-protocol-version":           true,
				"ha-protocol-min-compat":        true,
				"session-sync-protocol-version": true,
			},
		},
	}
	r, cfg := testEnv(t, fs)
	seedInitialCurrent(t, r, cfg, "1.0.0")
	rc := fastRC()
	rc.DrainDeadline = 3 * time.Second
	rc.RejoinDeadline = 3 * time.Second
	if err := runRollingWith(r, cl, rc); err != nil {
		t.Fatalf("positive runRollingWith against ready peer failed: %v", err)
	}
	if !healthyA.IsLocalPrimary(0) || !healthyA.IsLocalPrimary(1) {
		t.Fatalf("healthy peer A did not take over RG0/RG1 during rolling cut: rg0=%v rg1=%v",
			healthyA.IsLocalPrimary(0), healthyA.IsLocalPrimary(1))
	}

	// 7. Idle healthy userspace primary non-regression (#19396): after healthyA
	//    promoted cleanly (DegradedPromoted==false), setting Ready=false with
	//    "userspace XSK liveness not proven" (zero transit RX) must NOT break
	//    DrainComplete or standby PeerTakeoverReady.
	healthyA.SetRGReady(1, false, []string{"userspace XSK liveness not proven"})
	waitCond19396(t, 5*time.Second, "idle healthy primary stays takeover-ready and drain-complete", func() bool {
		st := haStateToProto19396(healthyB.HAState(), true)
		return peerTakeoverReadyFromState(st) && drainCompleteFromState(st)
	})
}

// TestRollingSkewCompatibilityPre19396Daemon verifies that a new CLI talking
// to an older pre-#19396 daemon (where optional peer_takeover_ready and
// peer_weight are nil) permits rolling upgrades when peer_state is PRIMARY or
// SECONDARY, while still failing closed on UNKNOWN/DISABLED/LOST/SECONDARY_HOLD
// and on explicit peer_takeover_ready=false / arm-floor peer_weight.
func TestRollingSkewCompatibilityPre19396Daemon(t *testing.T) {
	t.Parallel()
	bPtr := func(v bool) *bool { return &v }
	iPtr := func(v int32) *int32 { return &v }

	// Pre-#19396 daemon: peer_takeover_ready and peer_weight are absent (nil).
	oldHealthy := &pb.GetClusterHAStateResponse{
		PeerAlive:       true,
		SyncEstablished: true,
		RedundancyGroups: []*pb.ClusterRGState{
			{Id: 0, LocalState: pb.RGNodeState_RG_NODE_STATE_PRIMARY, PeerState: pb.RGNodeState_RG_NODE_STATE_SECONDARY, Weight: 255, TakeoverReady: true, TransferReady: true},
			{Id: 1, LocalState: pb.RGNodeState_RG_NODE_STATE_SECONDARY, PeerState: pb.RGNodeState_RG_NODE_STATE_PRIMARY, Weight: 255, TakeoverReady: true, TransferReady: true},
		},
	}
	if !peerTakeoverReadyFromState(oldHealthy) {
		t.Fatal("pre-#19396 skew state with healthy peer_state=SECONDARY/PRIMARY rejected; rolling upgrade from old daemon would hang")
	}

	// Pre-#19396 daemon where peer_state is UNKNOWN/DISABLED/LOST/SECONDARY_HOLD
	// must still fail closed.
	for _, badPeer := range []pb.RGNodeState{
		pb.RGNodeState_RG_NODE_STATE_UNKNOWN,
		pb.RGNodeState_RG_NODE_STATE_DISABLED,
		pb.RGNodeState_RG_NODE_STATE_LOST,
		pb.RGNodeState_RG_NODE_STATE_SECONDARY_HOLD,
	} {
		st := &pb.GetClusterHAStateResponse{
			PeerAlive: true,
			RedundancyGroups: []*pb.ClusterRGState{
				{Id: 0, LocalState: pb.RGNodeState_RG_NODE_STATE_PRIMARY, PeerState: badPeer, Weight: 255, TakeoverReady: true, TransferReady: true},
			},
		}
		if peerTakeoverReadyFromState(st) {
			t.Errorf("pre-#19396 skew state with peer_state=%s read as takeover-ready, want false", badPeer)
		}
	}

	// New daemon: explicit peer_takeover_ready=false, arm-floor peer_weight=1,
	// or peer_monitor_failures all refuse BOTH PeerTakeoverReady and DrainComplete.
	for name, rg := range map[string]*pb.ClusterRGState{
		"peer-takeover-ready-false": {
			Id: 0, LocalState: pb.RGNodeState_RG_NODE_STATE_SECONDARY, PeerState: pb.RGNodeState_RG_NODE_STATE_PRIMARY,
			Weight: 255, TakeoverReady: true, TransferReady: true,
			PeerTakeoverReady: bPtr(false), PeerWeight: iPtr(255),
		},
		"peer-weight-arm-floor": {
			Id: 0, LocalState: pb.RGNodeState_RG_NODE_STATE_SECONDARY, PeerState: pb.RGNodeState_RG_NODE_STATE_PRIMARY,
			Weight: 255, TakeoverReady: true, TransferReady: true,
			PeerTakeoverReady: bPtr(true), PeerWeight: iPtr(int32(cluster.ArmFloorWeight)),
		},
		"peer-monitor-failure": {
			Id: 0, LocalState: pb.RGNodeState_RG_NODE_STATE_SECONDARY, PeerState: pb.RGNodeState_RG_NODE_STATE_PRIMARY,
			Weight: 255, TakeoverReady: true, TransferReady: true,
			PeerTakeoverReady: bPtr(true), PeerWeight: iPtr(255),
			PeerMonitorFailures: []string{"ge-0/0/1"},
		},
	} {
		st := &pb.GetClusterHAStateResponse{
			PeerAlive:        true,
			SyncEstablished:  true,
			RedundancyGroups: []*pb.ClusterRGState{rg},
		}
		if peerTakeoverReadyFromState(st) {
			t.Errorf("%s: peerTakeoverReadyFromState = true, want false", name)
		}
		if drainCompleteFromState(st) {
			t.Errorf("%s: drainCompleteFromState = true, want false", name)
		}
	}

	// LocalRejoinComplete must reject weight <= ArmFloorWeight, TakeoverReady=false,
	// MonitorFailures, and non-PRIMARY/SECONDARY LocalState (SECONDARY_HOLD, LOST,
	// UNKNOWN, unknown future enum), while skipping disabled RGs.
	for name, rg := range map[string]*pb.ClusterRGState{
		"weight-zero":          {Id: 0, LocalState: pb.RGNodeState_RG_NODE_STATE_SECONDARY, Weight: 0, TakeoverReady: true},
		"arm-floor-1":          {Id: 0, LocalState: pb.RGNodeState_RG_NODE_STATE_SECONDARY, Weight: int32(cluster.ArmFloorWeight), TakeoverReady: true},
		"not-ready-w255":       {Id: 0, LocalState: pb.RGNodeState_RG_NODE_STATE_SECONDARY, Weight: 255, TakeoverReady: false},
		"monitor-failure":      {Id: 0, LocalState: pb.RGNodeState_RG_NODE_STATE_SECONDARY, Weight: 255, TakeoverReady: true, MonitorFailures: []string{"ge-0/0/1"}},
		"local-secondary-hold": {Id: 0, LocalState: pb.RGNodeState_RG_NODE_STATE_SECONDARY_HOLD, Weight: 255, TakeoverReady: true},
		"local-lost":           {Id: 0, LocalState: pb.RGNodeState_RG_NODE_STATE_LOST, Weight: 255, TakeoverReady: true},
		"local-unknown":        {Id: 0, LocalState: pb.RGNodeState_RG_NODE_STATE_UNKNOWN, Weight: 255, TakeoverReady: true},
		"local-future-enum":    {Id: 0, LocalState: pb.RGNodeState(99), Weight: 255, TakeoverReady: true},
	} {
		st := &pb.GetClusterHAStateResponse{RedundancyGroups: []*pb.ClusterRGState{rg}}
		if ok, err := localRejoinCompleteFromState(st, nil); err != nil || ok {
			t.Errorf("LocalRejoinComplete(%s) = (%v,%v), want (false,nil)", name, ok, err)
		}
	}
	rejoinedWithDisabled := &pb.GetClusterHAStateResponse{
		RedundancyGroups: []*pb.ClusterRGState{
			{Id: 0, LocalState: pb.RGNodeState_RG_NODE_STATE_SECONDARY, Weight: 255, TakeoverReady: true},
			{Id: 1, LocalState: pb.RGNodeState_RG_NODE_STATE_DISABLED, Weight: 0, TakeoverReady: false},
		},
	}
	if ok, err := localRejoinCompleteFromState(rejoinedWithDisabled, nil); err != nil || !ok {
		t.Errorf("LocalRejoinComplete(enabled ready + disabled RG) = (%v,%v), want (true,nil)", ok, err)
	}
}
