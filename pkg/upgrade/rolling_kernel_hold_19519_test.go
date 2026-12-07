package upgrade

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/cluster"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// realManagerActionClient19519 is an in-process clusterActionClient backed by
// a real *cluster.Manager, mirroring pkg/grpcapi's GetClusterHAState,
// ShowText, and SystemAction handlers so tests exercise production grpcCluster
// end-to-end without needing a UID-0 loopback socket.
type realManagerActionClient19519 struct {
	m      *cluster.Manager
	synced bool
	// simulatePre19519Daemon omits optional kernel_upgrade_held on
	// GetClusterHAState to model a rolling skew window against an older
	// daemon (e.g. 0.0.30597) before cutover.
	simulatePre19519Daemon bool
	// simulatePre17095Daemon returns codes.Unimplemented from
	// GetClusterHAState to exercise the text fallback path.
	simulatePre17095Daemon bool
	// showTextErr forces ShowText to fail (e.g. testing fail-closed skew
	// fallback when a pre-#19519 daemon leaves kernel_upgrade_held unset).
	showTextErr error

	mu      sync.Mutex
	actions []string
}

func (c *realManagerActionClient19519) recordedActions() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.actions...)
}

func (c *realManagerActionClient19519) GetClusterHAState(_ context.Context, _ *pb.GetClusterHAStateRequest, _ ...grpc.CallOption) (*pb.GetClusterHAStateResponse, error) {
	if c.simulatePre17095Daemon {
		return nil, status.Error(codes.Unimplemented, "GetClusterHAState not implemented")
	}
	st := c.m.HAState()
	localProto := uint32(1)
	peerProto := uint32(1)
	peerWire := uint32(cluster.SessionSyncWireVersion)
	resp := &pb.GetClusterHAStateResponse{
		LocalNodeId:            int32(st.LocalNodeID),
		ClusterId:              int32(st.ClusterID),
		PeerAlive:              st.PeerAlive,
		PeerNodeId:             int32(st.PeerNodeID),
		SyncEstablished:        st.PeerAlive && c.synced,
		BulkPrimed:             st.PeerAlive && c.synced,
		LocalHaProtocol:        &localProto,
		SessionSyncWirePresent: st.PeerAlive,
		LocalSessionSyncWire:   peerWire,
		RedundancyGroups:       make([]*pb.ClusterRGState, 0, len(st.Groups)),
	}
	if st.PeerAlive {
		resp.PeerHaProtocol = &peerProto
		resp.PeerSessionSyncWire = &peerWire
	}
	if !c.simulatePre19519Daemon {
		held := st.KernelUpgradeHeld
		resp.KernelUpgradeHeld = &held
		resp.KernelUpgradeHoldReason = st.KernelUpgradeHoldReason
	}
	for _, g := range st.Groups {
		rg := &pb.ClusterRGState{
			Id:              int32(g.ID),
			LocalState:      clusterNodeStateToProto19519(g.LocalState),
			PeerState:       pb.RGNodeState_RG_NODE_STATE_UNKNOWN,
			TakeoverReady:   g.TakeoverReady,
			TakeoverReasons: g.TakeoverReasons,
			TransferReady:   g.TransferReady,
			TransferReasons: g.TransferReasons,
			Weight:          int32(g.Weight),
			FailoverCount:   int32(g.FailoverCount),
			LocalPriority:   int32(g.LocalPriority),
			PeerPriority:    int32(g.PeerPriority),
			MonitorFailures: g.MonitorFailures,
		}
		if g.PeerStateKnown {
			rg.PeerState = clusterNodeStateToProto19519(g.PeerState)
		}
		if !c.simulatePre19519Daemon {
			rg.PeerMonitorFailures = g.PeerMonitorFailures
			if g.PeerStateKnown {
				pw := int32(g.PeerWeight)
				rg.PeerWeight = &pw
			}
			if g.PeerTakeoverReadyKnown {
				ptr := g.PeerTakeoverReady
				rg.PeerTakeoverReady = &ptr
			}
		}
		resp.RedundancyGroups = append(resp.RedundancyGroups, rg)
	}
	return resp, nil
}

func (c *realManagerActionClient19519) ShowText(_ context.Context, req *pb.ShowTextRequest, _ ...grpc.CallOption) (*pb.ShowTextResponse, error) {
	if c.showTextErr != nil {
		return nil, c.showTextErr
	}
	if req.GetTopic() == "chassis-cluster-information" {
		info := c.m.FormatInformation()
		if c.synced {
			info += "\nFabric link statistics:\n  Status: Up\n  Bulk sync primed: yes\n"
		}
		return &pb.ShowTextResponse{Output: info}, nil
	}
	return &pb.ShowTextResponse{Output: c.m.FormatStatus()}, nil
}

func (c *realManagerActionClient19519) SystemAction(_ context.Context, req *pb.SystemActionRequest, _ ...grpc.CallOption) (*pb.SystemActionResponse, error) {
	action := req.GetAction()
	c.mu.Lock()
	c.actions = append(c.actions, action)
	c.mu.Unlock()
	switch {
	case action == "in-service-upgrade":
		if err := c.m.ForceSecondary(); err != nil {
			return nil, status.Errorf(codes.FailedPrecondition, "ISSU: %v", err)
		}
		return &pb.SystemActionResponse{Message: "drained"}, nil
	case action == "cluster-rejoin":
		if err := c.m.ResetAllFailover(); err != nil {
			return nil, status.Errorf(codes.Internal, "%v", err)
		}
		return &pb.SystemActionResponse{Message: "rejoined"}, nil
	case strings.HasPrefix(action, "cluster-failover-reset:"):
		rgID, err := strconv.Atoi(strings.TrimPrefix(action, "cluster-failover-reset:"))
		if err != nil {
			return nil, status.Errorf(codes.InvalidArgument, "bad rg: %v", err)
		}
		if err := c.m.ResetFailover(rgID); err != nil {
			return nil, status.Errorf(codes.NotFound, "%v", err)
		}
		return &pb.SystemActionResponse{Message: fmt.Sprintf("reset rg %d", rgID)}, nil
	default:
		return nil, status.Errorf(codes.InvalidArgument, "unknown action %q", action)
	}
}

func clusterNodeStateToProto19519(s cluster.NodeState) pb.RGNodeState {
	switch s {
	case cluster.StateSecondary:
		return pb.RGNodeState_RG_NODE_STATE_SECONDARY
	case cluster.StatePrimary:
		return pb.RGNodeState_RG_NODE_STATE_PRIMARY
	case cluster.StateSecondaryHold:
		return pb.RGNodeState_RG_NODE_STATE_SECONDARY_HOLD
	case cluster.StateLost:
		return pb.RGNodeState_RG_NODE_STATE_LOST
	case cluster.StateDisabled:
		return pb.RGNodeState_RG_NODE_STATE_DISABLED
	default:
		return pb.RGNodeState_RG_NODE_STATE_UNKNOWN
	}
}

func newTestGRPCCluster19519(cli *realManagerActionClient19519) *grpcCluster {
	return &grpcCluster{
		addr:        "in-process",
		dialTimeout: 5 * time.Second,
		dialFn: func() (clusterActionClient, func(), error) {
			return cli, func() {}, nil
		},
	}
}

func convergedPair19519(t *testing.T, holdReason string) (local, peer *cluster.Manager) {
	t.Helper()
	local, peer = twoNodeManagers12175(t)
	if holdReason != "" {
		local.SetKernelUpgradeHold(holdReason)
	}
	for _, rgID := range []int{0, 1} {
		if holdReason != "" {
			peer.SetGroupStateForTesting(rgID, cluster.StatePrimary)
		}
		local.SetRGReady(rgID, true, nil)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		st := local.HAState()
		ok := st.PeerAlive && len(st.Groups) == 2
		for _, g := range st.Groups {
			if holdReason != "" && (g.PeerState != cluster.StatePrimary || g.LocalState != cluster.StateSecondary) {
				ok = false
			}
			if !g.TakeoverReady || !g.TransferReady {
				ok = false
			}
		}
		if ok {
			return local, peer
		}
		if time.Now().After(deadline) {
			t.Fatalf("pair never converged: %+v", st)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// TestRollingRefusesHeldNodeAndPreservesHold19519 verifies that binary
// runRollingWith, runRollingRollbackWith, and DrainAndConfirm refuse before
// ForceSecondary when a node-global kernel-upgrade election hold is active
// (candidate gate or #5682 unreadable journal) — on current daemons AND across
// the pre-#19519 / pre-#17095 skew windows — and never clear the hold.
func TestRollingRefusesHeldNodeAndPreservesHold19519(t *testing.T) {
	t.Run("forward-rolling-candidate", func(t *testing.T) {
		m, _ := convergedPair19519(t, cluster.KernelUpgradeHoldCandidate)
		cli := &realManagerActionClient19519{m: m, synced: true}
		cl := newTestGRPCCluster19519(cli)
		fs := newFakeSystem(t, "2.0.0")
		r, cfg := testEnv(t, fs)
		seedInitialCurrent(t, r, cfg, "1.0.0")

		err := runRollingWith(r, cl, fastRC())
		if err == nil {
			t.Fatal("runRollingWith succeeded on a kernel-upgrade-held node; want refusal")
		}
		if !strings.Contains(err.Error(), "kernel-upgrade election hold") ||
			!strings.Contains(err.Error(), cluster.KernelUpgradeHoldCandidate) {
			t.Fatalf("error = %v, want kernel-upgrade hold refusal naming candidate reason", err)
		}
		if !m.KernelUpgradeHeld() {
			t.Fatal("runRollingWith cleared kernelUpgradeHold")
		}
		if acts := cli.recordedActions(); len(acts) != 0 {
			t.Fatalf("mutating SystemActions sent on held node: %v", acts)
		}
	})

	t.Run("rollback-rolling-unreadable-journal", func(t *testing.T) {
		m, _ := convergedPair19519(t, cluster.KernelUpgradeHoldUnreadableJournal)
		cli := &realManagerActionClient19519{m: m, synced: true}
		cl := newTestGRPCCluster19519(cli)
		fx := setupRollback(t, "2.0.0", "1.0.0", rollbackV1Snap)

		err := runRollingRollbackWith(fx.r, cl, fastRC(), "")
		if err == nil {
			t.Fatal("runRollingRollbackWith succeeded on a kernel-upgrade-held node; want refusal")
		}
		if !strings.Contains(err.Error(), "kernel-upgrade election hold") ||
			!strings.Contains(err.Error(), cluster.KernelUpgradeHoldUnreadableJournal) {
			t.Fatalf("error = %v, want kernel-upgrade hold refusal naming unreadable-journal reason", err)
		}
		if !m.KernelUpgradeHeld() {
			t.Fatal("runRollingRollbackWith cleared kernelUpgradeHold")
		}
		if acts := cli.recordedActions(); len(acts) != 0 {
			t.Fatalf("mutating SystemActions sent on held node: %v", acts)
		}
	})

	t.Run("kernel-drain-refuses-held", func(t *testing.T) {
		m, _ := convergedPair19519(t, cluster.KernelUpgradeHoldCandidate)
		cli := &realManagerActionClient19519{m: m, synced: true}
		cl := newTestGRPCCluster19519(cli)

		err := DrainAndConfirm(cl, 100*time.Millisecond, false)
		if err == nil {
			t.Fatal("DrainAndConfirm succeeded on a kernel-upgrade-held node; want refusal")
		}
		if !strings.Contains(err.Error(), "kernel-upgrade election hold") {
			t.Fatalf("error = %v, want kernel-upgrade hold refusal", err)
		}
		if !m.KernelUpgradeHeld() {
			t.Fatal("DrainAndConfirm cleared kernelUpgradeHold")
		}
		if acts := cli.recordedActions(); len(acts) != 0 {
			t.Fatalf("mutating SystemActions sent on held node: %v", acts)
		}
	})

	t.Run("skew-old-daemon-held-detected-via-status-fallback", func(t *testing.T) {
		m, _ := convergedPair19519(t, cluster.KernelUpgradeHoldCandidate)
		cli := &realManagerActionClient19519{m: m, synced: true, simulatePre19519Daemon: true}
		cl := newTestGRPCCluster19519(cli)
		fs := newFakeSystem(t, "2.0.0")
		r, cfg := testEnv(t, fs)
		seedInitialCurrent(t, r, cfg, "1.0.0")

		err := runRollingWith(r, cl, fastRC())
		if err == nil {
			t.Fatal("runRollingWith against pre-#19519 held daemon succeeded; want refusal via status fallback")
		}
		if !strings.Contains(err.Error(), cluster.KernelUpgradeHoldCandidate) {
			t.Fatalf("error = %v, want candidate hold reason from status fallback", err)
		}
		if !m.KernelUpgradeHeld() {
			t.Fatal("pre-#19519 skew path cleared kernelUpgradeHold")
		}
		if acts := cli.recordedActions(); len(acts) != 0 {
			t.Fatalf("mutating SystemActions sent on held pre-#19519 daemon: %v", acts)
		}
	})

	t.Run("pre-17095-text-fallback-detects-hold", func(t *testing.T) {
		m, _ := convergedPair19519(t, cluster.KernelUpgradeHoldUnreadableJournal)
		cli := &realManagerActionClient19519{m: m, synced: true, simulatePre17095Daemon: true}
		cl := newTestGRPCCluster19519(cli)

		held, reason, err := cl.KernelUpgradeHeld()
		if err != nil {
			t.Fatalf("KernelUpgradeHeld (pre-#17095 fallback): %v", err)
		}
		if !held || reason != cluster.KernelUpgradeHoldUnreadableJournal {
			t.Fatalf("got held=%v reason=%q, want true/%q", held, reason, cluster.KernelUpgradeHoldUnreadableJournal)
		}
	})

	t.Run("skew-old-daemon-showtext-error-fails-closed", func(t *testing.T) {
		m, _ := convergedPair19519(t, "")
		wantErr := status.Error(codes.Unavailable, "status topic unavailable")
		cli := &realManagerActionClient19519{
			m:                      m,
			synced:                 true,
			simulatePre19519Daemon: true,
			showTextErr:            wantErr,
		}
		cl := newTestGRPCCluster19519(cli)

		held, _, err := cl.KernelUpgradeHeld()
		if err == nil {
			t.Fatalf("KernelUpgradeHeld succeeded despite ShowText failure on pre-#19519 daemon (held=%v)", held)
		}
		if !strings.Contains(err.Error(), "status topic unavailable") {
			t.Fatalf("error = %v, want ShowText failure surfaced", err)
		}
	})

	t.Run("parked-rollback-running-held-daemon-refused-before-cut", func(t *testing.T) {
		for _, state := range []State{StateFlipped, StateRollingBack} {
			t.Run(string(state), func(t *testing.T) {
				m, _ := convergedPair19519(t, cluster.KernelUpgradeHoldCandidate)
				cli := &realManagerActionClient19519{m: m, synced: true}
				cl := newTestGRPCCluster19519(cli)
				fx := setupRollback(t, "2.0.0", "1.0.0", rollbackV1Snap)
				// Seed a parked journal with the unit still running (exe != ""):
				// LocalAllSecondary() returns true on the held daemon, so
				// rollingRollbackNeedsDrain must still enforce the hold gate
				// before RollbackTo or ResetFailover can run.
				if err := fx.r.saveJournal(&Journal{
					State:            state,
					TargetVersion:    "2.0.0",
					PreviousVersion:  "1.0.0",
					DBSnapshotPath:   filepath.Join(fx.cfg.VersionsDir, ".2.0.0.dbsnap"),
					OperatorRollback: state == StateRollingBack,
				}); err != nil {
					t.Fatalf("saveJournal(%s): %v", state, err)
				}
				fx.fs.unitRunning = true

				err := runRollingRollbackWith(fx.r, cl, fastRC(), "")
				if err == nil {
					t.Fatalf("parked %s rollback succeeded on running held daemon; want refusal", state)
				}
				if !strings.Contains(err.Error(), "kernel-upgrade election hold") ||
					!strings.Contains(err.Error(), cluster.KernelUpgradeHoldCandidate) {
					t.Fatalf("error = %v, want kernel-upgrade hold refusal naming candidate reason", err)
				}
				if !m.KernelUpgradeHeld() {
					t.Fatalf("parked %s rollback cleared kernelUpgradeHold", state)
				}
				assertNoDestructiveCalls(t, fx.fs)
				if acts := cli.recordedActions(); len(acts) != 0 {
					t.Fatalf("mutating SystemActions sent on running held parked rollback: %v", acts)
				}
			})
		}
	})

	t.Run("parked-rollback-stopped-unit-still-skips-pre-start-rpcs", func(t *testing.T) {
		fx := setupRollback(t, "2.0.0", "1.0.0", rollbackV1Snap)
		if err := fx.r.saveJournal(&Journal{
			State:           StateFlipped,
			TargetVersion:   "2.0.0",
			PreviousVersion: "1.0.0",
			DBSnapshotPath:  filepath.Join(fx.cfg.VersionsDir, ".2.0.0.dbsnap"),
		}); err != nil {
			t.Fatalf("saveJournal: %v", err)
		}
		fx.fs.unitRunning = false
		cl := &daemonAwareCluster{
			fakeCluster: &fakeCluster{peerAlive: true, synced: true, compatible: true, peerReady: true},
			fs:          fx.fs,
		}
		if err := runRollingRollbackWith(fx.r, cl, fastRC(), ""); err != nil {
			t.Fatalf("stopped parked rollback failed: %v", err)
		}
		if len(cl.preStartCalls) != 0 {
			t.Fatalf("stopped parked rollback made pre-start gRPC calls: %v", cl.preStartCalls)
		}
	})
}

// TestRollingBinaryFailbacksAndRejoinPreserveHold19519 verifies the second
// defense layer: even when a kernel-upgrade hold is already active (or armed on
// daemon bringup after restart), binary ResetFailover / failbackAfterPreStopRefusal
// / binary rejoinAndConfirm NEVER send `cluster-rejoin`, preserve
// kernelUpgradeHold, and never confirm LocalRejoinComplete while held. By
// contrast, RejoinAndConfirm (`xpfd upgrade kernel rejoin`) still sends
// `cluster-rejoin` and clears the hold synchronously.
func TestRollingBinaryFailbacksAndRejoinPreserveHold19519(t *testing.T) {
	t.Run("grpcCluster-ResetFailover-uses-per-RG-reset-and-preserves-hold", func(t *testing.T) {
		m, _ := convergedPair19519(t, "")
		if err := m.ForceSecondary(); err != nil {
			t.Fatalf("setup ForceSecondary: %v", err)
		}
		m.SetKernelUpgradeHold(cluster.KernelUpgradeHoldUnreadableJournal)
		cli := &realManagerActionClient19519{m: m, synced: true}
		cl := newTestGRPCCluster19519(cli)

		if err := cl.ResetFailover(); err != nil {
			t.Fatalf("ResetFailover: %v", err)
		}
		acts := cli.recordedActions()
		want := []string{"cluster-failover-reset:0", "cluster-failover-reset:1"}
		if strings.Join(acts, ",") != strings.Join(want, ",") {
			t.Fatalf("actions = %v, want %v (must never send cluster-rejoin)", acts, want)
		}
		if !m.KernelUpgradeHeld() {
			t.Fatal("grpcCluster.ResetFailover cleared kernelUpgradeHold")
		}
		for _, rg := range m.GroupStates() {
			if rg.ManualFailover {
				t.Errorf("RG %d still has ManualFailover=true after ResetFailover", rg.GroupID)
			}
			if rg.Weight <= 0 {
				t.Errorf("RG %d weight=%d, want restored weight > 0", rg.GroupID, rg.Weight)
			}
		}
		// LocalRejoinComplete must STILL report false while kernelUpgradeHold is set!
		rejoined, err := cl.LocalRejoinComplete()
		if err != nil {
			t.Fatalf("LocalRejoinComplete: %v", err)
		}
		if rejoined {
			t.Fatal("LocalRejoinComplete reported true while kernelUpgradeHold is still active")
		}
	})

	t.Run("failbackAfterPreStopRefusal-preserves-hold-and-does-not-confirm", func(t *testing.T) {
		m, _ := convergedPair19519(t, "")
		if err := m.ForceSecondary(); err != nil {
			t.Fatalf("setup ForceSecondary: %v", err)
		}
		m.SetKernelUpgradeHold(cluster.KernelUpgradeHoldUnreadableJournal)
		cli := &realManagerActionClient19519{m: m, synced: true}
		cl := newTestGRPCCluster19519(cli)

		cause := errors.New("refuse-before-STOP: read kernel journal: corrupt")
		err := failbackAfterPreStopRefusal(cl, cause)
		if err == nil {
			t.Fatal("expected error")
		}
		if strings.Contains(err.Error(), "failback confirmed by per-RG readback") {
			t.Fatalf("falsely claimed failback confirmed while held: %v", err)
		}
		if !strings.Contains(err.Error(), "kernel-upgrade election hold active and preserved") {
			t.Fatalf("error did not report preserved kernel-upgrade hold: %v", err)
		}
		if !m.KernelUpgradeHeld() {
			t.Fatal("failbackAfterPreStopRefusal cleared kernelUpgradeHold")
		}
		for _, a := range cli.recordedActions() {
			if a == "cluster-rejoin" {
				t.Fatalf("failbackAfterPreStopRefusal sent cluster-rejoin: %v", cli.recordedActions())
			}
		}
	})

	t.Run("binary-rejoinAndConfirm-preserves-hold-armed-on-restart", func(t *testing.T) {
		// Models daemon_run_bringup re-arming kernelUpgradeHold after a cut or
		// parked rollback restart: step 7 binary rejoin must NOT send
		// cluster-rejoin and must NOT confirm rejoin while held.
		m, _ := convergedPair19519(t, cluster.KernelUpgradeHoldCandidate)
		cli := &realManagerActionClient19519{m: m, synced: true}
		cl := newTestGRPCCluster19519(cli)

		err := rejoinAndConfirm(cl, 40*time.Millisecond, 5*time.Millisecond, nil, 0)
		if err == nil {
			t.Fatal("binary rejoinAndConfirm succeeded while kernelUpgradeHold was active")
		}
		if !errors.Is(err, errKernelUpgradeHoldPreserved) {
			t.Fatalf("error %v does not wrap errKernelUpgradeHoldPreserved", err)
		}
		if !strings.Contains(err.Error(), "local-rejoined=false") ||
			!strings.Contains(err.Error(), "kernel-upgrade election hold still active and preserved") {
			t.Fatalf("error = %v, want local-rejoined=false and preserved hold note", err)
		}
		if !m.KernelUpgradeHeld() {
			t.Fatal("binary rejoinAndConfirm cleared kernelUpgradeHold")
		}
		for _, a := range cli.recordedActions() {
			if a == "cluster-rejoin" {
				t.Fatalf("binary rejoinAndConfirm sent cluster-rejoin: %v", cli.recordedActions())
			}
		}
	})

	t.Run("step7-preserved-hold-error-does-not-advise-kernel-rejoin", func(t *testing.T) {
		// Models daemon_run_bringup arming kernelUpgradeHold on restart after
		// step 5 StartUnit: step 7 must preserve the hold and must NOT tell the
		// operator to run `xpfd upgrade kernel rejoin` (which clears the hold).
		m, peer := convergedPair19519(t, "")
		cli := &realManagerActionClient19519{m: m, synced: true}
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
		baseSys := r.cfg.Sys
		r.cfg.Sys = &startHoldSystem19519{
			System: baseSys,
			onStart: func() {
				m.SetKernelUpgradeHold(cluster.KernelUpgradeHoldCandidate)
			},
		}

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			defer close(done)
			tick := time.NewTicker(10 * time.Millisecond)
			defer tick.Stop()
			for {
				if m.LocalDrained() {
					peer.SetGroupStateForTesting(0, cluster.StatePrimary)
					peer.SetGroupStateForTesting(1, cluster.StatePrimary)
					return
				}
				select {
				case <-ctx.Done():
					return
				case <-tick.C:
				}
			}
		}()

		rc := fastRC()
		rc.RejoinDeadline = 50 * time.Millisecond
		err := runRollingWith(r, cl, rc)
		cancel()
		<-done
		if err == nil {
			t.Fatal("runRollingWith succeeded despite kernelUpgradeHold armed on restart")
		}
		if strings.Contains(err.Error(), "xpfd upgrade kernel rejoin") {
			t.Fatalf("step-7 preserved-hold error must NOT advise `xpfd upgrade kernel rejoin`: %v", err)
		}
		if !strings.Contains(err.Error(), "kernel-upgrade election hold preserved") ||
			!strings.Contains(err.Error(), "show chassis cluster status") {
			t.Fatalf("step-7 preserved-hold error missing operator guidance: %v", err)
		}
		if !m.KernelUpgradeHeld() {
			t.Fatal("step-7 rejoin cleared kernelUpgradeHold armed on restart")
		}
	})

	t.Run("kernel-RejoinAndConfirm-still-clears-hold-via-cluster-rejoin", func(t *testing.T) {
		m, _ := convergedPair19519(t, cluster.KernelUpgradeHoldCandidate)
		cli := &realManagerActionClient19519{m: m, synced: true}
		cl := newTestGRPCCluster19519(cli)

		if err := RejoinAndConfirm(cl, 500*time.Millisecond); err != nil {
			t.Fatalf("RejoinAndConfirm: %v", err)
		}
		if m.KernelUpgradeHeld() {
			t.Fatal("RejoinAndConfirm did not clear kernelUpgradeHold")
		}
		acts := cli.recordedActions()
		if len(acts) != 1 || acts[0] != "cluster-rejoin" {
			t.Fatalf("RejoinAndConfirm actions = %v, want [cluster-rejoin]", acts)
		}
	})

	t.Run("non-held-rolling-upgrade-and-skew-old-daemon-stay-hitless", func(t *testing.T) {
		for _, oldDaemon := range []bool{false, true} {
			name := "current-daemon"
			if oldDaemon {
				name = "pre-19519-daemon"
			}
			t.Run(name, func(t *testing.T) {
				m, peer := convergedPair19519(t, "")
				cli := &realManagerActionClient19519{
					m:                      m,
					synced:                 true,
					simulatePre19519Daemon: oldDaemon,
				}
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

				// Simulate peer taking primary once local demotes so
				// DrainComplete succeeds naturally on the real cluster pair.
				ctx, cancel := context.WithCancel(context.Background())
				done := make(chan struct{})
				go func() {
					defer close(done)
					tick := time.NewTicker(10 * time.Millisecond)
					defer tick.Stop()
					for {
						if m.LocalDrained() {
							peer.SetGroupStateForTesting(0, cluster.StatePrimary)
							peer.SetGroupStateForTesting(1, cluster.StatePrimary)
							return
						}
						select {
						case <-ctx.Done():
							return
						case <-tick.C:
						}
					}
				}()

				err := runRollingWith(r, cl, fastRC())
				cancel()
				<-done
				if err != nil {
					t.Fatalf("non-held runRollingWith (%s): %v", name, err)
				}
				acts := cli.recordedActions()
				want := []string{"in-service-upgrade", "cluster-failover-reset:0", "cluster-failover-reset:1"}
				if strings.Join(acts, ",") != strings.Join(want, ",") {
					t.Fatalf("actions = %v, want %v", acts, want)
				}
			})
		}
	})
}

type startHoldSystem19519 struct {
	System
	onStart func()
}

func (s *startHoldSystem19519) StartUnit(unit string) error {
	if err := s.System.StartUnit(unit); err != nil {
		return err
	}
	if s.onStart != nil {
		s.onStart()
	}
	return nil
}
