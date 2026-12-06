package upgrade

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
)

// daemonAwareCluster wraps fakeCluster so every local gRPC predicate/action
// fails with connection refused whenever the local systemd unit is stopped
// (!fs.unitRunning) or gRPC is explicitly blocked, matching cluster_cli.go's
// loopback dial to 127.0.0.1:50051 (#19289).
type daemonAwareCluster struct {
	*fakeCluster
	fs             *fakeSystem
	grpcDown       bool
	preStartCalls  []string
	postStartCalls []string
}

func (c *daemonAwareCluster) recordAndCheck(op string) error {
	if !c.fs.unitRunning {
		c.preStartCalls = append(c.preStartCalls, op)
		return errors.New("dial xpfd gRPC 127.0.0.1:50051: connection refused")
	}
	c.postStartCalls = append(c.postStartCalls, op)
	if c.grpcDown {
		return errors.New("dial xpfd gRPC 127.0.0.1:50051: connection refused")
	}
	return nil
}

func (c *daemonAwareCluster) PeerAlive() (bool, error) {
	if err := c.recordAndCheck("PeerAlive"); err != nil {
		return false, err
	}
	return c.fakeCluster.PeerAlive()
}

func (c *daemonAwareCluster) SyncEstablished() (bool, error) {
	if err := c.recordAndCheck("SyncEstablished"); err != nil {
		return false, err
	}
	return c.fakeCluster.SyncEstablished()
}

func (c *daemonAwareCluster) SessionSyncBulkPrimed() (bool, error) {
	if err := c.recordAndCheck("SessionSyncBulkPrimed"); err != nil {
		return false, err
	}
	return c.fakeCluster.SessionSyncBulkPrimed()
}

func (c *daemonAwareCluster) HAProtocolCompatible() (bool, error) {
	if err := c.recordAndCheck("HAProtocolCompatible"); err != nil {
		return false, err
	}
	return c.fakeCluster.HAProtocolCompatible()
}

func (c *daemonAwareCluster) PeerProtocolVersions() (uint16, uint16, uint16, bool, error) {
	if err := c.recordAndCheck("PeerProtocolVersions"); err != nil {
		return 0, 0, 0, false, err
	}
	return c.fakeCluster.PeerProtocolVersions()
}

func (c *daemonAwareCluster) SessionSyncWireCompatible() (bool, string, error) {
	if err := c.recordAndCheck("SessionSyncWireCompatible"); err != nil {
		return false, "", err
	}
	return c.fakeCluster.SessionSyncWireCompatible()
}

func (c *daemonAwareCluster) PeerTakeoverReady() (bool, error) {
	if err := c.recordAndCheck("PeerTakeoverReady"); err != nil {
		return false, err
	}
	return c.fakeCluster.PeerTakeoverReady()
}

func (c *daemonAwareCluster) KernelUpgradeHeld() (bool, string, error) {
	if err := c.recordAndCheck("KernelUpgradeHeld"); err != nil {
		return false, "", err
	}
	return c.fakeCluster.KernelUpgradeHeld()
}

func (c *daemonAwareCluster) ForceSecondary() error {
	if err := c.recordAndCheck("ForceSecondary"); err != nil {
		return err
	}
	return c.fakeCluster.ForceSecondary()
}

func (c *daemonAwareCluster) DrainComplete() (bool, error) {
	if err := c.recordAndCheck("DrainComplete"); err != nil {
		return false, err
	}
	return c.fakeCluster.DrainComplete()
}

func (c *daemonAwareCluster) ResetFailover() error {
	if err := c.recordAndCheck("ResetFailover"); err != nil {
		return err
	}
	return c.fakeCluster.ResetFailover()
}

func (c *daemonAwareCluster) KernelRejoin() error {
	if err := c.recordAndCheck("KernelRejoin"); err != nil {
		return err
	}
	return c.fakeCluster.KernelRejoin()
}

func (c *daemonAwareCluster) LocalPrimary() (bool, error) {
	if err := c.recordAndCheck("LocalPrimary"); err != nil {
		return false, err
	}
	return c.fakeCluster.LocalPrimary()
}

func (c *daemonAwareCluster) LocalAllSecondary() (bool, error) {
	if err := c.recordAndCheck("LocalAllSecondary"); err != nil {
		return false, err
	}
	return c.fakeCluster.LocalAllSecondary()
}

func (c *daemonAwareCluster) LocalRejoinComplete() (bool, error) {
	if err := c.recordAndCheck("LocalRejoinComplete"); err != nil {
		return false, err
	}
	return c.fakeCluster.LocalRejoinComplete()
}

type failingStopSystem19289 struct {
	System
	err  error
	once bool
}

func (s *failingStopSystem19289) StopUnit(unit string) error {
	if s.once {
		s.once = false
		return s.err
	}
	return s.System.StopUnit(unit)
}

func seedParkedHAForwardCut(t *testing.T, mode string) (*Runner, Config, *fakeSystem, string) {
	t.Helper()
	fs := newFakeSystem(t, "2.0.0")
	r, cfg := testEnv(t, fs)
	seedInitialCurrent(t, r, cfg, "1.0.0")
	mkfile(t, cfg.NodeIDPath, "node-0")

	preCutDB := rollbackV1Snap + `{"cut":"pre-upgrade-1.0.0"}`
	mkfile(t, filepath.Join(cfg.ConfigDBDir, "active.json"), preCutDB)

	switch mode {
	case "flip-failed":
		fs.daemonReloadFailOnce = true
	case "start-failed":
		fs.startFailOnce = true
	case "health-failed":
		fs.healthFailVersions["2.0.0"] = true
		fs.healthHook = func() {
			// Model the failed 2.0.0 daemon mutating the live config DB before
			// failing HelperHealthy; rollback must restore the cut-boundary DB.
			mkfile(t, filepath.Join(cfg.ConfigDBDir, "active.json"),
				"#xpf-config-envelope v=2 writer=2.0.0 ast=1 min-reader=2 rollback-fmt=1\n{\"broken\":\"2.0.0\"}")
		}
	default:
		t.Fatalf("unknown seed mode %q", mode)
	}

	forwardCluster := &fakeCluster{
		peerAlive:  true,
		synced:     true,
		compatible: true,
		peerReady:  true,
		drainAfter: 1,
	}
	err := runRollingWith(r, forwardCluster, fastRC())
	if err == nil {
		t.Fatalf("seed(%s): forward runRollingWith unexpectedly succeeded", mode)
	}
	if !strings.Contains(err.Error(), "operator-driven") {
		t.Fatalf("seed(%s): expected HA operator-driven error, got %v", mode, err)
	}
	if forwardCluster.resetCalled {
		t.Fatalf("seed(%s): forward cut must keep node held secondary on post-STOP failure", mode)
	}
	fs.healthHook = nil
	fs.calls = nil
	return r, cfg, fs, preCutDB
}

func assertJournalAdoptedOnStopHook(t *testing.T, r *Runner, fs *fakeSystem, wantFrom, wantTo string) *bool {
	t.Helper()
	sawRollingBack := false
	fs.stopHook = func() {
		j, err := r.loadJournal()
		if err != nil {
			t.Errorf("loadJournal at StopUnit: %v", err)
			return
		}
		if j.State != StateRollingBack || !j.OperatorRollback ||
			j.TargetVersion != wantFrom || j.PreviousVersion != wantTo || j.DBSnapshotPath == "" {
			t.Errorf("journal at StopUnit = %+v, want adopted ROLLINGBACK OperatorRollback=true %s -> %s with DBSnapshotPath",
				j, wantFrom, wantTo)
			return
		}
		sawRollingBack = true
	}
	return &sawRollingBack
}

// TestLocalAllSecondaryFromStateFailClosed pins the typed fail-closed passive
// predicate used by rollingRollbackNeedsDrain: only explicit passive states
// (DISABLED, or local SECONDARY/SECONDARY_HOLD with peer PRIMARY) under a live
// peer and non-empty RG set return true; nil, dead peer, empty RGs, UNKNOWN,
// LOST, PRIMARY, or non-primary peer all return false.
func TestLocalAllSecondaryFromStateFailClosed(t *testing.T) {
	rg := func(id int32, local, peer pb.RGNodeState) *pb.ClusterRGState {
		return &pb.ClusterRGState{Id: id, LocalState: local, PeerState: peer}
	}
	cases := []struct {
		name string
		st   *pb.GetClusterHAStateResponse
		want bool
	}{
		{name: "nil", st: nil, want: false},
		{name: "dead-peer", st: &pb.GetClusterHAStateResponse{
			PeerAlive:        false,
			RedundancyGroups: []*pb.ClusterRGState{rg(0, pb.RGNodeState_RG_NODE_STATE_SECONDARY, pb.RGNodeState_RG_NODE_STATE_PRIMARY)},
		}, want: false},
		{name: "empty-rgs", st: &pb.GetClusterHAStateResponse{PeerAlive: true}, want: false},
		{name: "unknown-local-state", st: &pb.GetClusterHAStateResponse{
			PeerAlive:        true,
			RedundancyGroups: []*pb.ClusterRGState{rg(0, pb.RGNodeState_RG_NODE_STATE_UNKNOWN, pb.RGNodeState_RG_NODE_STATE_PRIMARY)},
		}, want: false},
		{name: "lost-local-state", st: &pb.GetClusterHAStateResponse{
			PeerAlive:        true,
			RedundancyGroups: []*pb.ClusterRGState{rg(0, pb.RGNodeState_RG_NODE_STATE_LOST, pb.RGNodeState_RG_NODE_STATE_PRIMARY)},
		}, want: false},
		{name: "primary-local-state", st: &pb.GetClusterHAStateResponse{
			PeerAlive:        true,
			RedundancyGroups: []*pb.ClusterRGState{rg(0, pb.RGNodeState_RG_NODE_STATE_PRIMARY, pb.RGNodeState_RG_NODE_STATE_SECONDARY)},
		}, want: false},
		{name: "peer-not-primary", st: &pb.GetClusterHAStateResponse{
			PeerAlive:        true,
			RedundancyGroups: []*pb.ClusterRGState{rg(0, pb.RGNodeState_RG_NODE_STATE_SECONDARY, pb.RGNodeState_RG_NODE_STATE_UNKNOWN)},
		}, want: false},
		{name: "secondary-hold-and-disabled-unsynced-peer-primary", st: &pb.GetClusterHAStateResponse{
			PeerAlive:       true,
			SyncEstablished: false,
			RedundancyGroups: []*pb.ClusterRGState{
				rg(0, pb.RGNodeState_RG_NODE_STATE_SECONDARY, pb.RGNodeState_RG_NODE_STATE_PRIMARY),
				rg(1, pb.RGNodeState_RG_NODE_STATE_SECONDARY_HOLD, pb.RGNodeState_RG_NODE_STATE_PRIMARY),
				rg(2, pb.RGNodeState_RG_NODE_STATE_DISABLED, pb.RGNodeState_RG_NODE_STATE_DISABLED),
			},
		}, want: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := localAllSecondaryFromState(tc.st); got != tc.want {
				t.Errorf("localAllSecondaryFromState(%s) = %v, want %v", tc.name, got, tc.want)
			}
		})
	}
}

// TestRollingRollback_AdoptsParkedFlippedHealthFailure drives runRollingWith
// into an HA HelperHealthy failure (StateFlipped, broken 2.0.0 running as
// confirmed secondary with sync broken, live DB mutated by 2.0.0), then
// invokes runRollingRollbackWith and verifies the forward journal is adopted
// into StateRollingBack, PreviousVersion and cut-boundary DB snapshot are
// restored, journal is cleared, and rejoin completes.
func TestRollingRollback_AdoptsParkedFlippedHealthFailure(t *testing.T) {
	r, cfg, fs, preCutDB := seedParkedHAForwardCut(t, "health-failed")
	j, err := r.loadJournal()
	if err != nil || j.State != StateFlipped {
		t.Fatalf("seed journal = %+v err=%v, want StateFlipped", j, err)
	}
	if !fs.unitRunning {
		t.Fatal("seed: expected broken 2.0.0 daemon process running after StartUnit")
	}

	sawAdopted := assertJournalAdoptedOnStopHook(t, r, fs, "2.0.0", "1.0.0")
	cl := &daemonAwareCluster{
		fakeCluster: &fakeCluster{
			peerAlive:    true,
			synced:       false, // broken 2.0.0 helper never established session sync
			compatible:   true,
			peerReady:    true,
			allSecondary: true, // peer explicitly owns all RGs; local is secondary
			drainAfter:   1,
		},
		fs: fs,
	}
	// Once rollback starts 1.0.0 and confirms health, session sync recovers.
	fs.healthHook = func() {
		cl.synced = true
	}

	if err := runRollingRollbackWith(r, cl, fastRC(), ""); err != nil {
		t.Fatalf("runRollingRollbackWith on parked FLIPPED journal: %v", err)
	}
	if !*sawAdopted {
		t.Error("forward journal was not adopted into ROLLINGBACK before StopUnit")
	}
	if got := currentTarget(t, cfg); got != "1.0.0" {
		t.Errorf("current -> %q, want 1.0.0", got)
	}
	if !strings.Contains(fs.dropinContent, filepath.Join(cfg.VersionsDir, "1.0.0", "xpfd")) {
		t.Errorf("drop-in does not pin 1.0.0: %q", fs.dropinContent)
	}
	liveDB, err := os.ReadFile(filepath.Join(cfg.ConfigDBDir, "active.json"))
	if err != nil || string(liveDB) != preCutDB {
		t.Errorf("live DB = %q err=%v, want pre-cut snapshot %q", liveDB, err, preCutDB)
	}
	oldDB, err := os.ReadFile(filepath.Join(cfg.ConfigDBDir+".old", "active.json"))
	if err != nil || !strings.Contains(string(oldDB), `"broken":"2.0.0"`) {
		t.Errorf("retained .old DB = %q err=%v, want failed 2.0.0 DB", oldDB, err)
	}
	if _, err := os.Stat(cfg.JournalPath); !os.IsNotExist(err) {
		t.Errorf("journal not cleared after rollback completion (err=%v)", err)
	}
	if cl.forced {
		t.Error("ForceSecondary should not run when parked FLIPPED daemon is already confirmed secondary")
	}
	if !cl.resetCalled || cl.rejoinChecks == 0 {
		t.Errorf("rejoin did not complete: resetCalled=%v rejoinChecks=%d", cl.resetCalled, cl.rejoinChecks)
	}
}

// TestRollingRollback_RunningDaemonGRPCErrorRefusesFailClosed pins that when
// the daemon process is still running (exe != "") and local gRPC returns an
// error, runRollingRollbackWith FAILS CLOSED instead of stopping an
// uninspected running daemon that may be forwarding primary traffic. Once the
// operator explicitly stops the wedged unit, re-running succeeds immediately.
func TestRollingRollback_RunningDaemonGRPCErrorRefusesFailClosed(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(t *testing.T) (*Runner, Config, *fakeSystem, string)
	}{
		{
			name: "parked-flipped",
			setup: func(t *testing.T) (*Runner, Config, *fakeSystem, string) {
				return seedParkedHAForwardCut(t, "health-failed")
			},
		},
		{
			name: "running-rollingback",
			setup: func(t *testing.T) (*Runner, Config, *fakeSystem, string) {
				r, cfg, fs, preCutDB := seedParkedHAForwardCut(t, "health-failed")
				j, err := r.loadJournal()
				if err != nil {
					t.Fatal(err)
				}
				j.State = StateRollingBack
				j.OperatorRollback = true
				if err := r.saveJournal(j); err != nil {
					t.Fatal(err)
				}
				return r, cfg, fs, preCutDB
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, cfg, fs, preCutDB := tc.setup(t)
			cl := &daemonAwareCluster{
				fakeCluster: &fakeCluster{
					peerAlive:    true,
					synced:       true,
					compatible:   true,
					peerReady:    true,
					allSecondary: true,
					drainAfter:   1,
				},
				fs:       fs,
				grpcDown: true,
			}
			err := runRollingRollbackWith(r, cl, fastRC(), "")
			if err == nil || !strings.Contains(err.Error(), "systemctl stop xpfd.service") {
				t.Fatalf("running daemon with gRPC error: want fail-closed refusal with systemctl stop guidance, got %v", err)
			}
			assertNoDestructiveCalls(t, fs)
			if cl.forced {
				t.Error("ForceSecondary should not run on gRPC refusal")
			}

			// Operator verifies peer ownership and stops the wedged unit; now
			// exe=="" and re-running adopts/resumes cleanly without pre-start RPCs.
			if err := fs.StopUnit(cfg.Unit); err != nil {
				t.Fatal(err)
			}
			fs.calls = nil
			cl.grpcDown = false
			cl.preStartCalls = nil
			if err := runRollingRollbackWith(r, cl, fastRC(), ""); err != nil {
				t.Fatalf("re-run after operator stopped wedged unit: %v", err)
			}
			if len(cl.preStartCalls) != 0 {
				t.Errorf("unexpected gRPC calls while unit stopped: %v", cl.preStartCalls)
			}
			if got := currentTarget(t, cfg); got != "1.0.0" {
				t.Errorf("current -> %q, want 1.0.0", got)
			}
			liveDB, err := os.ReadFile(filepath.Join(cfg.ConfigDBDir, "active.json"))
			if err != nil || string(liveDB) != preCutDB {
				t.Errorf("live DB = %q err=%v, want pre-cut snapshot %q", liveDB, err, preCutDB)
			}
		})
	}
}

// TestRollingRollback_RunningDaemonUnprovenPassiveRequiresDrain pins that a
// running parked daemon with localPri=false but unproven passive state
// (allSecondary=false, modeling empty or UNKNOWN RG state) does NOT skip
// pre-demotion preflight/drain.
func TestRollingRollback_RunningDaemonUnprovenPassiveRequiresDrain(t *testing.T) {
	t.Run("peer-dead-refuses", func(t *testing.T) {
		r, _, fs, _ := seedParkedHAForwardCut(t, "health-failed")
		cl := &fakeCluster{
			peerAlive:    false,
			synced:       true,
			compatible:   true,
			peerReady:    true,
			localPri:     false,
			allSecondary: false, // empty/UNKNOWN RG set
			drainAfter:   1,
		}
		err := runRollingRollbackWith(r, cl, fastRC(), "")
		if err == nil || !strings.Contains(err.Error(), "peer is not alive") {
			t.Fatalf("expected peer-dead refusal when passive state is unproven, got %v", err)
		}
		assertNoDestructiveCalls(t, fs)
	})

	t.Run("peer-healthy-drains-first", func(t *testing.T) {
		r, cfg, fs, _ := seedParkedHAForwardCut(t, "health-failed")
		cl := &fakeCluster{
			peerAlive:    true,
			synced:       true,
			compatible:   true,
			peerReady:    true,
			localPri:     false,
			allSecondary: false, // empty/UNKNOWN RG set
			drainAfter:   2,
		}
		if err := runRollingRollbackWith(r, cl, fastRC(), ""); err != nil {
			t.Fatalf("runRollingRollbackWith with unproven passive + healthy peer: %v", err)
		}
		if !cl.forced || cl.drainPolls < 2 {
			t.Errorf("expected full pre-demotion drain when passive state unproven: forced=%v drainPolls=%d", cl.forced, cl.drainPolls)
		}
		if got := currentTarget(t, cfg); got != "1.0.0" {
			t.Errorf("current -> %q, want 1.0.0", got)
		}
		_ = fs
	})
}

// TestRollingRollback_AdoptsParkedStoppedFlipFailure drives runRollingWith
// into a post-STOP flip failure (StateStopped, unit stopped, local gRPC
// unreachable), then invokes runRollingRollbackWith (both bare and with
// explicit matching --target) and asserts ZERO pre-rollback gRPC calls run
// while the unit is stopped, PreviousVersion and DB snapshot are restored,
// journal is cleared, and rejoin completes.
func TestRollingRollback_AdoptsParkedStoppedFlipFailure(t *testing.T) {
	for _, target := range []string{"", "1.0.0"} {
		name := "default-target"
		if target != "" {
			name = "explicit-matching-target"
		}
		t.Run(name, func(t *testing.T) {
			r, cfg, fs, preCutDB := seedParkedHAForwardCut(t, "flip-failed")
			j, err := r.loadJournal()
			if err != nil || j.State != StateStopped {
				t.Fatalf("seed journal = %+v err=%v, want StateStopped", j, err)
			}
			if fs.unitRunning {
				t.Fatal("seed: expected unit stopped after HA flip failure")
			}

			sawAdopted := assertJournalAdoptedOnStopHook(t, r, fs, "2.0.0", "1.0.0")
			cl := &daemonAwareCluster{
				fakeCluster: &fakeCluster{
					peerAlive:    true,
					synced:       true,
					compatible:   true,
					peerReady:    true,
					drainAfter:   1,
					syncErrPolls: 2, // exercises transient post-start SyncEstablished errors across polls 2..3
				},
				fs: fs,
			}

			if err := runRollingRollbackWith(r, cl, fastRC(), target); err != nil {
				t.Fatalf("runRollingRollbackWith on parked STOPPED journal (target=%q): %v", target, err)
			}
			if !*sawAdopted {
				t.Error("forward journal was not adopted into ROLLINGBACK before StopUnit")
			}
			if len(cl.preStartCalls) != 0 {
				t.Errorf("local gRPC called while unit was stopped: %v", cl.preStartCalls)
			}
			if got := currentTarget(t, cfg); got != "1.0.0" {
				t.Errorf("current -> %q, want 1.0.0", got)
			}
			if !fs.unitRunning {
				t.Error("unit not running after rollback")
			}
			liveDB, err := os.ReadFile(filepath.Join(cfg.ConfigDBDir, "active.json"))
			if err != nil || string(liveDB) != preCutDB {
				t.Errorf("live DB = %q err=%v, want pre-cut snapshot %q", liveDB, err, preCutDB)
			}
			if _, err := os.Stat(cfg.JournalPath); !os.IsNotExist(err) {
				t.Errorf("journal not cleared after rollback completion (err=%v)", err)
			}
			if cl.forced {
				t.Error("ForceSecondary should not run on stopped unit")
			}
			if !cl.resetCalled || cl.rejoinChecks == 0 {
				t.Errorf("rejoin did not complete: resetCalled=%v rejoinChecks=%d", cl.resetCalled, cl.rejoinChecks)
			}
		})
	}
}

// TestRollingRollback_AdoptsParkedFlippedStartFailure drives runRollingWith
// into a StartUnit failure (StateFlipped, unit stopped, local gRPC
// unreachable) and verifies runRollingRollbackWith adopts and recovers without
// dialing the dead local daemon pre-rollback.
func TestRollingRollback_AdoptsParkedFlippedStartFailure(t *testing.T) {
	r, cfg, fs, preCutDB := seedParkedHAForwardCut(t, "start-failed")
	j, err := r.loadJournal()
	if err != nil || j.State != StateFlipped {
		t.Fatalf("seed journal = %+v err=%v, want StateFlipped", j, err)
	}
	if fs.unitRunning {
		t.Fatal("seed: expected unit stopped after HA StartUnit failure")
	}

	sawAdopted := assertJournalAdoptedOnStopHook(t, r, fs, "2.0.0", "1.0.0")
	cl := &daemonAwareCluster{
		fakeCluster: &fakeCluster{
			peerAlive:  true,
			synced:     true,
			compatible: true,
			peerReady:  true,
			drainAfter: 1,
		},
		fs: fs,
	}

	if err := runRollingRollbackWith(r, cl, fastRC(), ""); err != nil {
		t.Fatalf("runRollingRollbackWith on parked FLIPPED/unit-down journal: %v", err)
	}
	if !*sawAdopted {
		t.Error("forward journal was not adopted into ROLLINGBACK before StopUnit")
	}
	if len(cl.preStartCalls) != 0 {
		t.Errorf("local gRPC called while unit was stopped: %v", cl.preStartCalls)
	}
	if got := currentTarget(t, cfg); got != "1.0.0" {
		t.Errorf("current -> %q, want 1.0.0", got)
	}
	liveDB, err := os.ReadFile(filepath.Join(cfg.ConfigDBDir, "active.json"))
	if err != nil || string(liveDB) != preCutDB {
		t.Errorf("live DB = %q err=%v, want pre-cut snapshot %q", liveDB, err, preCutDB)
	}
	if _, err := os.Stat(cfg.JournalPath); !os.IsNotExist(err) {
		t.Errorf("journal not cleared (err=%v)", err)
	}
	if !cl.resetCalled || cl.rejoinChecks == 0 {
		t.Errorf("rejoin did not complete: resetCalled=%v rejoinChecks=%d", cl.resetCalled, cl.rejoinChecks)
	}
}

// TestRollingRollback_ParkedStoppedRestartedPreviousStillDrains verifies that
// if a node with a parked STOPPED journal was restarted onto PreviousVersion
// (1.0.0), runRollingRollbackWith runs the full pre-demotion preflight and
// drain — refusing when the peer is dead and draining even if allSecondary is
// true.
func TestRollingRollback_ParkedStoppedRestartedPreviousStillDrains(t *testing.T) {
	t.Run("peer-dead-refuses-without-stopping", func(t *testing.T) {
		r, _, fs, _ := seedParkedHAForwardCut(t, "flip-failed")
		fs.unitRunning = true
		fs.runningUnitExe = filepath.Join(r.versionDir("1.0.0"), "xpfd")
		cl := &fakeCluster{peerAlive: false, synced: true, compatible: true, peerReady: true, localPri: true, drainAfter: 1}
		err := runRollingRollbackWith(r, cl, fastRC(), "")
		if err == nil || !strings.Contains(err.Error(), "peer is not alive") {
			t.Fatalf("expected peer-dead refusal for restarted previous version, got %v", err)
		}
		assertNoDestructiveCalls(t, fs)
		if cl.forced {
			t.Error("ForceSecondary ran despite dead peer")
		}
	})

	t.Run("peer-healthy-drains-even-when-secondary", func(t *testing.T) {
		r, cfg, fs, _ := seedParkedHAForwardCut(t, "flip-failed")
		fs.unitRunning = true
		fs.runningUnitExe = filepath.Join(r.versionDir("1.0.0"), "xpfd")
		cl := &fakeCluster{peerAlive: true, synced: true, compatible: true, peerReady: true, allSecondary: true, drainAfter: 2}
		if err := runRollingRollbackWith(r, cl, fastRC(), ""); err != nil {
			t.Fatalf("runRollingRollbackWith for restarted previous version: %v", err)
		}
		if !cl.forced {
			t.Error("ForceSecondary did not run for STOPPED journal with restarted PreviousVersion")
		}
		if cl.drainPolls < 2 {
			t.Errorf("DrainComplete polled %d times, want >=2", cl.drainPolls)
		}
		if got := currentTarget(t, cfg); got != "1.0.0" {
			t.Errorf("current -> %q, want 1.0.0", got)
		}
	})
}

// TestRollingRollback_RunningRollingBackResumeSecondaryUnsynced covers the two
// running-daemon mid-rollback resume traces:
//   - post-adoption StopUnit failure retry (broken 2.0.0 still running as
//     confirmed secondary with SyncEstablished=false);
//   - post-StartUnit HelperHealthy failure retry (1.0.0 running as confirmed
//     secondary with SyncEstablished=false until helper recovers).
func TestRollingRollback_RunningRollingBackResumeSecondaryUnsynced(t *testing.T) {
	t.Run("post-adoption-stop-failure-retry", func(t *testing.T) {
		r, cfg, fs, preCutDB := seedParkedHAForwardCut(t, "health-failed")
		stopErr := errors.New("transient systemctl stop failure")
		r.cfg.Sys = &failingStopSystem19289{System: fs, err: stopErr, once: true}

		cl := &daemonAwareCluster{
			fakeCluster: &fakeCluster{
				peerAlive:    true,
				synced:       false,
				compatible:   true,
				peerReady:    true,
				allSecondary: true,
				drainAfter:   1,
			},
			fs: fs,
		}
		// Attempt 1 adopts StateFlipped -> StateRollingBack and fails StopUnit,
		// leaving broken 2.0.0 running and unsynced.
		if err := runRollingRollbackWith(r, cl, fastRC(), ""); !errors.Is(err, stopErr) {
			t.Fatalf("attempt 1: want StopUnit error, got %v", err)
		}
		j, err := r.loadJournal()
		if err != nil || j.State != StateRollingBack || !j.OperatorRollback || j.RollbackDBRestored {
			t.Fatalf("attempt 1 journal = %+v err=%v, want ROLLINGBACK OperatorRollback=true RollbackDBRestored=false", j, err)
		}
		if !fs.unitRunning {
			t.Fatal("attempt 1: expected 2.0.0 still running after StopUnit failure")
		}

		// Attempt 2 resumes StateRollingBack while 2.0.0 is still running as
		// confirmed secondary (synced=false), without wedging on SyncEstablished.
		fs.healthHook = func() { cl.synced = true }
		if err := runRollingRollbackWith(r, cl, fastRC(), ""); err != nil {
			t.Fatalf("attempt 2 (resume running ROLLINGBACK): %v", err)
		}
		if got := currentTarget(t, cfg); got != "1.0.0" {
			t.Errorf("current -> %q, want 1.0.0", got)
		}
		liveDB, err := os.ReadFile(filepath.Join(cfg.ConfigDBDir, "active.json"))
		if err != nil || string(liveDB) != preCutDB {
			t.Errorf("live DB = %q err=%v, want pre-cut snapshot %q", liveDB, err, preCutDB)
		}
		if !cl.resetCalled || cl.rejoinChecks == 0 {
			t.Errorf("rejoin did not complete: resetCalled=%v rejoinChecks=%d", cl.resetCalled, cl.rejoinChecks)
		}
	})

	t.Run("post-start-health-failure-retry", func(t *testing.T) {
		r, cfg, fs, preCutDB := seedParkedHAForwardCut(t, "health-failed")
		fs.healthFailVersions["1.0.0"] = true

		cl := &daemonAwareCluster{
			fakeCluster: &fakeCluster{
				peerAlive:    true,
				synced:       false,
				compatible:   true,
				peerReady:    true,
				allSecondary: true,
				drainAfter:   1,
			},
			fs: fs,
		}
		// Attempt 1 adopts StateFlipped, restores DB, flips & starts 1.0.0,
		// then fails HelperHealthy(1.0.0) while 1.0.0 runs as secondary/unsynced.
		if err := runRollingRollbackWith(r, cl, fastRC(), ""); err == nil || !strings.Contains(err.Error(), "helper health") {
			t.Fatalf("attempt 1: want HelperHealthy failure, got %v", err)
		}
		j, err := r.loadJournal()
		if err != nil || j.State != StateRollingBack || !j.RollbackDBRestored {
			t.Fatalf("attempt 1 journal = %+v err=%v, want ROLLINGBACK RollbackDBRestored=true", j, err)
		}
		if !fs.unitRunning || !r.exeMatchesVersion(fs.runningUnitExe, "1.0.0") {
			t.Fatalf("attempt 1: expected 1.0.0 running, unitRunning=%v exe=%q", fs.unitRunning, fs.runningUnitExe)
		}

		// Helper recovers; attempt 2 resumes running ROLLINGBACK without
		// wedging on SyncEstablished, takes the #16529 no-stop fast path, and
		// completes sync + rejoin.
		fs.healthFailVersions["1.0.0"] = false
		fs.calls = nil
		fs.healthHook = func() { cl.synced = true }
		if err := runRollingRollbackWith(r, cl, fastRC(), ""); err != nil {
			t.Fatalf("attempt 2 (resume post-start ROLLINGBACK): %v", err)
		}
		assertNoStop16529(t, fs)
		liveDB, err := os.ReadFile(filepath.Join(cfg.ConfigDBDir, "active.json"))
		if err != nil || string(liveDB) != preCutDB {
			t.Errorf("live DB = %q err=%v, want pre-cut snapshot %q", liveDB, err, preCutDB)
		}
		if _, err := os.Stat(cfg.JournalPath); !os.IsNotExist(err) {
			t.Errorf("journal not cleared (err=%v)", err)
		}
		if !cl.resetCalled || cl.rejoinChecks == 0 {
			t.Errorf("rejoin did not complete: resetCalled=%v rejoinChecks=%d", cl.resetCalled, cl.rejoinChecks)
		}
	})
}

// TestExecuteRollback_FastPathRejectsStaleFromVersionAndHonoursSignal pins the
// executeRollback fast-path invariants: a stale process still running
// plan.fromVersion cannot satisfy the no-stop fast path, and a genuine
// plan.toVersion fast-path completion still honours a pending deferred signal.
func TestExecuteRollback_FastPathRejectsStaleFromVersionAndHonoursSignal(t *testing.T) {
	t.Run("stale-from-version-restarts", func(t *testing.T) {
		fx := setupRollback(t, "2.0.0", "1.0.0", rollbackV1Snap)
		snapDir := filepath.Join(fx.cfg.VersionsDir, ".2.0.0.dbsnap")
		must(t, fx.r.restoreDBSnapshotRetainOld(snapDir))
		must(t, fx.r.flip("1.0.0"))
		// Stale process is still executing plan.fromVersion (2.0.0).
		fx.fs.unitRunning = true
		fx.fs.runningUnitExe = filepath.Join(fx.cfg.VersionsDir, "2.0.0", "xpfd")
		must(t, fx.r.saveJournal(&Journal{
			TargetVersion:      "2.0.0",
			PreviousVersion:    "1.0.0",
			State:              StateRollingBack,
			DBSnapshotPath:     snapDir,
			AdvancedStateFloor: true,
			OperatorRollback:   true,
			RollbackDBRestored: true,
		}))
		fx.fs.calls = nil
		if err := fx.r.RollbackTo("1.0.0", RollbackOptions{}); err != nil {
			t.Fatalf("RollbackTo with stale fromVersion process: %v", err)
		}
		sawStop, sawStart := false, false
		for _, c := range fx.fs.calls {
			if c == "stop" {
				sawStop = true
			}
			if c == "start" {
				sawStart = true
			}
		}
		if !sawStop || !sawStart {
			t.Errorf("stale fromVersion process bypassed stop/start (calls=%v)", fx.fs.calls)
		}
	})

	t.Run("fast-path-honours-deferred-signal", func(t *testing.T) {
		fx := setupRollback(t, "2.0.0", "1.0.0", rollbackV1Snap)
		snapDir := filepath.Join(fx.cfg.VersionsDir, ".2.0.0.dbsnap")
		must(t, fx.r.restoreDBSnapshotRetainOld(snapDir))
		must(t, fx.r.flip("1.0.0"))
		fx.fs.unitRunning = true
		fx.fs.runningUnitExe = filepath.Join(fx.cfg.VersionsDir, "1.0.0", "xpfd")
		must(t, fx.r.saveJournal(&Journal{
			TargetVersion:      "2.0.0",
			PreviousVersion:    "1.0.0",
			State:              StateRollingBack,
			DBSnapshotPath:     snapDir,
			AdvancedStateFloor: true,
			OperatorRollback:   true,
			RollbackDBRestored: true,
		}))
		g, stop := InstallSignalGuard(nil)
		defer stop()
		g.DeliverForTest(syscall.SIGINT)
		fx.fs.calls = nil

		err := fx.r.RollbackTo("1.0.0", RollbackOptions{SignalGuard: g})
		var committedDeferred *rollbackCommittedDeferredError
		if !errors.As(err, &committedDeferred) {
			t.Fatalf("fast-path resume with pending SIGINT: want *rollbackCommittedDeferredError, got %v", err)
		}
		assertNoStop16529(t, fx.fs)
		if _, serr := os.Stat(fx.cfg.JournalPath); !os.IsNotExist(serr) {
			t.Errorf("journal not cleared on fast-path completion (err=%v)", serr)
		}
	})
}

// TestRollingRollback_ParkedMismatchedTargetRefusesFailClosed pins that an
// explicit --target that does not match the parked journal's PreviousVersion
// is rejected fail-closed with zero mutations or RPCs.
func TestRollingRollback_ParkedMismatchedTargetRefusesFailClosed(t *testing.T) {
	for _, tc := range []struct {
		name      string
		mode      string
		wantState State
	}{
		{name: "stopped", mode: "flip-failed", wantState: StateStopped},
		{name: "flipped", mode: "health-failed", wantState: StateFlipped},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, cfg, fs, _ := seedParkedHAForwardCut(t, tc.mode)
			writeCompleteVersionDir(t, cfg, "0.9.0")
			cl := &daemonAwareCluster{
				fakeCluster: &fakeCluster{peerAlive: true, synced: true, compatible: true, peerReady: true},
				fs:          fs,
			}
			err := runRollingRollbackWith(r, cl, fastRC(), "0.9.0")
			if err == nil || !strings.Contains(err.Error(), "1.0.0") || !strings.Contains(err.Error(), "0.9.0") {
				t.Fatalf("expected mismatched-target refusal naming 1.0.0 and 0.9.0, got %v", err)
			}
			assertNoDestructiveCalls(t, fs)
			if len(cl.preStartCalls) != 0 || len(cl.postStartCalls) != 0 {
				t.Errorf("unexpected cluster RPCs on target mismatch: pre=%v post=%v", cl.preStartCalls, cl.postStartCalls)
			}
			j, jerr := r.loadJournal()
			if jerr != nil || j.State != tc.wantState {
				t.Errorf("journal mutated on refusal: %+v err=%v, want %s", j, jerr, tc.wantState)
			}
		})
	}
}

// TestRollingRollback_NonParkedStatesStillRefusedFailClosed ensures adopting
// STOPPED/FLIPPED does not weaken the fail-closed guard for pre-STOP,
// post-START, or unknown forward journal states.
func TestRollingRollback_NonParkedStatesStillRefusedFailClosed(t *testing.T) {
	states := []State{
		StateStaged,
		StatePreflight,
		StateCopied,
		StateVerified,
		StateStarted,
		StateCommitted,
		State("UNKNOWN_STATE"),
	}
	for _, st := range states {
		t.Run(string(st), func(t *testing.T) {
			fx := setupRollback(t, "2.0.0", "1.0.0", rollbackV1Snap)
			snapDir := filepath.Join(fx.cfg.VersionsDir, ".2.0.0.dbsnap")
			j := &Journal{
				TargetVersion:      "2.0.0",
				PreviousVersion:    "1.0.0",
				DBSnapshotPath:     snapDir,
				AdvancedStateFloor: true,
				State:              st,
			}
			if err := fx.r.saveJournal(j); err != nil {
				t.Fatal(err)
			}
			cl := &fakeCluster{peerAlive: true, synced: true, compatible: true, peerReady: true, drainAfter: 1}
			err := runRollingRollbackWith(fx.r, cl, fastRC(), "")
			if err == nil || !strings.Contains(err.Error(), "refusing while upgrade journal is in-flight") {
				t.Fatalf("state %s: want in-flight refusal, got %v", st, err)
			}
			if cl.forced {
				t.Errorf("state %s: ForceSecondary called despite in-flight refusal", st)
			}
			assertNoDestructiveCalls(t, fx.fs)
		})
	}
}

// TestRollbackTo_StandaloneStillRefusesParkedForwardStates confirms bare
// standalone RollbackTo (ClusterCoordinated=false) still refuses both STOPPED
// and FLIPPED forward journals.
func TestRollbackTo_StandaloneStillRefusesParkedForwardStates(t *testing.T) {
	for _, st := range []State{StateStopped, StateFlipped} {
		t.Run(string(st), func(t *testing.T) {
			fx := setupRollback(t, "2.0.0", "1.0.0", rollbackV1Snap)
			j := &Journal{
				TargetVersion:      "2.0.0",
				PreviousVersion:    "1.0.0",
				DBSnapshotPath:     filepath.Join(fx.cfg.VersionsDir, ".2.0.0.dbsnap"),
				AdvancedStateFloor: true,
				State:              st,
			}
			if err := fx.r.saveJournal(j); err != nil {
				t.Fatal(err)
			}
			err := fx.r.RollbackTo("", RollbackOptions{})
			if err == nil || !strings.Contains(err.Error(), "refusing while upgrade journal is in-flight") {
				t.Fatalf("standalone RollbackTo on %s: want in-flight refusal, got %v", st, err)
			}
			assertNoDestructiveCalls(t, fx.fs)
		})
	}
}

// TestRollingRollback_ParkedInvalidJournalRefusesFailClosed checks fail-closed
// guards for parked journals missing PreviousVersion, missing DB snapshot,
// carrying unsafe version segments, or failing envelope compatibility.
func TestRollingRollback_ParkedInvalidJournalRefusesFailClosed(t *testing.T) {
	t.Run("empty-previous-version", func(t *testing.T) {
		fx := setupRollback(t, "2.0.0", "1.0.0", rollbackV1Snap)
		if err := fx.r.saveJournal(&Journal{
			TargetVersion:  "2.0.0",
			DBSnapshotPath: filepath.Join(fx.cfg.VersionsDir, ".2.0.0.dbsnap"),
			State:          StateStopped,
		}); err != nil {
			t.Fatal(err)
		}
		cl := &fakeCluster{peerAlive: true, synced: true, compatible: true, peerReady: true}
		if err := runRollingRollbackWith(fx.r, cl, fastRC(), ""); err == nil || !strings.Contains(err.Error(), "missing source or previous version") {
			t.Fatalf("want missing previous version refusal, got %v", err)
		}
		assertNoDestructiveCalls(t, fx.fs)
	})

	t.Run("missing-db-snapshot", func(t *testing.T) {
		r, cfg, fs, _ := seedParkedHAForwardCut(t, "flip-failed")
		if err := os.RemoveAll(filepath.Join(cfg.VersionsDir, ".2.0.0.dbsnap")); err != nil {
			t.Fatal(err)
		}
		cl := &daemonAwareCluster{fakeCluster: &fakeCluster{peerAlive: true, synced: true, compatible: true, peerReady: true}, fs: fs}
		if err := runRollingRollbackWith(r, cl, fastRC(), ""); err == nil || !strings.Contains(err.Error(), "config DB snapshot") {
			t.Fatalf("want missing DB snapshot refusal, got %v", err)
		}
		assertNoDestructiveCalls(t, fs)
	})

	t.Run("unsafe-version-segment", func(t *testing.T) {
		fx := setupRollback(t, "2.0.0", "1.0.0", rollbackV1Snap)
		if err := fx.r.saveJournal(&Journal{
			TargetVersion:   "../escape",
			PreviousVersion: "1.0.0",
			DBSnapshotPath:  filepath.Join(fx.cfg.VersionsDir, ".2.0.0.dbsnap"),
			State:           StateFlipped,
		}); err != nil {
			t.Fatal(err)
		}
		cl := &fakeCluster{peerAlive: true, synced: true, compatible: true, peerReady: true}
		if err := runRollingRollbackWith(fx.r, cl, fastRC(), ""); err == nil || !strings.Contains(err.Error(), "unsafe") {
			t.Fatalf("want unsafe version refusal, got %v", err)
		}
		assertNoDestructiveCalls(t, fx.fs)
	})

	t.Run("envelope-skew", func(t *testing.T) {
		skew := "#xpf-config-envelope v=99 writer=9.9.9 ast=1 min-reader=99 rollback-fmt=1 committed=1\n"
		fx := setupRollback(t, "2.0.0", "1.0.0", skew)
		if err := fx.r.saveJournal(&Journal{
			TargetVersion:      "2.0.0",
			PreviousVersion:    "1.0.0",
			DBSnapshotPath:     filepath.Join(fx.cfg.VersionsDir, ".2.0.0.dbsnap"),
			AdvancedStateFloor: true,
			State:              StateFlipped,
		}); err != nil {
			t.Fatal(err)
		}
		cl := &fakeCluster{peerAlive: true, synced: true, compatible: true, peerReady: true}
		if err := runRollingRollbackWith(fx.r, cl, fastRC(), ""); err == nil || !strings.Contains(err.Error(), "99") {
			t.Fatalf("want envelope-skew refusal, got %v", err)
		}
		assertNoDestructiveCalls(t, fx.fs)
	})
}

// TestRollingRollback_CrashMidAdoptionResumeIdempotent drives a parked
// StateStopped journal into an adopted StateRollingBack rollback that fails at
// StartUnit (leaving the unit down, DB already restored, .old retained, and
// local gRPC unreachable), then re-runs runRollingRollbackWith and proves the
// resume completes idempotently without clobbering .old or failing on the dead
// local daemon's gRPC endpoint.
func TestRollingRollback_CrashMidAdoptionResumeIdempotent(t *testing.T) {
	r, cfg, fs, preCutDB := seedParkedHAForwardCut(t, "flip-failed")
	// Mutate live DB slightly before rollback so .old is distinct from snapshot.
	preRollbackLive := rollbackV1Snap + `{"live":"before-first-rollback"}`
	mkfile(t, filepath.Join(cfg.ConfigDBDir, "active.json"), preRollbackLive)

	// Attempt 1: adopts StateStopped -> StateRollingBack, restores DB, flips to
	// 1.0.0, then fails StartUnit (unit stays stopped).
	fs.startFailOnce = true
	cl1 := &daemonAwareCluster{
		fakeCluster: &fakeCluster{peerAlive: true, synced: true, compatible: true, peerReady: true, drainAfter: 1},
		fs:          fs,
	}
	err := runRollingRollbackWith(r, cl1, fastRC(), "")
	if err == nil || !strings.Contains(err.Error(), "start target daemon 1.0.0") {
		t.Fatalf("attempt 1: want StartUnit failure, got %v", err)
	}
	if fs.unitRunning {
		t.Fatal("attempt 1: unit should still be stopped after StartUnit failure")
	}
	if len(cl1.preStartCalls) != 0 {
		t.Errorf("attempt 1: unexpected gRPC calls while unit stopped: %v", cl1.preStartCalls)
	}
	j, jerr := r.loadJournal()
	if jerr != nil {
		t.Fatalf("attempt 1 loadJournal: %v", jerr)
	}
	if j.State != StateRollingBack || !j.OperatorRollback || !j.RollbackDBRestored ||
		j.TargetVersion != "2.0.0" || j.PreviousVersion != "1.0.0" {
		t.Fatalf("attempt 1 journal = %+v, want ROLLINGBACK OperatorRollback=true RollbackDBRestored=true 2.0.0 -> 1.0.0", j)
	}

	// Attempt 2: resumes StateRollingBack while unit is STILL stopped and local
	// gRPC is STILL unreachable until StartUnit brings 1.0.0 up.
	fs.calls = nil
	cl2 := &daemonAwareCluster{
		fakeCluster: &fakeCluster{peerAlive: true, synced: true, compatible: true, peerReady: true, drainAfter: 1},
		fs:          fs,
	}
	if err := runRollingRollbackWith(r, cl2, fastRC(), ""); err != nil {
		t.Fatalf("attempt 2 (resume ROLLINGBACK with unit stopped): %v", err)
	}
	if len(cl2.preStartCalls) != 0 {
		t.Errorf("attempt 2: unexpected gRPC calls while unit stopped: %v", cl2.preStartCalls)
	}
	if got := currentTarget(t, cfg); got != "1.0.0" {
		t.Errorf("current -> %q, want 1.0.0", got)
	}
	if !fs.unitRunning {
		t.Error("unit not running after resumed rollback")
	}
	liveDB, err := os.ReadFile(filepath.Join(cfg.ConfigDBDir, "active.json"))
	if err != nil || string(liveDB) != preCutDB {
		t.Errorf("live DB = %q err=%v, want pre-cut snapshot %q", liveDB, err, preCutDB)
	}
	oldDB, err := os.ReadFile(filepath.Join(cfg.ConfigDBDir+".old", "active.json"))
	if err != nil || string(oldDB) != preRollbackLive {
		t.Errorf("retained .old DB = %q err=%v, want untouched %q", oldDB, err, preRollbackLive)
	}
	if _, err := os.Stat(cfg.JournalPath); !os.IsNotExist(err) {
		t.Errorf("journal not cleared after resumed rollback (err=%v)", err)
	}
	if !cl2.resetCalled || cl2.rejoinChecks == 0 {
		t.Errorf("rejoin did not complete on resume: resetCalled=%v rejoinChecks=%d", cl2.resetCalled, cl2.rejoinChecks)
	}
}

// TestRollingRollback_ParkedAdoptionDefersPendingSignal ensures a #16796
// signal pending when adopting a post-STOP parked journal does not falsely
// abort with "the daemon was not stopped"; it completes rollback + rejoin and
// then surfaces rollbackCommittedDeferredError.
func TestRollingRollback_ParkedAdoptionDefersPendingSignal(t *testing.T) {
	r, cfg, fs, _ := seedParkedHAForwardCut(t, "flip-failed")
	g, stop := InstallSignalGuard(nil)
	defer stop()
	g.DeliverForTest(syscall.SIGINT)

	cl := &daemonAwareCluster{
		fakeCluster: &fakeCluster{peerAlive: true, synced: true, compatible: true, peerReady: true, drainAfter: 1},
		fs:          fs,
	}
	rc := fastRC()
	rc.SignalGuard = g
	err := runRollingRollbackWith(r, cl, rc, "")
	var committedDeferred *rollbackCommittedDeferredError
	if !errors.As(err, &committedDeferred) {
		t.Fatalf("want *rollbackCommittedDeferredError after parked adoption, got %v", err)
	}
	if got := currentTarget(t, cfg); got != "1.0.0" {
		t.Errorf("current -> %q, want 1.0.0", got)
	}
	if !fs.unitRunning {
		t.Error("unit left stopped after pending signal on parked STOPPED journal")
	}
	if !cl.resetCalled || cl.rejoinChecks == 0 {
		t.Errorf("rejoin did not complete before honouring deferred signal: resetCalled=%v rejoinChecks=%d",
			cl.resetCalled, cl.rejoinChecks)
	}
}
