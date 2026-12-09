package daemon

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/cluster"
	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/dataplane"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
	"github.com/psaab/xpf/pkg/dhcpserver"
	"github.com/psaab/xpf/pkg/vrrp"
	"golang.org/x/sync/semaphore"
)

type batchHAEvent18641 struct {
	kind    string // "single" or "batch"
	updates []dataplane.RGActiveUpdate
}

type coalesceOrderRecorder18641 struct {
	mu      sync.Mutex
	steps   []string
	haCalls []batchHAEvent18641
	batchCh chan []dataplane.RGActiveUpdate
}

func (r *coalesceOrderRecorder18641) addStep(step string) {
	r.mu.Lock()
	r.steps = append(r.steps, step)
	r.mu.Unlock()
}

func (r *coalesceOrderRecorder18641) snapshotSteps() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.steps...)
}

func (r *coalesceOrderRecorder18641) snapshotHACalls() []batchHAEvent18641 {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]batchHAEvent18641, len(r.haCalls))
	for i, c := range r.haCalls {
		out[i] = batchHAEvent18641{
			kind:    c.kind,
			updates: append([]dataplane.RGActiveUpdate(nil), c.updates...),
		}
	}
	return out
}

type coalesceBatchHA18641 struct {
	rec *coalesceOrderRecorder18641
	err error
}

func (h *coalesceBatchHA18641) SetRGActive(_ context.Context, rgID int, active bool) error {
	u := []dataplane.RGActiveUpdate{{RGID: rgID, Active: active}}
	h.rec.mu.Lock()
	h.rec.steps = append(h.rec.steps, fmt.Sprintf("single[%d]=%t", rgID, active))
	h.rec.haCalls = append(h.rec.haCalls, batchHAEvent18641{kind: "single", updates: u})
	h.rec.mu.Unlock()
	return h.err
}

func (h *coalesceBatchHA18641) SetRGsActive(_ context.Context, updates []dataplane.RGActiveUpdate) error {
	cp := append([]dataplane.RGActiveUpdate(nil), updates...)
	h.rec.mu.Lock()
	h.rec.steps = append(h.rec.steps, fmt.Sprintf("batch(%d)", len(cp)))
	h.rec.haCalls = append(h.rec.haCalls, batchHAEvent18641{kind: "batch", updates: cp})
	h.rec.mu.Unlock()
	if h.rec.batchCh != nil {
		select {
		case h.rec.batchCh <- cp:
		default:
		}
	}
	return h.err
}

func (h *coalesceBatchHA18641) SetHAWatchdog(context.Context, int, uint64) error { return nil }
func (h *coalesceBatchHA18641) SyncFabricState(context.Context) error            { return nil }

type coalesceDP18641 struct {
	dataplane.RuntimeDataPlane
	rec        *coalesceOrderRecorder18641
	ha         *coalesceBatchHA18641
	publishErr error
}

func (d *coalesceDP18641) HA() dataplane.HAController      { return d.ha }
func (d *coalesceDP18641) Mode() dpuserspace.DataplaneMode { return dpuserspace.ModeUserspaceStrict }
func (d *coalesceDP18641) PublishRouteOverlaySnapshotWithLatch(*config.Config, []config.RouteOverlayEntry, map[string]bool, bool) (bool, error) {
	d.rec.addStep("republish")
	return true, d.publishErr
}
func (d *coalesceDP18641) BumpFIBGeneration() (uint32, error) {
	d.rec.addStep("bump")
	return 1, nil
}

func newCoalesceDaemon18641(t *testing.T) (*Daemon, *coalesceOrderRecorder18641, *coalesceDP18641) {
	t.Helper()
	rec := &coalesceOrderRecorder18641{batchCh: make(chan []dataplane.RGActiveUpdate, 8)}
	ha := &coalesceBatchHA18641{rec: rec}
	dp := &coalesceDP18641{rec: rec, ha: ha}

	cm := cluster.NewManager(0, 1)
	cm.UpdateConfig(&config.ClusterConfig{
		ClusterID: 1,
		RedundancyGroups: []*config.RedundancyGroup{
			{ID: 0, NodePriorities: map[int]int{0: 200}},
			{ID: 1, NodePriorities: map[int]int{0: 200}},
			{ID: 2, NodePriorities: map[int]int{0: 200}},
		},
	})
	for {
		select {
		case <-cm.Events():
		default:
			goto drained
		}
	}
drained:
	d := &Daemon{
		store:                      fenceTestStore(t, fenceStartupClusterSet),
		cluster:                    cm,
		vrrpMgr:                    vrrp.NewManager(),
		rgStates:                   make(map[int]*rgStateMachine),
		failoverActuations:         failoverActuationRegistry{timeout: 2 * time.Second},
		userspaceDemotionPrepUntil: make(map[int]time.Time),
		applySem:                   semaphore.NewWeighted(1),
		directAddVIPsFn: func(rgID int) int {
			rec.addStep(fmt.Sprintf("vip-add[%d]", rgID))
			return 1
		},
		directRemoveVIPsFn: func(rgID int) int {
			rec.addStep(fmt.Sprintf("vip-del[%d]", rgID))
			return 1
		},
		directAddStableLLFn:    func(int) {},
		directRemoveStableLLFn: func(int) {},
	}
	d.setDataplane(dp)
	return d, rec, dp
}

// TestMultiRGPromotionBurstCoalescesHelperActivationAndVIPs18641 pins #18641:
// a peer-loss takeover promoting RG0, RG1, and RG2 together must:
//   - run #16270 republishConnectedRGSync ONCE before helper activation;
//   - invoke BatchHAController.SetRGsActive ONCE with all 3 RGs active (zero
//     serial SetRGActive calls);
//   - install direct VIPs and schedule GARP/NA for every promoted RG after the
//     batched activation returns;
//   - mark all 3 RGs converged (NeedsApply() == false).
func TestMultiRGPromotionBurstCoalescesHelperActivationAndVIPs18641(t *testing.T) {
	d, rec, _ := newCoalesceDaemon18641(t)
	rg1ServicesAppliedWhenRG2VIPAdded := false
	d.directAddVIPsFn = func(rgID int) int {
		if rgID == 2 {
			rg1ServicesAppliedWhenRG2VIPAdded = d.rethServicesAppliedFor(1)
		}
		rec.addStep(fmt.Sprintf("vip-add[%d]", rgID))
		return 1
	}
	for _, rgID := range []int{0, 1, 2} {
		d.cluster.SetGroupStateForTesting(rgID, cluster.StatePrimary)
	}

	burst := []cluster.ClusterEvent{
		{GroupID: 0, OldState: cluster.StateSecondary, NewState: cluster.StatePrimary},
		{GroupID: 1, OldState: cluster.StateSecondary, NewState: cluster.StatePrimary},
		{GroupID: 2, OldState: cluster.StateSecondary, NewState: cluster.StatePrimary},
	}
	d.dispatchClusterEvents(context.Background(), burst, nil)

	if rg1ServicesAppliedWhenRG2VIPAdded {
		t.Fatal("RG1 synchronous services ran before RG2 VIP install; fast VIP+GARP pass must complete for all RGs first")
	}
	if !d.rethServicesAppliedFor(1) || !d.rethServicesAppliedFor(2) {
		t.Fatalf("expected direct RETH services applied after batch (rg1=%v rg2=%v)",
			d.rethServicesAppliedFor(1), d.rethServicesAppliedFor(2))
	}

	calls := rec.snapshotHACalls()
	if len(calls) != 1 || calls[0].kind != "batch" {
		t.Fatalf("HA calls = %+v, want exactly 1 batched SetRGsActive call", calls)
	}
	wantUpdates := []dataplane.RGActiveUpdate{
		{RGID: 0, Active: true},
		{RGID: 1, Active: true},
		{RGID: 2, Active: true},
	}
	if !reflect.DeepEqual(calls[0].updates, wantUpdates) {
		t.Fatalf("SetRGsActive updates = %+v, want %+v", calls[0].updates, wantUpdates)
	}

	steps := rec.snapshotSteps()
	republishCount := 0
	for _, s := range steps {
		if s == "republish" {
			republishCount++
		}
	}
	if republishCount != 1 {
		t.Fatalf("republishConnectedRGSync ran %d times (steps=%v), want 1 for the whole burst", republishCount, steps)
	}

	repubIdx := slices.Index(steps, "republish")
	batchIdx := slices.Index(steps, "batch(3)")
	if repubIdx < 0 || batchIdx < 0 || repubIdx > batchIdx {
		t.Fatalf("ordering violation: republish must precede batch(3); steps=%v", steps)
	}
	for _, rgID := range []int{0, 1, 2} {
		vipIdx := slices.Index(steps, fmt.Sprintf("vip-add[%d]", rgID))
		if vipIdx <= batchIdx {
			t.Fatalf("vip-add[%d] (idx=%d) must follow batch(3) (idx=%d); steps=%v", rgID, vipIdx, batchIdx, steps)
		}
		if d.getOrCreateRGState(rgID).NeedsApply() {
			t.Errorf("RG%d still NeedsApply() after clean batched activation", rgID)
		}
		if !d.localFailoverCommitIsReady(rgID) {
			t.Errorf("RG%d localFailoverCommitIsReady = false after clean batched activation, want true", rgID)
		}
		d.directAnnounceMu.Lock()
		seq := d.directAnnounceSeq[rgID]
		d.directAnnounceMu.Unlock()
		if seq == 0 {
			t.Errorf("RG%d directAnnounceSeq = 0, want >0 (GARP/NA scheduled)", rgID)
		}
	}
}

// TestMultiRGPromotionRepublishFailureSkipsAllActivations18641 preserves the
// #16270/#18927 fail-closed invariant for batched promotions: when the single
// connected-route republish fails, SetRGsActive must not be called and all RGs
// remain NeedsApply()==true so reconcile retries them.
func TestMultiRGPromotionRepublishFailureSkipsAllActivations18641(t *testing.T) {
	d, rec, dp := newCoalesceDaemon18641(t)
	dp.publishErr = errors.New("injected connected-route publish failure")
	for _, rgID := range []int{0, 1, 2} {
		d.cluster.SetGroupStateForTesting(rgID, cluster.StatePrimary)
	}

	d.dispatchClusterEvents(context.Background(), []cluster.ClusterEvent{
		{GroupID: 0, OldState: cluster.StateSecondary, NewState: cluster.StatePrimary},
		{GroupID: 1, OldState: cluster.StateSecondary, NewState: cluster.StatePrimary},
		{GroupID: 2, OldState: cluster.StateSecondary, NewState: cluster.StatePrimary},
	}, nil)

	if calls := rec.snapshotHACalls(); len(calls) != 0 {
		t.Fatalf("HA calls = %+v, want 0 when connected-route republish fails (#18927)", calls)
	}
	for _, rgID := range []int{0, 1, 2} {
		if !d.getOrCreateRGState(rgID).NeedsApply() {
			t.Errorf("RG%d NeedsApply() = false, want true so reconcile retries after republish failure", rgID)
		}
		if d.localFailoverCommitIsReady(rgID) {
			t.Errorf("RG%d localFailoverCommitIsReady = true after republish failure, want false", rgID)
		}
	}
}

// TestMultiRGPromotionBatchErrorLeavesAllNeedsApply18641 verifies that when a
// batched SetRGsActive RPC fails, none of the RGs are marked applied so
// reconcileRGState retries them and failover commit-ready stays false.
func TestMultiRGPromotionBatchErrorLeavesAllNeedsApply18641(t *testing.T) {
	d, _, dp := newCoalesceDaemon18641(t)
	dp.ha.err = errors.New("injected helper update_ha_state failure")
	for _, rgID := range []int{0, 1, 2} {
		d.cluster.SetGroupStateForTesting(rgID, cluster.StatePrimary)
	}

	d.dispatchClusterEvents(context.Background(), []cluster.ClusterEvent{
		{GroupID: 0, OldState: cluster.StateSecondary, NewState: cluster.StatePrimary},
		{GroupID: 1, OldState: cluster.StateSecondary, NewState: cluster.StatePrimary},
		{GroupID: 2, OldState: cluster.StateSecondary, NewState: cluster.StatePrimary},
	}, nil)

	for _, rgID := range []int{0, 1, 2} {
		if !d.getOrCreateRGState(rgID).NeedsApply() {
			t.Errorf("RG%d NeedsApply() = false after failed SetRGsActive, want true", rgID)
		}
		if d.localFailoverCommitIsReady(rgID) {
			t.Errorf("RG%d localFailoverCommitIsReady = true after failed SetRGsActive, want false", rgID)
		}
	}
}

type nonBatchHA18641 struct {
	mu      sync.Mutex
	calls   []dataplane.RGActiveUpdate
	failRG1 error
}

func (h *nonBatchHA18641) SetRGActive(_ context.Context, rgID int, active bool) error {
	h.mu.Lock()
	h.calls = append(h.calls, dataplane.RGActiveUpdate{RGID: rgID, Active: active})
	h.mu.Unlock()
	if rgID == 1 {
		return h.failRG1
	}
	return nil
}
func (h *nonBatchHA18641) SetHAWatchdog(context.Context, int, uint64) error { return nil }
func (h *nonBatchHA18641) SyncFabricState(context.Context) error            { return nil }

type nonBatchDP18641 struct {
	dataplane.RuntimeDataPlane
	rec *coalesceOrderRecorder18641
	ha  *nonBatchHA18641
}

func (d *nonBatchDP18641) HA() dataplane.HAController      { return d.ha }
func (d *nonBatchDP18641) Mode() dpuserspace.DataplaneMode { return dpuserspace.ModeUserspaceStrict }
func (d *nonBatchDP18641) PublishRouteOverlaySnapshotWithLatch(*config.Config, []config.RouteOverlayEntry, map[string]bool, bool) (bool, error) {
	d.rec.addStep("republish")
	return true, nil
}
func (d *nonBatchDP18641) BumpFIBGeneration() (uint32, error) { return 1, nil }

// TestMultiRGPromotionFallbackWithoutBatchController18641 verifies that a
// backend implementing only HAController (not BatchHAController) still runs
// republishConnectedRGSync once, falls back cleanly to per-RG SetRGActive, and
// isolates per-RG write failures to the failing RG.
func TestMultiRGPromotionFallbackWithoutBatchController18641(t *testing.T) {
	d, rec, _ := newCoalesceDaemon18641(t)
	ha := &nonBatchHA18641{failRG1: errors.New("rg1 write failed")}
	d.setDataplane(&nonBatchDP18641{rec: rec, ha: ha})
	for _, rgID := range []int{0, 1, 2} {
		d.cluster.SetGroupStateForTesting(rgID, cluster.StatePrimary)
	}

	d.dispatchClusterEvents(context.Background(), []cluster.ClusterEvent{
		{GroupID: 0, OldState: cluster.StateSecondary, NewState: cluster.StatePrimary},
		{GroupID: 1, OldState: cluster.StateSecondary, NewState: cluster.StatePrimary},
		{GroupID: 2, OldState: cluster.StateSecondary, NewState: cluster.StatePrimary},
	}, nil)

	wantCalls := []dataplane.RGActiveUpdate{
		{RGID: 0, Active: true},
		{RGID: 1, Active: true},
		{RGID: 2, Active: true},
	}
	if !reflect.DeepEqual(ha.calls, wantCalls) {
		t.Fatalf("fallback SetRGActive calls = %+v, want %+v", ha.calls, wantCalls)
	}
	repubCount := 0
	for _, s := range rec.snapshotSteps() {
		if s == "republish" {
			repubCount++
		}
	}
	if repubCount != 1 {
		t.Fatalf("republish count on fallback = %d, want 1", repubCount)
	}
	if d.getOrCreateRGState(0).NeedsApply() || d.getOrCreateRGState(2).NeedsApply() {
		t.Fatal("RG0 and RG2 succeeded in fallback and should not need apply")
	}
	if !d.getOrCreateRGState(1).NeedsApply() {
		t.Fatal("RG1 failed in fallback and must remain NeedsApply()==true")
	}
}

// TestSingleRGPlannedFailoverUsesDirectSetRGActiveZeroDelay18641 verifies that
// single-RG planned failovers hit the direct SetRGActive path with zero added
// delay and exact republish -> SetRGActive -> VIP ordering.
func TestSingleRGPlannedFailoverUsesDirectSetRGActiveZeroDelay18641(t *testing.T) {
	d, rec, _ := newCoalesceDaemon18641(t)
	d.cluster.SetGroupStateForTesting(1, cluster.StatePrimary)

	start := time.Now()
	d.dispatchClusterEvents(context.Background(), []cluster.ClusterEvent{
		{GroupID: 1, OldState: cluster.StateSecondary, NewState: cluster.StatePrimary},
	}, nil)
	if elapsed := time.Since(start); elapsed > 200*time.Millisecond {
		t.Fatalf("single-RG dispatch took %v, expected zero coalescing delay", elapsed)
	}

	calls := rec.snapshotHACalls()
	if len(calls) != 1 || calls[0].kind != "single" {
		t.Fatalf("HA calls = %+v, want 1 direct SetRGActive call", calls)
	}
	steps := rec.snapshotSteps()
	if slices.Index(steps, "republish") > slices.Index(steps, "single[1]=true") ||
		slices.Index(steps, "single[1]=true") > slices.Index(steps, "vip-add[1]") {
		t.Fatalf("single-RG ordering violated: steps=%v", steps)
	}
}

// TestMixedPromotionDemotionAndFlipFlopPreservesExactOrder18641 pins every
// ordering boundary in dispatchClusterEvents: demotions, DualActiveWin, and
// duplicate same-RG transitions flush accumulated promotion runs so no
// transition is lost or reordered across a demotion.
func TestMixedPromotionDemotionAndFlipFlopPreservesExactOrder18641(t *testing.T) {
	t.Run("promote_batch_then_demote", func(t *testing.T) {
		d, rec, _ := newCoalesceDaemon18641(t)
		d.dispatchClusterEvents(context.Background(), []cluster.ClusterEvent{
			{GroupID: 1, OldState: cluster.StateSecondary, NewState: cluster.StatePrimary},
			{GroupID: 2, OldState: cluster.StateSecondary, NewState: cluster.StatePrimary},
			{GroupID: 1, OldState: cluster.StatePrimary, NewState: cluster.StateSecondary},
		}, nil)

		calls := rec.snapshotHACalls()
		want := []batchHAEvent18641{
			{kind: "batch", updates: []dataplane.RGActiveUpdate{{RGID: 1, Active: true}, {RGID: 2, Active: true}}},
			{kind: "single", updates: []dataplane.RGActiveUpdate{{RGID: 1, Active: false}}},
		}
		if !reflect.DeepEqual(calls, want) {
			t.Fatalf("HA calls = %+v, want %+v", calls, want)
		}
		if cur, _ := d.getOrCreateRGState(1).CurrentDesired(); cur {
			t.Fatal("RG1 desired=true after promote->demote, want false")
		}
		if cur, _ := d.getOrCreateRGState(2).CurrentDesired(); !cur {
			t.Fatal("RG2 desired=false after promote, want true")
		}
	})

	t.Run("demote_then_promote_batch", func(t *testing.T) {
		d, rec, _ := newCoalesceDaemon18641(t)
		d.getOrCreateRGState(1).SetCluster(true)

		d.dispatchClusterEvents(context.Background(), []cluster.ClusterEvent{
			{GroupID: 1, OldState: cluster.StatePrimary, NewState: cluster.StateSecondary},
			{GroupID: 2, OldState: cluster.StateSecondary, NewState: cluster.StatePrimary},
			{GroupID: 0, OldState: cluster.StateSecondary, NewState: cluster.StatePrimary},
		}, nil)

		calls := rec.snapshotHACalls()
		want := []batchHAEvent18641{
			{kind: "single", updates: []dataplane.RGActiveUpdate{{RGID: 1, Active: false}}},
			{kind: "batch", updates: []dataplane.RGActiveUpdate{{RGID: 2, Active: true}, {RGID: 0, Active: true}}},
		}
		if !reflect.DeepEqual(calls, want) {
			t.Fatalf("HA calls = %+v, want %+v", calls, want)
		}
	})

	t.Run("same_rg_flip_flop_never_reorders", func(t *testing.T) {
		d, rec, _ := newCoalesceDaemon18641(t)
		d.dispatchClusterEvents(context.Background(), []cluster.ClusterEvent{
			{GroupID: 1, OldState: cluster.StateSecondary, NewState: cluster.StatePrimary},
			{GroupID: 1, OldState: cluster.StatePrimary, NewState: cluster.StateSecondary},
			{GroupID: 2, OldState: cluster.StateSecondary, NewState: cluster.StatePrimary},
		}, nil)

		calls := rec.snapshotHACalls()
		want := []batchHAEvent18641{
			{kind: "single", updates: []dataplane.RGActiveUpdate{{RGID: 1, Active: true}}},
			{kind: "single", updates: []dataplane.RGActiveUpdate{{RGID: 1, Active: false}}},
			{kind: "single", updates: []dataplane.RGActiveUpdate{{RGID: 2, Active: true}}},
		}
		if !reflect.DeepEqual(calls, want) {
			t.Fatalf("HA calls = %+v, want %+v", calls, want)
		}
	})

	t.Run("duplicate_rg_promotion_flushes_cleanly", func(t *testing.T) {
		// [RG1+, RG1+, RG2+]: the duplicate RG1 MUST flush the first run
		// before starting a second run with [RG1+, RG2+], so RG1 is written
		// first alone and RG2 follows in its own dispatch (two HA calls, never
		// one collapsed batch carrying duplicate RG1).
		d, rec, _ := newCoalesceDaemon18641(t)
		d.dispatchClusterEvents(context.Background(), []cluster.ClusterEvent{
			{GroupID: 1, OldState: cluster.StateSecondary, NewState: cluster.StatePrimary},
			{GroupID: 1, OldState: cluster.StateSecondary, NewState: cluster.StatePrimary},
			{GroupID: 2, OldState: cluster.StateSecondary, NewState: cluster.StatePrimary},
		}, nil)

		calls := rec.snapshotHACalls()
		want := []batchHAEvent18641{
			{kind: "single", updates: []dataplane.RGActiveUpdate{{RGID: 1, Active: true}}},
			{kind: "single", updates: []dataplane.RGActiveUpdate{{RGID: 2, Active: true}}},
		}
		if !reflect.DeepEqual(calls, want) {
			t.Fatalf("HA calls = %+v, want %+v (duplicate RG1 must flush before RG2)", calls, want)
		}
	})

	t.Run("dual_active_win_flushes_before_batch", func(t *testing.T) {
		// [RG0+, RG1 DualActiveWin, RG2+, RG3+]: DualActiveWin MUST flush the
		// preceding non-empty RG0 promotion before announcing RG1, then batch
		// the trailing [RG2+, RG3+].
		d, rec, _ := newCoalesceDaemon18641(t)
		d.dispatchClusterEvents(context.Background(), []cluster.ClusterEvent{
			{GroupID: 0, OldState: cluster.StateSecondary, NewState: cluster.StatePrimary},
			{GroupID: 1, OldState: cluster.StatePrimary, NewState: cluster.StatePrimary, DualActiveWin: true},
			{GroupID: 2, OldState: cluster.StateSecondary, NewState: cluster.StatePrimary},
			{GroupID: 3, OldState: cluster.StateSecondary, NewState: cluster.StatePrimary},
		}, nil)

		calls := rec.snapshotHACalls()
		want := []batchHAEvent18641{
			{kind: "single", updates: []dataplane.RGActiveUpdate{{RGID: 0, Active: true}}},
			{kind: "batch", updates: []dataplane.RGActiveUpdate{{RGID: 2, Active: true}, {RGID: 3, Active: true}}},
		}
		if !reflect.DeepEqual(calls, want) {
			t.Fatalf("HA calls = %+v, want %+v", calls, want)
		}
		d.directAnnounceMu.Lock()
		seq1 := d.directAnnounceSeq[1]
		d.directAnnounceMu.Unlock()
		if seq1 == 0 {
			t.Fatal("DualActiveWin for RG1 did not trigger scheduleDirectAnnounce")
		}
	})
}

// TestMultiRGPromotionBatchDirectVIPServiceTailRespectsEpochAndShutdown18641
// pins the #19268 promotion-epoch and shutdown gates on Pass 3b of
// handleClusterPromotionBatch:
//   - a racing demotion of RG1 (bumping directVIPEpoch19050(1)) during RG2's
//     VIP install suppresses stale RG1 service apply while RG2 still applies;
//   - directVIPShuttingDown suppresses all remaining service tails.
func TestMultiRGPromotionBatchDirectVIPServiceTailRespectsEpochAndShutdown18641(t *testing.T) {
	t.Run("racing_demotion_bumps_epoch", func(t *testing.T) {
		d, _, _ := newCoalesceDaemon18641(t)
		for _, rgID := range []int{1, 2} {
			d.cluster.SetGroupStateForTesting(rgID, cluster.StatePrimary)
		}
		d.directAddVIPsFn = func(rgID int) int {
			if rgID == 2 {
				// Simulate a racing demotion of RG1 after RG1's fast VIP add
				// and before Pass 3b executes applyRethServicesForRGWithEpoch.
				d.bumpDirectVIPEpoch19050(1)
			}
			return 1
		}

		d.dispatchClusterEvents(context.Background(), []cluster.ClusterEvent{
			{GroupID: 1, OldState: cluster.StateSecondary, NewState: cluster.StatePrimary},
			{GroupID: 2, OldState: cluster.StateSecondary, NewState: cluster.StatePrimary},
		}, nil)

		if d.rethServicesAppliedFor(1) {
			t.Fatal("stale RG1 services applied despite #19268 directVIPEpoch bump before Pass 3b")
		}
		if !d.rethServicesAppliedFor(2) {
			t.Fatal("unaffected RG2 services were not applied")
		}
	})

	t.Run("shutdown_suppresses_service_tails", func(t *testing.T) {
		d, _, _ := newCoalesceDaemon18641(t)
		for _, rgID := range []int{1, 2} {
			d.cluster.SetGroupStateForTesting(rgID, cluster.StatePrimary)
		}
		d.directAddVIPsFn = func(rgID int) int {
			if rgID == 2 {
				d.directVIPShuttingDown.Store(true)
			}
			return 1
		}

		d.dispatchClusterEvents(context.Background(), []cluster.ClusterEvent{
			{GroupID: 1, OldState: cluster.StateSecondary, NewState: cluster.StatePrimary},
			{GroupID: 2, OldState: cluster.StateSecondary, NewState: cluster.StatePrimary},
		}, nil)

		if d.rethServicesAppliedFor(1) || d.rethServicesAppliedFor(2) {
			t.Fatalf("service tails ran after directVIPShuttingDown=true (rg1=%v rg2=%v)",
				d.rethServicesAppliedFor(1), d.rethServicesAppliedFor(2))
		}
	})
}

type asyncPreSeedCall18641 struct {
	reason    string
	hasPre    bool
	preSeedRG int
}

type asyncPreSeederFake18641 struct {
	*recordingDHCPApplier9349
	mu    sync.Mutex
	calls []asyncPreSeedCall18641
}

func (f *asyncPreSeederFake18641) ApplyAsyncWithPreSeedAndLeaseAuthority(
	_ *config.DHCPServerConfig,
	reason string,
	_ dhcpserver.LeaseApplyAuthority,
	preApply dhcpserver.PreSeedFunc,
	preSeedRG int,
) {
	f.mu.Lock()
	f.calls = append(f.calls, asyncPreSeedCall18641{
		reason:    reason,
		hasPre:    preApply != nil,
		preSeedRG: preSeedRG,
	})
	f.mu.Unlock()
}

func (f *asyncPreSeederFake18641) PrunePendingPreSeedRG(int) {}

func (f *asyncPreSeederFake18641) PreSeedMemfileMerged4WithAuthorityForGen(
	context.Context, uint64, dhcpserver.LeaseSyncSnapshot, time.Time, bool, dhcpserver.LeaseSyncAuthority,
) error {
	return nil
}

func (f *asyncPreSeederFake18641) PreSeedMemfileMerged6WithAuthorityForGen(
	context.Context, uint64, dhcpserver.LeaseSyncSnapshot, time.Time, bool, dhcpserver.LeaseSyncAuthority,
) error {
	return nil
}

var _ dhcpAsyncPreSeeder = (*asyncPreSeederFake18641)(nil)

// TestMultiRGPromotionBatchRunsDHCPPreSeedBeforeDHCPLessRG18641 pins the
// #2239 Q3 / #10895 / #16854 invariant on a coalesced [RG0, RG1, RG2] takeover
// where RG2 owns dhcp-local-server and RG0/RG1 are DHCP-less: because all 3
// RGs already flipped SetCluster(true), the batch MUST run RG2's service edge
// BEFORE RG0/RG1 so the very first enqueued DHCP apply carries preApply != nil
// (memfile pre-seed before Kea start), in BOTH direct mode and legacy VRRP mode.
func TestMultiRGPromotionBatchRunsDHCPPreSeedBeforeDHCPLessRG18641(t *testing.T) {
	for _, tc := range []struct {
		name           string
		extraSetConfig []string
	}{
		{name: "direct_mode"},
		{name: "legacy_vrrp_mode", extraSetConfig: []string{"set chassis cluster no-private-rg-election"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmds := []string{
				"set chassis cluster cluster-id 1",
				"set chassis cluster authentication-key test-cluster-psk-18641",
				"set chassis cluster node 0",
				"set chassis cluster control-interface fxp1",
				"set chassis cluster peer-address 10.99.0.2",
				"set chassis cluster dhcp-lease-synchronization",
				"set chassis cluster redundancy-group 0 node 0 priority 200",
				"set chassis cluster redundancy-group 1 node 0 priority 200",
				"set chassis cluster redundancy-group 2 node 0 priority 200",
				"set interfaces fxp1 unit 0 family inet address 10.99.0.1/30",
				"set interfaces reth0 redundant-ether-options redundancy-group 1",
				"set interfaces reth0 unit 50 family inet address 172.16.50.8/24",
				"set interfaces reth0 vlan-tagging",
				"set interfaces reth0 unit 50 vlan-id 50",
				"set interfaces ge-0/0/0 gigether-options redundant-parent reth0",
				"set interfaces reth1 redundant-ether-options redundancy-group 2",
				"set interfaces reth1 unit 0 family inet address 10.0.61.1/24",
				"set interfaces ge-0/0/1 gigether-options redundant-parent reth1",
				"set system services dhcp-local-server group lan-pool interface reth1.0",
				"set system services dhcp-local-server group lan-pool pool lan-range subnet 10.0.61.0/24",
				"set system services dhcp-local-server group lan-pool pool lan-range address-range low 10.0.61.100 high 10.0.61.199",
			}
			cmds = append(cmds, tc.extraSetConfig...)
			store := testStoreWithSetConfig(t, cmds)

			cm := cluster.NewManager(0, 1)
			cm.UpdateConfig(&config.ClusterConfig{
				ClusterID: 1,
				RedundancyGroups: []*config.RedundancyGroup{
					{ID: 0, NodePriorities: map[int]int{0: 200}},
					{ID: 1, NodePriorities: map[int]int{0: 200}},
					{ID: 2, NodePriorities: map[int]int{0: 200}},
				},
			})
			for {
				select {
				case <-cm.Events():
				default:
					goto drained
				}
			}
		drained:
			for _, rgID := range []int{0, 1, 2} {
				cm.SetGroupStateForTesting(rgID, cluster.StatePrimary)
			}

			rec := &coalesceOrderRecorder18641{batchCh: make(chan []dataplane.RGActiveUpdate, 4)}
			dp := &coalesceDP18641{rec: rec, ha: &coalesceBatchHA18641{rec: rec}}
			dhcpFake := &asyncPreSeederFake18641{recordingDHCPApplier9349: &recordingDHCPApplier9349{}}
			sessSync := cluster.NewSessionSync("127.0.0.1:0", "127.0.0.1:0", nil)
			sessSync.SetPeerDHCPLeaseSnapshotForTesting(4, dhcpserver.LeaseSyncSnapshot{
				Received: true, Generation: 9,
				Leases: []dhcpserver.SyncLease{{Family: 4, Address: "10.0.61.77", HWAddress: "aa:bb:cc:dd:ee:77"}},
				Scopes: []dhcpserver.LeaseScopeAuthority{
					{Family: 4, CIDR: "10.0.61.0/24", RGID: 2, Generation: 9, Served: true, Applied: true},
				},
			})

			d := &Daemon{
				store:                      store,
				cluster:                    cm,
				vrrpMgr:                    vrrp.NewManager(),
				rgStates:                   make(map[int]*rgStateMachine),
				failoverActuations:         failoverActuationRegistry{timeout: 2 * time.Second},
				userspaceDemotionPrepUntil: make(map[int]time.Time),
				applySem:                   semaphore.NewWeighted(1),
				dhcpServer:                 dhcpFake,
				sessionSync:                sessSync,
				dhcpLeaseSync:              dhcpLeaseSyncState{nowCh: make(chan struct{}, 1)},
				directAddVIPsFn:            func(int) int { return 1 },
				directRemoveVIPsFn:         func(int) int { return 1 },
				directAddStableLLFn:        func(int) {},
				directRemoveStableLLFn:     func(int) {},
			}
			d.setDataplane(dp)

			d.dispatchClusterEvents(context.Background(), []cluster.ClusterEvent{
				{GroupID: 0, OldState: cluster.StateSecondary, NewState: cluster.StatePrimary},
				{GroupID: 1, OldState: cluster.StateSecondary, NewState: cluster.StatePrimary},
				{GroupID: 2, OldState: cluster.StateSecondary, NewState: cluster.StatePrimary},
			}, nil)

			dhcpFake.mu.Lock()
			calls := append([]asyncPreSeedCall18641(nil), dhcpFake.calls...)
			dhcpFake.mu.Unlock()
			if len(calls) == 0 {
				t.Fatal("expected at least one async DHCP apply call during [RG0, RG1, RG2] takeover")
			}
			if !calls[0].hasPre || calls[0].preSeedRG != 2 {
				t.Fatalf("first DHCP apply = %+v (all=%+v), want hasPre=true preSeedRG=2 so memfile pre-seed precedes Kea start (#2239 Q3/#16854)",
					calls[0], calls)
			}
		})
	}
}

// TestWatchClusterEventsEndToEndMultiRGElectionSingleBatch18641 runs the real
// watchClusterEvents goroutine against a real cluster.Manager whose single
// election pass promotes RG0, RG1, and RG2 simultaneously, asserting that the
// daemon coalesces the burst into ONE SetRGsActive call.
func TestWatchClusterEventsEndToEndMultiRGElectionSingleBatch18641(t *testing.T) {
	rec := &coalesceOrderRecorder18641{batchCh: make(chan []dataplane.RGActiveUpdate, 4)}
	ha := &coalesceBatchHA18641{rec: rec}
	dp := &coalesceDP18641{rec: rec, ha: ha}

	cm := cluster.NewManager(0, 1)
	d := &Daemon{
		store:                      fenceTestStore(t, fenceStartupClusterSet),
		cluster:                    cm,
		vrrpMgr:                    vrrp.NewManager(),
		rgStates:                   make(map[int]*rgStateMachine),
		failoverActuations:         failoverActuationRegistry{timeout: 2 * time.Second},
		userspaceDemotionPrepUntil: make(map[int]time.Time),
		applySem:                   semaphore.NewWeighted(1),
		directAddVIPsFn:            func(int) int { return 1 },
		directRemoveVIPsFn:         func(int) int { return 1 },
		directAddStableLLFn:        func(int) {},
		directRemoveStableLLFn:     func(int) {},
	}
	d.setDataplane(dp)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		d.watchClusterEvents(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})

	// UpdateConfig on a standalone-elected manager runs electSingleNode across
	// all 3 RGs in one election pass, emitting RG0, RG1, RG2 together via
	// emitEventBatchLocked.
	cm.UpdateConfig(&config.ClusterConfig{
		ClusterID: 1,
		RedundancyGroups: []*config.RedundancyGroup{
			{ID: 0, NodePriorities: map[int]int{0: 200}},
			{ID: 1, NodePriorities: map[int]int{0: 200}},
			{ID: 2, NodePriorities: map[int]int{0: 200}},
		},
	})

	select {
	case updates := <-rec.batchCh:
		want := []dataplane.RGActiveUpdate{
			{RGID: 0, Active: true},
			{RGID: 1, Active: true},
			{RGID: 2, Active: true},
		}
		if !reflect.DeepEqual(updates, want) {
			t.Fatalf("watchClusterEvents batch = %+v, want %+v", updates, want)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for batched SetRGsActive from watchClusterEvents; calls=%+v", rec.snapshotHACalls())
	}

	if calls := rec.snapshotHACalls(); len(calls) != 1 {
		t.Fatalf("expected exactly 1 HA call for 3-RG election burst, got %d: %+v", len(calls), calls)
	}
}
