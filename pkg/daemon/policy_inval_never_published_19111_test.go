package daemon

import (
	"context"
	"errors"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/dataplane"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
)

// neverPublishedHelper19111 models userspace.Manager's #19111 lifetime
// never-published authority distinction on top of convergenceHelper12072:
//   - Before any snapshot has been acknowledged and while unknown==false,
//     PolicyReadConfig()==nil and PolicyReadNeverPublished()==true.
//   - A lost-ACK apply sets unknown=true so PolicyReadNeverPublished()==false.
//   - The first acknowledged publish latches everPublished=true permanently.
type neverPublishedHelper19111 struct {
	*convergenceHelper12072
	everPublished bool
}

func (d *neverPublishedHelper19111) PolicyReadNeverPublished() bool {
	return !d.unknown && !d.everPublished && d.applied == nil
}

func (d *neverPublishedHelper19111) ApplyConfig(
	ctx context.Context, cfg *config.Config,
) (*dataplane.ApplyResult, error) {
	result, err := d.convergenceHelper12072.ApplyConfig(ctx, cfg)
	if err == nil && (result == nil || !result.SnapshotPublishDeferred) {
		d.everPublished = true
	}
	return result, err
}

func newNeverPublishedRun19111(
	t *testing.T, hostName string, policies []string,
) (*invalDebtHarness12073, *neverPublishedHelper19111, string) {
	t.Helper()
	h := newInvalDebtHarness12073(t, nil)
	dp := &neverPublishedHelper19111{
		convergenceHelper12072: &convergenceHelper12072{
			invalDebtTestDP12073: h.dp,
			ruleBySession:        make(map[uint64]string),
		},
	}
	h.d.cluster = nil
	h.d.setDataplane(dp)
	bootText := policySetConfigText12072(hostName, policies)
	if _, err := h.d.store.SyncApply(bootText, nil); err != nil {
		t.Fatalf("seed active boot config: %v", err)
	}
	// Do NOT mark active applied — boot apply has not succeeded yet.
	if h.d.store.ActiveApplied() {
		t.Fatal("premise: boot store must start unapplied before initial apply")
	}
	return h, dp, bootText
}

// TestPeerConfigSyncAfterFailedBootApplyConvergesOn9811Retry19111 is the
// primary #19111 regression cell (RED on master):
//  1. Boot apply fails before the helper ever acknowledges a snapshot (e.g.
//     #19110 XDP attach race "create link: file exists"), latching #9811 debt.
//  2. A live peer pushes an equivalent config sync while attach is still
//     failing: SyncApply promotes the new pointer and arms an empty-diff
//     policy-invalidation plan against the never-published helper.
//  3. Attach recovers and the #9811 retry owner (reassertConfigApplyOnce) runs.
//     It MUST publish and converge rather than looping forever on the #12515
//     empty-diff authority refusal.
func TestPeerConfigSyncAfterFailedBootApplyConvergesOn9811Retry19111(t *testing.T) {
	attachErr := errors.New("create link: file exists")
	h, dp, bootText := newNeverPublishedRun19111(t, "node1-19111", []string{"p-first", "web"})
	dp.script = []invalDebtOutcome12073{
		{err: attachErr}, // boot apply fails before publish
		{err: attachErr}, // peer config sync apply also fails while attach still broken
		{},               // #9811 retry succeeds once attach is fixed
	}

	// Step 1: failed boot apply (mirrors daemon_run_bringup.go:714-715).
	bootErr := h.d.applyActiveConfigResult()
	h.d.noteConfigApplyResult(bootErr)
	if !errors.Is(bootErr, attachErr) {
		t.Fatalf("boot apply error = %v, want %v", bootErr, attachErr)
	}
	if owed, _, _ := h.d.ConfigApplyDebt(); !owed {
		t.Fatal("premise: failed boot apply must latch #9811 configApplyDebt")
	}
	if h.d.store.ActiveApplied() || dp.PolicyReadConfig() != nil || !dp.PolicyReadNeverPublished() {
		t.Fatalf("premise: post-boot-fail state applied=%v readCfg=%p neverPub=%v",
			h.d.store.ActiveApplied(), dp.PolicyReadConfig(), dp.PolicyReadNeverPublished())
	}

	// Step 2: peer config sync with equivalent config arrives.
	syncErr := h.d.handleConfigSyncWithAncestry(bootText, nil, true)
	if syncErr == nil {
		t.Fatal("peer config sync should still fail with attach error while attach is broken")
	}
	if errors.Is(syncErr, dpuserspace.ErrPolicyReadAuthority) {
		t.Fatalf("peer config sync wedged on empty-diff policy authority refusal: %v", syncErr)
	}
	if !errors.Is(syncErr, attachErr) {
		t.Fatalf("peer config sync error = %v, want underlying attach error %v", syncErr, attachErr)
	}
	if dp.applyAttempts != 2 {
		t.Fatalf("ApplyConfig attempts after boot+sync = %d, want 2 (sync must reach ApplyConfig, not refuse pre-publish)",
			dp.applyAttempts)
	}
	if dp.reads != 0 {
		t.Fatalf("empty-diff never-published sync issued %d helper reads, want 0", dp.reads)
	}
	if h.d.policyInvalidationDebt == nil || h.d.policyInvalidationDebt.authorityRefusal != nil {
		t.Fatalf("unexpected debt after attach failure: %+v", h.d.policyInvalidationDebt)
	}

	// Step 3: attach recovers; #9811 retry owner runs and MUST converge.
	h.d.reassertConfigApplyOnce(context.Background())

	if owed, failures, lastErr := h.d.ConfigApplyDebt(); owed {
		t.Fatalf("#9811 retry remained wedged: owed=%v failures=%d lastErr=%q", owed, failures, lastErr)
	}
	if dp.applyAttempts != 3 {
		t.Fatalf("ApplyConfig attempts after #9811 retry = %d, want 3", dp.applyAttempts)
	}
	if dp.reads != 0 {
		t.Fatalf("empty-diff retry issued %d helper reads, want 0", dp.reads)
	}
	active := h.d.store.ActiveConfig()
	if dp.PolicyReadConfig() != active || dp.PolicyReadNeverPublished() {
		t.Fatalf("post-convergence authority: readCfg=%p active=%p neverPub=%v",
			dp.PolicyReadConfig(), active, dp.PolicyReadNeverPublished())
	}
	if h.d.policyInvalidationDebt != nil || h.d.policyInvalidationPlan != nil || !h.d.store.ActiveApplied() {
		t.Fatalf("daemon did not converge after #9811 retry: debt=%+v plan=%+v ActiveApplied=%v",
			h.d.policyInvalidationDebt, h.d.policyInvalidationPlan, h.d.store.ActiveApplied())
	}
}

// TestPeerConfigSyncAfterFailedBootApplyConvergesWhenAttachAlreadyFixed19111
// verifies the direct-recovery variant where attach is already fixed when the
// equivalent peer config sync arrives (RED on master: master refuses the peer
// sync before ApplyConfig can run).
func TestPeerConfigSyncAfterFailedBootApplyConvergesWhenAttachAlreadyFixed19111(t *testing.T) {
	attachErr := errors.New("create link: file exists")
	h, dp, bootText := newNeverPublishedRun19111(t, "node1-direct-19111", []string{"p-first", "web"})
	dp.script = []invalDebtOutcome12073{
		{err: attachErr}, // boot apply fails
		{},               // peer config sync succeeds directly
	}

	bootErr := h.d.applyActiveConfigResult()
	h.d.noteConfigApplyResult(bootErr)
	if !errors.Is(bootErr, attachErr) {
		t.Fatalf("boot apply error = %v, want %v", bootErr, attachErr)
	}

	if err := h.d.handleConfigSyncWithAncestry(bootText, nil, true); err != nil {
		t.Fatalf("peer config sync failed after attach recovered: %v", err)
	}
	if !h.d.store.ActiveApplied() || h.d.policyInvalidationDebt != nil {
		t.Fatalf("peer config sync did not converge: ActiveApplied=%v debt=%+v",
			h.d.store.ActiveApplied(), h.d.policyInvalidationDebt)
	}
	if dp.PolicyReadConfig() != h.d.store.ActiveConfig() || dp.PolicyReadNeverPublished() {
		t.Fatalf("unexpected post-sync authority: readCfg=%p active=%p neverPub=%v",
			dp.PolicyReadConfig(), h.d.store.ActiveConfig(), dp.PolicyReadNeverPublished())
	}

	// Subsequent #9811 tick also clears its latched boot-apply debt cleanly.
	h.d.reassertConfigApplyOnce(context.Background())
	if owed, _, lastErr := h.d.ConfigApplyDebt(); owed {
		t.Fatalf("#9811 debt did not clear after converged sync: lastErr=%q", lastErr)
	}
}

// TestPeerConfigSyncNonEmptyDiffAfterFailedBootApplyConverges19111 verifies
// that a peer config sync carrying a policy diff (deleting a policy from the
// unapplied local boot config) also converges instead of wedging #9811 on the
// non-empty-diff authority fence.
func TestPeerConfigSyncNonEmptyDiffAfterFailedBootApplyConverges19111(t *testing.T) {
	attachErr := errors.New("create link: file exists")
	h, dp, _ := newNeverPublishedRun19111(t, "node1-diff-19111", []string{"p-first", "stale-boot", "web"})
	dp.script = []invalDebtOutcome12073{
		{err: attachErr}, // boot apply fails before publish
		{err: attachErr}, // peer sync with non-empty diff still hits attach error
		{},               // #9811 retry lands first snapshot
	}

	bootErr := h.d.applyActiveConfigResult()
	h.d.noteConfigApplyResult(bootErr)
	if !errors.Is(bootErr, attachErr) {
		t.Fatalf("boot apply error = %v, want %v", bootErr, attachErr)
	}

	peerText := policySetConfigText12072("node1-diff-19111", []string{"p-first", "web"})
	syncErr := h.d.handleConfigSyncWithAncestry(peerText, nil, true)
	if errors.Is(syncErr, dpuserspace.ErrPolicyReadAuthority) {
		t.Fatalf("non-empty diff against never-published helper refused authority: %v", syncErr)
	}
	if !errors.Is(syncErr, attachErr) {
		t.Fatalf("peer config sync error = %v, want attach error %v", syncErr, attachErr)
	}
	if dp.reads != 0 {
		t.Fatalf("never-published non-empty diff issued %d helper reads, want 0", dp.reads)
	}

	h.d.reassertConfigApplyOnce(context.Background())
	if owed, _, lastErr := h.d.ConfigApplyDebt(); owed {
		t.Fatalf("#9811 retry remained wedged on non-empty diff: lastErr=%q", lastErr)
	}
	if !h.d.store.ActiveApplied() || h.d.policyInvalidationDebt != nil ||
		dp.PolicyReadConfig() != h.d.store.ActiveConfig() {
		t.Fatalf("non-empty diff retry did not converge: ActiveApplied=%v debt=%+v readCfg=%p active=%p",
			h.d.store.ActiveApplied(), h.d.policyInvalidationDebt,
			dp.PolicyReadConfig(), h.d.store.ActiveConfig())
	}
	if dp.reads != 0 {
		t.Fatalf("never-published non-empty diff retry issued %d helper reads, want 0", dp.reads)
	}
}

// TestPeerSyncedSessionsBeforeFirstPublishDoNotWedgeOrOverDelete19111 covers
// the synced-sessions edge case called out in #19111: sessions synced from the
// live peer before this node's first snapshot publish were admitted under the
// peer's active config (which equals the synced config). An equivalent peer
// config sync + #9811 retry must converge without refusing and without deleting
// the peer's live synced sessions.
func TestPeerSyncedSessionsBeforeFirstPublishDoNotWedgeOrOverDelete19111(t *testing.T) {
	attachErr := errors.New("create link: file exists")
	h, dp, bootText := newNeverPublishedRun19111(t, "node1-synced-19111", []string{"p-first", "web"})
	// Simulate a peer-synced session already mirrored into the helper before
	// this node's first snapshot publish.
	dp.rows = append(dp.rows, dpuserspace.SessionPolicyMatch{
		AddrFamily: 4,
		Tuple: dpuserspace.SessionPolicyTuple{
			AddrFamily: 4, Protocol: 6, SrcIP: "10.0.0.50", DstIP: "10.0.0.2",
			SrcPort: 50001, DstPort: 80,
		},
		PolicyID:                1,
		ExpectedRTFlowSessionID: 9001,
	})
	dp.ruleBySession[9001] = "trust->untrust/web"
	dp.script = []invalDebtOutcome12073{
		{err: attachErr},
		{err: attachErr},
		{},
	}

	h.d.noteConfigApplyResult(h.d.applyActiveConfigResult())
	if err := h.d.handleConfigSyncWithAncestry(bootText, nil, true); !errors.Is(err, attachErr) {
		t.Fatalf("peer config sync error = %v, want %v", err, attachErr)
	}
	h.d.reassertConfigApplyOnce(context.Background())

	if owed, _, lastErr := h.d.ConfigApplyDebt(); owed {
		t.Fatalf("#9811 retry wedged with pre-publish synced session: lastErr=%q", lastErr)
	}
	if !h.d.store.ActiveApplied() || h.d.policyInvalidationDebt != nil {
		t.Fatalf("did not converge: ActiveApplied=%v debt=%+v",
			h.d.store.ActiveApplied(), h.d.policyInvalidationDebt)
	}
	if len(dp.deleted) != 0 || len(dp.rows) != 1 || dp.rows[0].ExpectedRTFlowSessionID != 9001 {
		t.Fatalf("pre-publish synced session was altered: deleted=%+v rows=%+v", dp.deleted, dp.rows)
	}
}

// TestEmptyDiffStillRefusesWhenFirstPublishOutcomeUnknown19111 is the #12515
// control for a first boot apply whose apply_snapshot ACK was lost (outcome
// unknown): PolicyReadNeverPublished() MUST be false and the empty-diff fence
// MUST refuse fail-closed rather than publishing under unknown authority.
func TestEmptyDiffStillRefusesWhenFirstPublishOutcomeUnknown19111(t *testing.T) {
	h, dp, bootText := newNeverPublishedRun19111(t, "node1-lostack-19111", []string{"p-first", "web"})
	dp.lostAckNext = true

	bootErr := h.d.applyActiveConfigResult()
	h.d.noteConfigApplyResult(bootErr)
	if bootErr == nil {
		t.Fatal("premise: lost-ACK boot apply must return an error")
	}
	if !dp.unknown || dp.PolicyReadConfig() != nil || dp.PolicyReadNeverPublished() {
		t.Fatalf("premise: lost-ACK boot state unknown=%v readCfg=%p neverPub=%v",
			dp.unknown, dp.PolicyReadConfig(), dp.PolicyReadNeverPublished())
	}

	attemptsBefore := dp.applyAttempts
	syncErr := h.d.handleConfigSyncWithAncestry(bootText, nil, true)
	if !errors.Is(syncErr, dpuserspace.ErrPolicyReadAuthority) {
		t.Fatalf("empty-diff sync under lost-ACK unknown outcome = %v, want ErrPolicyReadAuthority", syncErr)
	}
	if dp.applyAttempts != attemptsBefore {
		t.Fatalf("unknown-outcome sync published anyway: ApplyConfig attempts +%d, want 0",
			dp.applyAttempts-attemptsBefore)
	}
	if h.d.store.ActiveApplied() {
		t.Fatal("unknown-outcome sync falsely marked ActiveApplied")
	}
}

// TestEmptyDiffStillRefusesAfterPriorPublishLostAck19111 verifies that adding
// PolicyReadNeverPublished() to a helper does not weaken #12515's lost-ACK
// rollback fence after C1 has already been published.
func TestEmptyDiffStillRefusesAfterPriorPublishLostAck19111(t *testing.T) {
	h, dp, c1Text := newNeverPublishedRun19111(t, "rollback-c1-19111", []string{"p-first", "web"})
	h.d.cluster = newClusterManager(true)
	// Publish C1 cleanly so everPublished latches true.
	if err := h.d.applyActiveConfigResult(); err != nil {
		t.Fatalf("initial C1 apply: %v", err)
	}
	h.d.store.MarkActiveApplied()
	c1 := h.d.store.ActiveConfig()
	if dp.PolicyReadConfig() != c1 || dp.PolicyReadNeverPublished() {
		t.Fatalf("premise: post-C1 authority readCfg=%p c1=%p neverPub=%v",
			dp.PolicyReadConfig(), c1, dp.PolicyReadNeverPublished())
	}

	// Publish C2 with a lost ACK (helper now holds C2, outcome unknown).
	dp.lostAckNext = true
	c2Text := policySetConfigText12072("rollback-c2-19111", []string{"p-first", "web", "x"})
	r := &convergenceRun12072{t: t, h: h, dp: dp.convergenceHelper12072}
	// Replace active dataplane with the #19111 neverPublishedHelper19111 (already set).
	c2, gen, applyErr := publishConfirmedRollbackTarget12072(
		t, r, c1, "rollback-c2-19111", []string{"p-first", "web", "x"})
	_ = c2Text
	if applyErr == nil || !dp.unknown || dp.PolicyReadNeverPublished() {
		t.Fatalf("premise: C2 lost-ACK state err=%v unknown=%v neverPub=%v",
			applyErr, dp.unknown, dp.PolicyReadNeverPublished())
	}

	dp.rows = append(dp.rows, dpuserspace.SessionPolicyMatch{
		AddrFamily: 4,
		Tuple: dpuserspace.SessionPolicyTuple{
			AddrFamily: 4, Protocol: 6, SrcIP: "10.0.0.109", DstIP: "10.0.0.2",
			SrcPort: 1099, DstPort: 80,
		},
		PolicyID:                dpuserspace.PolicyIDsByStableKey(c2)["trust->untrust/x"],
		ExpectedRTFlowSessionID: 1099,
	})
	dp.ruleBySession[1099] = "trust->untrust/x"

	attemptsBefore := dp.applyAttempts
	h.d.executeConfirmedRollback(gen)
	if dp.applyAttempts != attemptsBefore {
		t.Fatalf("#12515 lost-ACK rollback published under unknown authority: attempts +%d",
			dp.applyAttempts-attemptsBefore)
	}
	if h.d.store.ActiveApplied() {
		t.Fatal("#12515 lost-ACK rollback falsely marked C1 applied")
	}
	if h.d.policyInvalidationDebt == nil || h.d.policyInvalidationDebt.authorityRefusal == nil {
		t.Fatalf("#12515 lost-ACK rollback did not retain authority refusal: %+v", h.d.policyInvalidationDebt)
	}
	_ = c1Text

	// Reconcile helper to C2 and retry C1: C2-only session 1099 MUST be revoked.
	if _, err := dp.ApplyConfig(context.Background(), c2); err != nil {
		t.Fatalf("reconcile C2: %v", err)
	}
	if err := h.d.applyActiveConfigResult(); err != nil {
		t.Fatalf("retry C1 after C2 reconciliation: %v", err)
	}
	if r.hasLiveSession(1099) || !r.hasDeletedSession(1099) {
		t.Fatalf("C2-only session 1099 was not revoked: live=%v deleted=%v",
			r.hasLiveSession(1099), r.hasDeletedSession(1099))
	}
	if !h.d.store.ActiveApplied() || h.d.policyInvalidationDebt != nil {
		t.Fatalf("reconciled rollback did not converge: ActiveApplied=%v debt=%+v",
			h.d.store.ActiveApplied(), h.d.policyInvalidationDebt)
	}
}

// TestCapturePolicyInvalidationReadsNeverPublishedThroughUserspaceManager19111
// pins the real production LegacyDataPlaneAdapter -> userspace.Manager wiring
// (preventing a #9482 interface-skew gap between fake test doubles and
// production).
func TestCapturePolicyInvalidationReadsNeverPublishedThroughUserspaceManager19111(t *testing.T) {
	mgr := dpuserspace.New()
	adapter := dpuserspace.NewLegacyDataPlaneAdapter(mgr)
	d := &Daemon{}
	d.setDataplane(adapter)

	cBoot := twoPolicyConfig([]string{"p-first", "web"}, nil)
	cPeer := twoPolicyConfig([]string{"p-first", "web"}, nil)

	if !policyInvalidationSnapshotNeverPublished(adapter) {
		t.Fatal("fresh LegacyDataPlaneAdapter(userspace.Manager) must report never-published=true")
	}

	d.armPolicyInvalidationPlan(cBoot, cPeer)
	if err := d.captureAndStagePolicyRenameAncestry(cPeer); err != nil {
		t.Fatalf("empty-diff capture on never-published LegacyDataPlaneAdapter refused: %v", err)
	}
	if d.policyInvalidationCapture == nil || d.policyInvalidationCapture.authorityErr != nil {
		t.Fatalf("unexpected capture on never-published adapter: %+v", d.policyInvalidationCapture)
	}

	// Non-empty diff on a fresh never-published Manager also avoids authority refusal.
	d.policyInvalidationDebt = nil
	cDiff := twoPolicyConfig([]string{"p-first"}, nil)
	d.armPolicyInvalidationPlan(cBoot, cDiff)
	if err := d.captureAndStagePolicyRenameAncestry(cDiff); err != nil {
		t.Fatalf("non-empty-diff capture on never-published LegacyDataPlaneAdapter refused: %v", err)
	}
	if d.policyInvalidationCapture == nil || d.policyInvalidationCapture.authorityErr != nil {
		t.Fatalf("unexpected non-empty capture on never-published adapter: %+v", d.policyInvalidationCapture)
	}
}
