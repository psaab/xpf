package dataplane

import (
	"errors"
	"net"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

// #15943 (H11-01): a failure at or after Phase 2 must return the partial
// *CompileResult, not nil. Phase 2 is the first host mutation and later phases
// have no undo, so CompileUserspaceShim needs the result to run divergence
// accounting (abortAfterHostMutation / annotateHostMutationOnAbort). Before
// the fix every post-Phase-2 phase returned `nil, err`, so a tolerated NAT
// shape that passed the validation pre-pass but failed the real pass (or any
// other post-mutation failure the pre-pass cannot predict) dropped the split
// state silently.
//
// RED-on-revert: restore `return nil, fmt.Errorf(...)` on any post-Phase-2
// phase in CompileConfig and the result assertion below fails; restore the
// bare `return nil, err` in CompileUserspaceShim and the loader wiring loses
// the abort (bound by TestCompileUserspaceShimWiresHostDivergence8285's
// ordering plus the CompileConfig-level contract here).

// postPhase2DP completes Phase 2 (and empty Phase 10) and fails first in
// Phase 10b (compileFlowConfig — the unconditional post-Phase-2 dataplane call
// after #17301 hoisted the 11 host-pure table phases ahead of Phase 2). Its
// zone path is deliberately interface-free and the caller stubs host interface
// enumeration to empty. zonesComplete is an ordering counter: SetFlowConfig
// must be reached exactly once and only after compileZones returns.
type postPhase2DP struct {
	discardingDataPlane
	zonesComplete  bool
	flowConfigCall int
}

func (d *postPhase2DP) DeleteStaleIfaceZone(map[IfaceZoneKey]bool)     {}
func (d *postPhase2DP) DeleteStaleVlanIface(map[uint32]bool)           {}
func (d *postPhase2DP) DeleteStaleIfaceFilter(map[IfaceFilterKey]bool) {}
func (d *postPhase2DP) ZeroStaleFilterConfigs(uint32)                  {}
func (d *postPhase2DP) SetFlowConfig(FlowConfigValue) error {
	d.flowConfigCall++
	if !d.zonesComplete {
		return errors.New("SetFlowConfig reached before compileZones completed")
	}
	return errors.New("postPhase2DP: staged post-Phase-2 failure (#15943)")
}

func TestCompileConfigReturnsPartialResultAfterPhase2_15943(t *testing.T) {
	// Neutralize host interface enumeration for the compile below. This
	// follows the established interfaceLister test seam and ensures Phase 2
	// cannot observe or mutate any host link.
	oldLister := interfaceLister
	interfaceLister = func() ([]net.Interface, error) { return nil, nil }
	t.Cleanup(func() { interfaceLister = oldLister })

	// A zone-less config has no zone interfaces to program, so compileZones
	// completes its real body (including stripUnmanagedInterfaces against
	// the empty seam) and advances to Phase 3. This is materially different
	// from recordingDP: no SetZoneConfig tripwire fires inside Phase 2.
	cfg := &config.Config{}
	cfg.Security.Zones = map[string]*config.ZoneConfig{}
	// DeleteStale* are compileZones' final dataplane calls, so they mark
	// Phase-2 completion before Phase 3 begins.
	dp2 := &postPhase2CompletingDP{}
	result, err := CompileConfig(dp2, cfg, false)
	if err == nil {
		t.Fatal("expected the staged post-Phase-2 failure")
	}
	if !strings.Contains(err.Error(), "compile flow config") || !strings.Contains(err.Error(), "staged post-Phase-2 failure") {
		t.Fatalf("failure did not occur in Phase 10b after Phase 2: %v", err)
	}
	if dp2.flowConfigCall != 1 {
		t.Fatalf("Phase 10b SetFlowConfig calls = %d, want 1", dp2.flowConfigCall)
	}
	if result == nil {
		t.Fatalf("post-Phase-2 failure returned a nil result (err=%v) — CompileUserspaceShim would drop divergence accounting (#15943)", err)
	}
	if result.ZoneIDs == nil {
		t.Fatal("partial result is not CompileConfig's result (ZoneIDs not initialized)")
	}

	// Keep the nil-result control for a pre-mutation failure: it must stay
	// nil, because inheriting/accounting for a config that never reached
	// Phase 2 would falsely report divergence.
	dpPre := &recordingDP{}
	resultPre, errPre := CompileConfig(dpPre, failLaterPhaseConfig(), false)
	if errPre == nil {
		t.Fatal("control: expected the unresolvable application to fail the pre-pass")
	}
	if resultPre != nil {
		t.Fatalf("pre-mutation failure returned a result, want nil: %v", resultPre)
	}
	assertNoHostMutation(t, dpPre)
}

type postPhase2CompletingDP struct {
	postPhase2DP
}

func (d *postPhase2CompletingDP) DeleteStaleIfaceZone(map[IfaceZoneKey]bool) {
	d.zonesComplete = true
}
func (d *postPhase2CompletingDP) DeleteStaleVlanIface(map[uint32]bool) {
	d.zonesComplete = true
}

func TestCompileConfigNATPhaseFailureReturnsResult_15943(t *testing.T) {
	// #16422 supersedes the missing-pool arm of this cell: the
	// dangling SNAT pool now warn-and-skips on BOTH passes, so
	// compileNAT no longer fails on it. The partial-result contract
	// for a genuine post-Phase-2 failure stays pinned by
	// TestCompileConfigReturnsPartialResultAfterPhase2_15943 (Phase 3).
	cfg := failLaterNATPhaseConfig()
	result := newValidationResult()
	assignZoneIDs(result, cfg)
	assignScreenIDs(result, cfg)
	if err := compileNATPhases(&recordingDP{}, cfg, result); err != nil {
		t.Fatalf("missing SNAT pool must warn-and-skip (#16422), got: %v", err)
	}
}
