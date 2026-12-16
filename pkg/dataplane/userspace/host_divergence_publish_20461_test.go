package userspace

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/dataplane"
)

// TestHostDivergenceSurvivesPostShimPublishFailureAndClearsOnAccept20461 pins
// #20461 end-to-end across Manager.ApplyConfig / Compile:
//  1. A publish rejection after a host-mutating shim compile retains
//     HostDivergence() and annotates the returned error with the host-mutation
//     context while preserving errors.Is.
//  2. A converged retry that also fails publish still inherits the retained
//     divergence and carries the host-mutation annotation.
//  3. Once the helper accepts the full-build snapshot, HostDivergence() clears.
//  4. A post-publish tail failure (#11080, helper ALREADY accepted snapshot)
//     clears HostDivergence() and does not misreport "PREVIOUS snapshot".
func TestHostDivergenceSurvivesPostShimPublishFailureAndClearsOnAccept20461(t *testing.T) {
	cfg := &config.Config{}
	ucfg := deriveUserspaceConfig(cfg)
	previous, err := buildSnapshot(cfg, ucfg, 7, 0)
	if err != nil {
		t.Fatalf("build previous snapshot: %v", err)
	}

	m := New()
	m.lastSnapshot = previous
	m.generation = previous.Generation
	m.publishedSnapshot = previous.Generation
	m.publishedPlanKey = snapshotBindingPlanKey(previous)
	m.cfg = ucfg
	m.proc = &exec.Cmd{Process: &os.Process{Pid: os.Getpid()}}
	m.xskLivenessProven = true
	m.helperStatusCtrlMapHook = &fakeCtrlMap{}
	m.helperStatusBindingsMapHook = &fakeBindingsMap{}
	m.syncClassifierMapsHook = func(*ConfigSnapshot) error { return nil }
	m.clearHelperHAStateHook = func() error { return nil }
	m.lastStatus = ProcessStatus{ConfigSnapshotProtocolVersion: ProtocolVersion}
	m.helperStatusObserved = true
	t.Cleanup(func() {
		m.mu.Lock()
		cancel := m.syncCancel
		m.mu.Unlock()
		if cancel != nil {
			cancel()
		}
	})

	publishBoom := errors.New("helper rejected apply_snapshot")
	failPublish := true
	mutateHost := true

	m.controlRequestHook = func(req ControlRequest, status *ProcessStatus) error {
		if req.Type == "apply_snapshot" {
			if failPublish {
				return publishBoom
			}
			if status != nil {
				*status = ProcessStatus{
					ConfigSnapshotProtocolVersion: ProtocolVersion,
					LastSnapshotGeneration:        req.Snapshot.Generation,
					LastFIBGeneration:             req.Snapshot.FIBGeneration,
					Enabled:                       true,
					Workers:                       1,
					Capabilities:                  UserspaceCapabilities{ForwardingSupported: true},
				}
			}
		}
		return nil
	}
	m.compileUserspaceShimHook = func(_ *config.Config, preflight func(*dataplane.CompileResult) error) (*dataplane.CompileResult, error) {
		result := &dataplane.CompileResult{}
		if err := preflight(result); err != nil {
			return nil, err
		}
		if mutateHost {
			result.MarkHostMutated("created VLAN sub-interface")
		}
		return result, nil
	}

	// 1. First attempt: host mutated during shim compile, helper rejects snapshot.
	_, err1 := m.ApplyConfig(context.Background(), cfg)
	if !errors.Is(err1, publishBoom) {
		t.Fatalf("first apply err = %v, want errors.Is(publishBoom)", err1)
	}
	if !strings.Contains(err1.Error(), "created VLAN sub-interface") || !strings.Contains(err1.Error(), "no undo") {
		t.Fatalf("first publish failure dropped host-mutation annotation: %v", err1)
	}
	if got := m.bpfShim.HostDivergence(); len(got) != 1 || got[0] != "created VLAN sub-interface" {
		t.Fatalf("HostDivergence after publish failure = %v, want [created VLAN sub-interface]", got)
	}

	// 2. Converged retry (host already moved so this compile mutates nothing),
	// helper rejects again: prior divergence must still be retained and annotated.
	mutateHost = false
	_, err2 := m.ApplyConfig(context.Background(), cfg)
	if !errors.Is(err2, publishBoom) {
		t.Fatalf("retry apply err = %v, want errors.Is(publishBoom)", err2)
	}
	if !strings.Contains(err2.Error(), "created VLAN sub-interface") || !strings.Contains(err2.Error(), "no undo") {
		t.Fatalf("converged retry after publish failure lost retained host-mutation annotation: %v", err2)
	}
	if got := m.bpfShim.HostDivergence(); len(got) != 1 || got[0] != "created VLAN sub-interface" {
		t.Fatalf("HostDivergence after retry failure = %v, want [created VLAN sub-interface]", got)
	}

	// 3. Helper accepts snapshot: retained divergence clears at acceptance.
	failPublish = false
	if _, err3 := m.ApplyConfig(context.Background(), cfg); err3 != nil {
		t.Fatalf("converging apply failed: %v", err3)
	}
	if got := m.bpfShim.HostDivergence(); len(got) != 0 {
		t.Fatalf("HostDivergence after accepted snapshot = %v, want empty", got)
	}

	// 4. Post-publish tail failure (#11080): helper already accepted the new
	// snapshot, so divergence clears and the error must not claim PREVIOUS snapshot.
	mutateHost = true
	m.helperStatusCtrlMapHook = &fakeCtrlMap{updateErr: errors.New("status map write failed")}
	_, err4 := m.ApplyConfig(context.Background(), cfg)
	if err4 == nil || !strings.Contains(err4.Error(), "is already enforced") {
		t.Fatalf("post-publish tail err = %v, want 'is already enforced'", err4)
	}
	if strings.Contains(err4.Error(), "PREVIOUS snapshot") {
		t.Fatalf("post-publish tail error falsely claimed PREVIOUS snapshot: %v", err4)
	}
	if got := m.bpfShim.HostDivergence(); len(got) != 0 {
		t.Fatalf("HostDivergence after accepted post-publish tail error = %v, want empty", got)
	}
}

// TestHostDivergenceDeferredXSKStartupDedupSkipClears20461 pins #20461 Seat 2:
// when a host-mutating ApplyConfig is deferred during pendingXSKStartup and
// later converges via syncSnapshotLocked's content-hash dedup-skip branch (no
// apply_snapshot wire round trip), HostDivergence() must clear.
func TestHostDivergenceDeferredXSKStartupDedupSkipClears20461(t *testing.T) {
	cfg := &config.Config{}
	ucfg := deriveUserspaceConfig(cfg)
	previous, err := buildSnapshot(cfg, ucfg, 7, 0)
	if err != nil {
		t.Fatalf("build previous snapshot: %v", err)
	}
	previous.ClearPolicies = true
	previous.ClearZones = true
	previous.ClearInterfaces = true
	previous.clearPoliciesAuthorized = true
	previous.clearZonesAuthorized = true
	previous.clearInterfacesAuthorized = true
	previous.fullBuild = true
	prevHash, prevHashOK := snapshotContentHash(previous)
	if !prevHashOK {
		t.Fatal("premise: snapshotContentHash failed")
	}

	m := New()
	m.lastSnapshot = previous
	m.lastSnapshotHash = prevHash
	m.generation = previous.Generation
	m.publishedSnapshot = previous.Generation
	m.publishedPlanKey = snapshotBindingPlanKey(previous)
	m.cfg = ucfg
	m.proc = &exec.Cmd{Process: &os.Process{Pid: os.Getpid()}}
	// xskLivenessProven=false triggers pendingXSKStartup deferral in Compile.
	m.xskLivenessProven = false
	m.helperStatusCtrlMapHook = &fakeCtrlMap{}
	m.helperStatusBindingsMapHook = &fakeBindingsMap{}
	m.syncClassifierMapsHook = func(*ConfigSnapshot) error { return nil }
	m.clearHelperHAStateHook = func() error { return nil }
	m.lastStatus = ProcessStatus{ConfigSnapshotProtocolVersion: ProtocolVersion}
	m.helperStatusObserved = true
	applyCalls := 0
	m.controlRequestHook = func(req ControlRequest, status *ProcessStatus) error {
		if req.Type == "apply_snapshot" {
			applyCalls++
		}
		return nil
	}
	m.compileUserspaceShimHook = func(_ *config.Config, preflight func(*dataplane.CompileResult) error) (*dataplane.CompileResult, error) {
		result := &dataplane.CompileResult{}
		if err := preflight(result); err != nil {
			return nil, err
		}
		result.MarkHostMutated("reconciled interface addresses")
		return result, nil
	}
	t.Cleanup(func() {
		m.mu.Lock()
		cancel := m.syncCancel
		m.mu.Unlock()
		if cancel != nil {
			cancel()
		}
	})

	if _, err := m.ApplyConfig(context.Background(), cfg); err != nil {
		t.Fatalf("deferred ApplyConfig failed: %v", err)
	}
	if got := m.bpfShim.HostDivergence(); len(got) != 1 || got[0] != "reconciled interface addresses" {
		t.Fatalf("HostDivergence while publish deferred = %v, want [reconciled interface addresses]", got)
	}

	// Converge via content-hash dedup skip in syncSnapshotLocked.
	m.mu.Lock()
	m.xskLivenessProven = true
	syncErr := m.syncSnapshotLocked()
	m.mu.Unlock()
	if syncErr != nil {
		t.Fatalf("syncSnapshotLocked(dedup) failed: %v", syncErr)
	}
	if applyCalls != 0 {
		t.Fatalf("dedup-skip convergence unexpectedly sent %d apply_snapshot call(s)", applyCalls)
	}
	if got := m.bpfShim.HostDivergence(); len(got) != 0 {
		t.Fatalf("HostDivergence after dedup-skip convergence = %v, want empty", got)
	}
}

// TestHostDivergenceStatusLoopCatchUpClears20461 pins #20461 Seat 2:
// when syncSnapshotLocked converges via the status-loop catch-up branch
// (helper already reports LastSnapshotGeneration >= m.lastSnapshot.Generation),
// HostDivergence() must clear for a current-epoch full build.
func TestHostDivergenceStatusLoopCatchUpClears20461(t *testing.T) {
	cfg := &config.Config{}
	ucfg := deriveUserspaceConfig(cfg)
	snap, err := buildSnapshot(cfg, ucfg, 10, 0)
	if err != nil {
		t.Fatalf("build snapshot: %v", err)
	}
	snap.fullBuild = true

	m := New()
	m.cfg = ucfg
	m.proc = &exec.Cmd{Process: &os.Process{Pid: os.Getpid()}}
	m.publishedSnapshot = 7
	m.lastSnapshot = snap
	m.pendingFullSnapshotMetadata = true
	m.lastStatus = ProcessStatus{
		ConfigSnapshotProtocolVersion: ProtocolVersion,
		LastSnapshotGeneration:        10,
	}
	r := &dataplane.CompileResult{}
	r.MarkHostMutated("created VLAN sub-interface")
	_ = m.bpfShim.RecordPostCompileHostDivergence(r, nil)
	if got := m.bpfShim.HostDivergence(); len(got) != 1 {
		t.Fatalf("premise: HostDivergence = %v, want 1 entry", got)
	}

	m.mu.Lock()
	syncErr := m.syncSnapshotLocked()
	m.mu.Unlock()
	if syncErr != nil {
		t.Fatalf("syncSnapshotLocked(catch-up) failed: %v", syncErr)
	}
	if got := m.bpfShim.HostDivergence(); len(got) != 0 {
		t.Fatalf("HostDivergence after status-loop catch-up = %v, want empty", got)
	}
}

// TestHostDivergenceStaleSnapshotDoesNotClearNewerFailedCompile20461 pins
// #20461 Seat 2: a stale full-build snapshot S1 landing asynchronously after a
// newer host-mutating Compile fails (either at the shim or post-shim before
// helper acceptance) must NOT clear HostDivergence(), while a subsequent full
// Compile landing cleanly MUST clear it.
func TestHostDivergenceStaleSnapshotDoesNotClearNewerFailedCompile20461(t *testing.T) {
	for _, mode := range []string{"shim-abort", "post-shim-reject"} {
		mode := mode
		t.Run(mode, func(t *testing.T) {
			cfg := &config.Config{}
			ucfg := deriveUserspaceConfig(cfg)
			previous, err := buildSnapshot(cfg, ucfg, 7, 0)
			if err != nil {
				t.Fatalf("build previous snapshot: %v", err)
			}

			m := New()
			m.lastSnapshot = previous
			m.generation = previous.Generation
			m.publishedSnapshot = previous.Generation
			m.publishedPlanKey = snapshotBindingPlanKey(previous)
			m.cfg = ucfg
			m.proc = &exec.Cmd{Process: &os.Process{Pid: os.Getpid()}}
			m.xskLivenessProven = false // defer S1 during pendingXSKStartup
			m.helperStatusCtrlMapHook = &fakeCtrlMap{}
			m.helperStatusBindingsMapHook = &fakeBindingsMap{}
			m.syncClassifierMapsHook = func(*ConfigSnapshot) error { return nil }
			m.clearHelperHAStateHook = func() error { return nil }
			m.lastStatus = ProcessStatus{ConfigSnapshotProtocolVersion: ProtocolVersion}
			m.helperStatusObserved = true
			t.Cleanup(func() {
				m.mu.Lock()
				cancel := m.syncCancel
				m.mu.Unlock()
				if cancel != nil {
					cancel()
				}
			})

			failPublish := false
			shimAbort := false
			mutateAction := "reconciled interface addresses"
			m.controlRequestHook = func(req ControlRequest, status *ProcessStatus) error {
				if req.Type == "apply_snapshot" {
					if failPublish {
						return &helperRejectedError{msg: "helper rejected cfg2 snapshot"}
					}
					if status != nil {
						*status = ProcessStatus{
							ConfigSnapshotProtocolVersion: ProtocolVersion,
							LastSnapshotGeneration:        req.Snapshot.Generation,
							LastFIBGeneration:             req.Snapshot.FIBGeneration,
							Enabled:                       true,
							Workers:                       1,
							Capabilities:                  UserspaceCapabilities{ForwardingSupported: true},
						}
					}
				}
				return nil
			}
			m.compileUserspaceShimHook = func(_ *config.Config, preflight func(*dataplane.CompileResult) error) (*dataplane.CompileResult, error) {
				result := &dataplane.CompileResult{}
				if err := preflight(result); err != nil {
					return nil, err
				}
				if mutateAction != "" {
					result.MarkHostMutated(mutateAction)
				}
				if shimAbort {
					return nil, m.bpfShim.RecordPostCompileHostDivergence(result, errors.New("attach userspace shim XDP: refused"))
				}
				return result, nil
			}

			// Step 1: Compile S1 deferred during pendingXSKStartup (epoch 0).
			if _, err := m.ApplyConfig(context.Background(), cfg); err != nil {
				t.Fatalf("deferred S1 ApplyConfig failed: %v", err)
			}
			m.mu.Lock()
			s1Gen := m.lastSnapshot.Generation
			m.mu.Unlock()

			// Step 2: Newer host-mutating Compile (cfg2) fails, bumping hostDivergenceEpoch.
			mutateAction = "created VLAN sub-interface"
			if mode == "shim-abort" {
				shimAbort = true
			} else {
				m.xskLivenessProven = true
				failPublish = true
			}
			if _, err := m.ApplyConfig(context.Background(), cfg); err == nil {
				t.Fatalf("%s: expected cfg2 ApplyConfig to fail", mode)
			}
			if got := m.bpfShim.HostDivergence(); len(got) == 0 {
				t.Fatalf("%s: HostDivergence empty after cfg2 failure", mode)
			}
			m.mu.Lock()
			retainedGen := m.lastSnapshot.Generation
			m.mu.Unlock()
			if retainedGen != s1Gen {
				t.Fatalf("%s: premise violated — m.lastSnapshot.Generation=%d, want stale S1 gen %d", mode, retainedGen, s1Gen)
			}

			// Step 3: Stale S1 (still in m.lastSnapshot from epoch 0) now lands
			// via syncSnapshotLocked; it must NOT clear cfg2's divergence.
			failPublish = false
			shimAbort = false
			m.mu.Lock()
			m.xskLivenessProven = true
			syncErr := m.syncSnapshotLocked()
			m.mu.Unlock()
			if syncErr != nil {
				t.Fatalf("%s: stale S1 syncSnapshotLocked failed: %v", mode, syncErr)
			}
			gotAfterStale := m.bpfShim.HostDivergence()
			foundCfg2 := false
			for _, a := range gotAfterStale {
				if a == "created VLAN sub-interface" {
					foundCfg2 = true
					break
				}
			}
			if !foundCfg2 {
				t.Fatalf("%s: stale S1 landing cleared newer cfg2 host divergence (got=%v)", mode, gotAfterStale)
			}

			// Step 4: A fresh full Compile (epoch >= hostDivergenceEpoch) lands cleanly and clears it.
			mutateAction = ""
			if _, err := m.ApplyConfig(context.Background(), cfg); err != nil {
				t.Fatalf("%s: converging full ApplyConfig failed: %v", mode, err)
			}
			if got := m.bpfShim.HostDivergence(); len(got) != 0 {
				t.Fatalf("%s: HostDivergence after fresh full Compile = %v, want empty", mode, got)
			}
		})
	}
}
