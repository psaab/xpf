// Copyright (c) 2026 Petter Sælen. All rights reserved.

package userspace

import (
	"errors"
	"os"
	"os/exec"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

// #13933 (H06-06): a successful route-only BumpFIBGeneration previously
// refreshed only the shim FIB-generation map and the helper's RuntimeView.
// It never updated the userspace_ctrl map row. The shim therefore stamped
// redirected packets with the stale ctrl.fib_generation and the helper
// rejected them as FibGenerationMismatch.
func TestBumpFIBGenerationPublishesRouteOnlyGenerationToUserspaceCtrl13933(t *testing.T) {
	m, ctrl := seamedManager(t)
	proc, err := os.FindProcess(os.Getpid())
	if err != nil {
		t.Fatalf("FindProcess: %v", err)
	}
	m.proc = &exec.Cmd{Process: proc}
	const priorFIB, bumpedFIB = 41, 42
	m.lastSnapshot = &ConfigSnapshot{
		Version:       ProtocolVersion,
		Generation:    4,
		FIBGeneration: priorFIB,
		Config:        &config.Config{},
	}
	m.generation = 4
	ctrl.haveStored = true
	ctrl.stored = userspaceCtrlValue{
		Enabled: 1, MetadataVersion: userspaceMetadataVersion,
		ConfigGeneration: 4, FIBGeneration: priorFIB,
		HeartbeatTimeoutMS: userspaceHeartbeatTimeoutMS,
	}
	m.ctrlWasEnabled = true
	m.bumpFIBGenerationHook = func() (uint32, error) { return bumpedFIB, nil }
	m.controlRequestHook = func(req ControlRequest, status *ProcessStatus) error {
		if req.Type != "bump_fib_generation" {
			return nil
		}
		// The helper response reflects the accepted bump's generation.
		*status = ProcessStatus{
			Enabled:                true,
			Workers:                1,
			Bindings:               readyHelperStatus().Bindings,
			NeighborGeneration:     1,
			LastSnapshotGeneration: 4,
			LastFIBGeneration:      req.Snapshot.FIBGeneration,
		}
		return nil
	}

	gotGen, err := m.BumpFIBGeneration()
	if err != nil {
		t.Fatalf("BumpFIBGeneration: %v", err)
	}
	if gotGen <= priorFIB {
		t.Fatalf("BumpFIBGeneration returned %d, want generation > prior %d", gotGen, priorFIB)
	}
	if gotGen != bumpedFIB {
		t.Fatalf("BumpFIBGeneration returned %d, want injected generation %d", gotGen, bumpedFIB)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	// #18603: the helper now owns the generation stamp in `userspace_ctrl_gen`
	// and Go leaves `userspace_ctrl.{ConfigGeneration,FIBGeneration}` dormant/zeroed.
	// Verify BumpFIBGeneration still applies the confirmed helper status into
	// Go's cache and refreshes `userspace_ctrl` enable state.
	if m.lastStatus.LastFIBGeneration != gotGen {
		t.Fatalf("lastStatus.LastFIBGeneration = %d after route-only bump, want confirmed helper generation %d", m.lastStatus.LastFIBGeneration, gotGen)
	}
	if ctrl.stored.Enabled != 1 {
		t.Fatalf("userspace_ctrl.Enabled = %d after route-only bump, want 1", ctrl.stored.Enabled)
	}
	if ctrl.stored.ConfigGeneration != 0 || ctrl.stored.FIBGeneration != 0 {
		t.Fatalf("userspace_ctrl dormant generation slots = %d/%d, want 0/0 (#18603)", ctrl.stored.ConfigGeneration, ctrl.stored.FIBGeneration)
	}
}

func TestBumpFIBGenerationDoesNotPromoteUnappliedTimeoutProfile16880(t *testing.T) {
	m, ctrl := seamedManager(t)
	proc, err := os.FindProcess(os.Getpid())
	if err != nil {
		t.Fatalf("FindProcess: %v", err)
	}
	m.proc = &exec.Cmd{Process: proc}
	const priorFIB, bumpedFIB = 41, 42
	appliedCfg, candidateCfg := &config.Config{}, &config.Config{}
	appliedCfg.Security.Flow.UDPSessionTimeout = 10
	candidateCfg.Security.Flow.UDPSessionTimeout = 60
	m.lastSnapshot = &ConfigSnapshot{
		Version:       ProtocolVersion,
		Generation:    5,
		FIBGeneration: priorFIB,
		Config:        candidateCfg,
	}
	m.appliedSnapshot = appliedSnapshot{Config: appliedCfg, Generation: 4}
	m.generation = 5
	ctrl.haveStored = true
	ctrl.stored = userspaceCtrlValue{
		Enabled: 1, MetadataVersion: userspaceMetadataVersion,
		ConfigGeneration: 5, FIBGeneration: priorFIB,
		HeartbeatTimeoutMS: userspaceHeartbeatTimeoutMS,
	}
	m.ctrlWasEnabled = true
	m.bumpFIBGenerationHook = func() (uint32, error) { return bumpedFIB, nil }
	m.controlRequestHook = func(req ControlRequest, status *ProcessStatus) error {
		if req.Type != "bump_fib_generation" {
			return nil
		}
		*status = ProcessStatus{
			Enabled:                true,
			Workers:                1,
			Bindings:               readyHelperStatus().Bindings,
			NeighborGeneration:     1,
			LastSnapshotGeneration: 5,
			LastFIBGeneration:      req.Snapshot.FIBGeneration,
		}
		return nil
	}

	profileConfig := appliedCfg
	var captureConfigGeneration, captureSnapshotGeneration uint64
	var captureConfig *config.Config
	m.SetCaptureAuthorityCommitter(func(generation uint64, snapshot *ConfigSnapshot) {
		captureConfigGeneration = generation
		if snapshot != nil {
			captureSnapshotGeneration = snapshot.Generation
			captureConfig = snapshot.Config
		}
	})
	m.SetAppliedConfigCommitter(func(_ uint64, cfg *config.Config) {
		profileConfig = cfg
	})
	if _, err := m.BumpFIBGeneration(); err != nil {
		t.Fatalf("BumpFIBGeneration: %v", err)
	}
	if captureConfigGeneration != 4 || captureSnapshotGeneration != 6 || captureConfig != candidateCfg {
		t.Fatalf("FIB-only capture commit = (config gen %d, snapshot gen %d, config %p), want (4, 6, candidate %p)",
			captureConfigGeneration, captureSnapshotGeneration, captureConfig, candidateCfg)
	}
	if profileConfig != appliedCfg {
		profileTimeout := 0
		if profileConfig != nil {
			profileTimeout = profileConfig.Security.Flow.UDPSessionTimeout
		}
		t.Fatalf("FIB-only callback promoted candidate timeout config %p (%ds), want applied config %p (10s)",
			profileConfig, profileTimeout, appliedCfg)
	}

	m.mu.Lock()
	m.markAppliedSnapshotLocked()
	m.mu.Unlock()
	if profileConfig != candidateCfg {
		t.Fatalf("applied snapshot did not update timeout profile config: got %p, want candidate %p",
			profileConfig, candidateCfg)
	}
}

func TestBumpFIBGenerationHelperRefusalDoesNotPublishStaleCtrlGeneration13933(t *testing.T) {
	m, ctrl := seamedManager(t)
	proc, err := os.FindProcess(os.Getpid())
	if err != nil {
		t.Fatalf("FindProcess: %v", err)
	}
	m.proc = &exec.Cmd{Process: proc}
	m.lastSnapshot = &ConfigSnapshot{
		Version:       ProtocolVersion,
		Generation:    4,
		FIBGeneration: 0,
		Config:        &config.Config{},
	}
	m.generation = 4
	rejected := newHelperRejection("fib generation rollback rejected")
	m.controlRequestHook = func(req ControlRequest, _ *ProcessStatus) error {
		if req.Type == "bump_fib_generation" {
			return rejected
		}
		return nil
	}

	if _, err := m.BumpFIBGeneration(); !errors.Is(err, errHelperRejected) {
		t.Fatalf("BumpFIBGeneration error = %v, want helper rejection", err)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.lastSnapshot.FIBGeneration != 0 || m.lastSnapshot.Generation != 4 {
		t.Fatalf("refusal mutated retained snapshot: FIB=%d Generation=%d, want 0/4", m.lastSnapshot.FIBGeneration, m.lastSnapshot.Generation)
	}
	if ctrl.haveStored {
		t.Fatalf("refused route-only bump wrote userspace_ctrl: %+v", ctrl.stored)
	}
}
