package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sync/semaphore"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/configstore"
)

const (
	brokenCompileConfig19261 = "apply-groups badgroup19261;\nsystem {\n  host-name broken-19261;\n}\n"

	validTakeoverConfig19261 = `system {
  host-name repaired-19261;
}
interfaces {
  em0 {
    unit 0 {
      family inet {
        address 10.99.26.1/30;
      }
    }
  }
}
`
)

func validHostTakeoverConfig19261(host string) string {
	return "system {\n  host-name " + host + ";\n}\n" +
		"interfaces {\n  em0 {\n    unit 0 {\n      family inet {\n        address 10.99.26.1/30;\n      }\n    }\n  }\n}\n"
}

func seedCompileFailedDB19261(t *testing.T, dir string) string {
	t.Helper()
	tree, errs := config.NewParser(brokenCompileConfig19261).Parse()
	if len(errs) > 0 {
		t.Fatalf("parse broken config: %v", errs[0])
	}
	if _, err := config.CompileConfigLenient(tree); err == nil {
		t.Fatal("premise broken: fixture compiled leniently; must fail compile for #1960")
	}
	db, err := configstore.NewDB(filepath.Join(dir, ".configdb"))
	if err != nil {
		t.Fatalf("NewDB: %v", err)
	}
	db.SetWriterVersion("test-19261")
	if err := db.WriteActive(tree); err != nil {
		t.Fatalf("WriteActive: %v", err)
	}
	return filepath.Join(dir, "xpf.conf")
}

func seedAbsentActiveWithHistory19261(t *testing.T, dir string) (string, string) {
	t.Helper()
	path := filepath.Join(dir, "xpf.conf")
	seed := newConfigStore(t, path)
	for _, host := range []string{"history-a-19261", "history-b-19261"} {
		if err := seed.EnterConfigure(); err != nil {
			t.Fatal(err)
		}
		if err := seed.LoadOverride(validHostTakeoverConfig19261(host)); err != nil {
			t.Fatalf("LoadOverride(%s): %v", host, err)
		}
		if _, err := seed.Commit(); err != nil {
			t.Fatalf("Commit(%s): %v", host, err)
		}
		seed.ExitConfigure()
	}
	if err := os.WriteFile(path, []byte("system { host-name stale-day0-19261; }\n"), 0o600); err != nil {
		t.Fatalf("write day-0 xpf.conf: %v", err)
	}
	activePath := filepath.Join(dir, ".configdb", "active.json")
	if err := os.Remove(activePath); err != nil {
		t.Fatalf("remove active.json: %v", err)
	}
	return path, activePath
}

func newRecoveryTestDaemon19261(t *testing.T, store *configstore.Store, cfgPath string) (*Daemon, *[]string) {
	t.Helper()
	oldLinkDir := linkDir
	linkDir = t.TempDir()
	t.Cleanup(func() { linkDir = oldLinkDir })

	var applied []string
	d := &Daemon{
		applySem: semaphore.NewWeighted(1),
		store:    store,
		opts: Options{
			ConfigFile:  cfgPath,
			NoDataplane: true,
		},
		daemonCtx: context.Background(),
	}
	d.applyBodyForTest = func(cfg *config.Config) {
		if err := d.maybeExitBootstrapOnFirstConfig(cfg); err != nil {
			d.applyErrForTest = err
			return
		}
		if cfg != nil {
			applied = append(applied, cfg.System.HostName)
		}
	}
	store.SetRollbackExecutor(d.executeConfirmedRollback)
	return d, &applied
}

// TestFailClosedBootstrapCompileFailedRecoveryExit19261 verifies the complete
// in-band recovery flow from a #1960 compile-failed active.json:
//   - loadAndBootstrapConfig enters fail-closed bootstrap (everCommitted=true,
//     compiled=nil, bootstrapMode=true);
//   - plain commitAndApply stays refused for bootstrap (#1922);
//   - invalid/compile-failing candidate commitConfirmedAndApply fails closed
//     and stays in bootstrap;
//   - valid takeover candidate commitConfirmedAndApply succeeds, exits
//     bootstrap, persists active.json, and retains first=false (#7291);
//   - a nested commitConfirmedAndApply extends that recovery window cleanly;
//   - after confirmation, plain commitAndApply and subsequent
//     commitConfirmedAndApply work normally with a real non-nil target, and a
//     restarted Store.Load succeeds cleanly.
func TestFailClosedBootstrapCompileFailedRecoveryExit19261(t *testing.T) {
	dir := t.TempDir()
	cfgPath := seedCompileFailedDB19261(t, dir)

	s := newConfigStore(t, cfgPath)
	d, applied := newRecoveryTestDaemon19261(t, s, cfgPath)

	failClosed, err := d.loadAndBootstrapConfig()
	if err != nil {
		t.Fatalf("loadAndBootstrapConfig: %v", err)
	}
	if !failClosed || !d.inBootstrap() {
		t.Fatalf("compile-failed boot state = (failClosed=%v, inBootstrap=%v), want true/true", failClosed, d.inBootstrap())
	}
	if d.bootstrapFromRefusedRollback.Load() {
		t.Fatal("premise broken: compile-failed boot must not set bootstrapFromRefusedRollback")
	}
	if !s.EverCommitted() || s.ActiveConfig() != nil {
		t.Fatalf("premise broken: EverCommitted=%v ActiveConfig=%v, want true/nil", s.EverCommitted(), s.ActiveConfig())
	}
	if target, pending, first, _ := s.RollbackTargetForArm(); target != nil || pending || first {
		t.Fatalf("premise broken: RollbackTargetForArm = (%v, pending=%v, first=%v), want (nil, false, false)", target, pending, first)
	}

	if err := s.EnterConfigure(); err != nil {
		t.Fatal(err)
	}
	defer s.ExitConfigure()
	t.Cleanup(func() { _ = s.ConfirmCommit() })

	// 1. Still-invalid candidate (inherited from broken active tree) must fail
	// closed on commitConfirmedAndApply and stay in bootstrap.
	if _, err := d.commitConfirmedAndApply(context.Background(), configstore.InternalCommitter(), 5, peerSyncNever); err == nil {
		t.Fatal("commitConfirmedAndApply of compile-failing candidate unexpectedly succeeded")
	}
	if !d.inBootstrap() || s.ActiveConfig() != nil || s.IsConfirmPending() {
		t.Fatalf("invalid candidate must leave daemon in fail-closed bootstrap; inBootstrap=%v active=%v pending=%v",
			d.inBootstrap(), s.ActiveConfig(), s.IsConfirmPending())
	}

	// 2. Stage a valid takeover config. Plain commit must remain refused in
	// fail-closed bootstrap (#1922) while directing the operator to commit
	// confirmed.
	if err := s.LoadOverride(validTakeoverConfig19261); err != nil {
		t.Fatalf("LoadOverride(valid): %v", err)
	}
	if _, err := d.commitAndApply(context.Background(), configstore.InternalCommitter(), "", peerSyncNever); err == nil || !strings.Contains(err.Error(), "bootstrap mode") {
		t.Fatalf("plain commit in #1960 fail-closed bootstrap = %v, want bootstrap mode refusal", err)
	}
	if !d.inBootstrap() || s.ActiveConfig() != nil {
		t.Fatalf("refused plain commit mutated state: inBootstrap=%v active=%v", d.inBootstrap(), s.ActiveConfig())
	}

	// 3. In-band recovery exit via commit confirmed must succeed and exit
	// bootstrap.
	compiled, err := d.commitConfirmedAndApply(context.Background(), configstore.InternalCommitter(), 5, peerSyncNever)
	if err != nil {
		t.Fatalf("commitConfirmedAndApply recovery from #1960 fail-closed bootstrap failed: %v", err)
	}
	if compiled == nil || compiled.System.HostName != "repaired-19261" {
		t.Fatalf("promoted config = %+v, want host-name repaired-19261", compiled)
	}
	if d.inBootstrap() {
		t.Fatal("daemon stayed in bootstrap mode after valid interface-claiming recovery commit confirmed")
	}
	if !s.IsConfirmPending() {
		t.Fatal("recovery commit confirmed did not arm confirm window")
	}
	if target, pending, first, _ := s.RollbackTargetForArm(); target != nil || !pending || first {
		t.Fatalf("armed recovery window = (%v, pending=%v, first=%v), want (nil, true, false)", target, pending, first)
	}

	// 4. Nested commit confirmed while recovery window is still pending (even
	// though bootstrap already exited on step 3) must extend cleanly.
	if err := s.LoadOverride(validHostTakeoverConfig19261("repaired-nested-19261")); err != nil {
		t.Fatalf("LoadOverride(nested): %v", err)
	}
	nested, err := d.commitConfirmedAndApply(context.Background(), configstore.InternalCommitter(), 5, peerSyncNever)
	if err != nil {
		t.Fatalf("nested commitConfirmedAndApply extending #1960 recovery window failed: %v", err)
	}
	if nested == nil || nested.System.HostName != "repaired-nested-19261" {
		t.Fatalf("nested promoted config = %+v, want repaired-nested-19261", nested)
	}

	// 5. Confirm recovery window; subsequent plain commit and normal commit
	// confirmed (with non-nil rollback target) must work normally.
	if err := s.ConfirmCommit(); err != nil {
		t.Fatalf("ConfirmCommit: %v", err)
	}
	if err := s.LoadOverride(validHostTakeoverConfig19261("post-recovery-plain-19261")); err != nil {
		t.Fatalf("LoadOverride(post-recovery-plain): %v", err)
	}
	if _, err := d.commitAndApply(context.Background(), configstore.InternalCommitter(), "", peerSyncNever); err != nil {
		t.Fatalf("plain commit after recovery exit failed: %v", err)
	}
	if err := s.LoadOverride(validHostTakeoverConfig19261("post-recovery-confirmed-19261")); err != nil {
		t.Fatalf("LoadOverride(post-recovery-confirmed): %v", err)
	}
	if _, err := d.commitConfirmedAndApply(context.Background(), configstore.InternalCommitter(), 5, peerSyncNever); err != nil {
		t.Fatalf("post-recovery commitConfirmedAndApply failed: %v", err)
	}
	if target, pending, first, _ := s.RollbackTargetForArm(); !pending || first || target == nil || target.System.HostName != "post-recovery-plain-19261" {
		t.Fatalf("post-recovery rollback target = (%v, pending=%v, first=%v), want post-recovery-plain-19261", target, pending, first)
	}
	if err := s.ConfirmCommit(); err != nil {
		t.Fatalf("ConfirmCommit(post-recovery): %v", err)
	}
	if len(*applied) < 4 {
		t.Fatalf("expected all 4 promoted configs to apply, applied=%v", *applied)
	}

	// 6. Verify persisted active DB loads cleanly on restart.
	restarted := newConfigStore(t, cfgPath)
	if err := restarted.Load(); err != nil {
		t.Fatalf("restarted Store.Load after recovery failed: %v", err)
	}
	if !restarted.EverCommitted() || restarted.ActiveConfig() == nil || restarted.ActiveConfig().System.HostName != "post-recovery-confirmed-19261" {
		t.Fatalf("restarted state = (everCommitted=%v, active=%v), want true / post-recovery-confirmed-19261",
			restarted.EverCommitted(), restarted.ActiveConfig())
	}
}

// TestFailClosedBootstrapAbsentActiveWithHistoryRecoveryExit19261 verifies the
// in-band recovery flow from a #10297 absent active.json with surviving
// rollback history:
//   - loadAndBootstrapConfig refuses stale day-0 import and enters fail-closed
//     bootstrap;
//   - operator restores surviving history via `rollback 1`;
//   - plain commitAndApply remains refused for bootstrap;
//   - commitConfirmedAndApply succeeds, exits bootstrap, recreates active.json
//     with the recovered config, and subsequent commits work normally.
func TestFailClosedBootstrapAbsentActiveWithHistoryRecoveryExit19261(t *testing.T) {
	dir := t.TempDir()
	cfgPath, activePath := seedAbsentActiveWithHistory19261(t, dir)

	s := newConfigStore(t, cfgPath)
	d, _ := newRecoveryTestDaemon19261(t, s, cfgPath)

	failClosed, err := d.loadAndBootstrapConfig()
	if err != nil {
		t.Fatalf("loadAndBootstrapConfig: %v", err)
	}
	if !failClosed || !d.inBootstrap() {
		t.Fatalf("absent-active boot state = (failClosed=%v, inBootstrap=%v), want true/true", failClosed, d.inBootstrap())
	}
	if !s.EverCommitted() || s.ActiveConfig() != nil {
		t.Fatalf("premise broken: EverCommitted=%v ActiveConfig=%v, want true/nil", s.EverCommitted(), s.ActiveConfig())
	}
	if _, statErr := os.Stat(activePath); !os.IsNotExist(statErr) {
		t.Fatalf("premise broken: day-0 bootstrap recreated active.json: %v", statErr)
	}

	if err := s.EnterConfigure(); err != nil {
		t.Fatal(err)
	}
	defer s.ExitConfigure()
	t.Cleanup(func() { _ = s.ConfirmCommit() })

	// Recover the surviving rollback slot 1 ("history-a-19261").
	if err := s.Rollback(1); err != nil {
		t.Fatalf("Rollback(1) from surviving history: %v", err)
	}

	// Plain commit remains refused in fail-closed bootstrap.
	if _, err := d.commitAndApply(context.Background(), configstore.InternalCommitter(), "", peerSyncNever); err == nil || !strings.Contains(err.Error(), "bootstrap mode") {
		t.Fatalf("plain commit in #10297 fail-closed bootstrap = %v, want bootstrap mode refusal", err)
	}
	if _, statErr := os.Stat(activePath); !os.IsNotExist(statErr) {
		t.Fatalf("refused plain commit must not persist active.json: %v", statErr)
	}

	// In-band recovery exit via commit confirmed must succeed and exit
	// bootstrap.
	compiled, err := d.commitConfirmedAndApply(context.Background(), configstore.InternalCommitter(), 5, peerSyncNever)
	if err != nil {
		t.Fatalf("commitConfirmedAndApply recovery from #10297 fail-closed bootstrap failed: %v", err)
	}
	if compiled == nil || compiled.System.HostName != "history-a-19261" {
		t.Fatalf("recovered config = %+v, want history-a-19261", compiled)
	}
	if d.inBootstrap() {
		t.Fatal("daemon stayed in bootstrap mode after #10297 recovery commit confirmed")
	}
	if _, statErr := os.Stat(activePath); statErr != nil {
		t.Fatalf("active.json was not persisted on #10297 recovery: %v", statErr)
	}
	if err := s.ConfirmCommit(); err != nil {
		t.Fatalf("ConfirmCommit: %v", err)
	}

	// Post-recovery plain commit and restart load work cleanly.
	if err := s.LoadOverride(validHostTakeoverConfig19261("post-10297-plain")); err != nil {
		t.Fatalf("LoadOverride: %v", err)
	}
	if _, err := d.commitAndApply(context.Background(), configstore.InternalCommitter(), "", peerSyncNever); err != nil {
		t.Fatalf("plain commit after #10297 recovery failed: %v", err)
	}
	restarted := newConfigStore(t, cfgPath)
	if err := restarted.Load(); err != nil {
		t.Fatalf("restarted Store.Load after #10297 recovery failed: %v", err)
	}
	if restarted.ActiveConfig() == nil || restarted.ActiveConfig().System.HostName != "post-10297-plain" {
		t.Fatalf("restarted active config = %v, want post-10297-plain", restarted.ActiveConfig())
	}
}

// TestFailClosedBootstrapDirectLoadWithBootstrapFlag19261 drives both
// commitAndApply and commitConfirmedAndApply directly from Store.Load returning
// ErrConfigCompile and ErrConfigAbsentWithHistory with bootstrapMode=true.
func TestFailClosedBootstrapDirectLoadWithBootstrapFlag19261(t *testing.T) {
	cases := []struct {
		name    string
		wantErr error
		setup   func(t *testing.T, dir string) string
	}{
		{
			name:    "ErrConfigCompile",
			wantErr: configstore.ErrConfigCompile,
			setup:   seedCompileFailedDB19261,
		},
		{
			name:    "ErrConfigAbsentWithHistory",
			wantErr: configstore.ErrConfigAbsentWithHistory,
			setup: func(t *testing.T, dir string) string {
				cfgPath, _ := seedAbsentActiveWithHistory19261(t, dir)
				return cfgPath
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			cfgPath := tc.setup(t, dir)
			s := newConfigStore(t, cfgPath)
			if err := s.Load(); !errors.Is(err, tc.wantErr) {
				t.Fatalf("Store.Load() = %v, want %v", err, tc.wantErr)
			}
			d, _ := newRecoveryTestDaemon19261(t, s, cfgPath)
			d.bootstrapMode.Store(true)

			if err := s.EnterConfigure(); err != nil {
				t.Fatal(err)
			}
			defer s.ExitConfigure()
			t.Cleanup(func() { _ = s.ConfirmCommit() })

			if err := s.LoadOverride(validTakeoverConfig19261); err != nil {
				t.Fatalf("LoadOverride: %v", err)
			}
			if _, err := d.commitAndApply(context.Background(), configstore.InternalCommitter(), "", peerSyncNever); err == nil || !strings.Contains(err.Error(), "bootstrap mode") {
				t.Fatalf("commitAndApply = %v, want bootstrap mode refusal", err)
			}
			compiled, err := d.commitConfirmedAndApply(context.Background(), configstore.InternalCommitter(), 5, peerSyncNever)
			if err != nil {
				t.Fatalf("commitConfirmedAndApply = %v, want nil", err)
			}
			if compiled == nil || compiled.System.HostName != "repaired-19261" {
				t.Fatalf("compiled = %+v, want repaired-19261", compiled)
			}
			if d.inBootstrap() {
				t.Fatal("daemon stayed in bootstrap mode after commitConfirmedAndApply recovery")
			}
		})
	}
}

// TestFailClosedBootstrapRecoveryTimeoutReturnsToBootstrap19261 verifies that
// if an operator arms commit confirmed out of #1960 fail-closed bootstrap and
// loses contact before confirming, auto-rollback cleanly returns to bootstrap
// while preserving EverCommitted=true (#7291/#6538), and a subsequent recovery
// commit confirmed still succeeds.
func TestFailClosedBootstrapRecoveryTimeoutReturnsToBootstrap19261(t *testing.T) {
	dir := t.TempDir()
	cfgPath := seedCompileFailedDB19261(t, dir)
	s := newConfigStore(t, cfgPath)
	d, _ := newRecoveryTestDaemon19261(t, s, cfgPath)

	failClosed, err := d.loadAndBootstrapConfig()
	if err != nil || !failClosed || !d.inBootstrap() {
		t.Fatalf("boot = (failClosed=%v, bootstrap=%v, err=%v), want true/true/nil", failClosed, d.inBootstrap(), err)
	}

	if err := s.EnterConfigure(); err != nil {
		t.Fatal(err)
	}
	defer s.ExitConfigure()
	t.Cleanup(func() { _ = s.ConfirmCommit() })

	if err := s.LoadOverride(validTakeoverConfig19261); err != nil {
		t.Fatalf("LoadOverride: %v", err)
	}
	if _, err := d.commitConfirmedAndApply(context.Background(), configstore.InternalCommitter(), 5, peerSyncNever); err != nil {
		t.Fatalf("initial recovery commitConfirmedAndApply: %v", err)
	}
	if d.inBootstrap() {
		t.Fatal("premise broken: recovery commit confirmed should have exited bootstrap")
	}

	// Simulate timeout before confirmation.
	s.InvokeRollbackTimerForTesting(s.ConfirmGenForTesting())

	if !d.inBootstrap() {
		t.Fatal("timeout of recovery commit confirmed must return daemon to bootstrap mode")
	}
	if !s.EverCommitted() {
		t.Fatal("timeout of recovery commit confirmed must preserve EverCommitted=true (#7291/#6538)")
	}
	if s.ActiveConfig() != nil {
		t.Fatalf("timeout of #1960 recovery commit confirmed left ActiveConfig=%v, want nil", s.ActiveConfig())
	}
	if d.failClosedBootstrapConfirmGen.Load() != 0 {
		t.Fatalf("failClosedBootstrapConfirmGen = %d after timeout rollback, want 0", d.failClosedBootstrapConfirmGen.Load())
	}

	// Verify a fresh Store.Load after the #1960 timeout rollback still fails
	// closed with ErrConfigCompile (never downgraded to committed=0 or normal).
	postTimeoutBoot := newConfigStore(t, cfgPath)
	if loadErr := postTimeoutBoot.Load(); !errors.Is(loadErr, configstore.ErrConfigCompile) {
		t.Fatalf("fresh Store.Load after #1960 timeout rollback = %v, want ErrConfigCompile", loadErr)
	}
	if !postTimeoutBoot.EverCommitted() || postTimeoutBoot.ActiveConfig() != nil {
		t.Fatalf("fresh Store.Load after #1960 timeout = (everCommitted=%v, active=%v), want true/nil",
			postTimeoutBoot.EverCommitted(), postTimeoutBoot.ActiveConfig())
	}

	// Operator retries recovery commit confirmed after returning to bootstrap.
	if err := s.LoadOverride(validHostTakeoverConfig19261("retry-repaired-19261")); err != nil {
		t.Fatalf("LoadOverride(retry): %v", err)
	}
	compiled, err := d.commitConfirmedAndApply(context.Background(), configstore.InternalCommitter(), 5, peerSyncNever)
	if err != nil {
		t.Fatalf("retry commitConfirmedAndApply after timeout rollback failed: %v", err)
	}
	if compiled == nil || compiled.System.HostName != "retry-repaired-19261" || d.inBootstrap() {
		t.Fatalf("retry state = (compiled=%v, inBootstrap=%v), want retry-repaired-19261 / false", compiled, d.inBootstrap())
	}
}

// TestNonBootstrapNilNonFirstTargetStillRejected17695Regression19261 pins the
// #17695 fail-closed invariants outside fail-closed bootstrap recovery:
//   - outside bootstrap, a missing active non-first target is still refused;
//   - outside fail-closed bootstrap recovery, a pending non-first window with
//     no retained target is still refused;
//   - a concurrent ConfirmCommit during a nested fail-closed bootstrap
//     extension is still refused with ErrRollbackTargetChanged.
func TestNonBootstrapNilNonFirstTargetStillRejected17695Regression19261(t *testing.T) {
	t.Run("active non-first config absent outside bootstrap", func(t *testing.T) {
		dir := t.TempDir()
		cfgPath := filepath.Join(dir, "xpf.conf")
		s := newConfigStore(t, cfgPath)
		d, _ := newRecoveryTestDaemon19261(t, s, cfgPath)

		if err := s.EnterConfigure(); err != nil {
			t.Fatal(err)
		}
		defer s.ExitConfigure()
		if err := s.LoadOverride(validHostTakeoverConfig19261("committed-normal")); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Commit(); err != nil {
			t.Fatalf("Commit: %v", err)
		}
		// Simulate an unexpected nil compiled active config outside bootstrap.
		s.SetCompiledForTesting(nil)
		if d.inBootstrap() || !s.EverCommitted() || s.ActiveConfig() != nil {
			t.Fatalf("premise broken: inBootstrap=%v everCommitted=%v active=%v", d.inBootstrap(), s.EverCommitted(), s.ActiveConfig())
		}

		if err := s.LoadOverride(validHostTakeoverConfig19261("candidate-next")); err != nil {
			t.Fatal(err)
		}
		_, err := d.commitConfirmedAndApply(context.Background(), configstore.InternalCommitter(), 5, peerSyncNever)
		if err == nil || !strings.Contains(err.Error(), "active non-first config is absent") {
			t.Fatalf("non-bootstrap nil active target error = %v, want active non-first config is absent", err)
		}
	})

	t.Run("pending non-first window with nil target outside fail-closed recovery", func(t *testing.T) {
		dir := t.TempDir()
		cfgPath := filepath.Join(dir, "xpf.conf")
		s := newConfigStore(t, cfgPath)
		d, _ := newRecoveryTestDaemon19261(t, s, cfgPath)

		if err := s.EnterConfigure(); err != nil {
			t.Fatal(err)
		}
		defer s.ExitConfigure()
		t.Cleanup(func() { _ = s.ConfirmCommit() })

		if err := s.LoadOverride(validHostTakeoverConfig19261("c1-normal")); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Commit(); err != nil {
			t.Fatalf("Commit C1: %v", err)
		}
		if err := s.LoadOverride(validHostTakeoverConfig19261("c2-armed")); err != nil {
			t.Fatal(err)
		}
		if _, err := d.commitConfirmedAndApply(context.Background(), configstore.InternalCommitter(), 5, peerSyncNever); err != nil {
			t.Fatalf("arm C2: %v", err)
		}
		s.SetConfirmPrevCfgForTesting(nil)

		if err := s.LoadOverride(validHostTakeoverConfig19261("c3-nested")); err != nil {
			t.Fatal(err)
		}
		_, err := d.commitConfirmedAndApply(context.Background(), configstore.InternalCommitter(), 5, peerSyncNever)
		if err == nil || !strings.Contains(err.Error(), "pending non-first window has no retained target") {
			t.Fatalf("non-bootstrap nil pending target error = %v, want pending non-first window has no retained target", err)
		}
	})

	t.Run("concurrent confirm during nested fail-closed recovery extension still returns ErrRollbackTargetChanged", func(t *testing.T) {
		dir := t.TempDir()
		cfgPath := seedCompileFailedDB19261(t, dir)
		s := newConfigStore(t, cfgPath)
		d, _ := newRecoveryTestDaemon19261(t, s, cfgPath)

		failClosed, err := d.loadAndBootstrapConfig()
		if err != nil || !failClosed || !d.inBootstrap() {
			t.Fatalf("boot = (failClosed=%v, bootstrap=%v, err=%v)", failClosed, d.inBootstrap(), err)
		}
		if err := s.EnterConfigureSession("ops-19261"); err != nil {
			t.Fatal(err)
		}
		defer s.ExitConfigure()
		t.Cleanup(func() { _ = s.ConfirmCommit() })

		if err := s.LoadOverrideAs("ops-19261", validTakeoverConfig19261); err != nil {
			t.Fatal(err)
		}
		auth1, err := s.AuthorizeCommit("ops-19261")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := d.commitConfirmedAndApply(context.Background(), auth1, 5, peerSyncNever); err != nil {
			t.Fatalf("initial recovery arm: %v", err)
		}

		if err := s.LoadOverrideAs("ops-19261", validHostTakeoverConfig19261("nested-race-19261")); err != nil {
			t.Fatal(err)
		}
		auth2, err := s.AuthorizeCommit("ops-19261")
		if err != nil {
			t.Fatal(err)
		}
		var once sync.Once
		var confirmErr error
		d.beforeCommitConfirmedPromotionForTest = func() {
			once.Do(func() {
				confirmErr = s.ConfirmCommitPrincipalAs("ops-19261", "source=grpc;user=ops;class=super-user")
			})
		}
		defer func() { d.beforeCommitConfirmedPromotionForTest = nil }()

		_, armErr := d.commitConfirmedAndApply(context.Background(), auth2, 5, peerSyncNever)
		if confirmErr != nil {
			t.Fatalf("concurrent confirm failed: %v", confirmErr)
		}
		if !errors.Is(armErr, configstore.ErrRollbackTargetChanged) {
			t.Fatalf("nested recovery arm under concurrent confirm = %v, want ErrRollbackTargetChanged", armErr)
		}
		if got := s.ActiveConfig().System.HostName; got != "repaired-19261" {
			t.Fatalf("refused nested recovery arm promoted %q, want repaired-19261 unchanged", got)
		}
	})
}

func rewriteConfirmRecord19261(t *testing.T, cfgPath string, mutate func(map[string]json.RawMessage)) {
	t.Helper()
	confirmPath := filepath.Join(filepath.Dir(cfgPath), ".configdb", "confirm.json")
	data, err := os.ReadFile(confirmPath)
	if err != nil {
		t.Fatalf("read confirm.json: %v", err)
	}
	newline := bytes.IndexByte(data, '\n')
	if newline < 0 {
		t.Fatal("confirm.json has no envelope header")
	}
	var record map[string]json.RawMessage
	if err := json.Unmarshal(data[newline+1:], &record); err != nil {
		t.Fatalf("decode confirm.json: %v", err)
	}
	mutate(record)
	body, err := json.MarshalIndent(record, "", "  ")
	if err != nil {
		t.Fatalf("marshal confirm.json: %v", err)
	}
	if err := os.WriteFile(confirmPath, append(data[:newline+1], body...), 0o600); err != nil {
		t.Fatalf("write confirm.json: %v", err)
	}
}

// TestFailClosedBootstrapAbsentActiveRollbackAndRestart19261 exercises all
// three #10297 unconfirmed-rollback paths at the daemon layer (#19261 R1):
//   - (a) in-process timeout + restart stays in fail-closed bootstrap (never
//     materializes a committed-empty active.json -> bootClassNormal);
//   - (b) crash/restart after confirm deadline expired boots into fail-closed
//     bootstrap with ErrConfigAbsentWithHistory and allows commit-confirmed
//     recovery exit;
//   - (c) crash/restart while confirm window is live re-hydrates
//     failClosedBootstrapConfirmGen, allows nested commit-confirmed extension,
//     and on timer expiry re-enters fail-closed bootstrap (does NOT apply an
//     empty config live) and removes active.json so restart stays fail-closed.
func TestFailClosedBootstrapAbsentActiveRollbackAndRestart19261(t *testing.T) {
	t.Run("in-process timeout rollback and restart stays fail-closed", func(t *testing.T) {
		dir := t.TempDir()
		cfgPath, activePath := seedAbsentActiveWithHistory19261(t, dir)
		s := newConfigStore(t, cfgPath)
		d, _ := newRecoveryTestDaemon19261(t, s, cfgPath)

		failClosed, err := d.loadAndBootstrapConfig()
		if err != nil || !failClosed || !d.inBootstrap() {
			t.Fatalf("boot = (failClosed=%v, bootstrap=%v, err=%v)", failClosed, d.inBootstrap(), err)
		}
		if err := s.EnterConfigure(); err != nil {
			t.Fatal(err)
		}
		defer s.ExitConfigure()
		if err := s.Rollback(1); err != nil {
			t.Fatal(err)
		}
		if _, err := d.commitConfirmedAndApply(context.Background(), configstore.InternalCommitter(), 10, peerSyncNever); err != nil {
			t.Fatalf("recovery commitConfirmedAndApply: %v", err)
		}
		if d.inBootstrap() {
			t.Fatal("premise broken: recovery commit confirmed must exit bootstrap")
		}

		// Timeout before confirm -> must re-enter bootstrap and remove active.json.
		s.InvokeRollbackTimerForTesting(s.ConfirmGenForTesting())
		if !d.inBootstrap() || !s.EverCommitted() || s.ActiveConfig() != nil {
			t.Fatalf("post-timeout state = (bootstrap=%v, everCommitted=%v, active=%v), want true/true/nil",
				d.inBootstrap(), s.EverCommitted(), s.ActiveConfig())
		}
		if _, statErr := os.Stat(activePath); !os.IsNotExist(statErr) {
			t.Fatalf("active.json must be removed on #10297 timeout, stat err = %v", statErr)
		}

		// Restarting after timeout must hit ErrConfigAbsentWithHistory -> bootstrap.
		probe := newConfigStore(t, cfgPath)
		if loadErr := probe.Load(); !errors.Is(loadErr, configstore.ErrConfigAbsentWithHistory) {
			t.Fatalf("post-timeout Store.Load() = %v, want ErrConfigAbsentWithHistory", loadErr)
		}
		restartedStore := newConfigStore(t, cfgPath)
		restartedDaemon, _ := newRecoveryTestDaemon19261(t, restartedStore, cfgPath)
		fc2, err := restartedDaemon.loadAndBootstrapConfig()
		if err != nil || !fc2 || !restartedDaemon.inBootstrap() {
			t.Fatalf("restarted loadAndBootstrapConfig = (failClosed=%v, bootstrap=%v, err=%v), want true/true/nil",
				fc2, restartedDaemon.inBootstrap(), err)
		}
	})

	t.Run("crash restart after confirm deadline expired boots fail-closed and recovers", func(t *testing.T) {
		dir := t.TempDir()
		cfgPath, activePath := seedAbsentActiveWithHistory19261(t, dir)
		s := newConfigStore(t, cfgPath)
		d, _ := newRecoveryTestDaemon19261(t, s, cfgPath)

		if fc, err := d.loadAndBootstrapConfig(); err != nil || !fc || !d.inBootstrap() {
			t.Fatalf("boot = (failClosed=%v, bootstrap=%v, err=%v)", fc, d.inBootstrap(), err)
		}
		if err := s.EnterConfigure(); err != nil {
			t.Fatal(err)
		}
		if err := s.Rollback(1); err != nil {
			t.Fatal(err)
		}
		if _, err := d.commitConfirmedAndApply(context.Background(), configstore.InternalCommitter(), 10, peerSyncNever); err != nil {
			t.Fatalf("recovery commitConfirmedAndApply: %v", err)
		}
		s.ExitConfigure()
		s.CancelConfirmTimerForTesting()

		rewriteConfirmRecord19261(t, cfgPath, func(rec map[string]json.RawMessage) {
			raw, err := json.Marshal(time.Now().Add(-2 * time.Minute))
			if err != nil {
				t.Fatal(err)
			}
			rec["deadline"] = raw
		})

		restartedStore := newConfigStore(t, cfgPath)
		restartedDaemon, _ := newRecoveryTestDaemon19261(t, restartedStore, cfgPath)
		fc2, err := restartedDaemon.loadAndBootstrapConfig()
		if err != nil || !fc2 || !restartedDaemon.inBootstrap() {
			t.Fatalf("expired-restart loadAndBootstrapConfig = (failClosed=%v, bootstrap=%v, err=%v), want true/true/nil",
				fc2, restartedDaemon.inBootstrap(), err)
		}
		if restartedStore.ActiveConfig() != nil || !restartedStore.EverCommitted() {
			t.Fatalf("expired-restart state = (everCommitted=%v, active=%v), want true/nil",
				restartedStore.EverCommitted(), restartedStore.ActiveConfig())
		}
		if _, statErr := os.Stat(activePath); !os.IsNotExist(statErr) {
			t.Fatalf("expired #10297 recovery must remove active.json, stat err = %v", statErr)
		}

		// Operator can recover in-band via commit confirmed (plain commit refused).
		if err := restartedStore.EnterConfigure(); err != nil {
			t.Fatal(err)
		}
		defer restartedStore.ExitConfigure()
		t.Cleanup(func() { _ = restartedStore.ConfirmCommit() })
		if err := restartedStore.LoadOverride(validHostTakeoverConfig19261("recovered-after-expired-10297")); err != nil {
			t.Fatal(err)
		}
		if _, err := restartedDaemon.commitAndApply(context.Background(), configstore.InternalCommitter(), "", peerSyncNever); err == nil || !strings.Contains(err.Error(), "bootstrap mode") {
			t.Fatalf("plain commit after expired #10297 recovery = %v, want bootstrap mode refusal", err)
		}
		if _, err := restartedDaemon.commitConfirmedAndApply(context.Background(), configstore.InternalCommitter(), 5, peerSyncNever); err != nil {
			t.Fatalf("commitConfirmedAndApply after expired #10297 recovery: %v", err)
		}
		if restartedDaemon.inBootstrap() {
			t.Fatal("daemon stayed in bootstrap after commitConfirmedAndApply recovery")
		}
	})

	t.Run("crash restart while confirm window is live re-hydrates gen, extends, and rolls back fail-closed", func(t *testing.T) {
		dir := t.TempDir()
		cfgPath, activePath := seedAbsentActiveWithHistory19261(t, dir)
		s := newConfigStore(t, cfgPath)
		d, _ := newRecoveryTestDaemon19261(t, s, cfgPath)

		if fc, err := d.loadAndBootstrapConfig(); err != nil || !fc || !d.inBootstrap() {
			t.Fatalf("boot = (failClosed=%v, bootstrap=%v, err=%v)", fc, d.inBootstrap(), err)
		}
		if err := s.EnterConfigure(); err != nil {
			t.Fatal(err)
		}
		if err := s.Rollback(1); err != nil {
			t.Fatal(err)
		}
		if _, err := d.commitConfirmedAndApply(context.Background(), configstore.InternalCommitter(), 10, peerSyncNever); err != nil {
			t.Fatalf("recovery commitConfirmedAndApply: %v", err)
		}
		s.ExitConfigure()
		s.CancelConfirmTimerForTesting()

		// Simulate daemon restart while confirm window is still live.
		restartedStore := newConfigStore(t, cfgPath)
		restartedDaemon, applied := newRecoveryTestDaemon19261(t, restartedStore, cfgPath)
		t.Cleanup(func() { restartedStore.CancelConfirmTimerForTesting() })
		fc2, err := restartedDaemon.loadAndBootstrapConfig()
		if err != nil || fc2 || restartedDaemon.inBootstrap() {
			t.Fatalf("live-restart loadAndBootstrapConfig = (failClosed=%v, bootstrap=%v, err=%v), want false/false/nil",
				fc2, restartedDaemon.inBootstrap(), err)
		}
		if got, want := restartedDaemon.failClosedBootstrapConfirmGen.Load(), restartedStore.ConfirmGenForTesting(); got == 0 || got != want {
			t.Fatalf("re-hydrated failClosedBootstrapConfirmGen = %d, want %d", got, want)
		}

		// Nested extension after restart must succeed.
		if err := restartedStore.EnterConfigure(); err != nil {
			t.Fatal(err)
		}
		defer restartedStore.ExitConfigure()
		if err := restartedStore.LoadOverride(validHostTakeoverConfig19261("nested-live-restart-10297")); err != nil {
			t.Fatal(err)
		}
		if _, err := restartedDaemon.commitConfirmedAndApply(context.Background(), configstore.InternalCommitter(), 10, peerSyncNever); err != nil {
			t.Fatalf("nested commitConfirmedAndApply after live #10297 restart failed: %v", err)
		}
		appliedBeforeTimeout := len(*applied)

		// Timer expires -> must re-enter bootstrap without applying empty config
		// live, and remove active.json so next restart hits ErrConfigAbsentWithHistory.
		restartedStore.InvokeRollbackTimerForTesting(restartedStore.ConfirmGenForTesting())
		if !restartedDaemon.inBootstrap() {
			t.Fatal("post-restart #10297 timeout must re-enter bootstrap mode (must not apply empty config live)")
		}
		if len(*applied) != appliedBeforeTimeout {
			t.Fatalf("post-restart #10297 timeout applied a config live: applied=%v", *applied)
		}
		if _, statErr := os.Stat(activePath); !os.IsNotExist(statErr) {
			t.Fatalf("post-restart #10297 timeout must remove active.json, stat err = %v", statErr)
		}
		probe := newConfigStore(t, cfgPath)
		if loadErr := probe.Load(); !errors.Is(loadErr, configstore.ErrConfigAbsentWithHistory) {
			t.Fatalf("final Store.Load() = %v, want ErrConfigAbsentWithHistory", loadErr)
		}
	})
}

// TestFailClosedBootstrapRestartWhilePendingNestedExtension1960_19261 verifies
// that restarting xpfd while a #1960 recovery commit-confirmed window is still
// pending re-hydrates failClosedBootstrapConfirmGen so a nested extension
// succeeds instead of hitting #17695's nil-retained-target refusal.
func TestFailClosedBootstrapRestartWhilePendingNestedExtension1960_19261(t *testing.T) {
	dir := t.TempDir()
	cfgPath := seedCompileFailedDB19261(t, dir)
	s := newConfigStore(t, cfgPath)
	d, _ := newRecoveryTestDaemon19261(t, s, cfgPath)

	if fc, err := d.loadAndBootstrapConfig(); err != nil || !fc || !d.inBootstrap() {
		t.Fatalf("boot = (failClosed=%v, bootstrap=%v, err=%v)", fc, d.inBootstrap(), err)
	}
	if err := s.EnterConfigure(); err != nil {
		t.Fatal(err)
	}
	if err := s.LoadOverride(validTakeoverConfig19261); err != nil {
		t.Fatal(err)
	}
	if _, err := d.commitConfirmedAndApply(context.Background(), configstore.InternalCommitter(), 10, peerSyncNever); err != nil {
		t.Fatalf("initial recovery commitConfirmedAndApply: %v", err)
	}
	s.ExitConfigure()
	s.CancelConfirmTimerForTesting()

	restartedStore := newConfigStore(t, cfgPath)
	restartedDaemon, _ := newRecoveryTestDaemon19261(t, restartedStore, cfgPath)
	t.Cleanup(func() { _ = restartedStore.ConfirmCommit() })
	if fc, err := restartedDaemon.loadAndBootstrapConfig(); err != nil || fc || restartedDaemon.inBootstrap() {
		t.Fatalf("live-restart loadAndBootstrapConfig = (failClosed=%v, bootstrap=%v, err=%v), want false/false/nil",
			fc, restartedDaemon.inBootstrap(), err)
	}
	if got, want := restartedDaemon.failClosedBootstrapConfirmGen.Load(), restartedStore.ConfirmGenForTesting(); got == 0 || got != want {
		t.Fatalf("re-hydrated failClosedBootstrapConfirmGen = %d, want %d", got, want)
	}

	if err := restartedStore.EnterConfigure(); err != nil {
		t.Fatal(err)
	}
	defer restartedStore.ExitConfigure()
	if err := restartedStore.LoadOverride(validHostTakeoverConfig19261("nested-after-1960-restart")); err != nil {
		t.Fatal(err)
	}
	compiled, err := restartedDaemon.commitConfirmedAndApply(context.Background(), configstore.InternalCommitter(), 10, peerSyncNever)
	if err != nil {
		t.Fatalf("nested commitConfirmedAndApply after #1960 restart failed: %v", err)
	}
	if compiled == nil || compiled.System.HostName != "nested-after-1960-restart" {
		t.Fatalf("nested compiled = %+v, want nested-after-1960-restart", compiled)
	}
	if err := restartedStore.ConfirmCommit(); err != nil {
		t.Fatalf("ConfirmCommit: %v", err)
	}
}

// TestFailClosedBootstrapUncompilableRecoveredConfirm6538Recovery19261 covers
// both #6538 entry paths (a recovered non-first confirm.json whose PrevTree no
// longer compiles):
//   - (a) expired during downtime -> Load returns ErrConfigCompile -> bootstrap
//     -> plain commit refused -> commitConfirmedAndApply exits bootstrap;
//   - (b) still live on boot -> nested commitConfirmedAndApply extends cleanly
//     -> timeout fires executeConfirmedRollback -> enters bootstrap with
//     ErrConfigCompile durable on disk -> commitConfirmedAndApply exits.
func TestFailClosedBootstrapUncompilableRecoveredConfirm6538Recovery19261(t *testing.T) {
	seed6538 := func(t *testing.T, deadline time.Time) string {
		t.Helper()
		dir := t.TempDir()
		cfgPath := filepath.Join(dir, "xpf.conf")
		seed := newConfigStore(t, cfgPath)
		if err := seed.EnterConfigure(); err != nil {
			t.Fatal(err)
		}
		if err := seed.LoadOverride(validHostTakeoverConfig19261("c1-prior-6538")); err != nil {
			t.Fatal(err)
		}
		if _, err := seed.Commit(); err != nil {
			t.Fatal(err)
		}
		if err := seed.LoadOverride(validHostTakeoverConfig19261("c2-unconfirmed-6538")); err != nil {
			t.Fatal(err)
		}
		if _, err := seed.CommitConfirmed(10); err != nil {
			t.Fatal(err)
		}
		seed.ExitConfigure()
		seed.CancelConfirmTimerForTesting()

		brokenTree, perrs := config.NewParser("apply-groups badgroup6538;\nsystem {\n  host-name broken-6538;\n}\n").Parse()
		if len(perrs) > 0 {
			t.Fatalf("parse broken tree: %v", perrs[0])
		}
		brokenJSON, err := json.Marshal(brokenTree)
		if err != nil {
			t.Fatal(err)
		}
		deadlineJSON, err := json.Marshal(deadline)
		if err != nil {
			t.Fatal(err)
		}
		rewriteConfirmRecord19261(t, cfgPath, func(rec map[string]json.RawMessage) {
			rec["prev_tree"] = brokenJSON
			rec["deadline"] = deadlineJSON
		})
		return cfgPath
	}

	t.Run("expired uncompilable confirm target enters fail-closed bootstrap and exits via commit confirmed", func(t *testing.T) {
		cfgPath := seed6538(t, time.Now().Add(-2*time.Minute))
		s := newConfigStore(t, cfgPath)
		d, _ := newRecoveryTestDaemon19261(t, s, cfgPath)

		fc, err := d.loadAndBootstrapConfig()
		if err != nil || !fc || !d.inBootstrap() {
			t.Fatalf("boot = (failClosed=%v, bootstrap=%v, err=%v), want true/true/nil", fc, d.inBootstrap(), err)
		}
		if !s.EverCommitted() || s.ActiveConfig() != nil {
			t.Fatalf("state = (everCommitted=%v, active=%v), want true/nil", s.EverCommitted(), s.ActiveConfig())
		}

		if err := s.EnterConfigure(); err != nil {
			t.Fatal(err)
		}
		defer s.ExitConfigure()
		t.Cleanup(func() { _ = s.ConfirmCommit() })
		if err := s.LoadOverride(validHostTakeoverConfig19261("repaired-expired-6538")); err != nil {
			t.Fatal(err)
		}
		if _, err := d.commitAndApply(context.Background(), configstore.InternalCommitter(), "", peerSyncNever); err == nil || !strings.Contains(err.Error(), "bootstrap mode") {
			t.Fatalf("plain commit = %v, want bootstrap mode refusal", err)
		}
		compiled, err := d.commitConfirmedAndApply(context.Background(), configstore.InternalCommitter(), 5, peerSyncNever)
		if err != nil {
			t.Fatalf("commitConfirmedAndApply from expired #6538 bootstrap: %v", err)
		}
		if compiled == nil || compiled.System.HostName != "repaired-expired-6538" || d.inBootstrap() {
			t.Fatalf("recovery state = (compiled=%v, bootstrap=%v), want repaired-expired-6538/false", compiled, d.inBootstrap())
		}
	})

	t.Run("live uncompilable confirm target extends, times out to bootstrap, and exits via commit confirmed", func(t *testing.T) {
		cfgPath := seed6538(t, time.Now().Add(30*time.Minute))
		s := newConfigStore(t, cfgPath)
		d, _ := newRecoveryTestDaemon19261(t, s, cfgPath)
		t.Cleanup(func() { s.CancelConfirmTimerForTesting() })

		fc, err := d.loadAndBootstrapConfig()
		if err != nil || fc || d.inBootstrap() {
			t.Fatalf("boot = (failClosed=%v, bootstrap=%v, err=%v), want false/false/nil", fc, d.inBootstrap(), err)
		}
		if got, want := d.failClosedBootstrapConfirmGen.Load(), s.ConfirmGenForTesting(); got == 0 || got != want {
			t.Fatalf("re-hydrated failClosedBootstrapConfirmGen = %d, want %d", got, want)
		}

		if err := s.EnterConfigure(); err != nil {
			t.Fatal(err)
		}
		defer s.ExitConfigure()
		t.Cleanup(func() { _ = s.ConfirmCommit() })

		// Nested extension while live #6538 window is pending succeeds.
		if err := s.LoadOverride(validHostTakeoverConfig19261("nested-live-6538")); err != nil {
			t.Fatal(err)
		}
		if _, err := d.commitConfirmedAndApply(context.Background(), configstore.InternalCommitter(), 10, peerSyncNever); err != nil {
			t.Fatalf("nested commitConfirmedAndApply over live #6538 window: %v", err)
		}

		// Timer fires -> enters fail-closed bootstrap and persists broken PrevTree
		// as committed (so restart returns ErrConfigCompile).
		s.InvokeRollbackTimerForTesting(s.ConfirmGenForTesting())
		if !d.inBootstrap() || !s.EverCommitted() || s.ActiveConfig() != nil {
			t.Fatalf("post-timeout #6538 state = (bootstrap=%v, everCommitted=%v, active=%v), want true/true/nil",
				d.inBootstrap(), s.EverCommitted(), s.ActiveConfig())
		}
		probe := newConfigStore(t, cfgPath)
		if loadErr := probe.Load(); !errors.Is(loadErr, configstore.ErrConfigCompile) {
			t.Fatalf("fresh Store.Load after #6538 timeout = %v, want ErrConfigCompile", loadErr)
		}

		// Operator exits bootstrap in-band via commit confirmed.
		if err := s.LoadOverride(validHostTakeoverConfig19261("repaired-live-6538")); err != nil {
			t.Fatal(err)
		}
		compiled, err := d.commitConfirmedAndApply(context.Background(), configstore.InternalCommitter(), 5, peerSyncNever)
		if err != nil {
			t.Fatalf("commitConfirmedAndApply after #6538 timeout bootstrap: %v", err)
		}
		if compiled == nil || compiled.System.HostName != "repaired-live-6538" || d.inBootstrap() {
			t.Fatalf("recovery state = (compiled=%v, bootstrap=%v), want repaired-live-6538/false", compiled, d.inBootstrap())
		}
	})
}
