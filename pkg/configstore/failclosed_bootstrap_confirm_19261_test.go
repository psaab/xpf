package configstore

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
)

// TestRollbackTargetForArmAndConfirmCommitFromCompileFailed19261 pins the
// configstore half of #19261 for a #1960 compile-failed active.json:
//   - Load returns ErrConfigCompile with EverCommitted=true and ActiveConfig=nil;
//   - RollbackTargetForArm reports (nil, pending=false, first=false, gen);
//   - CommitConfirmedGenAndConfirmAs rejects a stale confirmGen with
//     ErrRollbackTargetChanged, promotes a valid candidate with the matching
//     confirmGen, keeps confirmPrevFirst=false (#7291), and persists a clean
//     active DB that reloads without error after ConfirmCommit.
func TestRollbackTargetForArmAndConfirmCommitFromCompileFailed19261(t *testing.T) {
	dir := t.TempDir()
	tree, errs := config.NewParser("apply-groups badgroup19261;\nsystem {\n  host-name broken-19261;\n}\n").Parse()
	if len(errs) > 0 {
		t.Fatalf("parse broken config: %v", errs[0])
	}
	db, err := NewDB(filepath.Join(dir, ".configdb"))
	if err != nil {
		t.Fatal(err)
	}
	db.SetWriterVersion("test-19261")
	if err := db.WriteActive(tree); err != nil {
		t.Fatalf("WriteActive: %v", err)
	}

	cfgPath := filepath.Join(dir, "xpf.conf")
	st, err := New(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	if err := st.Load(); !errors.Is(err, ErrConfigCompile) {
		t.Fatalf("Load() = %v, want ErrConfigCompile", err)
	}

	target, pending, first, confirmGen := st.RollbackTargetForArm()
	if target != nil || pending || first {
		t.Fatalf("RollbackTargetForArm = (%v, pending=%v, first=%v), want (nil, false, false)", target, pending, first)
	}

	if err := st.EnterConfigure(); err != nil {
		t.Fatal(err)
	}
	defer st.ExitConfigure()
	t.Cleanup(func() { _ = st.ConfirmCommit() })

	if err := st.LoadOverride("system { host-name repaired-19261; }"); err != nil {
		t.Fatalf("LoadOverride: %v", err)
	}
	_, candGen, err := st.CompileCandidateGen()
	if err != nil {
		t.Fatalf("CompileCandidateGen: %v", err)
	}

	// Stale confirmGen must still fail closed with ErrRollbackTargetChanged.
	if _, err := st.CommitConfirmedGenAndConfirmAs(InternalCommitter(), 5, candGen, confirmGen+1); !errors.Is(err, ErrRollbackTargetChanged) {
		t.Fatalf("stale confirmGen error = %v, want ErrRollbackTargetChanged", err)
	}

	compiled, err := st.CommitConfirmedGenAndConfirmAs(InternalCommitter(), 5, candGen, confirmGen)
	if err != nil {
		t.Fatalf("CommitConfirmedGenAndConfirmAs: %v", err)
	}
	if compiled == nil || compiled.System.HostName != "repaired-19261" {
		t.Fatalf("compiled = %+v, want repaired-19261", compiled)
	}
	target, pending, first, _ = st.RollbackTargetForArm()
	if target != nil || !pending || first {
		t.Fatalf("armed RollbackTargetForArm = (%v, pending=%v, first=%v), want (nil, true, false)", target, pending, first)
	}
	if err := st.ConfirmCommit(); err != nil {
		t.Fatalf("ConfirmCommit: %v", err)
	}

	reloaded, err := New(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(reloaded.Close)
	if err := reloaded.Load(); err != nil {
		t.Fatalf("reloaded Load() = %v, want nil", err)
	}
	if !reloaded.EverCommitted() || reloaded.ActiveConfig() == nil || reloaded.ActiveConfig().System.HostName != "repaired-19261" {
		t.Fatalf("reloaded state = (everCommitted=%v, active=%v), want true / repaired-19261",
			reloaded.EverCommitted(), reloaded.ActiveConfig())
	}
}

// TestRollbackTargetForArmAndConfirmCommitFromAbsentActiveWithHistory19261 pins
// the configstore half of #19261 for a #10297 absent active.json with surviving
// rollback history:
//   - Load returns ErrConfigAbsentWithHistory with EverCommitted=true,
//     ActiveConfig=nil, and surviving history loaded;
//   - RollbackTargetForArm reports (nil, pending=false, first=false, gen);
//   - Rollback(1) + CommitConfirmedGenAndConfirmAs promotes the recovered
//     config, keeps EverCommitted=true and confirmPrevFirst=false, and persists
//     a clean active DB that reloads without error after ConfirmCommit.
func TestRollbackTargetForArmAndConfirmCommitFromAbsentActiveWithHistory19261(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "xpf.conf")
	seed, err := New(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(seed.Close)
	for _, host := range []string{"history-a-19261", "history-b-19261"} {
		if err := seed.EnterConfigure(); err != nil {
			t.Fatal(err)
		}
		if err := seed.LoadOverride("system { host-name " + host + "; }"); err != nil {
			t.Fatal(err)
		}
		if _, err := seed.Commit(); err != nil {
			t.Fatal(err)
		}
		seed.ExitConfigure()
	}
	if err := os.Remove(filepath.Join(dir, ".configdb", "active.json")); err != nil {
		t.Fatal(err)
	}

	st, err := New(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	if err := st.Load(); !errors.Is(err, ErrConfigAbsentWithHistory) {
		t.Fatalf("Load() = %v, want ErrConfigAbsentWithHistory", err)
	}

	target, pending, first, confirmGen := st.RollbackTargetForArm()
	if target != nil || pending || first {
		t.Fatalf("RollbackTargetForArm = (%v, pending=%v, first=%v), want (nil, false, false)", target, pending, first)
	}

	if err := st.EnterConfigure(); err != nil {
		t.Fatal(err)
	}
	defer st.ExitConfigure()
	t.Cleanup(func() { _ = st.ConfirmCommit() })

	if err := st.Rollback(1); err != nil {
		t.Fatalf("Rollback(1): %v", err)
	}
	_, candGen, err := st.CompileCandidateGen()
	if err != nil {
		t.Fatalf("CompileCandidateGen: %v", err)
	}
	compiled, err := st.CommitConfirmedGenAndConfirmAs(InternalCommitter(), 5, candGen, confirmGen)
	if err != nil {
		t.Fatalf("CommitConfirmedGenAndConfirmAs: %v", err)
	}
	if compiled == nil || compiled.System.HostName != "history-a-19261" {
		t.Fatalf("compiled = %+v, want history-a-19261", compiled)
	}
	if err := st.ConfirmCommit(); err != nil {
		t.Fatalf("ConfirmCommit: %v", err)
	}

	reloaded, err := New(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(reloaded.Close)
	if err := reloaded.Load(); err != nil {
		t.Fatalf("reloaded Load() = %v, want nil", err)
	}
	if !reloaded.EverCommitted() || reloaded.ActiveConfig() == nil || reloaded.ActiveConfig().System.HostName != "history-a-19261" {
		t.Fatalf("reloaded state = (everCommitted=%v, active=%v), want true / history-a-19261",
			reloaded.EverCommitted(), reloaded.ActiveConfig())
	}
}

func seedAbsentActiveStore19261(t *testing.T) (dir, cfgPath, activePath string) {
	t.Helper()
	dir = t.TempDir()
	cfgPath = filepath.Join(dir, "xpf.conf")
	seed, err := New(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(seed.Close)
	for _, host := range []string{"history-a-19261", "history-b-19261"} {
		if err := seed.EnterConfigure(); err != nil {
			t.Fatal(err)
		}
		if err := seed.LoadOverride("system { host-name " + host + "; }"); err != nil {
			t.Fatal(err)
		}
		if _, err := seed.Commit(); err != nil {
			t.Fatal(err)
		}
		seed.ExitConfigure()
	}
	activePath = filepath.Join(dir, ".configdb", "active.json")
	if err := os.Remove(activePath); err != nil {
		t.Fatal(err)
	}
	return dir, cfgPath, activePath
}

func armFromAbsentActive19261(t *testing.T, cfgPath string) *Store {
	t.Helper()
	st, err := New(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	if err := st.Load(); !errors.Is(err, ErrConfigAbsentWithHistory) {
		t.Fatalf("Load() = %v, want ErrConfigAbsentWithHistory", err)
	}
	if !st.activeAbsent {
		t.Fatal("premise broken: activeAbsent must be true after ErrConfigAbsentWithHistory")
	}
	if err := st.EnterConfigure(); err != nil {
		t.Fatal(err)
	}
	if err := st.Rollback(1); err != nil {
		t.Fatalf("Rollback(1): %v", err)
	}
	_, candGen, err := st.CompileCandidateGen()
	if err != nil {
		t.Fatalf("CompileCandidateGen: %v", err)
	}
	_, _, _, confirmGen := st.RollbackTargetForArm()
	if _, err := st.CommitConfirmedGenAndConfirmAs(InternalCommitter(), 10, candGen, confirmGen); err != nil {
		t.Fatalf("CommitConfirmedGenAndConfirmAs: %v", err)
	}
	st.ExitConfigure()
	rec, err := st.db.ReadConfirm()
	if err != nil || rec == nil || !rec.PrevAbsent || rec.FirstCommit {
		t.Fatalf("confirm record = (%+v, err=%v), want PrevAbsent=true FirstCommit=false", rec, err)
	}
	return st
}

// TestAbsentActiveConfirmRollbackPreservesAbsentAcrossAllModes19261 pins all
// three #10297 unconfirmed-rollback paths (#19261 R1 blocker):
//   - (a) in-process timeout (PromoteRollback) removes active.json rather than
//     writing a committed-empty DB, so a restart still returns
//     ErrConfigAbsentWithHistory;
//   - (b) crash/restart after confirm deadline expired during downtime removes
//     active.json, clears confirm.json, and returns ErrConfigAbsentWithHistory;
//   - (c) crash/restart while confirm window is live keeps confirmPrevCfg=nil
//     and PrevAbsent=true across nested arms, and timer expiry removes
//     active.json so a subsequent restart still returns
//     ErrConfigAbsentWithHistory.
func TestAbsentActiveConfirmRollbackPreservesAbsentAcrossAllModes19261(t *testing.T) {
	t.Run("in-process timeout rollback removes active.json and restart stays fail-closed", func(t *testing.T) {
		_, cfgPath, activePath := seedAbsentActiveStore19261(t)
		st := armFromAbsentActive19261(t, cfgPath)
		if _, err := os.Stat(activePath); err != nil {
			t.Fatalf("premise broken: active.json should exist while confirm is pending: %v", err)
		}

		prevCfg, ok := st.PromoteRollback(st.ConfirmGenForTesting())
		if !ok || prevCfg != nil {
			t.Fatalf("PromoteRollback = (%v, %v), want (nil, true)", prevCfg, ok)
		}
		if !st.EverCommitted() || st.ActiveConfig() != nil || !st.activeAbsent {
			t.Fatalf("post-rollback state = (everCommitted=%v, active=%v, activeAbsent=%v), want true/nil/true",
				st.EverCommitted(), st.ActiveConfig(), st.activeAbsent)
		}
		if _, err := os.Stat(activePath); !os.IsNotExist(err) {
			t.Fatalf("active.json must be removed on #10297 rollback, stat err = %v", err)
		}

		restarted, err := New(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(restarted.Close)
		if err := restarted.Load(); !errors.Is(err, ErrConfigAbsentWithHistory) {
			t.Fatalf("restarted Load() = %v, want ErrConfigAbsentWithHistory (must not boot into committed-empty normal)", err)
		}
		if restarted.ActiveConfig() != nil || !restarted.EverCommitted() {
			t.Fatalf("restarted state = (everCommitted=%v, active=%v), want true/nil",
				restarted.EverCommitted(), restarted.ActiveConfig())
		}
	})

	t.Run("crash restart after confirm deadline expired stays fail-closed", func(t *testing.T) {
		_, cfgPath, activePath := seedAbsentActiveStore19261(t)
		st := armFromAbsentActive19261(t, cfgPath)
		st.CancelConfirmTimerForTesting()

		rec, err := st.db.ReadConfirm()
		if err != nil || rec == nil {
			t.Fatalf("ReadConfirm: rec=%v err=%v", rec, err)
		}
		rec.Deadline = time.Now().Add(-2 * time.Minute)
		if err := st.db.WriteConfirm(rec); err != nil {
			t.Fatalf("WriteConfirm(expired): %v", err)
		}

		restarted, err := New(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(restarted.Close)
		if err := restarted.Load(); !errors.Is(err, ErrConfigAbsentWithHistory) {
			t.Fatalf("expired recovery Load() = %v, want ErrConfigAbsentWithHistory", err)
		}
		if restarted.ActiveConfig() != nil || !restarted.EverCommitted() || !restarted.activeAbsent {
			t.Fatalf("expired recovery state = (everCommitted=%v, active=%v, activeAbsent=%v), want true/nil/true",
				restarted.EverCommitted(), restarted.ActiveConfig(), restarted.activeAbsent)
		}
		if _, err := os.Stat(activePath); !os.IsNotExist(err) {
			t.Fatalf("expired #10297 recovery must remove active.json, stat err = %v", err)
		}
		if afterRec, err := restarted.db.ReadConfirm(); err != nil || afterRec != nil {
			t.Fatalf("expired #10297 recovery must clear confirm.json, got (%v, %v)", afterRec, err)
		}
	})

	t.Run("crash restart while confirm window is live keeps nil target and removes active.json on expiry", func(t *testing.T) {
		_, cfgPath, activePath := seedAbsentActiveStore19261(t)
		st := armFromAbsentActive19261(t, cfgPath)
		st.CancelConfirmTimerForTesting()

		restarted, err := New(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(restarted.Close)
		if err := restarted.Load(); err != nil {
			t.Fatalf("live-window restart Load() = %v, want nil", err)
		}
		t.Cleanup(func() { restarted.CancelConfirmTimerForTesting() })
		if !restarted.IsConfirmPending() {
			t.Fatal("live-window restart did not re-arm confirm timer")
		}
		target, pending, first, gen := restarted.RollbackTargetForArm()
		if target != nil || !pending || first {
			t.Fatalf("restarted RollbackTargetForArm = (%v, pending=%v, first=%v), want (nil, true, false)",
				target, pending, first)
		}
		recGen, ok := restarted.RecoveredUncompiledConfirmGen()
		if !ok || recGen != gen {
			t.Fatalf("RecoveredUncompiledConfirmGen = (%d, %v), want (%d, true)", recGen, ok, gen)
		}

		// Nested extension after restart must preserve PrevAbsent=true.
		if err := restarted.EnterConfigure(); err != nil {
			t.Fatal(err)
		}
		if err := restarted.LoadOverride("system { host-name nested-after-restart-19261; }"); err != nil {
			t.Fatal(err)
		}
		_, candGen, err := restarted.CompileCandidateGen()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := restarted.CommitConfirmedGenAndConfirmAs(InternalCommitter(), 10, candGen, gen); err != nil {
			t.Fatalf("nested CommitConfirmedGenAndConfirmAs after restart: %v", err)
		}
		restarted.ExitConfigure()
		rec, err := restarted.db.ReadConfirm()
		if err != nil || rec == nil || !rec.PrevAbsent || rec.FirstCommit {
			t.Fatalf("nested confirm record = (%+v, err=%v), want PrevAbsent=true FirstCommit=false", rec, err)
		}

		// Timer fires -> must remove active.json and return (nil, true).
		prevCfg, promoted := restarted.PromoteRollback(restarted.ConfirmGenForTesting())
		if !promoted || prevCfg != nil {
			t.Fatalf("PromoteRollback after live restart = (%v, %v), want (nil, true)", prevCfg, promoted)
		}
		if _, err := os.Stat(activePath); !os.IsNotExist(err) {
			t.Fatalf("active.json must be removed on post-restart #10297 timeout, stat err = %v", err)
		}
		finalBoot, err := New(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(finalBoot.Close)
		if err := finalBoot.Load(); !errors.Is(err, ErrConfigAbsentWithHistory) {
			t.Fatalf("final restart Load() = %v, want ErrConfigAbsentWithHistory", err)
		}
	})
}
