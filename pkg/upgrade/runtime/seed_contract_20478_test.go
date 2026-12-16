package runtime

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/upgrade"
	"github.com/psaab/xpf/pkg/upgrade/lock"
	"github.com/psaab/xpf/pkg/upgrade/stagedgen"
)

// #20478: Seed must honor stagedgen.Publish's caller contract just like
// publish-generation: acquire the host-wide upgrade lock, enforce the binary
// anti-rollback floor before any filesystem mutation, and run fail-closed
// journal-protected GC so a recovery re-run never reaps a crashed cut's pinned
// SourceGeneration or races a live cut.

func TestSeed_DefersWhenUpgradeLockBusy20478(t *testing.T) {
	cfg := seedEnv(t, "2.0.0")
	holder, err := lock.AcquireAt(cfg.LockPath, "upgrade", "2.0.0")
	if err != nil {
		t.Fatalf("acquire test lock: %v", err)
	}
	defer func() { _ = holder.Release() }()

	err = Seed(cfg)
	if err == nil || !lock.IsBusy(err) {
		t.Fatalf("Seed while lock busy = %v, want lock.ErrBusy", err)
	}
	// No filesystem mutation may happen before the lock is acquired.
	if _, serr := os.Lstat(filepath.Join(cfg.VersionsDir, currentLink)); !os.IsNotExist(serr) {
		t.Errorf("versions/current created despite busy lock (err=%v)", serr)
	}
	if _, serr := os.Lstat(cfg.StagedGenDir); !os.IsNotExist(serr) {
		t.Errorf("staged-gen created despite busy lock (err=%v)", serr)
	}
}

func TestSeed_RefusesBelowBinaryFloor20478(t *testing.T) {
	cfg := seedEnv(t, "1.0.0")
	cfg.packageVersion = "0.0.1000+g1111111"
	if err := os.WriteFile(cfg.BinaryFloorPath, []byte("0.0.2000+g2222222\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	err := Seed(cfg)
	if err == nil || !strings.Contains(err.Error(), "below") && !strings.Contains(err.Error(), "floor") {
		t.Fatalf("Seed below binary floor = %v, want floor refusal", err)
	}
	if _, serr := os.Lstat(filepath.Join(cfg.VersionsDir, currentLink)); !os.IsNotExist(serr) {
		t.Errorf("versions/current created despite below-floor package (err=%v)", serr)
	}
	if _, serr := os.Lstat(cfg.StagedGenDir); !os.IsNotExist(serr) {
		t.Errorf("staged-gen created despite below-floor package (err=%v)", serr)
	}
}

func TestSeed_GCProtectsJournalPinnedGeneration20478(t *testing.T) {
	cfg := seedEnv(t, "2.0.0")
	cfg.packageVersion = "0.0.2000+g2222222"

	// Publish generation 1 and pin it in a crashed-cut journal.
	sg := stagedgen.Config{
		StagedDir:      cfg.StagedDir,
		Dir:            cfg.StagedGenDir,
		PackageVersion: cfg.packageVersion,
	}
	pinnedGen, err := sg.Publish()
	if err != nil {
		t.Fatalf("initial Publish: %v", err)
	}
	jBytes, err := json.Marshal(upgrade.Journal{
		TargetVersion:    "2.0.0",
		PreviousVersion:  "1.0.0",
		State:            upgrade.StateStopped,
		SourceGeneration: pinnedGen,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg.JournalPath, jBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	// Re-run Seed twice (exceeding RetainGenerations=2). Pre-fix GC(nil)
	// reaped pinnedGen on the second reseed and bricked crashed-cut resume.
	for i := 1; i <= 2; i++ {
		if err := Seed(cfg); err != nil {
			t.Fatalf("Seed #%d: %v", i, err)
		}
	}
	if _, err := os.Stat(filepath.Join(cfg.StagedGenDir, pinnedGen)); err != nil {
		t.Fatalf("journal-pinned generation %s was reaped by Seed GC: %v", pinnedGen, err)
	}
}

func TestSeed_UnreadableJournalSkipsGCFailClosed20478(t *testing.T) {
	cfg := seedEnv(t, "2.0.0")
	cfg.packageVersion = "0.0.2000+g2222222"

	sg := stagedgen.Config{
		StagedDir:      cfg.StagedDir,
		Dir:            cfg.StagedGenDir,
		PackageVersion: cfg.packageVersion,
	}
	oldGen, err := sg.Publish()
	if err != nil {
		t.Fatalf("initial Publish: %v", err)
	}
	// Malformed journal: protection set is unknown, so GC must be skipped.
	if err := os.WriteFile(cfg.JournalPath, []byte("{corrupt-journal"), 0o600); err != nil {
		t.Fatal(err)
	}

	for i := 1; i <= 2; i++ {
		if err := Seed(cfg); err != nil {
			t.Fatalf("Seed #%d with corrupt journal: %v", i, err)
		}
	}
	if _, err := os.Stat(filepath.Join(cfg.StagedGenDir, oldGen)); err != nil {
		t.Fatalf("older generation %s was reaped despite corrupt journal: %v", oldGen, err)
	}
}
