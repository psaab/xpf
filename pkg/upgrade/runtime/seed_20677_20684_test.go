package runtime

import (
	"os"
	"path/filepath"
	"testing"
)

// TestSeed_RejectsIncompleteStagedFreshAndExisting20677 verifies #20677:
// a missing or non-executable required lockstep helper in staged/ must fail
// Seed identically whether versions/<ver> is absent (fresh seed) or already
// exists, without publishing current or sbin links, and must converge cleanly
// after the staged payload is repaired.
func TestSeed_RejectsIncompleteStagedFreshAndExisting20677(t *testing.T) {
	for _, tc := range []struct {
		name    string
		corrupt func(t *testing.T, stagedDir string)
		repair  func(t *testing.T, stagedDir string)
	}{
		{
			name: "missing_helper",
			corrupt: func(t *testing.T, stagedDir string) {
				if err := os.Remove(filepath.Join(stagedDir, "xpf-userspace-dp")); err != nil {
					t.Fatal(err)
				}
			},
			repair: func(t *testing.T, stagedDir string) {
				mkfile(t, filepath.Join(stagedDir, "xpf-userspace-dp"), "bin-xpf-userspace-dp-1.0.0")
			},
		},
		{
			name: "non_executable_helper",
			corrupt: func(t *testing.T, stagedDir string) {
				if err := os.Chmod(filepath.Join(stagedDir, "xpf-userspace-dp"), 0o644); err != nil {
					t.Fatal(err)
				}
			},
			repair: func(t *testing.T, stagedDir string) {
				if err := os.Chmod(filepath.Join(stagedDir, "xpf-userspace-dp"), 0o755); err != nil {
					t.Fatal(err)
				}
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := seedEnv(t, "1.0.0")
			tc.corrupt(t, cfg.StagedDir)

			// 1. Fresh seed (versions/1.0.0 absent) must fail and publish nothing.
			if err := Seed(cfg); err == nil {
				t.Fatalf("fresh Seed with %s succeeded, want refusal", tc.name)
			}
			if _, err := os.Lstat(filepath.Join(cfg.VersionsDir, "1.0.0")); !os.IsNotExist(err) {
				t.Fatalf("versions/1.0.0 was published despite %s (err=%v)", tc.name, err)
			}
			if _, err := os.Lstat(filepath.Join(cfg.VersionsDir, currentLink)); !os.IsNotExist(err) {
				t.Fatalf("current symlink was published despite %s (err=%v)", tc.name, err)
			}

			// 2. Existing-directory retry must refuse identically.
			mkfile(t, filepath.Join(cfg.VersionsDir, "1.0.0", "xpfd"), "bin-xpfd-1.0.0")
			if err := Seed(cfg); err == nil {
				t.Fatalf("existing-dir Seed with %s succeeded, want refusal", tc.name)
			}

			// 3. After removing partial pre-existing dir and repairing staged/, Seed converges.
			if err := os.RemoveAll(filepath.Join(cfg.VersionsDir, "1.0.0")); err != nil {
				t.Fatal(err)
			}
			tc.repair(t, cfg.StagedDir)
			if err := Seed(cfg); err != nil {
				t.Fatalf("Seed after repair failed: %v", err)
			}
			assertSeeded(t, cfg, "1.0.0")
		})
	}
}

// TestSeed_PreservesDistinctPartialSuffixVersion20684 verifies #20684:
// seeding version "1.0" must use the reserved hidden scratch path ".1.0.partial"
// and NEVER delete a distinct intact version directory named "1.0.partial" on
// either copy success or copy failure, while still reclaiming a stale hidden
// ".1.0.partial" directory.
func TestSeed_PreservesDistinctPartialSuffixVersion20684(t *testing.T) {
	cfg := seedEnv(t, "1.0")
	distinctDir := filepath.Join(cfg.VersionsDir, "1.0.partial")
	distinctSentinel := filepath.Join(distinctDir, "xpfd")
	const wantContent = "intact-1.0.partial-binary"
	mkfile(t, distinctSentinel, wantContent)

	// Point current at the distinct 1.0.partial version first to prove failure
	// leaves both the directory bytes and current untouched.
	if err := atomicRelSymlink(filepath.Join(cfg.VersionsDir, currentLink), "1.0.partial"); err != nil {
		t.Fatal(err)
	}
	// Plant a stale hidden scratch directory to verify it IS reclaimed.
	staleHidden := filepath.Join(cfg.VersionsDir, ".1.0.partial")
	mkfile(t, filepath.Join(staleHidden, "stale"), "old")

	// 1. Copy/validation failure: remove helper so copyStagedToVersion fails.
	if err := os.Remove(filepath.Join(cfg.StagedDir, "xpf-userspace-dp")); err != nil {
		t.Fatal(err)
	}
	if err := Seed(cfg); err == nil {
		t.Fatal("Seed with incomplete staged payload unexpectedly succeeded")
	}
	got, err := os.ReadFile(distinctSentinel)
	if err != nil || string(got) != wantContent {
		t.Fatalf("1.0.partial damaged on failed seed: content=%q err=%v", got, err)
	}
	cur, err := os.Readlink(filepath.Join(cfg.VersionsDir, currentLink))
	if err != nil || cur != "1.0.partial" {
		t.Fatalf("current link changed on failed seed: cur=%q err=%v", cur, err)
	}
	if _, err := os.Lstat(staleHidden); !os.IsNotExist(err) {
		t.Fatalf("stale hidden .1.0.partial should be reclaimed on seed attempt: err=%v", err)
	}

	// 2. Successful seed of "1.0" also leaves "1.0.partial" completely intact.
	mkfile(t, filepath.Join(cfg.StagedDir, "xpf-userspace-dp"), "bin-xpf-userspace-dp-1.0")
	if err := Seed(cfg); err != nil {
		t.Fatalf("Seed 1.0 failed: %v", err)
	}
	assertSeeded(t, cfg, "1.0")
	got, err = os.ReadFile(distinctSentinel)
	if err != nil || string(got) != wantContent {
		t.Fatalf("1.0.partial erased during successful seed of 1.0: content=%q err=%v", got, err)
	}
}
