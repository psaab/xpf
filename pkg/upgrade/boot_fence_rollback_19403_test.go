package upgrade

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeFakeBarrierProbeScript19403(t *testing.T, dir, name, body string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body), 0o755); err != nil {
		t.Fatalf("write %s: %v", p, err)
	}
	return p
}

// TestReleaseUnsupportedBootBarriers19403 verifies the real subprocess probe
// and cleanup helper (#19403):
//   - Pre-#9852 target (unknown transit-barrier + input-barrier): invokes
//     selfBin `input-barrier remove` and `transit-barrier remove`.
//   - Mixed post-#9852 / pre-#10751 target (unknown input-barrier only):
//     invokes ONLY `input-barrier remove`, leaving transit-barrier intact.
//   - Modern post-#10751 target (both verbs recognized -> usage errors on
//     missing operand): invokes NEITHER remove.
//   - Non-1 exit code or corrupt/missing target: fail-closed (invokes NEITHER
//     remove; returns error on exec failure).
func TestReleaseUnsupportedBootBarriers19403(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "self.log")
	selfBin := writeFakeBarrierProbeScript19403(t, dir, "self-xpfd",
		`printf '%s\n' "$*" >> "`+logPath+`"`+"\nexit 0\n")

	cases := []struct {
		name      string
		target    string
		wantCalls []string
		wantErr   bool
	}{
		{
			name: "pre-9852 releases both barriers",
			target: writeFakeBarrierProbeScript19403(t, dir, "xpfd-pre9852", `
printf 'xpfd: unknown command "%s"\n' "$1" >&2
printf '  use the cli binary\n' >&2
exit 1
`),
			wantCalls: []string{"input-barrier remove", "transit-barrier remove"},
		},
		{
			name: "pre-10751 releases only input-barrier",
			target: writeFakeBarrierProbeScript19403(t, dir, "xpfd-pre10751", `
if [ "$1" = "transit-barrier" ]; then
    printf 'transit-barrier: usage: xpfd transit-barrier {close|remove}\n' >&2
    exit 1
fi
printf 'xpfd: unknown command "%s"\n' "$1" >&2
exit 1
`),
			wantCalls: []string{"input-barrier remove"},
		},
		{
			name: "modern target releases nothing",
			target: writeFakeBarrierProbeScript19403(t, dir, "xpfd-modern", `
printf '%s: usage: xpfd %s {...}\n' "$1" "$1" >&2
exit 1
`),
			wantCalls: nil,
		},
		{
			name: "exit 2 spoof releases nothing",
			target: writeFakeBarrierProbeScript19403(t, dir, "xpfd-exit2", `
printf 'xpfd: unknown command "%s"\n' "$1" >&2
exit 2
`),
			wantCalls: nil,
		},
		{
			name:      "missing target fails closed without removing barriers",
			target:    filepath.Join(dir, "no-such-xpfd"),
			wantCalls: nil,
			wantErr:   true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_ = os.Remove(logPath)
			err := releaseUnsupportedBootBarriers(selfBin, tc.target)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("releaseUnsupportedBootBarriers = nil, want error")
				}
			} else if err != nil {
				t.Fatalf("releaseUnsupportedBootBarriers error = %v, want nil", err)
			}
			raw, rerr := os.ReadFile(logPath)
			var got []string
			if rerr == nil {
				for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
					if line != "" {
						got = append(got, line)
					}
				}
			} else if !errors.Is(rerr, os.ErrNotExist) {
				t.Fatalf("read self log: %v", rerr)
			}
			if strings.Join(got, ",") != strings.Join(tc.wantCalls, ",") {
				t.Fatalf("remove calls = %v, want %v", got, tc.wantCalls)
			}
		})
	}
}

func newSeededFixture19403(t *testing.T, prevVer, nextVer string) (*Runner, *fakeSystem) {
	t.Helper()
	fs := newFakeSystem(t, prevVer)
	r, cfg := testEnv(t, fs)
	if err := r.Run(Options{AllowNoRollbackFirstCut: true}); err != nil {
		t.Fatalf("seed initial %s: %v", prevVer, err)
	}
	fs.stagedVersion = nextVer
	for _, b := range managedBins {
		writeFakeBin(t, filepath.Join(cfg.StagedDir, b), "binary-"+b+"-"+nextVer)
	}
	publishStagedGen(t, r)
	fs.calls = nil
	fs.releaseBarriersCalls = nil
	return r, fs
}

// TestRollbackReleasesUnsupportedBootBarriersBeforeStart19403 proves that:
//   - Forward cut (Runner.Run) NEVER calls ReleaseUnsupportedBootBarriers.
//   - Auto-rollback (Runner.Run with health failure) calls
//     ReleaseUnsupportedBootBarriers(versions/<prev>/xpfd) strictly after flip
//     and strictly before StartUnit, and tolerates a cleanup warning without
//     blocking StartUnit.
//   - Operator rollback (Runner.RollbackTo) likewise calls
//     ReleaseUnsupportedBootBarriers(versions/<target>/xpfd) before StartUnit.
func TestRollbackReleasesUnsupportedBootBarriersBeforeStart19403(t *testing.T) {
	t.Run("forward cut does not release barriers", func(t *testing.T) {
		r, fs := newSeededFixture19403(t, "1.0.0", "2.0.0")
		if err := r.Run(Options{}); err != nil {
			t.Fatalf("forward Run failed: %v", err)
		}
		if len(fs.releaseBarriersCalls) != 0 {
			t.Fatalf("forward cut called ReleaseUnsupportedBootBarriers: %v", fs.releaseBarriersCalls)
		}
	})

	t.Run("auto-rollback releases unsupported barriers before StartUnit and tolerates error", func(t *testing.T) {
		r, fs := newSeededFixture19403(t, "1.0.0", "2.0.0")
		fs.healthFailVersions = map[string]bool{"2.0.0": true}
		fs.releaseBarriersErr = errors.New("simulated barrier cleanup error")
		err := r.Run(Options{})
		if err == nil {
			t.Fatal("expected forward Run to return health-failure auto-rollback error")
		}
		wantBin := filepath.Join(r.versionDir("1.0.0"), "xpfd")
		if len(fs.releaseBarriersCalls) != 1 || fs.releaseBarriersCalls[0] != wantBin {
			t.Fatalf("releaseBarriersCalls = %v, want [%s]", fs.releaseBarriersCalls, wantBin)
		}
		// Must run AFTER the rollback drop-in and BEFORE the rollback StartUnit.
		lastDropin := -1
		releaseIdx := -1
		lastStart := -1
		for i, c := range fs.calls {
			switch {
			case c == "dropin":
				lastDropin = i
			case c == "release-barriers:1.0.0":
				releaseIdx = i
			case c == "start":
				lastStart = i
			}
		}
		if releaseIdx < 0 || lastDropin < 0 || lastStart < 0 || !(lastDropin < releaseIdx && releaseIdx < lastStart) {
			t.Fatalf("expected dropin < release-barriers:1.0.0 < start; calls=%v", fs.calls)
		}
	})

	t.Run("operator RollbackTo releases unsupported barriers before StartUnit", func(t *testing.T) {
		r, fs := newSeededFixture19403(t, "1.0.0", "2.0.0")
		if err := r.Run(Options{}); err != nil {
			t.Fatalf("forward Run failed: %v", err)
		}
		fs.calls = nil
		fs.releaseBarriersCalls = nil
		if err := r.RollbackTo("1.0.0", RollbackOptions{}); err != nil {
			t.Fatalf("RollbackTo failed: %v", err)
		}
		wantBin := filepath.Join(r.versionDir("1.0.0"), "xpfd")
		if len(fs.releaseBarriersCalls) != 1 || fs.releaseBarriersCalls[0] != wantBin {
			t.Fatalf("releaseBarriersCalls = %v, want [%s]", fs.releaseBarriersCalls, wantBin)
		}
		assertOrder(t, fs.calls, "dropin", "release-barriers:1.0.0")
		assertOrder(t, fs.calls, "release-barriers:1.0.0", "start")
	})

	t.Run("stale STOPPED recovery (restoreStaleStoppedPrevious) releases unsupported barriers before StartUnit", func(t *testing.T) {
		fs := newFakeSystem(t, "2.0.0")
		r, cfg, _ := seedStaleStoppedSupersede(t, fs)
		// Simulate a crash after 6a/6c already flipped current and drop-in to 2.0.0,
		// so Run() drives restoreStaleStoppedPrevious(j) back to 1.0.0 before StartUnit.
		if err := r.repointSymlink(r.currentPath(), "2.0.0"); err != nil {
			t.Fatalf("flip current to 2.0.0: %v", err)
		}
		fs.loadedExecStart = fakeSystemdExecStart(filepath.Join(cfg.VersionsDir, "2.0.0", "xpfd"))
		fs.calls = nil
		fs.releaseBarriersCalls = nil

		if err := r.Run(Options{}); err != nil {
			t.Fatalf("stale STOPPED recovery + fresh cut failed: %v", err)
		}
		wantBin := filepath.Join(r.versionDir("1.0.0"), "xpfd")
		if len(fs.releaseBarriersCalls) != 1 || fs.releaseBarriersCalls[0] != wantBin {
			t.Fatalf("releaseBarriersCalls = %v, want [%s]", fs.releaseBarriersCalls, wantBin)
		}
		assertOrder(t, fs.calls, "dropin", "release-barriers:1.0.0")
		assertOrder(t, fs.calls, "release-barriers:1.0.0", "start")
	})

	t.Run("resumed auto-rollback no-stop fast path releases unsupported barriers", func(t *testing.T) {
		r, fs := newSeededFixture19403(t, "1.0.0", "2.0.0")
		// Simulate a preserved StateRollingBack journal whose DB restore + flip
		// already landed (current == 1.0.0) and whose rolled-back daemon is healthy.
		j := &Journal{
			TargetVersion:          "2.0.0",
			PreviousVersion:        "1.0.0",
			State:                  StateRollingBack,
			AutoRollbackDBRestored: true,
		}
		if err := r.saveJournal(j); err != nil {
			t.Fatalf("saveJournal: %v", err)
		}
		fs.calls = nil
		fs.releaseBarriersCalls = nil

		if err := r.rollback(j); err != nil {
			t.Fatalf("resumed auto-rollback fast path failed: %v", err)
		}
		wantBin := filepath.Join(r.versionDir("1.0.0"), "xpfd")
		if len(fs.releaseBarriersCalls) != 1 || fs.releaseBarriersCalls[0] != wantBin {
			t.Fatalf("releaseBarriersCalls = %v, want [%s]", fs.releaseBarriersCalls, wantBin)
		}
		for _, c := range fs.calls {
			if c == "stop" {
				t.Fatalf("expected no-stop fast path, got calls=%v", fs.calls)
			}
		}
	})

	t.Run("resumed operator rollback no-stop fast path releases unsupported barriers", func(t *testing.T) {
		r, fs := newSeededFixture19403(t, "1.0.0", "2.0.0")
		if err := r.Run(Options{}); err != nil {
			t.Fatalf("forward Run failed: %v", err)
		}
		// Simulate a preserved operator ROLLINGBACK journal where current + running
		// exe already match 1.0.0 and DB restore already completed (retaining .old).
		if err := r.repointSymlink(r.currentPath(), "1.0.0"); err != nil {
			t.Fatalf("flip current to 1.0.0: %v", err)
		}
		mkfile(t, filepath.Join(r.cfg.ConfigDBDir+".old", "active.json"), "{}")
		fs.runningUnitExe = filepath.Join(r.versionDir("1.0.0"), "xpfd")
		snapDir := filepath.Join(r.cfg.VersionsDir, ".2.0.0.dbsnap")
		j := &Journal{
			TargetVersion:      "2.0.0",
			PreviousVersion:    "1.0.0",
			DBSnapshotPath:     snapDir,
			AdvancedStateFloor: true,
			OperatorRollback:   true,
			RollbackDBRestored: true,
			State:              StateRollingBack,
		}
		if err := r.saveJournal(j); err != nil {
			t.Fatalf("saveJournal: %v", err)
		}
		fs.calls = nil
		fs.releaseBarriersCalls = nil

		if err := r.RollbackTo("1.0.0", RollbackOptions{}); err != nil {
			t.Fatalf("resumed operator rollback fast path failed: %v", err)
		}
		wantBin := filepath.Join(r.versionDir("1.0.0"), "xpfd")
		if len(fs.releaseBarriersCalls) != 1 || fs.releaseBarriersCalls[0] != wantBin {
			t.Fatalf("releaseBarriersCalls = %v, want [%s]", fs.releaseBarriersCalls, wantBin)
		}
		for _, c := range fs.calls {
			if c == "stop" {
				t.Fatalf("expected no-stop fast path, got calls=%v", fs.calls)
			}
		}
	})
}
