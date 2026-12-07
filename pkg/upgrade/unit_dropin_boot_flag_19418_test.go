package upgrade

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"
)

func assertOrderedDropinLines19418(t *testing.T, content, wantPre, wantExec string, forbidArg string) {
	t.Helper()
	lines := strings.Split(content, "\n")
	preResetIdx, preCmdIdx, execResetIdx, execCmdIdx := -1, -1, -1, -1
	for i, line := range lines {
		switch line {
		case "ExecStartPre=":
			if preResetIdx != -1 {
				t.Fatalf("duplicate ExecStartPre= reset:\n%s", content)
			}
			preResetIdx = i
		case wantPre:
			if preCmdIdx != -1 {
				t.Fatalf("duplicate ExecStartPre command %q:\n%s", wantPre, content)
			}
			preCmdIdx = i
		case "ExecStart=":
			if execResetIdx != -1 {
				t.Fatalf("duplicate ExecStart= reset:\n%s", content)
			}
			execResetIdx = i
		case wantExec:
			if execCmdIdx != -1 {
				t.Fatalf("duplicate ExecStart command %q:\n%s", wantExec, content)
			}
			execCmdIdx = i
		}
		if strings.HasPrefix(line, "ExecStartPre=") && line != "ExecStartPre=" {
			if line != wantPre {
				t.Fatalf("unexpected ExecStartPre directive %q (want %q):\n%s", line, wantPre, content)
			}
			if forbidArg != "" {
				for _, tok := range strings.Fields(strings.TrimPrefix(line, "ExecStartPre="))[1:] {
					if tok == forbidArg {
						t.Fatalf("ExecStartPre unexpectedly passed argument %q:\n%s", forbidArg, content)
					}
				}
			}
		}
	}
	if preResetIdx < 0 || preCmdIdx < 0 || preCmdIdx != preResetIdx+1 {
		t.Fatalf("ExecStartPre= must immediately precede %q (reset=%d cmd=%d):\n%s", wantPre, preResetIdx, preCmdIdx, content)
	}
	if execResetIdx < 0 || execCmdIdx < 0 || execCmdIdx != execResetIdx+1 {
		t.Fatalf("ExecStart= must immediately precede %q (reset=%d cmd=%d):\n%s", wantExec, execResetIdx, execCmdIdx, content)
	}
}

// #19418: writeUnitDropin probes the target binary via `--capability-check`
// and emits `ExecStartPre=<bin> verify-dataplane --boot` ONLY when the target
// advertises `verify-dataplane-boot=1`. Rollback/recovery targets predating
// #19418 emit bare `ExecStartPre=<bin> verify-dataplane` so systemd does not
// fail rollback with exit 2 on an unknown `--boot` flag.
func TestWriteUnitDropinBootFlagCapabilityGated19418(t *testing.T) {
	t.Run("post-#19418 target advertises verify-dataplane-boot=1 and gets --boot", func(t *testing.T) {
		fs := newFakeSystem(t, "2.0.0")
		fs.verifyBootByDir = map[string]bool{"2.0.0": true}
		r, cfg := testEnv(t, fs)

		if err := r.writeUnitDropin("2.0.0"); err != nil {
			t.Fatalf("writeUnitDropin: %v", err)
		}
		wantBin := filepath.Join(cfg.VersionsDir, "2.0.0", "xpfd")
		assertOrderedDropinLines19418(t, fs.dropinContent,
			"ExecStartPre="+wantBin+" verify-dataplane --boot",
			"ExecStart="+wantBin,
			"",
		)
	})

	t.Run("pre-#19418 rollback target omits verify-dataplane-boot=1 and omits --boot", func(t *testing.T) {
		fs := newFakeSystem(t, "2.0.0")
		fs.verifyBootByDir = map[string]bool{"1.0.0": false, "2.0.0": true}
		r, cfg := testEnv(t, fs)

		if err := r.writeUnitDropin("1.0.0"); err != nil {
			t.Fatalf("writeUnitDropin(1.0.0): %v", err)
		}
		wantBin := filepath.Join(cfg.VersionsDir, "1.0.0", "xpfd")
		assertOrderedDropinLines19418(t, fs.dropinContent,
			"ExecStartPre="+wantBin+" verify-dataplane",
			"ExecStart="+wantBin,
			"--boot",
		)
	})

	t.Run("probe failure falls back safely without --boot", func(t *testing.T) {
		fs := newFakeSystem(t, "2.0.0")
		fs.verifyBootErr = errors.New("pre-#1985 binary rejected --capability-check")
		r, cfg := testEnv(t, fs)

		if err := r.writeUnitDropin("0.9.0"); err != nil {
			t.Fatalf("writeUnitDropin(0.9.0): %v", err)
		}
		wantBin := filepath.Join(cfg.VersionsDir, "0.9.0", "xpfd")
		assertOrderedDropinLines19418(t, fs.dropinContent,
			"ExecStartPre="+wantBin+" verify-dataplane",
			"ExecStart="+wantBin,
			"--boot",
		)
	})
}

// #19418 end-to-end auto-rollback proof: cutting from a pre-#19418 1.0.0
// (no verify-dataplane-boot=1) to a post-#19418 2.0.0 whose helper fails
// health check must roll back 10-xpf-version.conf to bare `verify-dataplane`
// (no --boot) so systemd can start 1.0.0 cleanly.
func TestAutoRollbackToPre19418TargetOmitsBootFlag(t *testing.T) {
	fs := newFakeSystem(t, "2.0.0")
	fs.verifyBootByDir = map[string]bool{"1.0.0": false, "2.0.0": true}
	fs.healthFailVersions = map[string]bool{"2.0.0": true}
	r, cfg := testEnv(t, fs)
	seedInitialCurrent(t, r, cfg, "1.0.0")

	err := r.Run(Options{})
	if err == nil {
		t.Fatal("Run unexpectedly succeeded despite 2.0.0 health failure")
	}
	if !strings.Contains(err.Error(), "rolled back to 1.0.0") {
		t.Fatalf("error does not report rollback to 1.0.0: %v", err)
	}
	wantBin := filepath.Join(cfg.VersionsDir, "1.0.0", "xpfd")
	assertOrderedDropinLines19418(t, fs.dropinContent,
		"ExecStartPre="+wantBin+" verify-dataplane",
		"ExecStart="+wantBin,
		"--boot",
	)
}
