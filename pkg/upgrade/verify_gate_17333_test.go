package upgrade

import (
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestRunVerifyGateClassification_17333(t *testing.T) {
	dir := t.TempDir()

	t.Run("exit 0 accepts", func(t *testing.T) {
		bin := filepath.Join(dir, "pass.sh")
		writeFakeVersionBin(t, bin, "PASS embedded userspace shim\n", 0)
		ok, err := runVerifyGate(exec.Command(bin))
		if err != nil {
			t.Fatalf("runVerifyGate(exit 0) error = %v, want nil", err)
		}
		if !ok {
			t.Fatalf("runVerifyGate(exit 0) ok = false, want true")
		}
	})

	t.Run("exit 3 rejects without error (#9558)", func(t *testing.T) {
		bin := filepath.Join(dir, "reject.sh")
		writeFakeVersionBin(t, bin, "REJECT embedded userspace shim\n", 3)
		ok, err := runVerifyGate(exec.Command(bin))
		if err != nil {
			t.Fatalf("runVerifyGate(exit 3) error = %v, want nil", err)
		}
		if ok {
			t.Fatalf("runVerifyGate(exit 3) ok = true, want false")
		}
	})

	for _, tc := range []struct {
		name     string
		exitCode int
		out      string
	}{
		{"exit 1 operational error", 1, "verify-dataplane: permission denied"},
		{"exit 4 low headroom", 4, "LOW-HEADROOM embedded userspace shim"},
		{"exit 5 unmeasured headroom", 5, "UNMEASURED-HEADROOM embedded userspace shim"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bin := filepath.Join(dir, strings.ReplaceAll(tc.name, " ", "_")+".sh")
			writeFakeVersionBin(t, bin, tc.out+"\n", tc.exitCode)
			ok, err := runVerifyGate(exec.Command(bin))
			if ok {
				t.Fatalf("runVerifyGate(exit %d) ok = true, want false", tc.exitCode)
			}
			if err == nil {
				t.Fatalf("runVerifyGate(exit %d) error = nil, want non-nil error", tc.exitCode)
			}
			if !strings.Contains(err.Error(), tc.out) {
				t.Fatalf("runVerifyGate(exit %d) error = %q, want output %q included", tc.exitCode, err.Error(), tc.out)
			}
		})
	}

	t.Run("exec error returns error", func(t *testing.T) {
		missing := filepath.Join(dir, "does-not-exist")
		ok, err := runVerifyGate(exec.Command(missing))
		if ok {
			t.Fatalf("runVerifyGate(missing) ok = true, want false")
		}
		if err == nil {
			t.Fatalf("runVerifyGate(missing) error = nil, want non-nil error")
		}
	})

	t.Run("realSystem.VerifyDataplane delegates to runVerifyGate", func(t *testing.T) {
		passBin := filepath.Join(dir, "sys-pass.sh")
		rejectBin := filepath.Join(dir, "sys-reject.sh")
		errBin := filepath.Join(dir, "sys-err.sh")
		writeFakeVersionBin(t, passBin, "PASS\n", 0)
		writeFakeVersionBin(t, rejectBin, "REJECT\n", 3)
		writeFakeVersionBin(t, errBin, "LOW-HEADROOM\n", 4)

		sys := &realSystem{}
		if ok, err := sys.VerifyDataplane(passBin); err != nil || !ok {
			t.Fatalf("VerifyDataplane(pass) = (%v, %v), want (true, nil)", ok, err)
		}
		if ok, err := sys.VerifyDataplane(rejectBin); err != nil || ok {
			t.Fatalf("VerifyDataplane(reject) = (%v, %v), want (false, nil)", ok, err)
		}
		if ok, err := sys.VerifyDataplane(errBin); err == nil || ok {
			t.Fatalf("VerifyDataplane(exit 4) = (%v, %v), want (false, non-nil)", ok, err)
		}
	})
}
