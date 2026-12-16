package upgrade

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/upgrade/stagedgen"
)

// TestBinaryFloorDowngradeOverride20475 pins that XPF_ALLOW_BINARY_FLOOR_DOWNGRADE=1
// authorizes a deliberate post-#10848 below-floor publish and forward cut without
// lowering the persisted floor, while leaving default fail-closed enforcement and
// the kernel floor intact.
func TestBinaryFloorDowngradeOverride20475(t *testing.T) {
	t.Run("publish and cut succeed with override and preserve floor", func(t *testing.T) {
		fs := newFakeSystem(t, "2.0.0")
		r, cfg := testEnv(t, fs)
		seedInitialCurrent(t, r, cfg, "3.0.0")
		writeFloorFor10848(t, cfg.BinaryFloorPath, "0.0.300+gabcdef012345")
		setCurrentGenerationPackageVersion10848(t, r, "0.0.200+g0123456789ab")

		// Without override, both publish and cut refuse before STOP.
		t.Setenv(BinaryFloorDowngradeOverrideEnv, "")
		if err := CheckBinaryFloorAt(cfg.BinaryFloorPath, "0.0.200+g0123456789ab"); err == nil || !strings.Contains(err.Error(), "BELOW") {
			t.Fatalf("publish without override must refuse, got: %v", err)
		}
		if err := r.Run(Options{LockAlreadyHeld: true}); err == nil || !strings.Contains(err.Error(), "BELOW") {
			t.Fatalf("cut without override must refuse, got: %v", err)
		}
		assertNoBinaryStop10848(t, fs)

		// Non-"1" values do not authorize override.
		t.Setenv(BinaryFloorDowngradeOverrideEnv, "true")
		if err := CheckBinaryFloorAt(cfg.BinaryFloorPath, "0.0.200+g0123456789ab"); err == nil || !strings.Contains(err.Error(), "BELOW") {
			t.Fatalf("publish with override=true must refuse, got: %v", err)
		}

		// Exact "1" authorizes both publish and forward cut.
		t.Setenv(BinaryFloorDowngradeOverrideEnv, "1")
		if err := CheckBinaryFloorAt(cfg.BinaryFloorPath, "0.0.200+g0123456789ab"); err != nil {
			t.Fatalf("publish with override=1 failed: %v", err)
		}
		if err := r.Run(Options{LockAlreadyHeld: true}); err != nil {
			t.Fatalf("cut with override=1 failed: %v", err)
		}
		// Floor remains at 0.0.300+gabcdef012345 (never lowered by override).
		data, err := os.ReadFile(cfg.BinaryFloorPath)
		if err != nil {
			t.Fatalf("read floor: %v", err)
		}
		if got := strings.TrimSpace(string(data)); got != "0.0.300+gabcdef012345" {
			t.Fatalf("binary floor = %q, want preserved 0.0.300+gabcdef012345", got)
		}
	})

	t.Run("override still fails closed pre-STOP on corrupt staged package-version", func(t *testing.T) {
		fs := newFakeSystem(t, "2.0.0")
		r, cfg := testEnv(t, fs)
		seedInitialCurrent(t, r, cfg, "3.0.0")
		writeFloorFor10848(t, cfg.BinaryFloorPath, "0.0.300+gabcdef012345")
		// Corrupt the staged .package-version stamp with an unorderable value.
		genid, err := r.stagedGenConfig().ResolveCurrent()
		if err != nil || genid == "" {
			t.Fatalf("resolve current generation: genid=%q err=%v", genid, err)
		}
		stampPath := filepath.Join(cfg.StagedGenDir, genid, stagedgen.PackageVersionFile)
		if err := os.WriteFile(stampPath, []byte("not a valid version!!\n"), 0644); err != nil {
			t.Fatalf("write corrupt stamp: %v", err)
		}
		t.Setenv(BinaryFloorDowngradeOverrideEnv, "1")
		if err := r.Run(Options{LockAlreadyHeld: true}); err == nil || !strings.Contains(err.Error(), "read staged Debian package version") {
			t.Fatalf("cut with corrupt .package-version under override = %v; want pre-STOP read staged Debian package version error", err)
		}
		assertNoBinaryStop10848(t, fs)
	})

	t.Run("binary override never weakens kernel floor", func(t *testing.T) {
		dir := t.TempDir()
		kfloorPath := filepath.Join(dir, "kernel-floor")
		writeFloorFor10848(t, kfloorPath, "6.18.5-20")
		t.Setenv(BinaryFloorDowngradeOverrideEnv, "1")
		f, err := loadHighWaterFloor(kfloorPath)
		if err != nil {
			t.Fatalf("load kernel floor: %v", err)
		}
		if err := f.checkForward("kernel candidate", "6.18.5-10", "apt"); err == nil || !strings.Contains(err.Error(), "BELOW") {
			t.Fatalf("kernel floor must still refuse under binary override, got: %v", err)
		}
	})
}
