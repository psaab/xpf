package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/termsafe"
)

// TestConsoleCoreDumpAndChassisEnvUseTermsafe20469 verifies #20469:
// console core-dump and chassis-environment renderers must escape control
// bytes, invalid UTF-8, and Unicode line separators (U+2028, U+2029) using
// termsafe.SanitizeForDisplay identically to the gRPC renderer, and include
// sanitized power-supply entries.
func TestConsoleCoreDumpAndChassisEnvUseTermsafe20469(t *testing.T) {
	t.Run("core_dump_escapes_controls_and_line_separators", func(t *testing.T) {
		dir := t.TempDir()
		rawName := "core.app\x1b[31m\u2028line\u2029.100"
		if err := os.WriteFile(filepath.Join(dir, rawName), []byte("x"), 0o600); err != nil {
			t.Fatalf("write core file: %v", err)
		}

		oldDirs := coreDumpDirs
		coreDumpDirs = []string{dir}
		t.Cleanup(func() { coreDumpDirs = oldDirs })

		c := &CLI{}
		out := captureStdout(t, func() {
			if err := c.showCoreDumps(); err != nil {
				t.Fatalf("showCoreDumps: %v", err)
			}
		})

		want := termsafe.SanitizeForDisplay(rawName)
		if !strings.Contains(out, want) {
			t.Fatalf("showCoreDumps did not emit termsafe-escaped name %q:\n%q", want, out)
		}
		if strings.ContainsRune(out, '\x1b') || strings.ContainsRune(out, '\u2028') || strings.ContainsRune(out, '\u2029') {
			t.Fatalf("showCoreDumps leaked raw control or line separator rune: %q", out)
		}
	})

	t.Run("chassis_env_escapes_thermal_and_power_supply_fields", func(t *testing.T) {
		root := t.TempDir()
		tzDir := filepath.Join(root, "thermal_zone0")
		if err := os.MkdirAll(tzDir, 0o755); err != nil {
			t.Fatalf("mkdir thermal: %v", err)
		}
		rawType := "cpu\u2028pkg\x1b[2J"
		if err := os.WriteFile(filepath.Join(tzDir, "temp"), []byte("42500\n"), 0o600); err != nil {
			t.Fatalf("write temp: %v", err)
		}
		if err := os.WriteFile(filepath.Join(tzDir, "type"), []byte(rawType+"\n"), 0o600); err != nil {
			t.Fatalf("write type: %v", err)
		}

		psuDir := filepath.Join(root, "psu0")
		if err := os.MkdirAll(psuDir, 0o755); err != nil {
			t.Fatalf("mkdir psu: %v", err)
		}
		rawStatus := "Charging\u2029\x07"
		if err := os.WriteFile(filepath.Join(psuDir, "status"), []byte(rawStatus+"\n"), 0o600); err != nil {
			t.Fatalf("write psu status: %v", err)
		}

		oldTZ := thermalZoneGlob
		oldPSU := powerSupplyGlob
		thermalZoneGlob = filepath.Join(root, "thermal_zone*", "temp")
		powerSupplyGlob = filepath.Join(root, "psu*", "status")
		t.Cleanup(func() {
			thermalZoneGlob = oldTZ
			powerSupplyGlob = oldPSU
		})

		c := &CLI{}
		out := captureStdout(t, func() {
			if err := c.showChassisEnvironment(); err != nil {
				t.Fatalf("showChassisEnvironment: %v", err)
			}
		})

		wantType := termsafe.SanitizeForDisplay(rawType)
		wantStatus := termsafe.SanitizeForDisplay(rawStatus)
		if !strings.Contains(out, wantType) {
			t.Fatalf("chassis environment missing termsafe thermal type %q:\n%q", wantType, out)
		}
		if !strings.Contains(out, "Power supplies:") || !strings.Contains(out, wantStatus) {
			t.Fatalf("chassis environment missing sanitized power supply status %q:\n%q", wantStatus, out)
		}
		if strings.ContainsRune(out, '\x1b') || strings.ContainsRune(out, '\x07') ||
			strings.ContainsRune(out, '\u2028') || strings.ContainsRune(out, '\u2029') {
			t.Fatalf("chassis environment leaked raw control or line separator: %q", out)
		}
	})
}
