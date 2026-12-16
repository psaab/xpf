package grpcapi

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/termsafe"
)

// TestGRPCChassisEnvPowerSupplyAndCoreDumpTermsafe20469 verifies #20469:
// gRPC `show chassis environment` renders the power-supply section matching
// console CLI and sanitizes thermal-zone, power-supply, and core-dump strings
// via termsafe.SanitizeForDisplay (including U+2028, U+2029, controls, and
// invalid UTF-8 bytes) while preserving clean names byte-identically.
func TestGRPCChassisEnvPowerSupplyAndCoreDumpTermsafe20469(t *testing.T) {
	t.Run("chassis_environment_renders_power_supplies_and_sanitizes", func(t *testing.T) {
		root := t.TempDir()
		tzDir := filepath.Join(root, "thermal_zone0")
		if err := os.MkdirAll(tzDir, 0o755); err != nil {
			t.Fatalf("mkdir thermal: %v", err)
		}
		rawType := "cpu\u2028pkg\x1b[2J\xff"
		if err := os.WriteFile(filepath.Join(tzDir, "temp"), []byte("38500\n"), 0o600); err != nil {
			t.Fatalf("write temp: %v", err)
		}
		if err := os.WriteFile(filepath.Join(tzDir, "type"), []byte(rawType+"\n"), 0o600); err != nil {
			t.Fatalf("write type: %v", err)
		}

		psuDir := filepath.Join(root, "psu\u20280")
		if err := os.MkdirAll(psuDir, 0o755); err != nil {
			t.Fatalf("mkdir psu: %v", err)
		}
		rawStatus := "Charging\u2029\x07\xfe"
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

		s := &Server{}
		var buf strings.Builder
		s.showChassisEnvironment(&buf)
		out := buf.String()

		wantType := termsafe.SanitizeForDisplay(rawType)
		wantPSUName := termsafe.SanitizeForDisplay("psu\u20280")
		wantStatus := termsafe.SanitizeForDisplay(rawStatus)

		if !strings.Contains(out, "Temperature:") || !strings.Contains(out, wantType) || !strings.Contains(out, "38.5 C") {
			t.Fatalf("gRPC chassis environment missing sanitized thermal reading:\n%q", out)
		}
		if !strings.Contains(out, "Power supplies:") || !strings.Contains(out, wantPSUName) || !strings.Contains(out, wantStatus) {
			t.Fatalf("gRPC chassis environment missing sanitized power-supply section (%q, %q):\n%q", wantPSUName, wantStatus, out)
		}
		if !strings.Contains(out, "Total RAM:") {
			t.Fatalf("gRPC chassis environment missing RAM summary:\n%q", out)
		}
		if strings.ContainsRune(out, '\x1b') || strings.ContainsRune(out, '\x07') ||
			strings.ContainsRune(out, '\u2028') || strings.ContainsRune(out, '\u2029') {
			t.Fatalf("gRPC chassis environment leaked raw control or line separator:\n%q", out)
		}
	})

	t.Run("core_dumps_escapes_line_separators_and_preserves_clean_names", func(t *testing.T) {
		dir := t.TempDir()
		rawName := "core.app\x1b[31m\u2028line\u2029.100"
		cleanName := "core.xpfd.clean.42"
		if err := os.WriteFile(filepath.Join(dir, rawName), []byte("x"), 0o600); err != nil {
			t.Fatalf("write hostile core: %v", err)
		}
		if err := os.WriteFile(filepath.Join(dir, cleanName), []byte("xy"), 0o600); err != nil {
			t.Fatalf("write clean core: %v", err)
		}

		oldDirs := coreDumpDirs
		coreDumpDirs = []string{dir}
		t.Cleanup(func() { coreDumpDirs = oldDirs })

		s := &Server{}
		var buf strings.Builder
		s.showCoreDumps(nil, &buf)
		out := buf.String()

		want := termsafe.SanitizeForDisplay(rawName)
		if !strings.Contains(out, want) {
			t.Fatalf("gRPC core-dumps missing termsafe-escaped name %q:\n%q", want, out)
		}
		if !strings.Contains(out, cleanName) {
			t.Fatalf("gRPC core-dumps altered clean name %q:\n%q", cleanName, out)
		}
		if strings.ContainsRune(out, '\x1b') || strings.ContainsRune(out, '\u2028') || strings.ContainsRune(out, '\u2029') {
			t.Fatalf("gRPC core-dumps leaked raw control or line separator:\n%q", out)
		}
	})
}
