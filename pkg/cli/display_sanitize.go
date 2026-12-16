package cli

import (
	"fmt"

	"github.com/psaab/xpf/pkg/termsafe"
)

// coreDumpDirs, thermalZoneGlob, and powerSupplyGlob are the filesystem
// locations the core-dump and chassis-environment renderers read from. They
// are package vars so unit tests can point them at a temp tree and drive the
// real renderers (#8321, #20469).
var (
	coreDumpDirs    = []string{"/var/crash", "/var/lib/systemd/coredump"}
	thermalZoneGlob = "/sys/class/thermal/thermal_zone*/temp"
	powerSupplyGlob = "/sys/class/power_supply/*/status"
)

// sanitizeTerminalText delegates to the canonical termsafe.SanitizeForDisplay
// rule (#20469, #8321) so console core-dump, thermal-zone, and power-supply
// renderers escape C0/C1/DEL control bytes, invalid UTF-8 bytes, and Unicode
// line separators (U+2028, U+2029) identically to the gRPC renderers, while
// returning ordinary clean names byte-identically.
func sanitizeTerminalText(s string) string {
	return termsafe.SanitizeForDisplay(s)
}

// formatMilliCelsius renders a sysfs thermal reading (millidegrees Celsius) as
// a one-decimal temperature (#8321 cohort item 7).
//
// The sign is taken from the whole part where there is one and applied
// explicitly only when the whole part is zero, which is the case that would
// otherwise lose it. The fractional part is negated AFTER the modulo, where it
// is bounded by (-1000, 0], so this cannot overflow even for math.MinInt64.
func formatMilliCelsius(millideg int64) string {
	whole := millideg / 1000
	frac := millideg % 1000
	if frac < 0 {
		frac = -frac
	}
	sign := ""
	if millideg < 0 && whole == 0 {
		sign = "-"
	}
	return fmt.Sprintf("%s%d.%d", sign, whole, frac/100)
}
