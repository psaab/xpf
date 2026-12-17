package bootstrapshow

import (
	"strings"
	"testing"
)

// TestRenderDistinguishesRecoveredFromActiveBootstrap20687 verifies #20687:
// after a day-0 or DB-load failure followed by a successful configuration
// commit that exited bootstrap mode (CurrentBootstrapKnown=true,
// InBootstrap=false), Render must preserve the historical status, cause, and
// timestamp while stating the box is no longer in bootstrap and omitting
// present-tense "The box is in the lifeline-safe ... bootstrap state" guidance.
// While still in bootstrap (or after a failed takeover), guidance is retained.
func TestRenderDistinguishesRecoveredFromActiveBootstrap20687(t *testing.T) {
	const detail = `parse error at line 7: bad stanza`
	const ts = int64(1755792000) // 2025-08-21 16:00:00 UTC

	for _, st := range []string{StatusFailed, StatusDBCompileFailed, StatusDBAbsentWithHistory} {
		t.Run(st+"/recovered_exited_bootstrap", func(t *testing.T) {
			out := render(Snapshot{
				Status:                st,
				Error:                 detail,
				UnixSec:               ts,
				Failed:                true,
				CurrentBootstrapKnown: true,
				InBootstrap:           false,
			})
			for _, want := range []string{
				"Status:   " + st,
				detail,
				"2025-08-21 16:00:00 UTC",
				"exited bootstrap mode",
				"no longer in bootstrap state",
			} {
				if !strings.Contains(out, want) {
					t.Errorf("recovered %s missing %q:\n%s", st, want, out)
				}
			}
			for _, forbidden := range []string{
				"The box is in the lifeline-safe",
				"re-present a corrected day-0 medium",
			} {
				if strings.Contains(out, forbidden) {
					t.Errorf("recovered %s must NOT claim present-tense bootstrap (%q):\n%s", st, forbidden, out)
				}
			}
		})

		t.Run(st+"/still_in_bootstrap_retains_guidance", func(t *testing.T) {
			out := render(Snapshot{
				Status:                st,
				Error:                 detail,
				UnixSec:               ts,
				Failed:                true,
				CurrentBootstrapKnown: true,
				InBootstrap:           true,
			})
			if !strings.Contains(out, "Current:  bootstrap mode") {
				t.Errorf("active bootstrap %s missing current mode line:\n%s", st, out)
			}
			if !strings.Contains(out, "The box is in the lifeline-safe") {
				t.Errorf("active bootstrap %s must retain lifeline-safe recovery guidance:\n%s", st, out)
			}
		})
	}
}
