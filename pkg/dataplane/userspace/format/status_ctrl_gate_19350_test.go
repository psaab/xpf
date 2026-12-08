package format

import (
	"strings"
	"testing"

	userspace "github.com/psaab/xpf/pkg/dataplane/userspace"
)

func TestFormatStatusSummaryRendersCtrlGateAndLiveness19350(t *testing.T) {
	t.Run("degraded xsk liveness failed and pending HA replay", func(t *testing.T) {
		out := FormatStatusSummary(userspace.ProcessStatus{
			PID:                  4242,
			HelperMode:           "rust-native",
			Enabled:              true,
			ForwardingArmed:      true,
			DataplaneMode:        "userspace_strict",
			CtrlGateKnown:        true,
			CtrlEnabled:          false,
			XSKLivenessFailed:    true,
			PendingHAStateReplay: true,
			CtrlHoldReasons: []string{
				"XSK receive liveness probe failed",
				"HA state replay pending",
			},
		})
		for _, want := range []string{
			"Dataplane mode:            userspace_strict (degraded, ctrl disabled)",
			"Userspace ctrl:            disabled (degraded)",
			"XSK liveness:              failed (transit fail-closed)",
			"HA state replay:           pending (ctrl held fail-closed)",
			"Ctrl hold reasons:         XSK receive liveness probe failed",
			strings.Repeat(" ", 29) + "HA state replay pending",
		} {
			if !strings.Contains(out, want) {
				t.Errorf("status summary missing %q:\n%s", want, out)
			}
		}
	})

	t.Run("healthy proven userspace mode", func(t *testing.T) {
		out := FormatStatusSummary(userspace.ProcessStatus{
			PID:               4242,
			HelperMode:        "rust-native",
			Enabled:           true,
			ForwardingArmed:   true,
			DataplaneMode:     "userspace_strict",
			CtrlGateKnown:     true,
			CtrlEnabled:       true,
			XSKLivenessProven: true,
		})
		for _, want := range []string{
			"Dataplane mode:            userspace_strict (ctrl enabled, liveness proven)",
			"Userspace ctrl:            enabled",
			"XSK liveness:              proven",
		} {
			if !strings.Contains(out, want) {
				t.Errorf("healthy status summary missing %q:\n%s", want, out)
			}
		}
		for _, bad := range []string{"degraded", "Ctrl hold reasons:", "HA state replay:"} {
			if strings.Contains(out, bad) {
				t.Errorf("healthy status summary unexpectedly rendered %q:\n%s", bad, out)
			}
		}
	})

	t.Run("intentional standby mode", func(t *testing.T) {
		out := FormatStatusSummary(userspace.ProcessStatus{
			PID:                4242,
			HelperMode:         "rust-native",
			Enabled:            false,
			ForwardingArmed:    false,
			DataplaneMode:      "userspace_compat",
			CtrlGateKnown:      true,
			CtrlEnabled:        false,
			IntentionalStandby: true,
		})
		for _, want := range []string{
			"Dataplane mode:            userspace_compat (standby)",
			"Userspace ctrl:            disabled (standby)",
		} {
			if !strings.Contains(out, want) {
				t.Errorf("standby status summary missing %q:\n%s", want, out)
			}
		}
		if strings.Contains(out, "degraded") {
			t.Errorf("standby status summary rendered degraded:\n%s", out)
		}
	})

	t.Run("ctrl enabled but helper disarmed renders degraded", func(t *testing.T) {
		out := FormatStatusSummary(userspace.ProcessStatus{
			PID:             4242,
			HelperMode:      "rust-native",
			Enabled:         false,
			ForwardingArmed: false,
			DataplaneMode:   "userspace_strict",
			CtrlGateKnown:   true,
			CtrlEnabled:     true,
		})
		for _, want := range []string{
			"Dataplane mode:            userspace_strict (degraded)",
			"Userspace ctrl:            enabled (degraded)",
		} {
			if !strings.Contains(out, want) {
				t.Errorf("disarmed-while-ctrl-enabled summary missing %q:\n%s", want, out)
			}
		}
	})
}
