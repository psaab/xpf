package userspace

import (
	"os"
	"strings"
)

// xdpTraceEnvVar is the bounded opt-in process-lifetime env flag that enables
// USERSPACE_CTRL_FLAG_TRACE (userspaceCtrlFlagTrace) in the XDP shim so the
// #16241 branch counters (userspace_branch_stats) and userspace_trace map are
// populated during incident triage (#20411). Off by default to protect the
// XDP hot path; set XPF_DEBUG_XDP_TRACE=1 (or true/yes) on xpfd to activate.
// Note: enabling TRACE also disables xpf_global_fast_transit_bypass_applies
// in the shim while active.
const xdpTraceEnvVar = "XPF_DEBUG_XDP_TRACE"

// xdpTraceEnvEnabled reports whether the operator opted into XDP shim tracing
// via XPF_DEBUG_XDP_TRACE. Allocates nothing so calling it on the 1 Hz status
// tick stays zero-alloc.
func xdpTraceEnvEnabled() bool {
	v := strings.TrimSpace(os.Getenv(xdpTraceEnvVar))
	return v == "1" || strings.EqualFold(v, "true") || strings.EqualFold(v, "yes")
}

// xdpTraceEnabledLocked reports whether production userspace_ctrl flag
// builders should OR userspaceCtrlFlagTrace into ctrl.Flags.
func (m *Manager) xdpTraceEnabledLocked() bool {
	return xdpTraceEnvEnabled()
}
