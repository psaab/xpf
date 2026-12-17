package userspace

import (
	"os"
	"strings"
	"sync"
	"sync/atomic"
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
// builders should OR userspaceCtrlFlagTrace into ctrl.Flags and whether status
// publication should read the per-CPU userspace_branch_stats map (#20411,
// #20887).
func (m *Manager) xdpTraceEnabledLocked() bool {
	return xdpTraceEnvEnabled()
}

// perCPUStatsMapLookup is the minimal *ebpf.Map lookup surface used by
// readDegradedPathStatsLocked and readXDPBranchStatsLocked so unprivileged
// tests can verify per-CPU summation and trace-disabled lookup gating without
// requiring CAP_BPF (#20887).
type perCPUStatsMapLookup interface {
	Lookup(key, valueOut any) error
}

type statsMapOverrideKey struct {
	mgr  *Manager
	name string
}

var (
	statsMapOverrideCount atomic.Int32
	statsMapOverrides     sync.Map // map[statsMapOverrideKey]perCPUStatsMapLookup
)

// perCPUStatsMapLocked resolves a per-CPU stats map by its registry name. In
// production statsMapOverrideCount is 0 so the fast path is a single atomic
// load followed by m.bpfShim.Map(name).
func (m *Manager) perCPUStatsMapLocked(name string) perCPUStatsMapLookup {
	if statsMapOverrideCount.Load() > 0 {
		if v, ok := statsMapOverrides.Load(statsMapOverrideKey{mgr: m, name: name}); ok {
			return v.(perCPUStatsMapLookup)
		}
	}
	if m.bpfShim == nil {
		return nil
	}
	statsMap := m.bpfShim.Map(name)
	if statsMap == nil {
		return nil
	}
	return statsMap
}
