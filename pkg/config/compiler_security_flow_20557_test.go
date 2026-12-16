package config

import (
	"strings"
	"testing"
)

// TestFlowTraceFileNameRejectsReservedLockPrefix20557 verifies #20557:
// commit-time `security flow traceoptions file` validation rejects operator
// filenames carrying the reserved advisory-lock prefix `.xpf-trace-lock-`
// (both exact and `.N` archive forms) so a committed config cannot hijack or
// rotate a live sidecar lockfile.
func TestFlowTraceFileNameRejectsReservedLockPrefix20557(t *testing.T) {
	for _, bad := range []string{
		FlowTraceLockFilePrefix + "flow.log",
		FlowTraceLockFilePrefix + "flow.log.1",
		FlowTraceLockFilePrefix,
	} {
		err := flowTraceFileNameError(bad)
		if err == nil {
			t.Fatalf("flowTraceFileNameError(%q) = nil, want reserved-prefix rejection", bad)
		}
		if !strings.Contains(err.Error(), "reserved lock prefix") {
			t.Fatalf("flowTraceFileNameError(%q) = %v, want reserved-prefix message", bad, err)
		}
	}
	if err := flowTraceFileNameError("flow.log"); err != nil {
		t.Fatalf("flowTraceFileNameError(flow.log) = %v, want nil", err)
	}
}
