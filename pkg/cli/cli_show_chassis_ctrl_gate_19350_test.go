package cli

import (
	"strings"
	"testing"
	"time"

	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
)

func TestBuildLocalForwardingDegradedOnCtrlHolds19350(t *testing.T) {
	tests := []struct {
		name       string
		makeStatus func(freshHB []time.Time) dpuserspace.ProcessStatus
		wantState  string
		wantSubstr string
	}{
		{
			name: "xsk liveness failed",
			makeStatus: func(freshHB []time.Time) dpuserspace.ProcessStatus {
				return dpuserspace.ProcessStatus{
					Enabled:           true,
					ForwardingArmed:   true,
					WorkerHeartbeats:  freshHB,
					CtrlGateKnown:     true,
					CtrlEnabled:       false,
					XSKLivenessFailed: true,
					CtrlHoldReasons:   []string{"XSK receive liveness probe failed"},
				}
			},
			wantState:  "Degraded",
			wantSubstr: "XSK receive liveness probe failed",
		},
		{
			name: "snapshot retry debt",
			makeStatus: func(freshHB []time.Time) dpuserspace.ProcessStatus {
				return dpuserspace.ProcessStatus{
					Enabled:                     true,
					ForwardingArmed:             true,
					WorkerHeartbeats:            freshHB,
					CtrlGateKnown:               true,
					CtrlEnabled:                 false,
					SnapshotRetryDebt:           true,
					SnapshotRetryDebtGeneration: 5,
				}
			},
			wantState:  "Degraded",
			wantSubstr: "snapshot retry debt outstanding (generation 5 unpublished)",
		},
		{
			name: "pending HA state replay",
			makeStatus: func(freshHB []time.Time) dpuserspace.ProcessStatus {
				return dpuserspace.ProcessStatus{
					Enabled:              true,
					ForwardingArmed:      true,
					WorkerHeartbeats:     freshHB,
					CtrlGateKnown:        true,
					CtrlEnabled:          false,
					PendingHAStateReplay: true,
				}
			},
			wantState:  "Degraded",
			wantSubstr: "HA state replay pending",
		},
		{
			name: "intentional passive HA standby with stopped workers",
			makeStatus: func(_ []time.Time) dpuserspace.ProcessStatus {
				return dpuserspace.ProcessStatus{
					Enabled:              false,
					ForwardingArmed:      false,
					WorkerHeartbeats:     nil,
					CtrlGateKnown:        true,
					CtrlEnabled:          false,
					IntentionalStandby:   true,
					HelperStatusAgeKnown: true,
					HelperStatusStale:    false,
					Capabilities:         dpuserspace.UserspaceCapabilities{ForwardingSupported: true},
				}
			},
			wantState:  "Online",
			wantSubstr: "disabled (standby",
		},
		{
			name: "intentional passive HA standby with stale helper degrades",
			makeStatus: func(_ []time.Time) dpuserspace.ProcessStatus {
				return dpuserspace.ProcessStatus{
					Enabled:              false,
					ForwardingArmed:      false,
					WorkerHeartbeats:     nil,
					CtrlGateKnown:        true,
					CtrlEnabled:          false,
					IntentionalStandby:   true,
					HelperStatusAgeKnown: true,
					HelperStatusStale:    true,
					Capabilities:         dpuserspace.UserspaceCapabilities{ForwardingSupported: true},
				}
			},
			wantState:  "Degraded",
			wantSubstr: "userspace helper status stale",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			now := time.Now()
			freshHB := []time.Time{now.Add(-100 * time.Millisecond)}
			dp := &forwardingStatusCLIUserspaceTestDP{
				forwardingStatusCLITestDP: &forwardingStatusCLITestDP{loaded: true},
				status:                    tc.makeStatus(freshHB),
			}
			c := &CLI{dp: dp, startTime: now}
			out, err := c.buildLocalForwarding()
			if err != nil {
				t.Fatalf("buildLocalForwarding: %v", err)
			}
			if !strings.Contains(out, "State                              "+tc.wantState) {
				t.Errorf("CLI output missing State %q:\n%s", tc.wantState, out)
			}
			if !strings.Contains(out, tc.wantSubstr) {
				t.Errorf("CLI output missing %q:\n%s", tc.wantSubstr, out)
			}
		})
	}
}
