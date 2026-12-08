package fwdstatus

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/dataplane/userspace"
)

func TestBuild_Degraded_UserspaceCtrlGateHolds19350(t *testing.T) {
	tests := []struct {
		name       string
		makeStatus func(freshHB []time.Time) userspace.ProcessStatus
		wantCtrl   string
		wantReason string
	}{
		{
			name: "ctrl disabled with armed heartbeating helper",
			makeStatus: func(freshHB []time.Time) userspace.ProcessStatus {
				return userspace.ProcessStatus{
					Enabled:          true,
					ForwardingArmed:  true,
					WorkerHeartbeats: freshHB,
					CtrlGateKnown:    true,
					CtrlEnabled:      false,
				}
			},
			wantCtrl:   "disabled (degraded)",
			wantReason: "userspace ctrl gate disabled",
		},
		{
			name: "xsk liveness failed with manager hold reason",
			makeStatus: func(freshHB []time.Time) userspace.ProcessStatus {
				return userspace.ProcessStatus{
					Enabled:           true,
					ForwardingArmed:   true,
					WorkerHeartbeats:  freshHB,
					CtrlGateKnown:     true,
					CtrlEnabled:       false,
					XSKLivenessFailed: true,
					CtrlHoldReasons:   []string{"XSK receive liveness probe failed"},
				}
			},
			wantCtrl:   "disabled (degraded)",
			wantReason: "XSK receive liveness probe failed",
		},
		{
			name: "xsk liveness failed flag alone without CtrlGateKnown",
			makeStatus: func(freshHB []time.Time) userspace.ProcessStatus {
				return userspace.ProcessStatus{
					Enabled:           true,
					ForwardingArmed:   true,
					WorkerHeartbeats:  freshHB,
					XSKLivenessFailed: true,
				}
			},
			wantReason: "XSK receive liveness probe failed",
		},
		{
			name: "unrelated xsk substring in CtrlHoldReasons does not suppress XSKLivenessFailed",
			makeStatus: func(freshHB []time.Time) userspace.ProcessStatus {
				return userspace.ProcessStatus{
					Enabled:           true,
					ForwardingArmed:   true,
					WorkerHeartbeats:  freshHB,
					CtrlGateKnown:     true,
					CtrlEnabled:       false,
					XSKLivenessFailed: true,
					CtrlHoldReasons:   []string{"XSK bind mode fallback warning"},
				}
			},
			wantCtrl:   "disabled (degraded)",
			wantReason: "XSK receive liveness probe failed",
		},
		{
			name: "snapshot retry debt with armed heartbeating helper",
			makeStatus: func(freshHB []time.Time) userspace.ProcessStatus {
				return userspace.ProcessStatus{
					Enabled:                     true,
					ForwardingArmed:             true,
					WorkerHeartbeats:            freshHB,
					CtrlGateKnown:               true,
					CtrlEnabled:                 false,
					SnapshotRetryDebt:           true,
					SnapshotRetryDebtGeneration: 9,
					CtrlHoldReasons:             []string{"snapshot retry debt outstanding (generation 9 unpublished)"},
				}
			},
			wantCtrl:   "disabled (degraded)",
			wantReason: "snapshot retry debt outstanding (generation 9 unpublished)",
		},
		{
			name: "snapshot retry debt flag alone without CtrlHoldReasons",
			makeStatus: func(freshHB []time.Time) userspace.ProcessStatus {
				return userspace.ProcessStatus{
					Enabled:                     true,
					ForwardingArmed:             true,
					WorkerHeartbeats:            freshHB,
					SnapshotRetryDebt:           true,
					SnapshotRetryDebtGeneration: 14,
				}
			},
			wantReason: "snapshot retry debt outstanding (generation 14 unpublished)",
		},
		{
			name: "pending HA state replay with armed heartbeating helper",
			makeStatus: func(freshHB []time.Time) userspace.ProcessStatus {
				return userspace.ProcessStatus{
					Enabled:              true,
					ForwardingArmed:      true,
					WorkerHeartbeats:     freshHB,
					CtrlGateKnown:        true,
					CtrlEnabled:          false,
					PendingHAStateReplay: true,
					CtrlHoldReasons:      []string{"HA state replay pending"},
				}
			},
			wantCtrl:   "disabled (degraded)",
			wantReason: "HA state replay pending",
		},
		{
			name: "pending HA state replay flag alone without CtrlGateKnown",
			makeStatus: func(freshHB []time.Time) userspace.ProcessStatus {
				return userspace.ProcessStatus{
					Enabled:              true,
					ForwardingArmed:      true,
					WorkerHeartbeats:     freshHB,
					PendingHAStateReplay: true,
				}
			},
			wantReason: "HA state replay pending",
		},
		{
			name: "RG transition and link cycle holds",
			makeStatus: func(freshHB []time.Time) userspace.ProcessStatus {
				return userspace.ProcessStatus{
					Enabled:          true,
					ForwardingArmed:  true,
					WorkerHeartbeats: freshHB,
					CtrlGateKnown:    true,
					CtrlEnabled:      false,
					CtrlHoldReasons: []string{
						"HA redundancy-group transition in flight",
						"RETH MAC link cycle in flight",
					},
				}
			},
			wantCtrl:   "disabled (degraded)",
			wantReason: "RETH MAC link cycle in flight",
		},
		{
			name: "disarmed unsupported helper",
			makeStatus: func(freshHB []time.Time) userspace.ProcessStatus {
				return userspace.ProcessStatus{
					Enabled:          false,
					ForwardingArmed:  false,
					WorkerHeartbeats: freshHB,
					CtrlGateKnown:    true,
					CtrlEnabled:      false,
					Capabilities: userspace.UserspaceCapabilities{
						ForwardingSupported: false,
						UnsupportedReasons:  []string{"color-aware policer unsupported"},
					},
				}
			},
			wantCtrl:   "disabled (degraded)",
			wantReason: "forwarding unsupported: color-aware policer unsupported",
		},
		{
			name: "intentional standby with stale helper status degrades",
			makeStatus: func(_ []time.Time) userspace.ProcessStatus {
				return userspace.ProcessStatus{
					Enabled:              false,
					ForwardingArmed:      false,
					WorkerHeartbeats:     nil,
					CtrlGateKnown:        true,
					CtrlEnabled:          false,
					IntentionalStandby:   true,
					HelperStatusAgeKnown: true,
					HelperStatusStale:    true,
					Capabilities:         userspace.UserspaceCapabilities{ForwardingSupported: true},
				}
			},
			wantCtrl:   "disabled (degraded)",
			wantReason: "userspace helper status stale",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			now := time.Now()
			freshHB := []time.Time{now.Add(-100 * time.Millisecond)}
			dp := &fakeUserspaceDP{
				fakeDP: fakeDP{loaded: true},
				status: tc.makeStatus(freshHB),
			}
			fs, err := Build(dp, freshProcReader(), now, SamplerSnapshot{})
			if err != nil {
				t.Fatalf("Build: %v", err)
			}
			if fs.State != StateDegraded {
				t.Fatalf("State = %q, want %q (reasons=%v)", fs.State, StateDegraded, fs.DegradedReasons)
			}
			if !hasReasonFold(fs.DegradedReasons, tc.wantReason) {
				t.Fatalf("DegradedReasons = %v, want substring %q", fs.DegradedReasons, tc.wantReason)
			}
			out := Format(fs)
			if !strings.Contains(out, "Degraded") {
				t.Errorf("Format missing Degraded state:\n%s", out)
			}
			if !strings.Contains(out, "Degraded reason") || !strings.Contains(out, tc.wantReason) {
				t.Errorf("Format missing degraded reason %q:\n%s", tc.wantReason, out)
			}
			if tc.wantCtrl != "" {
				if !strings.Contains(out, "Userspace ctrl") || !strings.Contains(out, tc.wantCtrl) {
					t.Errorf("Format missing Userspace ctrl %q:\n%s", tc.wantCtrl, out)
				}
			}
		})
	}
}

func TestBuild_Online_HealthyAndIntentionalStandby19350(t *testing.T) {
	t.Run("healthy ctrl enabled", func(t *testing.T) {
		now := time.Now()
		freshHB := []time.Time{now.Add(-100 * time.Millisecond)}
		dp := &fakeUserspaceDP{
			fakeDP: fakeDP{loaded: true},
			status: userspace.ProcessStatus{
				Enabled:           true,
				ForwardingArmed:   true,
				WorkerHeartbeats:  freshHB,
				CtrlGateKnown:     true,
				CtrlEnabled:       true,
				XSKLivenessProven: true,
				Capabilities:      userspace.UserspaceCapabilities{ForwardingSupported: true},
			},
		}
		fs, err := Build(dp, freshProcReader(), now, SamplerSnapshot{})
		if err != nil {
			t.Fatalf("Build: %v", err)
		}
		if fs.State != StateOnline {
			t.Fatalf("State = %q, want %q (reasons=%v)", fs.State, StateOnline, fs.DegradedReasons)
		}
		if len(fs.DegradedReasons) != 0 {
			t.Fatalf("DegradedReasons = %v, want empty", fs.DegradedReasons)
		}
		out := Format(fs)
		if !strings.Contains(out, "Userspace ctrl") || !strings.Contains(out, "enabled") {
			t.Errorf("Format missing enabled Userspace ctrl row:\n%s", out)
		}
		if strings.Contains(out, "Degraded reason") {
			t.Errorf("healthy online render emitted Degraded reason:\n%s", out)
		}
	})

	t.Run("intentional passive HA standby with stopped workers stays Online", func(t *testing.T) {
		now := time.Now()
		dp := &fakeUserspaceDP{
			fakeDP: fakeDP{loaded: true},
			status: userspace.ProcessStatus{
				Enabled:              false,
				ForwardingArmed:      false,
				WorkerHeartbeats:     nil,
				CtrlGateKnown:        true,
				CtrlEnabled:          false,
				IntentionalStandby:   true,
				HelperStatusAgeKnown: true,
				HelperStatusStale:    false,
				Capabilities:         userspace.UserspaceCapabilities{ForwardingSupported: true},
			},
		}
		fs, err := Build(dp, freshProcReader(), now, SamplerSnapshot{})
		if err != nil {
			t.Fatalf("Build: %v", err)
		}
		if fs.State != StateOnline {
			t.Fatalf("standby State = %q, want %q (reasons=%v)", fs.State, StateOnline, fs.DegradedReasons)
		}
		if len(fs.DegradedReasons) != 0 {
			t.Fatalf("standby DegradedReasons = %v, want empty", fs.DegradedReasons)
		}
		out := Format(fs)
		if !strings.Contains(out, "disabled (standby") {
			t.Errorf("standby render missing standby ctrl explanation:\n%s", out)
		}
		if strings.Contains(out, "Degraded reason") {
			t.Errorf("intentional standby render emitted Degraded reason:\n%s", out)
		}
	})
}

func TestBuild_Unknown_DoesNotLeakCtrlDegradedRowWithoutReason19350(t *testing.T) {
	now := time.Now()
	proc := freshProcReader()
	proc.selfStatErr = os.ErrNotExist
	dp := &fakeUserspaceDP{
		fakeDP: fakeDP{loaded: true},
		status: userspace.ProcessStatus{
			Enabled:           true,
			ForwardingArmed:   true,
			WorkerHeartbeats:  []time.Time{now.Add(-100 * time.Millisecond)},
			CtrlGateKnown:     true,
			CtrlEnabled:       false,
			XSKLivenessFailed: true,
			CtrlHoldReasons:   []string{"XSK receive liveness probe failed"},
		},
	}
	fs, err := Build(dp, proc, now, SamplerSnapshot{})
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	if fs.State != StateUnknown {
		t.Fatalf("State = %q, want %q", fs.State, StateUnknown)
	}
	if fs.CtrlGateKnown {
		t.Fatal("StateUnknown leaked CtrlGateKnown=true")
	}
	out := Format(fs)
	if strings.Contains(out, "Userspace ctrl") {
		t.Errorf("StateUnknown rendered Userspace ctrl row:\n%s", out)
	}
}

func TestFormat_CtrlGateDirectStructGuards19350(t *testing.T) {
	// Unvouched struct: CtrlGateKnown=false must not emit a Userspace ctrl row
	// even when CtrlEnabled is populated directly.
	out := Format(&ForwardingStatus{
		State:       StateOnline,
		CtrlEnabled: true,
	})
	if strings.Contains(out, "Userspace ctrl") {
		t.Errorf("CtrlGateKnown=false emitted Userspace ctrl row:\n%s", out)
	}

	// Multiple DegradedReasons render on separate aligned continuation lines.
	out = Format(&ForwardingStatus{
		State:         StateDegraded,
		CtrlGateKnown: true,
		CtrlEnabled:   false,
		DegradedReasons: []string{
			"XSK receive liveness probe failed",
			"HA state replay pending",
		},
	})
	if !strings.Contains(out, "Degraded reason") ||
		!strings.Contains(out, "XSK receive liveness probe failed") ||
		!strings.Contains(out, strings.Repeat(" ", 37)+"HA state replay pending") {
		t.Errorf("multi-reason degraded render malformed:\n%s", out)
	}
}
