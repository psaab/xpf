package api

import (
	"context"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	"github.com/psaab/xpf/pkg/dataplane/userspace"
	"github.com/psaab/xpf/pkg/fwdstatus"
)

func collectForwardingStateLabels19350(t *testing.T, status userspace.ProcessStatus) map[string]float64 {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sampler := fwdstatus.NewSampler(nil, fwdstatus.OSProcReader{})
	sampler.Start(ctx)

	dp := &fwdStatusMetricsTestDP{status: status}
	c := &xpfCollector{deps: collectorDeps{dp: dp, fwdSampler: sampler, startTime: time.Now()}}
	c.initFwdStatusDescriptors()

	shared := fetchUserspaceStatus(dp)
	if shared == nil {
		t.Fatal("fetchUserspaceStatus returned nil")
	}
	ch := make(chan prometheus.Metric, 32)
	c.collectFwdStatus(ch, dp, shared)
	close(ch)

	states := map[string]float64{}
	for m := range ch {
		if m.Desc() != c.forwardingState {
			continue
		}
		var sample dto.Metric
		if err := m.Write(&sample); err != nil {
			t.Fatalf("Write metric: %v", err)
		}
		for _, lp := range sample.Label {
			if lp.GetName() == "state" {
				states[lp.GetValue()] = sample.Gauge.GetValue()
			}
		}
	}
	return states
}

func TestCollectFwdStatusDegradedOnCtrlHolds19350(t *testing.T) {
	cases := []struct {
		name       string
		makeStatus func(freshHB []time.Time) userspace.ProcessStatus
		wantState  string
	}{
		{
			name: "ctrl disabled",
			makeStatus: func(freshHB []time.Time) userspace.ProcessStatus {
				return userspace.ProcessStatus{
					Enabled:          true,
					ForwardingArmed:  true,
					WorkerHeartbeats: freshHB,
					CtrlGateKnown:    true,
					CtrlEnabled:      false,
				}
			},
			wantState: "degraded",
		},
		{
			name: "xsk liveness failed",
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
			wantState: "degraded",
		},
		{
			name: "snapshot retry debt",
			makeStatus: func(freshHB []time.Time) userspace.ProcessStatus {
				return userspace.ProcessStatus{
					Enabled:                     true,
					ForwardingArmed:             true,
					WorkerHeartbeats:            freshHB,
					CtrlGateKnown:               true,
					CtrlEnabled:                 false,
					SnapshotRetryDebt:           true,
					SnapshotRetryDebtGeneration: 7,
				}
			},
			wantState: "degraded",
		},
		{
			name: "pending HA state replay",
			makeStatus: func(freshHB []time.Time) userspace.ProcessStatus {
				return userspace.ProcessStatus{
					Enabled:              true,
					ForwardingArmed:      true,
					WorkerHeartbeats:     freshHB,
					CtrlGateKnown:        true,
					CtrlEnabled:          false,
					PendingHAStateReplay: true,
				}
			},
			wantState: "degraded",
		},
		{
			name: "healthy online",
			makeStatus: func(freshHB []time.Time) userspace.ProcessStatus {
				return userspace.ProcessStatus{
					Enabled:           true,
					ForwardingArmed:   true,
					WorkerHeartbeats:  freshHB,
					CtrlGateKnown:     true,
					CtrlEnabled:       true,
					XSKLivenessProven: true,
					Capabilities:      userspace.UserspaceCapabilities{ForwardingSupported: true},
				}
			},
			wantState: "online",
		},
		{
			name: "intentional passive HA standby with stopped workers stays online",
			makeStatus: func(_ []time.Time) userspace.ProcessStatus {
				return userspace.ProcessStatus{
					Enabled:              false,
					ForwardingArmed:      false,
					WorkerHeartbeats:     nil,
					CtrlGateKnown:        true,
					CtrlEnabled:          false,
					IntentionalStandby:   true,
					HelperStatusAgeKnown: true,
					HelperStatusStale:    false,
					Capabilities:         userspace.UserspaceCapabilities{ForwardingSupported: true},
				}
			},
			wantState: "online",
		},
		{
			name: "intentional passive HA standby with stale helper degrades",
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
			wantState: "degraded",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			freshHB := []time.Time{time.Now().Add(-100 * time.Millisecond)}
			got := collectForwardingStateLabels19350(t, tc.makeStatus(freshHB))
			for _, label := range []string{"online", "degraded", "unknown"} {
				want := 0.0
				if label == tc.wantState {
					want = 1.0
				}
				if got[label] != want {
					t.Errorf("xpf_forwarding_state{state=%q} = %v, want %v (all=%v)", label, got[label], want, got)
				}
			}
		})
	}
}
