package fwdstatus

import (
	"math"
	"strings"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/dataplane/userspace"
)

// #19419: shared-UMEM bindings publish their own per-binding carve-out in
// UmemTotalFrames and their group-conserved inflight share in
// UmemInflightFrames. Verify Buffer% and formatted output for idle 2-NIC and
// 3-NIC shared-UMEM groups, unbalanced active cross-NIC traffic, and the
// mlx5 zero-copy HW-RQ idle profile (matching snap-split-fw0.json post-fix).
func TestBuild_UserspaceBuffer_SharedUmemIdleAndActive19419(t *testing.T) {
	now := time.Now()
	tests := []struct {
		name      string
		bindings  []userspace.BindingStatus
		wantPct   float64
		wantLabel string
	}{
		{
			name: "idle 2-NIC shared-UMEM plus private reports 0 percent",
			bindings: []userspace.BindingStatus{
				{
					Slot: 0, WorkerID: 0, Interface: "ge-0-0-2",
					SharedUMEMMode: "cross-nic", SharedUMEMGroup: "cross-nic:w0:ge-0-0-1,ge-0-0-2",
					SharedUMEMSocketRole: "secondary",
					UmemTotalFrames:      40960, UmemInflightFrames: 0,
					TxRingCapacity: 16384, OutstandingTX: 0,
				},
				{
					Slot: 1, WorkerID: 0, Interface: "ge-0-0-1",
					SharedUMEMMode: "cross-nic", SharedUMEMGroup: "cross-nic:w0:ge-0-0-1,ge-0-0-2",
					SharedUMEMSocketRole: "owner",
					UmemTotalFrames:      40960, UmemInflightFrames: 0,
					TxRingCapacity: 16384, OutstandingTX: 0,
				},
				{
					Slot: 2, WorkerID: 0, Interface: "ge-0-0-0",
					UmemTotalFrames: 40960, UmemInflightFrames: 0,
					TxRingCapacity: 16384, OutstandingTX: 0,
				},
			},
			wantPct:   0,
			wantLabel: "0 percent",
		},
		{
			name: "idle 3-NIC shared-UMEM reports 0 percent",
			bindings: []userspace.BindingStatus{
				{
					Slot: 0, Interface: "ge-0-0-1",
					SharedUMEMMode: "cross-nic", SharedUMEMGroup: "cross-nic:w0:ge-0-0-1,ge-0-0-2,ge-0-0-3",
					SharedUMEMSocketRole: "owner",
					UmemTotalFrames:      40960, UmemInflightFrames: 0,
					TxRingCapacity: 16384, OutstandingTX: 0,
				},
				{
					Slot: 1, Interface: "ge-0-0-2",
					SharedUMEMMode: "cross-nic", SharedUMEMGroup: "cross-nic:w0:ge-0-0-1,ge-0-0-2,ge-0-0-3",
					SharedUMEMSocketRole: "secondary",
					UmemTotalFrames:      40960, UmemInflightFrames: 0,
					TxRingCapacity: 16384, OutstandingTX: 0,
				},
				{
					Slot: 2, Interface: "ge-0-0-3",
					SharedUMEMMode: "cross-nic", SharedUMEMGroup: "cross-nic:w0:ge-0-0-1,ge-0-0-2,ge-0-0-3",
					SharedUMEMSocketRole: "secondary",
					UmemTotalFrames:      40960, UmemInflightFrames: 0,
					TxRingCapacity: 16384, OutstandingTX: 0,
				},
			},
			wantPct:   0,
			wantLabel: "0 percent",
		},
		{
			name: "mlx5 zero-copy idle HW RQ depth reports ~20 percent not 100",
			bindings: []userspace.BindingStatus{
				{
					Slot: 0, Interface: "ge-0-0-2",
					SharedUMEMMode: "cross-nic", SharedUMEMGroup: "cross-nic:w0:ge-0-0-1,ge-0-0-2",
					SharedUMEMSocketRole: "secondary",
					UmemTotalFrames:      40960, UmemInflightFrames: 8190,
					TxRingCapacity: 16384, OutstandingTX: 0,
				},
				{
					Slot: 1, Interface: "ge-0-0-1",
					SharedUMEMMode: "cross-nic", SharedUMEMGroup: "cross-nic:w0:ge-0-0-1,ge-0-0-2",
					SharedUMEMSocketRole: "owner",
					UmemTotalFrames:      40960, UmemInflightFrames: 8189,
					TxRingCapacity: 16384, OutstandingTX: 0,
				},
				{
					Slot: 2, Interface: "ge-0-0-0",
					UmemTotalFrames: 40960, UmemInflightFrames: 0,
					TxRingCapacity: 16384, OutstandingTX: 0,
				},
			},
			wantPct:   8190.0 * 100.0 / 40960.0,
			wantLabel: "20 percent",
		},
		{
			name: "active unbalanced cross-NIC forward reflects busiest binding",
			bindings: []userspace.BindingStatus{
				{
					Slot: 0, Interface: "ge-0-0-1",
					SharedUMEMMode: "cross-nic", SharedUMEMGroup: "cross-nic:w0:ge-0-0-1,ge-0-0-2",
					SharedUMEMSocketRole: "owner",
					UmemTotalFrames:      40960, UmemInflightFrames: 10240, // 25%
					TxRingCapacity: 16384, OutstandingTX: 0,
				},
				{
					Slot: 1, Interface: "ge-0-0-2",
					SharedUMEMMode: "cross-nic", SharedUMEMGroup: "cross-nic:w0:ge-0-0-1,ge-0-0-2",
					SharedUMEMSocketRole: "secondary",
					UmemTotalFrames:      40960, UmemInflightFrames: 0, // 0%
					TxRingCapacity: 16384, OutstandingTX: 64,
				},
				{
					Slot: 2, Interface: "ge-0-0-0",
					UmemTotalFrames: 40960, UmemInflightFrames: 2048, // 5%
					TxRingCapacity: 16384, OutstandingTX: 0,
				},
			},
			wantPct:   25.0,
			wantLabel: "25 percent",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dp := &fakeUserspaceDP{
				fakeDP: fakeDP{loaded: true},
				status: userspace.ProcessStatus{
					WorkerHeartbeats: []time.Time{now.Add(-100 * time.Millisecond)},
					Bindings:         tc.bindings,
				},
			}
			fs, err := Build(dp, freshProcReader(), now, SamplerSnapshot{})
			if err != nil {
				t.Fatalf("Build failed: %v", err)
			}
			if !fs.BufferKnown {
				t.Fatal("BufferKnown must be true")
			}
			if math.Abs(fs.BufferPercent-tc.wantPct) > 1e-6 {
				t.Errorf("BufferPercent=%v, want %v", fs.BufferPercent, tc.wantPct)
			}
			out := Format(fs)
			if !strings.Contains(out, "Buffer utilization") || !strings.Contains(out, tc.wantLabel) {
				t.Errorf("Format output missing Buffer utilization %q:\n%s", tc.wantLabel, out)
			}
		})
	}
}
