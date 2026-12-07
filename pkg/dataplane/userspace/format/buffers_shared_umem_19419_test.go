package format

import (
	"strings"
	"testing"

	userspace "github.com/psaab/xpf/pkg/dataplane/userspace"
)

// #19419: verify `show system buffers` (both text and structured rows, via
// PerBinding and Bindings fallback) aggregates shared-UMEM bindings without
// double-counting capacity or inflight frames, and reports 0.0% OK at idle.
func TestFormatSystemBuffersSharedUmemConservation19419(t *testing.T) {
	idleStatus := userspace.ProcessStatus{
		Bindings: []userspace.BindingStatus{
			{
				Slot: 0, WorkerID: 0, QueueID: 0, Ifindex: 6, Interface: "ge-0-0-2",
				SharedUMEMMode: "cross-nic", SharedUMEMGroup: "cross-nic:w0:ge-0-0-1,ge-0-0-2",
				SharedUMEMSocketRole: "secondary",
				UmemTotalFrames:      40960, UmemInflightFrames: 0,
				TxRingCapacity: 16384, OutstandingTX: 0,
			},
			{
				Slot: 1, WorkerID: 0, QueueID: 0, Ifindex: 5, Interface: "ge-0-0-1",
				SharedUMEMMode: "cross-nic", SharedUMEMGroup: "cross-nic:w0:ge-0-0-1,ge-0-0-2",
				SharedUMEMSocketRole: "owner",
				UmemTotalFrames:      40960, UmemInflightFrames: 0,
				TxRingCapacity: 16384, OutstandingTX: 0,
			},
			{
				Slot: 2, WorkerID: 0, QueueID: 0, Ifindex: 4, Interface: "ge-0-0-0",
				UmemTotalFrames: 40960, UmemInflightFrames: 0,
				TxRingCapacity: 16384, OutstandingTX: 0,
			},
		},
		PerBinding: []userspace.BindingCountersSnapshot{
			{WorkerID: 0, QueueID: 0, Ifindex: 6, UmemTotalFrames: 40960, UmemInflightFrames: 0, TxRingCapacity: 16384},
			{WorkerID: 0, QueueID: 0, Ifindex: 5, UmemTotalFrames: 40960, UmemInflightFrames: 0, TxRingCapacity: 16384},
			{WorkerID: 0, QueueID: 0, Ifindex: 4, UmemTotalFrames: 40960, UmemInflightFrames: 0, TxRingCapacity: 16384},
		},
	}

	out := FormatSystemBuffers(idleStatus, true)
	for _, want := range []string{
		systemBufferLabelAFXDPUMEMFrames,
		"aggregate/3",
		"122880",
		"0.0% OK",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("idle shared-UMEM FormatSystemBuffers missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "CRITICAL") || strings.Contains(out, "WARNING") {
		t.Fatalf("idle shared-UMEM buffers must not report WARNING/CRITICAL:\n%s", out)
	}

	activeStatus := idleStatus
	activeStatus.Bindings = append([]userspace.BindingStatus(nil), idleStatus.Bindings...)
	activeStatus.PerBinding = append([]userspace.BindingCountersSnapshot(nil), idleStatus.PerBinding...)
	// 6144 inflight on owner (ge-0-0-1), 2048 inflight on secondary (ge-0-0-2), 0 on private.
	activeStatus.Bindings[0].UmemInflightFrames = 2048
	activeStatus.Bindings[1].UmemInflightFrames = 6144
	activeStatus.PerBinding[0].UmemInflightFrames = 2048
	activeStatus.PerBinding[1].UmemInflightFrames = 6144

	rows := StructuredSystemBufferRows(activeStatus, true)
	var aggFound bool
	var detailCapSum, detailUsedSum uint64
	for _, row := range rows.Utilization {
		if row.Name != systemBufferLabelAFXDPUMEMFrames {
			continue
		}
		if row.Scope == "aggregate/3" {
			aggFound = true
			if row.Capacity != 122880 || row.Used != 8192 {
				t.Fatalf("aggregate UMEM row = %d/%d, want 8192/122880", row.Used, row.Capacity)
			}
			if row.Status != "OK" {
				t.Fatalf("aggregate UMEM status = %q, want OK", row.Status)
			}
		} else {
			detailCapSum += row.Capacity
			detailUsedSum += row.Used
		}
	}
	if !aggFound {
		t.Fatal("missing aggregate/3 AF_XDP UMEM frames row")
	}
	if detailCapSum != 122880 || detailUsedSum != 8192 {
		t.Fatalf("detail UMEM rows sum = %d/%d, want exact parity 8192/122880 with aggregate", detailUsedSum, detailCapSum)
	}
}
