package api

import (
	"context"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/psaab/xpf/pkg/dataplane/userspace"
	"github.com/psaab/xpf/pkg/fwdstatus"
)

// #19419: verify Prometheus forwarding buffer utilization and per-binding UMEM
// frame gauges are consistent and free of double-counting on shared-UMEM
// topologies (idle and active).
func TestSharedUmemMetricsIdleAndActive19419(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sampler := fwdstatus.NewSampler(nil, fwdstatus.OSProcReader{})
	sampler.Start(ctx)
	now := time.Now()

	collect := func(bindings []userspace.BindingStatus) (bufRatio, totalSum, inflightSum float64) {
		dp := &fwdStatusMetricsTestDP{status: userspace.ProcessStatus{
			WorkerHeartbeats: []time.Time{now.Add(-100 * time.Millisecond)},
			Bindings:         bindings,
		}}
		c := &xpfCollector{deps: collectorDeps{dp: dp, fwdSampler: sampler, startTime: now}}
		c.initFwdStatusDescriptors()
		c.initBindingDescriptors()
		shared := fetchUserspaceStatus(dp)
		if shared == nil {
			t.Fatal("fetchUserspaceStatus returned nil")
		}
		ch := make(chan prometheus.Metric, 64)
		c.collectFwdStatus(ch, dp, shared)
		c.emitBindingUMEMFrames(ch, *shared)
		close(ch)
		var sawBuf bool
		for m := range ch {
			switch m.Desc() {
			case c.forwardingBufferUtilization:
				bufRatio = metricValue(t, m)
				sawBuf = true
			case c.bindingUMEMTotalFrames:
				totalSum += metricValue(t, m)
			case c.bindingUMEMInflightFrames:
				inflightSum += metricValue(t, m)
			}
		}
		if !sawBuf {
			t.Fatal("xpf_forwarding_buffer_utilization_ratio was not emitted")
		}
		return bufRatio, totalSum, inflightSum
	}

	idleBindings := []userspace.BindingStatus{
		{
			Slot: 0, WorkerID: 0, QueueID: 0, Interface: "ge-0-0-2",
			SharedUMEMMode: "cross-nic", SharedUMEMGroup: "cross-nic:w0:ge-0-0-1,ge-0-0-2",
			SharedUMEMSocketRole: "secondary",
			UmemTotalFrames:      40960, UmemInflightFrames: 0, TxRingCapacity: 16384,
		},
		{
			Slot: 1, WorkerID: 0, QueueID: 0, Interface: "ge-0-0-1",
			SharedUMEMMode: "cross-nic", SharedUMEMGroup: "cross-nic:w0:ge-0-0-1,ge-0-0-2",
			SharedUMEMSocketRole: "owner",
			UmemTotalFrames:      40960, UmemInflightFrames: 0, TxRingCapacity: 16384,
		},
		{
			Slot: 2, WorkerID: 0, QueueID: 0, Interface: "ge-0-0-0",
			UmemTotalFrames: 40960, UmemInflightFrames: 0, TxRingCapacity: 16384,
		},
	}

	bufRatio, totalSum, inflightSum := collect(idleBindings)
	if bufRatio != 0 {
		t.Errorf("idle shared-UMEM xpf_forwarding_buffer_utilization_ratio = %v, want 0", bufRatio)
	}
	if totalSum != 122880 {
		t.Errorf("sum(xpf_userspace_binding_umem_total_frames) = %v, want 122880 (no double-count)", totalSum)
	}
	if inflightSum != 0 {
		t.Errorf("idle sum(xpf_userspace_binding_umem_inflight_frames) = %v, want 0", inflightSum)
	}

	activeBindings := append([]userspace.BindingStatus(nil), idleBindings...)
	activeBindings[1].UmemInflightFrames = 10240 // 25% of 40960 on owner
	bufRatio, totalSum, inflightSum = collect(activeBindings)
	if bufRatio != 0.25 {
		t.Errorf("active shared-UMEM xpf_forwarding_buffer_utilization_ratio = %v, want 0.25", bufRatio)
	}
	if totalSum != 122880 {
		t.Errorf("active sum(xpf_userspace_binding_umem_total_frames) = %v, want 122880", totalSum)
	}
	if inflightSum != 10240 {
		t.Errorf("active sum(xpf_userspace_binding_umem_inflight_frames) = %v, want 10240", inflightSum)
	}
}
