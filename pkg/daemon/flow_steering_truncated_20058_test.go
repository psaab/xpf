package daemon

import (
	"context"
	"testing"
	"time"

	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
)

func TestFlowSteeringTruncatedSnapshotPlansAndReclaims20058(t *testing.T) {
	t.Run("plans_moves_from_retained_elephants_and_reclaims_ended_rule_boundedly", func(t *testing.T) {
		nic := newFakeFlowSteerNIC()
		nic.setSupported("ge-0-0-1", 2, false)

		now := time.Date(2026, 12, 16, 10, 30, 0, 0, time.UTC)
		const stepBytes = uint64(20_000_000)
		var status dpuserspace.ProcessStatus
		b := newFlowSteeringBalancer(nic, func() (dpuserspace.ProcessStatus, error) {
			return status, nil
		})
		b.nowFn = func() time.Time { return now }
		b.Reconcile(true, 2, []string{"ge-0-0-1"})

		// Feed two successive TRUNCATED snapshots with two elephants on queue 0
		// and zero on queue 1: balancer MUST still plan and install a move (#20058).
		status = healthyStatus(makeBoundBindings("ge-0-0-1", 2), []dpuserspace.FlowWorkerStatus{
			makeTCP4Row("ge-0-0-1", 0, 43001, 5201, stepBytes),
			makeTCP4Row("ge-0-0-1", 0, 43002, 5201, stepBytes),
		})
		status.FlowWorkerMapTruncated = true
		status.HelperStatusObservationSequence = 1
		b.tick(context.Background())

		now = now.Add(time.Second)
		status = healthyStatus(makeBoundBindings("ge-0-0-1", 2), []dpuserspace.FlowWorkerStatus{
			makeTCP4Row("ge-0-0-1", 0, 43001, 5201, stepBytes*2),
			makeTCP4Row("ge-0-0-1", 0, 43002, 5201, stepBytes*2),
		})
		status.FlowWorkerMapTruncated = true
		status.HelperStatusObservationSequence = 2
		b.tick(context.Background())

		if got := len(nic.activeRuleIDs("ge-0-0-1")); got != 1 {
			t.Fatalf("expected 1 steered rule under FlowWorkerMapTruncated=true, got %d", got)
		}

		// Short omission under truncation (5 ticks / 5s) must NOT falsely delete.
		seq := uint64(3)
		for i := 0; i < 5; i++ {
			now = now.Add(time.Second)
			status = healthyStatus(makeBoundBindings("ge-0-0-1", 2), nil)
			status.FlowWorkerMapTruncated = true
			status.HelperStatusObservationSequence = seq
			seq++
			b.tick(context.Background())
		}
		if got := len(nic.activeRuleIDs("ge-0-0-1")); got != 1 {
			t.Fatalf("rule prematurely deleted after 5 truncated snapshots: active=%v", nic.activeRuleIDs("ge-0-0-1"))
		}

		// Sustained truncation past bounded TTL/ticks MUST reclaim the ended rule.
		for i := 0; i < flowSteerTruncatedIdleTicksGC; i++ {
			now = now.Add(time.Second)
			status = healthyStatus(makeBoundBindings("ge-0-0-1", 2), nil)
			status.FlowWorkerMapTruncated = true
			status.HelperStatusObservationSequence = seq
			seq++
			b.tick(context.Background())
		}
		if got := len(nic.activeRuleIDs("ge-0-0-1")); got != 0 {
			t.Fatalf("ended steered rule was not reclaimed under sustained truncation: active=%v",
				nic.activeRuleIDs("ge-0-0-1"))
		}
	})

	t.Run("active_growing_elephant_survives_sustained_truncation_while_frozen_flow_reclaims", func(t *testing.T) {
		nic := newFakeFlowSteerNIC()
		nic.setSupported("ge-0-0-1", 2, false)

		now := time.Date(2026, 12, 16, 10, 35, 0, 0, time.UTC)
		const stepBytes = uint64(20_000_000)
		var status dpuserspace.ProcessStatus
		b := newFlowSteeringBalancer(nic, func() (dpuserspace.ProcessStatus, error) {
			return status, nil
		})
		b.nowFn = func() time.Time { return now }
		b.Reconcile(true, 2, []string{"ge-0-0-1"})

		// Install rules for two elephants steered to queue 1.
		status = healthyStatus(makeBoundBindings("ge-0-0-1", 2), []dpuserspace.FlowWorkerStatus{
			makeTCP4Row("ge-0-0-1", 0, 44001, 5201, stepBytes),
			makeTCP4Row("ge-0-0-1", 0, 44002, 5201, stepBytes),
			makeTCP4Row("ge-0-0-1", 0, 44003, 5201, stepBytes),
			makeTCP4Row("ge-0-0-1", 0, 44004, 5201, stepBytes),
		})
		status.FlowWorkerMapTruncated = true
		status.HelperStatusObservationSequence = 1
		b.tick(context.Background())

		now = now.Add(time.Second)
		status = healthyStatus(makeBoundBindings("ge-0-0-1", 2), []dpuserspace.FlowWorkerStatus{
			makeTCP4Row("ge-0-0-1", 0, 44001, 5201, stepBytes*2),
			makeTCP4Row("ge-0-0-1", 0, 44002, 5201, stepBytes*2),
			makeTCP4Row("ge-0-0-1", 0, 44003, 5201, stepBytes*2),
			makeTCP4Row("ge-0-0-1", 0, 44004, 5201, stepBytes*2),
		})
		status.FlowWorkerMapTruncated = true
		status.HelperStatusObservationSequence = 2
		b.tick(context.Background())

		// Identify the two steered tuples.
		var steered []uint16
		b.stateMu.Lock()
		for tup := range b.managedRules["ge-0-0-1"] {
			steered = append(steered, tup.srcPort)
		}
		b.stateMu.Unlock()
		if len(steered) != 2 {
			t.Fatalf("expected 2 steered rules, got %d", len(steered))
		}
		activePort := steered[0]
		frozenPort := steered[1]

		// Keep activePort growing on queue 1 while frozenPort stays present in
		// top-256 with frozen ObservedBytes (ended flow whose historical total
		// still ranks in top-256). After TTL+ticks, frozenPort MUST be reclaimed
		// while activePort MUST remain installed!
		bytesActive := stepBytes * 3
		bytesFrozen := stepBytes * 3
		for seq := uint64(3); seq <= uint64(3+flowSteerTruncatedIdleTicksGC+2); seq++ {
			now = now.Add(time.Second)
			bytesActive += stepBytes
			status = healthyStatus(makeBoundBindings("ge-0-0-1", 2), []dpuserspace.FlowWorkerStatus{
				makeTCP4Row("ge-0-0-1", 1, activePort, 5201, bytesActive),
				makeTCP4Row("ge-0-0-1", 1, frozenPort, 5201, bytesFrozen),
			})
			status.FlowWorkerMapTruncated = true
			status.HelperStatusObservationSequence = seq
			b.tick(context.Background())
		}
		if got := len(nic.activeRuleIDs("ge-0-0-1")); got != 1 {
			t.Fatalf("expected exactly 1 active rule remaining (activePort=%d kept, frozenPort=%d reclaimed), got %d",
				activePort, frozenPort, got)
		}
	})

	t.Run("per_binding_truncation_on_one_iface_does_not_freeze_ordinary_gc_on_other_iface", func(t *testing.T) {
		nic := newFakeFlowSteerNIC()
		nic.setSupported("ge-0-0-1", 2, false)
		nic.setSupported("ge-0-0-2", 2, false)

		now := time.Date(2026, 12, 16, 10, 40, 0, 0, time.UTC)
		const stepBytes = uint64(20_000_000)
		var status dpuserspace.ProcessStatus
		b := newFlowSteeringBalancer(nic, func() (dpuserspace.ProcessStatus, error) {
			return status, nil
		})
		b.nowFn = func() time.Time { return now }
		b.Reconcile(true, 2, []string{"ge-0-0-1", "ge-0-0-2"})

		bindings := append(makeBoundBindings("ge-0-0-1", 2), makeBoundBindings("ge-0-0-2", 2)...)
		status = healthyStatus(bindings, []dpuserspace.FlowWorkerStatus{
			makeTCP4Row("ge-0-0-1", 0, 45001, 5201, stepBytes),
			makeTCP4Row("ge-0-0-1", 0, 45002, 5201, stepBytes),
			makeTCP4Row("ge-0-0-2", 0, 46001, 5201, stepBytes),
			makeTCP4Row("ge-0-0-2", 0, 46002, 5201, stepBytes),
		})
		status.HelperStatusObservationSequence = 1
		b.tick(context.Background())

		now = now.Add(time.Second)
		status = healthyStatus(bindings, []dpuserspace.FlowWorkerStatus{
			makeTCP4Row("ge-0-0-1", 0, 45001, 5201, stepBytes*2),
			makeTCP4Row("ge-0-0-1", 0, 45002, 5201, stepBytes*2),
			makeTCP4Row("ge-0-0-2", 0, 46001, 5201, stepBytes*2),
			makeTCP4Row("ge-0-0-2", 0, 46002, 5201, stepBytes*2),
		})
		status.HelperStatusObservationSequence = 2
		b.tick(context.Background())

		if len(nic.activeRuleIDs("ge-0-0-1")) != 1 || len(nic.activeRuleIDs("ge-0-0-2")) != 1 {
			t.Fatalf("expected 1 rule per interface, got g1=%d g2=%d",
				len(nic.activeRuleIDs("ge-0-0-1")), len(nic.activeRuleIDs("ge-0-0-2")))
		}

		// Mark ONLY ge-0-0-1 binding as truncated (plus global FlowWorkerMapTruncated=true).
		// After flowSteerMissedTicksGC (4) empty ticks, complete ge-0-0-2 MUST GC its rule
		// immediately while truncated ge-0-0-1 retains its rule within truncated grace.
		truncBindings := append(makeBoundBindings("ge-0-0-1", 2), makeBoundBindings("ge-0-0-2", 2)...)
		truncBindings[0].FlowWorkerMapTruncated = true
		for seq := uint64(3); seq < 3+flowSteerMissedTicksGC; seq++ {
			now = now.Add(time.Second)
			status = healthyStatus(truncBindings, nil)
			status.FlowWorkerMapTruncated = true
			status.HelperStatusObservationSequence = seq
			b.tick(context.Background())
		}
		if got := len(nic.activeRuleIDs("ge-0-0-2")); got != 0 {
			t.Fatalf("complete interface ge-0-0-2 failed ordinary GC while ge-0-0-1 was truncated: active=%d", got)
		}
		if got := len(nic.activeRuleIDs("ge-0-0-1")); got != 1 {
			t.Fatalf("truncated interface ge-0-0-1 prematurely GC'd within grace: active=%d", got)
		}
	})
}
