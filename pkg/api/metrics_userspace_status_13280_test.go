package api

import (
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
)

func TestUserspaceOperationalAndHACountersEmit13280(t *testing.T) {
	c := newCollector(nil)
	status := dpuserspace.ProcessStatus{
		CosNoOwnerBindingDropsTotal:        11,
		IoUringWriteRefusedTotal:           12,
		IoUringWriteRefusedBytesTotal:      13,
		RouteChangeUnrejudgedSessionsTotal: 14,
		OwnerRGFilingsDeclinedTotal:        15,
		SharedNatAmbiguityKeys:             101,
		SharedNatAmbiguitySaturated:        1,
		SharedWireAmbiguityKeys:            102,
		SharedWireAmbiguitySaturated:       0,
		SharedWireFallbackScansTotal:       103,
		HATransitionDemoteDropped:          16,
		HATransitionRefreshDropped:         17,
		HATransitionVacateDropped:          18,
		HATransitionDemoteStaleSkipped:     19,
		HATransitionRefreshStaleSkipped:    20,
		SessionDeleteRefusedIdentity:       21,
		SessionDeleteDroppedReleased:       22,
		TunnelPurgeReservationsReleased:    23,
		TunnelPurgeDeleteRefused:           34,
		SyncedReverseRederived:             24,
		PeerDeleteRefusedLocalOwned:        25,
		WorkerSyncedNATReserveRefused:      39,
		SessionDeleteReplicaDropped:        26,
		SessionDeleteReplicaDropRepaired:   27,
		TupleGatePoisonRecoveries:          35,
		MaterializeDivergenceDrops:         36,
		FlowCacheReplacedEvictions:         37,
		SyncedPromotionDeferredPermit:      38,
		S5Reinject: &dpuserspace.S5ReinjectStatus{
			Reinjected:         28,
			CompletedPermitted: 29,
			CompletedFenced:    30,
			CompletedDenied:    31,
			CompletedRefused:   32,
		},
	}
	ch := make(chan prometheus.Metric)
	go func() {
		c.emitUserspaceStatus13280(ch, status)
		close(ch)
	}()
	var got []prometheus.Metric
	for metric := range ch {
		got = append(got, metric)
	}
	// #18856 derivation (emitUserspaceStatus13280, S5Reinject != nil):
	// 15 unlabeled singles through SyncedReverseRederived (including
	// #16561 (e6db5f8d82) SharedWireFallbackScans and #17144
	// (ff1adf0c7f; emitter change ab87d2dc32) TunnelPurgeDeleteRefused,
	// both already present in the prior 36) + 3 split-brain counters + 3
	// HATransitionDropped labels + 2 HATransitionStaleSkipped labels + 7
	// WG-uncovered outcomes + 1 WG queue-poison counter + #18281
	// (668ab4cdc4) TupleGate poison counter (+1) + #19153 materialize
	// divergence drops (+1) + #19173 flow-cache replaced evictions (+1)
	// + #19149 synced-promotion deferred permit (+1)
	// + #19315/#20308 worker synced NAT reserve refused (+1)
	// + 1 S5 reinjected + 4 S5 completion outcomes = 41.
	if len(got) != 41 {
		t.Fatalf("emitted %d metrics, want 41 counters / labeled series / gauges", len(got))
	}
	// #15104: the four ambiguity gauges carry live values, not counters.
	for _, gauge := range []struct {
		desc  *prometheus.Desc
		value float64
	}{
		{c.userspaceSharedNatAmbiguityKeys, 101},
		{c.userspaceSharedNatAmbiguitySaturated, 1},
		{c.userspaceSharedWireAmbiguityKeys, 102},
		{c.userspaceSharedWireAmbiguitySaturated, 0},
	} {
		found := false
		for _, m := range got {
			if m.Desc() != gauge.desc {
				continue
			}
			var pb dto.Metric
			if err := m.Write(&pb); err != nil {
				t.Fatalf("write gauge metric: %v", err)
			}
			if pb.Gauge == nil || pb.Gauge.GetValue() != gauge.value {
				t.Fatalf("gauge %s got %v, want %v", gauge.desc, pb.Gauge.GetValue(), gauge.value)
			}
			found = true
		}
		if !found {
			t.Fatalf("gauge %s not emitted", gauge.desc)
		}
	}
	for _, counter := range []struct {
		desc  *prometheus.Desc
		value float64
	}{
		{c.userspaceCosNoOwnerBindingDrops, 11},
		{c.userspaceIoUringWriteRefused, 12},
		{c.userspaceIoUringWriteRefusedBytes, 13},
		{c.userspaceRouteChangeUnrejudgedSessions, 14},
		{c.userspaceOwnerRGFilingsDeclined, 15},
		{c.userspaceSharedWireFallbackScans, 103},
		{c.userspaceSessionDeleteRefusedIdentity, 21},
		{c.userspaceSessionDeleteDroppedReleased, 22},
		{c.userspaceTunnelPurgeReservationsReleased, 23},
		{c.userspaceTunnelPurgeDeleteRefused, 34},
		{c.userspaceSyncedReverseRederived, 24},
		{c.userspacePeerDeleteRefusedLocalOwned, 25},
		{c.userspaceWorkerSyncedNATReserveRefused, 39},
		{c.userspaceSessionDeleteReplicaDropped, 26},
		{c.userspaceSessionDeleteReplicaDropRepaired, 27},
		{c.userspaceTupleGatePoison, 35},
		{c.userspaceMaterializeDivergenceDrops, 36},
		{c.userspaceFlowCacheReplacedEvictions, 37},
		{c.userspaceSyncedPromotionDeferredPermit, 38},
		{c.userspaceS5Reinject, 28},
	} {
		assertCounterClose(t, got, counter.desc, nil, counter.value)
	}
	for _, counter := range []struct {
		outcome string
		value   float64
	}{
		{"permitted", 29}, {"fenced", 30}, {"denied", 31}, {"refused", 32},
	} {
		assertCounterClose(t, got, c.userspaceS5ReinjectCompletions,
			map[string]string{"outcome": counter.outcome}, counter.value)
	}
	for _, counter := range []struct {
		op    string
		value float64
	}{
		{"demote", 16}, {"refresh", 17}, {"vacate", 18},
	} {
		assertCounterClose(t, got, c.userspaceHATransitionDropped,
			map[string]string{"op": counter.op}, counter.value)
	}
	for _, counter := range []struct {
		op    string
		value float64
	}{
		{"demote", 19}, {"refresh", 20},
	} {
		assertCounterClose(t, got, c.userspaceHATransitionStaleSkipped,
			map[string]string{"op": counter.op}, counter.value)
	}
}
