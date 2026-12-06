package api

import (
	"sort"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/dataplane"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
)

// emitZoneFloodCounters exports the helper's per-zone screen-drop counters and
// slot-overflow status (#13293, #19504). Both describe the live helper
// snapshot, so a missing or failed status read emits neither family. Zone IDs
// are resolved through the last successful apply and the shared
// collision-survivor rule; unknown or quarantined IDs are omitted rather than
// assigned a misleading zone label.
//
// The helper's ZoneFloodCounters wire block is sparse (nonzero rows only), so
// emitting only nonzero fields left rate()/increase() blind to the first flood
// burst per zone (#19504). Emit all three flood types (including 0) for:
//   - every resolved zone present in status.ZoneFloodCounters (already proven
//     measured by the helper), and
//   - every resolved zone in status.FloodCounterSlottedZoneIDs when
//     status.FloodCounterLayoutVersion > 0 (exact wire-level proof of live
//     counting, even when FloodCounterOverflowActive is true for other zones).
//
// Pre-#3651 helpers (FloodCounterLayoutVersion == 0) and overflowed/unslotted
// zones stay omitted rather than fabricating zeros.
func (c *xpfCollector) emitZoneFloodCounters(ch chan<- prometheus.Metric, status *dpuserspace.ProcessStatus, cfg *config.Config) {
	if status == nil {
		return
	}
	v := 0.0
	if status.FloodCounterOverflowActive {
		v = 1
	}
	c.emitConstMetric(ch, c.floodCounterOverflowActive, prometheus.GaugeValue, v)

	hasSlotted := status.FloodCounterLayoutVersion > 0 && len(status.FloodCounterSlottedZoneIDs) > 0
	if len(status.ZoneFloodCounters) == 0 && !hasSlotted {
		return
	}
	if c.deps.dp == nil {
		return
	}
	cr := dataplane.LastApplyResultOf(c.deps.dp)
	if cr == nil {
		return
	}
	zoneNames := config.SurvivorZoneNames(cr.ZoneIDs, cfg)
	capHint := len(status.ZoneFloodCounters)
	if hasSlotted && len(status.FloodCounterSlottedZoneIDs) > capHint {
		capHint = len(status.FloodCounterSlottedZoneIDs)
	}
	counts := make(map[string]dpuserspace.ZoneFloodCounterStatus, capHint)
	for _, row := range status.ZoneFloodCounters {
		zone, ok := zoneNames[row.ZoneID]
		if !ok {
			continue
		}
		if _, exists := counts[zone]; exists {
			continue
		}
		counts[zone] = row
	}
	if hasSlotted {
		for _, zoneID := range status.FloodCounterSlottedZoneIDs {
			zone, ok := zoneNames[zoneID]
			if !ok {
				continue
			}
			if _, exists := counts[zone]; exists {
				continue
			}
			counts[zone] = dpuserspace.ZoneFloodCounterStatus{ZoneID: zoneID}
		}
	}
	if len(counts) == 0 {
		return
	}
	zones := make([]string, 0, len(counts))
	for zone := range counts {
		zones = append(zones, zone)
	}
	sort.Strings(zones)
	for _, zone := range zones {
		row := counts[zone]
		for _, counter := range []struct {
			kind  string
			value uint64
		}{
			{"syn_flood", row.SynFloodEvents},
			{"icmp_flood", row.ICMPFloodEvents},
			{"udp_flood", row.UDPFloodEvents},
		} {
			c.emitConstMetric(ch, c.zoneFloodDropsTotal, prometheus.CounterValue,
				float64(counter.value), zone, counter.kind)
		}
	}
}
