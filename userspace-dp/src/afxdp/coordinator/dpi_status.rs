//! #19583: aggregated per-worker L7 DPI telemetry for `ProcessStatus`.
//!
//! Kept in its own sibling file (mirroring `learned_route_capped_now.rs`) so
//! `coordinator/status.rs` stays below the modularity floor.

use std::collections::BTreeMap;

use crate::dpi::{libndpi, L7Proto};
use crate::protocol::DpiStatusSnapshot;

impl super::Coordinator {
    /// Snapshot aggregated L7 DPI configuration state and worker counters.
    /// Returns `None` when DPI is disabled and no DPI activity has been recorded,
    /// keeping default `ProcessStatus` specimens byte-identical to pre-#19583.
    pub fn dpi_status(&self) -> Option<DpiStatusSnapshot> {
        let enabled = self.ha.runtime.load().forwarding().has_dpi;
        let agg = crate::dpi::worker::aggregate_worker_stats();
        if !enabled
            && agg.packets_inspected == 0
            && agg.flows_classified == 0
            && agg.flows_seeded_from_ha_sync == 0
        {
            return None;
        }
        let mut protocol_flows = BTreeMap::new();
        for proto in L7Proto::ALL {
            if proto == L7Proto::Unknown {
                continue;
            }
            let count = agg.per_proto_flows[proto.index()];
            if count > 0 {
                protocol_flows.insert(proto.short_name().to_string(), count);
            }
        }
        Some(DpiStatusSnapshot {
            enabled,
            backend: libndpi::active_backend_name().to_string(),
            packets_inspected: agg.packets_inspected,
            bytes_inspected: agg.bytes_inspected,
            flows_classified: agg.flows_classified,
            flows_unknown_final: agg.flows_unknown_final,
            flows_budget_exhausted: agg.flows_budget_exhausted,
            flows_bypassed_finalized: agg.flows_bypassed_finalized,
            late_binding_permits: agg.late_binding_permits,
            late_binding_denies: agg.late_binding_denies,
            late_binding_rejects: agg.late_binding_rejects,
            late_binding_cos_overrides: agg.late_binding_cos_overrides,
            late_binding_pbr_overrides: agg.late_binding_pbr_overrides,
            custom_signature_hits: agg.custom_signature_hits,
            table_capacity_skips: agg.table_capacity_skips,
            flows_seeded_from_ha_sync: agg.flows_seeded_from_ha_sync,
            protocol_flows,
        })
    }
}
