//! #19583 / #20744: aggregated per-worker L7 DPI telemetry for `ProcessStatus`.
//!
//! Kept in its own sibling file (mirroring `learned_route_capped_now.rs`) so
//! `coordinator/status.rs` stays below the modularity floor.
//!
//! #20744: Maintains lifecycle separation between live worker generations and
//! departed workers' retired cumulative totals so restarting or reducing
//! workers never mixes departed counters with reset worker-ID rows.

use std::collections::BTreeMap;
use std::sync::{Mutex, OnceLock};

use crate::dpi::{DpiWorkerStats, L7Proto, libndpi};
use crate::protocol::DpiStatusSnapshot;

/// Single aggregate mirror slot in `crate::dpi::worker::WORKER_DPI_TELEMETRY`
/// updated atomically under `DPI_TELEMETRY_LIFECYCLE` so no intermediate
/// zeroed-then-added state is ever observable (#20744).
const AGGREGATED_DPI_TELEMETRY_SLOT: u32 = 0;

/// Cold-path DPI worker lifecycle hub keeping active workers and retired
/// cumulative totals disjoint so worker restarts / worker-count reductions
/// never double-count or lose departed-worker totals (#20744).
#[derive(Debug, Default)]
pub(in crate::afxdp) struct DpiTelemetryLifecycleHub {
    live: BTreeMap<u32, DpiWorkerStats>,
    retired: DpiWorkerStats,
}

impl DpiTelemetryLifecycleHub {
    pub(in crate::afxdp) fn publish(&mut self, worker_id: u32, stats: &DpiWorkerStats) {
        self.live.insert(worker_id, *stats);
    }

    /// Fold `worker_id`'s final snapshot once into `retired` and remove its
    /// live row. Idempotent: calling twice for the same departed worker is a no-op.
    pub(in crate::afxdp) fn retire_worker(
        &mut self,
        worker_id: u32,
        final_stats: Option<&DpiWorkerStats>,
    ) -> bool {
        if let Some(stats) = final_stats {
            self.live.insert(worker_id, *stats);
        }
        let Some(last) = self.live.remove(&worker_id) else {
            return false;
        };
        self.retired.accumulate(&last);
        true
    }

    /// Retire all currently live workers into `retired` and return the retired worker IDs.
    pub(in crate::afxdp) fn retire_all(&mut self) -> Vec<u32> {
        let ids: Vec<u32> = self.live.keys().copied().collect();
        for id in &ids {
            if let Some(last) = self.live.remove(id) {
                self.retired.accumulate(&last);
            }
        }
        ids
    }

    pub(in crate::afxdp) fn aggregate(&self) -> DpiWorkerStats {
        let mut total = self.retired;
        for stats in self.live.values() {
            total.accumulate(stats);
        }
        total
    }
}

static DPI_TELEMETRY_LIFECYCLE: OnceLock<Mutex<DpiTelemetryLifecycleHub>> = OnceLock::new();

fn lifecycle_hub() -> &'static Mutex<DpiTelemetryLifecycleHub> {
    DPI_TELEMETRY_LIFECYCLE.get_or_init(|| Mutex::new(DpiTelemetryLifecycleHub::default()))
}

/// Cold-path (~1 Hz) worker DPI stats publish routed through the single
/// authoritative lifecycle hub (#20744).
pub(in crate::afxdp) fn publish_worker_dpi_stats(worker_id: u32, stats: &DpiWorkerStats) {
    let mut guard = lifecycle_hub()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    guard.publish(worker_id, stats);
    let total = guard.aggregate();
    crate::dpi::worker::publish_worker_stats(AGGREGATED_DPI_TELEMETRY_SLOT, &total);
}

/// Fold a terminating worker's final DPI stats once into the retired cumulative
/// accumulator and atomically publish the monotonic aggregate (#20744).
pub(in crate::afxdp) fn retire_worker_dpi_stats(worker_id: u32, final_stats: &DpiWorkerStats) {
    let mut guard = lifecycle_hub()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if guard.retire_worker(worker_id, Some(final_stats)) {
        let total = guard.aggregate();
        crate::dpi::worker::publish_worker_stats(AGGREGATED_DPI_TELEMETRY_SLOT, &total);
    }
}

/// Retire any remaining live worker DPI rows after `WorkerManager::stop_and_clear` (#20744).
pub(in crate::afxdp) fn retire_all_worker_dpi_stats() {
    let mut guard = lifecycle_hub()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if !guard.retire_all().is_empty() {
        let total = guard.aggregate();
        crate::dpi::worker::publish_worker_stats(AGGREGATED_DPI_TELEMETRY_SLOT, &total);
    }
}

/// Read the authoritative monotonic DPI aggregate (live + retired + HA-synced
/// seeds) under the single `DPI_TELEMETRY_LIFECYCLE` lock (#20744).
pub(in crate::afxdp) fn snapshot_aggregated_dpi_stats() -> DpiWorkerStats {
    let guard = lifecycle_hub()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let mut total = guard.aggregate();
    let mirrored = crate::dpi::worker::aggregate_worker_stats();
    let ha_seeds = mirrored
        .flows_seeded_from_ha_sync
        .saturating_sub(total.flows_seeded_from_ha_sync);
    total.flows_seeded_from_ha_sync = total.flows_seeded_from_ha_sync.saturating_add(ha_seeds);
    total
}

impl super::Coordinator {
    /// Snapshot aggregated L7 DPI configuration state and worker counters.
    /// Returns `None` when DPI is disabled and no DPI activity has been recorded,
    /// keeping default `ProcessStatus` specimens byte-identical to pre-#19583.
    pub fn dpi_status(&self) -> Option<DpiStatusSnapshot> {
        let enabled = self.ha.runtime.load().forwarding().has_dpi;
        let agg = snapshot_aggregated_dpi_stats();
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dpi_telemetry_lifecycle_retires_departed_workers_without_double_count_20744() {
        let mut hub = DpiTelemetryLifecycleHub::default();

        // Generation 1: workers 0 and 1 publish 10 and 20 inspected packets.
        let mut s0 = DpiWorkerStats::default();
        s0.packets_inspected = 10;
        let mut s1 = DpiWorkerStats::default();
        s1.packets_inspected = 20;
        hub.publish(0, &s0);
        hub.publish(1, &s1);
        assert_eq!(hub.aggregate().packets_inspected, 30);

        // Control: unchanged republishing does NOT double-count.
        hub.publish(0, &s0);
        hub.publish(1, &s1);
        assert_eq!(hub.aggregate().packets_inspected, 30);

        // Retire both workers (worker 0 exits cleanly, then stop_and_clear retires remaining).
        assert!(hub.retire_worker(0, Some(&s0)));
        assert!(!hub.retire_worker(0, None), "retiring an already-retired worker must be idempotent");
        let remaining = hub.retire_all();
        assert_eq!(remaining, vec![1]);
        assert_eq!(hub.aggregate().packets_inspected, 30);

        // Generation 2: only worker 0 returns with fresh reset counters (1, then 2).
        // Process-lifetime cumulative total MUST advance 30 -> 31 -> 32 (never 21!).
        let mut s0_gen2 = DpiWorkerStats::default();
        s0_gen2.packets_inspected = 1;
        hub.publish(0, &s0_gen2);
        assert_eq!(
            hub.aggregate().packets_inspected,
            31,
            "#20744: restarted worker 0 must add onto retired 10+20 total (31, not 21)"
        );
        s0_gen2.packets_inspected = 2;
        hub.publish(0, &s0_gen2);
        assert_eq!(hub.aggregate().packets_inspected, 32);
        // Unchanged republish control in generation 2.
        hub.publish(0, &s0_gen2);
        assert_eq!(hub.aggregate().packets_inspected, 32);

        // Concurrent single-lock monotonicity check over the real global
        // `publish_worker_dpi_stats` / `retire_worker_dpi_stats` /
        // `retire_all_worker_dpi_stats` / `snapshot_aggregated_dpi_stats` seam:
        // readers MUST NEVER observe a transient dip toward 0 during worker exit.
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_r = std::sync::Arc::clone(&stop);
        let baseline = snapshot_aggregated_dpi_stats().packets_inspected;
        let reader = std::thread::spawn(move || {
            let mut prev = baseline;
            let mut samples = 0usize;
            while !stop_r.load(std::sync::atomic::Ordering::Acquire) {
                let cur = snapshot_aggregated_dpi_stats().packets_inspected;
                assert!(
                    cur >= prev,
                    "#20744: dpi telemetry regressed transiently from {prev} to {cur}"
                );
                let mirrored = crate::dpi::worker::aggregate_worker_stats().packets_inspected;
                assert!(
                    mirrored >= baseline,
                    "#20744: mirrored WORKER_DPI_TELEMETRY regressed below baseline ({mirrored} < {baseline})"
                );
                prev = cur;
                samples += 1;
            }
            (prev, samples)
        });
        for round in 0..32u64 {
            let mut wa = DpiWorkerStats::default();
            wa.packets_inspected = 5 + round;
            let mut wb = DpiWorkerStats::default();
            wb.packets_inspected = 7 + round;
            publish_worker_dpi_stats(100, &wa);
            publish_worker_dpi_stats(101, &wb);
            retire_worker_dpi_stats(100, &wa);
            retire_all_worker_dpi_stats();
        }
        stop.store(true, std::sync::atomic::Ordering::Release);
        let (final_seen, _samples) = reader.join().expect("reader thread");
        let after = snapshot_aggregated_dpi_stats().packets_inspected;
        assert!(after >= final_seen);
        assert!(after > baseline);
    }
}
