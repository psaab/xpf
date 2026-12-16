// Per-binding debug-state publishing. Extracted from `umem/mod.rs`
// (#1351) to separate the telemetry flush path from UMEM frame-
// management code.
//
// The hot-path callers (`tx/rings`, `tx/drain`, `tx/dispatch`,
// `worker/lifecycle`, `worker/mod`, `session_glue`) invoke
// `update_binding_debug_state` per poll-tick. That wrapper does one
// `wrapping_add(1)` + mask + branch and short-circuits 65535 out of
// 65536 ticks, flushing pending TX/flow-cache/V_min counters only
// (`publish_binding_debug_counters`).
//
// #20527: `FlowCache::current_epoch` and the active-flow scan/clamp
// (`active_flow_debug_entries`) run EXCLUSIVELY from
// `publish_binding_debug_state`, gated by the single 65 ms wall-clock
// cadence (`idle_debug_state_publish_due`) reached through
// `maybe_publish_periodic_binding_debug_states` and
// `update_binding_idle_debug_state`. Neither the 0xFFFF counter path
// nor the scan-less TX-reap field publish (`publish_binding_debug_state_fields`)
// advances `current_epoch`, keeping 10 epochs == ~650 ms wall-clock
// regardless of packet rate and preserving the #1741 wrap-ghost clamp.
//
// `flush_v_min_scratches_into` is extracted as a standalone free fn
// so unit tests can exercise the per-queue scratch flush without
// constructing a full `BindingWorker` (#941 D, #943).

use super::*;
use crate::afxdp::worker::WorkerTimers;

pub(in crate::afxdp) const DEBUG_STATE_PUBLISH_MASK: u32 = 0xFFFF;
pub(in crate::afxdp) const IDLE_DEBUG_STATE_PUBLISH_INTERVAL_NS: u64 = 65_000_000;

pub(in crate::afxdp) fn advance_debug_state_publish_counter(timers: &mut WorkerTimers) -> bool {
    timers.debug_state_counter = timers.debug_state_counter.wrapping_add(1);
    timers.debug_state_counter & DEBUG_STATE_PUBLISH_MASK == 0
}

pub(in crate::afxdp) fn idle_debug_state_publish_due(timers: &mut WorkerTimers, now_ns: u64) -> bool {
    if now_ns.saturating_sub(timers.last_idle_debug_publish_ns)
        < IDLE_DEBUG_STATE_PUBLISH_INTERVAL_NS
    {
        return false;
    }
    timers.last_idle_debug_publish_ns = now_ns;
    true
}

pub(in crate::afxdp) fn update_binding_debug_state(binding: &mut BindingWorker) {
    // Use a simple modular counter to avoid repeated atomic stores on every
    // hot-path call. #20527: flushes counters/gauges only — active-flow epoch
    // advancement and scan/clamp run exclusively on the 65 ms wall-clock gate.
    if !advance_debug_state_publish_counter(&mut binding.timers) {
        return;
    }
    publish_binding_debug_counters(binding);
}

#[inline]
fn drain_tx_counter(target: &AtomicU64, pending: &mut u64) {
    if *pending != 0 {
        target.fetch_add(*pending, Ordering::Relaxed);
        *pending = 0;
    }
}

/// #19537: single exhaustive drain for every `WorkerTxCounters` field into its
/// `BindingLiveState` atomic mirror. Destructuring `WorkerTxCounters` without
/// `..` turns any future undrained counter into a compile error rather than a
/// silent observability drop, and keeps `publish_binding_debug_state_fields`
/// and `publish_binding_debug_state` in lockstep.
fn drain_worker_tx_counters(
    live: &BindingLiveState,
    tx_counters: &mut crate::afxdp::worker::WorkerTxCounters,
) {
    let crate::afxdp::worker::WorkerTxCounters {
        pending_direct_tx_packets,
        pending_copy_tx_packets,
        neighbor_retry_cross_umem_copies,
        pending_in_place_tx_packets,
        pending_in_place_vlan_push_desc_packets,
        pending_in_place_vlan_pop_desc_packets,
        pending_in_place_vlan_push_no_headroom_packets,
        pending_in_place_l2_memmove_fallback_packets,
        pending_direct_tx_no_frame_fallback_packets,
        pending_direct_tx_build_fallback_packets,
        pending_direct_tx_disallowed_fallback_packets,
    } = tx_counters;
    drain_tx_counter(&live.direct_tx_packets, pending_direct_tx_packets);
    drain_tx_counter(&live.copy_tx_packets, pending_copy_tx_packets);
    drain_tx_counter(
        &live.neighbor_retry_cross_umem_copies,
        neighbor_retry_cross_umem_copies,
    );
    drain_tx_counter(&live.in_place_tx_packets, pending_in_place_tx_packets);
    drain_tx_counter(
        &live.in_place_vlan_push_desc_packets,
        pending_in_place_vlan_push_desc_packets,
    );
    drain_tx_counter(
        &live.in_place_vlan_pop_desc_packets,
        pending_in_place_vlan_pop_desc_packets,
    );
    drain_tx_counter(
        &live.in_place_vlan_push_no_headroom_packets,
        pending_in_place_vlan_push_no_headroom_packets,
    );
    drain_tx_counter(
        &live.in_place_l2_memmove_fallback_packets,
        pending_in_place_l2_memmove_fallback_packets,
    );
    drain_tx_counter(
        &live.direct_tx_no_frame_fallback_packets,
        pending_direct_tx_no_frame_fallback_packets,
    );
    drain_tx_counter(
        &live.direct_tx_build_fallback_packets,
        pending_direct_tx_build_fallback_packets,
    );
    drain_tx_counter(
        &live.direct_tx_disallowed_fallback_packets,
        pending_direct_tx_disallowed_fallback_packets,
    );
}

/// #17186: field-split form for the fields reap path. Advances the cadence
/// counter and, when it fires (~65 ms), runs the same publish the whole-
/// binding `update_binding_debug_state` wrapper ran at the reap tail —
/// the head-of-function body, over only the fields a reap can carry.
/// `publish_binding_debug_state` itself needs every BindingWorker field;
/// the reap's bounded output is the direct/indirect TX counters, the flow
/// cache counters, and the V_min scratch flush.
pub(in crate::afxdp) fn publish_binding_debug_state_fields(
    timers: &mut WorkerTimers,
    live: &BindingLiveState,
    tx_counters: &mut crate::afxdp::worker::WorkerTxCounters,
    flow_cache: &mut crate::afxdp::FlowCache,
    cos_interfaces: &mut crate::afxdp::FastMap<i32, crate::afxdp::types::CoSInterfaceRuntime>,
) {
    if !advance_debug_state_publish_counter(timers) {
        return;
    }
    drain_worker_tx_counters(live, tx_counters);
    // Flow-cache counters (same flush publish_binding_debug_state does).
    if flow_cache.hits != 0 {
        live.flow_cache_hits
            .fetch_add(flow_cache.hits, Ordering::Relaxed);
        flow_cache.hits = 0;
    }
    if flow_cache.misses != 0 {
        live.flow_cache_misses
            .fetch_add(flow_cache.misses, Ordering::Relaxed);
        flow_cache.misses = 0;
    }
    if flow_cache.evictions != 0 {
        live.flow_cache_evictions
            .fetch_add(flow_cache.evictions, Ordering::Relaxed);
        flow_cache.evictions = 0;
    }
    for (arm, slot) in flow_cache.evictions_by_arm.iter_mut().enumerate() {
        if *slot != 0 {
            live.flow_cache_evictions_by_arm[arm].fetch_add(*slot, Ordering::Relaxed);
            *slot = 0;
        }
    }
    if flow_cache.collision_evictions != 0 {
        live.flow_cache_collision_evictions
            .fetch_add(flow_cache.collision_evictions, Ordering::Relaxed);
        flow_cache.collision_evictions = 0;
    }
    // #20527: do NOT call `flow_cache.tick_advance_epoch()` here — this
    // field-split reap path does not run `active_flow_debug_entries` (the
    // #1741 wrap-ghost clamp), and active-flow epoch advancement is owned
    // solely by the 65 ms wall-clock `publish_binding_debug_state` cadence.
    // V_min scratch flush over every root (same call publish makes).
    flush_v_min_scratches_into(
        cos_interfaces.values_mut(),
        &live.v_min_throttle_hard_cap_overrides,
        &live.v_min_throttles,
        &live.v_min_suspended_batches,
    );
}


pub(in crate::afxdp) fn update_binding_idle_debug_state(binding: &mut BindingWorker, now_ns: u64) {
    // #1294 / #20527: active-flow epoch advancement + scan/clamp run ONLY on
    // the single 65 ms wall-clock cadence (`idle_debug_state_publish_due`).
    // If the 0xFFFF counter fires between wall-clock ticks, flush counters
    // only without advancing `current_epoch`.
    let regular_publish = advance_debug_state_publish_counter(&mut binding.timers);
    let wall_publish = idle_debug_state_publish_due(&mut binding.timers, now_ns);
    if wall_publish {
        publish_binding_debug_state(binding);
    } else if regular_publish {
        publish_binding_debug_counters(binding);
    }
}

/// Ensure busy high-batch bindings (where 65536 poll calls can take 4–11 s
/// at 64-packet RX batches) still publish fresh `flow_worker_map` and TX/CoS
/// debug state on the canonical ~65 ms wall-clock cadence without double-
/// publishing bindings already refreshed by `update_binding_idle_debug_state`.
#[inline]
pub(in crate::afxdp) fn maybe_publish_periodic_binding_debug_states(
    bindings: &mut [BindingWorker],
    last_check_ns: &mut u64,
    now_ns: u64,
) {
    if now_ns.saturating_sub(*last_check_ns) < IDLE_DEBUG_STATE_PUBLISH_INTERVAL_NS {
        return;
    }
    *last_check_ns = now_ns;
    for binding in bindings {
        if idle_debug_state_publish_due(&mut binding.timers, now_ns) {
            publish_binding_debug_state(binding);
        }
    }
}

/// #20527: flush worker-local TX, flow-cache, neighbor-gauge, and V_min
/// counters into `BindingLiveState` WITHOUT advancing `FlowCache::current_epoch`
/// or running the active-flow scan.
fn publish_binding_debug_counters(binding: &mut BindingWorker) {
    // #1771 §2.6: gauge snapshots of the per-binding neighbor maps.
    binding
        .live
        .pending_neigh_keys
        .store(binding.pending_neigh.len() as u64, Ordering::Relaxed);
    binding
        .live
        .neg_neigh_keys
        .store(binding.neg_neigh_cache.len() as u64, Ordering::Relaxed);
    drain_worker_tx_counters(&binding.live, &mut binding.tx_counters);
    if binding.flow.flow_cache.hits != 0 {
        binding
            .live
            .flow_cache_hits
            .fetch_add(binding.flow.flow_cache.hits, Ordering::Relaxed);
        binding.flow.flow_cache.hits = 0;
    }
    if binding.flow.flow_cache.misses != 0 {
        binding
            .live
            .flow_cache_misses
            .fetch_add(binding.flow.flow_cache.misses, Ordering::Relaxed);
        binding.flow.flow_cache.misses = 0;
    }
    if binding.flow.flow_cache.evictions != 0 {
        binding
            .live
            .flow_cache_evictions
            .fetch_add(binding.flow.flow_cache.evictions, Ordering::Relaxed);
        binding.flow.flow_cache.evictions = 0;
    }
    for (arm, slot) in binding.flow.flow_cache.evictions_by_arm.iter_mut().enumerate() {
        if *slot != 0 {
            binding.live.flow_cache_evictions_by_arm[arm].fetch_add(*slot, Ordering::Relaxed);
            *slot = 0;
        }
    }
    if binding.flow.flow_cache.collision_evictions != 0 {
        binding.live.flow_cache_collision_evictions.fetch_add(
            binding.flow.flow_cache.collision_evictions,
            Ordering::Relaxed,
        );
        binding.flow.flow_cache.collision_evictions = 0;
    }
    flush_v_min_scratches_into(
        binding.cos.cos_interfaces.values_mut(),
        &binding.live.v_min_throttle_hard_cap_overrides,
        &binding.live.v_min_throttles,
        &binding.live.v_min_suspended_batches,
    );
}

pub(in crate::afxdp) fn publish_binding_debug_state(binding: &mut BindingWorker) {
    publish_binding_debug_counters(binding);
    // #1219/#1294/#20527: single production site advancing `current_epoch`,
    // driven solely by the 65 ms wall-clock cadence (`idle_debug_state_publish_due`).
    // Co-located with `active_flow_debug_entries` so every epoch advance runs
    // the #1741 wrap-ghost clamp and `ACTIVE_WINDOW_EPOCHS` (10) spans ~650 ms.
    binding.flow.flow_cache.tick_advance_epoch();
    let (active_flow_count, flow_debug_entries, cos_counts, flow_map_truncated) = binding
        .flow
        .flow_cache
        .active_flow_debug_entries(FLOW_WORKER_MAP_MAX_PER_BINDING);
    binding
        .live
        .active_flow_count
        .store(active_flow_count, Ordering::Relaxed);
    let interface = binding.interface.clone();
    binding.live.publish_flow_worker_map(
        flow_debug_entries
            .into_iter()
            .map(|entry| crate::protocol::FlowWorkerStatus {
                slot: binding.slot,
                queue_id: binding.queue_id,
                worker_id: binding.worker_id,
                interface: interface.clone(),
                ifindex: binding.ifindex,
                ingress_ifindex: entry.ingress_ifindex,
                egress_ifindex: entry.egress_ifindex,
                tx_ifindex: entry.tx_ifindex,
                session_key: entry.session_key,
                forward_wire_key: entry.forward_wire_key,
                reverse_canonical_key: entry.reverse_canonical_key,
                cos_queue_id: entry.cos_queue_id,
                dscp_rewrite: entry.dscp_rewrite,
                age_epochs: entry.age_epochs,
                observed_bytes: entry.observed_bytes,
            })
            .collect(),
        flow_map_truncated,
    );
    binding.live.publish_cos_active_flow_counts(
        cos_counts
            .into_iter()
            .map(|entry| crate::protocol::CoSActiveFlowCountStatus {
                ifindex: entry.ifindex,
                queue_id: entry.queue_id,
                worker_id: binding.worker_id,
                active_flow_count: entry.active_flow_count,
            })
            .collect(),
    );
}

/// Flush each queue's per-queue V_min scratch counters
/// (`v_min_hard_cap_overrides_scratch` + `v_min_throttles_scratch` +
/// `v_min_suspended_batches_scratch`) into the binding-wide `AtomicU64`s
/// and zero the scratches. Single pass over `roots`, single-writer
/// discipline. Extracted from `update_binding_debug_state` so the flush
/// is testable without constructing a `BindingWorker` (which has ~40
/// fields).
pub(in crate::afxdp) fn flush_v_min_scratches_into<'a, I>(
    roots: I,
    hard_cap_target: &AtomicU64,
    throttles_target: &AtomicU64,
    suspended_batches_target: &AtomicU64,
) where
    I: IntoIterator<Item = &'a mut crate::afxdp::types::CoSInterfaceRuntime>,
{
    let mut hard_cap_overrides_total = 0u64;
    let mut throttles_total = 0u64;
    let mut suspended_batches_total = 0u64;
    for root in roots {
        for queue in &mut root.queues {
            if queue.v_min.v_min_hard_cap_overrides_scratch != 0 {
                hard_cap_overrides_total = hard_cap_overrides_total
                    .saturating_add(u64::from(queue.v_min.v_min_hard_cap_overrides_scratch));
                queue.v_min.v_min_hard_cap_overrides_scratch = 0;
            }
            if queue.v_min.v_min_throttles_scratch != 0 {
                throttles_total =
                    throttles_total.saturating_add(u64::from(queue.v_min.v_min_throttles_scratch));
                queue.v_min.v_min_throttles_scratch = 0;
            }
            // #hb166 T-6(a): flush the suspended-batch scratch too.
            if queue.v_min.v_min_suspended_batches_scratch != 0 {
                suspended_batches_total = suspended_batches_total
                    .saturating_add(u64::from(queue.v_min.v_min_suspended_batches_scratch));
                queue.v_min.v_min_suspended_batches_scratch = 0;
            }
        }
    }
    if hard_cap_overrides_total != 0 {
        hard_cap_target.fetch_add(hard_cap_overrides_total, Ordering::Relaxed);
    }
    if throttles_total != 0 {
        throttles_target.fetch_add(throttles_total, Ordering::Relaxed);
    }
    if suspended_batches_total != 0 {
        suspended_batches_target.fetch_add(suspended_batches_total, Ordering::Relaxed);
    }
}
