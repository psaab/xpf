// Status projection helpers (#6234 split out of the former monolithic
// `server/helpers.rs`).
//
// `project_status` is the pure cold-path projection that copies worker,
// neighbor, session, NAT, CoS, tunnel, HA, queue, exception, and debug
// state onto the mutable `ProcessStatus`. `supervise_tunnels` is the
// separate side-effecting self-heal (WG/GRE liveness sweeps, thread
// joins/respawns, delivery-map publishes). The dispatcher supervises
// once per locked request and every other caller only projects. Both run
// on control responses and state snapshots, never per packet. The
// WG/GRE self-heal stays gated on `should_run_afxdp`, the
// high-cardinality per-key dynamic-neighbor dump stays gated on
// `XPF_DEBUG_NEIGHBOR_KEYS`, bindings are refreshed before the
// queue/per-binding projections, and worker snapshots are read before
// the aggregates derived from them.

use super::summarize_queues;
use crate::afxdp;
use crate::protocol::{
    BindingCountersSnapshot, ControlResponse, ProcessStatus, SessionDeltaLossProbeRequest,
    SessionDeltaLossProbeResponse, UserspaceCapabilities,
};
use crate::server::ServerState;
use chrono::Utc;
use std::sync::atomic::Ordering;
use std::time::Duration;

/// #17141: tunnel-thread supervision, split out of the status
/// projection. Joins finished WG/GRE threads, may respawn one per
/// family, and republishes the worker-visible delivery map only on
/// change. Gated on `should_run_afxdp` so a disarmed/stopped helper
/// never re-binds WG ports (the stop-gate — Claude SMR r1 F1, #1866).
/// The per-id 3s backoff and the ≤1-spawn-per-invocation bound keep
/// the cadence trivial. The dispatcher calls this once per request;
/// `project_status` never calls it.
pub(crate) fn supervise_tunnels(state: &mut ServerState) {
    // Bindings must be current before the gate reads them (the pre-split
    // `refresh_status` refreshed them ahead of this check).
    state.afxdp.refresh_bindings(&mut state.status.bindings);
    if should_run_afxdp(&state.status) {
        // #1866 Change 2: WG control-thread self-heal. Tombstone-only +
        // snapshot-coherent (see Coordinator::reconcile_wg_control_liveness).
        state
            .afxdp
            .reconcile_wg_control_liveness(state.snapshot.as_ref());
        // #1881: GRE local-origin self-heal — tombstone-only +
        // snapshot-coherent + worker-gated, ≤1 spawn per invocation;
        // republishes the delivery map when the set changed.
        state
            .afxdp
            .reconcile_local_tunnel_liveness(state.snapshot.as_ref());
    }
}

/// Pure status projection: no `reconcile_*_liveness` call, no thread
/// join/respawn, no delivery-map publish (#17141), and peek-only CoS
/// `sojourn_window_peak_ns` reads (#19470 — never advances worker
/// `acked_publish_seq`).
pub(crate) fn project_status(state: &mut ServerState) {
    project_status_inner(state, false);
}

/// Consuming status projection (#19470): identical to [`project_status`]
/// except it consumes and acknowledges each worker's published CoS
/// `sojourn_window_peak_ns` sequence. Called ONLY at the final
/// control-response status attach when `ControlRequest.consume_cos_sojourn_window`
/// is true.
pub(crate) fn project_status_consuming(state: &mut ServerState) {
    project_status_inner(state, true);
}

fn project_status_inner(state: &mut ServerState, consume_cos_sojourn_window: bool) {
    // #18635: stamp this helper-owned measurement before projecting fields.
    // The sequence advances only when this snapshot is actually derived;
    // later Go-side publication of an older response cannot make its stamp new.
    state.status.helper_status_measurement_sequence = state
        .status
        .helper_status_measurement_sequence
        .saturating_add(1);
    state.afxdp.refresh_bindings(&mut state.status.bindings);
    // HARDENING (#15742 follow-up): project the sticky mismatch counter
    // (owned by ServerState so this rebuild cannot zero it).
    state.status.snapshot_policy_mismatch_total = state.snapshot_policy_mismatch_total;
    let writer_status = state.state_writer.status();
    state.status.io_uring_active = writer_status.active;
    state.status.io_uring_mode = writer_status.mode;
    state.status.io_uring_last_error = writer_status.last_error;
    state.status.interface_addresses = state
        .snapshot
        .as_ref()
        .map(|s| s.interfaces.iter().map(|iface| iface.addresses.len()).sum())
        .unwrap_or(0);
    let (neighbor_entries, neighbor_generation) = state.afxdp.dynamic_neighbor_status();
    state.status.neighbor_entries = neighbor_entries;
    state.status.neighbor_generation = neighbor_generation;
    // #6034: ACK the highest applied authoritative manager-neighbor replace
    // generation so the Go manager can confirm a clear/replace landed.
    state.status.manager_neighbor_generation =
        state.afxdp.last_applied_manager_neighbor_generation();
    // #710: cluster-wide aggregate of cross-worker CoS no-owner-binding
    // drops. The per-binding increment site is mechanical; this is the
    // only operator-facing surface for the counter.
    state.status.cos_no_owner_binding_drops_total = state.afxdp.cos_no_owner_binding_drops_total();
    // #1636 option C: proactive-neighbor-warm telemetry surfaced to the
    // daemon's Prometheus collector.
    let (warm_drops, warm_disconnected) = state.afxdp.neighbor_warm_counters();
    state.status.neighbor_warm_drops_total = warm_drops;
    state.status.neighbor_warm_disconnected_total = warm_disconnected;
    // #1782 cold-start capture instrumentation: per-binding-summed
    // neg-neigh fast-fail (H1) and pending_neigh duplicate-drop (H5)
    // counters, plus a debug dump of the dynamic_neighbors key set so the
    // capture harness can confirm the t0' next-hop miss (H2).
    state.status.neg_neigh_fast_fail_total = state.afxdp.neg_neigh_fast_fail_total();
    state.status.pending_neigh_duplicate_drops_total =
        state.afxdp.pending_neigh_duplicate_drops_total();
    // #10021: release-visible policy-revocation signal. This counts
    // established SESSIONS torn down by live zone policy, not dropped
    // packets, so it is exported separately from packet-drop totals.
    state.status.policy_revoked_sessions_total = state.afxdp.policy_revoked_sessions_total();
    // #16215: stale source-NAT revocations, the StaleSourceNat sibling of
    // the policy signal above.
    state.status.snat_revoked_sessions_total = state.afxdp.snat_revoked_sessions_total();
    // #11503: preserve the direction-specific process-global policy denial
    // causes alongside the policy-rule counter snapshot below.
    state.status.unzoned_ingress_denied_total =
        crate::policy::UNZONED_INGRESS_DENIED.load(Ordering::Relaxed);
    state.status.unzoned_egress_denied_total =
        crate::policy::UNZONED_EGRESS_DENIED.load(Ordering::Relaxed);
    // #1902: decap-refusal gate at pending_neigh admission (the
    // outer-frame/inner-meta pairing must never reach the in-place
    // retry TX path).
    state.status.pending_neigh_decap_drops_total = state.afxdp.pending_neigh_decap_drops_total();
    // #7106: process-global, not per-binding — a registry that retains buffers
    // is being dropped, so the count has to outlive it.
    // #8447: process-global, like the io_uring counters below — the match path
    // has no per-pool object to hang them on.
    {
        let m = crate::nat::process_source_nat_match_counters().snapshot();
        state.status.source_nat_match_consulted_total = m.consulted;
        state.status.source_nat_match_matched_total = m.matched;
        state.status.source_nat_match_unavailable_total = m.unavailable;
        state.status.source_nat_match_no_match_total = m.no_match;
    }
    state.status.io_uring_retained_buffers_total =
        crate::io_uring_write::process_retained().buffers();
    state.status.io_uring_retained_bytes_total = crate::io_uring_write::process_retained().bytes();
    // #7944: capacity refusals, same process-global sink.
    state.status.io_uring_write_refused_total =
        crate::io_uring_write::process_retained().refused_writes();
    state.status.io_uring_write_refused_bytes_total =
        crate::io_uring_write::process_retained().refused_bytes();
    // #2375: distinct-hop capacity-drop gate at pending_neigh admission
    // (a NEW unresolved hop refused because the map is at
    // MAX_PENDING_NEIGH) — the scan/upstream-outage failure mode, kept
    // separate from the duplicate-drop counter.
    state.status.pending_neigh_capacity_drops_total =
        state.afxdp.pending_neigh_capacity_drops_total();
    // #5673: data-path neighbor learns refused by the aggregate
    // dynamic-neighbor map cap. A rising value means a spoofed-source
    // pre-policy flood (source learning runs on RX before screen/policy) is
    // being bounded rather than inflating the shared map.
    state.status.dynamic_neighbor_learn_cap_drops_total =
        state.afxdp.dynamic_neighbor_learn_cap_drops_total();
    // #10097: process-global NDP NA learn-refusal counters. These are read
    // from the same coordinator status surface as the existing neighbor
    // counters, then carried in ProcessStatus for Prometheus.
    state.status.ndp_na_frag_refused_total = state.afxdp.ndp_na_frag_refused_total();
    state.status.ndp_na_bad_source_refused_total = state.afxdp.ndp_na_bad_source_refused_total();
    state.status.route_change_unrejudged_sessions_total =
        state.afxdp.route_change_unrejudged_sessions_total();
    // #1789: total failed USERSPACE_SESSIONS BPF-map publishes
    // (per-binding worker-poll sites + shared no-binding sites). The
    // cause-side signal for rising XDP-shim NO_SESSION fallbacks.
    state.status.session_publish_errors_total = state.afxdp.session_publish_errors_total();
    // #4800: new-flow-install contention surface — the publish and
    // replication legs. The NAT-allocator leg rides source_nat_pools.
    state.status.shared_session_publishes_total = state.afxdp.shared_session_publishes_total();
    state.status.owner_rg_filings_declined_total = state.afxdp.owner_rg_filings_declined_total();
    // #15104: live ambiguity-index saturation gauges.
    state.status.shared_nat_ambiguity_keys = state.afxdp.shared_nat_ambiguity_keys();
    state.status.shared_nat_ambiguity_saturated = state.afxdp.shared_nat_ambiguity_saturated();
    state.status.shared_wire_ambiguity_keys = state.afxdp.shared_wire_ambiguity_keys();
    state.status.shared_wire_ambiguity_saturated = state.afxdp.shared_wire_ambiguity_saturated();
    state.status.shared_wire_fallback_scans_total = state.afxdp.shared_wire_fallback_scans_total();
    state.status.shared_session_publish_lock_acquisitions_total =
        state.afxdp.shared_session_publish_lock_acquisitions_total();
    state.status.shared_session_publish_lock_contended_total =
        state.afxdp.shared_session_publish_lock_contended_total();
    state.status.session_replication_upserts_total =
        state.afxdp.session_replication_upserts_total();
    state.status.session_replication_enqueued_total =
        state.afxdp.session_replication_enqueued_total();
    state.status.session_replication_lock_contended_total =
        state.afxdp.session_replication_lock_contended_total();
    state.status.session_replication_queue_depth_sum =
        state.afxdp.session_replication_queue_depth_sum();
    state.status.session_replication_queue_depth_max =
        state.afxdp.session_replication_queue_depth_max();
    // #18529: the outbox/queue delivery failures and the relay-only
    // sibling-queue lock pair, kept separate from session replication.
    state.status.handshake_relay_outbox_drops_total =
        state.afxdp.handshake_relay_outbox_drops_total();
    state.status.handshake_relay_refused_total = state.afxdp.handshake_relay_refused_total();
    state.status.handshake_relay_lock_attempts_total =
        state.afxdp.handshake_relay_lock_attempts_total();
    state.status.handshake_relay_lock_contended_total =
        state.afxdp.handshake_relay_lock_contended_total();
    // #5674: peer-synced session imports rejected by the coordinator's
    // aggregate admission bound — the availability/DoS ceiling that keeps a
    // peer under session-table pressure (or a compromised peer) from driving
    // this node past its own aggregate session ceiling and multiplying that
    // state across every worker.
    state.status.synced_import_cap_drops_total = state.afxdp.synced_import_cap_drops_total();
    // #1760 W3': shared-map NAT reverse-key displacement events — the
    // authoritative collision watch (covers MissingNeighborSeed installs
    // the per-worker counter cannot see).
    state.status.nat_reverse_key_shared_displacements_total =
        state.afxdp.nat_reverse_key_shared_displacements_total();
    // #6751 PR 2/3: the interface-mode SNAT identity registry's three
    // outcomes — the PAT'd collisions this fix creates, and the two distinct
    // fail-closed exhaustion modes it can hit.
    state.status.interface_snat_pat_collisions_total =
        state.afxdp.interface_snat_pat_collisions_total();
    // #7056: the two refused-alias legs, kept apart so an operator can tell a
    // cross-domain probe from a TCP/UDP ident collision.
    state.status.nat64_frag_cross_domain_misses_total =
        state.afxdp.nat64_frag_cross_domain_misses_total();
    // #13284 (D3-09): NAT64 configuration/capacity outcomes. The two totals
    // are process-global counters; prefix count is the installed live census.
    state.status.nat64_over_budget_total = state.afxdp.nat64_over_budget_total();
    state.status.nat64_over_budget_prefixes = state.afxdp.nat64_over_budget_prefixes();
    state.status.nat64_deterministic_v6_downgrades_total =
        state.afxdp.nat64_deterministic_v6_downgrades_total();
    // #10729 X2-F6: v6 chains declined to flowless for sighting AH.
    state.status.ipv6_ah_flowless_total = state.afxdp.ipv6_ah_flowless_total();
    state.status.nat64_frag_protocol_alias_misses_total =
        state.afxdp.nat64_frag_protocol_alias_misses_total();
    // #9901 (F-010): absolute-lifetime reclamations — the sustained same-key
    // stream signal, distinct from routine idle-TTL churn.
    state.status.frag_max_lifetime_evictions_total =
        state.afxdp.frag_max_lifetime_evictions_total();
    state.status.frag_quota_refusals_total = state.afxdp.frag_quota_refusals_total();
    // #9901 (F-074): unknown-MTU fail-open forwards — the configuration /
    // tunnel-kind signal, distinct from in-MTU fast-path forwards.
    state.status.egress_mtu_unknown_forward_total = state.afxdp.egress_mtu_unknown_forward_total();
    // #11437: PTB packets dropped because their ICMP error could not be built.
    state.status.ptb_unbuildable_total = state.afxdp.ptb_unbuildable_total();
    // #9901 (F-077): subminimal-quote refusals — the forged-short-quote
    // signal, distinct from matched-error delivery.
    state.status.embedded_quote_subminimal_refused_total =
        state.afxdp.embedded_quote_subminimal_refused_total();
    // #9901 (F-077): per-session GCRA suppressions — the error-flood
    // signal, distinct from budget-admitted matches.
    state.status.embedded_error_per_session_suppressed_total =
        state.afxdp.embedded_error_per_session_suppressed_total();
    state.status.nat_reverse_ambiguous_total = state.afxdp.nat_reverse_ambiguous_total();
    // #18562: punt-seed directory residency and refusals.
    state.status.punt_seed_directory_rows = state.afxdp.punt_seed_directory_rows();
    state.status.punt_seed_directory_full_total = state.afxdp.punt_seed_directory_full_total();
    state.status.punt_seed_directory_contended_total =
        state.afxdp.punt_seed_directory_contended_total();
    state.status.interface_snat_identity_exhaustion_total =
        state.afxdp.interface_snat_identity_exhaustion_total();
    state
        .status
        .interface_snat_sync_identity_conflict_drops_total = state
        .afxdp
        .interface_snat_sync_identity_conflict_drops_total();
    state.status.interface_snat_registry_cap_exhaustion_total =
        state.afxdp.interface_snat_registry_cap_exhaustion_total();
    // #1807: worker-command-queue poison recoveries (committed-prefix +
    // clear_poison policy in afxdp/worker_queue.rs). Nonzero = a worker
    // panic poisoned a command queue and it was recovered.
    state.status.worker_command_queue_poison_recoveries =
        state.afxdp.worker_command_queue_poison_recoveries_total();
    // #6929: worker commands dropped at the per-worker queue cap. Nonzero =
    // a producer found a full queue, which points at a worker that stopped
    // draining rather than at a fast producer.
    state.status.worker_command_queue_drops = state.afxdp.worker_command_queue_drops_total();
    // #8586: the DELETE-specific split of the aggregate above.
    state.status.session_delete_replica_dropped =
        state.afxdp.session_delete_replica_dropped_total();
    state.status.session_delete_replica_drop_repaired =
        state.afxdp.session_delete_replica_drop_repaired_total();
    // #13289: process-global #10597 WireGuard uncovered forwarding counters.
    state.status.wg_uncovered_enqueued_total = state.afxdp.wg_uncovered_enqueued_total();
    state.status.wg_uncovered_stale_total = state.afxdp.wg_uncovered_stale_total();
    state.status.wg_uncovered_malformed_total = state.afxdp.wg_uncovered_malformed_total();
    state.status.wg_uncovered_nonlocal_total = state.afxdp.wg_uncovered_nonlocal_total();
    state.status.wg_uncovered_queue_full_total = state.afxdp.wg_uncovered_queue_full_total();
    state.status.wg_uncovered_queue_shed_total = state.afxdp.wg_uncovered_queue_shed_total();
    state.status.wg_uncovered_queue_orphan_total = state.afxdp.wg_uncovered_queue_orphan_total();
    state.status.wg_uncovered_queue_poison_recoveries =
        state.afxdp.wg_uncovered_queue_poison_recoveries();
    state.status.tuple_gate_poison_recoveries = state.afxdp.tuple_gate_poison_recoveries();
    state.status.materialize_divergence_drops = state.afxdp.materialize_divergence_drops();
    // #9506 counter slice: IPsec-inner deny-cause + queue counters. ONE
    // snapshot call for all twelve fields — the projection below is a pure
    // member copy, so a field can only disagree with its counter if the
    // copy line names the wrong member (pinned by
    // `refresh_status_projects_ipsec_inner_counters` with distinct seeds).
    let ipsec_inner = crate::afxdp::ipsec_inner::ipsec_inner_counters_snapshot();
    state.status.zone_gate_unzoned_total = ipsec_inner.zone_gate_unzoned_total;
    state.status.zone_gate_ambiguous_total = ipsec_inner.zone_gate_ambiguous_total;
    state.status.zone_gate_stale_total = ipsec_inner.zone_gate_stale_total;
    state.status.zone_gate_no_generation_total = ipsec_inner.zone_gate_no_generation_total;
    state.status.ipsec_inner_parse_drops_total = ipsec_inner.ipsec_inner_parse_drops_total;
    state.status.ipsec_inner_ecn_illegal_drops = ipsec_inner.ipsec_inner_ecn_illegal_drops;
    state.status.ipsec_inner_noroute_total = ipsec_inner.ipsec_inner_noroute_total;
    state.status.ipsec_inner_worker_queue_full_total =
        ipsec_inner.ipsec_inner_worker_queue_full_total;
    state.status.ipsec_inner_worker_queue_busy_total =
        ipsec_inner.ipsec_inner_worker_queue_busy_total;
    state.status.ipsec_inner_verdict_queue_full_total =
        ipsec_inner.ipsec_inner_verdict_queue_full_total;
    // Retired (#17295): production verdict `post` blocks on contention; field
    // kept on wire for skew compatibility and always reports 0.
    state.status.ipsec_inner_verdict_queue_contended_total = 0;
    state.status.ipsec_inner_slab_exhausted_total = ipsec_inner.ipsec_inner_slab_exhausted_total;
    state.status.ipsec_inner_worker_retired_total = ipsec_inner.ipsec_inner_worker_retired_total;
    state.status.ipsec_inner_worker_orphan_reaped_total =
        ipsec_inner.ipsec_inner_worker_orphan_reaped_total;
    // Retired (#17298): provisional journal deleted; field kept on wire for
    // skew compatibility and always reports 0.
    state.status.ipsec_inner_orphan_provisional_total = 0;
    state.status.ipsec_inner_permit_forward_armed_total =
        ipsec_inner.ipsec_inner_permit_forward_armed_total;
    // #9720: the per-command split of the drops aggregate for the three
    // RG-transition commands (pushes), plus the stale-skip dispositions
    // (RG applications). Each refusal was recorded as transition debt and
    // dispatched positionally or filtered as stale.
    state.status.ha_transition_demote_dropped = state.afxdp.ha_transition_demote_dropped_total();
    state.status.ha_transition_refresh_dropped = state.afxdp.ha_transition_refresh_dropped_total();
    state.status.ha_transition_vacate_dropped = state.afxdp.ha_transition_vacate_dropped_total();
    state.status.ha_transition_demote_stale_skipped =
        state.afxdp.ha_transition_demote_stale_skipped_total();
    state.status.ha_transition_refresh_stale_skipped =
        state.afxdp.ha_transition_refresh_stale_skipped_total();
    // #9048: the split-brain indicator. Surfaced here rather than parked in
    // UNSURFACED for the reason that allowlist documents — a counter nothing
    // assigns reaches no operator through status, gRPC or Prometheus.
    state.status.peer_delete_refused_local_owned =
        state.afxdp.peer_delete_refused_local_owned_total();
    // #19315/#20308: worker-side synced/re-earned NAT port reservation refusals.
    state.status.worker_synced_nat_reserve_refused =
        state.afxdp.worker_synced_nat_reserve_refused_total();
    state.status.shared_session_poison_recoveries =
        state.afxdp.shared_session_poison_recoveries_total();
    // #19173: replaced-row flow-cache refusals (process-global, cold).
    state.status.flow_cache_replaced_evictions =
        state.afxdp.flow_cache_replaced_evictions_total();
    // #19149: synced-promotion deferrals on install-permit refusal (process-global, cold).
    state.status.synced_promotion_deferred_permit =
        state.afxdp.synced_promotion_deferred_permit_total();
    // #9900 F-091/F-092: TX completion skew (over-delivery), invalid
    // completions dropped, duplicate completions dropped, and invalid fill
    // offsets dropped. All four are kernel-fault signals: zero in a healthy
    // dataplane.
    state.status.tx_completion_skew = state.afxdp.tx_completion_skew_total();
    state.status.tx_completion_invalid = state.afxdp.tx_completion_invalid_total();
    state.status.tx_completion_duplicate = state.afxdp.tx_completion_duplicate_total();
    state.status.fill_invalid = state.afxdp.fill_invalid_total();
    // #9900 F-093: fan-out legs shed to dead workers.
    state.status.worker_command_queue_shed = state.afxdp.worker_command_queue_shed_total();
    // #9900 F-094 (m2): request-path fault counters, read directly (server
    // statics, not Coordinator state — same direct-read precedent as the
    // io_uring/neighbor/source_nat counters above). Any nonzero value is a
    // bug report: the daemon quarantined and restarted for it.
    state.status.server_state_poison_recoveries =
        crate::server::helpers::guards::SERVER_STATE_POISON_RECOVERIES.load(Ordering::Relaxed);
    state.status.server_handler_panics =
        crate::server::helpers::guards::SERVER_HANDLER_PANICS.load(Ordering::Relaxed);
    state.status.reinject_handler_panics =
        crate::server::helpers::guards::REINJECT_HANDLER_PANICS.load(Ordering::Relaxed);
    // #7398: the three counters below were computed, unit-tested and never
    // assigned into ProcessStatus, so they reached no operator through status,
    // gRPC or Prometheus. They are the queue the UNSURFACED allowlist below
    // existed to hold; wiring them is what empties it.
    state.status.session_install_stale_ignored = state.afxdp.session_install_stale_ignored_total();
    state.status.session_delete_stale_ignored = state.afxdp.session_delete_stale_ignored_total();
    state.status.session_delete_refused_identity =
        state.afxdp.session_delete_refused_identity_total();
    state.status.policy_batch_count = state.afxdp.policy_batch_count_total();
    state.status.policy_batch_hold_ns = state.afxdp.policy_batch_hold_ns_total();
    state.status.policy_batch_hold_max_ns = state.afxdp.policy_batch_hold_max_ns();
    state.status.session_delete_dropped_released =
        state.afxdp.session_delete_dropped_released_total();
    state.status.tunnel_purge_reservations_released =
        state.afxdp.tunnel_purge_reservations_released_total();
    state.status.tunnel_purge_delete_refused = state.afxdp.tunnel_purge_delete_refused_total();
    state.status.synced_import_reserve_refused = state.afxdp.synced_import_reserve_refused_total();
    state.status.synced_import_mirror_refused = state.afxdp.synced_import_mirror_refused_total();
    state.status.mirror_restore_republished = state.afxdp.mirror_restore_republished_total();
    state.status.mirror_restore_deleted = state.afxdp.mirror_restore_deleted_total();
    state.status.mirror_restore_failed = state.afxdp.mirror_restore_failed_total();
    // #7160 (#2387): imports refused for an unresolvable routing domain. Wired
    // here rather than parked in UNSURFACED because that allowlist is
    // deliberately EMPTY (#7398 emptied it), and because this counter is the
    // only signal that a VRF cluster is silently not taking over a subset of
    // its peer's sessions.
    state.status.synced_import_unknown_routing_domain =
        state.afxdp.synced_import_unknown_routing_domain_total();
    // #10720 F4: synced imports refused because their tuple cannot form a
    // complete packet-path key.
    state.status.synced_import_incomplete_key = state.afxdp.synced_import_incomplete_key_total();
    // #7209: peer-synced imports whose zone pair did not resolve, so the
    // source-NAT reservation skipped #6211's narrowing. Expected nonzero while
    // a config apply is in flight (sync_session reads the PUBLISHED forwarding
    // view by design) and on a standby's first sync; sustained growth on a
    // settled config means the nodes' zone config has drifted.
    state.status.synced_import_zone_unresolved = state.afxdp.synced_import_zone_unresolved_total();

    // #7209: imports admitted by the local-replace guard that found no kernel
    // session map. Expected nonzero on a standby taking bulk sync before its
    // first apply and across a stop/re-bringup; those are replayed by the next
    // reconcile's capture. It is the instrument for the window that opens if
    // sync_session is taken off the snapshot-wide mutex without a
    // deferred-and-replay path.
    state.status.synced_import_unpublished = state.afxdp.synced_import_unpublished_total();

    // #7209: reverse companions the reconcile replay had to REBUILD because the
    // stored one disagreed with what the live forwarding table resolves. Wired
    // rather than parked in UNSURFACED for the reason given above — that
    // allowlist is deliberately empty (#7398).
    //
    // Nonzero means an import was taken while the table could not answer, and
    // was repaired. Expected on a standby taking bulk sync before its first
    // apply. It is the instrument for the window scope item 2 opens: once a
    // reconcile releases the ServerState lock, imports land against a
    // torn-down table by design, and this is what shows the replay is
    // repairing them rather than the design being asserted from the lock graph.
    state.status.synced_reverse_rederived = state.afxdp.synced_reverse_rederived_total();

    // #2315: GRE-decap RFC 6040 §4.2 illegal-combination drops (outer CE
    // over a Not-ECT inner). Nonzero = a misbehaving tunnel ingress
    // ECT-marked the outer for un-ECN inner traffic on a congested path.
    state.status.gre_decap_ecn_illegal_drops_total =
        state.afxdp.gre_decap_ecn_illegal_drops_total();
    // #2317: WG-decap RFC 6040 §4.2 illegal-combination drops (outer CE,
    // captured via recvmsg IP_RECVTOS/IPV6_RECVTCLASS, over a Not-ECT
    // inner). Nonzero = a misbehaving WG ingress CE-marked the outer for
    // un-ECN inner traffic on a congested path.
    state.status.wg_decap_ecn_illegal_drops_total = state.afxdp.wg_decap_ecn_illegal_drops_total();
    // #2331: native-GRE encap DF-set oversized-outer drops. Nonzero =
    // inner flows whose encapped size exceeds the tunnel path MTU; the
    // builder refused to emit the un-fragmentable DF outer (blackhole)
    // rather than silently dropping it downstream.
    state.status.gre_encap_df_oversize_drops_total =
        state.afxdp.gre_encap_df_oversize_drops_total();
    // #2782: native-GRE decap checksum-invalid drops (C bit set but the
    // GRE checksum failed to verify, or the header was truncated past the
    // Checksum+Reserved1 field). Nonzero = a checksummed GRE peer
    // delivering corrupt frames / a truncated GRE header. A verified
    // checksummed frame forwards (RFC 2784 §2.1 / RFC 2890); only the
    // corrupt residue is counted here.
    state.status.gre_decap_checksum_invalid_drops_total =
        state.afxdp.gre_decap_checksum_invalid_drops_total();
    // #6842: native-GRE decap refusals for a non-zero GRE version (RFC
    // 2637 / PPTP is version 1) where the outer tuple named a configured
    // GRE endpoint. Nonzero = a peer offering PPTP/enhanced GRE to a
    // tunnel xpf cannot terminate (no PPTP ALG). Transit PPTP is not
    // counted.
    state.status.gre_decap_unsupported_version_refusals_total =
        state.afxdp.gre_decap_unsupported_version_refusals_total();
    // #10865: GRE PT/nibble mismatch refusals at a configured endpoint. A
    // refusal is not a drop and ordinary transit GRE is not counted.
    state.status.gre_decap_pt_nibble_mismatch_refusals_total =
        state.afxdp.gre_decap_pt_nibble_mismatch_refusals_total();
    state.status.gre_outer_frag_drops_total = state.afxdp.gre_outer_frag_drops_total();
    // #15095: reassembled-but-decap-refused GRE datagrams. The fragments
    // were consumed by the pool, so this is a counted drop; transit
    // fragments never enter the pool and are not counted.
    state.status.gre_reassembled_decap_refusals_total =
        state.afxdp.gre_reassembled_decap_refusals_total();
    // #15249: GRE decap refusals where the outer ingress is not a live
    // member of the selected transport route row.
    state.status.gre_decap_transport_egress_refusals_total =
        state.afxdp.gre_decap_transport_egress_refusals_total();
    // #2472: locally-generated error-reply per-reason token-bucket drops.
    // Nonzero = an error-amplification / reflection flood (or a routing loop)
    // being clamped before it emits unbounded generated ICMP/RST errors.
    state.status.time_exceeded_rate_limited_total = state.afxdp.time_exceeded_rate_limited_total();
    state.status.packet_too_big_rate_limited_total =
        state.afxdp.packet_too_big_rate_limited_total();
    state.status.loopback_mtu_exceeded_drops_total =
        state.afxdp.loopback_mtu_exceeded_drops_total();
    state.status.reject_rate_limited_total = state.afxdp.reject_rate_limited_total();
    // The per-key dynamic_neighbors dump is a high-cardinality
    // (ifindex,ip)-labelled debug surface used only by the #1782 cold-start
    // capture. Gate it behind XPF_DEBUG_NEIGHBOR_KEYS so it is OFF by default:
    // unset -> empty field -> no Prometheus series AND no additional
    // dynamic_neighbor_keys() all-shard traversal here. (The scalar
    // neighbor_entries count above still takes the pre-existing len() shard
    // path regardless — this gate only removes the new per-key dump's
    // traversal + cardinality.) The operator launches the daemon with the env
    // set for the overnight capture only (review consensus: Codex + AGY +
    // Claude SMR all asked for this to be gated, not permanent on /metrics).
    state.status.dynamic_neighbor_keys = if std::env::var_os("XPF_DEBUG_NEIGHBOR_KEYS").is_some() {
        state
            .afxdp
            .dynamic_neighbor_keys()
            .into_iter()
            .map(|(ifindex, ip)| format!("{ifindex} {ip}"))
            .collect()
    } else {
        Vec::new()
    };
    // #1769: on-demand neighbor-resolver telemetry. Previously the only
    // neighbor metrics were the two warm counters; this surfaces the
    // stuck-state surface (pending depth, GET attempts/resolutions/
    // failures, probe-on-stale, epoch rejects, enqueue drops).
    let r = state.afxdp.neighbor_resolver_counters();
    state.status.neighbor_resolver_queue_depth = r.queue_depth;
    state.status.neighbor_resolver_enqueue_drops_total = r.enqueue_drops;
    state.status.neighbor_resolver_disconnected_total = r.disconnected;
    state.status.neighbor_resolver_get_attempts_total = r.get_attempts;
    state.status.neighbor_resolver_get_resolved_total = r.get_resolved;
    state.status.neighbor_resolver_probe_on_stale_total = r.probe_on_stale;
    state.status.neighbor_resolver_get_failures_total = r.get_failures;
    state.status.neighbor_resolver_epoch_rejects_total = r.epoch_rejects;
    // #1771 §2.6: backoff-retry GETs + the monitor thread's ENOBUFS /
    // upsert-only re-dump telemetry (§2.5 mechanism, previously blind).
    state.status.neighbor_resolver_get_backoff_attempts_total = r.get_backoff_attempts;
    state.status.neighbor_netlink_enobufs_total = r.netlink_enobufs;
    state.status.neighbor_netlink_redumps_total = r.netlink_redumps;
    state.status.neighbor_netlink_redump_upserts_total = r.netlink_redump_upserts;
    state.status.neighbor_probe_budget_drops_total = r.probe_budget_drops;
    // #10516: XFRM-SA snapshot gate counters. Read the shared monitor
    // atomics once per status refresh; Stage 11 never traverses this path.
    let sa = state.afxdp.ipsec_sa_counters();
    state.status.ipsec_sa_miss_dropped_packets_total = sa.sa_miss_dropped_packets;
    state.status.ipsec_sa_miss_no_sa_total = sa.sa_miss_no_sa;
    state.status.ipsec_sa_miss_truncated_total = sa.sa_miss_truncated;
    state.status.ipsec_sa_miss_malformed_ike_total = sa.sa_miss_malformed_ike;
    state.status.ipsec_sa_miss_keepalive_total = sa.sa_miss_keepalive;
    state.status.ipsec_sa_snapshot_stale_deny_total = sa.sa_snapshot_stale_deny;
    state.status.ipsec_sa_inserts_total = sa.sa_inserts;
    state.status.ipsec_sa_removes_total = sa.sa_removes;
    state.status.ipsec_sa_expiry_removes_total = sa.sa_expiry_removes;
    state.status.ipsec_sa_evictions_total = sa.sa_evictions;
    state.status.ipsec_sa_multi_source_collisions_total = sa.sa_multi_source_collisions;
    state.status.ipsec_sa_netlink_enobufs_total = sa.netlink_enobufs;
    state.status.ipsec_sa_netlink_redumps_total = sa.netlink_redumps;
    state.status.ipsec_sa_netlink_redump_upserts_total = sa.netlink_redump_upserts;
    // #13290: IKE seed-table cap pressure and current occupancy.
    state.status.ike_exchange_evictions_total = state.afxdp.ike_exchange_evictions_total();
    state.status.ike_exchange_entries = state.afxdp.ike_exchange_entries();
    // #1771 §2.6: per-binding-summed gauges — distinct unresolved
    // next-hop keys in pending_neigh + keys in the negative caches.
    state.status.neighbor_pending_keys = state.afxdp.neighbor_pending_keys_total();
    state.status.neg_neigh_keys = state.afxdp.neg_neigh_keys_total();
    // #1772: neighbor/ARP resolution LATENCY telemetry (pending-dwell +
    // resolver GETNEIGH-RTT histograms + timeout-drop / max-depth).
    let lat = state.afxdp.neighbor_latency_telemetry();
    state.status.neighbor_pending_dwell_buckets = lat.pending_dwell.buckets.to_vec();
    state.status.neighbor_pending_dwell_sum_ns = lat.pending_dwell.sum_ns;
    state.status.neighbor_pending_dwell_count = lat.pending_dwell.count;
    state.status.neighbor_resolver_get_rtt_buckets = lat.resolver_get_rtt.buckets.to_vec();
    state.status.neighbor_resolver_get_rtt_sum_ns = lat.resolver_get_rtt.sum_ns;
    state.status.neighbor_resolver_get_rtt_count = lat.resolver_get_rtt.count;
    // #1865: per-WG-tunnel telemetry rows (empty — and omitted from
    // the wire — when no WG tunnel is configured).
    state.status.wg_tunnels = state.afxdp.wg_tunnel_statuses();
    state.status.neighbor_pending_timeout_drops_total = lat.pending_timeout_drops;
    state.status.neighbor_pending_max_depth = lat.pending_max_depth;
    state.status.route_entries = state.snapshot.as_ref().map(|s| s.routes.len()).unwrap_or(0);
    state.status.fabrics = state
        .snapshot
        .as_ref()
        .map(|s| s.fabrics.clone())
        .unwrap_or_default();
    state.status.worker_heartbeats = state.afxdp.worker_heartbeats();
    state.status.worker_rx_poll_epochs = state.afxdp.worker_rx_poll_epochs();
    // #6979: reclaim any NAT holder bits stranded by a worker that panicked and
    // exited. Driven from this 1 Hz status path because it is the only place
    // that already observes `dead`, and it is one-shot per worker
    // (`holders_retired`), so a healthy node pays one relaxed atomic load per
    // worker per second and nothing else. Called BEFORE the snapshot below so a
    // reclaim and the status it is reported alongside cannot disagree by a tick.
    state.afxdp.retire_dead_worker_holders();
    // #869: per-worker busy/idle runtime telemetry.
    state.status.worker_runtime = state.afxdp.worker_runtime_snapshots();
    // #18687 / #18792: worker tables materialize lazily, so report the max of
    // the largest worker table and the authoritative shared synced-session map
    // (preserving per-worker `worker_runtime[i].session_table_entries` verbatim).
    state.status.session_table_entries = state
        .status
        .worker_runtime
        .iter()
        .map(|w| w.session_table_entries as usize)
        .max()
        .unwrap_or_default()
        .max(state.afxdp.shared_sessions_len());
    // #1760: aggregate the per-worker NAT reverse-key displacement
    // counters into the top-level status for operator visibility.
    state.status.nat_reverse_key_collisions = state
        .status
        .worker_runtime
        .iter()
        .map(|w| w.nat_reverse_key_collisions)
        .sum();
    // #13198: preserve the cross-source subset separately; collapsing it
    // into the total makes the metric unable to identify the leak shape.
    state.status.nat_reverse_key_collisions_distinct_src = state
        .status
        .worker_runtime
        .iter()
        .map(|w| w.nat_reverse_key_collisions_distinct_src)
        .sum();
    // #1861: aggregate the per-worker install-refusal trio.
    state.status.session_create_drops = state
        .status
        .worker_runtime
        .iter()
        .map(|w| w.session_create_drops)
        .sum();
    state.status.session_install_admission_refused = state
        .status
        .worker_runtime
        .iter()
        .map(|w| w.session_install_admission_refused)
        .sum();
    state.status.session_install_partial = state
        .status
        .worker_runtime
        .iter()
        .map(|w| w.session_install_partial)
        .sum();
    state.status.pptp_unassociated_packets = state
        .status
        .worker_runtime
        .iter()
        .map(|w| w.pptp_unassociated_packets)
        .sum();
    state.status.pptp_expired_idle = state
        .status
        .worker_runtime
        .iter()
        .map(|w| w.pptp_expired_idle)
        .sum();
    state.status.pptp_handle_collisions = state
        .status
        .worker_runtime
        .iter()
        .map(|w| w.pptp_handle_collisions)
        .sum();
    state.status.pptp_allocator_collisions = state
        .status
        .worker_runtime
        .iter()
        .map(|w| w.pptp_allocator_collisions)
        .sum();
    // #18687: `max_sessions` is the replicated node ceiling, not a sum of
    // identical per-worker table capacities.
    state.status.max_sessions = state
        .status
        .worker_runtime
        .iter()
        .map(|w| w.max_sessions as usize)
        .max()
        .unwrap_or_default();
    if state.status.max_sessions == 0 && state.afxdp.worker_count() != 0 {
        state.status.max_sessions = crate::session::REPLICATED_NODE_SESSION_CEILING;
    }
    state.status.debug_worker_threads = state.afxdp.worker_count();
    state.status.debug_identity_slots = state.afxdp.identity_count();
    state.status.debug_live_slots = state.afxdp.live_count();
    let (planned_workers, planned_bindings) = state.afxdp.planned_counts();
    state.status.debug_planned_workers = planned_workers;
    state.status.debug_planned_bindings = planned_bindings;
    let (reconcile_calls, reconcile_stage) = state.afxdp.reconcile_debug();
    state.status.debug_reconcile_calls = reconcile_calls;
    state.status.debug_reconcile_stage = reconcile_stage;
    state.status.ha_groups = state.afxdp.ha_groups();
    // #9629: self-report session fast-path support (top-level field, never
    // snapshot-overwritten unlike `capabilities`). Old helpers omit it (false).
    state.status.ha_session_refresh_supported = true;
    // Report enabled when all bindings are registered+armed (XSKMAP slots
    // populated), NOT when every binding is `ready` (first RX packet
    // received). Requiring `ready` deadlocked bring-up: nothing is admitted
    // to the queue until ctrl is enabled, and ctrl was not enabled until a
    // packet had arrived, so the queue never became ready.
    //
    // A queue whose XSK RQ has not bootstrapped yet is covered by the fill
    // ring being primed BEFORE bind, so the driver's initial NAPI posts WQEs
    // immediately (see `maybe_touch_heartbeat`, which is why no
    // `xsk_rx_confirmed` gating is applied to the heartbeat any more).
    //
    // What such a queue does NOT get is pass-through: the shim drops transit
    // for a binding that is missing, not READY, or whose heartbeat slot is
    // absent or stale, and a slot that was zero-initialised and never stamped
    // reads as stale. Only proven local/control traffic passes while a queue
    // is not carrying (#7233).
    state.status.enabled = state.status.forwarding_armed
        && state.status.capabilities.forwarding_supported
        && !state.status.bindings.is_empty()
        && state
            .status
            .bindings
            .iter()
            .all(|b| b.registered && b.armed);
    state.status.queues = summarize_queues(&state.status.bindings);
    // #802: focused per-binding ring-pressure snapshot. Projected from
    // the freshly-refreshed BindingStatus entries so this field tracks
    // the same data source the richer `bindings[]` view exposes.
    state.status.per_binding = state
        .status
        .bindings
        .iter()
        .map(BindingCountersSnapshot::from)
        .collect();
    state.status.flow_cache_capacity = state
        .status
        .per_binding
        .iter()
        .map(|b| b.flow_cache_capacity as usize)
        .sum();
    // The dynamic neighbor cache is intentionally growable today. Keep
    // the field explicit and zero so Go renders it as a counter rather
    // than inventing a utilization denominator.
    state.status.neighbor_cache_capacity = 0;
    state.status.recent_session_deltas = state.afxdp.recent_session_deltas();
    state.status.recent_exceptions = state.afxdp.recent_exceptions();
    let (cos_interfaces, cos_active_flow_counts, cos_active_flow_counts_truncated) =
        if consume_cos_sojourn_window {
            state.afxdp.cos_statuses_and_active_flow_counts_consuming()
        } else {
            state.afxdp.cos_statuses_and_active_flow_counts()
        };
    state.status.cos_interfaces = cos_interfaces;
    state.status.cos_active_flow_counts = cos_active_flow_counts;
    state.status.cos_active_flow_counts_truncated = cos_active_flow_counts_truncated;
    state.status.policy_rule_counters = state.afxdp.policy_rule_counters();
    state.status.nat_rule_counters = state.afxdp.nat_rule_counters();
    let nptv6 = state.afxdp.nptv6_counters();
    state.status.nptv6_inbound_translations = nptv6.inbound_translations;
    state.status.nptv6_outbound_translations = nptv6.outbound_translations;
    state.status.nptv6_untranslatable_drops = nptv6.untranslatable_drops;
    state.status.filter_term_counters = state.afxdp.filter_term_counters();
    let (source, destination, static_nat) = state.afxdp.nat_parse_errors_by_type();
    state.status.source_nat_parse_errors = source;
    state.status.destination_nat_parse_errors = destination;
    state.status.static_nat_parse_errors = static_nat;
    // #3651: publish the pre-summed per-zone traffic block.
    // #14619: stamp the layout version UNCONDITIONALLY. The pre-fix
    // "omit when no data" convention stamped 0 whenever no non-zero row
    // existed (fresh boot, post-clear, idle HA secondary), and every Go
    // surface renders version 0 as "the helper predates per-zone
    // accounting; upgrade the helper" (#7087 contract) — a false,
    // actionable misdiagnosis in the all-quiet state. A current helper
    // must say so even when quiet: ">0, no row" is the idle line.
    // Pre-#3651 helpers still omit the field entirely (they never set
    // it), so 0/absent keeps its meaning. The slotted set lets
    // consumers split slotted-idle from past-capacity under overflow.
    state.status.zone_traffic_counters = state.afxdp.zone_traffic_counters();
    state.status.zone_counter_overflow_active = state.afxdp.zone_counter_overflow_active();
    state.status.zone_counter_layout_version = state.afxdp.zone_counter_layout_version();
    state.status.zone_counter_slotted_zone_ids = state.afxdp.zone_counter_slotted_zone_ids();
    // #3651: and the pre-summed per-zone FLOOD-event block, same contract.
    state.status.zone_flood_counters = state.afxdp.zone_flood_counters();
    state.status.flood_counter_overflow_active = state.afxdp.flood_counter_overflow_active();
    state.status.flood_counter_layout_version = state.afxdp.flood_counter_layout_version();
    state.status.flood_counter_slotted_zone_ids = state.afxdp.flood_counter_slotted_zone_ids();
    state.status.three_color_policer_counters = state.afxdp.three_color_policer_counters();
    state.status.source_nat_pools = state.afxdp.source_nat_pool_statuses();
    let (flow_worker_map, flow_worker_map_truncated) = state.afxdp.flow_worker_map();
    state.status.flow_worker_map = flow_worker_map;
    state.status.flow_worker_map_truncated = flow_worker_map_truncated;
    state.status.last_resolution = state.afxdp.last_resolution();
    state.status.slow_path = state.afxdp.slow_path_status().into();
    state.status.slow_path_delegated = state.afxdp.slow_path_delegated_status().into();
    state.status.s5_reinject = state.afxdp.s5_reinject_status().map(Into::into);
    if let Some(es_stats) = state.afxdp.event_stream_stats() {
        state.status.event_stream_connected = es_stats.connected;
        state.status.event_stream_seq = es_stats.seq;
        state.status.event_stream_acked = es_stats.acked_seq;
        state.status.event_stream_sent = es_stats.sent;
        state.status.event_stream_dropped = es_stats.dropped;
        state.status.event_stream_session_delta_lost_open = es_stats.session_delta_lost_open;
        state.status.event_stream_session_delta_lost_close = es_stats.session_delta_lost_close;
        state.status.event_stream_session_delta_lost_update = es_stats.session_delta_lost_update;
        state.status.event_stream_write_stalls = es_stats.write_stalls;
        state.status.event_stream_replay_evictions = es_stats.replay_evictions;
        state.status.event_stream_invalid_acks = es_stats.invalid_acks;
        // #9169 / #4800 site 4: the producer-seq lock pair. Published
        // unconditionally and always as a COMPLETE pair — a denominator without
        // its contended half (or the reverse) is not interpretable, and the
        // #4800 analyzer refuses a ratio when the denominator is zero rather
        // than reporting 0.0.
        state
            .status
            .event_stream_producer_seq_lock_acquisitions_total =
            es_stats.producer_seq_lock_acquisitions;
        state.status.event_stream_producer_seq_lock_contended_total =
            es_stats.producer_seq_lock_contended;
        project_event_stream_producer_stats(&mut state.status, es_stats.dataplane_events);
    }
    state.status.last_cache_flush_at = state.afxdp.last_cache_flush_at();
    // #3773 (M13): surface the cumulative fabric-skip diagnostic atomics so an
    // operator (and Prometheus) sees a silently-unresolved HA cross-chassis
    // fabric link. Malformed = a config/environment fault; unresolved-peer =
    // the expected late-resolution transient (distinct counter).
    state.status.fabric_link_skipped_malformed_total =
        state.afxdp.fabric_link_skipped_malformed_total();
    state.status.fabric_link_unresolved_peer_total =
        state.afxdp.fabric_link_unresolved_peer_total();
    state.status.ambiguous_fabric_zone_count = state.afxdp.ambiguous_fabric_zone_count();
    // #18603: helper-only `userspace_ctrl_gen` stamp write counters.
    let (advances, errors) = state.afxdp.ctrl_stamp_counters();
    state.status.ctrl_stamp_advances_total = advances;
    state.status.ctrl_stamp_errors_total = errors;
    // #9654: capped NOW, from the published runtime view and only while a live
    // worker serves it. None (key omitted) when no worker is live.
    state.status.learned_route_import_capped = state.afxdp.learned_route_import_capped_now();
    state.status.mpls = state.afxdp.mpls_status_snapshot();
    // #19583: aggregated per-worker L7 DPI telemetry.
    state.status.dpi_status = state.afxdp.dpi_status();
    // #19575: live userspace L2 switching / bridge-domain / IRB counters.
    state.status.l2_stats = state.afxdp.l2_stats_status();
    // #19576: live userspace VXLAN overlay encap/decap/PMTU counters.
    state.status.vxlan_stats = state.afxdp.vxlan_stats_status();
}

/// Evaluate the loss-since query against this freshly projected helper status.
/// A missing/rewound epoch, a helper restart, or a counter decrease is invalid
/// evidence, never a new baseline.
pub(crate) fn session_delta_loss_probe(
    status: &ProcessStatus,
    request: &SessionDeltaLossProbeRequest,
) -> SessionDeltaLossProbeResponse {
    let current = crate::protocol::SessionDeltaLossBaseline {
        pid: status.pid,
        started_at: status.started_at.clone(),
        helper_status_measurement_sequence: status.helper_status_measurement_sequence,
        event_stream_session_delta_lost_open: status.event_stream_session_delta_lost_open,
        event_stream_session_delta_lost_close: status.event_stream_session_delta_lost_close,
        event_stream_session_delta_lost_update: status.event_stream_session_delta_lost_update,
    };
    let mut response = SessionDeltaLossProbeResponse {
        valid: false,
        pid: current.pid,
        started_at: current.started_at.clone(),
        helper_status_measurement_sequence: current.helper_status_measurement_sequence,
        event_stream_session_delta_lost_open: current.event_stream_session_delta_lost_open,
        event_stream_session_delta_lost_close: current.event_stream_session_delta_lost_close,
        event_stream_session_delta_lost_update: current.event_stream_session_delta_lost_update,
        lost_since: None,
    };

    let Some(baseline) = request.baseline.as_ref() else {
        response.valid = current.pid > 0 && current.helper_status_measurement_sequence > 0;
        response.lost_since = response.valid.then_some(0);
        return response;
    };

    if current.pid != baseline.pid
        || current.started_at != baseline.started_at
        || baseline.helper_status_measurement_sequence == 0
        || current.helper_status_measurement_sequence < baseline.helper_status_measurement_sequence
        || current.event_stream_session_delta_lost_open
            < baseline.event_stream_session_delta_lost_open
        || current.event_stream_session_delta_lost_close
            < baseline.event_stream_session_delta_lost_close
        || current.event_stream_session_delta_lost_update
            < baseline.event_stream_session_delta_lost_update
    {
        return response;
    }
    let Some(lost_since) = current
        .event_stream_session_delta_lost_open
        .checked_sub(baseline.event_stream_session_delta_lost_open)
        .and_then(|open| {
            current
                .event_stream_session_delta_lost_close
                .checked_sub(baseline.event_stream_session_delta_lost_close)
                .and_then(|close| open.checked_add(close))
        })
        .and_then(|partial| {
            current
                .event_stream_session_delta_lost_update
                .checked_sub(baseline.event_stream_session_delta_lost_update)
                .and_then(|update| partial.checked_add(update))
        })
    else {
        return response;
    };
    response.valid = true;
    response.lost_since = Some(lost_since);
    response
}

pub(crate) fn project_event_stream_producer_stats(
    status: &mut ProcessStatus,
    events: crate::event_stream::DataplaneEventStats,
) {
    status.event_stream_policy_deny_sent = events.policy_deny.sent;
    status.event_stream_policy_deny_dropped = events.policy_deny.dropped;
    status.event_stream_policy_deny_rate_limited = events.policy_deny.rate_limited;
    status.event_stream_policy_deny_queue_full = events.policy_deny.queue_full;
    status.event_stream_policy_deny_disconnected = events.policy_deny.disconnected;
    status.event_stream_screen_drop_sent = events.screen_drop.sent;
    status.event_stream_screen_drop_dropped = events.screen_drop.dropped;
    status.event_stream_screen_drop_rate_limited = events.screen_drop.rate_limited;
    status.event_stream_screen_drop_queue_full = events.screen_drop.queue_full;
    status.event_stream_screen_drop_disconnected = events.screen_drop.disconnected;
    status.event_stream_filter_log_sent = events.filter_log.sent;
    status.event_stream_filter_log_dropped = events.filter_log.dropped;
    status.event_stream_filter_log_rate_limited = events.filter_log.rate_limited;
    status.event_stream_filter_log_queue_full = events.filter_log.queue_full;
    status.event_stream_filter_log_disconnected = events.filter_log.disconnected;
    status.event_stream_session_close_sent = events.session_close.sent;
    status.event_stream_session_close_dropped = events.session_close.dropped;
    status.event_stream_session_close_rate_limited = events.session_close.rate_limited;
    status.event_stream_session_close_queue_full = events.session_close.queue_full;
    status.event_stream_session_close_disconnected = events.session_close.disconnected;
    status.event_stream_session_create_sent = events.session_create.sent;
    status.event_stream_session_create_dropped = events.session_create.dropped;
    status.event_stream_session_create_rate_limited = events.session_create.rate_limited;
    status.event_stream_session_create_queue_full = events.session_create.queue_full;
    status.event_stream_session_create_disconnected = events.session_create.disconnected;
}

pub(crate) fn forwarding_unsupported_error(cap: &UserspaceCapabilities) -> String {
    if cap.unsupported_reasons.is_empty() {
        return "userspace live forwarding is not supported for the current configuration"
            .to_string();
    }
    format!(
        "userspace live forwarding is not supported: {}",
        cap.unsupported_reasons.join("; ")
    )
}

pub(crate) fn reconcile_status_bindings(
    state: &mut ServerState,
) -> Result<(), afxdp::ReconcileError> {
    reconcile_status_bindings_with_policy_state(state, None)
}

pub(crate) fn reconcile_status_bindings_with_policy_state(
    state: &mut ServerState,
    policy_state: Option<crate::policy::PreparedPolicyState>,
) -> Result<(), afxdp::ReconcileError> {
    if !should_run_afxdp(&state.status) {
        state.afxdp.stop();
        // #2794: route the disarmed-forwarding teardown through
        // `refresh_bindings` rather than hand-clearing a SUBSET of the
        // per-binding fields. `stop()` (above) emptied `workers.live` and
        // cleared the CoS owner maps, so `refresh_bindings` routes every
        // now-workerless slot through `zero_unbound_slot` — clearing the
        // FULL survivor set (`socket_ifindex`/`socket_queue_id`/
        // `socket_bind_flags`, `flow_cache_capacity`, `active_flow_count`,
        // every counter gauge, the latency histograms, and the
        // `bound`/`xsk_registered`/`xsk_bind_mode`/`zero_copy`/`socket_fd`/
        // `ready`/`last_error` fields the old hand-clear touched) AND
        // rebuilds the CoS owner->worker map empty. This is the same tail
        // the no_snapshot reconcile arm now runs (#2515): previously this
        // sibling path left `socket_ifindex`/`queue_id`/`bind_flags` +
        // `flow_cache_capacity`/`active_flow_count` stale, so status
        // commands reported a disarmed slot as if still bound on its old
        // queue.
        let mut bindings = std::mem::take(&mut state.status.bindings);
        state.afxdp.refresh_bindings(&mut bindings);
        state.status.bindings = bindings;
        // A disarmed reconcile is a stop/teardown — always successful.
        return Ok(());
    }
    // #20883: borrow `state.snapshot` directly instead of deep-cloning the full
    // owned `ConfigSnapshot` under the ServerState lock for this synchronous
    // coordinator call.
    let ring_entries = state.status.ring_entries;
    let mut bindings = std::mem::take(&mut state.status.bindings);
    // #3789: propagate the reconcile outcome. A pre-teardown abort
    // (integrity / mandatory-map failure) leaves the prior workers +
    // forwarding + generation live (#2440/#2484); the caller uses the
    // Err to fail closed instead of persisting a rejected snapshot.
    let result = state.afxdp.reconcile_with_policy_state(
        state.snapshot.as_ref(),
        &mut bindings,
        ring_entries,
        policy_state,
    );
    state.status.bindings = bindings;
    result
}

pub(crate) fn should_run_afxdp(status: &ProcessStatus) -> bool {
    status.forwarding_armed && status.capabilities.forwarding_supported
}

/// #6750: the arm / registration bits a control handler is about to overwrite,
/// so a FAILED reconcile can put them back.
///
/// Three handlers — `set_forwarding_state`, `set_binding_state`,
/// `set_queue_state` — commit the REQUESTED state into `guard.status` and only
/// then call `reconcile_status_bindings`. #5621/#6135 made the failure honest to
/// the CALLER (ok=false plus the error, no persist), but the committed state
/// stayed committed: the helper went on reporting a posture its AF_XDP sockets
/// had never been reconciled to.
///
/// That retention is what suppresses recovery, and the second half is on the Go
/// side. `syncDesiredForwardingStateLocked` short-circuits on
/// `if m.lastStatus.ForwardingArmed == desired { return nil }`, and the 1 Hz
/// status poll feeds `m.lastStatus` straight from the helper
/// (`applyHelperStatusLocked` -> `recordHelperStatusLocked`). So the poll adopts
/// the retained "armed" the failed reconcile left behind, the equality then
/// holds, and the retry that would have fixed it is never sent. The box stays in
/// the un-reconciled state until something else moves the arm state.
///
/// Restoring makes the helper's report TRUE again, which is all automatic
/// recovery needs: the poll sees the real (still-disarmed) state, the equality
/// fails, and the next tick retries on its own. No new retry machinery, no
/// persisted debt.
pub(crate) struct BindingArmSnapshot {
    forwarding_armed: bool,
    /// (slot, registered, armed, last_change) — keyed by SLOT because that is
    /// how all three handlers address bindings.
    bindings: Vec<(u32, bool, bool, Option<chrono::DateTime<Utc>>)>,
}

/// Capture the bits `restore_binding_arm_state` can put back. Cheap: bounded by
/// the binding count, and only ever called on a control-socket request.
pub(crate) fn capture_binding_arm_state(status: &ProcessStatus) -> BindingArmSnapshot {
    BindingArmSnapshot {
        forwarding_armed: status.forwarding_armed,
        bindings: status
            .bindings
            .iter()
            .map(|b| (b.slot, b.registered, b.armed, b.last_change))
            .collect(),
    }
}

/// Put back exactly what `capture_binding_arm_state` recorded.
///
/// `last_change` is restored too, deliberately. Leaving it advanced would have
/// the helper advertise a transition that was rolled back — an operator reading
/// `show` would see a fresh timestamp on a binding whose state never moved, and
/// the staleness heuristics keyed on it would be reasoning about an event that
/// did not happen.
///
/// A slot that no longer exists is skipped rather than re-created: the
/// reconcile may have replanned, and resurrecting a slot the current plan does
/// not contain would be inventing state rather than restoring it.
pub(crate) fn restore_binding_arm_state(status: &mut ProcessStatus, prior: BindingArmSnapshot) {
    status.forwarding_armed = prior.forwarding_armed;
    for (slot, registered, armed, last_change) in prior.bindings {
        if let Some(binding) = status.bindings.iter_mut().find(|b| b.slot == slot) {
            binding.registered = registered;
            binding.armed = armed;
            binding.last_change = last_change;
        }
    }
}

/// #17126: the shared commit-requested-state / reconcile / roll-back-on-error
/// tail for the three binding verbs that commit requested arm/registration
/// bits into `guard.status` before reconciling (`set_forwarding_state`,
/// `set_binding_state`, `set_queue_state`). #6750 unified only the
/// capture/restore step (`BindingArmSnapshot`); the error/settle/persist tail
/// stayed open-coded in three copies, so a fourth reconcile verb or a fifth
/// outcome rule would repeat the lockstep edit. This helper owns that tail —
/// the same principle b4465fc7d3 stated for the restore step: a divergence
/// between the copies could only ever be a bug, never a policy difference.
///
/// `settle` is whether a successful reconcile owes the 2 s binding-settle
/// wait: forwarding settles only when arming, binding/queue settle whenever
/// the registration changed (their callers only reach here in that case).
///
/// On `Err`: `ok=false` with `"<verb> reconcile failed: {err}"` (#5621/#6135),
/// the prior snapshot captured before the commit is restored (#6750),
/// status is refreshed, and neither settle nor persist is set — the caller
/// returns without persisting a success it did not achieve. On success:
/// settle (if owed), refresh, persist.
///
/// Excluded by design: `rebind` commits no requested state (it clears
/// runtime bits that `project_status` re-derives), and
/// reconcile — neither shares this tail.
pub(crate) fn finish_binding_reconcile(
    guard: &mut ServerState,
    response: &mut ControlResponse,
    verb: &str,
    prior: BindingArmSnapshot,
    settle: bool,
    persist_state: &mut bool,
    deferred: &mut Option<crate::server::handlers::Deferred>,
) {
    if let Err(err) = reconcile_status_bindings(guard) {
        response.ok = false;
        response.error = format!("{verb} reconcile failed: {err}");
        // #6750: roll the requested state back BEFORE refreshing, so the
        // refreshed status describes what the sockets are actually doing
        // and Go's 1 Hz poll sees the mismatch that drives a retry.
        restore_binding_arm_state(&mut guard.status, prior);
        project_status(guard);
        return;
    }
    if settle {
        *deferred = Some(crate::server::handlers::Deferred::Settle(
            Duration::from_secs(2),
        ));
    }
    project_status(guard);
    *persist_state = true;
}

pub(crate) fn set_bindings_forwarding_armed(status: &mut ProcessStatus, armed: bool) {
    for binding in &mut status.bindings {
        binding.armed = armed && binding.registered;
        binding.last_change = Some(Utc::now());
    }
}

#[cfg(test)]
mod status_wiring_tests {
    /// #6641: every Coordinator `*_total()` counter accessor must actually be
    /// ASSIGNED into `ProcessStatus` by the status refresh above.
    ///
    /// This exists because the populate line is the wiring, and nothing bound
    /// it. Deleting
    ///
    ///     state.status.shared_session_poison_recoveries =
    ///         state.afxdp.shared_session_poison_recoveries_total();
    ///
    /// left the ENTIRE suite green: the serde round-trip tests build a
    /// `ProcessStatus` literal, the Go decode tests parse a literal, and the
    /// Prometheus test feeds a literal — none of them observes whether the
    /// helper ever copies the live counter into the status it sends. Verified
    /// against the #1807 twin as well: deleting ITS populate line was also
    /// silent, so this was a gap in the pattern, not in one instance of it.
    ///
    /// The check is textual because it is a wiring property, not a value
    /// property: there is no cheap way to stand up a full coordinator here,
    /// and a behavioural test that did would still only cover the one counter
    /// it exercised.
    ///
    /// ALLOWLIST: counters that deliberately have no status field yet. Each is
    /// read only by tests today — the same state the #6641 counter was in
    /// before it was surfaced — so the list is a visible queue rather than a
    /// permission slip. Adding a counter here means deciding NOT to show it to
    /// an operator; prefer wiring it.
    // #7398 emptied this queue: all three former entries are now assigned into
    // `ProcessStatus` and exported as Prometheus counters. An EMPTY allowlist
    // is the intended steady state — the dead-entry rejection below means a
    // stale entry fails the gate, so leaving names here after wiring them
    // would break the build rather than rot silently.
    const UNSURFACED: &[&str] = &[];

    fn read(rel: &str) -> String {
        let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(rel);
        std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("read {}: {}", p.display(), e))
    }

    use crate::test_support::source_scan::blank_comments_and_strings;

    /// Blank comments and strings before scanning (#17152).
    ///
    /// Load-bearing, and found the hard way: the doc comment on THIS test
    /// quotes the very assignment the scan looks for, so with comments
    /// included the gate stayed green after the real
    /// `state.status.shared_session_poison_recoveries = ...` line was deleted
    /// — the documentation satisfied the check on the code's behalf. Any
    /// source-scanning gate that can be quoted in prose has this failure mode.
    ///
    /// The previous whole-line-only `code_only` dropped only lines that
    /// START with `//`, so a trailing `// state.afxdp.x()` note or a
    /// `/* state.afxdp.x() */` block kept the gate green after the real
    /// assignment was deleted. The shared #12270 blanker
    /// (`test_support::source_scan`) blanks line tails, nested blocks,
    /// string bodies and char literals, so only real code can satisfy
    /// the scan.
    fn code_only(src: &str) -> String {
        blank_comments_and_strings(src)
    }

    /// #6751: drop ALL whitespace before matching.
    ///
    /// The scan looks for `state.afxdp.<name>()` as a CONTIGUOUS substring,
    /// and rustfmt breaks that chain across lines as soon as the assignment's
    /// left-hand side gets long — which a descriptive counter name reaches
    /// easily. The gate then reports a correctly-wired counter as unwired, and
    /// the cheapest way to make that complaint go away is to rename the
    /// counter or add it to `UNSURFACED` — i.e. the false alarm pushes authors
    /// toward the two edits that would ALSO silence a genuine miss. Matching
    /// on the whitespace-free text makes the gate answer the question it means
    /// to ask, and can only be satisfied by the accessor actually being
    /// called. Not theoretical: the wrapped assignment for
    /// `interface_snat_sync_identity_conflict_drops_total` in the refresh
    /// above is what forced this, and deleting that line still reds the gate.
    fn squeeze(src: &str) -> String {
        src.chars().filter(|c| !c.is_whitespace()).collect()
    }

    /// Accessor names declared as `pub fn <name>_total(&self) -> u64`.
    fn accessors(src: &str) -> Vec<String> {
        let mut out = Vec::new();
        for line in src.lines() {
            let t = line.trim();
            let Some(rest) = t.strip_prefix("pub fn ") else {
                continue;
            };
            let Some(name) = rest.split('(').next() else {
                continue;
            };
            if name.ends_with("_total") && rest.contains("(&self) -> u64") {
                out.push(name.to_string());
            }
        }
        out.sort();
        out.dedup();
        out
    }

    #[test]
    fn wg_uncovered_counters_are_wired_into_process_status() {
        // #13289 (D4-06): the 8 #10597 wg_uncovered_* atomics live in
        // wg_uncovered_forward.rs as process-global statics, not as
        // Coordinator fields, so the coordinator-accessor scan above
        // structurally cannot see them. This gate pins each static to a
        // Coordinator accessor, a refresh_status assignment, and a
        // ProcessStatus field.
        let forward = code_only(&read("src/afxdp/wg_uncovered_forward.rs"));
        let coord = code_only(&read("src/afxdp/coordinator/status.rs"));
        let refresh = squeeze(&code_only(&read("src/server/helpers/status.rs")));
        let protocol = code_only(&read("src/protocol/status.rs"));

        let mut statics = Vec::new();
        for line in forward.lines() {
            let t = line.trim();
            if let Some(rest) = t.strip_prefix("pub(in crate::afxdp) static WG_UNCOVERED_") {
                if let Some(name) = rest.split(':').next() {
                    let static_name = format!("WG_UNCOVERED_{}", name.trim());
                    let accessor = format!("wg_uncovered_{}", name.trim().to_ascii_lowercase());
                    statics.push((accessor, static_name));
                }
            }
        }
        statics.sort();
        statics.dedup();
        assert_eq!(
            statics.len(),
            8,
            "#13289: expected the 8 #10597 WG_UNCOVERED_* statics, found {statics:?} — \
             the scan pattern has rotted and this gate would pass vacuously"
        );

        let mut missing = Vec::new();
        for (accessor, static_name) in &statics {
            let signature = format!("pub fn {accessor}(&self) -> u64");
            if let Some(start) = coord.find(&signature) {
                let body = coord[start..]
                    .split_once('{')
                    .and_then(|(_, body)| body.split_once('}').map(|(body, _)| squeeze(body)))
                    .unwrap_or_default();
                if !body.contains(static_name) {
                    missing.push(format!("{accessor} does not load {static_name}"));
                }
            } else {
                missing.push(format!("Coordinator accessor {accessor}"));
            }
            if !refresh.contains(&format!("state.status.{accessor}=state.afxdp.{accessor}()")) {
                missing.push(format!(
                    "refresh_status does not assign ProcessStatus.{accessor} from {accessor}"
                ));
            }
            if !protocol.contains(&format!("pub {accessor}:")) {
                missing.push(format!("ProcessStatus field {accessor}"));
            }
        }
        assert!(
            missing.is_empty(),
            "#13289: wg_uncovered counters are tracked but never surfaced:\n  {}",
            missing.join("\n  ")
        );
    }

    #[test]
    fn event_stream_session_delta_loss_projects_to_status_18635() {
        let helper = squeeze(&code_only(&read("src/server/helpers/status.rs")));
        for (status_field, stats_field) in [
            (
                "event_stream_session_delta_lost_open",
                "session_delta_lost_open",
            ),
            (
                "event_stream_session_delta_lost_close",
                "session_delta_lost_close",
            ),
            (
                "event_stream_session_delta_lost_update",
                "session_delta_lost_update",
            ),
        ] {
            assert!(
                helper.contains(&format!(
                    "state.status.{status_field}=es_stats.{stats_field};"
                )),
                "#18635: ProcessStatus.{status_field} must project EventStreamStats.{stats_field}"
            );
        }
    }

    #[test]
    fn distinct_source_nat_collisions_are_aggregated() {
        let source = code_only(&read("src/server/helpers/status.rs"));
        let refresh_end = source
            .find("pub(crate) fn restore_binding_arm_state")
            .expect("status refresh boundary not found");
        let refresh = squeeze(&source[..refresh_end]);
        assert!(
            refresh.contains(
                "state.status.nat_reverse_key_collisions_distinct_src=state.status.worker_runtime.iter().map(|w|w.nat_reverse_key_collisions_distinct_src).sum();"
            ),
            "#13198: WorkerRuntimeStatus.nat_reverse_key_collisions_distinct_src \
             is published per worker but never aggregated into ProcessStatus; \
             xpf_userspace_session_nat_reverse_key_collisions_distinct_src_total \
             therefore stays zero even when distinct-source collisions occur"
        );
    }

    #[test]
    fn session_capacity_status_uses_largest_replicated_table_18687() {
        let helper = code_only(&read("src/server/helpers/status.rs"));
        let refresh_end = helper
            .find("pub(crate) fn restore_binding_arm_state")
            .expect("status refresh boundary not found");
        let refresh = squeeze(&helper[..refresh_end]);
        assert!(
            refresh.contains(
                "state.status.session_table_entries=state.status.worker_runtime.iter().map(|w|w.session_table_entriesasusize).max().unwrap_or_default().max(state.afxdp.shared_sessions_len());"
            ),
            "#18687/#18792: session_table_entries must report the max of the largest \
             worker table and shared_sessions_len(), not sum across workers"
        );
        assert!(
            refresh.contains(
                "state.status.max_sessions=state.status.worker_runtime.iter().map(|w|w.max_sessionsasusize).max().unwrap_or_default();"
            ),
            "#18687: max_sessions must state one replicated node ceiling, not \
             multiply it by worker count"
        );
        assert!(
            refresh.contains(
                "state.status.max_sessions=crate::session::REPLICATED_NODE_SESSION_CEILING;"
            ),
            "#18687: the missing-runtime fallback must use the canonical \
             replicated node ceiling"
        );
    }

    #[test]
    fn every_counter_accessor_is_wired_into_process_status() {
        let coord = code_only(&read("src/afxdp/coordinator/status.rs"));
        let helper = code_only(&read("src/server/helpers/status.rs"));
        let refresh_end = helper
            .find("pub(crate) fn restore_binding_arm_state")
            .expect("status refresh boundary not found");
        let refresh = squeeze(&helper[..refresh_end]);
        let accs = accessors(&coord);
        assert!(
            accs.len() >= 20,
            "found only {} `*_total(&self) -> u64` accessors in coordinator/status.rs — the \
             scan pattern has rotted and this gate would pass vacuously",
            accs.len()
        );

        let mut missing = Vec::new();
        for a in &accs {
            if UNSURFACED.contains(&a.as_str()) {
                continue;
            }
            if !refresh.contains(&format!("state.afxdp.{}()", a)) {
                missing.push(a.clone());
            }
        }
        assert!(
            missing.is_empty(),
            "#6641: {} Coordinator counter(s) are never assigned into ProcessStatus by the \
             status refresh, so the helper computes them and an operator never sees them:\n  {}\n\
             Wire each as `state.status.<field> = state.afxdp.<name>();`, or — only if it is \
             deliberately not surfaced — add it to UNSURFACED with a reason.",
            missing.len(),
            missing.join("\n  ")
        );

        // The allowlist must not accumulate dead entries.
        for u in UNSURFACED {
            assert!(
                accs.iter().any(|a| a == u),
                "#6641: UNSURFACED lists {:?}, which is not a Coordinator `*_total()` accessor \
                 any more — a dead entry hides how many counters are really unsurfaced",
                u
            );
        }
    }
    #[test]
    fn ike_exchange_evictions_and_entries_are_surfaced_in_process_status() {
        let helper = code_only(&read("src/server/helpers/status.rs"));
        let refresh_end = helper
            .find("pub(crate) fn restore_binding_arm_state")
            .expect("status refresh boundary not found");
        let refresh = squeeze(&helper[..refresh_end]);
        assert!(
            refresh.contains(
                "state.status.ike_exchange_evictions_total=state.afxdp.ike_exchange_evictions_total();"
            ),
            "#13290: IkeExchangeTable::evictions (#6747) is never copied into \
             ProcessStatus, so IKE cap churn is invisible to operators"
        );
        assert!(
            refresh
                .contains("state.status.ike_exchange_entries=state.afxdp.ike_exchange_entries();"),
            "#13290: IkeExchangeTable occupancy is never copied into \
             ProcessStatus, so IKE table saturation is invisible to operators"
        );
        let proto = code_only(&read("src/protocol/status.rs"));
        assert!(
            proto.contains("pub ike_exchange_evictions_total: u64")
                && proto.contains("pub ike_exchange_entries: u64"),
            "#13290: ProcessStatus must carry ike_exchange_evictions_total \
             and ike_exchange_entries wire fields"
        );
    }

    #[test]
    fn project_status_contains_no_tunnel_supervision_17141() {
        let helper = code_only(&read("src/server/helpers/status.rs"));
        let start = helper
            .find("pub(crate) fn project_status")
            .expect("project_status not found");
        let end = helper[start..]
            .find("pub(crate) fn project_event_stream_producer_stats")
            .map(|off| start + off)
            .expect("project_status end boundary not found");
        let body = &helper[start..end];
        assert!(
            !body.contains("reconcile_wg_control_liveness")
                && !body.contains("reconcile_local_tunnel_liveness")
                && !body.contains("supervise_tunnels"),
            "#17141: project_status must be a pure projection — tunnel \
             supervision (thread joins/respawns, delivery publishes) belongs \
             only in supervise_tunnels"
        );
        // Vacuity guard: the supervision calls must exist in the file,
        // inside supervise_tunnels, or the scan above passes trivially.
        let sup_start = helper
            .find("pub(crate) fn supervise_tunnels")
            .expect("supervise_tunnels not found");
        let sup_end = helper[sup_start..]
            .find("pub(crate) fn project_status")
            .map(|off| sup_start + off)
            .expect("supervise_tunnels end boundary not found");
        let sup = &helper[sup_start..sup_end];
        assert!(
            sup.contains("reconcile_wg_control_liveness")
                && sup.contains("reconcile_local_tunnel_liveness"),
            "#17141: supervise_tunnels must own both liveness reconciles"
        );
    }

    /// #17152 fixture control: the blanker behind `code_only` must not
    /// let a trailing or block comment quote the accessor the
    /// `every_counter_accessor_is_wired_into_process_status` gate scans
    /// for. The old whole-line-only `code_only` kept both shapes, so
    /// deleting the real assignment while leaving either comment stayed
    /// green. Pinning the blanker directly means a regression here reds
    /// even if the gate's needle changes.
    #[test]
    fn status_scan_blanker_ignores_trailing_and_block_comments_17152() {
        let needle = "state.afxdp.shared_session_poison_recoveries_total()";
        let trailing = format!("let x = 0; // was {needle}");
        let block = format!("let x = 0; /* was {needle} */");
        let whole_line = format!("// {needle}");
        let real = format!("state.status.x = {needle};");
        assert!(
            !squeeze(&code_only(&trailing)).contains(&squeeze(needle)),
            "#17152: a trailing // comment quoting the accessor must not satisfy the scan"
        );
        assert!(
            !squeeze(&code_only(&block)).contains(&squeeze(needle)),
            "#17152: a /* */ block comment quoting the accessor must not satisfy the scan"
        );
        assert!(
            !squeeze(&code_only(&whole_line)).contains(&squeeze(needle)),
            "#17152: a whole-line // comment quoting the accessor must not satisfy the scan"
        );
        assert!(
            squeeze(&code_only(&real)).contains(&squeeze(needle)),
            "#17152: real code calling the accessor must still satisfy the scan \
             (a blanker that blanks everything would pass the three rows above vacuously)"
        );
    }
}

#[cfg(test)]
#[path = "status_20883_tests.rs"]
mod status_20883_tests;
