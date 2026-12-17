use super::*;
mod bpf_maps;
mod cos_leases;
mod cos_state;
mod ctrl_stamp;
pub(in crate::afxdp) mod dpi_status;
#[cfg(test)]
#[allow(unused_imports)]
pub(crate) use ctrl_stamp::{CtrlStamp, UserspaceCtrlGenValue};
mod cgnat;
mod fib_dump;
mod ha_state;
mod idle_lease_sync_8121;
mod inject;
mod l2;
mod learned_route_capped_now;
mod mpls_status;
mod neighbor_manager;
mod pcp;
mod reconcile;
mod refresh_bindings;
mod session_manager;
pub(in crate::afxdp) use session_manager::ExportTupleKey;
mod snapshot_refresh;
mod status;
mod status_wg;
mod supervisor;
mod tunnel_registry;
mod tunnel_supervision;
mod wg_control;
pub(in crate::afxdp) use wg_control::bind_tailscale_reuseport_udp;
mod worker_manager;
pub(in crate::afxdp) use bpf_maps::BpfMaps;
pub(crate) use idle_lease_sync_8121::{
    IdleLeaseImportCounts, LeaseExportCaptures, LeasePoolId, LeasePoolMode, PoolDisplayLease,
    PoolIdleLease,
};
#[cfg(test)]
pub(crate) use idle_lease_sync_8121::{
    LEASE_EXPORT_CAPTURE_IDLE_TTL_NS, LeaseExportCaptureCache, MAX_LEASE_EXPORT_CAPTURES_PER_KIND,
    serialized_json_len,
};
// #3789: the full-`reconcile` abort outcome, so `server/helpers.rs`
// (`reconcile_status_bindings`) and the control-socket handler can name
// the fallible return type.
pub(crate) use reconcile::ReconcileError;
#[cfg(test)]
pub(in crate::afxdp) use reconcile::bringup::replay_late_synced_sessions;
pub(crate) use reconcile::{MandatoryPin, ReconcileStage, WorkerBindShortfall};
// #1890: re-import the split-out CoS builders at coordinator scope so
// pre-split references keep resolving unchanged — `status.rs` and
// `tests.rs` reach them through `use super::*`, and
// `reconcile/bringup.rs` through `super::super::` paths.
use cos_leases::{
    aggregate_cos_statuses_across_workers_with_freshness,
    build_cos_active_shards_by_egress_ifindex_with_fallback_ifindexes,
    build_cos_owner_worker_by_queue,
};
// #1890: these builders' only out-of-file consumers are `tests.rs`
// fixtures — gate the re-import so release builds don't carry an
// unused-imports warning.
#[cfg(test)]
use cos_leases::{
    aggregate_cos_statuses_across_workers, build_cos_owner_worker_by_queue_from_binding_ifindexes,
    build_cos_owner_worker_by_queue_with_fallback_ifindexes,
    build_shared_cos_queue_leases_reusing_existing,
    build_shared_cos_queue_vtime_floors_reusing_existing, build_shared_cos_root_leases,
    build_shared_cos_root_leases_reusing_existing, build_worker_binding_ifindexes_from_identities,
    unique_interface_owner_worker_id,
};
#[cfg(test)]
pub(in crate::afxdp) use cos_state::PrePublishSiblings;
pub(in crate::afxdp) use cos_state::SharedCoSState;
pub(in crate::afxdp) use ha_state::HaState;
pub(in crate::afxdp) use ha_state::lock_ha_recover;
pub(in crate::afxdp) use routing_domain::{configured_routing_domains, synced_routing_domain_in};
// #10038: the WG TUN-origin builder, re-exported (the `HaState` precedent)
// so the end-to-end cell in `wg/decap_tests.rs` can drive production code
// without widening `mod wg_control` itself.
pub(crate) use neighbor_manager::NeighborManager;
pub(crate) use neighbor_manager::WarmItem;
/// #7413: re-exported so `main_tests.rs` — the one `neigh-monitor` spawner
/// outside `coordinator/tests.rs` — can take the same guard. `mod
/// neighbor_manager` is private, and `mod coordinator` is private in
/// `afxdp/mod.rs`, so the guard needs a re-export at each level to be reachable
/// crate-wide; see `afxdp/mod.rs` for the second one.
#[cfg(test)]
pub(crate) use neighbor_manager::neigh_monitor_test_serial;
pub(in crate::afxdp) use neighbor_manager::{
    WARM_GC_INTERVAL_NS, WARM_GC_MAX_AGE_NS, WARM_PER_KEY_RATE_LIMIT_NS, WARM_QUEUE_DEPTH,
    WARM_SWEEP_RATE_LIMIT_NS,
};
pub(in crate::afxdp) use session_manager::{
    EXPORT_WINDOW_IDLE_EXPIRY_NS, OpenExportAdoptResult, SessionManager,
};
pub(in crate::afxdp) use supervisor::spawn_supervised_aux;
#[cfg(test)]
pub(in crate::afxdp) use wg_control::tun_origin::{
    build_wg_tun_origin_entries, parse_wg_tun_origin_flow, publish_wg_tun_origin_entries,
    sweep_wg_tun_origin_idle, wg_tun_origin_packet_initiates,
};
// #14323: re-exported (test-only, the tun_origin precedent) so the
// frame-side parity cell can run the production WG kernel-path key
// against the shim's ipv4_key without widening mod wg_control itself.
#[cfg(test)]
pub(in crate::afxdp) use wg_control::kernel_path::shim_v4_key;
#[cfg(test)]
pub(in crate::afxdp) use wg_control::kernel_path::{WgKernelPathIngress, WgKernelPathView};
#[cfg(test)]
pub(in crate::afxdp) use wg_control::{
    EncapOutcome, WG_DEFAULT_OUTER_MTU, dispatch_inbound, encap_and_send_batch,
    run_wg_control_loop, tun_standin_pair_9521,
};
pub(in crate::afxdp) use worker_manager::WorkerManager;
pub(in crate::afxdp) use worker_manager::WorkerRecordsReader;
// #6242: the per-worker transactional runtime record. Named by `bringup.rs`
// (construction), `status.rs` / HA control fan-out (cold reads), and the test
// modules (`status_tests.rs`, `ha_tests.rs`, `tests.rs`) that seed workers.
pub(in crate::afxdp) use worker_manager::WorkerRuntimeRecord;

/// #1866 D3: canonical `id:port@ifindex` summary of a forwarding
/// state's WireGuard endpoint set, for transition logging.
fn wg_endpoint_set_summary(state: &ForwardingState) -> String {
    let mut parts: Vec<String> = state
        .tunnel_endpoints
        .values()
        .filter(|ep| ep.kind == TunnelKind::WireGuard)
        .map(|ep| format!("{}:{}@{}", ep.id, ep.wg_listen_port, ep.logical_ifindex))
        .collect();
    parts.sort();
    parts.join(",")
}

/// #1873 R-D: ids whose owner changed across a snapshot apply — absent
/// in `next`, present with a DIFFERENT logical interface name, or
/// NEWLY APPEARING in `next` (absent in `previous` — Codex code r2:
/// an id with no owner in the previous state cannot have a
/// legitimately live session, so any entry still storing it — e.g. a
/// synced copy installed with an unresolvable id during an HA config
/// skew — predates `previous` and must be purged before the new
/// owner's row becomes reachable). Compared on the LOGICAL config
/// name (never linux_name — a cosmetic kernel rename must not purge
/// sessions).
///
/// `include_new_appearances` must be FALSE for the first snapshot
/// apply of a helper's life (previous state is the pristine default):
/// there every configured id "appears", and purging would wipe
/// legitimately synced sessions installed before the first apply.
pub(in crate::afxdp) fn tunnel_remap_purge_ids(
    previous: &ForwardingState,
    next: &ForwardingState,
    include_new_appearances: bool,
) -> Vec<u16> {
    let owners: Vec<(u16, String)> = previous
        .tunnel_endpoints
        .iter()
        .map(|(id, ep)| (*id, ep.interface.clone()))
        .collect();
    tunnel_remap_purge_ids_from_owners(&owners, next, include_new_appearances)
}

/// #1873 R-D (AGY code r3): owners-list flavor for the reconcile path,
/// where `stop_inner(false)` has already defaulted `coord.forwarding`
/// and the diff baseline must be the owner map captured before
/// teardown.
pub(in crate::afxdp) fn tunnel_remap_purge_ids_from_owners(
    prior_owners: &[(u16, String)],
    next: &ForwardingState,
    include_new_appearances: bool,
) -> Vec<u16> {
    let mut purge_ids: Vec<u16> = Vec::new();
    for (id, prev_interface) in prior_owners {
        match next.tunnel_endpoints.get(id) {
            None => purge_ids.push(*id),
            Some(next_ep) if next_ep.interface != *prev_interface => purge_ids.push(*id),
            Some(_) => {}
        }
    }
    if include_new_appearances {
        for id in next.tunnel_endpoints.keys() {
            if !prior_owners.iter().any(|(prev_id, _)| prev_id == id) {
                purge_ids.push(*id);
            }
        }
    }
    purge_ids
}

/// #1873 R-D (AGY code r4): filter the preserved synced-session replay
/// list by the remap purge set, MIRRORING delete_synced_session's
/// companion semantics — drop every entry whose stored id is purged,
/// plus the derived reverse companion (reverse_session_key over the
/// forward key + NAT decision) of each dropped FORWARD entry, which
/// itself carries tunnel_endpoint_id == 0 in asymmetric topologies and
/// would otherwise be resurrected as a half-dead pair by the bringup
/// replay. A reverse-marked entry drops standalone (its unmarked
/// forward keeps forwarding without the tunnel), matching the live
/// purge's delete_synced_session(is_reverse) behavior.
///
/// #10612: the same replay boundary also re-checks the recorded zone pair
/// against the CURRENT validated zone set. The rotation purge intentionally
/// retains no tombstone; a stale snapshot can therefore be present in the
/// shared map after the purge and must be dropped before fan-out. The
/// worker-side fence is the second leg for commands already queued before
/// this filter runs.
pub(in crate::afxdp) fn filter_replayed_synced_sessions(
    entries: &mut Vec<SyncedSessionEntry>,
    purge_ids: &[u16],
    forwarding: &ForwardingState,
) {
    if entries.is_empty() {
        return;
    }
    let zone_fence_enabled =
        forwarding.zone_set_validated && !forwarding.zone_id_to_name.is_empty();
    if purge_ids.is_empty() && !zone_fence_enabled {
        return;
    }
    // #4975: index the drop set in a HashSet rather than a Vec. The retain
    // phase tests membership once per surviving entry, so a Vec::contains
    // scan made the dominant phase O(entries × drop_keys) — quadratic when
    // an HA-recovery tunnel remap coincides with a large synced-session set.
    // A HashSet makes the retain step O(entries) amortized. Membership testing
    // is the only thing that changes: `entries.retain` still walks the vector
    // in place, so survivor order is preserved.
    // Pre-size to entries.len() (each purged entry contributes at most 2 keys —
    // itself plus its derived reverse companion — so this covers the common
    // case without reallocation).
    let mut drop_keys: std::collections::HashSet<crate::session::SessionKey> =
        std::collections::HashSet::with_capacity(entries.len());
    for entry in entries.iter() {
        let tunnel_purged = entry.decision.resolution.tunnel_endpoint_id != 0
            && purge_ids.contains(&entry.decision.resolution.tunnel_endpoint_id);
        let zone_stale = zone_fence_enabled
            && crate::afxdp::session_glue::synced_entry_is_stale_replay(
                entry.origin,
                &entry.metadata,
                forwarding,
            );
        if tunnel_purged || zone_stale {
            if zone_stale {
                crate::afxdp::session_glue::note_stale_replay_fence_drop();
            }
            drop_keys.insert(entry.key.clone());
            if !entry.metadata.is_reverse {
                drop_keys.insert(crate::session::reverse_session_key(
                    &entry.key,
                    entry.decision.nat,
                ));
            }
        }
    }
    if !drop_keys.is_empty() {
        entries.retain(|entry| !drop_keys.contains(&entry.key));
    }
}
/// #10612: remove stale zone rows that were already present in the shared
/// snapshot when bring-up starts. Filtering the replay vector alone would
/// prevent fan-out but leave the authoritative shared row available to a
/// later reader. Each removal is conditional on the CURRENT shared value
/// still being stale, so a legitimate live replacement under the same key
/// wins over a delayed snapshot.
pub(in crate::afxdp) fn purge_stale_replayed_synced_sessions(
    coord: &Coordinator,
    entries: &[SyncedSessionEntry],
) {
    for entry in entries {
        if !crate::afxdp::session_glue::synced_entry_is_stale_replay(
            entry.origin,
            &entry.metadata,
            &coord.forwarding,
        ) {
            continue;
        }
        let remove_if_stale = |candidate: &SyncedSessionEntry| {
            crate::afxdp::session_glue::synced_entry_is_stale_replay(
                candidate.origin,
                &candidate.metadata,
                &coord.forwarding,
            )
        };
        // #10612 (N3): count actual removals, not decisions — a Declined
        // live-replacement (nothing dropped) must not count. (Filter+purge may
        // still count one row twice — once per site — which is honest: two
        // distinct fence decisions. See the counter doc.)
        if let crate::afxdp::shared_ops::SharedRemoval::Removed(removed) =
            crate::afxdp::shared_ops::remove_shared_session_if(
                &coord.sessions.synced,
                &coord.sessions.nat,
                &coord.sessions.forward_wire,
                &coord.sessions.owner_rg_indexes,
                &entry.key,
                remove_if_stale,
            )
        {
            crate::afxdp::shared_ops::release_removed_shared_forward_authority(
                &coord.forwarding,
                &removed,
                crate::afxdp::wg::counters::monotonic_now_ns(),
            );
            crate::afxdp::session_glue::note_stale_replay_fence_drop();
        }
        if !entry.metadata.is_reverse {
            let reverse_key = crate::session::reverse_session_key(&entry.key, entry.decision.nat);
            if matches!(
                crate::afxdp::shared_ops::remove_shared_session_if(
                    &coord.sessions.synced,
                    &coord.sessions.nat,
                    &coord.sessions.forward_wire,
                    &coord.sessions.owner_rg_indexes,
                    &reverse_key,
                    remove_if_stale,
                ),
                crate::afxdp::shared_ops::SharedRemoval::Removed(_)
            ) {
                crate::afxdp::session_glue::note_stale_replay_fence_drop();
            }
        }
    }
}

/// #1866 D3: log a WG endpoint-set transition between two forwarding
/// states. Silent when the set is unchanged (the common case) — fires
/// only on real add/remove/port/attachment changes, so the cadence is
/// state-transition-only per the logging rules.
pub(in crate::afxdp) fn log_wg_endpoint_set_transition(
    path: &str,
    old: &ForwardingState,
    new: &ForwardingState,
) {
    let old_set = wg_endpoint_set_summary(old);
    let new_set = wg_endpoint_set_summary(new);
    if old_set != new_set {
        eprintln!("xpf-userspace-dp: WG endpoint set changed ({path}): [{old_set}] => [{new_set}]");
    }
}

/// #3773 (M13): stable, order-independent summary of a fabric-skip set for
/// transition logging (`name:reason`, sorted). Empty when no fabric link was
/// skipped — the common healthy case.
fn fabric_skip_set_summary(skips: &[FabricLinkSkip]) -> String {
    let mut items: Vec<String> = skips
        .iter()
        .map(|s| format!("{}:{}", s.name, s.reason.as_str()))
        .collect();
    items.sort();
    items.join(", ")
}

/// #3773 (M13): log a fabric-skip-set transition between two forwarding
/// states, mirroring `log_wg_endpoint_set_transition`. Silent when the skip set
/// is unchanged (the common case, including the healthy empty=>empty), so a
/// PERSISTENTLY malformed/unresolved fabric logs ONCE when it first appears (or
/// changes reason) rather than on every 30s `SyncFabricState` refresh / route
/// churn `bump_fib` — state-transition cadence per the logging rules. Names
/// each skipped fabric and why, so an operator triaging a dead HA
/// cross-chassis path has a journal line instead of a silent skip. The
/// cumulative `FABRIC_LINK_SKIPPED_MALFORMED` / `FABRIC_LINK_UNRESOLVED_PEER`
/// atomics (status/Prometheus) quantify it in parallel.
pub(in crate::afxdp) fn log_fabric_skip_transition(
    path: &str,
    old: &[FabricLinkSkip],
    new: &[FabricLinkSkip],
) {
    let old_set = fabric_skip_set_summary(old);
    let new_set = fabric_skip_set_summary(new);
    if old_set != new_set {
        eprintln!("xpf-userspace-dp: fabric skip set changed ({path}): [{old_set}] => [{new_set}]");
    }
}

/// #11061: a zone→routing-domain ambiguity is configuration state, not packet
/// volume. Compare the whole set at forwarding publication so a persistent
/// ambiguity warns once and repeated runtime refreshes remain quiet.
fn ambiguous_fabric_zone_set_summary(forwarding: &ForwardingState) -> String {
    let mut zones: Vec<String> = forwarding
        .ambiguous_fabric_zone_ids
        .iter()
        .map(|zone_id| {
            let name = forwarding
                .zone_id_to_name
                .get(zone_id)
                .map(String::as_str)
                .unwrap_or("?");
            format!("{name}({zone_id})")
        })
        .collect();
    zones.sort();
    zones.join(", ")
}

pub(in crate::afxdp) fn log_ambiguous_fabric_zone_transition(
    path: &str,
    old: &ForwardingState,
    new: &ForwardingState,
) {
    let old_set = ambiguous_fabric_zone_set_summary(old);
    let new_set = ambiguous_fabric_zone_set_summary(new);
    if old_set != new_set {
        eprintln!(
            "xpf-userspace-dp: ambiguous fabric zone set changed ({path}): \
             [{old_set}] => [{new_set}]; stamped traffic for these zones is quarantined \
             from native routing"
        );
    }
}

pub struct Coordinator {
    /// #7209: **the REFCOUNT is the guarantee, not the swap.** Do NOT simplify
    /// to a `Mutex<BpfMaps>` or a plain field — a mutex serialises access
    /// without extending any lifetime, and every test would still pass, because
    /// nothing reads these concurrently yet. Rationale on `BpfMaps` itself.
    /// #7209: the CELL is shared, not just its contents. A session-domain
    /// handle holds this same `Arc<ArcSwap<..>>`, so a `store` the coordinator
    /// makes is visible to a reader that took its handle before the store —
    /// which a cloned `ArcSwap` would not give.
    pub(in crate::afxdp) bpf_maps: Arc<ArcSwap<BpfMaps>>,
    pub(crate) reinject_core: Arc<crate::slowpath_reinject_9506::ReinjectCore>,
    pub(crate) reinject_target: Arc<arc_swap::ArcSwapOption<SlowPathReinjector>>,
    pub(crate) slow_path: Option<Arc<SlowPathReinjector>>,
    pub(crate) local_tunnel_deliveries: Arc<ArcSwap<BTreeMap<i32, LocalTunnelDelivery>>>,
    /// #10597: control-thread-decapped uncovered WG records are routed to
    /// these bounded per-worker queues. The ArcSwap is shared by the WG
    /// control threads and workers; reconcile publishes a fresh live set,
    /// while stop_inner stores an empty set before old workers are joined.
    pub(crate) wg_uncovered_queues: Arc<
        EpochArcSwap<
            BTreeMap<u32, Arc<crate::afxdp::wg_uncovered_forward::WgUncoveredIngressQueue>>,
        >,
    >,
    /// #1881: GRE local-origin thread lifecycle entries keyed by
    /// tunnel_endpoint_id. Reconciled by the same three-pass shape as
    /// `wg_control_threads` (finished sweep → attachment-stale prune →
    /// spawn with backoff); content changes never restart a thread —
    /// the loop tracks the shared forwarding ArcSwap (plan D.1).
    pub(crate) tunnel_sources: tunnel_registry::TunnelThreadRegistry<LocalTunnelSourceEntry>,
    /// #1432 S2a / #1866: WG control-thread lifecycle entries keyed by
    /// tunnel_endpoint_id. Each entry records the engine Arc address +
    /// TUN attachment the thread was spawned with (so the apply-time
    /// stale prune detects identity AND attachment changes), survives
    /// thread exit as a tombstone carrying the respawn backoff stamp,
    /// and is removed only when the endpoint leaves the desired set.
    pub(crate) wg_control_threads: tunnel_registry::TunnelThreadRegistry<WgControlEntry>,
    pub(crate) last_slow_path_status: SlowPathStatus,
    /// #10069: last published status for the delegated slow-path outlet,
    /// retained across teardown when no live reinjector is present.
    pub(crate) last_slow_path_delegated_status: SlowPathStatus,
    /// #10478: q0 authority/outcome witness retained across slow-path teardown.
    pub(crate) last_s5_reinject_status:
        Option<crate::slowpath_reinject_9506::ReinjectStatusSnapshot>,
    /// #2408/#5801/#6097: the last snapshot slow-path MTU the day-2 reconcile
    /// ATTEMPTED on the live (preserved) reinjector. Since #5801 the reconcile
    /// reprograms the running TUN via `SIOCSIFMTU` rather than only warning, so
    /// this records reconcile ATTEMPTS, not warnings (renamed from
    /// `last_slow_path_mtu_warned`). It dedups the attempt to once per distinct
    /// desired value so a steady-state reconcile loop — or a persistently
    /// degraded TUN whose `live_mtu` never converges — does not re-issue the
    /// ioctl every tick; the next DISTINCT desired value retries.
    pub(crate) last_slow_path_mtu_reconciled: i32,
    /// #7209: the lock-free handle onto this coordinator's peer-synced session
    /// domain, handed to the session-socket thread so `sync_session` need not
    /// take the `ServerState` mutex.
    pub(crate) session_domain: crate::afxdp::SessionDomain,
    /// #9560: owners of the steering map's rows, ONE registry for this coordinator's whole
    /// life (`bpf_map/steering_owners.rs`). The session domain and every worker's binding
    /// plan share it; `stop_inner` retires the workers' claims but never replaces it.
    pub(in crate::afxdp) steering_owners: Arc<crate::afxdp::bpf_map::SteeringRowOwners>,
    pub(in crate::afxdp) ha: HaState,
    pub(in crate::afxdp) cos: SharedCoSState,
    pub(crate) forwarding_groups: Arc<crate::forwarding_groups::ForwardingGroupEngine>,
    pub(crate) neighbors: NeighborManager,
    /// #19580: Shared Maglev L4 load-balancer engine.
    pub(crate) lb: Arc<crate::lb::LbEngine>,
    /// #19808: Shared pluggable PktIo / bond / GSO / Tunnel-GRO runtime.
    pub(crate) pktio: Arc<crate::pktio::runtime::PktIoRuntime>,
    /// #20100: Control-plane RFC 2890 GRE sequence cache retained across
    /// reconciles, link flaps, and HA takeovers.
    pub(in crate::afxdp) gre_seq_cache: crate::afxdp::types::GreSeqCache,
    /// #20602 / #20822: flow-worker map projection pinned during `refresh_bindings`
    /// from the exact same per-binding `FlowWorkerMapSnapshot` `Arc`s that
    /// populated `BindingStatus.flow_worker_map_truncated`, consumed by the
    /// immediately following `flow_worker_map()` call during status assembly.
    pub(in crate::afxdp) pinned_flow_worker_map:
        Mutex<Option<(Vec<crate::protocol::FlowWorkerStatus>, bool)>>,
    /// #7209: shared behind one `Arc` so a session-domain handle can hold the
    /// SAME manager the coordinator mutates through, rather than a snapshot of
    /// it. Every `SessionManager` method already takes `&self` — its maps are
    /// `Arc<Mutex<..>>` and its counters are atomics — so this needs no
    /// interior-mutability work and no per-counter `Arc`, which is what the
    /// abandoned `724ebb5bc` stack was reaching for six counters at a time.
    pub(in crate::afxdp) sessions: Arc<SessionManager>,
    /// #6471: node-shared live-IKE-exchange table backing the Stage-11
    /// established-vs-forged discriminator on the IPsec secondary path.
    /// Runtime state (NOT config): lives outside `ForwardingState` so a
    /// snapshot apply does not wipe the seeds, and outside `SessionManager`
    /// (it is IKE admission state, not an HA-synced session map). Shared
    /// with every packet worker (via `WorkerSharedDataplane`) and the GRE
    /// local-origin threads (via the tunnel-spawn site).
    pub(in crate::afxdp) ike_exchanges: crate::afxdp::forwarding::SharedIkeExchangeTable,
    /// #7699: the node-shared PPTP control-segment inbox. Why it is shared and
    /// not per-worker is on [`crate::session::pptp_control::PptpControlInbox`].
    pub(in crate::afxdp) pptp_control:
        std::sync::Arc<crate::session::pptp_control::PptpControlInbox>,
    pub(in crate::afxdp) workers: WorkerManager,
    pub(crate) mirror_targets: Arc<EpochArcSwap<MirrorTargetMap>>,
    pub(in crate::afxdp) forwarding: ForwardingState,
    /// #9803: `update_fabrics` may replace the helper's retained fabric rows
    /// before the next full snapshot arrives. If the replacement changes the
    /// binding-plan half, the next apply must take the full replan path even
    /// when its rows now compare equal to the retained snapshot.
    pub(crate) fabric_plan_replan_required: bool,
    pub(crate) policy_counters: PolicyCounterStore,
    pub(crate) scheduler_lease: Arc<crate::policy::SchedulerHeartbeatLease>,
    /// #19584: shared lock-free GeoIP lookup table handle (`ArcSwap<GeoTable>`),
    /// threaded into `PolicyState` and every compiled `Filter` so live GeoIP DB
    /// reloads update all workers atomically without packet drops or session resets.
    pub(crate) geo_table: crate::geoip::GeoTableHandle,
    /// #2218: per-rule NAT translation hit counters (SNAT/DNAT/static),
    /// owned alongside `policy_counters` and threaded into the
    /// forwarding-state build so parsed rules share its `Arc`s.
    pub(crate) nat_counters: crate::nat::NatCounterStore,
    pub(crate) recent_exceptions: Arc<Mutex<ExceptionEventRing>>,
    pub(crate) recent_session_deltas: Arc<Mutex<VecDeque<SessionDeltaInfo>>>,
    pub(crate) last_resolution: Arc<Mutex<Option<ResolutionEvent>>>,
    pub(in crate::afxdp) validation: ValidationState,
    /// Immutable capture identities and their P-MECH route/policy inventory
    /// are published together on every full or partial RuntimeView update.
    pub(in crate::afxdp) ipsec_tunnel_rows: Arc<IpsecTunnelRows>,
    pub(crate) ipsec_snapshot_generation: u64,
    pub(in crate::afxdp) pmech_inventory: Arc<PMechInventory>,
    pub(crate) runtime_view_publication_generation: u64,
    /// #18603: cached `userspace_ctrl_gen` map fd, last-stamped generation,
    /// and write diagnostics (`ctrl_stamp.rs`).
    pub(crate) ctrl_stamp: ctrl_stamp::CtrlStampState,
    /// PPTP enable-epoch publisher state: last published enabled bit and
    /// the epoch to stamp on the next publish when it flips.
    pub(crate) pptp_last_enabled: Option<bool>,
    pub(crate) pptp_epoch_counter: u64,
    /// #19584: source of `ForwardingState::geoip_epoch`, advanced whenever a
    /// live GeoIP table is swapped so workers invalidate `flow_cache` entries.
    pub(crate) geoip_epoch_counter: u64,
    /// #18534: source of `ForwardingState::publish_epoch`, advanced on every
    /// forwarding publish.
    pub(crate) forwarding_publish_epoch_counter: u64,
    /// #19743: bounded-lifetime snapshot for multi-page `pba_sync_export` so
    /// lower-key expirations or insertions between pages never shift cursors.
    pub(in crate::afxdp) pba_export_snapshot: Option<cgnat::PbaExportSnapshot>,
    /// #19744: accumulated keys for an in-flight multi-chunk authoritative
    /// `pba_sync_import` full-set snapshot (with 30s TTL), pruned only when
    /// `snapshot_end` arrives.
    pub(in crate::afxdp) pba_import_snapshot_seen: Option<cgnat::PbaImportSnapshot>,
    /// #19748: rotating start index across deduplicated CGNAT pool allocators
    /// for `drain_nat_logs` so a busy first pool cannot starve later pools.
    pub(in crate::afxdp) nat_log_drain_cursor: usize,
    /// #19749: bounded-lifetime snapshot for paged `nat_log_interim` export so
    /// large active-block populations never exceed `MAX_CONTROL_RESPONSE_BYTES`
    /// and inter-page churn never skips or duplicates blocks.
    pub(in crate::afxdp) nat_log_interim_snapshot: Option<cgnat::NatLogInterimSnapshot>,
    pub(crate) reconcile_calls: u64,
    /// #2522: count of teardowns that paid the 500ms mlx5 zero-copy
    /// EBUSY quiesce. Bumped only when live workers were torn down AND a
    /// rebind follows (snapshot-apply path); the `no_snapshot` /
    /// shutdown teardown no longer pays (and no longer counts) it. This
    /// is an INTERNAL / test counter — it is read only by the #2522
    /// regression tests and is NOT wired to any gRPC / Prometheus /
    /// status surface. Wiring it into the status surface (a wire change)
    /// is a possible follow-up.
    pub(crate) reconcile_quiesce_count: u64,
    /// #8558: the per-slot TERMINAL bind-failure reasons from the most recent
    /// fail-closed worker bring-up, keyed by binding slot.
    ///
    /// It exists because the fail-closed teardown destroys the diagnostic that
    /// the recovery keyed on. `bring_up_workers`' `BindIncomplete` arm calls
    /// `stop_inner(false)`, which empties `workers.live`; `refresh_bindings`
    /// then routes every now-workerless slot through `zero_unbound_slot`, and
    /// that ends with `binding.last_error.clear()`. So the `"Device or resource
    /// busy"` a bind actually returned was gone from the status the Go manager
    /// polls, and `hasBusyBindingsWedgeLocked`'s `busyErr` term — a substring
    /// match on exactly that field — could never be true. Its only other route
    /// in, `repaired`, needs a forwarding-LIVE (`Ready`) binding, of which a
    /// fail-closed reconcile leaves none. Recovery for the fault it exists for
    /// was unreachable, silently, while looking alive.
    ///
    /// A one-shot restore into `bindings` would not have fixed it: EVERY
    /// control response runs `project_status` -> `refresh_bindings`, so the
    /// ~1 Hz status poll re-erased it within a second, and the Go predicate
    /// requires the wedge to persist 5s before firing. The cause therefore has
    /// to live somewhere the refresh READS, which is what this map is.
    ///
    /// LIFECYCLE — cleared by `stop_inner`, populated only by the
    /// `BindIncomplete` arm immediately after it:
    /// - every snapshot reconcile clears it in `tear_down` and repopulates only
    ///   if this bring-up fails, so it always describes the CURRENT state;
    /// - a `no_snapshot` / disarm / shutdown teardown clears it and never
    ///   repopulates, so a legitimately-unbound slot reports no error;
    /// - a PRE-teardown abort (integrity / mandatory-pin) does not reach
    ///   `stop_inner`, and correctly leaves the previous contents alone — the
    ///   prior workers are still running and the state did not move.
    ///
    /// It can never put an error on a HEALTHY slot: `refresh_bindings` consults
    /// it only on the branch where a slot has NO `live` entry, and a bound slot
    /// always has one.
    pub(crate) last_bind_failures: BTreeMap<u32, String>,
    /// #19442: bounded point-in-time snapshot captures for paged idle/display
    /// persistent-NAT lease exports so continuation pages never re-lock
    /// `PortAllocator::lock_live()`, re-sort, or drift under live churn.
    pub(crate) lease_export_captures: LeaseExportCaptures,
    /// #2522 test seam (per-instance, NOT a process-global): under
    /// `cfg(test)` `tear_down`'s quiesce records its requested duration
    /// here and skips the real `thread::sleep`, so each test asserts
    /// against its OWN coordinator with no cross-test race. Absent from
    /// release builds.
    #[cfg(test)]
    pub(crate) last_quiesce_ms: u64,
    /// #4952 test seam (per-instance, NOT a process-global): under
    /// `cfg(test)`, `bring_up_workers` treats a positive value as N forced
    /// worker-thread spawn failures — it declines to call
    /// `spawn_supervised_worker` and synthesizes the EAGAIN/ENOMEM
    /// `std::io::Error` a real `pthread_create` returns under resource
    /// exhaustion, decrementing the counter for each planned worker. This
    /// exercises the POST-TEARDOWN fail-closed propagation deterministically
    /// (a real spawn failure is not provokable in-process). Always 0 in
    /// release builds; per-instance so parallel tests never race.
    #[cfg(test)]
    pub(crate) force_worker_spawn_fail: u32,
    /// #5143 test seam: force the FIRST `force_worker_bind_incomplete` spawned
    /// workers to report an INCOMPLETE startup bound-slot set (a spawned
    /// worker whose in-thread XSK/UMEM bind failed for one or more planned
    /// bindings but keeps heartbeating). Instead of the real `worker_loop`
    /// (which cannot bind a real XSK in-process), a joinable STUB thread is
    /// spawned that reports a bound set MISSING one planned slot, then
    /// heartbeats until stopped — so the post-spawn readiness barrier's
    /// fail-close + stop/join is unit-verifiable. Distinct from
    /// `force_worker_spawn_fail` (which fails the spawn itself, pre-report).
    /// Always 0 in release builds; per-instance so parallel tests never race.
    #[cfg(test)]
    pub(crate) force_worker_bind_incomplete: u32,
    /// #19312 test seam: override `WORKER_STARTUP_BARRIER_TIMEOUT_NS` on this
    /// coordinator so barrier-timeout tests run in milliseconds rather than
    /// sleeping 10 real seconds. Always absent in release builds.
    #[cfg(test)]
    pub(crate) force_startup_barrier_timeout_ns: Option<u64>,
    /// #19312 test seam: force the FIRST `force_worker_late_ebusy_on_stop`
    /// spawned workers to block inside the real stop-aware EBUSY retry wait
    /// (`wait_for_ebusy_retry`) past the readiness barrier deadline, then
    /// report an explicit EBUSY `WorkerStartupReport` before exiting once
    /// `stop` is signalled. Exercises both stop-aware unblocking and post-join
    /// `startup_report_rx` draining end to end.
    #[cfg(test)]
    pub(crate) force_worker_late_ebusy_on_stop: u32,
    /// #19312 test seam (negative control): force the FIRST
    /// `force_worker_silent_timeout_on_stop` spawned workers to wait until
    /// `stop` and exit WITHOUT sending any `WorkerStartupReport`, pinning that
    /// a truly silent timeout still fabricates no `last_bind_failures` cause.
    #[cfg(test)]
    pub(crate) force_worker_silent_timeout_on_stop: u32,
    /// #6242 test seam: number of worker spawns to let SUCCEED before the
    /// `force_worker_spawn_fail` failure fires. `force_worker_spawn_fail` alone
    /// always fails the FIRST planned worker, so it cannot characterise
    /// PARTIAL-success rollback (workers `0..K-1` launched, worker `K` fails).
    /// With `force_worker_spawn_fail = 1` and `force_worker_spawn_fail_skip = K`
    /// the first `K` workers spawn and the `(K+1)`th fails — proving the #4952
    /// differential preserves the already-launched workers' records. Counts
    /// DOWN as workers are let through; the forced failure only fires once it
    /// reaches 0. Always 0 in release builds; per-instance.
    #[cfg(test)]
    pub(crate) force_worker_spawn_fail_skip: u32,
    /// #6242 test seam: when true, EVERY worker whose spawn is not force-failed
    /// launches a benign STUB thread (reports its FULL planned bound set so the
    /// readiness barrier passes, then heartbeats until stopped) instead of the
    /// real `worker_loop`, which cannot bind a real XSK in-process. Lets a
    /// MULTI-worker test drive partial-success spawn rollback without running
    /// the real dataplane body on the already-launched workers. Always false in
    /// release builds; per-instance.
    #[cfg(test)]
    pub(crate) force_worker_healthy_stub: bool,
    /// #10694 test seam (per-instance, NOT a process-global): when true,
    /// bring_up_workers pins the #10516 SA gate as ready with an empty
    /// baseline (no SAs) and skips the monitor spawn/wait, so spawn-failure
    /// seam tests exercise their subject unprivileged without tearing down
    /// the production gate order. Always false in release builds (the field
    /// does not exist); per-instance so parallel tests never race.
    #[cfg(test)]
    pub(crate) force_ipsec_sa_ready: bool,
    /// #14130 test seam (per-instance, NOT a process-global): when true,
    /// `bring_up_workers` treats the #10516 SA gate as NOT ready without
    /// spawning the monitor, so the `IpsecSaNotReady` unwinding is
    /// unit-verifiable unprivileged. Production retains the mandatory
    /// monitor gate. Always false in release builds.
    #[cfg(test)]
    pub(crate) force_ipsec_sa_not_ready: bool,
    /// #7209: SHARED with the session-domain handle, not copied. The six
    /// tests that set it do so on this struct after construction; a copied
    /// `usize` would leave the handle reading 0, so every cap assertion would
    /// silently measure the production formula instead of the override — a
    /// test seam that stops seaming without failing.
    /// #5674 test seam (per-instance, NOT a process-global): when nonzero,
    /// `synced_import_cap()` treats this as a small per-table local-admission
    /// ceiling and derives the shared-map ENTRY cap as 3x: N local rows plus
    /// 2N peer forward/reverse rows. This substitutes for
    /// `REPLICATED_NODE_SESSION_CEILING` only in test builds and lets admission
    /// tests reach the boundary without inserting 131072 entries.
    /// Always 0 in release builds; per-instance so parallel tests never race.
    #[cfg(test)]
    pub(crate) synced_import_cap_override: Arc<std::sync::atomic::AtomicUsize>,
    /// #5166 test seam (per-instance, NOT a process-global): under
    /// `cfg(test)`, `refresh_runtime_snapshot_inner` records a clone of the
    /// `cos.owner_worker_by_queue` map here at the exact instant just before
    /// it makes the new `ForwardingState` worker-visible (the `ha.runtime`
    /// store). The ordering-regression test asserts this snapshot already
    /// reflects the new generation's queues — i.e. the CoS maps are published
    /// BEFORE forwarding. Reverting the #5166 reorder captures the stale map
    /// and the test goes RED. Absent from release builds; per-instance so
    /// parallel tests never race.
    #[cfg(test)]
    pub(crate) cos_owner_at_forwarding_publish: Option<BTreeMap<(i32, u8), u32>>,
    /// #19034 test seam (Codex review F6-1, absent from release builds): a
    /// barrier the snapshot refresh calls right after its early neighbor
    /// rotation (rows removed, changed shards bumped) and BEFORE it publishes
    /// the new view. A cell captures there the epoch snapshot a worker tick
    /// would take at that moment, while the published view is still the old
    /// one.
    #[cfg(test)]
    pub(crate) after_neighbor_rotation_19034:
        Option<Box<dyn FnMut(&crate::afxdp::ShardedNeighborMap) + Send + Sync>>,
    /// #6592 test seam (per-instance, NOT a process-global), inherited from
    /// the #6291 `validation_at_forwarding_publish` it replaces. Under
    /// `cfg(test)`, `publish_runtime_view` records the coordinator's INTENDED
    /// pair — `(self.validation, the ForwardingState it is about to publish)`
    /// — plus the still-worker-visible PREVIOUS `RuntimeView`, at the exact
    /// instant just before the view store.
    ///
    /// Two things are asserted from it (`coordinator/tests.rs`):
    /// - The intended pair EQUALS the pair a worker then observes. A publish
    ///   site that built its view from a stale validation (or that published
    ///   forwarding through some path other than this choke point) goes RED.
    /// - The retained previous view is NOT the post-publish view. That makes
    ///   the seam PROVE ITS OWN POSITION: hoisting the store above this
    ///   capture — which would let the first assert pass vacuously by reading
    ///   an already-published view — goes RED too. It retains an `Arc` rather
    ///   than a raw pointer deliberately: dropping it would let the next
    ///   `Arc::new` reuse the freed address and fool `ptr_eq`.
    ///
    /// Absent from release builds; per-instance so parallel tests never race.
    #[cfg(test)]
    pub(in crate::afxdp) runtime_view_at_publish: Option<(Arc<RuntimeView>, Arc<RuntimeView>)>,
    /// #6593: every worker-visible sibling structure that MUST be published
    /// before the runtime view, captured at the instant just before the view
    /// store. See `PrePublishSiblings` for the invariant and why it retains
    /// `Arc`s. Absent from release builds; per-instance so parallel tests
    /// never race.
    #[cfg(test)]
    pub(in crate::afxdp) prepublish_siblings: Option<PrePublishSiblings>,
    /// #6244: typed reconcile progress + failure identity. Replaces the
    /// former free-form `String` side-channel; the legacy operator string is
    /// rendered only at the `reconcile_debug` / `debug_reconcile_stage` wire
    /// boundary and inside `ReconcileError`'s `Display`. Written on the cold
    /// reconcile / status boundary, read at ~1 Hz status polls — never on the
    /// packet path.
    pub(crate) last_reconcile_stage: ReconcileStage,
    pub(crate) poll_mode: crate::PollMode,
    pub(crate) event_stream: Option<crate::event_stream::EventStreamSender>,
    /// #18792: live mirror of `event_stream.worker_handle()` shared with
    /// `SessionDomain` so off-lock paths (`ClearSessions`, `delete_policy_batch`,
    /// `SharedSessionSweeper`) can emit HA Close / `RT_FLOW SESSION_CLOSE`.
    pub(in crate::afxdp) event_stream_handle:
        Arc<arc_swap::ArcSwapOption<crate::event_stream::EventStreamWorkerHandle>>,
    pub(crate) cos_owner_worker_by_queue: BTreeMap<(i32, u8), u32>,
    /// Monotonic timestamp (secs) of the last HA flow cache flush (#312).
    pub(crate) last_cache_flush_at: Arc<AtomicU64>,
    /// Per-RG epoch counters for O(1) flow cache invalidation on demotion.
    /// Shared with all worker threads; bumped atomically on demotion/activation.
    pub(crate) rg_epochs: Arc<[AtomicU32; MAX_RG_EPOCHS]>,
    /// #18641 (B1): single FIFO background executor for deferred RG-activation
    /// `WorkerCommand::PrewarmKeys` fan-out. Joined on `stop_inner` and `Drop`.
    pub(in crate::afxdp) deferred_prewarm: crate::afxdp::ha::DeferredPrewarmExecutor,
    /// #18792 (Component 4): budgeted 1 Hz background sweeper (`xpf-shared-gc`)
    /// for un-materialized shared sessions. Joined on `stop_inner` and `Drop`.
    pub(in crate::afxdp) shared_sweeper: crate::afxdp::ha::SharedSessionSweeper,
    /// #19241: node-shared lock-free SYN-cookie validated-client whitelist.
    pub(crate) syn_cookie_validated: Arc<crate::screen::SynCookieValidatedCache>,
    /// #19241: authoritative per-zone SYN-cookie profile generation tracker.
    pub(in crate::afxdp) syn_cookie_profile_gens: crate::screen::SynCookieProfileGenTracker,
    /// #19586: shared AF_XDP capture, stage-trace, and cycle-profiler hub.
    pub(crate) observability: Arc<ObservabilityHub>,
    /// #19578: native Tailscale AF_XDP fast-path runtime & DISCO-priority punt queue.
    pub(crate) tailscale: Arc<crate::afxdp::tailscale::TailscaleRuntime>,
    // #6242: the former horizontal per-worker owners `worker_panics` (#925),
    // `worker_exception_rings` and `worker_last_resolution` (#5289) — three
    // `BTreeMap<u32, Arc<...>>` keyed by `worker_id` in parallel with
    // `WorkerManager.handles` — are consolidated into
    // `WorkerManager.records: BTreeMap<u32, WorkerRuntimeRecord>`. One worker's
    // panic slot + exception ring + last-resolution slot now live on its
    // record (`rec.panic` / `rec.exception_ring` / `rec.last_resolution`),
    // registered and rolled back as a single unit alongside its handle.
}

impl Coordinator {
    pub fn new() -> Self {
        // #7209: the shared parts are bound to locals first so the
        // session-domain handle can be built from the SAME values the struct
        // takes. Building it here rather than on demand is what makes it a
        // handle onto live state: none of these six is ever REASSIGNED on the
        // coordinator (checked — zero `self.<field> = ` sites for each), only
        // mutated through its own interior synchronization, so a handle taken
        // at construction observes every later change.
        let bpf_maps = Arc::new(ArcSwap::from_pointee(BpfMaps::default()));
        let ha = HaState::new();
        let wg_uncovered_queues = Arc::new(EpochArcSwap::from_pointee(BTreeMap::new()));
        let tailscale = Arc::new(
            crate::afxdp::tailscale::TailscaleRuntime::new(
                Arc::clone(&ha.rg_runtime),
                Arc::clone(&wg_uncovered_queues),
            )
            .with_runtime_view(ha.runtime_reader()),
        );
        let neighbors = NeighborManager::new();
        let mut forwarding = ForwardingState::default();
        forwarding.ipsec_sa = neighbors.ipsec_sa_monitor.store.clone();
        let lb = Arc::new(crate::lb::LbEngine::new());
        forwarding.lb = Some(lb.clone());
        let pktio = Arc::new(crate::pktio::runtime::PktIoRuntime::new());
        forwarding.pktio = Some(pktio.clone());
        let forwarding_groups = Arc::new(crate::forwarding_groups::ForwardingGroupEngine::new());
        forwarding.forwarding_groups = forwarding_groups.clone();
        forwarding.tailscale = Arc::clone(&tailscale);
        let sessions = Arc::new(SessionManager::new());
        let workers = WorkerManager::new();
        #[cfg(test)]
        let synced_import_cap_override = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let steering_owners = Arc::new(crate::afxdp::bpf_map::SteeringRowOwners::default());
        let rg_epochs = Arc::new(std::array::from_fn(|_| AtomicU32::new(0)));
        let event_stream_handle = Arc::new(arc_swap::ArcSwapOption::new(None));
        let recent_session_deltas = Arc::new(Mutex::new(VecDeque::with_capacity(
            MAX_RECENT_SESSION_DELTAS,
        )));
        // #19147: every removal of a shared entry, and every wholesale clear,
        // releases the coordinator's steering claims through the shared store.
        sessions
            .owner_rg_indexes
            .attach_coordinator_steering(Arc::clone(&steering_owners), Arc::clone(&bpf_maps));
        let session_domain = crate::afxdp::SessionDomain::new(
            &sessions,
            &workers,
            &ha,
            &neighbors,
            &bpf_maps,
            &steering_owners,
            &rg_epochs,
            &event_stream_handle,
            &recent_session_deltas,
            #[cfg(test)]
            &synced_import_cap_override,
        );
        let reinject_core = crate::slowpath_reinject_9506::ReinjectCore::new_shared();
        let reinject_target = Arc::new(arc_swap::ArcSwapOption::new(None));
        Self {
            session_domain,
            steering_owners,
            bpf_maps,
            reinject_core,
            forwarding_groups,
            reinject_target,
            slow_path: None,
            local_tunnel_deliveries: Arc::new(ArcSwap::from_pointee(BTreeMap::new())),
            wg_uncovered_queues,
            tunnel_sources: tunnel_registry::TunnelThreadRegistry::new(),
            wg_control_threads: tunnel_registry::TunnelThreadRegistry::new(),
            last_slow_path_status: SlowPathStatus::default(),
            last_slow_path_delegated_status: SlowPathStatus::default(),
            last_s5_reinject_status: None,
            last_slow_path_mtu_reconciled: 0,
            ha,
            cos: SharedCoSState::new(),
            neighbors,
            lb,
            pktio,
            gre_seq_cache: crate::afxdp::types::GreSeqCache::new(),
            pinned_flow_worker_map: Mutex::new(None),
            sessions,
            forwarding,
            fabric_plan_replan_required: false,
            policy_counters: PolicyCounterStore::default(),
            scheduler_lease: Arc::new(crate::policy::SchedulerHeartbeatLease::default()),
            geo_table: crate::geoip::GeoTableHandle::new(),
            ike_exchanges: Arc::new(crate::afxdp::forwarding::IkeExchangeTable::new()),
            pptp_control: Arc::new(crate::session::pptp_control::PptpControlInbox::default()),
            workers,
            mirror_targets: Arc::new(EpochArcSwap::from_pointee(MirrorTargetMap::default())),
            nat_counters: crate::nat::NatCounterStore::default(),
            recent_exceptions: Arc::new(Mutex::new(ExceptionEventRing::new())),
            recent_session_deltas,
            last_resolution: Arc::new(Mutex::new(None)),
            validation: ValidationState::default(),
            ipsec_tunnel_rows: Arc::new(IpsecTunnelRows::default()),
            ipsec_snapshot_generation: 0,
            pmech_inventory: Arc::new(PMechInventory::default()),
            runtime_view_publication_generation: 0,
            ctrl_stamp: ctrl_stamp::CtrlStampState::default(),
            pptp_last_enabled: None,
            pptp_epoch_counter: 0,
            geoip_epoch_counter: 0,
            forwarding_publish_epoch_counter: 0,
            pba_export_snapshot: None,
            pba_import_snapshot_seen: None,
            nat_log_drain_cursor: 0,
            nat_log_interim_snapshot: None,
            reconcile_calls: 0,
            reconcile_quiesce_count: 0,
            last_bind_failures: BTreeMap::new(),
            lease_export_captures: LeaseExportCaptures::default(),
            tailscale,
            #[cfg(test)]
            last_quiesce_ms: 0,
            #[cfg(test)]
            force_worker_spawn_fail: 0,
            #[cfg(test)]
            force_worker_bind_incomplete: 0,
            #[cfg(test)]
            force_startup_barrier_timeout_ns: None,
            #[cfg(test)]
            force_worker_late_ebusy_on_stop: 0,
            #[cfg(test)]
            force_worker_silent_timeout_on_stop: 0,
            #[cfg(test)]
            force_worker_spawn_fail_skip: 0,
            #[cfg(test)]
            force_worker_healthy_stub: false,
            #[cfg(test)]
            force_ipsec_sa_ready: false,
            #[cfg(test)]
            force_ipsec_sa_not_ready: false,
            #[cfg(test)]
            synced_import_cap_override: Arc::clone(&synced_import_cap_override),
            #[cfg(test)]
            cos_owner_at_forwarding_publish: None,
            #[cfg(test)]
            after_neighbor_rotation_19034: None,
            #[cfg(test)]
            runtime_view_at_publish: None,
            #[cfg(test)]
            prepublish_siblings: None,
            last_reconcile_stage: ReconcileStage::Idle,
            poll_mode: crate::PollMode::BusyPoll,
            event_stream: None,
            event_stream_handle,
            cos_owner_worker_by_queue: BTreeMap::new(),
            last_cache_flush_at: Arc::new(AtomicU64::new(0)),
            rg_epochs,
            deferred_prewarm: crate::afxdp::ha::DeferredPrewarmExecutor::new(),
            shared_sweeper: crate::afxdp::ha::SharedSessionSweeper::new(),
            syn_cookie_validated: Arc::new(crate::screen::SynCookieValidatedCache::default()),
            syn_cookie_profile_gens: crate::screen::SynCookieProfileGenTracker::default(),
            observability: Arc::new(ObservabilityHub::new()),
            // #6242: per-worker panic / exception-ring / last-resolution slots
            // now live on `WorkerManager.records` (initialised by
            // `WorkerManager::new`), not on three sibling Coordinator maps.
        }
    }

    pub(crate) fn publish_reinject_target(&self) {
        self.reinject_target.store(self.slow_path.clone());
    }

    pub fn stop(&mut self) {
        self.stop_inner(true);
        // #6244: an explicit stop records the terminal lifecycle stage (the
        // "stopped" write moved out of `stop_inner`, which is also called
        // mid-reconcile where the caller sets its own stage).
        self.last_reconcile_stage = ReconcileStage::Stopped;
        // NOTE: Do NOT tear down event_stream here. The event stream must
        // survive across XSK bind/unbind cycles (e.g. when forwarding_armed
        // is temporarily false during startup). Use stop_with_event_stream()
        // for final process shutdown.
    }

    /// Full shutdown including the event stream. Called only on process exit.
    pub fn stop_with_event_stream(&mut self) {
        self.stop_inner(true);
        // #6244: explicit stop -> terminal lifecycle stage (see `stop`).
        self.last_reconcile_stage = ReconcileStage::Stopped;
        if let Some(mut es) = self.event_stream.take() {
            self.event_stream_handle.store(None);
            es.stop();
        }
    }

    /// #14677: stop workers for a link DOWN/UP cycle (`stop_workers`,
    /// driven by Go `PrepareLinkCycle`) while preserving the state the
    /// subsequent `rebind` (`NotifyLinkCycle`) must replay/migrate:
    /// `sessions.synced`/`nat`/`forward_wire`/`owner_rg_indexes`
    /// (`clear_synced_state=false`), plus `forwarding` and `validation`.
    ///
    /// Restoring `forwarding` is not cosmetic. Without preservation,
    /// `stop_inner` defaults `forwarding` — discarding the
    /// `PortAllocator` instances (persistent-NAT leases in
    /// `persistent_by_source`, live flow records) and the
    /// `tunnel_endpoints` baseline. The following `rebind` ->
    /// `reconcile` builds its new forwarding with
    /// `previous = Some(&coord.forwarding)` for allocator reuse and
    /// captures `tunnel_owners`/`snapshot_was_installed` in `tear_down`
    /// BEFORE its own `stop_inner(false)`; a defaulted forwarding makes
    /// both see an empty baseline (no allocator carry-over, remap purge
    /// blind). Preserving the struct across the worker stop keeps those
    /// baselines intact until `tear_down` captures them.
    ///
    /// #16549: the original forwarding must stay INSTALLED while
    /// `stop_inner` joins workers and runs `retire_worker_holders`,
    /// because that retirement walks `self.forwarding`'s allocators and
    /// spends each worker's one-shot `holders_retired` CAS. Taking the
    /// forwarding out with `mem::take` first would walk a default
    /// (empty) allocator set, spend the CAS, and leave the joined
    /// workers' holder bits set on the preserved allocators — pool
    /// ports held until a later same-id stop, or durably after a plan
    /// shrink. Cloning (the collections hold `Arc`s / shared stores, so
    /// this is cheap on this teardown-only path) and reinstalling the
    /// clone after `stop_inner` defaults `self.forwarding` keeps
    /// retirement aimed at the same allocator instances the preserved
    /// forwarding (and the later rebuild, via `previous`) will reuse —
    /// no leak, no double-free.
    ///
    /// `validation` is preserved for the same reason: `tear_down`
    /// captures `snapshot_was_installed` from it, and defaulting it
    /// would blind the tunnel-owner remap purge in `apply_snapshot`.
    ///
    /// The event stream is NOT torn down (same as `stop`): it must
    /// survive XSK bind/unbind cycles.
    fn stop_preserving_forwarding_inner(&mut self) {
        // Clone the Arc-shared forwarding state (collections hold Arcs /
        // shared stores; this is the teardown-only path) and keep the
        // ORIGINAL installed while stop_inner joins workers and retires
        // their NAT holders against its allocators. stop_inner defaults
        // self.forwarding and clears manager_keys at the end; reinstall the
        // clone (same allocator Arcs, now with departed holders retired) and
        // its matching manager_keys afterwards (#19233).
        let preserved_forwarding = self.forwarding.clone();
        let preserved_validation = self.validation;
        let preserved_manager_keys =
            crate::sync_util::lock_tolerant(&self.neighbors.manager_keys).clone();
        self.stop_inner(false);
        self.forwarding = preserved_forwarding;
        self.validation = preserved_validation;
        self.neighbors.replace_manager_keys(preserved_manager_keys);
        // #18603 (Seat 2 B2): workers are stopped and `stop_inner` dropped the
        // cached `ctrl_gen` fd; this preserving publish exists solely for the
        // next reconcile/rebind baseline and must never stamp `ctrl_gen` (in
        // production OR under `test_io`).
        let prev_suppress = self.ctrl_stamp.set_suppress_stamping(true);
        self.publish_runtime_view();
        self.ctrl_stamp.set_suppress_stamping(prev_suppress);
    }

    /// #15950: bring-up failure rollback that stops workers (so none forward
    /// the rejected snapshot) but preserves forwarding/validation, like
    /// stop_for_link_cycle, so a retry builds with previous = the new
    /// generation (allocator/WG/counter carry) instead of a default.
    pub(crate) fn resolve_forwarding_ifindex(&self, name: &str) -> Option<i32> {
        resolve_forwarding_ifindex_in_state(&self.forwarding, name)
    }

    /// Reports whether `ifindex` has a usable forwarding egress table entry or
    /// native tunnel endpoint (#19646).
    pub(crate) fn has_forwarding_egress_ifindex(&self, ifindex: i32) -> bool {
        has_forwarding_egress_in_state(&self.forwarding, ifindex)
    }

    pub(crate) fn stop_preserving_forwarding(&mut self) {
        self.stop_preserving_forwarding_inner();
    }

    pub fn stop_for_link_cycle(&mut self) {
        self.stop_preserving_forwarding_inner();
        self.last_reconcile_stage = ReconcileStage::Stopped;
    }

    /// Start the event stream sender. The I/O thread connects to the daemon
    /// listener at `socket_path` and pushes binary-framed session events.
    pub fn start_event_stream(&mut self, socket_path: &str) {
        let sender = crate::event_stream::EventStreamSender::new(socket_path);
        self.event_stream_handle
            .store(Some(Arc::new(sender.worker_handle())));
        self.event_stream = Some(sender);
    }

    /// #18792: O(1) entry count in `ShardedSharedSessions` for status reporting.
    pub fn shared_sessions_len(&self) -> usize {
        self.sessions.synced.len()
    }

    /// #18792: deterministic full-table `SharedSessionSweeper` pass at `now_ns`.
    #[cfg(test)]
    pub fn sweep_shared_sessions_once_at(
        &self,
        now_ns: u64,
    ) -> crate::afxdp::ha::SharedSweepReport {
        // Keep `event_stream_handle` synced if a test assigned `self.event_stream`
        // directly without calling `start_event_stream`.
        if self.event_stream_handle.load().is_none()
            && let Some(es) = self.event_stream.as_ref()
        {
            self.event_stream_handle
                .store(Some(Arc::new(es.worker_handle())));
        }
        crate::afxdp::ha::sweep_shared_sessions_once_at(&self.session_domain, now_ns)
    }

    /// #18792 (P4): stamp `NatHolder::SharedAuthority` (preserving persistent
    /// holds) on every preserved forward NAT entry in `self.sessions.synced`
    /// BEFORE retiring worker NAT holder bits across worker respawn, so
    /// preserved local and synced NAT ports remain pinned while workers are
    /// torn down and re-spawned.
    fn stamp_shared_authority_on_preserved_forwards(&self) {
        let mut forwards: Vec<SyncedSessionEntry> = Vec::new();
        self.sessions.synced.for_each_shard(|_, shard| {
            for entry in shard.values() {
                if entry.metadata.is_reverse {
                    continue;
                }
                if crate::session::is_forward_wire_alias(&entry.key, entry.decision.nat) {
                    continue;
                }
                if entry.decision.nat.nat64 || entry.decision.nat.rewrite_src.is_some() {
                    forwards.push(entry.clone());
                }
            }
        });
        if forwards.is_empty() {
            return;
        }
        let now_ns = monotonic_nanos();
        for entry in &forwards {
            if !entry.decision.nat.nat64 && entry.decision.nat.rewrite_src.is_some() {
                let zones = crate::afxdp::session_glue::synced_source_nat_zone_pair(
                    &self.forwarding,
                    &entry.metadata,
                );
                let domains = crate::nat::SyncedSourceNatDomains {
                    source_nat_static: entry.source_nat_static,
                    static_externals: self.forwarding.static_nat.external_identities(),
                    nptv6_externals: Some(self.forwarding.nptv6.externals_slice()),
                };
                let _ = crate::nat::reserve_synced_source_nat_allocation_shared_authority_preserving_persistent_hold(
                    &self.forwarding.iface_nat_allocators,
                    &self.forwarding.source_nat_rules,
                    &entry.key,
                    entry.decision.nat,
                    false,
                    zones,
                    now_ns,
                    domains,
                );
            }
            if entry.decision.nat.nat64 {
                let _ = crate::nat64::reserve_synced_nat64_allocation_shared_authority(
                    &self.forwarding.nat64,
                    &entry.key,
                    entry.decision.nat,
                    false,
                    now_ns,
                );
            }
        }
    }

    /// Get a lightweight handle for worker threads to push events.
    pub fn event_stream_worker_handle(
        &self,
    ) -> Option<crate::event_stream::EventStreamWorkerHandle> {
        self.event_stream.as_ref().map(|es| es.worker_handle())
    }

    /// Event stream statistics for status reporting.
    pub fn event_stream_stats(&self) -> Option<crate::event_stream::EventStreamStats> {
        self.event_stream.as_ref().map(|es| es.stats())
    }

    pub fn dynamic_neighbors_ref(&self) -> &Arc<ShardedNeighborMap> {
        &self.neighbors.dynamic
    }

    /// #16555 (test): the live static neighbor MAC for a key, so
    /// server-level cells can assert the fenced binding without
    /// reaching into `ForwardingState`'s private table.
    #[cfg(test)]
    pub(crate) fn static_neighbor_mac_for_test(&self, ifindex: i32, ip: IpAddr) -> Option<[u8; 6]> {
        self.forwarding.neighbors.get(&(ifindex, ip)).map(|e| e.mac)
    }

    /// #16555 / #19231: the fenced static neighbor table as `NeighborSnapshot`
    /// rows, for storing the ACCEPTED set (not the raw kernel mirror)
    /// into `guard.snapshot.neighbors`. Only the MAC is taken from the
    /// live `self.forwarding.neighbors` after a mirror apply, so a MAC
    /// the fence refused never enters the stored snapshot that rebind /
    /// arm rebuild from; every other field (including the raw `state`
    /// string, e.g. `REACHABLE` vs `reachable`) is preserved verbatim
    /// so an unchanged accepted set still compares equal and does not
    /// churn the persisted state file (#12195).
    ///
    /// #19231: if a `replace=true` mirror omitted a previously-stored row
    /// whose kernel entry failed/GC'd for a refused differing MAC while the
    /// live `self.forwarding.neighbors` retained `G`, carry that retained row
    /// forward from `prior_stored` so a subsequent rebind/arm cannot drop `G`.
    pub(crate) fn fenced_neighbor_snapshots(
        &self,
        raw: &[crate::NeighborSnapshot],
        prior_stored: &[crate::NeighborSnapshot],
    ) -> Vec<crate::NeighborSnapshot> {
        let mut present: FastSet<(i32, IpAddr)> = FastSet::default();
        let mut out: Vec<crate::NeighborSnapshot> = raw
            .iter()
            .filter_map(|neigh| {
                if neigh.ifindex <= 0 {
                    return None;
                }
                let ip = neigh.ip.parse::<IpAddr>().ok()?;
                let key = (neigh.ifindex, ip);
                let entry = self.forwarding.neighbors.get(&key)?;
                present.insert(key);
                let mut cloned = neigh.clone();
                cloned.mac = super::format_mac(entry.mac);
                Some(cloned)
            })
            .collect();
        for prior in prior_stored {
            if prior.ifindex <= 0 {
                continue;
            }
            let Ok(ip) = prior.ip.parse::<IpAddr>() else {
                continue;
            };
            let key = (prior.ifindex, ip);
            if present.contains(&key) {
                continue;
            }
            if let Some(entry) = self.forwarding.neighbors.get(&key)
                && self
                    .neighbors
                    .dynamic
                    .is_kernel_diverged_for_held(&key, entry.mac)
            {
                present.insert(key);
                let mut cloned = prior.clone();
                cloned.mac = super::format_mac(entry.mac);
                out.push(cloned);
            }
        }
        out
    }

    /// #16555 / #19231: rewrite a snapshot's neighbor rows to the fenced MACs
    /// of the CURRENT live forwarding state, and carry forward any omitted
    /// or unusable diverged rows from `prior_stored` that remain retained in
    /// live `self.forwarding.neighbors`. Returns true when any row changed.
    pub(crate) fn fence_snapshot_neighbors(
        &self,
        snapshot: &mut crate::ConfigSnapshot,
        prior_stored: Option<&[crate::NeighborSnapshot]>,
    ) -> bool {
        let dynamic: &crate::afxdp::ShardedNeighborMap = &self.neighbors.dynamic;
        let mut changed = false;
        let mut usable_keys: FastSet<(i32, IpAddr)> = FastSet::default();
        let mut replace_unusable: Vec<(usize, (i32, IpAddr), [u8; 6])> = Vec::new();
        for (idx, neigh) in snapshot.neighbors.iter_mut().enumerate() {
            if neigh.ifindex <= 0 {
                continue;
            }
            let Ok(ip) = neigh.ip.parse::<IpAddr>() else {
                continue;
            };
            let key = (neigh.ifindex, ip);
            let usable = crate::afxdp::forwarding::classify_neighbor_state(&neigh.state)
                == crate::afxdp::forwarding::NeighborStateClass::Usable;
            if !usable {
                if !self.forwarding.parity.is_permanent_neighbor(&key)
                    && let Some(entry) = self.forwarding.neighbors.get(&key)
                    && dynamic.is_kernel_diverged_for_held(&key, entry.mac)
                {
                    replace_unusable.push((idx, key, entry.mac));
                }
                continue;
            }
            let Some(candidate) = crate::afxdp::parse_mac_str(&neigh.mac) else {
                continue;
            };
            usable_keys.insert(key);
            let permanent = neigh
                .state
                .split('|')
                .any(|token| token.trim().eq_ignore_ascii_case("permanent"));
            let fenced = crate::afxdp::forwarding_build::fenced_neighbor_mac_for_snapshot(
                Some(&self.forwarding),
                Some(dynamic),
                key,
                candidate,
                permanent,
            );
            if fenced != candidate {
                neigh.mac = super::format_mac(fenced);
                changed = true;
            }
        }
        if !replace_unusable.is_empty() {
            for (idx, key, live_mac) in replace_unusable {
                if usable_keys.contains(&key) {
                    continue;
                }
                if let Some(prior) = prior_stored.and_then(|rows| {
                    rows.iter().find(|r| {
                        r.ifindex == key.0
                            && r.ip.parse::<IpAddr>().ok() == Some(key.1)
                            && crate::afxdp::forwarding::classify_neighbor_state(&r.state)
                                == crate::afxdp::forwarding::NeighborStateClass::Usable
                    })
                }) {
                    let mut cloned = prior.clone();
                    cloned.mac = super::format_mac(live_mac);
                    snapshot.neighbors[idx] = cloned;
                } else {
                    snapshot.neighbors[idx].state = "reachable".to_string();
                    snapshot.neighbors[idx].mac = super::format_mac(live_mac);
                }
                usable_keys.insert(key);
                changed = true;
            }
        }
        if let Some(prior_rows) = prior_stored {
            for prior in prior_rows {
                if prior.ifindex <= 0
                    || crate::afxdp::forwarding::classify_neighbor_state(&prior.state)
                        != crate::afxdp::forwarding::NeighborStateClass::Usable
                {
                    continue;
                }
                let Ok(ip) = prior.ip.parse::<IpAddr>() else {
                    continue;
                };
                let key = (prior.ifindex, ip);
                if usable_keys.contains(&key) {
                    continue;
                }
                if let Some(entry) = self.forwarding.neighbors.get(&key)
                    && !self.forwarding.parity.is_permanent_neighbor(&key)
                    && dynamic.is_kernel_diverged_for_held(&key, entry.mac)
                {
                    usable_keys.insert(key);
                    let mut cloned = prior.clone();
                    cloned.mac = super::format_mac(entry.mac);
                    snapshot.neighbors.push(cloned);
                    changed = true;
                }
            }
        }
        changed
    }

    /// #919: zone name → ID lookup, used by main.rs's
    /// `build_synced_session_entry` to translate legacy
    /// `SessionSyncRequest.ingress_zone` strings to u32 IDs when
    /// older peers don't populate the new ID fields.
    /// #7209: the session-domain handle — a cloneable, lock-free view of
    /// everything the peer-synced import path touches.
    ///
    /// Handed to the session-socket thread at startup so `sync_session` is
    /// served without the `ServerState` mutex, which `apply_snapshot` holds
    /// across a 10 s readiness barrier, a 500 ms teardown quiesce, worker
    /// `join()`s and BPF map-pin opens — past the 3 s round-trip budget Go
    /// gives it, and #5380 aborts the rest of a bulk batch on the first such
    /// failure.
    #[inline]
    pub(crate) fn session_domain(&self) -> &crate::afxdp::SessionDomain {
        &self.session_domain
    }

    #[cfg(test)]
    pub(crate) fn coalesce_wg_inner_batch_with_worker(
        &self,
        worker_gro: &mut crate::pktio::runtime::WorkerTunnelGro,
        inner_packets: Vec<crate::pktio::PktBuf>,
        out: &mut Vec<crate::pktio::PktBuf>,
    ) {
        crate::afxdp::wg::decap::coalesce_wg_inner_batch_with_worker(
            &self.forwarding,
            worker_gro,
            inner_packets,
            out,
        )
    }

    /// #7209: the peer-synced import verbs, delegated to the session-domain
    /// handle that now owns them.
    ///
    /// These are thin on purpose. The implementations moved to `SessionDomain`
    /// so the session socket can drive them without the `ServerState` mutex;
    /// keeping the coordinator's own surface pointed at the SAME code — rather
    /// than leaving a second copy behind — is what stops the 87 existing call
    /// sites from quietly becoming tests of a decommissioned path.
    pub fn upsert_synced_session(
        &self,
        entry: crate::afxdp::SyncedSessionEntry,
    ) -> crate::afxdp::SyncedImportOutcome {
        self.session_domain.upsert_synced_session(entry)
    }

    /// See [`Coordinator::upsert_synced_session`].
    pub fn synced_session_contains(&self, key: &crate::session::SessionKey) -> bool {
        self.session_domain.synced_session_contains(key)
    }

    /// See [`Coordinator::upsert_synced_session`].
    pub fn delete_synced_session(
        &self,
        key: crate::session::SessionKey,
        forward_only: bool,
    ) -> crate::afxdp::SyncedDeleteOutcome {
        self.session_domain.delete_synced_session(key, forward_only)
    }

    /// See [`Coordinator::upsert_synced_session`].
    pub fn delete_synced_session_gen(
        &self,
        key: crate::session::SessionKey,
        delete_gen: u64,
        forward_only: bool,
    ) -> crate::afxdp::SyncedDeleteOutcome {
        self.session_domain
            .delete_synced_session_gen(key, delete_gen, forward_only)
    }

    /// See [`Coordinator::upsert_synced_session`].
    pub(in crate::afxdp) fn synced_import_cap_for(&self) -> usize {
        self.session_domain.synced_import_cap_for()
    }

    /// See [`Coordinator::upsert_synced_session`].
    #[cfg(test)]
    pub(crate) fn test_install_local_forward_session(&self, idx: u16) {
        self.session_domain.test_install_local_forward_session(idx)
    }

    pub fn zone_name_to_id_ref(&self) -> &FxHashMap<String, u32> {
        &self.forwarding.zone_name_to_id
    }

    /// Apply an authoritative manager-neighbor push from the Go control
    /// plane. Returns `true` if the push was applied, `false` if it was
    /// FENCED as a stale / reordered replace (#6034).
    ///
    /// `generation` is the monotonically increasing replace generation the
    /// Go manager stamps on each `update_neighbors` message. When non-zero,
    /// a replace whose generation is <= the last applied one is rejected
    /// WITHOUT touching the table — this guards against an out-of-order or
    /// duplicated delivery clobbering a newer table (defense-in-depth; the
    /// synchronous single control socket does not itself reorder). A
    /// generation of 0 means an unversioned (pre-#6034) sender and is always
    /// applied without advancing the fence, for backward compatibility.
    /// #18621 / #20857: install peer-synced standby RETH neighbor hints into
    /// `dynamic_neighbors` for standby RGs only. Refuses standalone mode
    /// (`ha_state.is_empty()`), `rg <= 0`, any locally active RG, directed
    /// broadcasts, non-unicast IPs/MACs, and ifindexes outside the accepted
    /// standby RGs. Never touches `self.forwarding.neighbors` or locally
    /// confirmed entries.
    ///
    /// When `rg_ttl_ms` is empty (fresh peer observation), entries receive the
    /// full `PEER_SYNCED_NEIGHBOR_MAX_AGE_NS` (90 s) lifetime. When `rg_ttl_ms`
    /// is non-empty (cache replay), each `rg_ids[i]` is bounded by its
    /// positional remaining TTL in milliseconds (clamped to `<= 90 s`, never
    /// extending an existing entry's deadline; `0` prunes without reinstalling).
    pub fn apply_standby_neighbors_with_ttls(
        &self,
        rg_ids: &[i32],
        rg_ttl_ms: &[u64],
        neighbors: &[(i32, IpAddr, NeighborEntry)],
    ) -> usize {
        self.apply_standby_neighbors_with_ttls_at(rg_ids, rg_ttl_ms, neighbors, monotonic_nanos())
    }

    #[cfg(test)]
    pub(crate) fn apply_standby_neighbors_at(
        &self,
        rg_ids: &[i32],
        neighbors: &[(i32, IpAddr, NeighborEntry)],
        now_ns: u64,
    ) -> usize {
        self.apply_standby_neighbors_with_ttls_at(rg_ids, &[], neighbors, now_ns)
    }

    pub(crate) fn apply_standby_neighbors_with_ttls_at(
        &self,
        rg_ids: &[i32],
        rg_ttl_ms: &[u64],
        neighbors: &[(i32, IpAddr, NeighborEntry)],
        now_ns: u64,
    ) -> usize {
        let ha_state = self.ha.rg_runtime.load();
        if ha_state.is_empty() {
            return 0;
        }
        let now_secs = now_ns / 1_000_000_000;
        let is_replay = !rg_ttl_ms.is_empty();
        let mut allowed_rgs: FastSet<i32> = FastSet::default();
        let mut replay_ttl_by_rg: FastMap<i32, u64> = FastMap::default();
        for (idx, &rg_id) in rg_ids.iter().enumerate() {
            if rg_id <= 0 {
                continue;
            }
            let Some(group) = ha_state.get(&rg_id) else {
                continue;
            };
            if group.active || group.is_forwarding_active(now_secs) {
                continue;
            }
            allowed_rgs.insert(rg_id);
            if is_replay {
                let ttl_ns = rg_ttl_ms
                    .get(idx)
                    .copied()
                    .unwrap_or(0)
                    .saturating_mul(1_000_000)
                    .min(crate::afxdp::sharded_neighbor::PEER_SYNCED_NEIGHBOR_MAX_AGE_NS);
                replay_ttl_by_rg
                    .entry(rg_id)
                    .and_modify(|cur| *cur = (*cur).min(ttl_ns))
                    .or_insert(ttl_ns);
            }
        }
        if allowed_rgs.is_empty() {
            return 0;
        }
        let mut target_ifindexes: FastSet<i32> = FastSet::default();
        let mut replay_ttl_by_ifindex: FastMap<i32, u64> = FastMap::default();
        for (&ifindex, iface) in &self.forwarding.egress {
            if ifindex > 0 && allowed_rgs.contains(&iface.redundancy_group) {
                target_ifindexes.insert(ifindex);
                if is_replay {
                    let ttl_ns = replay_ttl_by_rg
                        .get(&iface.redundancy_group)
                        .copied()
                        .unwrap_or(0);
                    replay_ttl_by_ifindex.insert(ifindex, ttl_ns);
                }
            }
        }
        if target_ifindexes.is_empty() {
            return 0;
        }
        let mut filtered: Vec<(i32, IpAddr, NeighborEntry)> = Vec::with_capacity(neighbors.len());
        for &(ifindex, ip, entry) in neighbors {
            if ifindex <= 0 || !target_ifindexes.contains(&ifindex) {
                continue;
            }
            if is_replay && replay_ttl_by_ifindex.get(&ifindex).copied().unwrap_or(0) == 0 {
                continue;
            }
            if !crate::afxdp::frame::neighbor_mac_is_learnable(entry.mac)
                || !crate::afxdp::frame::neighbor_ip_is_learnable(ip)
            {
                continue;
            }
            if self.forwarding.owns_configured_ip(ip) {
                continue;
            }
            if crate::afxdp::forwarding::is_connected_v4_directed_broadcast(
                &self.forwarding,
                ifindex,
                ip,
            ) {
                continue;
            }
            // Skip keys already present in the static forwarding table so peer
            // hints never shadow static entries or burn MAX_STANDBY_NEIGHBORS.
            if self.forwarding.neighbors.contains_key(&(ifindex, ip)) {
                continue;
            }
            filtered.push((ifindex, ip, entry));
        }
        let replay_opt = if is_replay {
            Some(&replay_ttl_by_ifindex)
        } else {
            None
        };
        self.neighbors
            .dynamic
            .bulk_sync_standby_neighbors_with_ttls(&target_ifindexes, &filtered, now_ns, replay_opt)
    }

    pub fn apply_manager_neighbors(
        &mut self,
        replace: bool,
        generation: u64,
        neighbors: &[(i32, IpAddr, NeighborEntry)],
    ) -> bool {
        self.apply_manager_neighbors_with_permanent(replace, generation, neighbors, &[])
    }

    /// Apply a Go neighbor mirror without letting an unconfirmed kernel MAC
    /// change replace a live binding. The monitor's matching dynamic entry is
    /// probe-confirmation evidence; NUD_PERMANENT is the explicit exception.
    pub fn apply_manager_neighbors_with_permanent(
        &mut self,
        replace: bool,
        generation: u64,
        neighbors: &[(i32, IpAddr, NeighborEntry)],
        permanent_keys: &[(i32, IpAddr)],
    ) -> bool {
        // #6034: replace-generation fence. Reject a stale / reordered
        // authoritative replace before mutating any neighbor state.
        if generation != 0
            && generation
                <= self
                    .neighbors
                    .applied_manager_generation
                    .load(Ordering::Acquire)
        {
            return false;
        }
        // #11033: do not import connected subnet-directed broadcasts from the
        // kernel neighbor snapshot on their matching connected egress. The
        // route can still reach policy, but no neighbor entry may forward it.
        let mut accepted: Vec<_> = neighbors
            .iter()
            .filter_map(|(ifindex, ip, entry)| {
                if crate::afxdp::forwarding::is_connected_v4_directed_broadcast(
                    &self.forwarding,
                    *ifindex,
                    *ip,
                ) {
                    return None;
                }
                let key = (*ifindex, *ip);
                let permanent = permanent_keys.contains(&key);
                // #16555: the single #13951 accept rule, shared with
                // `populate_neighbors`. A differing MAC is kept only
                // when permanent or dynamic-confirmed; otherwise the
                // prior static binding is retained (a dynamic-only
                // binding is left untouched by returning no static row).
                let fenced_mac = crate::afxdp::forwarding_build::fenced_neighbor_mac(
                    Some(&self.forwarding),
                    Some(&self.neighbors.dynamic),
                    key,
                    entry.mac,
                    permanent,
                );
                if fenced_mac != entry.mac {
                    return self
                        .forwarding
                        .neighbors
                        .get(&key)
                        .copied()
                        .filter(|prior| {
                            self.forwarding.parity.is_permanent_neighbor(&key)
                                || !self
                                    .neighbors
                                    .dynamic
                                    .is_verified_dropped_mac(&key, prior.mac)
                        })
                        .map(|prior| (*ifindex, *ip, prior));
                }
                Some((*ifindex, *ip, *entry))
            })
            .collect();
        let prior_manager_keys: Vec<(i32, IpAddr)> =
            crate::sync_util::lock_tolerant(&self.neighbors.manager_keys)
                .iter()
                .copied()
                .collect();
        // #19231 (variant 4b): when the kernel table diverged to a refused
        // differing MAC `A` and then went `NUD_FAILED`/`DELNEIGH`, Go's
        // `replace = true` push omits the key. Retain the defended held MAC
        // `G` while `NeighborRecord::kernel_diverged` is active (never
        // expires at 60 s and immune to verification-map saturation) so a
        // replace push cannot silently flush `G` and let `A` first-learn.
        //
        // #19232: do NOT retain `kernel_gc_evicted` entries in
        // `self.forwarding.neighbors` — let `self.neighbors.dynamic` own the
        // temporary GC-evicted row so `lookup_neighbor_entry` falls through to
        // `dynamic` while protected, AND `sweep_refused_probe_verifications`,
        // `age_expired_gc_evicted_neighbors`, post-drop MAC changes (`M1->M2`),
        // and `egress_link_down` take immediate effect without stale static pins.
        let now_ns = if replace && !prior_manager_keys.is_empty() {
            crate::afxdp::neighbor::monotonic_nanos()
        } else {
            0
        };
        if replace && !prior_manager_keys.is_empty() {
            let accepted_keys: FastSet<(i32, IpAddr)> = accepted
                .iter()
                .map(|(ifindex, ip, _)| (*ifindex, *ip))
                .collect();
            for key in &prior_manager_keys {
                if accepted_keys.contains(key) {
                    continue;
                }
                if let Some(prior) = self
                    .forwarding
                    .neighbors
                    .get(key)
                    .copied()
                    .or_else(|| self.neighbors.dynamic.get(key))
                    && self
                        .neighbors
                        .dynamic
                        .is_kernel_diverged_for_held(key, prior.mac)
                {
                    accepted.push((key.0, key.1, prior));
                }
            }
        }
        let neighbors = accepted.as_slice();
        // for the change test at publish time. Captured BEFORE the
        // mutations below (manager_keys still names the old set here):
        // an additive push leaves `old ∪ accepted`, a replace leaves
        // exactly `accepted` (plus any dynamic rows the monitor owns —
        // those are not this push's doing and never count as change).
        let manager_set_changed = {
            let mut after: Vec<(i32, IpAddr, [u8; 6])> = neighbors
                .iter()
                .map(|(ifindex, ip, entry)| (*ifindex, *ip, entry.mac))
                .collect();
            if !replace {
                for key in &prior_manager_keys {
                    if let Some(entry) = self.forwarding.neighbors.get(key).copied() {
                        after.push((key.0, key.1, entry.mac));
                    }
                }
            }
            after.sort_unstable();
            after.dedup();
            let mut before: Vec<(i32, IpAddr, [u8; 6])> = prior_manager_keys
                .iter()
                .filter_map(|key| {
                    self.forwarding
                        .neighbors
                        .get(key)
                        .copied()
                        .map(|entry| (key.0, key.1, entry.mac))
                })
                .collect();
            before.sort_unstable();
            before.dedup();
            before != after
        };

        let old_manager_keys = if replace {
            crate::sync_util::lock_tolerant(&self.neighbors.manager_keys)
                .iter()
                .copied()
                .collect::<Vec<_>>()
        } else {
            Vec::new()
        };
        // #19034: every key this push writes or withdraws, with the MAC the
        // dataplane resolves for it now (static first, then dynamic).
        // Judged again after the writes below.
        let resolved_before: Vec<((i32, IpAddr), Option<[u8; 6]>)> = {
            let mut keys: FastSet<(i32, IpAddr)> = old_manager_keys.iter().copied().collect();
            keys.extend(neighbors.iter().map(|(ifindex, ip, _)| (*ifindex, *ip)));
            keys.into_iter()
                .map(|key| {
                    let mac = snapshot_refresh::resolved_neighbor_mac(
                        &self.forwarding,
                        Some(&self.neighbors.dynamic),
                        key,
                    );
                    (key, mac)
                })
                .collect()
        };
        {
            let mut manager_keys = crate::sync_util::lock_tolerant(&self.neighbors.manager_keys);
            if replace {
                manager_keys.clear();
            }
            for (ifindex, ip, _) in neighbors {
                manager_keys.insert((*ifindex, *ip));
            }
        }
        // #949: replace + insert under a single bulk acquisition so
        // readers see either the pre-replace or post-replace state,
        // never a half-replaced set. `bulk_replace_neighbors` locks all
        // 64 shards in shard-index order (deadlock-free invariant).
        // #3048/#11375: it also advances per-shard neighbor epochs when this
        // Go snapshot changes an existing MAC or removes an old manager key
        // absent from the new snapshot. Same-MAC reinsertions and brand-new
        // keys do not bump. `old_manager_keys` is empty when `!replace`, so
        // the removals are skipped exactly as before.
        // #19232: omit temporarily GC-eviction-protected keys on up interfaces
        // from the dynamic-map removal list while still removing them from
        // `self.forwarding.neighbors` below. `lookup_neighbor_entry` falls
        // through seamlessly to `dynamic`, and the 5 s verification drop / 30 s
        // grace expiry / link-down invalidation clear `dynamic` immediately.
        let dynamic_remove_keys: Vec<(i32, IpAddr)> = if replace && !old_manager_keys.is_empty() {
            let inserted_keys: FastSet<(i32, IpAddr)> = neighbors
                .iter()
                .map(|(ifindex, ip, _)| (*ifindex, *ip))
                .collect();
            old_manager_keys
                .iter()
                .copied()
                .filter(|key| {
                    if inserted_keys.contains(key) {
                        return true;
                    }
                    if self.forwarding.egress_link_down.contains(&key.0) {
                        return true;
                    }
                    !self.neighbors.dynamic.get(key).is_some_and(|held| {
                        self.neighbors
                            .dynamic
                            .is_gc_eviction_protected_for_held(key, held.mac, now_ns)
                    })
                })
                .collect()
        } else {
            Vec::new()
        };
        self.neighbors
            .dynamic
            .bulk_replace_neighbors(&dynamic_remove_keys, neighbors);
        if replace {
            for key in &old_manager_keys {
                if !self.forwarding.parity.is_permanent_neighbor(key) {
                    self.forwarding.neighbors.remove(key);
                }
            }
            self.neighbors
                .dynamic
                .clear_verified_dropped_macs_batch(old_manager_keys.iter().copied());
        }
        // #20078: every accepted manager row (updated to G2, restored to G, or
        // marked permanent) supersedes any prior verified-dropped tombstone.
        self.neighbors
            .dynamic
            .clear_verified_dropped_macs_batch(neighbors.iter().map(|(ifindex, ip, _)| (*ifindex, *ip)));
        for (ifindex, ip, entry) in neighbors {
            let key = (*ifindex, *ip);
            if permanent_keys.contains(&key) {
                self.neighbors.dynamic.insert_permanent(key, *entry);
                self.forwarding.parity.permanent_neighbors.insert(key);
            }
            self.forwarding.neighbors.insert(key, *entry);
        }
        if replace || !neighbors.is_empty() {
            // #16109: a changed neighbor set is forwarding input. A
            // session resolution stamped MissingNeighbor (or
            // ForwardCandidate against a MAC that has since moved)
            // stays latched until some generation moves: at RG
            // activation the helper snapshot can lose the kernel
            // neighbors (sampled while NUD entries were in flux),
            // every established hit then re-resolves to MissingNeighbor
            // and drops, and when the neighbor lands (~10s later, via
            // this very push) nothing re-resolves the latched rows —
            // the permanent blackhole. Advance the helper-LOCAL
            // neighbor generation alongside the publish so stamped
            // resolutions go stale and hits re-resolve against the
            // neighbor set actually in force. Deliberately NOT the FIB
            // generation: that counter is owned by the Go manager
            // (absolute values, rollback-fenced, mirrored into the
            // shim/userspace_ctrl stamp), so locally advancing it
            // desyncs the shim stamp from helper validation and every
            // packet reads generation-mismatched. The neighbor
            // component never crosses a process boundary. Only an
            // EFFECTIVE change advances: the pre/post sets are
            // compared so a same-content re-push (the #5864 clear /
            // dedup re-send shapes) does not churn stamps for nothing.
            // Clone the full ForwardingState to publish neighbor changes.
            // This copies routes/policies too, but update_neighbors fires
            // infrequently (only when kernel ARP/NDP changes, gated by
            // neighborsEqual in the Go manager). The clone cost is
            // negligible vs packet processing.
            //
            // #6592: published through the one choke point, so the neighbor
            // update carries the CURRENT validation rather than leaving a
            // second, independently-ordered store to get right.
            if manager_set_changed {
                self.validation.neighbor_generation =
                    self.validation.neighbor_generation.saturating_add(1);
            }
            self.publish_runtime_view();
        }
        // #19034: advance the shard epoch of every key whose resolution this
        // push changed. `bulk_replace_neighbors` above sees only the dynamic
        // map. The static table moves too, and lookups read it first: a
        // dynamic-confirmed MAC change whose dynamic row was a fresh insert
        // (the state after any snapshot refresh rotated the manager rows
        // out), a NUD_PERMANENT change, and a replace that withdraws a key
        // only the static table carried all change what a flow-cache seed
        // resolved without moving a dynamic row. Master never bumped for
        // those. The next refresh's bump of every manager key hid it, and
        // #19034 removed that bump.
        //
        // Order: publish first, bump second (Release). The ordering alone does
        // not protect a seed. A worker loads its view once per tick, so a seed
        // reading the epoch per packet could pair the advanced epoch with the
        // view its tick loaded before this publish, and this push moves no
        // part of the flow-cache generation pair (R4 review of b5a55949e3).
        // The worker therefore stamps from a snapshot taken BEFORE its tick's
        // view load (`BindingWorker::tick_neighbor_epochs`, Acquire). A stamp
        // that shows this bump implies a view at or after this publish.
        let changed: FastSet<(i32, IpAddr)> = resolved_before
            .into_iter()
            .filter(|&(key, before)| {
                before.is_some()
                    && before
                        != snapshot_refresh::resolved_neighbor_mac(
                            &self.forwarding,
                            Some(&self.neighbors.dynamic),
                            key,
                        )
            })
            .map(|(key, _)| key)
            .collect();
        self.neighbors.dynamic.bump_resolution_changed(&changed);
        self.neighbors.generation.fetch_add(1, Ordering::Relaxed);
        // #6034: advance the applied replace generation so a later stale /
        // reordered replace is fenced. Only versioned pushes move it.
        if generation != 0 {
            self.neighbors
                .applied_manager_generation
                .store(generation, Ordering::Release);
        }
        true
    }

    pub(crate) fn stop_inner(&mut self, clear_synced_state: bool) {
        self.stop_inner_with_slow_path(clear_synced_state, false);
    }

    pub(crate) fn stop_inner_with_slow_path(
        &mut self,
        clear_synced_state: bool,
        preserve_slow_path: bool,
    ) {
        // #18641 (B1) / #18792: stop and join the deferred RG-activation prewarm
        // executor and the shared session sweeper BEFORE tearing down workers or
        // clearing synced state.
        self.deferred_prewarm.stop_and_join(true);
        self.shared_sweeper.stop_and_join(true);
        self.clear_cgnat_snapshots();
        // #15966r7: worker-set rebuild resets the PPTP epoch tracker.
        // Advance the epoch so any view published before this stop (e.g. a
        // candidate that fails bring-up) can never share an epoch with the
        // recovery publish, and clear the flip tracker so the recovery
        // publish re-seeds from its own enabled bit. Fresh replies stamped
        // under the recovery epoch are therefore never dropped as stale.
        self.pptp_epoch_counter = self.pptp_epoch_counter.saturating_add(1);
        self.pptp_last_enabled = None;
        // #10516: stop and join the XFRM-SA monitor before workers and
        // forwarding state are reset. The monitor owns the only snapshot
        // writer, so joining is the no-mutation-after-stop fence.
        self.neighbors.stop_and_join_ipsec_sa_monitor();
        // #5165: signal AND JOIN the neighbor monitor before any downstream
        // teardown clears/rebuilds the shared neighbor map. The bare stop store
        // (pre-#5165) left the monitor detached: a retired old-generation
        // monitor blocked in recv() could apply a queued kernel event to
        // `dynamic` after a fresh baseline repopulated it. Joining (bounded by
        // the monitor's 500ms SO_RCVTIMEO) is the real no-mutation-after-stop
        // guard, mirroring the resolver join below.
        self.neighbors.stop_and_join_monitor();
        // #1636 / #6314: stop the neighbor warmer, drop the producer handle so
        // the worker's recv side disconnects, and JOIN it — mirroring the
        // monitor (above) and resolver (below) siblings. Signalling + dropping
        // the queue alone left the warmer detached (the pre-#5165 odd-one-out):
        // a warmer blocked in recv_timeout could fire one stray ARP/NDP solicit
        // or mutate `last_probed_at` after this teardown cleared the dataplane.
        // Joining (bounded by the warmer's 500ms recv timeout) is the real
        // no-mutation-after-stop guard.
        self.neighbors.stop_and_join_warmer();
        // #1769: stop the on-demand resolver. Signal stop, drop the
        // producer handle so the recv side disconnects promptly, then
        // JOIN the worker before returning. Joining (not just signalling)
        // is what enforces no-mutation-after-stop: a detached resolver
        // blocked in its GET could otherwise insert/remove on
        // dynamic_neighbors after a subsequent reconcile spawned a fresh
        // resolver. Join latency is bounded by the 500ms recv timeout +
        // the 200ms GET timeout, well under TimeoutStopSec.
        if let Some(resolver_stop) = self.neighbors.resolver_stop.take() {
            resolver_stop.store(true, Ordering::Relaxed);
        }
        self.neighbors.resolver = None;
        if let Some(join) = self.neighbors.resolver_join.take() {
            let _ = join.join();
        }
        // Note: the resolver is joined here BEFORE workers.stop_and_clear
        // below, so a worker still running during teardown could observe
        // the resolver thread gone and `try_send` into a consumer-dropped
        // channel. That is harmless: enqueue is non-blocking and a failed
        // send is counted as enqueue_drops/disconnected, never blocks the
        // worker, and the resolver thread is provably gone so no stale
        // mutation can occur. The next reconcile spawns a fresh resolver
        // and re-installs the handle on every worker.
        // #1881/#17084: entries may be tombstones (`handle == None`);
        // the shared registry clear signals then joins live handles
        // and clears everything (tombstones too — after a stop the
        // next reconcile re-legitimates entries).
        self.tunnel_sources.clear();
        self.local_tunnel_deliveries
            .store(Arc::new(BTreeMap::new()));
        // #10597: fence the control→worker WG forward leg before joining
        // either side of the tunnel. Closing after publishing an empty map
        // makes stale table loads fail at enqueue; close_and_drain holds the
        // queue lock while flipping the producer gate, so no descriptor is
        // stranded between the two operations.
        let old_wg_queues = self.wg_uncovered_queues.load_full();
        self.wg_uncovered_queues.store(Arc::new(BTreeMap::new()));
        for queue in old_wg_queues.values() {
            let orphaned = queue.close_and_drain();
            crate::afxdp::wg_uncovered_forward::WG_UNCOVERED_QUEUE_ORPHAN_TOTAL
                .fetch_add(orphaned.len() as u64, Ordering::Relaxed);
        }
        // #1432 S2a: stop + join WG control threads. The persistent wgN
        // TUN is owned by the Go control plane and intentionally NOT
        // torn down here (it must survive a reload — AGY r3 Hazard B).
        // #1866/#17084: tombstones are cleared too via the shared
        // registry clear — after a stop the next reconcile
        // re-legitimates entries from a coherent snapshot.
        self.wg_control_threads.clear();
        // #13669 (D11-03): snapshot worker identity and shared atomics so
        // holder retirement can happen after `stop_and_clear` removes records.
        let holder_snapshots: Vec<_> = self
            .workers
            .records_snapshot()
            .iter()
            .map(|(worker_id, rec)| (*worker_id, Arc::clone(&rec.handle.runtime_atomics)))
            .collect();
        // #9506: retire the outgoing D11 worker set before signalling worker
        // threads. This drains ENQUEUED descriptors and fences new admits;
        // WORKER_OWNED descriptors remain pinned until the corresponding
        // worker join proves no late completion can touch their slabs.
        let ipsec_inner_transport = self
            .slow_path
            .as_ref()
            .map(|slow| slow.ipsec_inner_transport());
        let ipsec_inner_worker_ids: Vec<u32> = self.workers.records().keys().copied().collect();
        if let Some(transport) = ipsec_inner_transport.as_ref() {
            for worker_id in &ipsec_inner_worker_ids {
                let _ = transport.retire_worker(*worker_id);
            }
        }
        // #7209: ONE load bound to a local — two loads could straddle a store
        // and mix generations, and the local keeps the fds alive for the call.
        let maps = self.bpf_maps.load();
        self.workers
            .stop_and_clear(maps.map_fd.as_ref(), maps.heartbeat_map_fd.as_ref());
        // #20744: fold any remaining live worker DPI rows once into the retired
        // process accumulator before a restarted worker generation can reuse IDs.
        dpi_status::retire_all_worker_dpi_stats();
        if let Some(transport) = ipsec_inner_transport.as_ref() {
            for worker_id in &ipsec_inner_worker_ids {
                let _ = transport.join_worker_after_termination(*worker_id);
            }
        }
        // #16497: deliver every reaped terminal recorded by the retire+join
        // above (plus any stale-generation terminals a worker recorded just
        // before joining) to the Go-facing completion core. Pre-fix these
        // sat in `reaped_verdicts` undelivered until a later dead-worker
        // sweep, so every queued D11 request at a full stop completed only
        // by Go ack timeout and the list grew by the reaped count per stop.
        // `self.slow_path` is still installed here (it is taken only below),
        // and its ReinjectCore is the same core the next reconcile reuses,
        // so the Denied completions stay valid across the stop.
        if let (Some(transport), Some(slow)) =
            (ipsec_inner_transport.as_ref(), self.slow_path.as_ref())
        {
            let mut verdicts = Vec::new();
            transport.take_reaped_terminal_verdicts(&mut verdicts);
            for verdict in verdicts {
                let _ = slow.complete_ipsec_inner_verdict(verdict);
            }
        }
        // Retire holders only after all worker threads are joined. Their final
        // in-flight reservations and steering claims are now visible to sweep.
        // #19315: when `clear_synced_state == false` (generation teardown for
        // reconcile/rebind/bring-up rollback), `sessions.synced` is preserved
        // for replay onto the reused `Arc<PortAllocator>` instances — skip the
        // `#16035` small-pool quarantine stamp on retired ports so replay
        // (`UpsertSynced`) and pre-drain `promote.rs` re-earn can re-reserve
        // surviving sessions cleanly. Full shutdown (`clear_synced_state ==
        // true`) retains normal quarantine stamping.
        // #18792 (P4): when preserving `sessions.synced` across worker respawn
        // (`clear_synced_state == false`), stamp `NatHolder::SharedAuthority`
        // on every preserved forward NAT row BEFORE retiring outgoing workers'
        // holder bits so neither local nor synced NAT ports are ever freed/leaked
        // across worker generation teardown.
        if !clear_synced_state {
            self.stamp_shared_authority_on_preserved_forwards();
        }
        let retire_port_quarantine = if clear_synced_state {
            crate::nat::RetirePortQuarantine::Quarantine
        } else {
            crate::nat::RetirePortQuarantine::SkipForGenerationTeardown
        };
        self.retire_worker_holders(&holder_snapshots, retire_port_quarantine);
        // #9560: every worker is now joined, so none can claim a steering row. Retire their
        // claims WITHOUT BPF deletes: those sessions died with their workers and their rows
        // linger unowned, as before #9560. The registry itself is kept, so an HA delete
        // racing this teardown and the next bringup sees one set of owners.
        self.steering_owners.retire_workers();
        // #8558: the recorded bind-failure causes describe the worker set that
        // was just stopped, so they die with it. Clearing HERE rather than at
        // the top of `reconcile` is what covers the teardowns that never enter
        // `reconcile` at all — `Coordinator::stop` (the disarm /
        // `reconcile_status_bindings` no-forwarding branch) and the
        // `no_snapshot` shutdown path — so a legitimately-unbound slot never
        // reports the previous generation's bind error. The `BindIncomplete`
        // arm repopulates it immediately AFTER calling `stop_inner`, which is
        // the only ordering that leaves the causes standing.
        self.last_bind_failures.clear();
        self.mirror_targets
            .store(Arc::new(MirrorTargetMap::default()));
        // #6242: the per-worker panic slots (#925) + exception rings +
        // last-resolution slots (#5289) are dropped by `stop_and_clear` above
        // as part of the teardown's record publish (#7209 `clear_records`,
        // formerly `records.clear()`) — one drop per worker record, not three
        // separate `Coordinator.*.clear()` calls followed by the dead
        // content-clear loops the old layout ran (see below).
        self.cos_owner_worker_by_queue.clear();
        self.cos
            .owner_worker_by_queue
            .store(Arc::new(BTreeMap::new()));
        self.cos
            .owner_live_by_queue
            .store(Arc::new(BTreeMap::new()));
        self.cos.root_leases.store(Arc::new(BTreeMap::new()));
        self.cos.exact_backlogs.store(Arc::new(BTreeMap::new()));
        self.cos.queue_leases.store(Arc::new(BTreeMap::new()));
        self.cos.queue_vtime_floors.store(Arc::new(BTreeMap::new()));
        let retired_slow_path = self.slow_path.take();
        self.publish_reinject_target();
        if !preserve_slow_path {
            // #20307: retiring the slow-path TUN retires its per-generation
            // MTU reconcile dedup marker too.
            self.last_slow_path_mtu_reconciled = 0;
            if let Some(slow) = retired_slow_path {
                // #19323: synchronously stop and join all 4 slow-path worker
                // threads before returning, even if a concurrent 9506 socket
                // thread momentarily holds a cloned `Arc<SlowPathReinjector>`
                // from `reinject_target.load_full()`. Otherwise the next
                // reconcile could open `xpf-usp1` while the previous generation
                // still holds queue fds or its TC classifier.
                slow.shutdown();
                // Snapshot status AFTER shutdown so `Coordinator::slow_path_status()`
                // reports truthful `active: false` and post-abandonment counters.
                self.last_slow_path_status = slow.status();
                self.last_slow_path_delegated_status = slow.delegated_status();
                self.last_s5_reinject_status = slow.reinject_status();
            } else {
                self.last_slow_path_status = SlowPathStatus::default();
                self.last_slow_path_delegated_status = SlowPathStatus::default();
                self.last_s5_reinject_status = None;
            }
        } else {
            self.last_slow_path_status = retired_slow_path
                .as_ref()
                .map(|slow| slow.status())
                .unwrap_or_default();
            self.last_slow_path_delegated_status = retired_slow_path
                .as_ref()
                .map(|slow| slow.delegated_status())
                .unwrap_or_default();
            self.last_s5_reinject_status = retired_slow_path
                .as_ref()
                .and_then(|slow| slow.reinject_status());
        }
        // #7209: ONE store of the whole set; the previous set's fds close when
        // the last holder releases (see `BpfMaps`). With no readers this is
        // identical to the seven field assignments it replaces.
        self.bpf_maps.store(Arc::new(BpfMaps::default()));
        // #18603: drop the cached `userspace_ctrl_gen` fd and clear
        // `last_stamped` so the next reconcile re-stamps unconditionally. The
        // teardown publish below has `snapshot_installed == false` and never
        // writes `userspace_ctrl_gen`.
        self.ctrl_stamp.clear_for_teardown();
        self.lease_export_captures.clear();
        self.session_domain.clear_policy_captures();
        self.forwarding = ForwardingState::default();
        // Re-attach the shared SA store & Tailscale runtime: the default above drops them.
        self.forwarding.ipsec_sa = self.neighbors.ipsec_sa_monitor.store.clone();
        self.forwarding.lb = Some(self.lb.clone());
        self.forwarding.pktio = Some(self.pktio.clone());
        self.forwarding.forwarding_groups = self.forwarding_groups.clone();
        self.forwarding.tailscale = Arc::clone(&self.tailscale);
        // #6592: reset BOTH halves before the single worker-visible publish.
        // `self.validation` was defaulted further down pre-#6592 — after the
        // old `shared_validation` / `ha.forwarding` stores — which was
        // harmless while the two were independent Arcs stored with explicit
        // values, but would now publish a default forwarding paired with the
        // OUTGOING validation. `self.workers.stop_and_clear(...)` above has
        // already joined every worker thread so this teardown has no live
        // readers either way; publishing the coherent default pair keeps the
        // "every published view is the intended pair" invariant true at every
        // site, including this one.
        self.validation = ValidationState::default();
        self.ipsec_tunnel_rows = Arc::new(IpsecTunnelRows::default());
        self.ipsec_snapshot_generation = 0;
        self.pmech_inventory = Arc::new(PMechInventory::default());
        // Publishing through the choke point clones `self.forwarding`, which the
        // line above just defaulted — ~20 empty-collection clones rather than a
        // direct `RuntimeView::default()` construction. Semantically identical
        // and teardown-only (once per stop / reconcile), so the uniformity of
        // one publish path is worth more here than skipping a handful of empty
        // `Vec::new`s.
        self.publish_runtime_view();
        self.ha.fabrics.store(Arc::new(Vec::new()));
        self.neighbors.generation.store(0, Ordering::Relaxed);
        // #949: clear all shards atomically vs readers.
        self.neighbors.dynamic.with_all_shards(|bulk| {
            for shard in bulk.each_shard_mut() {
                shard.clear();
            }
        });
        self.neighbors
            .dynamic
            .clear_all_refused_probe_verifications();
        crate::sync_util::lock_tolerant(&self.neighbors.manager_keys).clear();
        self.neighbors
            .monitored_ifindexes
            .store(Arc::new(FastSet::default()));
        // #1636: reset warmer rate-limit + telemetry so a re-bind starts
        // clean. The worker thread itself is torn down above; a fresh one
        // is spawned on the next bring-up.
        crate::sync_util::lock_tolerant(&self.neighbors.last_probed_at).clear();
        self.neighbors
            .last_warm_sweep_ns
            .store(0, Ordering::Relaxed);
        self.neighbors
            .warned_disconnect
            .store(false, Ordering::Relaxed);
        if clear_synced_state {
            // #6653: RECOVERING locks. `if let Ok(..)` SKIPS a poisoned map,
            // so a teardown crossing a contained worker panic left some
            // surfaces full and others empty — a torn state no later code is
            // written to expect. On the next start, lookups resolve stale
            // sessions and the survivors still count toward the #5674
            // aggregate admission ceiling, refusing legitimate imports. A
            // teardown must leave every surface empty, poisoned or not.
            lock_shared_recover(&self.sessions.nat).clear();
            self.sessions
                .owner_rg_indexes
                .clear(&self.sessions.synced, &self.sessions.forward_wire);
        } else {
            // #19030 / #18792: all workers have been stopped and joined above
            // while `sessions.synced` is preserved for bring-up replay. Mark
            // every preserved locally-owned shared row as having no live worker
            // authority holder so the first post-respawn packet hit on a
            // forwarding node re-earns `SharedPromote` (and `SharedSessionSweeper`
            // can age out idle respawned rows that never receive another packet).
            self.sessions
                .owner_rg_indexes
                .unowned_local_authority
                .mark_all_local_across_shards(&self.sessions.synced);
        }
        crate::sync_util::lock_tolerant(&self.recent_exceptions).clear();
        // #6242: the pre-#6242 layout ALSO ran two per-worker content-clear
        // loops here (`worker_exception_rings` / `worker_last_resolution`
        // `.lock().clear()`), but `stop_and_clear` above already emptied the
        // maps via `.clear()`, so those loops iterated an empty map and never
        // executed a body — dead since #5289. Dropping each record's ring +
        // slot `Arc` dropped by the teardown's record publish (#7209
        // `clear_records`) frees the underlying storage; there
        // is nothing left to content-clear. The loops are removed, not
        // duplicated onto `records`.
        crate::sync_util::lock_tolerant(&self.recent_session_deltas).clear();
        *crate::sync_util::lock_tolerant(&self.last_resolution) = None;
        // #6592: `self.validation` is defaulted ABOVE, immediately before the
        // `publish_runtime_view` teardown store, so the published pair is
        // coherent. It used to be reset here.
        self.workers.last_planned_workers = 0;
        self.workers.last_planned_bindings = 0;
        self.workers.last_planned_worker_slots = 0;
        // #6244: `stop_inner` no longer writes `last_reconcile_stage`. It is
        // called mid-reconcile by `tear_down` (which then records its own
        // progress) and by the bring-up fail-closed path (which records the
        // preserved failure identity right after) — in both the "stopped"
        // write was a transient the caller immediately overwrote, and in
        // bring-up it forced an overwrite-then-restore dance. An EXPLICIT stop
        // records `ReconcileStage::Stopped` in `stop` / `stop_with_event_stream`
        // instead, so a terminal failure identity is never clobbered by a
        // teardown that is part of the same reconcile attempt.
    }

    /// Snapshot the committed shared sessions so a reconcile can replay them
    /// after the workers are replaced.
    ///
    /// #6652: RECOVERING lock. This was `.lock().map(..).unwrap_or_default()`,
    /// so a poisoned mutex yielded an EMPTY vector — which the reconcile path
    /// then preserved as "the sessions to bring back", replaying nothing while
    /// the shared map still held them. Whether a reconcile preserved state
    /// depended on which thread happened to lock first, because every other
    /// shared-session path CLEARS the poison; that nondeterminism is the
    /// defect, not merely the empty result.
    pub(crate) fn snapshot_shared_session_entries(&self) -> Vec<SyncedSessionEntry> {
        self.sessions.synced.snapshot_entries()
    }

    /// #7209 item 1 (shape ii): rebuild each replayed forward entry's reverse
    /// companion under the LIVE forwarding table, repair the stored one, and
    /// return the repairs keyed by companion key.
    ///
    /// WHY THE REPLAY IS THE RIGHT PLACE. The companion is synthesized at IMPORT
    /// time from `Coordinator.forwarding`, and
    /// `synthesized_synced_reverse_entry` has exactly one early return — on
    /// `is_reverse`. There is no forwarding-dependent `None` arm, so an import
    /// taken while that table cannot resolve the reply path does not degrade
    /// gracefully: it publishes a companion carrying `NoRoute`, ifindex 0 and
    /// owner RG 0 into all four shared surfaces, and into the kernel session map
    /// whenever the local-replace guard holds.
    ///
    /// Nothing re-derived it. The replay republished `entry.decision` verbatim,
    /// and the only mechanism that ever rebuilt a companion was
    /// `prewarm_reverse_synced_sessions_for_owner_rgs` at RG ACTIVATION — which
    /// a mid-life `apply_snapshot` on an already-active node never reaches. So
    /// the wrong reply-path row was permanent for any node that did not
    /// subsequently fail over.
    ///
    /// `reconcile` reaches the replay AFTER `snapshot::apply_snapshot` has
    /// assigned `coord.forwarding = new_forwarding`, so the table read here is
    /// the new generation's, not the emptied one `stop_inner` left. That
    /// ordering is what makes the replay a repair point at all, and it is why
    /// this is the same shape #8171 established for the entries themselves.
    ///
    /// Scoped to peer-synced and shared-promoted forwards, mirroring
    /// `prewarm_reverse_synced_sessions_for_owner_rgs`'s own
    /// `allow_reverse_prewarm` gate — a locally-originated entry's companion is
    /// not this path's to rebuild.
    ///
    /// Only an ACTUAL disagreement is repaired and counted. A steady-state
    /// reconcile re-derives the identical value for every companion, so counting
    /// unconditionally would make the metric a function of how often the box
    /// reconciles rather than of how often a companion was built from a table
    /// that could not answer.
    fn rederived_reverse_companions(
        &self,
        entries: &[SyncedSessionEntry],
    ) -> FastMap<SessionKey, SyncedSessionEntry> {
        let ha_state = self.ha.rg_runtime.load();
        let now_secs = monotonic_nanos() / 1_000_000_000;
        let mut fresh_by_key: FastMap<SessionKey, SyncedSessionEntry> = FastMap::default();
        for entry in entries {
            if entry.metadata.is_reverse {
                continue;
            }
            if !(entry.origin.is_peer_synced()
                || matches!(entry.origin, SessionOrigin::SharedPromote))
            {
                continue;
            }
            if let Some(reverse) = crate::afxdp::shared_ops::synthesized_synced_reverse_entry(
                &self.forwarding,
                ha_state.as_ref(),
                self.dynamic_neighbors_ref(),
                entry,
                now_secs,
            ) {
                fresh_by_key.insert(reverse.key.clone(), reverse);
            }
        }
        let mut repairs: FastMap<SessionKey, SyncedSessionEntry> = FastMap::default();
        let mut repaired = 0u64;
        for entry in entries {
            if !entry.metadata.is_reverse {
                continue;
            }
            let Some(fresh) = fresh_by_key.get(&entry.key) else {
                continue;
            };
            if entry.decision == fresh.decision
                && entry.metadata.owner_rg_id == fresh.metadata.owner_rg_id
            {
                continue;
            }
            crate::afxdp::shared_ops::publish_shared_session(
                &self.sessions.synced,
                &self.sessions.nat,
                &self.sessions.forward_wire,
                &self.sessions.owner_rg_indexes,
                fresh,
            );
            repairs.insert(fresh.key.clone(), fresh.clone());
            repaired += 1;
        }
        if repaired > 0 {
            self.sessions
                .synced_reverse_rederived
                .fetch_add(repaired, Ordering::Relaxed);
        }
        repairs
    }

    pub(in crate::afxdp) fn replay_synced_sessions(
        &self,
        entries: &[SyncedSessionEntry],
        worker_command_queues: &WorkerCommandQueues,
        session_map: SteeringMap<'_>,
    ) -> usize {
        if entries.is_empty() {
            return 0;
        }
        let worker_queues = worker_command_queues.values().cloned().collect::<Vec<_>>();
        // #7209 item 1 (shape ii): rebuild each forward entry's reverse
        // companion under the LIVE tables before anything is published, so a
        // companion synthesized from a forwarding table that could not resolve
        // the reply path is repaired here rather than replayed verbatim.
        //
        // DELIBERATELY IN THIS FUNCTION rather than in `replay_preserved_
        // sessions`, which is where the first draft put it. That wrapper is the
        // only production caller today, so both placements are correct for
        // production — but this is the choke point every replay goes through,
        // and putting the repair in the wrapper left the cell that drives THIS
        // function unable to observe it. A guard that cannot see the mechanism
        // it names is not a guard on it.
        let rebuilt = self.rederived_reverse_companions(entries);
        // #18792 (P4): ensure preserved forward NAT rows carry
        // `NatHolder::SharedAuthority` against the newly built forwarding
        // allocators before workers launch.
        self.stamp_shared_authority_on_preserved_forwards();
        for entry in entries {
            let entry = rebuilt.get(&entry.key).unwrap_or(entry);
            let is_reearnable = self.sessions.synced.with_entry(&entry.key, |cur| {
                cur.is_some_and(|e| e.origin.is_reearnable_local_authority())
            });
            if is_reearnable {
                let _shard = self.sessions.synced.lock_shard_for(&entry.key);
                if _shard
                    .get(&entry.key)
                    .is_some_and(|cur| cur.origin.is_reearnable_local_authority())
                {
                    self.sessions
                        .owner_rg_indexes
                        .unowned_local_authority
                        .mark_key_under_shared_lock(&entry.key);
                }
            }
        }
        let pptp_enabled = self.forwarding.pptp_enabled();
        for entry in entries {
            // A repaired companion is what gets published; the stored one is
            // also corrected in the shared map, which is the authority a later
            // prewarm, export or replay reads.
            let entry = rebuilt.get(&entry.key).unwrap_or(entry);
            let now_secs = monotonic_nanos() / 1_000_000_000;
            let allow_replace_local = synced_entry_allows_local_replace(
                self.ha.rg_runtime.load().as_ref(),
                entry.metadata.owner_rg_id,
                now_secs,
            );
            publish_worker_session_map_entry(
                session_map,
                &self.forwarding,
                &entry.key,
                entry.decision,
                &entry.metadata,
                entry.origin,
                allow_replace_local,
            );
            // #18792 (P4): eager `replicate_session_upsert` / `UpsertSynced`
            // worker fan-out is removed; fresh workers materialize lazily from
            // `ShardedSharedSessions` on packet hit. KEEP PPTP control-channel
            // association replay (#15153 B11-01) so GRE call handles resolve
            // across all workers immediately after respawn.
            if !entry.metadata.is_reverse
                && entry.pptp_call_ids != 0
                && pptp_enabled
                && let crate::session::TunnelDiscriminator::Pptp(handle) = entry.key.discriminator
                && let Some(call) = crate::session::pptp::PptpCall::from_wire_call_ids_in_domain(
                    entry.key.routing_domain,
                    entry.pptp_call_ids,
                    entry.key.src_ip,
                    entry.key.dst_ip,
                )
                && call.handle() == handle
            {
                for queue in &worker_queues {
                    let mut pending = worker_queue::lock_recover(queue);
                    let _ = worker_queue::push_bounded(
                        &mut pending,
                        WorkerCommand::InstallPptpAssociation(call),
                    );
                }
            }
        }
        entries.len()
    }

    /// #1636 option C: proactive neighbor warm at config-apply.
    ///
    /// Walks the current forwarding state's configured next-hops (static
    /// + dynamic routes, fabric peers) and enqueues a warm probe for each
    /// `(egress_ifindex, hop)` that is NOT already resolved, NOT recently
    /// probed, and whose owning RG is currently forwarding-active on this
    /// node. The warmer worker fires the probes off the coordinator hot
    /// path.
    ///
    /// `force = true` bypasses the 1s snapshot-level rate-limit (used by
    /// the RG-promote path so a newly-active RG gets warmed immediately
    /// without waiting for the next snapshot apply). Per-key 5s
    /// rate-limit and per-RG gate always apply.
    ///
    /// Takes `&self` (not `&mut self`): `last_warm_sweep_ns` and
    /// `warm_generation` are atomics so this can be called from both
    /// `refresh_runtime_snapshot` (`&mut self`) and the RG-promote path.
    pub(in crate::afxdp) fn queue_warm_pass(&self, force: bool) {
        // Nothing to do until the warmer worker is spawned.
        let Some(tx) = self.neighbors.warm_queue.as_ref() else {
            return;
        };
        let now = monotonic_nanos();
        if !force {
            let last = self.neighbors.last_warm_sweep_ns.load(Ordering::Acquire);
            if now.saturating_sub(last) < WARM_SWEEP_RATE_LIMIT_NS {
                return;
            }
            // CAS to claim the sweep slot; if another caller raced us,
            // let them run the sweep.
            if self
                .neighbors
                .last_warm_sweep_ns
                .compare_exchange(last, now, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
            {
                return;
            }
        } else {
            self.neighbors
                .last_warm_sweep_ns
                .store(now, Ordering::Release);
        }

        // Generation bump only on ADMITTED sweeps. In-flight items from
        // prior generations are dropped on dequeue by the warmer worker.
        let sweep_gen = self
            .neighbors
            .warm_generation
            .fetch_add(1, Ordering::Release)
            + 1;

        let snapshot = &self.forwarding;
        let rg_runtime = self.ha.rg_runtime.load();
        let now_secs = now / 1_000_000_000;
        let mut seen: FastSet<(i32, IpAddr)> = FastSet::default();

        let mut enqueue = |egress_ifindex: i32, hop: IpAddr| {
            if egress_ifindex <= 0 {
                return;
            }
            // Never warm broadcast/multicast/loopback/unspecified.
            match hop {
                IpAddr::V4(v4) => {
                    if v4.is_unspecified()
                        || v4.is_loopback()
                        || v4.is_multicast()
                        || v4.is_broadcast()
                    {
                        return;
                    }
                }
                IpAddr::V6(v6) => {
                    if v6.is_unspecified() || v6.is_loopback() || v6.is_multicast() {
                        return;
                    }
                }
            }
            let key = (egress_ifindex, hop);
            if !seen.insert(key) {
                return;
            }
            // Already resolved (static/manager neighbor or locally confirmed
            // dynamic cache)? #18621: peer-synced standby hints are NOT
            // locally confirmed, so takeover still solicits local ARP/ND
            // confirmation in the background while first packets hit the
            // peer-synced hint with 0 misses.
            if snapshot.neighbors.contains_key(&key)
                || self.neighbors.dynamic.contains_locally_confirmed(&key)
            {
                return;
            }
            // Per-RG HA gate: only warm next-hops whose owning RG is
            // forwarding-active on this node. Standby RGs are skipped.
            let rg_id = owner_rg_for_flow(snapshot, egress_ifindex);
            let rg_active = rg_runtime
                .get(&rg_id)
                .map(|group| group.is_forwarding_active(now_secs))
                .unwrap_or(false);
            if !rg_active {
                return;
            }
            let Some(name) = snapshot.ifindex_to_name.get(&egress_ifindex) else {
                return;
            };
            let item = WarmItem {
                ifindex: egress_ifindex,
                hop,
                iface_name: name.clone(),
                generation: sweep_gen,
                rg_id,
            };
            match tx.try_send(item) {
                Ok(()) => {}
                Err(mpsc::TrySendError::Full(_)) => {
                    self.neighbors.warm_drops.fetch_add(1, Ordering::Relaxed);
                    #[cfg(feature = "debug-log")]
                    eprintln!(
                        "xpf-userspace-dp: warm queue full (cap={}); dropping {:?}",
                        WARM_QUEUE_DEPTH, key
                    );
                }
                Err(mpsc::TrySendError::Disconnected(_)) => {
                    self.neighbors
                        .warm_disconnected
                        .fetch_add(1, Ordering::Relaxed);
                    // Once-only operator-visible log (not debug-gated):
                    // under route churn this would otherwise fire per key.
                    if !self
                        .neighbors
                        .warned_disconnect
                        .swap(true, Ordering::Relaxed)
                    {
                        eprintln!(
                            "xpf-userspace-dp: ERROR: neighbor warmer worker disconnected; \
                             proactive neighbor warming is DISABLED until restart"
                        );
                    }
                }
            }
        };

        // Static + dynamic (FRR-populated) route next-hops, both families.
        // Tunnel routes (tunnel_endpoint_id != 0) are skipped: their HA
        // ownership is the tunnel endpoint's RG, not the underlay egress
        // RG (forwarding uses owner_rg_for_resolution, which switches on
        // tunnel_endpoint_id) — gating them via owner_rg_for_flow(egress)
        // here would warm on the wrong RG (Codex r1 High #1). Tunnel
        // endpoints are also explicitly out of warm scope per the plan
        // (AGY plan r1 #3); their underlay next-hops, if relevant, appear
        // as ordinary (tunnel_endpoint_id == 0) routes.
        // #2389: warm EVERY equal-cost next-hop's neighbor (not just the
        // first), so a multipath route's alternate paths are pre-resolved
        // and selectable on the hot path.
        for routes in snapshot.routes_v4.values() {
            for route in routes {
                for nh in &route.next_hops {
                    if nh.tunnel_endpoint_id != 0 {
                        continue;
                    }
                    if let Some(hop) = nh.next_hop {
                        enqueue(nh.ifindex, IpAddr::V4(hop));
                    }
                }
            }
        }
        for routes in snapshot.routes_v6.values() {
            for route in routes {
                for nh in &route.next_hops {
                    if nh.tunnel_endpoint_id != 0 {
                        continue;
                    }
                    if let Some(hop) = nh.next_hop {
                        enqueue(nh.ifindex, IpAddr::V6(hop));
                    }
                }
            }
        }
        // Fabric peers: warm the peer over the fabric parent ifindex
        // (AGY r7 #3 — FabricLink.parent_ifindex is the egress ifindex).
        for fabric in &snapshot.fabrics {
            enqueue(fabric.parent_ifindex, fabric.peer_addr);
        }
        // #16217 seed completion: DIRECT on-link destinations of the
        // shared (synced/promoted) sessions this node holds. A connected
        // route carries no explicit next-hop (`next_hop == None`), so the
        // route walk above never enqueues the destination itself — yet on
        // takeover the adopted forward resolution lands on the DIRECT
        // server next-hop (e.g. 172.16.80.200 on the connected /24), the
        // helper's dynamic neighbor map on the new owner may hold no entry
        // for it (it never served the flow pre-failover; the kernel entry
        // aged to FAILED while standby), and the MissingNeighborSeed's
        // single representative packet then times out unresolved: the seed
        // never forwards and every later fabric packet for the adopted
        // tuple is discarded after the first. Warming the exact shared-row
        // destinations (not whole prefixes — the row set is bounded by the
        // session table) re-drives ARP/ND for precisely the hops the
        // adopted seeds need, through the same per-RG gate, dedup, and
        // already-resolved skip as the route hops. On RG activation
        // `on_rg_promote_active` clears the per-key rate-limit and forces
        // this pass, so the re-drive fires at the takeover instant rather
        // than waiting for the next snapshot; steady-state snapshot passes
        // re-warm any destination whose entry later expires.
        self.sessions.synced.for_each_shard(|_, shared| {
            for entry in shared.values() {
                if entry.metadata.is_reverse || entry.decision.resolution.tunnel_endpoint_id != 0 {
                    continue;
                }
                let target = entry.decision.nat.rewrite_dst.unwrap_or(entry.key.dst_ip);
                let table = crate::afxdp::session_glue::install_table_name_for_session(
                    snapshot,
                    entry.decision,
                    target,
                );
                let answer =
                    crate::afxdp::forwarding::lookup_forwarding_resolution_in_table_with_dynamic(
                        snapshot,
                        &self.neighbors.dynamic,
                        target,
                        table,
                    )
                    .resolution;
                let direct = matches!(
                    answer.disposition,
                    ForwardingDisposition::ForwardCandidate
                        | ForwardingDisposition::MissingNeighbor
                ) && answer.egress_ifindex > 0
                    && answer.tunnel_endpoint_id == 0
                    && answer.next_hop == Some(target);
                if !direct {
                    continue;
                }
                enqueue(answer.egress_ifindex, target);
            }
        });
    }

    /// #1636: called from the cluster RG-promote path when an RG
    /// transitions to forwarding-active on this node. Clears the
    /// per-key rate-limit (so probes that failed during the transient
    /// down state are not locked out for 5s) and triggers an immediate
    /// forced warm pass for the newly-active RG's next-hops.
    pub(in crate::afxdp) fn on_rg_promote_active(&self) {
        crate::sync_util::lock_tolerant(&self.neighbors.last_probed_at).clear();
        self.queue_warm_pass(true);
    }

    // NOTE (#1636): a per-ifindex `last_probed_at` clear on link-UP was
    // specified in the plan (AGY plan r3 #3) to drop probes fired during
    // a link-negotiation window. It is NOT wired here: there is no
    // userspace link-state (RTM_NEWLINK) monitor to call it from, and the
    // RG-promote clear already covers the dominant failover case. Shipping
    // an unwired helper would be a false guarantee (Copilot r1), so it is
    // deferred until a link-state monitor exists. The 5s per-key window
    // self-heals a transient-down lockout regardless.

    pub fn policy_rule_counters(&self) -> Vec<crate::protocol::PolicyRuleCounterStatus> {
        self.forwarding.policy.counter_snapshots()
    }

    pub fn clear_policy_counters(&self) {
        self.policy_counters.clear();
    }

    /// #2218: per-rule NAT translation hit-counter snapshots reported back
    /// to the Go control plane via `ProcessStatus.nat_rule_counters`.
    pub fn nat_rule_counters(&self) -> Vec<crate::protocol::NatRuleCounterStatus> {
        self.nat_counters.snapshots()
    }
    /// #13283: cumulative helper-side NAT parse/validation failures by builder.
    pub fn nat_parse_errors_by_type(&self) -> (u64, u64, u64) {
        (
            self.nat_counters.source_parse_errors(),
            self.nat_counters.destination_parse_errors(),
            self.nat_counters.static_parse_errors(),
        )
    }

    /// Aggregate NPTv6 translation counters published with helper status.
    pub fn nptv6_counters(&self) -> crate::nptv6::Nptv6CounterSnapshot {
        self.forwarding.nptv6.counters()
    }

    /// #2218: operator clear of NAT translation hit counters (the Go side
    /// also clears the corresponding offset entries; this resets the
    /// helper-side atomics).
    pub fn clear_nat_counters(&self) {
        self.nat_counters.clear();
    }

    /// #15107: operator clear of firewall filter term counters (and the
    /// per-colour policer counters `show firewall` renders beside them).
    /// Resets the helper's live `FilterState` atomics so the pre-clear
    /// totals are not snapped back on the next 1 s status poll — the
    /// load-bearing half of the operator clear, exactly as
    /// `clear_policy_counters`/`clear_nat_counters` are for their stores.
    /// Per-thread pending filter batches recorded before the clear are
    /// discarded by the counters' generation guard (#3448 discipline), so
    /// they cannot resurrect the cleared totals at their next flush.
    pub fn clear_filter_counters(&self) {
        self.forwarding.filter_state.clear_filter_counters();
        self.forwarding.l2.acls.clear_counters();
        let live_rt = self.ha.runtime.load();
        live_rt.forwarding().l2.acls.clear_counters();
        self.forwarding.l2_runtime.clear_acl_counters();
        if !Arc::ptr_eq(&self.forwarding.l2_runtime, &live_rt.forwarding().l2_runtime) {
            live_rt.forwarding().l2_runtime.clear_acl_counters();
        }
    }

    /// TEST SCAFFOLDING (#15107): seed one filter term counter and one
    /// three-color policer with recorded hits, exactly as workers leave
    /// them after `record_filter_counter` + a flush and a metered packet.
    /// It exists because the binding that matters lives OUTSIDE this
    /// package: `server::helpers::status::project_status` publishing these
    /// rows, and the `clear_filter_counters` handler arm clearing them.
    /// Those call sites were unbound precisely because every existing test
    /// reached past them into `crate::afxdp`, which `pkg`-external tests
    /// cannot do — the `seed_flood_counter_for_test` (#6938) precedent.
    #[cfg(test)]
    pub(crate) fn seed_filter_counter_for_test(&mut self) {
        let state = crate::filter::parse_filter_state_with_three_color(
            &[crate::FirewallFilterSnapshot {
                name: "protect-RE".into(),
                family: "inet".into(),
                terms: vec![crate::FirewallTermSnapshot {
                    name: "count-web".into(),
                    action: "accept".into(),
                    count: "web".into(),
                    ..Default::default()
                }],
                ..Default::default()
            }],
            &[],
            &[crate::ThreeColorPolicerSnapshot {
                name: "wan-pol".into(),
                mode: "single-rate".into(),
                color_blind: true,
                committed_rate_bytes_per_sec: 1_000_000,
                committed_burst_bytes: 10_000,
                peak_or_excess_burst_bytes: 10_000,
                then_action: "discard".into(),
                ..Default::default()
            }],
            &[],
            "",
            "",
        )
        .expect("seed filter state compiles");
        if let Some(filter) = state.filters.get("inet:protect-RE") {
            if let Some(term) = filter.terms.first() {
                for _ in 0..7 {
                    crate::filter::record_filter_counter(&term.counter, 100);
                }
                crate::filter::flush_recorded_filter_counters();
            }
        }
        if let Some(policer) = state.three_color_policers.first() {
            policer.meter(1_000_000_000, 500, crate::filter::PacketColor::Green);
        }
        self.forwarding.filter_state = state;
    }

    /// #3651: per-zone ingress/egress traffic-volume snapshot for
    /// `ProcessStatus.zone_traffic_counters`.
    ///
    /// TWO filters. A row is published only when its zone is BOTH (a) currently
    /// configured and (b) holding a live hot-path slot.
    ///
    /// (b) is load-bearing — see the carried-forward-store case below. (a) is
    /// DEFENCE IN DEPTH: no reachable runtime divergence has been demonstrated
    /// for it (apply-time `reconcile` prunes unconfigured zones and the
    /// reserved-id path is filtered identically in policy.rs), so it is kept and
    /// tested as a belt, not claimed as a live guard.
    ///
    /// Filter (b) exists because the store OUTLIVES the slot map. Config apply
    /// carries the store forward and `reconcile` retains every still-configured
    /// zone (`forwarding_build/mod.rs`), while `ZoneSlotMap::build`
    /// assigns only `ZONE_COUNTER_ASSIGNABLE_SLOTS` slots in sorted zone-id
    /// order. So a zone that accumulated traffic and is then pushed past
    /// capacity by a later config — 63 lower-id zones added alongside it —
    /// stays configured, keeps its retained nonzero totals, and gets slot 0.
    /// Without this filter its stale row keeps publishing: the Go side mirrors
    /// it, and Prometheus emits a FROZEN total forever while every subsequent
    /// packet on that zone goes uncounted. That is strictly worse than omitting
    /// the zone, because a frozen counter looks alive — an authoritative number
    /// that is wrong, which is the exact failure the per-zone surface work
    /// exists to prevent.
    ///
    /// Dropping the row makes such a zone read as `ErrCounterNotPopulated`
    /// end-to-end, which is the honest answer: its traffic genuinely is not
    /// being counted. `zone_counter_overflow_active` carries the reason on the
    /// wire — though #6845 tracks that it has no consumer on any surface yet,
    /// so today an operator sees "not available" without the why.
    ///
    /// NOTE: this is only half the fix. The Go status loop must REPLACE its
    /// offset map from each snapshot rather than merge into it, or a row that
    /// stops being published leaves a stale offset behind
    /// (`Manager.ReplaceZoneCounterOffsets`).
    pub fn zone_traffic_counters(&self) -> Vec<crate::protocol::ZoneTrafficCounterStatus> {
        let configured = &self.forwarding.zone_id_to_name;
        crate::afxdp::zone_counters::publishable_zone_rows(
            &self.forwarding.zone_counter_store,
            &self.forwarding.zone_counter_slot_map,
            |zone_id| configured.contains_key(&zone_id),
        )
    }

    /// #3651: true when the configured zone count exceeded the hot-path slot
    /// capacity, so some zones are silently uncounted (surfaced on the wire as
    /// `zone_counter_overflow_active`).
    pub fn zone_counter_overflow_active(&self) -> bool {
        self.forwarding.zone_counter_slot_map.overflow_active
    }

    /// #3651: the zone-counter wire layout version this helper emits.
    pub fn zone_counter_layout_version(&self) -> u32 {
        crate::afxdp::zone_counters::ZONE_COUNTER_LAYOUT_VERSION
    }

    /// #14619: zone ids holding a live traffic-counter slot.
    pub fn zone_counter_slotted_zone_ids(&self) -> Vec<u32> {
        self.forwarding.zone_counter_slot_map.slotted_zone_ids()
    }

    /// #14619: zone ids holding a live flood-counter slot.
    pub fn flood_counter_slotted_zone_ids(&self) -> Vec<u32> {
        self.forwarding.flood_counter_slot_map.slotted_zone_ids()
    }

    /// #3651: operator clear of per-zone traffic counters. Resets the helper's
    /// cumulative store so the pre-clear total is not snapped back on the next
    /// 1 s status poll (the load-bearing half of the operator clear).
    ///
    /// #6843: a cleared zone then reads as NOT POPULATED rather than as zero.
    /// `ZoneCounterStore::snapshot` omits all-zero rows, so a just-cleared zone
    /// produces no row, and the Go side replaces its offset map from that
    /// snapshot (`ReplaceZoneCounterOffsets`) rather than overwriting row by
    /// row — so the offset is dropped, not set to 0. Surfaces render
    /// "not available" until traffic repopulates the row.
    pub fn clear_zone_counters(&self) {
        self.forwarding.zone_counter_store.clear();
    }

    /// #3651: per-zone SYN/ICMP/UDP flood-EVENT snapshot for
    /// `ProcessStatus.zone_flood_counters`.
    ///
    /// Same two filters as `zone_traffic_counters`, for the same reasons: a row
    /// publishes only when its zone is BOTH currently configured AND holding a
    /// live slot. The slot filter is the load-bearing one — the store outlives
    /// the slot map, so a zone pushed past capacity by a later config keeps its
    /// retained flood counts while no longer being counted, and publishing that
    /// row would mirror a FROZEN total that under-reports every subsequent
    /// attack while looking alive. The configured filter is defence in depth
    /// (apply-time `reconcile` already prunes unconfigured zones).
    ///
    /// NOTE: this is only half the fix. The Go status loop must REPLACE its
    /// offset map from each snapshot rather than merge into it, or a row that
    /// stops being published leaves a stale offset behind
    /// (`Manager.ReplaceFloodCounterOffsets`).
    pub fn zone_flood_counters(&self) -> Vec<crate::protocol::ZoneFloodCounterStatus> {
        let configured = &self.forwarding.zone_id_to_name;
        crate::afxdp::flood_counters::publishable_flood_rows(
            &self.forwarding.flood_counter_store,
            &self.forwarding.flood_counter_slot_map,
            |zone_id| configured.contains_key(&zone_id),
        )
    }

    /// #3651: true when the configured zone count exceeded the flood-counter
    /// slot capacity, so some zones' flood events go uncounted (surfaced on the
    /// wire as `flood_counter_overflow_active`).
    pub fn flood_counter_overflow_active(&self) -> bool {
        self.forwarding.flood_counter_slot_map.overflow_active
    }

    /// #3651: the flood-counter wire layout version this helper emits.
    pub fn flood_counter_layout_version(&self) -> u32 {
        crate::afxdp::flood_counters::FLOOD_COUNTER_LAYOUT_VERSION
    }

    /// #3651: operator clear of per-zone flood counters. Resets the helper's
    /// cumulative store so the pre-clear total is not snapped back on the next
    /// 1 s status poll (the load-bearing half of the operator clear — clearing
    /// only the Go offset map would be undone within a second).
    ///
    /// A cleared zone then reads as NOT POPULATED rather than as zero:
    /// `FloodCounterStore::snapshot` omits all-zero rows, so a just-cleared zone
    /// produces no row, and the Go side replaces its offset map from that
    /// snapshot (`ReplaceFloodCounterOffsets`) rather than overwriting row by
    /// row — so the offset is dropped, not set to 0.
    pub fn clear_flood_counters(&self) {
        self.forwarding.flood_counter_store.clear();
    }

    /// TEST SCAFFOLDING (#6938): seed one zone with a recorded flood event,
    /// exactly as a worker leaves it after `record_zone_flood_drop` + a flush.
    ///
    /// It exists because the binding that matters lives OUTSIDE this package:
    /// `server::helpers::status::project_status` publishing these rows, and the
    /// `clear_flood_counters` handler arm clearing them. Those call sites were
    /// unbound precisely because every existing test reached past them into
    /// `crate::afxdp`, which `pkg`-external tests cannot do — so the seam had to
    /// be opened deliberately rather than by moving the tests inward, which
    /// would have measured the coordinator again instead of its callers.
    #[cfg(test)]
    pub(crate) fn seed_flood_counter_for_test(&mut self, zone: u32, name: &str) {
        use crate::afxdp::flood_counters::{flush_recorded_flood_counters, record_zone_flood_drop};
        use crate::afxdp::zone_slot_counters::ZoneSlotMap;
        let (map, caches) = ZoneSlotMap::build(
            &[zone],
            &self.forwarding.zone_counter_store,
            &self.forwarding.flood_counter_store,
        );
        record_zone_flood_drop(&map, zone, "syn-flood");
        flush_recorded_flood_counters(&self.forwarding.flood_counter_store, &map, &caches);
        self.forwarding.flood_counter_slot_map = std::sync::Arc::new(map);
        self.forwarding.flood_counter_caches = std::sync::Arc::new(caches);
        self.forwarding
            .zone_id_to_name
            .insert(zone, name.to_string());
    }

    /// #6983: the zone-TRAFFIC twin of `seed_flood_counter_for_test`, opened
    /// for the same reason and on the same seam. `server::tests` cannot reach
    /// into `crate::afxdp` to record and flush a zone tally itself, so binding
    /// the status publication from the caller's side needs a seeder here.
    #[cfg(test)]
    pub(crate) fn seed_zone_traffic_counter_for_test(&mut self, zone: u32, name: &str, bytes: u64) {
        use crate::afxdp::zone_counters::{flush_recorded_zone_counters, record_zone_traffic};
        use crate::afxdp::zone_slot_counters::ZoneSlotMap;
        let (map, caches) = ZoneSlotMap::build(
            &[zone],
            &self.forwarding.zone_counter_store,
            &self.forwarding.flood_counter_store,
        );
        record_zone_traffic(&map, zone, 0, bytes);
        flush_recorded_zone_counters(&self.forwarding.zone_counter_store, &map, &caches);
        self.forwarding.zone_counter_slot_map = std::sync::Arc::new(map);
        self.forwarding.zone_counter_caches = std::sync::Arc::new(caches);
        self.forwarding
            .zone_id_to_name
            .insert(zone, name.to_string());
    }

    /// Current in-memory FIB generation (the value flow-cache lookups
    /// validate against). Read by the `bump_fib_generation` control handler
    /// to build a rollback-rejection error and by tests.
    pub fn fib_generation(&self) -> u32 {
        self.validation.fib_generation
    }

    /// #6592: the ONE place a `RuntimeView` becomes worker-visible.
    ///
    /// Every publish path funnels through here, and the view is built from
    /// `self.validation` AT THE STORE — so the pair a worker observes is the
    /// coordinator's intended pair by construction, at every site, with no
    /// ordering discipline to get wrong. Before #6592 validation and
    /// forwarding were two independent `ArcSwap`s and coherence depended on
    /// each site storing them in the right order AND every reader loading them
    /// in the opposite order; an acquire/release pair can only exclude ONE of
    /// the two torn orientations that way (see `types/runtime_view.rs`).
    ///
    /// Callers must have finished mutating `self.validation` and
    /// `self.forwarding` before calling: this is the release store that
    /// publishes everything committed before it, so the #5166 CoS-map /
    /// `ha.fabrics` stores must also already have happened.
    /// Install daemon-published capture identities and route/policy inventory
    /// before the next RuntimeView store. Missing or malformed authority stays
    /// present but incomplete, so D14 rejects it rather than borrowing an old
    /// inventory.
    pub(crate) fn set_ipsec_tunnel_rows_from_snapshot(&mut self, snapshot: &ConfigSnapshot) {
        let rows =
            IpsecTunnelRows::new(snapshot.ipsec_tunnel_rows.iter().map(|row| IpsecTunnelRow {
                stn: row.stn.clone(),
                if_id: row.if_id,
                logical_ifindex: row.logical_ifindex,
            }));
        let generation = if rows.is_empty() {
            0
        } else {
            snapshot.ipsec_tunnel_snapshot_generation
        };
        self.ipsec_tunnel_rows = Arc::new(rows);
        self.ipsec_snapshot_generation = generation;
        self.pmech_inventory = Arc::new(PMechInventory::from_snapshot(
            snapshot.pmech_inventory.as_ref(),
        ));
    }

    fn store_runtime_view(&mut self, forwarding: Arc<ForwardingState>) {
        #[cfg(test)]
        let previous = self.ha.runtime.load_full();
        self.runtime_view_publication_generation =
            self.runtime_view_publication_generation.saturating_add(1);
        let view = Arc::new(RuntimeView::new_with_ipsec_authority(
            self.validation,
            forwarding,
            self.ipsec_tunnel_rows.clone(),
            self.ipsec_snapshot_generation,
            self.pmech_inventory.clone(),
            self.runtime_view_publication_generation,
        ));
        // #6592 test seam — records the INTENDED pair and the still-visible
        // PREVIOUS view, so the regression test can assert both that a worker
        // observes exactly this pair and that the capture sits BEFORE the
        // store (hoist resistance). Absent from release builds.
        #[cfg(test)]
        {
            self.runtime_view_at_publish = Some((view.clone(), previous.clone()));
            // #6593: capture EVERY sibling that must already be worker-visible
            // here, not just the CoS owner map. Taken at the same instant and
            // from the same choke point, so no publish path can bypass it.
            self.prepublish_siblings = Some(PrePublishSiblings {
                cos_owner_worker_by_queue: self.cos.owner_worker_by_queue.load_full(),
                cos_owner_live_by_queue: self.cos.owner_live_by_queue.load_full(),
                cos_root_leases: self.cos.root_leases.load_full(),
                cos_exact_backlogs: self.cos.exact_backlogs.load_full(),
                cos_queue_leases: self.cos.queue_leases.load_full(),
                cos_queue_vtime_floors: self.cos.queue_vtime_floors.load_full(),
                ha_fabrics: self.ha.fabrics.load_full(),
                previous_view: self.ha.runtime.load_full(),
            });
        }
        self.ha.runtime.publish(view);
        // #18603: AFTER the store, never before. Updating `userspace_ctrl_gen`
        // first would let the shim stamp a generation no worker can hold yet;
        // after it, the only packets that can mismatch are those already in the
        // rings or reaching a worker before its next refresh, and both stay
        // fail-closed drops (#6592).
        self.sync_ctrl_gen_after_publish();
    }

    /// #6592: publish the current `self.forwarding` paired with the current
    /// `self.validation`. Clones the forwarding tables (as every pre-#6592
    /// `ha.forwarding.store(Arc::new(self.forwarding.clone()))` site did) and
    /// rotates the worker-visible forwarding `Arc`, so workers take their
    /// rotation branch.
    ///
    /// #15188 (C08-02): this choke point deliberately does NOT strip the
    /// single-use rename metadata. The full-apply sites
    /// (`refresh_runtime_snapshot_inner`, `reconcile/snapshot::apply_snapshot`)
    /// publish through here and MUST ship `policy_session_rebinds` /
    /// `policy_rename_ancestry` on that one publish; they strip the retained
    /// `self.forwarding` copies immediately afterwards via
    /// [`Self::clear_single_use_policy_metadata`]. Stripping here instead
    /// would delete the metadata before the full apply could ship it, and
    /// helper-internal republishes (neighbor push, HA fabric refresh, FibDump,
    /// link-cycle restore, routing-domain seeds) could not be told apart from
    /// a full apply at this single choke point.
    pub(crate) fn publish_runtime_view(&mut self) {
        // Publisher-stamped PPTP epoch: advance whenever the enabled bit
        // flips versus the last publish (first publish only seeds).
        let enabled = self.forwarding.pptp_enabled();
        match self.pptp_last_enabled {
            None => {
                self.pptp_last_enabled = Some(enabled);
            }
            Some(prev) if prev != enabled => {
                self.pptp_epoch_counter = self.pptp_epoch_counter.saturating_add(1);
                self.pptp_last_enabled = Some(enabled);
            }
            _ => {}
        }
        self.forwarding.pptp_epoch = self.pptp_epoch_counter;
        self.forwarding.geoip_epoch = self.geoip_epoch_counter;
        // #18534: every forwarding Arc a worker can adopt carries a fresh
        // nonzero identity; per-flow memos of forwarding-table lookups key
        // on it (`ForwardingState::publish_epoch`).
        self.forwarding_publish_epoch_counter =
            self.forwarding_publish_epoch_counter.saturating_add(1);
        self.forwarding.publish_epoch = self.forwarding_publish_epoch_counter;
        // #19241: stamp authoritative per-zone SYN-cookie profile generations
        // and synchronize the shared validated-client cache hash keys at this
        // publish epoch so all workers share one consistent whitelist view.
        self.forwarding.syn_cookie_profile_gens = self
            .syn_cookie_profile_gens
            .reconcile(&self.forwarding.screen_profiles);
        let cache_hash_keys = self
            .forwarding
            .syn_cookie_master_key
            .0
            .map(|k| crate::screen::SynCookieCodec::new(k).cache_hash_keys());
        self.syn_cookie_validated
            .sync_hash_keys_for_epoch(self.forwarding.publish_epoch, cache_hash_keys);
        let forwarding = Arc::new(self.forwarding.clone());
        self.store_runtime_view(forwarding);
    }

    /// #15188 (C08-02): strip the single-use rename metadata from the
    /// RETAINED forwarding after a full snapshot apply has published it.
    ///
    /// `policy_session_rebinds` and `policy_rename_ancestry` describe exactly
    /// one commit's rename. The full apply's `publish_runtime_view` clone
    /// ships them to the workers, whose rotation branch consumes them once
    /// (`rematch_bound_first_policy_sessions` /
    /// `rebind_policy_sessions_from_snapshot` in `worker/loop_body`). If the
    /// retained `self.forwarding` kept them, the next helper-internal
    /// republish — a neighbor push (`apply_manager_neighbors_with_permanent`)
    /// or an HA fabric refresh (`refresh_fabric_links`), both of which clone
    /// `self.forwarding` through `publish_runtime_view` — would re-ship the
    /// same records on a fresh forwarding `Arc`. Every worker would take its
    /// rotation branch on that `Arc` and re-apply every record (two BPF
    /// conntrack restamps plus shared-table restamps per record) with no
    /// generation check, until the next Go partial or full publish happened
    /// to clear them. Clearing the retained copies here makes every such
    /// helper clone ship `rebinds=0` / `ancestry=0` by construction, so a
    /// record is applied exactly once per config generation.
    ///
    /// Only the retained copies are cleared: the `Arc` the full apply just
    /// published keeps its metadata, so workers still consume that apply's
    /// rename exactly once. A later full apply rebuilds `self.forwarding`
    /// from the new snapshot and ships its own fresh metadata before this
    /// runs again — the strip is per-apply, not a latch.
    pub(crate) fn clear_single_use_policy_metadata(&mut self) {
        self.forwarding.policy_session_rebinds.clear();
        self.forwarding.policy_rename_ancestry.clear();
    }

    /// #6592: publish a VALIDATION-ONLY change, reusing the forwarding `Arc`
    /// that is already worker-visible.
    ///
    /// This is what preserves #1188 across the atomic pairing. The alternative
    /// design — inlining `ValidationState` into `ForwardingState` — would make
    /// every FIB bump clone the whole forwarding state here and rotate the
    /// worker-visible `Arc`, forcing each worker through its expensive
    /// rotation branch (screen-profile and opening-override clones, cold-path
    /// slot rescan, input-filter session purges, CoS runtime reset) for a
    /// change that touched no table. Reusing the published `Arc` keeps the
    /// worker's `Arc::ptr_eq` short-circuit hitting exactly as before; the
    /// only cost is one small `RuntimeView` allocation on a cold path.
    ///
    /// It deliberately reads the PUBLISHED forwarding rather than
    /// `self.forwarding`: republishing means "same tables, newer stamps", and
    /// the published `Arc` is by definition the tables workers already hold.
    pub(crate) fn republish_runtime_validation(&mut self) {
        let forwarding = self.ha.runtime.load().forwarding().clone();
        self.store_runtime_view(forwarding);
    }

    /// #6592 test accessor: the WORKER-VISIBLE validation — the validation half
    /// of the currently published [`RuntimeView`]. Replaces the reads of the
    /// former `shared_validation` `ArcSwap` in tests that assert what a worker
    /// would observe.
    ///
    /// It is distinct from `self.validation` only in WHERE it is read from, not
    /// in value: since #3766 there is no reachable state in which the two
    /// disagree. Every site that assigns `self.validation` publishes it before
    /// the function can return — `refresh_runtime_snapshot_inner` and
    /// `apply_snapshot` both do the whole fallible build BEFORE the assignment,
    /// leaving no `return` / `?` / panic between assignment and publish;
    /// `bump_fib_generation` refuses a rollback before writing anything; and
    /// `stop_inner` defaults both halves adjacently. That property is
    /// LOAD-BEARING for this PR: `update_neighbors` and `refresh_fabric_links`
    /// now publish through `publish_runtime_view`, which carries
    /// `self.validation` along with the forwarding they came to update. On
    /// master those sites stored forwarding only and never touched validation,
    /// so if an abort COULD strand a bumped `self.validation`, a later
    /// `SyncFabricState` or neighbor push would publish that stranded
    /// generation against old forwarding — the #6592 mirror, moved to the
    /// writer side. It cannot, and that must stay true.
    #[cfg(test)]
    pub(in crate::afxdp) fn published_validation(&self) -> ValidationState {
        self.ha.runtime.load().validation()
    }

    /// #6592 test fixture: stand in for "a prior generation was successfully
    /// published and workers are running on it". Replaces the former
    /// `shared_validation.store(...)` fixture calls.
    ///
    /// It sets `self.validation` and publishes through the SAME choke point the
    /// production paths use, rather than storing a view directly. Two reasons:
    /// the seeded state is coherent by construction (a fixture cannot
    /// accidentally seed a validation the coordinator does not hold), and the
    /// tree is left with exactly ONE `ha.runtime.store(` — so
    /// `tests/runtime_view_publish_canary.rs` can pin that count with no
    /// cfg(test) exemption to reason about. Callers may still assign
    /// `self.validation` themselves first; that is now redundant but reads as
    /// the intent.
    #[cfg(test)]
    pub(in crate::afxdp) fn seed_published_validation(&mut self, validation: ValidationState) {
        self.validation = validation;
        self.republish_runtime_validation();
    }

    /// Bump just the FIB generation counter without a full snapshot rebuild.
    /// Workers will invalidate flow cache entries with stale FIB generations.
    ///
    /// #3767 (H5): flow-cache validation is EQUALITY based, not monotone —
    /// `flow_cache.rs` treats an entry as stale only when
    /// `entry.stamp.fib_generation != lookup.fib_generation`. So publishing an
    /// OLD or reused generation (a stale/duplicate/corrupt control message, or
    /// a shim counter that was reset to a lower value) would make cache
    /// entries that a prior bump already invalidated MATCH validation again,
    /// reviving a forwarding decision after a route withdrawal / failover.
    ///
    /// A lightweight route-only overlay bump is monotone by construction on
    /// the Go side (`Manager.BumpFIBGeneration` increments the shim counter),
    /// so a value strictly lower than the current in-memory generation is
    /// never legitimate here — reject it and leave `self.validation` and the
    /// shared validation Arc untouched. A full-snapshot generation transition
    /// runs through `refresh_runtime_snapshot`, which assigns `self.validation`
    /// directly and is intentionally NOT gated by this monotonicity check, so
    /// a legitimate config-transition reset still lands.
    ///
    /// Returns `true` when the bump was applied, `false` when it was refused
    /// as a rollback.
    #[cfg(test)]
    #[must_use]
    pub fn bump_fib_generation(&mut self, fib_generation: u32) -> bool {
        if fib_generation < self.validation.fib_generation {
            return false;
        }
        self.validation.fib_generation = fib_generation;
        // #6592: publish the new stamps paired with the forwarding tables
        // workers already hold. No rebuild, no forwarding-Arc rotation —
        // `republish_runtime_validation` reuses the published `Arc`, so the
        // #1188 short-circuit still short-circuits.
        self.republish_runtime_validation();
        true
    }
    /// Apply a route-only FIB bump and its P-MECH authority as one worker-view
    /// publication. Rollbacks are checked before either authority is changed.
    pub(crate) fn bump_fib_generation_with_snapshot(&mut self, snapshot: &ConfigSnapshot) -> bool {
        if snapshot.fib_generation < self.validation.fib_generation {
            return false;
        }
        self.set_ipsec_tunnel_rows_from_snapshot(snapshot);
        self.validation.fib_generation = snapshot.fib_generation;
        self.republish_runtime_validation();
        true
    }
}

/// #2218: collect the nonzero per-rule NAT counter ids referenced by a
/// snapshot (SNAT + DNAT + static), for `NatCounterStore::reconcile_ids`.
/// Mirrors `policy_counters.reconcile_rules(&snapshot.policies)`.
pub(super) fn snapshot_active_nat_counter_ids(
    snapshot: &crate::protocol::ConfigSnapshot,
) -> Vec<u32> {
    let mut ids: Vec<u32> = Vec::new();
    for rule in &snapshot.source_nat_rules {
        if rule.counter_id != 0 {
            ids.push(rule.counter_id);
        }
    }
    for rule in &snapshot.destination_nat_rules {
        if rule.counter_id != 0 {
            ids.push(rule.counter_id);
        }
    }
    for rule in &snapshot.static_nat_rules {
        if rule.counter_id != 0 {
            ids.push(rule.counter_id);
        }
    }
    ids
}

fn build_mirror_target_map(
    identities: &BTreeMap<u32, BindingIdentity>,
    live: &BTreeMap<u32, Arc<BindingLiveState>>,
) -> MirrorTargetMap {
    let mut out = MirrorTargetMap::default();
    for (slot, ident) in identities {
        let Some(binding_live) = live.get(slot) else {
            continue;
        };
        out.insert(ident, binding_live.clone());
    }
    out
}

/// #20164: resolve a Junos config interface name or Linux netdev name (including
/// unit-0 `.0` fallback) to its current logical ifindex inside `forwarding`.
pub(crate) fn resolve_forwarding_ifindex_in_state(
    forwarding: &ForwardingState,
    name: &str,
) -> Option<i32> {
    if name.is_empty() {
        return None;
    }
    for (&ifidx, cfg_name) in &forwarding.ifindex_to_config_name {
        if cfg_name == name {
            return Some(ifidx);
        }
    }
    for (&ifidx, linux_name) in &forwarding.ifindex_to_name {
        if linux_name == name {
            return Some(ifidx);
        }
    }
    if let Some((base, "0")) = name.split_once('.') {
        for (&ifidx, cfg_name) in &forwarding.ifindex_to_config_name {
            if cfg_name == base {
                return Some(ifidx);
            }
        }
        let linux_base = base.replace('/', "-");
        for (&ifidx, linux_name) in &forwarding.ifindex_to_name {
            if linux_name == &linux_base || linux_name == base {
                return Some(ifidx);
            }
        }
    }
    None
}

/// Reports whether `ifindex` has a usable forwarding egress table entry or
/// native tunnel endpoint inside `forwarding` (#19646 / #20164).
pub(crate) fn has_forwarding_egress_in_state(forwarding: &ForwardingState, ifindex: i32) -> bool {
    ifindex > 0
        && (forwarding.egress.contains_key(&ifindex)
            || forwarding.tunnel_endpoint_by_ifindex.contains_key(&ifindex))
}

#[cfg(test)]
impl Coordinator {
    /// #2962 test seam: install a worker handle whose `session_export_ack`
    /// never advances on its own, and return the ack atomic so the caller
    /// (e.g. the server-level dispatcher test in `crate::server::tests`) can
    /// control when the owner-RG export ack-wait completes. Lets a test
    /// prove the global `ServerState` lock is NOT held across the wait.
    pub(crate) fn test_install_export_worker(&mut self, worker_id: u32) -> Arc<AtomicU64> {
        let ack = Arc::new(AtomicU64::new(0));
        let handle = WorkerHandle {
            stop: Arc::new(crate::afxdp::CachePaddedAtomicBool::new(false)),
            heartbeat: Arc::new(crate::afxdp::CachePaddedAtomicU64::new(0)),
            commands: Arc::new(crate::afxdp::WorkerCommandQueue::new()),
            session_export_ack: ack.clone(),
            cos_status: std::sync::Arc::new(crate::afxdp::WorkerCoSStatusSlot::new()),
            runtime_atomics: Arc::new(super::worker_runtime::WorkerRuntimeAtomics::new()),
            cold_path_atomics: Arc::new(super::cold_path_hist::WorkerColdPathAtomics::new()),
        };
        // #6242: register the whole runtime record (handle + empty
        // observability slots) as one op — the export test only drives the
        // handle's `session_export_ack`.
        self.workers
            .register(worker_id, WorkerRuntimeRecord::for_test(handle), None);
        ack
    }

    /// #9344: seed a live binding with `count` pending session deltas so a
    /// control-socket-level export test can drive the CAPPED/paged path.
    ///
    /// The unit tests around `wait_and_collect` can build these buffers
    /// directly; a dispatcher-level test cannot, because it only holds the
    /// `ServerState` mutex. Without this the whole path from a
    /// `SessionExportRequest` to `ControlResponse.session_export_more` is
    /// untested end to end — which is exactly the seam a mutation of the
    /// handler's one assignment line survived.
    pub(crate) fn test_seed_binding_session_deltas(&mut self, slot: u32, count: usize) {
        let live = std::sync::Arc::new(super::BindingLiveState::new());
        for _ in 0..count {
            live.push_session_delta(crate::protocol::SessionDeltaInfo::default());
        }
        self.workers.live.insert(slot, live);
    }

    /// #9344: seed the installed worker's dedicated export buffer for
    /// control-socket paging tests. A fresh kick consumes the next sequence,
    /// so tag fixtures with the same token it will allocate.
    pub(crate) fn test_seed_export_buffer_deltas(&mut self, worker_id: u32, count: usize) {
        let token = self
            .sessions
            .export_seq
            .load(std::sync::atomic::Ordering::Relaxed)
            .saturating_add(1);
        let record = self
            .workers
            .records()
            .get(&worker_id)
            .cloned()
            .expect("export test worker");
        for _ in 0..count {
            record
                .export_buffer
                .push_export_open(token, crate::protocol::SessionDeltaInfo::default())
                .expect("export fixture fits");
        }
    }
}

// #7160 (#2387): the routing-domain accessors the session-sync handler calls.
// Split out of this file to keep it under the modularity floor
// (docs/engineering-style.md); it is one cohesive pair of readers over
// `self.forwarding`, so it is a clean seam rather than an arbitrary cut.
#[path = "routing_domain.rs"]
mod routing_domain;

#[cfg(test)]
#[path = "ipsec_inner_dead_worker_15149_tests.rs"]
mod ipsec_inner_dead_worker_15149_tests;

#[cfg(test)]
#[path = "forwarding_publish_epoch_18534_tests.rs"]
mod forwarding_publish_epoch_18534_tests;

#[cfg(test)]
#[path = "cos_backlog_dead_worker_19025_tests.rs"]
mod cos_backlog_dead_worker_19025_tests;

#[cfg(test)]
#[path = "nat_gen_teardown_quarantine_19315_tests.rs"]
mod nat_gen_teardown_quarantine_19315_tests;

#[cfg(test)]
#[allow(unused_must_use)] // #17144: fixture setup discards; dedicated cells assert outcomes.
#[path = "tests.rs"]
mod tests;

/// Test-only worker bundle for server-level policy-list cells: owns the
/// registered queue and the worker table the pump scans. Zero production
/// surface (cfg(test)); the only bridge letting server tests drive a
/// populated coordinator without widening afxdp worker plumbing.
#[cfg(test)]
pub(crate) struct ListTestWorker {
    queue: std::sync::Arc<crate::afxdp::WorkerCommandQueue>,
    table: crate::session::SessionTable,
}

/// Registers worker `id` with an empty command queue; returns its bundle.
#[cfg(test)]
pub(crate) fn register_list_test_worker(coordinator: &mut Coordinator, id: u32) -> ListTestWorker {
    let queue = std::sync::Arc::new(crate::afxdp::WorkerCommandQueue::new());
    let handle = super::types::WorkerHandle {
        stop: std::sync::Arc::new(crate::afxdp::CachePaddedAtomicBool::new(false)),
        heartbeat: std::sync::Arc::new(crate::afxdp::CachePaddedAtomicU64::new(0)),
        commands: queue.clone(),
        session_export_ack: std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0)),
        cos_status: std::sync::Arc::new(crate::afxdp::WorkerCoSStatusSlot::new()),
        runtime_atomics: std::sync::Arc::new(super::worker_runtime::WorkerRuntimeAtomics::new()),
        cold_path_atomics: std::sync::Arc::new(super::cold_path_hist::WorkerColdPathAtomics::new()),
    };
    coordinator.workers.register(
        id,
        worker_manager::WorkerRuntimeRecord::for_test(handle),
        None,
    );
    ListTestWorker {
        queue,
        table: crate::session::SessionTable::new(),
    }
}

#[cfg(test)]
impl ListTestWorker {
    /// Installs one forward row; returns its live identity.
    #[cfg(test)]
    pub(crate) fn install_policy_row(
        &mut self,
        key: crate::session::SessionKey,
        policy_id: u32,
        now_ns: u64,
    ) -> u64 {
        let decision = crate::session::SessionDecision {
            resolution: super::types::ForwardingResolution {
                disposition: super::types::ForwardingDisposition::NoRoute,
                local_ifindex: 0,
                egress_ifindex: 0,
                tx_ifindex: 0,
                tunnel_endpoint_id: 0,
                next_hop: None,
                neighbor_mac: None,
                src_mac: None,
                tx_vlan_id: 0,
                source_ifindex: 0,
                route_mtu: 0,
                transport_route_mtu: 0,
                outer_egress_ifindex: 0,
            },
            nat: crate::nat::NatDecision::default(),
            install_table_domain: 0,
            install_table_check: 0,
        };
        let metadata = crate::session::SessionMetadata {
            peer_egress_ifindex: None,
            forward_wire_alias_origin: false,
            ingress_zone: 1,
            egress_zone: 2,
            ingress_zone_check: 0,
            egress_zone_check: 0,
            ingress_ifindex: 0,
            ingress_vlan_id: 0,
            forward_ingress_vlan_id: None,
            owner_rg_id: 1,
            fabric_ingress: true,
            is_reverse: false,
            nat64_reverse: None,
            log_session_init: false,
            log_session_close: false,
            policy_id,
            inactivity_timeout_ns: None,
            policy_counter_idx: 0,
            policy_counter: None,
            nat_scope_ifindex: None,
        };
        assert!(self.table.install_with_protocol_with_origin(
            key.clone(),
            decision,
            metadata,
            crate::session::SessionOrigin::ForwardFlow,
            now_ns,
            crate::afxdp::PROTO_TCP,
            0x10,
        ));
        self.table.session_id_for(&key)
    }

    /// Single-pass pump (the dispatch the worker loop runs).
    #[cfg(test)]
    pub(crate) fn pump(&mut self) {
        let forwarding = ForwardingState::default();
        let ha_state = std::collections::BTreeMap::new();
        let neighbors =
            std::sync::Arc::new(crate::afxdp::sharded_neighbor::ShardedNeighborMap::new());
        super::session_glue::apply_worker_commands(
            &self.queue,
            &mut self.table,
            crate::afxdp::bpf_map::SteeringMap::unshared_for_test(-1),
            -1,
            -1,
            &forwarding,
            &ha_state,
            &neighbors,
            0,
            &mut std::collections::VecDeque::new(),
        );
    }
}
