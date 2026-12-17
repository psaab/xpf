use super::*;
// #5289: per-worker exception-ring reconstruction on the status thread.
use crate::afxdp::disposition::{
    EXCEPTION_RING_CAPACITY, ExceptionEvent, MonoWallAnchor, ResolutionEvent,
};

/// Operator-status surface split out of `coordinator/mod.rs` to keep
/// the gRPC / HTTP status methods in one place. Most are pure-read
/// snapshots (e.g. `cos_statuses` loads ArcSwap values and aggregates
/// them); the one exception is `drain_session_deltas`, which mutates
/// per-binding state by popping entries off `pending_session_deltas`
/// and bumping `session_delta_drained`. Coordinator lifecycle
/// (worker spawn / shutdown / reconcile) and HA reconciliation state
/// stay in mod.rs and ha.rs.
impl super::Coordinator {
    /// #13289: process-wide #10597 WireGuard uncovered-queue telemetry.
    /// These atomics are shared across workers, so read directly rather than
    /// summing per-worker state.
    pub fn wg_uncovered_enqueued_total(&self) -> u64 {
        crate::afxdp::wg_uncovered_forward::WG_UNCOVERED_ENQUEUED_TOTAL.load(Ordering::Relaxed)
    }

    pub fn wg_uncovered_stale_total(&self) -> u64 {
        crate::afxdp::wg_uncovered_forward::WG_UNCOVERED_STALE_TOTAL.load(Ordering::Relaxed)
    }

    pub fn wg_uncovered_malformed_total(&self) -> u64 {
        crate::afxdp::wg_uncovered_forward::WG_UNCOVERED_MALFORMED_TOTAL.load(Ordering::Relaxed)
    }

    pub fn wg_uncovered_nonlocal_total(&self) -> u64 {
        crate::afxdp::wg_uncovered_forward::WG_UNCOVERED_NONLOCAL_TOTAL.load(Ordering::Relaxed)
    }

    pub fn wg_uncovered_queue_full_total(&self) -> u64 {
        crate::afxdp::wg_uncovered_forward::WG_UNCOVERED_QUEUE_FULL_TOTAL.load(Ordering::Relaxed)
    }

    pub fn wg_uncovered_queue_shed_total(&self) -> u64 {
        crate::afxdp::wg_uncovered_forward::WG_UNCOVERED_QUEUE_SHED_TOTAL.load(Ordering::Relaxed)
    }

    pub fn wg_uncovered_queue_orphan_total(&self) -> u64 {
        crate::afxdp::wg_uncovered_forward::WG_UNCOVERED_QUEUE_ORPHAN_TOTAL.load(Ordering::Relaxed)
    }

    pub fn wg_uncovered_queue_poison_recoveries(&self) -> u64 {
        crate::afxdp::wg_uncovered_forward::WG_UNCOVERED_QUEUE_POISON_RECOVERIES
            .load(Ordering::Relaxed)
    }

    /// #17201: TupleGate mutex poison recoveries (shard, entry and
    /// admission locks). Process-global atomic, read directly like the
    /// WG uncovered twin above. Surfaced as
    /// `xpf_tuple_gate_poison_recoveries_total`.
    pub fn tuple_gate_poison_recoveries(&self) -> u64 {
        crate::afxdp::bpf_map::tuple_gate_poison_recoveries()
    }

    /// #19153 fold 2 (r24 P3): packets dropped because their shared-hit
    /// materialize found a current row that differs from the resolve's
    /// capture, or the captured incarnation gone. Process-global atomic, read
    /// directly like the TupleGate twin above. Surfaced as
    /// `xpf_userspace_materialize_divergence_drops_total`; a normal takeover
    /// is expected to leave it at 0.
    pub fn materialize_divergence_drops(&self) -> u64 {
        crate::afxdp::session_glue::materialize_divergence_drops()
    }

    /// #19173 fold (r24 P3-2): flow-cache hits refused because the backing
    /// row was replaced by another incarnation since the seed (the replaced
    /// subset of the `post_hit_session_dead_no_record` eviction arm).
    /// Process-global atomic, read directly like the TupleGate twin above.
    /// Surfaced as `xpf_userspace_flow_cache_replaced_evictions_total`.
    pub fn flow_cache_replaced_evictions_total(&self) -> u64 {
        crate::afxdp::flow_cache::flow_cache_replaced_evictions()
    }

    /// #19149: synced-session promotion attempts deferred because the
    /// non-blocking tuple-gate install permit was refused (import/delete
    /// lease, sibling install/publish permit, full gate shard, or map-wide
    /// clear fence). Process-global cold atomic, read directly like the
    /// materialize-divergence and flow-cache-replaced twins above. Surfaced as
    /// `xpf_userspace_synced_promotion_deferred_permit_total`.
    pub fn synced_promotion_deferred_permit_total(&self) -> u64 {
        crate::afxdp::session_glue::synced_promotion_deferred_permit()
    }

    pub fn dynamic_neighbor_status(&self) -> (usize, u64) {
        let entries = self.neighbors.dynamic.len();
        let generation = self.neighbors.generation.load(Ordering::Relaxed);
        (entries, generation)
    }

    /// #6034: the highest authoritative manager-neighbor REPLACE generation
    /// applied so far (ACK'd back to the Go manager in `ProcessStatus`).
    /// Distinct from `dynamic_neighbor_status`'s resolver epoch — this only
    /// advances on an accepted versioned `update_neighbors` replace and lets
    /// the manager confirm a clear/replace landed (retaining retry debt on a
    /// non-advanced ACK).
    pub fn last_applied_manager_neighbor_generation(&self) -> u64 {
        self.neighbors
            .applied_manager_generation
            .load(Ordering::Relaxed)
    }

    /// #5673: cumulative data-path neighbor learns refused by the aggregate
    /// dynamic-neighbor map cap (`MAX_DYNAMIC_NEIGHBORS_PER_SHARD`). The
    /// counter is a single map-wide atomic (the map is shared across all
    /// workers via `Arc`), so this reads it directly rather than summing
    /// per-binding like the `pending_neigh_*` counters. Surfaced as
    /// `xpf_userspace_dynamic_neighbor_learn_cap_drops_total`.
    pub fn dynamic_neighbor_learn_cap_drops_total(&self) -> u64 {
        self.neighbors.dynamic.learn_cap_drops()
    }

    /// #10097: cumulative NDP Neighbor Advertisement learns refused because
    /// the IPv6 chain carried a Fragment header. The parser counter is a
    /// process-global atomic: every worker uses the same parser, so this
    /// reads it directly. Surfaced as
    /// `xpf_userspace_ndp_na_frag_refused_total`.
    pub fn ndp_na_frag_refused_total(&self) -> u64 {
        crate::afxdp::parser::NDP_NA_FRAG_REFUSED.load(Ordering::Relaxed)
    }

    /// #10097: cumulative NDP Neighbor Advertisement learns refused because
    /// the IPv6 source was not valid on-link unicast. Surfaced as
    /// `xpf_userspace_ndp_na_bad_source_refused_total`.
    pub fn ndp_na_bad_source_refused_total(&self) -> u64 {
        crate::afxdp::parser::NDP_NA_BAD_SOURCE_REFUSED.load(Ordering::Relaxed)
    }

    /// #11075/#12074: cumulative count of established sessions present when
    /// workers observe a FIB-generation advance. Stale entries re-resolve on
    /// their next hit (#11373), and zone policy is re-judged if the egress
    /// zone changes. Surfaced as
    /// `xpf_userspace_route_change_unrejudged_sessions_total`.
    pub fn route_change_unrejudged_sessions_total(&self) -> u64 {
        crate::afxdp::poll_descriptor::ROUTE_CHANGE_UNREJUDGED_SESSIONS_TOTAL
            .load(Ordering::Relaxed)
    }

    /// #3773 (M13): cumulative count of fabric links skipped for a MALFORMED
    /// value (invalid parent ifindex / unparseable peer address / a NON-EMPTY
    /// unparseable local|peer MAC). Surfaced as
    /// `xpf_userspace_fabric_link_skipped_malformed_total`.
    pub fn fabric_link_skipped_malformed_total(&self) -> u64 {
        crate::afxdp::forwarding::FABRIC_LINK_SKIPPED_MALFORMED.load(Ordering::Relaxed)
    }

    /// #3773 (M13): cumulative count of fabric links skipped for an UNRESOLVED
    /// peer/local MAC (an EMPTY MAC field awaiting neighbor/interface
    /// resolution — the expected late-resolution transient). Surfaced as
    /// `xpf_userspace_fabric_link_unresolved_peer_total`.
    pub fn fabric_link_unresolved_peer_total(&self) -> u64 {
        crate::afxdp::forwarding::FABRIC_LINK_UNRESOLVED_PEER.load(Ordering::Relaxed)
    }
    /// #11061: current count of zones whose fabric stamp cannot select one
    /// routing domain. This is configuration state from the worker-published
    /// forwarding snapshot, not a per-packet count.
    pub fn ambiguous_fabric_zone_count(&self) -> u64 {
        self.ha
            .runtime
            .load()
            .forwarding()
            .ambiguous_fabric_zone_ids
            .len() as u64
    }

    /// #710: sum of `no_owner_binding_drops` across every binding's
    /// `BindingLiveState`. The per-binding increment site lives in
    /// `apply_worker_shaped_tx_requests` and mechanically lands on
    /// `bindings.first_mut()` (there is no binding to attribute to —
    /// the whole point of the counter is that the request's egress
    /// has no binding on this worker). Summing across every binding's
    /// live state gives the cluster-wide total regardless of which
    /// worker's "first binding" the increments landed on. This is the
    /// only operator-facing surface for this counter.
    pub fn cos_no_owner_binding_drops_total(&self) -> u64 {
        self.workers
            .live
            .values()
            .map(|live| live.no_owner_binding_drops.load(Ordering::Relaxed))
            .sum()
    }

    /// #1782: sum of per-binding `neg_neigh_fast_fail` across every
    /// `BindingLiveState`. Mirrors `cos_no_owner_binding_drops_total`:
    /// the increment lands on whichever binding owns the worker that
    /// fast-failed, and summing across all live states gives the
    /// cluster-wide total. Surfaced as
    /// `xpf_userspace_neg_neigh_fast_fail_total`.
    pub fn neg_neigh_fast_fail_total(&self) -> u64 {
        self.workers
            .live
            .values()
            .map(|live| live.neg_neigh_fast_fail.load(Ordering::Relaxed))
            .sum()
    }

    /// #10021: sum established-session revocations by live zone policy across
    /// every binding. This is the release-visible counterpart of the
    /// debug-log `policy_revoked_sessions` fold and counts sessions rather
    /// than packets. Surfaced as
    /// `xpf_userspace_policy_revoked_sessions_total`.
    pub fn policy_revoked_sessions_total(&self) -> u64 {
        self.workers
            .live
            .values()
            .map(|live| live.policy_revoked_sessions.load(Ordering::Relaxed))
            .sum()
    }

    /// #16215: sum stale source-NAT revocations across every binding.
    /// Surfaced as `xpf_userspace_snat_revoked_sessions_total`.
    pub fn snat_revoked_sessions_total(&self) -> u64 {
        self.workers
            .live
            .values()
            .map(|live| live.snat_revoked_sessions.load(Ordering::Relaxed))
            .sum()
    }

    /// #1782: sum of per-binding `pending_neigh_duplicate_drops` across
    /// every `BindingLiveState`. Counts ONLY the H5 sibling drops where
    /// the `(egress_ifindex, next_hop)` key was already pending — not
    /// the capacity-drop case. Surfaced as
    /// `xpf_userspace_pending_neigh_duplicate_drops_total`.
    pub fn pending_neigh_duplicate_drops_total(&self) -> u64 {
        self.workers
            .live
            .values()
            .map(|live| live.pending_neigh_duplicate_drops.load(Ordering::Relaxed))
            .sum()
    }

    /// #1902: sum of per-binding `pending_neigh_decap_drops` across
    /// every `BindingLiveState`. Counts GRE-decapped MissingNeighbor
    /// packets refused pending_neigh admission (the buffered desc/meta
    /// pairing would retry-TX a mis-rewritten outer frame). Surfaced as
    /// `xpf_userspace_pending_neigh_decap_drops_total`.
    pub fn pending_neigh_decap_drops_total(&self) -> u64 {
        self.workers
            .live
            .values()
            .map(|live| live.pending_neigh_decap_drops.load(Ordering::Relaxed))
            .sum()
    }

    /// #2375/#15096: sum of per-binding `pending_neigh_capacity_drops`
    /// across every `BindingLiveState`. Counts MissingNeighbor packets
    /// for a NEW distinct `(egress_ifindex, next_hop)` refused because
    /// `pending_neigh` is at the binding's effective cap — the
    /// distinct-hop exhaustion / scan failure mode. Kept separate from
    /// `pending_neigh_duplicate_drops_total` (normal cold-start
    /// coalescing). Surfaced as
    /// `xpf_userspace_pending_neigh_capacity_drops_total`.
    pub fn pending_neigh_capacity_drops_total(&self) -> u64 {
        self.workers
            .live
            .values()
            .map(|live| live.pending_neigh_capacity_drops.load(Ordering::Relaxed))
            .sum()
    }

    /// #1771 §2.6: distinct unresolved `(egress_ifindex, next_hop)` keys
    /// currently buffered across every binding's `pending_neigh` map
    /// (gauge). Each per-binding value is a `len()` snapshot published
    /// by the owning worker at its ~65ms debug-state tick; the sum is
    /// the cluster-wide count of next-hops with a packet parked waiting
    /// for neighbor resolution. Surfaced as
    /// `xpf_userspace_neighbor_pending_keys`.
    pub fn neighbor_pending_keys_total(&self) -> u64 {
        self.workers
            .live
            .values()
            .map(|live| live.pending_neigh_keys.load(Ordering::Relaxed))
            .sum()
    }

    /// #1771 §2.6: keys currently held across every binding's negative
    /// neighbor cache (gauge; lazy-TTL upper bound — see the
    /// `BindingLiveState::neg_neigh_keys` doc). Surfaced as
    /// `xpf_userspace_neg_neigh_keys`.
    pub fn neg_neigh_keys_total(&self) -> u64 {
        self.workers
            .live
            .values()
            .map(|live| live.neg_neigh_keys.load(Ordering::Relaxed))
            .sum()
    }

    /// #1789: total failed USERSPACE_SESSIONS BPF-map publishes. Sum of
    /// the per-binding `session_publish_errors` atomics (worker poll
    /// sites, mirroring `neg_neigh_fast_fail_total`) plus the shared
    /// `SESSION_PUBLISH_ERRORS_SHARED` static (HA upsert, session-glue
    /// worker publish, post-reconcile replay, activation/reverse prewarm
    /// — sites with no binding context). A nonzero value is the
    /// cause-side signal for rising XDP-shim NO_SESSION degraded-path
    /// fallbacks (session map at capacity, stale/invalid fd after
    /// reconcile). Surfaced as
    /// `xpf_userspace_session_publish_errors_total`.
    pub fn session_publish_errors_total(&self) -> u64 {
        let per_binding: u64 = self
            .workers
            .live
            .values()
            .map(|live| live.session_publish_errors.load(Ordering::Relaxed))
            .sum();
        per_binding.saturating_add(SESSION_PUBLISH_ERRORS_SHARED.load(Ordering::Relaxed))
    }

    /// #4800 new-flow-install contention surface. Six process-global
    /// counters that, read as three (denominator, contended) pairs plus a
    /// depth high-water, say WHICH of the cross-worker synchronization
    /// points on the new-flow install path is saturating — the question a
    /// flat new-flows/sec plateau cannot answer on its own.
    ///
    /// `shared_session_publishes_total` is the publish-leg new-flow rate;
    /// `shared_session_publish_lock_{acquisitions,contended}_total` are the
    /// map-mutex pair scoped to `publish_shared_session` alone.
    /// `session_replication_{upserts,enqueued}_total` give the call rate
    /// and the live-sibling multiplier (`enqueued / upserts`), which excludes
    /// dead-worker legs skipped by #12192; `session_replication_lock_contended_total`
    /// is the blocked subset of those live enqueues, and
    /// `session_replication_queue_depth_max` is the monotonic high-water
    /// sibling-queue depth — contention means producers collided, depth
    /// means the consumer is not keeping up, and the two have different
    /// remedies.
    ///
    /// Surfaced as `xpf_userspace_shared_session_publishes_total` and
    /// siblings. The NAT-allocator leg of the same question lives on the
    /// per-pool `SourceNatPoolStatus` (`live_lock_*`), because that mutex
    /// is per pool, not per process.
    pub fn shared_session_publishes_total(&self) -> u64 {
        crate::afxdp::shared_ops::SHARED_SESSION_PUBLISHES.load(Ordering::Relaxed)
    }

    pub fn shared_session_publish_lock_acquisitions_total(&self) -> u64 {
        crate::afxdp::shared_ops::SHARED_SESSION_PUBLISH_LOCK_ACQUISITIONS.load(Ordering::Relaxed)
    }

    pub fn shared_session_publish_lock_contended_total(&self) -> u64 {
        crate::afxdp::shared_ops::SHARED_SESSION_PUBLISH_LOCK_CONTENDED.load(Ordering::Relaxed)
    }

    /// #8486: owner-RG index filings declined because the peer-supplied
    /// `owner_rg_id` was outside the 0..15 range the Go strict validator
    /// enforces.
    ///
    /// Exposed rather than left as an internal counter, because an internal
    /// counter nothing reads is a claim written into inert code: it would
    /// record the decline and no operator would ever see one. Nonzero here
    /// means a peer is sending redundancy-group ids this cluster's own strict
    /// path would reject — a config skew worth investigating, and the only
    /// externally visible sign that the bound is doing anything.
    ///
    /// Counts ONLY out-of-range ids. The ordinary "no redundancy group" case
    /// (id 0, which every standalone session carries) is not a decline and is
    /// not counted; counting it would make this read as an attack on every
    /// non-clustered box and bury the signal.
    pub fn owner_rg_filings_declined_total(&self) -> u64 {
        crate::afxdp::shared_ops::OWNER_RG_FILINGS_DECLINED.load(Ordering::Relaxed)
    }

    /// #15104: live size and saturation of the two shared ambiguity
    /// indexes (`nat_ambiguities` / `wire_ambiguities`). Saturation is
    /// computed from the live population, so these gauges fall again once
    /// removals drop the population below `MAX_KEYS` (16,384). A saturated
    /// index fails every shared reverse/wire uniqueness proof closed
    /// until then — the operator-visible sign that the bound is doing
    /// anything. Surfaced as `xpf_userspace_shared_nat_ambiguity_*` and
    /// `xpf_userspace_shared_wire_ambiguity_*`.
    pub fn shared_nat_ambiguity_keys(&self) -> u64 {
        crate::afxdp::shared_ops::lock_shared_recover(
            &self.sessions.owner_rg_indexes.nat_ambiguities,
        )
        .len() as u64
    }

    pub fn shared_nat_ambiguity_saturated(&self) -> u64 {
        u64::from(
            crate::afxdp::shared_ops::lock_shared_recover(
                &self.sessions.owner_rg_indexes.nat_ambiguities,
            )
            .saturated(),
        )
    }

    pub fn shared_wire_ambiguity_keys(&self) -> u64 {
        crate::afxdp::shared_ops::lock_shared_recover(
            &self.sessions.owner_rg_indexes.wire_ambiguities,
        )
        .len() as u64
    }

    pub fn shared_wire_ambiguity_saturated(&self) -> u64 {
        // #16561: read the LIVE wire saturation (alias bound OR roster
        // ceiling), not `saturated()` alone — the pre-fix gauge read
        // only the alias arm, so it reported 0 while the old
        // `wire_saturated` latch was forcing every NAT'd removal into
        // the O(table) fallback scan.
        let idx = crate::afxdp::shared_ops::lock_shared_recover(
            &self.sessions.owner_rg_indexes.wire_ambiguities,
        );
        u64::from(idx.saturated() || idx.wire_saturated())
    }

    /// #16561: NAT'd forward removals that fell back to the legacy
    /// O(table) survivor scan because the wire-owner roster was not
    /// trusted for that key. Zero on a healthy node (the roster is
    /// sized to the shared-session ceiling and trust is a live
    /// function); rising means O(table)-per-close under the global
    /// mutex is back. Surfaced as
    /// `xpf_userspace_shared_wire_fallback_scans_total`.
    pub fn shared_wire_fallback_scans_total(&self) -> u64 {
        crate::afxdp::shared_ops::SHARED_WIRE_FALLBACK_SCANS.load(Ordering::Relaxed)
    }

    pub fn session_replication_upserts_total(&self) -> u64 {
        crate::afxdp::session_glue::SESSION_REPLICATION_UPSERTS.load(Ordering::Relaxed)
    }

    pub fn session_replication_enqueued_total(&self) -> u64 {
        crate::afxdp::session_glue::SESSION_REPLICATION_ENQUEUED.load(Ordering::Relaxed)
    }

    pub fn session_replication_lock_contended_total(&self) -> u64 {
        crate::afxdp::session_glue::SESSION_REPLICATION_LOCK_CONTENDED.load(Ordering::Relaxed)
    }

    pub fn session_replication_queue_depth_sum(&self) -> u64 {
        crate::afxdp::session_glue::SESSION_REPLICATION_QUEUE_DEPTH_SUM.load(Ordering::Relaxed)
    }

    pub fn session_replication_queue_depth_max(&self) -> u64 {
        crate::afxdp::session_glue::SESSION_REPLICATION_QUEUE_DEPTH_MAX.load(Ordering::Relaxed)
    }

    /// #18529: process-global handshake-relay loss and fan-out lock counters.
    /// The lock pair is deliberately separate from #4800 session-replication
    /// counters so that relay fan-out does not alter its enqueued/upserts ratio.
    pub fn handshake_relay_outbox_drops_total(&self) -> u64 {
        crate::session::HANDSHAKE_RELAY_OUTBOX_DROPS.load(Ordering::Relaxed)
    }

    pub fn handshake_relay_refused_total(&self) -> u64 {
        crate::afxdp::session_glue::HANDSHAKE_RELAY_REFUSED.load(Ordering::Relaxed)
    }

    pub fn handshake_relay_lock_attempts_total(&self) -> u64 {
        crate::afxdp::session_glue::HANDSHAKE_RELAY_LOCK_ATTEMPTS.load(Ordering::Relaxed)
    }

    pub fn handshake_relay_lock_contended_total(&self) -> u64 {
        crate::afxdp::session_glue::HANDSHAKE_RELAY_LOCK_CONTENDED.load(Ordering::Relaxed)
    }

    /// #2170: total stale-generation installs refused by the helper's
    /// in-memory SyncedSessionEntry guard (the delayed-stale-install
    /// variant). The authoritative guard is in the Go cluster apply layer;
    /// this is the helper-side back-stop counter.
    pub fn session_install_stale_ignored_total(&self) -> u64 {
        self.sessions.install_stale_ignored.load(Ordering::Relaxed)
    }

    /// #7209: peer-synced imports whose zone pair did not resolve, so the
    /// source-NAT reservation skipped #6211's narrowing. See the field's doc on
    /// `session_manager.rs` for what an operator actually loses.
    pub fn synced_import_zone_unresolved_total(&self) -> u64 {
        self.sessions
            .synced_import_zone_unresolved
            .load(Ordering::Relaxed)
    }

    /// #7209: peer-synced imports that passed the local-replace guard but had
    /// no kernel session map to publish into. See the field's doc on
    /// `session_manager.rs` for why a nonzero value is expected today and what
    /// it is the instrument for.
    pub fn synced_import_unpublished_total(&self) -> u64 {
        self.sessions
            .synced_import_unpublished
            .load(Ordering::Relaxed)
    }

    /// #7209: reverse companions re-derived at reconcile replay because the
    /// stored one disagreed with what the live forwarding table resolves. See
    /// the field's doc on `session_manager.rs` for when a nonzero value is
    /// expected.
    pub fn synced_reverse_rederived_total(&self) -> u64 {
        self.sessions
            .synced_reverse_rederived
            .load(Ordering::Relaxed)
    }

    /// #2170: total stale-generation deletes refused by the helper's
    /// in-memory SyncedSessionEntry guard (belt-and-suspenders for any
    /// helper-side generation-aware delete).
    pub fn session_delete_stale_ignored_total(&self) -> u64 {
        self.sessions.delete_stale_ignored.load(Ordering::Relaxed)
    }

    /// #10512 scoped HA deletes refused on identity mismatch.
    pub fn session_delete_refused_identity_total(&self) -> u64 {
        self.sessions
            .delete_refused_identity
            .load(Ordering::Relaxed)
    }

    /// #10512: micro-batches that reached a Finalizing gate lease (holds
    /// recorded). Average hold = `policy_batch_hold_ns_total / count`.
    pub fn policy_batch_count_total(&self) -> u64 {
        self.sessions.policy_batch_count.load(Ordering::Relaxed)
    }

    /// #10512: total gate-lease hold nanoseconds across counted batches.
    pub fn policy_batch_hold_ns_total(&self) -> u64 {
        self.sessions.policy_batch_hold_ns.load(Ordering::Relaxed)
    }

    /// #10512: max single gate-lease hold in nanoseconds (lifetime max).
    pub fn policy_batch_hold_max_ns(&self) -> u64 {
        self.sessions
            .policy_batch_hold_max_ns
            .load(Ordering::Relaxed)
    }

    /// #6979 F4: `DeleteSynced` commands dropped by a full worker command queue
    /// whose NAT reservation the coordinator released on the worker's behalf.
    pub fn session_delete_dropped_released_total(&self) -> u64 {
        self.sessions
            .delete_dropped_released
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// #8138: import-time `Untracked` reservations the tunnel-remap purge
    /// actually freed. See `tunnel_purge_reservations_released`.
    pub fn tunnel_purge_reservations_released_total(&self) -> u64 {
        self.sessions
            .tunnel_purge_reservations_released
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// #17144: tunnel-remap purge deletes refused; the session survived, no
    /// Close was emitted and no reservation was released for it.
    pub fn tunnel_purge_delete_refused_total(&self) -> u64 {
        self.sessions
            .tunnel_purge_delete_refused
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// #5674/#18687: peer-synced session imports rejected by the coordinator's
    /// admission bound (`upsert_synced_session`). Worker tables are full
    /// replicas, and the per-table `DEFAULT_MAX_SESSIONS` is the local-admission
    /// ceiling N, not a worker-count multiple. Local-origin rows occupy N
    /// shared-map entries; each peer forward adds up to two (forward and
    /// synthesized reverse), for an aggregate N + 2N = 3N entry bound. The
    /// gate refuses projected shared-map growth past that bound. Surfaced as
    /// `xpf_userspace_synced_import_cap_drops_total`.
    pub fn synced_import_cap_drops_total(&self) -> u64 {
        self.sessions.import_cap_drops.load(Ordering::Relaxed)
    }

    /// #7160 (#2387): peer-synced imports refused because this node runs
    /// routing instances and the request named no ingress identity to resolve
    /// the session's routing domain from. See
    /// `SessionManager::import_unknown_routing_domain` for what a nonzero
    /// value means and why it cannot fire on a single-instance node.
    pub fn synced_import_unknown_routing_domain_total(&self) -> u64 {
        self.sessions
            .import_unknown_routing_domain
            .load(Ordering::Relaxed)
    }

    /// #10720 F4: synced imports refused because the wire tuple cannot form a
    /// complete packet-path key.
    pub fn synced_import_incomplete_key_total(&self) -> u64 {
        self.sessions.import_incomplete_key.load(Ordering::Relaxed)
    }

    /// #6600: peer-synced imports refused because this node could not reserve
    /// the translated NAT port the session names. See
    /// `SessionManager::import_reserve_refused` for what a nonzero value means.
    pub fn synced_import_reserve_refused_total(&self) -> u64 {
        self.sessions.import_reserve_refused.load(Ordering::Relaxed)
    }

    /// #10788-F1: strict-mirror import refusals whose bare reason is
    /// `mirror-write-failed`.
    pub fn synced_import_mirror_refused_total(&self) -> u64 {
        self.sessions
            .synced_import_mirror_refused
            .load(Ordering::Relaxed)
    }

    /// #10788-F1: refused imports whose overwritten forward mirror was restored
    /// by republishing its authoritative survivor.
    pub fn mirror_restore_republished_total(&self) -> u64 {
        self.sessions
            .mirror_restore_republished
            .load(Ordering::Relaxed)
    }

    /// #10788-F1: refused imports whose overwritten forward mirror was deleted
    /// because no authoritative survivor existed.
    pub fn mirror_restore_deleted_total(&self) -> u64 {
        self.sessions.mirror_restore_deleted.load(Ordering::Relaxed)
    }

    /// #10788-F1: best-effort rollback actions that failed (per action, not per
    /// refused import).
    pub fn mirror_restore_failed_total(&self) -> u64 {
        self.sessions.mirror_restore_failed.load(Ordering::Relaxed)
    }

    /// #1760 W3': shared-map NAT reverse-key displacement events — a
    /// `publish_shared_session` insert into `shared_nat_sessions`
    /// displaced a DIFFERENT forward session's entry at the same reverse
    /// key. The shared map is the single choke point every transit
    /// forward NAT session passes through (including
    /// `MissingNeighborSeed` installs, which never replicate to sibling
    /// workers and are invisible to the per-worker
    /// `nat_reverse_key_collisions` counter), so this is the
    /// authoritative collision watch. Event count, not a pair census
    /// (docs/research/1760-reverse-key-v2/plan.md §2.3). Surfaced as
    /// `xpf_userspace_session_nat_reverse_key_shared_displacements_total`.
    pub fn nat_reverse_key_shared_displacements_total(&self) -> u64 {
        crate::afxdp::shared_ops::NAT_REVERSE_KEY_SHARED_DISPLACEMENTS.load(Ordering::Relaxed)
    }

    /// #6751 PR 2/3: interface-mode SNAT identity-mint conflicts that took the
    /// PAT probe. A nonzero value is the two-flows-one-identity shape actually
    /// occurring; the LATER flow's wire source port moved so its replies stay
    /// distinguishable. Surfaced as
    /// `xpf_userspace_interface_snat_pat_collisions_total`.
    pub fn interface_snat_pat_collisions_total(&self) -> u64 {
        crate::nat::INTERFACE_SNAT_PAT_COLLISIONS.load(Ordering::Relaxed)
    }

    /// #7056 (#5798 required-fix #5): fragment-association misses where a
    /// same-datagram entry existed under a DIFFERENT ingress security domain.
    /// The fail-closed refusal itself is #6835's; this is the observability
    /// half, and it is the one miss cause that describes the TRAFFIC rather
    /// than cache pressure. Surfaced as
    /// `xpf_userspace_nat64_frag_cross_domain_misses_total`.
    pub fn nat64_frag_cross_domain_misses_total(&self) -> u64 {
        crate::fragment_assoc::NAT64_FRAG_CROSS_DOMAIN_MISSES.load(Ordering::Relaxed)
    }

    /// #13284 (D3-09): process-global NAT64 aggregate-budget refusal count.
    pub fn nat64_over_budget_total(&self) -> u64 {
        crate::nat64::NAT64_OVER_BUDGET_COUNT.load(Ordering::Relaxed)
    }

    /// #13284 (D3-09): installed NAT64 prefixes currently refused by budget.
    pub fn nat64_over_budget_prefixes(&self) -> usize {
        self.forwarding
            .nat64
            .prefixes
            .iter()
            .filter(|prefix| prefix.over_budget)
            .count()
    }

    /// #13284 (D3-09): process-global deterministic NAPT64 downgrade count.
    pub fn nat64_deterministic_v6_downgrades_total(&self) -> u64 {
        crate::nat64::DETERMINISTIC_V6_DOWNGRADE_COUNT.load(Ordering::Relaxed)
    }

    /// #10729 X2-F6: v6 chains declined to flowless for sighting AH.
    /// Surfaced as `xpf_userspace_ipv6_ah_flowless_total`.
    pub fn ipv6_ah_flowless_total(&self) -> u64 {
        crate::afxdp::frame::IPV6_AH_FLOWLESS_TOTAL.load(Ordering::Relaxed)
    }

    /// #7056: the sibling leg — same ingress domain, different upper-layer
    /// protocol, i.e. a TCP and a UDP datagram that collided on
    /// `(src, dst, ident)` and were separated by the #5798 `protocol` key
    /// field. Kept DISTINCT from the cross-domain counter because the two are
    /// different operator stories. Surfaced as
    /// `xpf_userspace_nat64_frag_protocol_alias_misses_total`.
    pub fn nat64_frag_protocol_alias_misses_total(&self) -> u64 {
        crate::fragment_assoc::NAT64_FRAG_PROTOCOL_ALIAS_MISSES.load(Ordering::Relaxed)
    }

    /// #9901 (F-010): fragment associations reclaimed by the ABSOLUTE lifetime
    /// bound (10s from install) rather than the 2s idle TTL. An idle-TTL expiry
    /// is routine churn; an absolute expiry means one key was consulted
    /// continuously for the whole maximum lifetime — the sustained same-key
    /// fragment stream the bound exists to stop. Surfaced as
    /// `xpf_userspace_frag_max_lifetime_evictions_total`.
    pub fn frag_max_lifetime_evictions_total(&self) -> u64 {
        crate::fragment_assoc::FRAG_MAX_LIFETIME_EVICTIONS.load(Ordering::Relaxed)
    }
    /// #16593: quota refusals at the zone/shard bound. Surfaced as
    /// `xpf_userspace_frag_quota_refusals_total`.
    pub fn frag_quota_refusals_total(&self) -> u64 {
        crate::fragment_assoc::FRAG_QUOTA_REFUSALS.load(Ordering::Relaxed)
    }
    /// #9901 (F-074): forwarded frames whose egress-MTU decision ran with NO
    /// known MTU (`mtu == 0`) and took the documented fail-open `Forward` arm.
    /// The decision is deliberate, but silence about it hid unknown-MTU
    /// configurations (missing egress row / unknown tunnel kind) behind
    /// healthy-looking forwards. Surfaced as
    /// `xpf_userspace_egress_mtu_unknown_forward_total`.
    pub fn egress_mtu_unknown_forward_total(&self) -> u64 {
        crate::afxdp::icmp_ptb::counters::EGRESS_MTU_UNKNOWN_FORWARD_TOTAL.load(Ordering::Relaxed)
    }
    /// #11437: PTB errors that could not be built, so the original
    /// oversized packet was dropped without a PMTU signal.
    pub fn ptb_unbuildable_total(&self) -> u64 {
        crate::afxdp::icmp_ptb::counters::PTB_UNBUILDABLE_TOTAL.load(Ordering::Relaxed)
    }

    /// #9901 (F-077): embedded quotes refused by the 8-byte quoted-L4
    /// adequacy floor — atomic-outer errors whose quoted TCP/UDP/ICMP(v6)
    /// header carries fewer than 8 bytes. Pre-fix the 4 port bytes parsed
    /// and the error matched a live session, so a minimal forged quote
    /// could steer an ICMP error onto any guessed session. Surfaced as
    /// `xpf_userspace_embedded_quote_subminimal_refused_total`.
    pub fn embedded_quote_subminimal_refused_total(&self) -> u64 {
        crate::afxdp::icmp_embed::EMBEDDED_QUOTE_SUBMINIMAL_REFUSED_TOTAL.load(Ordering::Relaxed)
    }

    /// #9901 (F-077): embedded ICMP errors suppressed by the per-session
    /// GCRA — errors that MATCHED a session but were over that session's
    /// 64/64 budget. Without it, one quoter can steer an UNBOUNDED error
    /// stream onto a live session (forged PTB/TE as a PMTUD / throughput
    /// weapon). Surfaced as
    /// `xpf_userspace_embedded_error_per_session_suppressed_total`.
    pub fn embedded_error_per_session_suppressed_total(&self) -> u64 {
        crate::session::EMBEDDED_ERROR_PER_SESSION_SUPPRESSED_TOTAL.load(Ordering::Relaxed)
    }

    /// #18562: rows resident in the node's punt-seed directory (#7770 seeds
    /// mirrored for the cross-worker embedded-ICMP fallback). Non-zero only
    /// during an RG split; includes expired rows not yet reclaimed (they no
    /// longer match).
    pub fn punt_seed_directory_rows(&self) -> u64 {
        self.sessions.owner_rg_indexes.punt_seeds.len() as u64
    }

    /// #18562: punt-seed directory publishes refused because the row's shard
    /// was full of live rows. Each is one punted flow whose cross-worker first
    /// error keeps the pre-#18562 verdict.
    pub fn punt_seed_directory_full_total(&self) -> u64 {
        crate::session::PUNT_SEED_DIRECTORY_FULL_TOTAL.load(Ordering::Relaxed)
    }

    /// #18562: punt-seed directory publishes skipped because the shard lock
    /// was held (the worker never waits on the directory).
    pub fn punt_seed_directory_contended_total(&self) -> u64 {
        crate::session::PUNT_SEED_DIRECTORY_CONTENDED_TOTAL.load(Ordering::Relaxed)
    }

    /// #14374 (DR4-H2): reverse-NAT matches refused as ambiguous.
    /// Surfaced as `xpf_userspace_nat_reverse_ambiguous_total`.
    pub fn nat_reverse_ambiguous_total(&self) -> u64 {
        crate::session::NAT_REVERSE_AMBIGUOUS_TOTAL.load(Ordering::Relaxed)
    }

    /// #6751 PR 2/3: interface-mode SNAT admissions that failed CLOSED with no
    /// free translated identity for their `(egress, remote)` pair, plus
    /// peer-synced imports refused for the same reason. Surfaced as
    /// `xpf_userspace_interface_snat_identity_exhaustion_total`.
    pub fn interface_snat_identity_exhaustion_total(&self) -> u64 {
        crate::nat::INTERFACE_SNAT_IDENTITY_EXHAUSTION.load(Ordering::Relaxed)
    }

    /// #6751 PR 2/3: peer-synced interface-SNAT imports dropped because a
    /// different live flow here already owns the translated identity the
    /// active assigned. Non-zero means individual synced flows will not
    /// survive a failover onto this node. Surfaced as
    /// `xpf_userspace_interface_snat_sync_identity_conflict_drops_total`.
    pub fn interface_snat_sync_identity_conflict_drops_total(&self) -> u64 {
        crate::nat::INTERFACE_SNAT_SYNC_IDENTITY_CONFLICT_DROPS.load(Ordering::Relaxed)
    }

    /// #6751 PR 2/3: interface-mode SNAT admissions that failed CLOSED because
    /// the registry could create no further state. Kept apart from identity
    /// exhaustion: this one says raise capacity, that one says the identity
    /// space for one remote is genuinely full. Surfaced as
    /// `xpf_userspace_interface_snat_registry_cap_exhaustion_total`.
    pub fn interface_snat_registry_cap_exhaustion_total(&self) -> u64 {
        crate::nat::INTERFACE_SNAT_REGISTRY_CAP_EXHAUSTION.load(Ordering::Relaxed)
    }

    /// #1807: total worker-command-queue poison recoveries across every
    /// producer/consumer site (worker poll peek + apply, HA enqueues,
    /// session replication, activation prewarm, tunnel install/drain-wait,
    /// cross-binding shaped-TX redirect). Each recovery means a thread
    /// panicked while holding a command-queue mutex and the committed
    /// queue was recovered + the poison cleared (worker_queue.rs policy,
    /// extends #1790). Surfaced as
    /// `xpf_userspace_worker_command_queue_poison_recoveries_total`; a
    /// nonzero value says a worker panic happened (see #925 supervisor)
    /// and the queues kept flowing.
    pub fn worker_command_queue_poison_recoveries_total(&self) -> u64 {
        crate::afxdp::worker_queue::WORKER_COMMAND_QUEUE_POISON_RECOVERIES.load(Ordering::Relaxed)
    }

    /// #6929: total worker commands refused because the target per-worker
    /// queue was already at `MAX_PENDING_WORKER_COMMANDS`.
    ///
    /// Deliberately NOT folded into the poison counter above: that one says
    /// a queue was recovered and nothing was lost, this one says a command
    /// was discarded, and the two have opposite remediations. Surfaced as
    /// `xpf_userspace_worker_command_queue_drops_total`. A nonzero value
    /// means a producer found a full queue, which — since the consumer
    /// takes the whole deque per poll — points at a worker that stopped
    /// draining rather than at a fast producer.
    pub fn worker_command_queue_drops_total(&self) -> u64 {
        crate::afxdp::worker_queue::WORKER_COMMAND_QUEUE_DROPS.load(Ordering::Relaxed)
    }

    /// #9720: RG-transition `DemoteOwnerRGS` pushes a full worker queue refused.
    ///
    /// The PER-COMMAND split of `worker_command_queue_drops_total` for the
    /// demote half of an RG transition, in PUSHES. Each refusal is recorded
    /// as that worker's transition debt and dispatched positionally — or
    /// filtered as stale (see `ha_transition_demote_stale_skipped_total`).
    pub fn ha_transition_demote_dropped_total(&self) -> u64 {
        crate::afxdp::worker_queue::HA_TRANSITION_DEMOTE_DROPPED.load(Ordering::Relaxed)
    }

    /// #9720: debt demote RGs filtered as stale at dispatch (parent O8).
    ///
    /// A demote RG whose group is currently active was superseded (failback
    /// landed first); dispatching it would corrupt post-transition state, so
    /// it is skipped and counted here, in RG APPLICATIONS. `demote_dropped`
    /// (pushes) ≈ applied-late + this.
    pub fn ha_transition_demote_stale_skipped_total(&self) -> u64 {
        crate::afxdp::worker_queue::HA_TRANSITION_DEMOTE_STALE_SKIPPED.load(Ordering::Relaxed)
    }

    /// #9720: RG-transition `RefreshOwnerRGS` pushes a full worker queue refused.
    ///
    /// Same per-command split for the activation half. See
    /// `ha_transition_demote_dropped_total` for the debt argument.
    pub fn ha_transition_refresh_dropped_total(&self) -> u64 {
        crate::afxdp::worker_queue::HA_TRANSITION_REFRESH_DROPPED.load(Ordering::Relaxed)
    }

    /// #9720: debt refresh RGs filtered as stale at dispatch (parent O8).
    ///
    /// The Refresh half of `ha_transition_demote_stale_skipped_total`.
    pub fn ha_transition_refresh_stale_skipped_total(&self) -> u64 {
        crate::afxdp::worker_queue::HA_TRANSITION_REFRESH_STALE_SKIPPED.load(Ordering::Relaxed)
    }

    /// #9720: RG-transition `VacateAllSharedExactSlots` pushes a full worker
    /// queue refused.
    ///
    /// Same per-command split for the CoS-slot vacate (never stale-skipped:
    /// vacate is unconditional). See `ha_transition_demote_dropped_total`
    /// for the debt argument.
    pub fn ha_transition_vacate_dropped_total(&self) -> u64 {
        crate::afxdp::worker_queue::HA_TRANSITION_VACATE_DROPPED.load(Ordering::Relaxed)
    }

    /// #8586: cross-worker `DeleteSynced` replicas a full sibling queue refused.
    /// Surfaced as `xpf_userspace_session_delete_replica_dropped_total`.
    ///
    /// Separate from `worker_command_queue_drops_total` because losing a DELETE
    /// and losing an UPSERT are not the same event: the upsert's content is
    /// still in the shared map, while a lost delete leaves a sibling serving a
    /// session that no longer exists AND holding its NAT reservation for the
    /// life of the allocator (#8576).
    pub fn session_delete_replica_dropped_total(&self) -> u64 {
        crate::afxdp::SESSION_DELETE_REPLICA_DROPPED.load(Ordering::Relaxed)
    }

    /// #8586: the subset of the above whose owning worker was identified, so
    /// #8576's NAT teardown ran on its behalf. The DIFFERENCE from the counter
    /// above is the unattributed remainder — a refused delete nothing repaired.
    pub fn session_delete_replica_drop_repaired_total(&self) -> u64 {
        crate::afxdp::SESSION_DELETE_REPLICA_DROP_REPAIRED.load(Ordering::Relaxed)
    }

    /// #9048: peer `DeleteSynced` commands REFUSED because the key named a
    /// live session this node created itself and is actively forwarding for.
    ///
    /// Non-zero means the cluster is, or recently was, DUAL-PRIMARY for some
    /// redundancy group. The delta emitter is gated on `IsPrimaryForRGFn`, so
    /// in normal operation exactly one node emits deletes and the receiver's
    /// entries at those keys carry a peer-synced origin — the guard is inert
    /// and this stays flat at zero. A climbing count is a split-brain
    /// indicator, and it is the ONLY surface that reports the condition: the
    /// refusal itself is silent by design, because the shape that produces it
    /// produces one per closing flow.
    pub fn peer_delete_refused_local_owned_total(&self) -> u64 {
        crate::afxdp::PEER_DELETE_REFUSED_LOCAL_OWNED.load(Ordering::Relaxed)
    }

    /// #19315/#20308: worker-side synced/re-earned NAT port reservation refusals
    /// (`handle_upsert_synced` and `reserve_reearned_forward_nat_for_worker`).
    ///
    /// Non-zero means a worker installed or re-earned a forward NAT session
    /// whose translated port could not be reserved in the local allocator.
    pub fn worker_synced_nat_reserve_refused_total(&self) -> u64 {
        crate::afxdp::WORKER_SYNCED_NAT_RESERVE_REFUSED.load(Ordering::Relaxed)
    }

    /// #9900 F-092: TX completions reaped beyond `outstanding_tx` (including
    /// completions drained at gauge 0, which are definitionally stale). The
    /// old `saturating_sub` hid this skew; nonzero means the kernel
    /// over-delivered completions (or re-delivered stale ones).
    pub fn tx_completion_skew_total(&self) -> u64 {
        crate::afxdp::tx::rings::TX_COMPLETION_SKEW_TOTAL.load(Ordering::Relaxed)
    }

    /// #9900 F-092: reaped completion offsets dropped instead of recycled
    /// (not an aligned in-region frame base). Nonzero means the kernel
    /// returned a completion for something that was never a TX frame.
    pub fn tx_completion_invalid_total(&self) -> u64 {
        crate::afxdp::tx::rings::TX_COMPLETION_INVALID_TOTAL.load(Ordering::Relaxed)
    }

    /// #9900 F-092 (GPT-2): aligned in-region completions dropped for lack
    /// of submit ownership — duplicate/stale deliveries. Nonzero means the
    /// kernel returned a completion twice (or for an untracked offset).
    pub fn tx_completion_duplicate_total(&self) -> u64 {
        crate::afxdp::tx::rings::TX_COMPLETION_DUPLICATE_TOTAL.load(Ordering::Relaxed)
    }

    /// #9900 F-091/F-092: fill-ring offsets dropped instead of submitted
    /// (frame base outside the owned region).
    pub fn fill_invalid_total(&self) -> u64 {
        crate::afxdp::tx::rings::FILL_INVALID_TOTAL.load(Ordering::Relaxed)
    }

    /// #9900 F-093: worker commands shed because the target worker is dead
    /// (recorded panic, thread exited). Distinct from drops (live-queue
    /// overload) and poison recoveries (lossless): shed load needs
    /// restart/reconcile, not load-shedding.
    pub fn worker_command_queue_shed_total(&self) -> u64 {
        crate::afxdp::worker_queue::WORKER_COMMAND_QUEUE_SHED_TOTAL.load(Ordering::Relaxed)
    }

    /// #2402/#6641: total shared-session mutex poison recoveries across
    /// every shared-session and owner-RG-index site (publish, remove,
    /// lookups, index maintenance, and the #5154 HA import
    /// generation-guard reads). Each recovery means a worker thread
    /// panicked while holding one of those mutexes and the committed map
    /// was recovered rather than lost — the #2402 policy, which exists
    /// because substituting an empty table silently dropped every active
    /// synced session at the moment of failover.
    ///
    /// Surfaced as
    /// `xpf_userspace_shared_session_poison_recoveries_total`. Nonzero
    /// means a worker panic happened (see #925 supervisor) and HA state
    /// survived it. The recovery is deliberately self-healing
    /// (`clear_poison` restores the fast path), so without this counter
    /// the only record was a sparse journald line — the twin of the
    /// #1807 counter directly above, which was already surfaced.
    pub fn shared_session_poison_recoveries_total(&self) -> u64 {
        crate::afxdp::shared_ops::SHARED_SESSION_POISON_RECOVERIES.load(Ordering::Relaxed)
    }

    /// #2315: GRE-decap frames dropped by the RFC 6040 §4.2 decap-side
    /// ECN combine because the outer header carried a CE mark over an
    /// inner packet that was Not-ECT (the illegal combination — a
    /// congested router CE-marked a packet whose endpoints never
    /// negotiated ECN). RFC 6040 mandates a drop here. Surfaced as
    /// `xpf_userspace_gre_decap_ecn_illegal_drops_total`; a nonzero
    /// value flags a misbehaving tunnel ingress (it copied ECT onto the
    /// outer for un-ECN-marked inner traffic) on a congested path.
    pub fn gre_decap_ecn_illegal_drops_total(&self) -> u64 {
        crate::afxdp::gre::GRE_DECAP_ECN_ILLEGAL_DROPS.load(Ordering::Relaxed)
    }

    /// #2317: WireGuard-decap inner packets dropped by the RFC 6040 §4.2
    /// decap-side ECN combine because the (recvmsg-captured) outer ECN
    /// was CE over a Not-ECT inner — the illegal combination. RFC 6040
    /// mandates a drop here. Surfaced as
    /// `xpf_userspace_wg_decap_ecn_illegal_drops_total`; a nonzero value
    /// flags a misbehaving WG ingress / congested path that CE-marked the
    /// outer of un-ECN inner traffic.
    pub fn wg_decap_ecn_illegal_drops_total(&self) -> u64 {
        crate::afxdp::gre::WG_DECAP_ECN_ILLEGAL_DROPS.load(Ordering::Relaxed)
    }

    /// #2331: native-GRE encap frames dropped because the fully built
    /// outer datagram exceeded the resolved local transport/egress MTU.
    /// GRE copies inner IPv4 DF by default or clears it when configured.
    /// The local link still cannot transmit an oversized frame.
    /// A nonzero value flags inner flows whose encapped size exceeds the
    /// local tunnel transport MTU (a missing/too-high inner MSS clamp or
    /// a non-TCP inner with no segmentation lever). Surfaced as
    /// `xpf_userspace_gre_encap_df_oversize_drops_total`.
    pub fn gre_encap_df_oversize_drops_total(&self) -> u64 {
        crate::afxdp::gre::GRE_ENCAP_DF_OVERSIZE_DROPS.load(Ordering::Relaxed)
    }

    /// #2782: native-GRE decap frames dropped because the Checksum-Present
    /// (C) bit was set but the GRE checksum failed to verify (or the
    /// header was truncated past the 4-byte Checksum+Reserved1 field). The
    /// decap path now skips+validates the checksum (RFC 2784 §2.1 / RFC
    /// 2890) so a checksummed peer (e.g. a vSRX with GRE checksum enabled)
    /// forwards instead of being silently blackholed; a corrupt frame is
    /// dropped here with this specific counter. Surfaced as
    /// `xpf_userspace_gre_decap_checksum_invalid_drops_total`; a nonzero
    /// value flags a checksummed GRE peer delivering corrupt frames or a
    /// truncated GRE header.
    pub fn gre_decap_checksum_invalid_drops_total(&self) -> u64 {
        crate::afxdp::gre::GRE_DECAP_CHECKSUM_INVALID_DROPS.load(Ordering::Relaxed)
    }

    /// #6842: native-GRE frames REFUSED for decap because the GRE version
    /// field was non-zero (RFC 2637 / PPTP enhanced GRE is version 1)
    /// while the outer tuple named a configured GRE tunnel endpoint. RFC
    /// 2784/2890 GRE is version 0; a version-1 header re-purposes the
    /// 32-bit Key as `Payload Length (16) | Call ID (16)` and adds an
    /// Acknowledgment-Number field the RFC 2890 field order does not
    /// skip, so parsing it with version-0 rules would promote
    /// attacker-chosen bytes as the inner packet. This is a REFUSAL, not
    /// a drop — the frame continues on the ordinary transit/host-inbound
    /// path — and ordinary TRANSIT PPTP (no configured endpoint for the
    /// outer tuple) is deliberately NOT counted. Surfaced as
    /// `xpf_userspace_gre_decap_unsupported_version_refusals_total`; a
    /// nonzero value flags a peer offering PPTP to a GRE tunnel endpoint
    /// xpf has no ALG to terminate.
    pub fn gre_decap_unsupported_version_refusals_total(&self) -> u64 {
        self.forwarding
            .gre_decap_counters
            .unsupported_version_refusals()
    }

    /// #10865: configured native-GRE endpoints that refused decapsulation
    /// because the GRE Protocol Type disagreed with the inner IP version
    /// nibble. This is a refusal, not a drop; ordinary transit GRE is not
    /// counted. Surfaced as
    /// `xpf_userspace_gre_decap_pt_nibble_mismatch_refusals_total`.
    pub fn gre_decap_pt_nibble_mismatch_refusals_total(&self) -> u64 {
        self.forwarding
            .gre_decap_counters
            .pt_nibble_mismatch_refusals()
    }

    /// #14645: outer-fragmented native-GRE datagrams dropped by the bounded
    /// reassembly pool. Surfaced as
    /// `xpf_userspace_gre_outer_frag_drops_total`.
    pub fn gre_outer_frag_drops_total(&self) -> u64 {
        crate::afxdp::gre_reassembly::GRE_OUTER_FRAG_DROPS.load(Ordering::Relaxed)
    }

    /// #15095: complete outer-fragmented GRE datagrams that reassembled
    /// but whose decap then refused (the reassembled outer tuple matched
    /// the decap index at buffer time but key / transport-domain / egress
    /// / host-inbound checks failed at decap, or the inner was malformed).
    /// The fragments were consumed by the pool, so this is a drop, not a
    /// refusal-with-fallthrough. Transit fragments never enter the pool
    /// (#15095 endpoint gate) and are not counted here. Surfaced as
    /// `xpf_userspace_gre_reassembled_decap_refusals_total`.
    pub fn gre_reassembled_decap_refusals_total(&self) -> u64 {
        self.forwarding
            .gre_decap_counters
            .reassembled_decap_refusals()
    }

    /// #15249: configured native-GRE endpoints that refused decapsulation
    /// because the outer arrived on an interface that is not a live
    /// member of the selected transport route row (#11567 binding widened
    /// to the full ECMP member set). Surfaced as
    /// `xpf_userspace_gre_decap_transport_egress_refusals_total`.
    pub fn gre_decap_transport_egress_refusals_total(&self) -> u64 {
        self.forwarding
            .gre_decap_counters
            .transport_egress_refusals()
    }

    /// #2472: locally-generated ICMP/ICMPv6 Time Exceeded replies dropped
    /// because the per-reason token bucket was empty. The TTL/hop-limit error
    /// generator is rate-limited (global-per-reason, Linux `icmp_msgs_per_sec`
    /// model, default 1000/s + 1000 burst) so a low-TTL flood / routing loop
    /// cannot drive unbounded generated-error emission. Surfaced as
    /// `xpf_userspace_time_exceeded_rate_limited_total`; a nonzero value flags
    /// an error-amplification attempt (or a real routing loop) being clamped.
    pub fn time_exceeded_rate_limited_total(&self) -> u64 {
        crate::afxdp::icmp_ratelimit::rate_limited_count(
            crate::afxdp::icmp_ratelimit::GeneratedErrorReason::TimeExceeded,
        )
    }

    /// #2472: locally-generated PTB / Frag-Needed PMTUD replies dropped because
    /// the per-reason token bucket was empty. Surfaced as
    /// `xpf_userspace_packet_too_big_rate_limited_total`; a nonzero value flags
    /// an oversized-DF / IPv6 flood being clamped before it amplifies into
    /// unbounded PTB emission.
    pub fn packet_too_big_rate_limited_total(&self) -> u64 {
        crate::afxdp::icmp_ratelimit::rate_limited_count(
            crate::afxdp::icmp_ratelimit::GeneratedErrorReason::PacketTooBig,
        )
    }

    /// #20192: packets dropped because they exceeded an `lt-*` pair's MTU.
    pub fn loopback_mtu_exceeded_drops_total(&self) -> u64 {
        crate::afxdp::loopback_pair::loopback_drop_counters()
            .mtu_exceeded
            .load(Ordering::Relaxed)
    }

    /// #2472: locally-generated policy/filter `reject` replies (TCP RST or
    /// ICMP/ICMPv6 administratively-prohibited unreachable) dropped because the
    /// per-reason token bucket was empty. This is in ADDITION to the SYN-cookie
    /// TX-frame budget gate (`policy_reject_reply_budget_drops`), which is a
    /// queue-protection gate rather than a rate cap. Surfaced as
    /// `xpf_userspace_reject_rate_limited_total`; a nonzero value flags a
    /// rejected-flow flood being clamped before it amplifies into unbounded
    /// RST/ICMP backscatter.
    pub fn reject_rate_limited_total(&self) -> u64 {
        crate::afxdp::icmp_ratelimit::rate_limited_count(
            crate::afxdp::icmp_ratelimit::GeneratedErrorReason::Reject,
        )
    }

    /// #1782: debug dump of every key currently present in the userspace
    /// `dynamic_neighbors` mirror, as `(ifindex, ip)` pairs. The
    /// cold-start capture harness reads this at the pre-connect t0'
    /// sample to confirm whether the data-path next-hop is ABSENT from
    /// the mirror (the H2 fingerprint) while the kernel still shows it
    /// DELAY/STALE-usable. `NeighborEntry` carries only the MAC, not the
    /// kernel NUD state, so the harness pairs this membership check with
    /// `ip neigh` for the NUD state. Locks all shards once (same cost as
    /// `len()`); capped at `MAX` rows so a pathological table cannot bloat
    /// the status message. Debug/diagnostic surface only.
    pub fn dynamic_neighbor_keys(&self) -> Vec<(i32, std::net::IpAddr)> {
        const MAX: usize = 4096;
        self.neighbors.dynamic.with_all_shards(|bulk| {
            let mut out: Vec<(i32, std::net::IpAddr)> = Vec::new();
            for shard in bulk.each_shard_ref() {
                for (key, _entry) in shard.iter() {
                    if out.len() >= MAX {
                        return out;
                    }
                    out.push(*key);
                }
            }
            out
        })
    }

    /// #1636 option C: proactive-neighbor-warm telemetry. `warm_drops`
    /// is incremented when the bounded warmer queue is full (transient);
    /// `warm_disconnected` when the warmer worker died (fatal). Both are
    /// surfaced to the daemon's Prometheus collector.
    pub fn neighbor_warm_counters(&self) -> (u64, u64) {
        (
            self.neighbors.warm_drops.load(Ordering::Relaxed),
            self.neighbors.warm_disconnected.load(Ordering::Relaxed),
        )
    }

    /// #1769: on-demand neighbor-resolver telemetry. Returns the live
    /// queue-depth gauge (clamped to >= 0) plus the monotonic GET/probe/
    /// epoch counters. Exposes the previously-invisible stuck-state
    /// surface: pending depth, GET attempts/resolutions/failures,
    /// probe-on-stale rate, epoch-guard rejects, and enqueue
    /// drops/disconnects.
    pub fn neighbor_resolver_counters(&self) -> NeighborResolverCounters {
        let c = &self.neighbors.resolver_counters;
        NeighborResolverCounters {
            queue_depth: c.queue_depth.load(Ordering::Relaxed).max(0) as u64,
            enqueue_drops: c.enqueue_drops.load(Ordering::Relaxed),
            disconnected: c.disconnected.load(Ordering::Relaxed),
            get_attempts: c.get_attempts.load(Ordering::Relaxed),
            get_resolved: c.get_resolved.load(Ordering::Relaxed),
            probe_on_stale: c.probe_on_stale.load(Ordering::Relaxed),
            get_failures: c.get_failures.load(Ordering::Relaxed),
            epoch_rejects: c.epoch_rejects.load(Ordering::Relaxed),
            // #1771 §2.6: backoff-retry GETs + the monitor thread's
            // ENOBUFS / upsert-only re-dump telemetry (§2.5 mechanism).
            get_backoff_attempts: c.get_backoff_attempts.load(Ordering::Relaxed),
            netlink_enobufs: c.netlink_enobufs.load(Ordering::Relaxed),
            netlink_redumps: c.netlink_redumps.load(Ordering::Relaxed),
            netlink_redump_upserts: c.netlink_redump_upserts.load(Ordering::Relaxed),
            probe_budget_drops: c.probe_budget_drops.load(Ordering::Relaxed),
        }
    }

    /// #10516: shared XFRM-SA snapshot telemetry. These atomics are updated
    /// by Stage 11 and the monitor thread; status reads remain cold-path
    /// snapshots and never touch the packet-path map lock.
    pub fn ipsec_sa_counters(&self) -> IpsecSaCounterSnapshot {
        self.neighbors.ipsec_sa_monitor.store.counters.snapshot()
    }
    /// #13290: live IKE-exchange seed evictions caused by the fixed table cap.
    /// Read on the status path; packet workers update the atomic without
    /// touching status state.
    pub fn ike_exchange_evictions_total(&self) -> u64 {
        self.ike_exchanges.evictions()
    }

    /// #13290: current number of live IKE-exchange seeds retained for the
    /// Stage-11 established-vs-forged discriminator.
    pub fn ike_exchange_entries(&self) -> u64 {
        self.ike_exchanges.len() as u64
    }

    /// #1772: neighbor/ARP resolution LATENCY telemetry. Returns the
    /// pending-dwell + resolver GETNEIGH-RTT histogram snapshots plus the
    /// pending-neigh timeout-drop count and queue-depth high-water mark.
    /// Complements the #1769 count-only `neighbor_resolver_counters` with
    /// timing so the intermittent slow-new-connection symptom is visible.
    pub fn neighbor_latency_telemetry(&self) -> NeighborLatencyTelemetry {
        NeighborLatencyTelemetry {
            pending_dwell: self.neighbors.pending_dwell_hist.snapshot(),
            resolver_get_rtt: self.neighbors.resolver_get_rtt_hist.snapshot(),
            pending_timeout_drops: self.neighbors.pending_timeout_drops.load(Ordering::Relaxed),
            pending_max_depth: self.neighbors.pending_max_depth.load(Ordering::Relaxed),
        }
    }

    /// #5289: drain the control-thread ring + every per-worker ring, format
    /// each compact POD `ExceptionEvent` into an `ExceptionStatus` here (on
    /// the control/status thread — NOT the packet path), merge by monotonic
    /// timestamp and cap at the historical ring depth. The wall-clock and
    /// `String`/IP/zone formatting that the retired inline path did per
    /// terminal packet now runs once per status read.
    pub fn recent_exceptions(&self) -> Vec<ExceptionStatus> {
        let anchor = MonoWallAnchor::capture();
        let mut events: Vec<ExceptionEvent> = Vec::new();
        events.extend(crate::sync_util::lock_tolerant(&self.recent_exceptions).iter().cloned());
        // #6242: drain each worker's exception ring off its runtime record
        // (was the standalone `worker_exception_rings` map).
        for rec in self.workers.records().values() {
            events.extend(crate::sync_util::lock_tolerant(&rec.exception_ring).iter().cloned());
        }
        events.sort_by_key(|e| e.mono);
        let start = events.len().saturating_sub(EXCEPTION_RING_CAPACITY);
        events[start..]
            .iter()
            .map(|e| e.to_status(anchor, &self.forwarding))
            .collect()
    }

    pub fn recent_session_deltas(&self) -> Vec<SessionDeltaInfo> {
        crate::sync_util::lock_tolerant(&self.recent_session_deltas).iter().cloned().collect()
    }

    /// #5289: the most-recent forwarding resolution across the control-thread
    /// slot and every per-worker slot (by monotonic timestamp), rebuilt into a
    /// `PacketResolution` on the control thread from its compact POD form.
    pub fn last_resolution(&self) -> Option<PacketResolution> {
        let mut newest: Option<ResolutionEvent> = None;
        let mut consider = |candidate: Option<ResolutionEvent>| {
            if let Some(ev) = candidate
                && newest.as_ref().is_none_or(|n| ev.mono >= n.mono)
            {
                newest = Some(ev);
            }
        };
        consider(crate::sync_util::lock_tolerant(&self.last_resolution).clone());
        // #6242: pick the newest across each worker's last-resolution slot off
        // its runtime record (was the standalone `worker_last_resolution` map).
        for rec in self.workers.records().values() {
            consider(crate::sync_util::lock_tolerant(&rec.last_resolution).clone());
        }
        newest.map(|ev| ev.to_resolution(&self.forwarding))
    }

    pub fn slow_path_status(&self) -> SlowPathStatus {
        self.slow_path
            .as_ref()
            .map(|slow| slow.status())
            .unwrap_or_else(|| self.last_slow_path_status.clone())
    }
    /// #10069: operator-facing snapshot of the delegated slow-path outlet.
    pub fn slow_path_delegated_status(&self) -> SlowPathStatus {
        self.slow_path
            .as_ref()
            .map(|slow| slow.delegated_status())
            .unwrap_or_else(|| self.last_slow_path_delegated_status.clone())
    }
    /// #10478: q0 reinject witness. Absence means no daemon authority
    /// announcement has supplied a join key; present zero counters are real.
    pub fn s5_reinject_status(
        &self,
    ) -> Option<crate::slowpath_reinject_9506::ReinjectStatusSnapshot> {
        self.slow_path
            .as_ref()
            .and_then(|slow| slow.reinject_status())
            .or_else(|| self.last_s5_reinject_status.clone())
    }

    /// Pure peek-only CoS status projection (#19470): reads each worker's
    /// latest snapshot WITHOUT advancing `acked_publish_seq`, so internal
    /// `project_status()`, `write_state()`, `SuppressStatus` probes, and
    /// non-status RPCs never steal or zero unread `sojourn_window_peak_ns`.
    pub fn cos_statuses_and_active_flow_counts(
        &self,
    ) -> (
        Vec<crate::protocol::CoSInterfaceStatus>,
        Vec<crate::protocol::CoSActiveFlowCountStatus>,
        bool,
    ) {
        self.cos_statuses_and_active_flow_counts_inner(false)
    }

    /// Consuming CoS status projection (#19470): reads each worker's latest
    /// snapshot and atomically advances `acked_publish_seq` via
    /// `consume_snapshot()`. Called only at the final control-response status
    /// attach when `ControlRequest.consume_cos_sojourn_window` is true.
    pub fn cos_statuses_and_active_flow_counts_consuming(
        &self,
    ) -> (
        Vec<crate::protocol::CoSInterfaceStatus>,
        Vec<crate::protocol::CoSActiveFlowCountStatus>,
        bool,
    ) {
        self.cos_statuses_and_active_flow_counts_inner(true)
    }

    fn cos_statuses_and_active_flow_counts_inner(
        &self,
        consume_window_peak: bool,
    ) -> (
        Vec<crate::protocol::CoSInterfaceStatus>,
        Vec<crate::protocol::CoSActiveFlowCountStatus>,
        bool,
    ) {
        const COS_ACTIVE_FLOW_COUNT_MAX_ROWS: usize = 4096;
        let consumed: Vec<_> = self
            .workers
            .records()
            .values()
            .map(|rec| {
                if consume_window_peak {
                    rec.handle.cos_status.consume_snapshot()
                } else {
                    rec.handle.cos_status.peek_snapshot()
                }
            })
            .collect();
        let snapshot_slices: Vec<(&[crate::protocol::CoSInterfaceStatus], bool)> = consumed
            .iter()
            .map(|(snap, fresh)| (snap.statuses.as_slice(), *fresh))
            .collect();
        let mut statuses = aggregate_cos_statuses_across_workers_with_freshness(
            &snapshot_slices,
            &self.cos_owner_worker_by_queue,
        );
        let queue_leases = self.cos.queue_leases.load();
        overlay_shared_cos_queue_lease_statuses(&mut statuses, queue_leases.as_ref());

        // Load each binding's shared vector once, then derive both the
        // per-worker API rows and per-queue aggregate from that snapshot.
        let mut flow_counts = BTreeMap::<(i32, u8), u64>::new();
        let mut counts = BTreeMap::<(i32, u8, u32), u32>::new();
        for live in self.workers.live.values() {
            let rows = live.cos_active_flow_counts_arc();
            for row in rows.iter() {
                let count = flow_counts.entry((row.ifindex, row.queue_id)).or_insert(0);
                *count = count.saturating_add(u64::from(row.active_flow_count));
                let count = counts
                    .entry((row.ifindex, row.queue_id, row.worker_id))
                    .or_insert(0);
                *count = count.saturating_add(row.active_flow_count);
            }
        }
        overlay_cos_flow_fair_flow_counts(&mut statuses, &flow_counts);
        let truncated = counts.len() > COS_ACTIVE_FLOW_COUNT_MAX_ROWS;
        let active_counts = counts
            .into_iter()
            .take(COS_ACTIVE_FLOW_COUNT_MAX_ROWS)
            .map(|((ifindex, queue_id, worker_id), active_flow_count)| {
                crate::protocol::CoSActiveFlowCountStatus {
                    ifindex,
                    queue_id,
                    worker_id,
                    active_flow_count,
                }
            })
            .collect();
        (statuses, active_counts, truncated)
    }

    /// #16454: publish only `then count` terms. Every
    /// `record_filter_counter` call site is gated on `has_count`, so an
    /// uncounted term's counter stays 0 forever; publishing it made
    /// `show firewall` / gRPC / Prometheus render that 0 as an
    /// authoritative "never matched" instead of "not instrumented".
    /// Counted-but-idle terms still publish (their 0 is real).
    pub fn filter_term_counters(&self) -> Vec<crate::protocol::FirewallFilterTermCounterStatus> {
        let mut filter_keys = self
            .forwarding
            .filter_state
            .filters
            .keys()
            .cloned()
            .collect::<Vec<_>>();
        filter_keys.sort();
        let mut out = Vec::new();
        for key in filter_keys {
            let Some(filter) = self.forwarding.filter_state.filters.get(&key) else {
                continue;
            };
            for term in &filter.terms {
                if !term.has_count {
                    continue;
                }
                out.push(crate::protocol::FirewallFilterTermCounterStatus {
                    family: filter.family.clone(),
                    filter_name: filter.name.clone(),
                    term_name: term.name.clone(),
                    // #16460: `term.id` is the compiled position within
                    // the filter, so two same-named instances publish
                    // distinct (family, filter, ordinal) rows instead of
                    // an unresolvable name collision.
                    term_ordinal: term.id,
                    packets: term.counter.packets(),
                    bytes: term.counter.bytes(),
                });
            }
        }
        // #20284: export per-term and implicit-discard L2 bridge ACL counters
        // alongside inet/inet6 so CLI, gRPC, and Prometheus render live hits.
        let view = self.ha.runtime.load();
        let fwd = view.forwarding();
        let l2_acls = if !fwd.l2.acls.filters.is_empty() {
            &fwd.l2.acls
        } else {
            &self.forwarding.l2.acls
        };
        out.extend(l2_acls.export_filter_term_counters());
        out
    }

    pub fn three_color_policer_counters(&self) -> Vec<crate::protocol::ThreeColorPolicerStatus> {
        self.forwarding.filter_state.three_color_policer_statuses()
    }

    pub fn source_nat_pool_statuses(&self) -> Vec<crate::protocol::SourceNatPoolStatus> {
        crate::nat::source_nat_pool_statuses_with_nat64(
            &self.forwarding.source_nat_rules,
            &self.forwarding.nat64,
        )
    }

    #[cfg(test)]
    pub(crate) fn test_match_source_nat_result_for_tuple(
        &self,
        from_zone: &str,
        to_zone: &str,
        src_ip: IpAddr,
        dst_ip: IpAddr,
        protocol: u8,
        src_port: u16,
        dst_port: u16,
        egress_v4: Option<Ipv4Addr>,
        egress_v6: Option<Ipv6Addr>,
        now_ns: u64,
    ) -> crate::nat::SourceNatLookup {
        let mut counter = None;
        crate::nat::match_source_nat_result_for_tuple(
            &self.forwarding.iface_nat_allocators,
            &self.forwarding.source_nat_rules,
            &crate::nat::NatScopeCtx::default(),
            from_zone,
            to_zone,
            src_ip,
            dst_ip,
            // #5687: this test helper drives real-protocol tuples, so wrap in
            // `Some` (never the `None` tuple-unknown sentinel).
            Some(protocol),
            src_port,
            dst_port,
            egress_v4,
            egress_v6,
            now_ns,
            false,
            // #4088: this helper is exercised only with TCP/UDP tuples; ICMP
            // id==0 classification is covered by the nat/ unit tests.
            false,
            crate::nat::NatHolder::Untracked,
            &mut counter,
        )
    }

    #[cfg(test)]
    pub(crate) fn test_release_source_nat_allocation(
        &self,
        key: &crate::session::SessionKey,
        nat: crate::nat::NatDecision,
        now_ns: u64,
    ) {
        crate::nat::release_source_nat_allocation(
            &self.forwarding.iface_nat_allocators,
            &self.forwarding.source_nat_rules,
            key,
            nat,
            false,
            now_ns,
        );
    }

    pub fn flow_worker_map(&self) -> (Vec<crate::protocol::FlowWorkerStatus>, bool) {
        // #20602 / #20822: consume the exact pinned projection computed during
        // the paired `refresh_bindings` pass so rows and per-binding truncation
        // flags always reflect the same worker snapshot publication.
        if let Some(pinned) = self
            .pinned_flow_worker_map
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            return pinned;
        }
        let mut pinned_maps: std::collections::BTreeMap<u32, Arc<FlowWorkerMapSnapshot>> =
            std::collections::BTreeMap::new();
        for (&slot, live) in &self.workers.live {
            pinned_maps.insert(slot, live.snapshot_with_flow_map().1);
        }
        let (out, truncated, _omitted) = assemble_flow_worker_map_from_pinned(&pinned_maps);
        (out, truncated)
    }
}

/// #20602 / #20822: assemble the bounded process-wide `flow_worker_map` from
/// one pinned `FlowWorkerMapSnapshot` per slot in ascending slot order, and
/// return the exact set of slots whose rows were partially or completely
/// omitted by the 4096-row global cap so `refresh_bindings` marks each of
/// those bindings `flow_worker_map_truncated = true` independently of whether
/// any earlier binding also hit its local 256-row cap.
pub(super) fn assemble_flow_worker_map_from_pinned(
    pinned_maps: &std::collections::BTreeMap<u32, Arc<FlowWorkerMapSnapshot>>,
) -> (Vec<crate::protocol::FlowWorkerStatus>, bool, FastSet<u32>) {
    const FLOW_WORKER_MAP_MAX_ROWS: usize = 4096;
    let mut out = Vec::new();
    let mut global_truncated = false;
    let mut globally_omitted_slots: FastSet<u32> = FastSet::default();
    for (&slot, map_arc) in pinned_maps {
        global_truncated |= map_arc.truncated;
        let remaining = FLOW_WORKER_MAP_MAX_ROWS.saturating_sub(out.len());
        let take = map_arc.rows.len().min(remaining);
        if take > 0 {
            out.extend(map_arc.rows[..take].iter().cloned());
        }
        if map_arc.rows.len() > take {
            global_truncated = true;
            globally_omitted_slots.insert(slot);
        }
    }
    (out, global_truncated, globally_omitted_slots)
}

impl Coordinator {

    pub fn drain_session_deltas(&self, max: usize) -> Vec<SessionDeltaInfo> {
        self.drain_session_deltas_attributed(max).0
    }

    /// #16584: like [`Self::drain_session_deltas`] but also returns the slots
    /// of the bindings that contributed at least one drained delta. The
    /// dispatcher tail needs exactly those slots: if the response carrying a
    /// destructively-drained batch then fails to encode/write/flush, it arms
    /// `set_delta_loss` on every contributing binding (deliver-or-resync,
    /// #2442/#2874) instead of silently stranding the batch. Attribution is
    /// drained-batch-driven, not budget-driven: a failed write with an empty
    /// batch arms nothing.
    pub(crate) fn drain_session_deltas_attributed(
        &self,
        max: usize,
    ) -> (Vec<SessionDeltaInfo>, Vec<u32>) {
        // #5290: fair, rotating-cursor drain instead of whole-budget-first-slot.
        // The old drain handed the entire caller budget to each live binding in
        // slot order with an early break, so during the event-stream RPC
        // fallback a low-slot worker with many pending deltas consumed the whole
        // budget and starved higher-slot workers — HA state quality then
        // depended on worker-slot assignment.
        let bindings: Vec<&BindingLiveState> =
            self.workers.live.values().map(|b| b.as_ref()).collect();
        let slots: Vec<u32> = self.workers.live.keys().copied().collect();
        let start = self
            .workers
            .session_delta_drain_cursor
            .load(Ordering::Relaxed);
        let (out, next_cursor, overflow, contributed_idx) =
            crate::afxdp::session_delta::drain_session_deltas_fair_tracked(&bindings, max, start);
        self.workers
            .session_delta_drain_cursor
            .store(next_cursor, Ordering::Relaxed);
        if overflow {
            // #5290: the caller-wide budget could not keep up — deltas remain
            // undrained in the per-binding fallback buffers. Arm loss-of-sync on
            // exactly the residual bindings so the owning worker's
            // `take_delta_loss` resync re-exports the full owner-RG snapshot
            // (table truth) and no delta is silently lost. Mirrors the
            // #2442/#2874 push_delta loss latch (deliver-or-resync).
            // #16630: only bindings with INCREMENTAL residue arm. A binding
            // holding only bulk-export residue is holding the resync's own
            // buffered output; arming it re-runs that resync every tick.
            for b in self.workers.live.values() {
                if b.has_pending_incremental_session_deltas() {
                    b.set_delta_loss();
                }
            }
        }
        let contributed: Vec<u32> = contributed_idx
            .iter()
            .filter_map(|&i| slots.get(i).copied())
            .collect();
        (out, contributed)
    }

    /// #16584: arm the per-binding loss-of-sync latch on each slot in
    /// `slots`. Called by the dispatcher tail when a response carrying a
    /// destructively-drained delta batch failed to encode/write/flush, so
    /// the owning workers' `take_delta_loss` resync re-exports table truth
    /// instead of the batch vanishing with the connection. Unknown slots
    /// (binding torn down since the drain) are skipped — that binding's
    /// worker is gone and its resync obligation dies with it.
    pub(crate) fn arm_delta_loss_for_slots(&self, slots: &[u32]) {
        for slot in slots {
            if let Some(live) = self.workers.live.get(slot) {
                live.set_delta_loss();
            }
        }
    }

    /// #16584: arm loss on the bindings owning each worker id in
    /// `worker_ids` (slot→identity→live). Used for the owner-RG export leg,
    /// whose deltas are worker-keyed rather than slot-keyed: a failed
    /// response write after `wait_and_collect` drained a page must resync
    /// every worker that contributed to that page.
    pub(crate) fn arm_delta_loss_for_workers(&self, worker_ids: &[u32]) {
        for (slot, ident) in self.workers.identities.iter() {
            if worker_ids.contains(&ident.worker_id) {
                if let Some(live) = self.workers.live.get(slot) {
                    live.set_delta_loss();
                }
            }
        }
    }

    /// #5294 test seam: insert a live binding at `slot` pre-loaded with `count`
    /// pending RPC-fallback session deltas, so a server-level test can drive the
    /// `drain_session_deltas` control verb through the real `handle_stream`
    /// dispatcher with deltas actually queued. Compiled out of production builds.
    #[cfg(test)]
    pub(crate) fn seed_pending_session_deltas_for_test(&mut self, slot: u32, count: usize) {
        let live = std::sync::Arc::new(crate::afxdp::binding_state::BindingLiveState::new());
        for _ in 0..count {
            live.push_session_delta(crate::protocol::SessionDeltaInfo::default());
        }
        self.workers.live.insert(slot, live);
    }

    /// #16584 test seam: insert a live binding at `slot` bound to `worker_id`
    /// with `count` pending deltas, so a dispatcher cell can assert the
    /// tail arms loss on exactly the contributing worker's bindings.
    #[cfg(test)]
    pub(crate) fn seed_pending_deltas_with_worker_for_test(
        &mut self,
        slot: u32,
        worker_id: u32,
        count: usize,
    ) {
        let live = std::sync::Arc::new(crate::afxdp::binding_state::BindingLiveState::new());
        for _ in 0..count {
            live.push_session_delta(crate::protocol::SessionDeltaInfo::default());
        }
        self.workers.live.insert(slot, live);
        self.workers.identities.insert(
            slot,
            crate::afxdp::BindingIdentity {
                slot,
                queue_id: 0,
                worker_id,
                interface: std::sync::Arc::from("test"),
                ifindex: 0,
            },
        );
    }

    /// #16584 test seam: consume the loss latch on the binding at `slot`.
    #[cfg(test)]
    pub(crate) fn take_delta_loss_for_test(&self, slot: u32) -> bool {
        self.workers
            .live
            .get(&slot)
            .map(|live| live.take_delta_loss())
            .unwrap_or(false)
    }

    pub fn worker_heartbeats(&self) -> Vec<chrono::DateTime<Utc>> {
        let now_wall = Utc::now();
        let now_mono = monotonic_nanos();
        self.workers
            .records()
            .iter()
            .map(|(_, rec)| {
                monotonic_timestamp_to_datetime(
                    rec.handle.heartbeat.load(Ordering::Relaxed),
                    now_mono,
                    now_wall,
                )
                .unwrap_or(now_wall)
            })
            .collect()
    }

    /// #19032: per-worker monotonic RX-poll progress epochs, indexed in the
    /// exact same worker order as [`Self::worker_heartbeats`].
    pub fn worker_rx_poll_epochs(&self) -> Vec<u64> {
        self.workers
            .records()
            .iter()
            .map(|(_, rec)| rec.handle.runtime_atomics.rx_poll_epoch())
            .collect()
    }

    pub fn worker_count(&self) -> usize {
        self.workers.records().len()
    }

    /// #869: snapshot per-worker busy/idle runtime counters.  Each row is
    /// the current `WorkerRuntimeAtomics` publish, most recently written
    /// on the worker's ~1s publish cadence.
    /// #925: also surfaces `dead` (one-shot AtomicBool set when the
    /// supervisor catches a worker_loop panic) and the rendered panic
    /// payload from the per-worker slot. #6242: the panic slot now lives on
    /// the worker's runtime record (`rec.panic`) alongside its handle — the
    /// former cross-map join (`handles.iter()` + `worker_panics.get(id)`)
    /// collapses into a single record read.
    /// #6979: reclaim the NAT holder bits of every worker that has died and not
    /// yet been retired. Returns the number of allocator records freed.
    ///
    /// THE LEAK. A holder bit is set on reserve and cleared only when that same
    /// worker runs its own release. `spawn_supervised_worker` catches a
    /// `worker_loop` panic, sets `dead`, and lets the thread exit; nothing
    /// respawns it, so its `SessionTable` dies with it and its reservations are
    /// stranded for the life of the allocator. There is no TTL and no reconcile
    /// that clears them, so those pool ports never come back and SNAT for new
    /// flows eventually fails `AllocatorExhausted`.
    ///
    /// `PortAllocator::retire_worker` (#7092) landed sound but unwired,
    /// explicitly deferring the call-site choice because retiring from this 1 Hz
    /// tick "would walk `live_by_flow` under the alloc mutex on every tick
    /// unless it also carries 'already retired' state". `holders_retired` is
    /// that state: a one-shot compare_exchange, so a dead worker is swept once
    /// and every later tick pays one relaxed load per record.
    ///
    /// SCOPE, stated rather than implied: this covers the PANIC route only. The
    /// REPLAN route -- a plan that shrinks the worker set retires ids that still
    /// hold bits, while `parse_source_nat_rules_with_previous` carries the
    /// allocator across the reload -- sets no flag at all, so there is nothing
    /// here to react to. It is not fixed by this change.
    /// #7092: reclaim the NAT holder bits of EVERY currently-registered worker,
    /// for the generation teardown that a replan performs. Returns records freed.
    ///
    /// The sibling of `retire_dead_worker_holders`, for the route that sets no
    /// flag. `dead` is written only by the panic supervisor, so a clean
    /// generation teardown — which is what a worker-count change does — never
    /// sets it, and a sweep keyed on `dead` cannot see this case at all. That
    /// gap is why #7092 stayed open after #8069 closed the panic route.
    ///
    /// The latch is shared with the dead-worker sweep on purpose: a worker that
    /// panicked and was already retired by the 1 Hz tick must not be swept a
    /// second time here, and one that is retired here must not be swept again if
    /// a status tick observes it before the records are dropped. One
    /// compare_exchange answers both.
    ///
    /// WHY ALL IDS, not just the ones a shrinking plan drops. An id reused by
    /// the next generation self-heals — the new worker takes the same bit and
    /// eventually releases it — so only the dropped ids leak, which is why
    /// #7092 frames this as shrinking. But "which ids does the NEXT plan mint"
    /// is not known at teardown, and deferring until it is means sweeping after
    /// the records naming the outgoing ids are already gone. Retiring all of
    /// them is correct for the same reason retiring one dead worker is: the bit
    /// records a claim by a worker that no longer exists. The next generation
    /// re-imports the synced sessions and re-reserves, and no forwarding happens
    /// in between, so the interval where a port is free while its session still
    /// exists has no packet path through it.
    /// #9367: release the worker's slots in every shared_exact CoS V_min
    /// floor.
    ///
    /// THE DEFECT. `PaddedVtimeSlot` has no TTL, generation or liveness input:
    /// `participating_v_min_snapshot` counts every non-sentinel peer slot and
    /// takes the MIN, and both production `vacate()` call sites are executed by
    /// the OWNING worker (its last flow bucket on the queue drained, or a
    /// binding reset / HA demotion). A worker that exits by PANIC executes
    /// neither, so its frozen `queue_vtime` pins the cross-worker V_min while
    /// the survivors' own vtimes keep advancing. `cos_queue_v_min_continue`
    /// then never passes, and because the window is restored to full only on a
    /// PASSING check the survivors decay 1000 -> 64 batches and settle into the
    /// minimum-window duty cycle: 8 throttled + 64 suspended, i.e. the fairness
    /// brake is off for 64/72 = 88.9% of drain opportunities. A standing ~11%
    /// drain-opportunity tax on one exact class, additive to the RX capacity
    /// the panic itself already cost.
    ///
    /// It is not "for the life of the process": a coordinator teardown discards
    /// the floors map, a worker-count change fails the
    /// `f.slots.len() == num_workers` reuse filter in `cos_leases.rs` and
    /// builds a fresh all-sentinel floor, and removing plus re-adding the exact
    /// queue drops the key. Under UNCHANGED operation none of those happen, so
    /// the poison can last indefinitely.
    ///
    /// #4254 (R-7) closed the REJOIN door — a worker whose runtime was rebuilt
    /// restarting `queue_vtime` at 0 — by seeding a rejoiner to the peer
    /// frontier. The dead / never-returning door reaches the identical state
    /// and is not closed by that fix.
    ///
    /// SINGLE-WRITER, still. `vacate()` is documented as owner-only because
    /// two writers racing on one slot could interleave a stale publish after a
    /// vacate. This call happens under the one-shot `holders_retired` CAS in
    /// [`Self::retire_worker_holders_where`], and it is gated on `atomics.dead`
    /// rather than on that sweep's own predicate. A recorded-dead worker has
    /// exited and nothing respawns it, so the owning writer is gone.
    ///
    /// The teardown-wide sweep runs after workers are joined. Retaining the
    /// `dead` gate preserves the dead-worker-only recovery policy; vacating
    /// non-dead slots would be redundant because teardown discards the floors
    /// map immediately afterward. The Release store is unchanged, so a peer's
    /// Acquire read still pairs.
    ///
    /// Reads the floors map through `load_full()`, so a concurrent
    /// `queue_vtime_floors.store(..)` from a reconcile cannot be torn by this
    /// walk. A floor built AFTER this call starts all-sentinel, so the
    /// interleaving cannot leave a stale participating slot behind.
    ///
    /// Returns the number of slots that were actually participating and are
    /// now vacated, so the caller can say something happened rather than
    /// logging unconditionally.
    fn vacate_worker_v_min_slots(&self, worker_id: u32) -> usize {
        let floors = self.cos.queue_vtime_floors.load_full();
        let mut vacated = 0usize;
        for floor in floors.values() {
            let Some(slot) = floor.slots.get(worker_id as usize) else {
                continue;
            };
            if slot.read().is_none() {
                // Already NOT_PARTICIPATING — the worker had no flows on this
                // queue when it died, which is the case that was never poisoned
                // in the first place. Not counted, so the log line above means
                // "a pinned frontier was released" and not "the sweep ran".
                continue;
            }
            slot.vacate();
            vacated += 1;
        }
        vacated
    }

    /// #19025 review (Codex F3): clear, in every interface's
    /// `SharedCoSExactBacklog`, the slots of the bindings `worker_id` owns.
    /// Returns how many slots held something.
    fn clear_worker_cos_backlog_slots(&self, worker_id: u32) -> usize {
        let backlogs = self.cos.exact_backlogs.load();
        let mut cleared = 0usize;
        for identity in self
            .workers
            .identities
            .values()
            .filter(|identity| identity.worker_id == worker_id)
        {
            for backlog in backlogs.values() {
                if backlog.clear_slot(identity.slot) {
                    cleared += 1;
                }
            }
        }
        cleared
    }

    pub(crate) fn retire_all_worker_holders(&self) -> usize {
        self.retire_worker_holders_where(
            |_| true,
            crate::nat::RetirePortQuarantine::SkipForGenerationTeardown,
        )
    }

    pub(crate) fn retire_dead_worker_holders(&self) -> usize {
        self.retire_worker_holders_where(
            |atomics| atomics.dead.load(Ordering::Relaxed),
            crate::nat::RetirePortQuarantine::Quarantine,
        )
    }

    /// Shared body: retire every registered worker whose `select` says so,
    /// exactly once each.
    fn retire_worker_holders_where(
        &self,
        select: impl Fn(&crate::afxdp::worker_runtime::WorkerRuntimeAtomics) -> bool,
        port_quarantine: crate::nat::RetirePortQuarantine,
    ) -> usize {
        let snapshots: Vec<_> = self
            .workers
            .records_snapshot()
            .iter()
            .map(|(worker_id, rec)| (*worker_id, Arc::clone(&rec.handle.runtime_atomics)))
            .collect();
        self.retire_selected_worker_holders(&snapshots, select, port_quarantine)
    }

    /// Retire a stable identity/atomics snapshot after the worker records have
    /// been cleared. The atomics are shared with their workers and stay alive
    /// until this sweep completes.
    ///
    /// #19315: `port_quarantine` selects whether plain-PAT ports unlinked by
    /// this sweep enter the `#16035` 60 s small-pool quarantine (`Quarantine`
    /// for full shutdown `stop_inner(true)`) or are freed unstamped
    /// (`SkipForGenerationTeardown` for `stop_inner(false)`, where
    /// `sessions.synced` is preserved for bring-up replay onto reused
    /// `Arc<PortAllocator>` instances).
    pub(super) fn retire_worker_holders(
        &self,
        snapshots: &[(u32, Arc<crate::afxdp::worker_runtime::WorkerRuntimeAtomics>)],
        port_quarantine: crate::nat::RetirePortQuarantine,
    ) -> usize {
        self.retire_selected_worker_holders(snapshots, |_| true, port_quarantine)
    }

    fn retire_selected_worker_holders(
        &self,
        snapshots: &[(u32, Arc<crate::afxdp::worker_runtime::WorkerRuntimeAtomics>)],
        select: impl Fn(&crate::afxdp::worker_runtime::WorkerRuntimeAtomics) -> bool,
        port_quarantine: crate::nat::RetirePortQuarantine,
    ) -> usize {
        use std::sync::atomic::Ordering;
        let now_ns = crate::afxdp::wg::counters::monotonic_now_ns();
        let mut total_freed = 0;
        for (worker_id, atomics) in snapshots {
            if !select(atomics) {
                continue;
            }
            // One-shot: the loser of a race does not sweep, so the walk happens
            // exactly once no matter how many tickers observe the death.
            if atomics
                .holders_retired
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Relaxed)
                .is_err()
            {
                continue;
            }
            let id = *worker_id;
            // #18792: clear the retired worker's materialization bit across
            // `ShardedSharedSessions` so `SharedSessionSweeper` can reclaim any
            // shared rows only this dead/retired worker had materialized.
            self.sessions.synced.retire_materialized_worker(id);
            let worker_freed = self
                .forwarding
                .iface_nat_allocators
                .retire_worker(id, now_ns, port_quarantine)
                + crate::nat::retire_worker_from_pool_rules(
                    &self.forwarding.source_nat_rules,
                    id,
                    now_ns,
                    port_quarantine,
                )
                + self.forwarding.nat64.retire_worker(id, now_ns, port_quarantine);
            total_freed += worker_freed;
            // A normally stopped worker's claims are cleared later by
            // `steering_owners.retire_workers()` without deleting rows: live
            // sessions outlast their worker and are cleaned up separately.
            // A panic-dead worker never runs its session teardown, so its claims
            // need this BPF delete sweep.
            if atomics.dead.load(Ordering::Acquire) {
                // #9560 round 3: a dead worker's STEERING claim could suppress
                // later deletes of rows it held, leaking both registry claims
                // and fixed-size BPF rows.
                let steering_retired = {
                    let maps = self.bpf_maps.load();
                    crate::afxdp::bpf_map::retire_worker_steering_rows(
                        crate::afxdp::bpf_map::SteeringMap {
                            fd: maps.session_map_fd.as_ref().map(|fd| fd.fd).unwrap_or(-1),
                            owners: &self.steering_owners,
                            holder: crate::afxdp::bpf_map::SteeringHolder::Coordinator,
                        },
                        id,
                    )
                };
                if steering_retired > 0 {
                    eprintln!(
                        "xpf-dp: retired {steering_retired} steering claim(s) stranded by dead \
                         worker {id}"
                    );
                }
                let vacated = self.vacate_worker_v_min_slots(id);
                // #19025 review (Codex F3): a panic-dead worker never ran its
                // CoS teardown, so its bindings' published exact backlog and
                // demand would keep reserving their rates on every surviving
                // binding for the life of the backlog object.
                let cos_slots_cleared = self.clear_worker_cos_backlog_slots(id);
                if cos_slots_cleared > 0 {
                    eprintln!(
                        "xpf-dp: cleared {cos_slots_cleared} CoS exact-backlog slot(s) stranded \
                         by dead worker {id}"
                    );
                }
                // #15149 (B12-01): the D11 IPsec-inner transport was never
                // enrolled in this sweep. Without retire+join here the router
                // keeps hashing flows to the dead worker, its 128-deep queue
                // accepts admits nothing drains, then refuses them as
                // WORKER_QUEUE_FULL, and requests already admitted complete
                // only by Go ack timeout. The worker has exited (the `dead`
                // gate above), so retire + join is the same quiescence
                // witness the full-stop path in mod.rs uses. Reaped requests
                // carry terminal Deny verdicts; deliver them to the
                // Go-facing completion core now (fail closed).
                let mut ipsec_inner_reaped = 0usize;
                if let Some(slow) = self.slow_path.as_ref() {
                    let transport = slow.ipsec_inner_transport();
                    if let Some(reaped) = transport.retire_worker(id) {
                        ipsec_inner_reaped += reaped;
                    }
                    ipsec_inner_reaped += transport.join_worker_after_termination(id);
                    if ipsec_inner_reaped > 0 {
                        let mut verdicts = Vec::new();
                        transport.take_reaped_terminal_verdicts(&mut verdicts);
                        for verdict in verdicts {
                            let _ = slow.complete_ipsec_inner_verdict(verdict);
                        }
                    }
                }
                if worker_freed > 0 {
                    eprintln!(
                        "xpf-dp: reclaimed {worker_freed} NAT reservation(s) stranded by dead \
                         worker {id}"
                    );
                }
                if vacated > 0 {
                    eprintln!(
                        "xpf-dp: vacated {vacated} cross-worker CoS V_min slot(s) stranded by \
                         dead worker {id}"
                    );
                }
                if ipsec_inner_reaped > 0 {
                    eprintln!(
                        "xpf-dp: retired dead worker {id} from IPsec-inner routing; \
                         {ipsec_inner_reaped} request(s) completed as Denied (#15149)"
                    );
                }
            }
        }
        total_freed
    }

    pub fn worker_runtime_snapshots(&self) -> Vec<crate::protocol::WorkerRuntimeStatus> {
        self.workers
            .records()
            .iter()
            .map(|(worker_id, rec)| {
                let handle = &rec.handle;
                let s = handle.runtime_atomics.snapshot();
                let w = handle.runtime_atomics.snapshot_window();
                let dead = handle
                    .runtime_atomics
                    .dead
                    .load(std::sync::atomic::Ordering::Relaxed);
                let panic_message = if dead {
                    crate::sync_util::lock_tolerant(&rec.panic)
                        .clone()
                        .unwrap_or_default()
                } else {
                    String::new()
                };
                // #1621: snapshot the sibling cold_path_atomics under
                // its cold_window_gen seqlock. Copilot code-r1 C2+C5
                // catch: distinguishing snapshot=None from
                // snapshot=Some(default) is load-bearing for the wire
                // omitempty contract.
                //
                // Behavior:
                //   - snapshot() = None (retry exhausted): emit EMPTY
                //     Vec fields so Vec::is_empty omits them from the
                //     wire entirely; clock_source = ""; STILL stamp
                //     snapshot_failed (operator starvation signal).
                //   - snapshot() = Some(snap) but never-sampled
                //     (sample_phase == 0 AND all-zero samples/alias):
                //     also emit empty Vecs — there's no data to expose.
                //   - snapshot() = Some(snap) with data: populated Vecs.
                //
                // Result: a worker that has never sampled emits a
                // WorkerRuntimeStatus byte-identical to a pre-#1621
                // daemon's output, validating the wire-invariant
                // contract (and the protocol_wire_v1.json fixture).
                // ORDER MATTERS (Claude SMR code-r1 catch): call
                // snapshot() FIRST so any retry-exhaust fetch_add inside
                // snapshot() is visible to the snapshot_failed_count()
                // read below. Without this order, a failure on THIS
                // scrape would only show up on the NEXT scrape (1-tick
                // lag), making the operator's starvation-alert dashboard
                // one cycle late.
                let cold_opt = handle.cold_path_atomics.snapshot();
                let cold_snapshot_failed = handle.cold_path_atomics.snapshot_failed_count();
                let has_data = cold_opt
                    .as_ref()
                    .map(|c| {
                        c.sample_phase != 0
                            || c.samples.iter().any(|&v| v != 0)
                            || c.builder_collision.iter().any(|&v| v)
                    })
                    .unwrap_or(false);
                let cold = cold_opt.unwrap_or_default();
                // #1635: SPARSE wire encoding. Only slots with a live
                // zone-pair assignment AND samples > 0 ride the wire.
                // The slot→(from,to) mapping comes from the per-config
                // slot map's inverse table; the worker's local buckets
                // index by slot. A worker that never sampled emits zero
                // new wire bytes (Vec::is_empty omits the fields).
                let slot_map = &self.forwarding.cold_path_slot_map;
                let mut active_slot_ids: Vec<u32> = Vec::new();
                let mut active_zone_from: Vec<u32> = Vec::new();
                let mut active_zone_to: Vec<u32> = Vec::new();
                let mut active_samples: Vec<u64> = Vec::new();
                let mut active_sum_ns: Vec<u64> = Vec::new();
                let mut active_buckets: Vec<Vec<u64>> = Vec::new();
                let mut active_builder_collision: Vec<bool> = Vec::new();
                if has_data {
                    for slot in 0..crate::afxdp::cold_path_hist::POLICY_COLD_PATH_ZONE_PAIR_SLOTS {
                        if cold.samples[slot] == 0 {
                            continue;
                        }
                        let Some((from, to)) = slot_map.inverse.get(slot).copied().flatten() else {
                            // Sampled into a slot with no live mapping
                            // (config rotated mid-window). Skip — the
                            // next publish after the worker's zero-out
                            // tick clears it.
                            continue;
                        };
                        // Codex code-r1 finding 3: the coordinator
                        // publishes the new slot-map BEFORE workers
                        // necessarily load it and zero reused slots, so
                        // for up to one publish tick the atomics can
                        // carry the PREVIOUS pair's counts under the
                        // NEW slot. Validate the recorded first_key
                        // against the live mapping; on mismatch the
                        // counts belong to the old pair — skip them
                        // rather than relabel stale samples as the new
                        // (from_zone, to_zone).
                        let expected_key =
                            crate::afxdp::cold_path_hist::zone_pair_packed_key(from, to);
                        if cold.first_key[slot] != 0 && cold.first_key[slot] != expected_key {
                            continue;
                        }
                        active_slot_ids.push(slot as u32);
                        active_zone_from.push(from as u32);
                        active_zone_to.push(to as u32);
                        active_samples.push(cold.samples[slot]);
                        active_sum_ns.push(cold.sum_ns[slot]);
                        active_buckets.push(cold.buckets[slot].to_vec());
                        active_builder_collision.push(cold.builder_collision[slot]);
                    }
                }
                crate::protocol::WorkerRuntimeStatus {
                    worker_id: *worker_id,
                    tid: handle.runtime_atomics.tid(),
                    rx_poll_epoch: handle.runtime_atomics.rx_poll_epoch(),
                    wall_ns: s.wall_ns,
                    active_ns: s.active_ns,
                    idle_spin_ns: s.idle_spin_ns,
                    idle_block_ns: s.idle_block_ns,
                    thread_cpu_ns: s.thread_cpu_ns,
                    work_loops: s.work_loops,
                    session_volume_high_water: s.session_volume_high_water,
                    idle_loops: s.idle_loops,
                    cos_queue_lease_acquire_v8_calls: s.cos_queue_lease_acquire_v8_calls,
                    cos_queue_lease_acquire_v8_granted_bytes: s
                        .cos_queue_lease_acquire_v8_granted_bytes,
                    // #1782 Step-1: wheel catch-up + per-cause v8
                    // under-grant attribution.
                    cos_wheel_ticks_advanced_total: s.cos_wheel_ticks_advanced_total,
                    cos_wheel_ticks_advanced_max: s.cos_wheel_ticks_advanced_max,
                    cos_queue_lease_undergrant_seqlock_give_up: s
                        .cos_queue_lease_undergrant
                        .seqlock_give_up,
                    cos_queue_lease_undergrant_cap_zero: s.cos_queue_lease_undergrant.cap_zero,
                    cos_queue_lease_undergrant_epoch_rotated: s
                        .cos_queue_lease_undergrant
                        .epoch_rotated,
                    cos_queue_lease_undergrant_share_exhausted: s
                        .cos_queue_lease_undergrant
                        .share_exhausted,
                    cos_queue_lease_undergrant_class_cap: s.cos_queue_lease_undergrant.class_cap,
                    cos_queue_lease_undergrant_outstanding_cap: s
                        .cos_queue_lease_undergrant
                        .outstanding_cap,
                    session_table_entries: s.session_table_entries,
                    max_sessions: s.max_sessions,
                    session_gc_scanned: s.session_gc_scanned,
                    session_gc_dropped_gone: s.session_gc_dropped_gone,
                    session_gc_dropped_stale: s.session_gc_dropped_stale,
                    session_gc_re_bucketed: s.session_gc_re_bucketed,
                    session_gc_held_standby: s.session_gc_held_standby,
                    session_gc_reaped_stale_synced: s.session_gc_reaped_stale_synced,
                    session_gc_healed_on_promote: s.session_gc_healed_on_promote,
                    session_gc_aged_owner_rg_zero_active_node: s
                        .session_gc_aged_owner_rg_zero_active_node,
                    session_gc_kept_alive_by_companion: s.session_gc_kept_alive_by_companion,
                    session_gc_expired: s.session_gc_expired,
                    nat_reverse_key_collisions: s.nat_reverse_key_collisions,
                    nat_reverse_key_collisions_distinct_src: s
                        .nat_reverse_key_collisions_distinct_src,
                    // #4800: per-worker transit new-flow installs.
                    new_flow_installs: s.new_flow_installs,
                    // #18714: per-phase worker poll-tick timing diagnostics.
                    tick_pre_poll_ns: s.tick_pre_poll_ns,
                    tick_poll_ns: s.tick_poll_ns,
                    tick_post_poll_ns: s.tick_post_poll_ns,
                    tick_pre_poll_max_ns: s.tick_pre_poll_max_ns,
                    tick_poll_max_ns: s.tick_poll_max_ns,
                    tick_post_poll_max_ns: s.tick_post_poll_max_ns,
                    tick_slow_1ms_total: s.tick_slow_1ms_total,
                    session_create_drops: s.session_create_drops,
                    pptp_unassociated_packets: s.pptp_unassociated_packets,
                    pptp_expired_idle: s.pptp_expired_idle,
                    pptp_handle_collisions: s.pptp_handle_collisions,
                    pptp_allocator_collisions: s.pptp_allocator_collisions,
                    // #7919
                    session_lookup_miss_no_handle: s.session_lookup_miss_no_handle,
                    session_lookup_miss_stale_handle: s.session_lookup_miss_stale_handle,
                    session_lookup_miss_key_mismatch: s.session_lookup_miss_key_mismatch,
                    session_install_admission_refused: s.session_install_admission_refused,
                    session_install_partial: s.session_install_partial,
                    dead,
                    panic_message,
                    thread_cpu_ns_60s: w.thread_cpu_ns,
                    wall_ns_60s: w.wall_ns,
                    active_ns_60s: w.active_ns,
                    window_ns: w.window_ns,
                    // #1635 cold-path histogram fields: SPARSE
                    // active-slot-only encoding (Vec::is_empty omits an
                    // empty worker's fields, preserving wire-compat with
                    // pre-#1635 Go readers per feedback_wire_protocol_both_sides).
                    // Stamp v3 when there is data OR when the slot map
                    // overflowed (Copilot code-r2: an overflow with no
                    // samples yet must still route the Go collector to
                    // the v3 emitter so the overflow gauge is visible —
                    // version 0 would route to the legacy v1 path and
                    // hide it).
                    cold_path_layout_version: if has_data || slot_map.overflow_active {
                        crate::afxdp::cold_path_hist::COLD_PATH_LAYOUT_VERSION
                    } else {
                        0
                    },
                    cold_path_active_slot_ids: active_slot_ids,
                    cold_path_active_zone_from: active_zone_from,
                    cold_path_active_zone_to: active_zone_to,
                    cold_path_active_samples: active_samples,
                    cold_path_active_sum_ns: active_sum_ns,
                    cold_path_active_buckets: active_buckets,
                    cold_path_active_builder_collision: active_builder_collision,
                    cold_path_overflow_active: slot_map.overflow_active,
                    // Scalars: u64_is_zero in serde skips them on
                    // the wire when 0; safe to write the raw value
                    // (clock_source.as_str() returns "" for Unset
                    // which String::is_empty skip will also omit).
                    cold_path_sample_phase: cold.sample_phase,
                    cold_path_wrapper_underflow_count: cold.wrapper_underflow_count,
                    cold_path_ns_per_tsc_q32: cold.ns_per_tsc_q32,
                    cold_path_wrapper_ns_baseline: cold.wrapper_ns_baseline,
                    cold_path_clock_source: cold.clock_source.as_str().to_string(),
                    cold_path_snapshot_failed: cold_snapshot_failed,
                }
            })
            .collect()
    }

    pub fn identity_count(&self) -> usize {
        self.workers.identities.len()
    }

    pub fn live_count(&self) -> usize {
        self.workers.live.len()
    }

    pub fn planned_counts(&self) -> (usize, usize) {
        (
            self.workers.last_planned_workers(),
            self.workers.last_planned_bindings(),
        )
    }

    /// #6244: render the typed reconcile stage to its legacy operator string
    /// for the `debug_reconcile_stage` wire field. This (and
    /// `ReconcileError`'s `Display`) are the ONLY places the string is
    /// produced; the strings are preserved byte-for-byte.
    pub fn reconcile_debug(&self) -> (u64, String) {
        (self.reconcile_calls, self.last_reconcile_stage.to_string())
    }
}

/// #1830 (g): write the per-(ifindex, queue) flow-cache active-flow sums
/// onto the aggregated queue status rows. A queue with no flow-cache
/// rows keeps the serde default 0 (idle / not flow-classified), so
/// older consumers and idle queues are indistinguishable from the
/// pre-#1830 wire — the field is purely additive.
fn overlay_cos_flow_fair_flow_counts(
    statuses: &mut [crate::protocol::CoSInterfaceStatus],
    flow_counts: &BTreeMap<(i32, u8), u64>,
) {
    for iface in statuses {
        for queue in &mut iface.queues {
            if let Some(count) = flow_counts.get(&(iface.ifindex, queue.queue_id)) {
                queue.flow_fair_flows_active = *count;
            }
        }
    }
}

fn overlay_shared_cos_queue_lease_statuses(
    statuses: &mut [crate::protocol::CoSInterfaceStatus],
    queue_leases: &BTreeMap<(i32, u8), Arc<SharedCoSQueueLease>>,
) {
    for iface in statuses {
        for queue in &mut iface.queues {
            let Some(lease) = queue_leases.get(&(iface.ifindex, queue.queue_id)) else {
                continue;
            };
            // #1863 Step-0: per-worker claim-flow counters for every v8
            // lease — BEFORE the equal-flow gate below (these are not
            // equal-flow state; they attribute the honored-realization
            // gap per docs/pr/1863-realization-gap/plan.md §5).
            if let Some((requested, granted)) = lease.v8_worker_claim_flow() {
                queue.lease_v8_worker_requested_bytes = requested;
                queue.lease_v8_worker_granted_bytes = granted;
            }
            if !lease.v8_equal_flow_active() {
                continue;
            }
            queue.equal_flow_enforcement = true;
            queue.equal_flow_enforced = lease.v8_equal_flow_enforced();
            queue.equal_flow_target_per_flow_bps = lease.v8_equal_flow_target_per_flow_bps();
            queue.equal_flow_max_worker_cap_bytes = lease.v8_equal_flow_worker_cap();
            queue.equal_flow_cap_hit_events = lease.v8_equal_flow_cap_hit_events();
            queue.equal_flow_suppressed_grant_bytes = lease.v8_equal_flow_suppressed_grant_bytes();
            queue.equal_flow_stale_or_tag_mismatch_events =
                lease.v8_equal_flow_stale_or_tag_mismatch_events();
            queue.equal_flow_fail_open_reason =
                lease.v8_equal_flow_fail_open_reason_label().to_string();
            // #1746: surface which target policy the lease enforces.
            queue.equal_flow_target_policy = lease.v8_equal_flow_target_policy_label().to_string();
        }
    }
}

#[cfg(test)]
#[path = "status_tests.rs"]
mod tests;

// #6961: the WorkerRuntimeStatus mapping hop — arg-swap binding plus the
// add-a-field ratchet. Its own file because it drives a live Coordinator.
#[cfg(test)]
#[path = "status_mapping_6961_tests.rs"]
mod status_mapping_6961_tests;
