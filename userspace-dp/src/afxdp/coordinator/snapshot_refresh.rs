//! #1890: runtime-snapshot refresh, split out of `coordinator/mod.rs`
//! (pure code motion). Owns the armed/disarmed snapshot-apply legs
//! (`refresh_runtime_snapshot{,_disarmed,_inner}`) — preflight policy
//! validation, manager-neighbor key rotation, the #1873 tunnel-remap
//! purge, the forwarding-state swap, the CoS owner/lease-map + fabric
//! publish (#5166: BEFORE the `ha.runtime` worker-visible store, so a
//! live worker never sees new queue config without its CoS owners), the
//! WG/GRE aux-thread reconcile or disarmed stop (after the forwarding
//! store), and the neighbor-warm pass — plus `refresh_fabric_links`
//! (the SyncFabricState path). The shared purge/log free helpers it
//! calls (`tunnel_remap_purge_ids`, `log_wg_endpoint_set_transition`)
//! stay in mod.rs: `reconcile/snapshot.rs` and tests outside this
//! module reference them at coordinator scope.
//!
//! # Publish ordering — the `RuntimeView` store is the single worker-visible gate
//! The `RuntimeView` is stored LAST so it acts as the one release-store that
//! publishes everything committed before it.
//!
//! - **validation ↔ forwarding (#6291 / #6592) — no longer an ordering
//!   problem.** The two used to be independent `ArcSwap`s, and coherence
//!   depended on the coordinator storing them in one order and every worker
//!   loading them in the opposite one. That can only ever exclude ONE of the
//!   two torn orientations: #6291 excluded `(old validation, new forwarding)`
//!   and left the mirror `(new validation, old forwarding)` reachable, which
//!   is not drop-only — once the new generation reaches `userspace_ctrl`
//!   (the coordinator itself after the view store since #18560, or Go from the
//!   reply) the shim stamps NEW, and a worker holding the old forwarding classifies
//!   those packets `Valid` and forwards them under the STALE tables. #6592
//!   publishes both halves in ONE `Arc` (`types/runtime_view.rs`), so a worker
//!   observes whichever view was published as a unit and BOTH orientations are
//!   structurally impossible. Every publish site goes through the single choke
//!   point `Coordinator::publish_runtime_view` (or
//!   `republish_runtime_validation` for a validation-only change), which builds
//!   the view from `self.validation` at the store. That choke point is enforced
//!   by TYPES: `RuntimeViewChannel` / `RuntimeViewReader` hide the `ArcSwap`, so
//!   `publish` is the only mutation and consumers cannot obtain a writer, and
//!   `RuntimeView` has private fields and no `Clone`, so a loaded view can be
//!   neither mutated nor copied-and-tweaked.
//! - **CoS maps ↔ forwarding (#5166) — still an ordering pair.** The CoS
//!   owner/live/lease/backlog/vtime maps + `ha.fabrics` are stored BEFORE the
//!   `RuntimeView`; the worker reads the view FIRST, then the CoS maps.
//!   Observing a new view implies observing the matching CoS maps. Do NOT move
//!   these stores after the view store, and do NOT move the worker's view load
//!   after its CoS loads.
//!
//! Holding an OLD view remains possible and is SAFE — new-stamped packets
//! mismatch the old validation and DROP, the intended fail-closed behaviour.
//! #6592 closes INCOHERENT pairs, not stale coherent ones; nothing forces a
//! refresh.
//!
//! Both invariants are RED-on-revert guarded. The #6592 pairing: producer side
//! by the `#[cfg(test)] runtime_view_at_publish` seam captured immediately
//! above the view store (`coordinator/tests.rs`), consumer side by
//! `snapshot_refresh_runtime_view_pair_is_atomic_6592`
//! (`worker/loop_body/mod.rs`), which drives the worker refresh with a
//! coordinator publish injected between the two halves and asserts the
//! observed pair is coherent — splitting the refresh back into two loads goes
//! RED in EITHER order. The #5166 ordering: by
//! `refresh_runtime_snapshot_publishes_cos_owner_map_before_forwarding`.
//!
//! Coverage is uneven across the publications riding this gate: only the CoS
//! owner map (#5166) has an individual ordering assertion. The other
//! pre-view publications — CoS owner-live, root leases, exact backlogs, queue
//! leases, vtime floors, and `ha.fabrics` — are held in place by comment alone,
//! and the #5166 seam captures only the owner map so it does not prove its own
//! placement the way the #6592 seam does. Tracked as #6593.
//!
//! The rule is site-wide, not refresh-local: the worker's STARTUP SEED
//! (`worker/loop_body/setup.rs`) takes its pair from ONE view load, and
//! `Coordinator::stop_inner`'s teardown publishes the default pair through the
//! same choke point. Teardown runs after every worker thread has been joined,
//! so it has no live readers — it uses the choke point for uniformity, so that
//! no site in the tree contradicts this section.
use super::*;
use crate::afxdp::forwarding_build::build_forwarding_state_with_preparsed_policy_previous_and_dynamic;

impl super::Coordinator {
    /// Refresh fabric link info from updated snapshots. Called when the
    /// Go daemon's refreshFabricFwd resolves a peer MAC that wasn't
    /// available at initial snapshot build time.
    ///
    /// This updates both the coordinator's local forwarding state and the
    /// shared Arc-backed state used by workers, so refreshed fabric links
    /// become visible to workers as soon as the new values are published.
    pub fn refresh_fabric_links(&mut self, snapshots: &[crate::FabricSnapshot]) {
        // #19034: judged against the final set below (see
        // `fabric_changed_neighbor_keys`).
        let old_fabrics = self.forwarding.fabrics.clone();
        let (new_fabrics, new_skips) = resolve_fabric_links_from_snapshots(
            snapshots,
            &self.forwarding.egress,
            &self.neighbors.dynamic,
        );
        // Mirror the pre-#3773 gate: only REPLACE the fabric set when at least
        // one link resolved this pass, so an all-unresolved refresh keeps the
        // working set (from a prior SyncFabricState) instead of wiping it.
        let replace = !new_fabrics.is_empty();
        // #5686: when this pass resolves nothing (replace=false) we PRESERVE the
        // working fabric set — but first drop any preserved link SUPERSEDED by a
        // same-parent peer REPLACEMENT in the incoming snapshots. Otherwise the
        // stale old peer stays a valid `resolve_fabric_redirect` target while the
        // replacement peer is still unresolved (M01), and fabric-forwarded
        // traffic is sent to a peer that is no longer current. Once the stale
        // link is dropped, redirect for that parent yields no target during the
        // resolution window and the packet takes its normal non-fabric
        // disposition (safe). When replace=true the freshly-resolved
        // `new_fabrics` is built entirely from the current snapshots, so no
        // stale peer can survive there — the prune is only needed on the
        // preserve path.
        // #16023: re-stamp attestation from the INCOMING snapshots on the
        // preserve path (keyed by parent_ifindex; absent = revoked = false),
        // so a delete of `fabric-interface-authenticated` forces false on a
        // surviving link even while its peer is unresolved. The replace path
        // builds fresh links from these same snapshots, so it already
        // carries the current flag. When NO snapshot names the parent at
        // all (fabric removed, not revoked) retain the working set but with
        // attestation cleared: a removed fabric cannot keep approving.
                let attestation_changed = if replace {
            false
        } else {
            restamp_fabric_link_authentication(&mut self.forwarding.fabrics, snapshots)
        };
        let superseded_removed = if replace {
            false
        } else {
            let before = self.forwarding.fabrics.len();
            self.forwarding
                .fabrics
                .retain(|link| !fabric_link_superseded_by_snapshots(link, snapshots));
            before != self.forwarding.fabrics.len()
        };
        // #3773 (M13): the skip list is pruned against whichever fabric set is
        // FINAL — a link kept from the prior resolved set is not reported as
        // "skipped" for the operator even if THIS pass could not re-resolve it
        // (its counter already bumped inside the resolver; the pruning only
        // governs the named status/log surface, not the cumulative atomics).
        let final_parents: Vec<i32> = if replace {
            new_fabrics.iter().map(|f| f.parent_ifindex).collect()
        } else {
            self.forwarding
                .fabrics
                .iter()
                .map(|f| f.parent_ifindex)
                .collect()
        };
        let pruned: Vec<FabricLinkSkip> = new_skips
            .into_iter()
            .filter(|s| !final_parents.contains(&s.parent_ifindex))
            .collect();
        log_fabric_skip_transition("fabric-refresh", &self.forwarding.fabric_skips, &pruned);
        let skips_changed = self.forwarding.fabric_skips != pruned;
        if replace {
            self.forwarding.fabrics = new_fabrics.clone();
            self.forwarding.fabric_skips = pruned;
            self.ha.fabrics.store(Arc::new(new_fabrics));
            // Also update the worker-visible view so workers see the new
            // fabric links for fabric redirect resolution. Without this,
            // workers use the snapshot's forwarding state which may have empty
            // fabrics if the peer MAC wasn't resolved at snapshot time.
            // #6592: through the choke point, so this fabric-only publish
            // carries the current validation.
            self.publish_runtime_view();
        } else if skips_changed || superseded_removed || attestation_changed {
            // Nothing resolved this pass. Publish either because the skip
            // diagnostics changed or because #5686 pruned a stale (superseded)
            // link out of the preserved working set.
            self.forwarding.fabric_skips = pruned;
            if superseded_removed || attestation_changed {
                // #5686: the pruned fabric set must also reach the worker
                // fast-path Arc (`shared_fabrics` / `self.ha.fabrics`). The
                // worker overwrites its forwarding.fabrics from that Arc ONLY
                // when it is non-empty, so a stale non-empty `ha.fabrics` would
                // re-add the superseded link the `RuntimeView` store just
                // removed. Store both so the stale peer is gone from every
                // reader.
                self.ha
                    .fabrics
                    .store(Arc::new(self.forwarding.fabrics.clone()));
            }
            self.publish_runtime_view();
        }
        // #19034: a replaced or pruned link invalidates the FabricRedirect
        // flows cached from it (a no-op when neither branch above changed the
        // set). This path moves no part of the flow-cache generation pair, so
        // it relies on the publish-then-bump order plus the worker's
        // pre-view-load tick snapshot (`BindingWorker::tick_neighbor_epochs`).
        self.neighbors
            .dynamic
            .bump_resolution_changed(&fabric_changed_neighbor_keys(
                &old_fabrics,
                &self.forwarding.fabrics,
            ));
    }

    pub fn refresh_runtime_snapshot(
        &mut self,
        snapshot: &crate::ConfigSnapshot,
    ) -> Result<(), crate::policy::SnapshotIntegrityError> {
        let policy_state = self.prepare_snapshot_policy_state(snapshot)?;
        self.refresh_runtime_snapshot_with_policy_state(snapshot, policy_state)
    }

    pub(crate) fn refresh_runtime_snapshot_with_policy_state(
        &mut self,
        snapshot: &crate::ConfigSnapshot,
        policy_state: crate::policy::PreparedPolicyState,
    ) -> Result<(), crate::policy::SnapshotIntegrityError> {
        self.refresh_runtime_snapshot_inner(snapshot, true, policy_state)
    }

    /// #1866 (PR-review Codex r2): runtime-snapshot refresh for a
    /// DISARMED helper (`should_run_afxdp` false). Identical to
    /// `refresh_runtime_snapshot` EXCEPT it never spawns WG control
    /// threads — a disarmed helper must not transiently bind WG listen
    /// ports or emit handshake initiations; instead any existing
    /// entries are stopped (mirrors `reconcile_status_bindings →
    /// stop()`). Forwarding/validation state still refreshes so a
    /// later arming starts from current state.
    pub fn refresh_runtime_snapshot_disarmed(
        &mut self,
        snapshot: &crate::ConfigSnapshot,
    ) -> Result<(), crate::policy::SnapshotIntegrityError> {
        let policy_state = self.prepare_snapshot_policy_state(snapshot)?;
        self.refresh_runtime_snapshot_disarmed_with_policy_state(snapshot, policy_state)
    }

    pub(crate) fn refresh_runtime_snapshot_disarmed_with_policy_state(
        &mut self,
        snapshot: &crate::ConfigSnapshot,
        policy_state: crate::policy::PreparedPolicyState,
    ) -> Result<(), crate::policy::SnapshotIntegrityError> {
        self.refresh_runtime_snapshot_inner(snapshot, false, policy_state)
    }

    pub(crate) fn prepare_snapshot_policy_state(
        &self,
        snapshot: &crate::ConfigSnapshot,
    ) -> Result<crate::policy::PreparedPolicyState, crate::policy::SnapshotIntegrityError> {
        let mut prepared = crate::policy::PreparedPolicyState::parse_snapshot(
            snapshot,
            &self.policy_counters,
            Arc::clone(&self.scheduler_lease),
        )?;
        prepared.set_geo_table(self.geo_table.clone());
        Ok(prepared)
    }

    /// #19584: atomically publish a precompiled immutable `GeoTable` to every
    /// worker via `ArcSwap` and advance `geoip_epoch` so workers invalidate
    /// cached stateless filter decisions without resetting sessions.
    pub(crate) fn swap_geoip_table(&mut self, table: std::sync::Arc<crate::geoip::GeoTable>) {
        self.geo_table.swap(table);
        self.geoip_epoch_counter = self.geoip_epoch_counter.saturating_add(1);
        self.publish_runtime_view();
    }

    /// #15093: drive the scheduler-lease era marker at a publish commit
    /// point. Must run AFTER the worker-visible `RuntimeView` store (or, on
    /// the disarmed path, after the forwarding swap that a later arming
    /// seeds from), so a rejected or not-yet-visible snapshot never rebases
    /// the lease a live reader is using. Reads the just-published state's
    /// scheduled-rule presence through the forwarding table the caller
    /// installed.
    pub(crate) fn publish_snapshot_policy(&self) {
        self.scheduler_lease
            .note_snapshot_published(self.forwarding.policy.has_scheduled_rules());
    }
    #[cfg(test)]
    pub(crate) fn policy_parse_calls_for_test(&self) -> usize {
        self.policy_counters.parse_calls_for_test()
    }

    #[cfg(test)]
    pub(crate) fn reset_policy_parse_calls_for_test(&self) {
        self.policy_counters.reset_parse_calls_for_test();
    }


    /// #3766: same-plan runtime-snapshot refresh, now a FALLIBLE ATOMIC
    /// SWAP. The previous implementation mutated `self.validation` (H2)
    /// and rotated/deleted the dynamic neighbor-manager keys (H3) BEFORE
    /// the fallible `build_forwarding_state`, then swallowed a build
    /// error with a bare `return` — so an invalid same-plan snapshot
    /// that passed the POLICY preflight but failed a non-policy
    /// integrity check (invalid interface address, CoS queue, NAT64 /
    /// NPTv6 rule, ...) left the live table SPLIT-BRAIN (validation at
    /// the new generation, forwarding + old neighbor keys deleted)
    /// while the handler still reported `ok=true` (M1) and persisted
    /// the rejected snapshot as the boot baseline.
    ///
    /// The fix mirrors the full-reconcile invariant (#2484
    /// `build_reconcile_forwarding`): build the new forwarding state
    /// FIRST; only AFTER the build succeeds do we bump `self.validation`,
    /// rotate the neighbor-manager keys, swap the forwarding table, and
    /// publish to the worker-visible Arcs. On ANY integrity error no
    /// forwarding / validation / worker-visible state is mutated (a LATE
    /// build failure — NAT64/NPTv6/filter — may leave orphaned NAT-counter
    /// registrations; the prepared-policy guard rolls back candidate-only
    /// rule IDs, while the live policy continues to reference its old counters.
    /// NAT residue is benign and self-heals on the next successful apply) and
    /// the error is
    /// returned to the control-plane handler, which reports `ok=false` and
    /// does NOT persist the snapshot — the prior good state stays live and
    /// consistent (no split-brain, no neighbor blackhole).
    fn refresh_runtime_snapshot_inner(
        &mut self,
        snapshot: &crate::ConfigSnapshot,
        spawn_wg: bool,
        mut policy_state: crate::policy::PreparedPolicyState,
    ) -> Result<(), crate::policy::SnapshotIntegrityError> {

        // Preserve existing fabric links — they are resolved separately
        // via refresh_fabric_links (SyncFabricState) and the snapshot
        // may not include them if the peer MAC wasn't resolved at
        // snapshot build time. Always keep the better-resolved set.
        //
        // #5686: but DROP any preserved link SUPERSEDED by a same-parent peer
        // REPLACEMENT in this snapshot. If the snapshot names a new peer for a
        // parent whose old peer is still resolved, keeping the old link would
        // leave the STALE peer a valid `resolve_fabric_redirect` target while
        // the replacement peer is still unresolved (its neighbor MAC not yet
        // learned, so `populate_fabrics` skipped it and it is absent from the
        // new build). Once dropped, redirect for that parent yields no target
        // during the resolution window and the packet takes its normal
        // non-fabric disposition (safe). A snapshot that still names the SAME
        // peer (steady state) or omits the parent (fabric removed) does not
        // supersede, so the working link survives as before.
        // #16023: a preserved link may keep ONLY its resolved transport
        // identity (peer/local MACs, carrier) across a build whose fabric
        // could not re-resolve. `link_authenticated` is CONFIG authority,
        // not resolution state: the incoming snapshot's row for the same
        // parent is authoritative (absent row = revoked = false), so a
        // commit that deletes `fabric-interface-authenticated` forces
        // false here even while the working link survives unresolved.
        // Keyed by parent_ifindex, the identity both the snapshot build
        // and the runtime refresh key on.
        let mut preserved_fabrics: Vec<FabricLink> = self
            .forwarding
            .fabrics
            .iter()
            .copied()
            .filter(|link| !fabric_link_superseded_by_snapshots(link, &snapshot.fabrics))
            .collect();
        restamp_fabric_link_authentication(&mut preserved_fabrics, &snapshot.fabrics);
        // #3773 (M13): capture the prior fabric-skip set so the post-merge
        // transition log fires only when the named skip set actually changes.
        let old_fabric_skips = self.forwarding.fabric_skips.clone();
        // The prepared policy state came through the failure-atomic policy
        // preflight above. Passing it into the full forwarding build reuses
        // that parse while keeping all other build checks in their original
        // order.
        let mut new_forwarding = match build_forwarding_state_with_preparsed_policy_previous_and_dynamic(
            snapshot,
            &self.policy_counters,
            &self.nat_counters,
            Some(&self.forwarding),
            policy_state.take_state(),
            Some(&self.neighbors.dynamic),
        ) {
            Ok(fwd) => fwd,
            Err(err) => {
                eprintln!(
                    "xpf-userspace-dp: snapshot integrity error during runtime-snapshot refresh: {} — keeping previous forwarding state",
                    err
                );
                return Err(err);
            }
        };
        // #18603 (Seat 2 B1): on an armed same-plan refresh, open & shape-verify
        // `map_pins.ctrl_gen` before committing `policy_state`/`forwarding`/
        // `validation` whenever no fd is cached yet or the pin path changed.
        // Steady-state refreshes with an unchanged pin pay zero extra syscalls;
        // a bad or wrong-shape pin fails closed atomically with prior live state
        // untouched.
        let refreshed_ctrl_gen_fd = if spawn_wg && !snapshot.map_pins.ctrl_gen.is_empty() {
            let pin = snapshot.map_pins.ctrl_gen.as_str();
            if !self.ctrl_stamp.has_fd() || self.ctrl_stamp.pin_path() != Some(pin) {
                match crate::afxdp::bpf_map::open_ctrl_gen_row(pin) {
                    Ok(fd) => Some((fd, pin)),
                    Err(err) => {
                        eprintln!(
                            "xpf-userspace-dp: userspace_ctrl_gen open failed during runtime-snapshot refresh ({pin}): {err} — keeping previous forwarding state (#18603)"
                        );
                        return Err(
                            crate::policy::SnapshotIntegrityError::CtrlGenMapPinOpenFailed {
                                pin: pin.to_string(),
                                detail: err.to_string(),
                            },
                        );
                    }
                }
            } else {
                None
            }
        } else {
            None
        };
        policy_state.commit();

        // #3766: the build succeeded. From here on every step is
        // infallible; this is the atomic commit to the new generation.
        // The neighbor-manager key rotation + stale-entry removal (H3)
        // and the validation bump (H2) run ONLY now, so a rejected
        // snapshot can never have deleted a live neighbor key or
        // published a newer config generation against the old table.
        // #19231: derive `next_manager_keys` directly from `new_forwarding.neighbors`
        // (built by `populate_neighbors`, which already validated ifindex, usable
        // state, MAC, and non-broadcast AND retained kernel-diverged held rows).
        // Building from raw `snapshot.neighbors` missed retained diverged rows
        // and caused `bulk_remove_manager_keys` below to delete them from
        // `dynamic_neighbors`.
        let next_manager_keys = new_forwarding
            .neighbors
            .keys()
            .copied()
            .collect::<FastSet<_>>();
        let (old_manager_keys, still_manager_keys) = {
            let mut manager_keys = crate::sync_util::lock_tolerant(&self.neighbors.manager_keys);
            let old = manager_keys.iter().copied().collect::<Vec<_>>();
            let still = old
                .iter()
                .copied()
                .filter(|key| next_manager_keys.contains(key))
                .collect::<FastSet<_>>();
            *manager_keys = next_manager_keys;
            (old, still)
        };
        self.neighbors.set_monitored_ifindexes(
            &snapshot.interfaces,
            new_forwarding.neighbors.keys().map(|(ifindex, _)| *ifindex),
        );
        // #949: bulk-remove previous-snapshot manager rows atomically vs
        // readers. #11375/#19034: advance the shard of exactly the keys whose
        // resolution this refresh changes, and remove only the rows of those
        // keys and of keys that are no longer manager keys. A manager key the
        // new snapshot resolves the same way (the steady state of every
        // routes-only republish) keeps its row and its cached flows. Bumping
        // it dropped every packet a #18560 held pass had queued for those
        // flows, and removing its row without a bump would break the
        // first-insert and DELNEIGH rules a later learn relies on
        // (`ShardedNeighborMap::bulk_remove_manager_keys`).
        // #19232: exclude temporarily GC-eviction-protected rows on up
        // interfaces when the new snapshot omits them, BEFORE computing
        // `changed`, so `refresh_changed_neighbor_keys` sees the preserved
        // `dynamic` row (matching `apply_manager_neighbors_with_permanent`) and
        // neither removes it nor spuriously bumps its shard epoch.
        let now_ns = crate::afxdp::neighbor::monotonic_nanos();
        let removable_old_manager_keys: Vec<(i32, IpAddr)> = old_manager_keys
            .iter()
            .copied()
            .filter(|key| {
                if still_manager_keys.contains(key)
                    || new_forwarding.egress_link_down.contains(&key.0)
                {
                    return true;
                }
                !self.neighbors.dynamic.get(key).is_some_and(|held| {
                    self.neighbors
                        .dynamic
                        .is_gc_eviction_protected_for_held(key, held.mac, now_ns)
                })
            })
            .collect();
        let changed = refresh_changed_neighbor_keys(
            &self.forwarding,
            &new_forwarding,
            &self.neighbors.dynamic,
            &removable_old_manager_keys,
        );
        let remove_keys = removable_old_manager_keys
            .iter()
            .copied()
            .filter(|key| changed.contains(key) || !still_manager_keys.contains(key))
            .collect::<Vec<_>>();
        self.neighbors
            .dynamic
            .bulk_remove_manager_keys(&remove_keys, &changed);
        // #19587: synchronize permanent static ARP/ND entries into the sharded
        // dynamic map so dynamic ARP/NDP/RX learns and kernel syncs cannot
        // overwrite, downgrade, or evict them.
        if !new_forwarding.parity.permanent_neighbors.is_empty()
            || !self.forwarding.parity.permanent_neighbors.is_empty()
        {
            let permanent_entries: Vec<(i32, IpAddr, NeighborEntry)> = new_forwarding
                .parity
                .permanent_neighbors
                .iter()
                .filter_map(|key| {
                    new_forwarding
                        .neighbors
                        .get(key)
                        .map(|entry| (key.0, key.1, *entry))
                })
                .collect();
            self.neighbors
                .dynamic
                .sync_permanent_neighbors(&permanent_entries);
        }
        #[cfg(test)]
        if let Some(hook) = self.after_neighbor_rotation_19034.as_mut() {
            hook(&self.neighbors.dynamic);
        }
        // #1873 R-D (Codex code r3): captured BEFORE the overwrite —
        // gates the new-appearance purge arm below. False only when no
        // coordinator apply has ever installed a snapshot (disarmed
        // helper pre-first-arm), where boot-time synced sessions must
        // not be purged as "new appearances" against a default state.
        let prior_snapshot_installed = self.validation.snapshot_installed;
        // #16109: if THIS apply changes the effective neighbor set,
        // the helper-LOCAL neighbor generation must move even when
        // the snapshot's own fib_generation does not: at RG activation
        // the Go route-overlay snapshot re-samples kernel neighbors
        // while NUD entries are in flux, the helper's neighbor table
        // collapses (e.g. 33 -> 1), and sessions re-resolve to
        // MissingNeighbor. When the neighbor set later returns (again
        // via apply_snapshot, fib_generation unchanged), nothing
        // invalidates the latched resolutions and the flows blackhole
        // permanently. Advancing the neighbor component makes stamped
        // resolutions stale so hits re-resolve against the neighbor
        // set in force. The FIB generation itself is Go-owned
        // (absolute, rollback-fenced, mirrored into the shim stamp):
        // it is carried verbatim, never locally advanced.
        let neighbor_advanced = {
            // Effective neighbor set = static table UNION the manager
            // keys in the dynamic map. The refresh path rebuilds the
            // static table from the snapshot alone (manager rows
            // rotate into the dynamic map above), so comparing
            // static-vs-static reads empty->set on EVERY apply.
            // Diff the unions: identical re-applies must not move.
            let effective = |forwarding: &ForwardingState,
                             dynamic: &crate::afxdp::ShardedNeighborMap|
             -> Vec<(i32, IpAddr, [u8; 6])> {
                let mut set: Vec<(i32, IpAddr, [u8; 6])> = forwarding
                    .neighbors
                    .iter()
                    .map(|((ifindex, ip), entry)| (*ifindex, *ip, entry.mac))
                    .collect();
                {
                    let keys = crate::sync_util::lock_tolerant(&self.neighbors.manager_keys);
                    for key in keys.iter() {
                        if let Some(entry) = dynamic.get(key) {
                            set.push((key.0, key.1, entry.mac));
                        }
                    }
                }
                set.sort_unstable();
                set.dedup();
                set
            };
            effective(&self.forwarding, &self.neighbors.dynamic)
                != effective(&new_forwarding, &self.neighbors.dynamic)
        };
        self.validation = ValidationState {
            snapshot_installed: true,
            config_generation: snapshot.generation,
            fib_generation: snapshot.fib_generation,
            neighbor_generation: if neighbor_advanced {
                self.validation.neighbor_generation.saturating_add(1)
            } else {
                self.validation.neighbor_generation
            },
        };
        // #1866 D3: WG endpoint-set transition log at the Rust apply
        // boundary. Rare (only when the set actually changes); pairs
        // with the Go publish-boundary log to pin which layer dropped
        // or retained an endpoint in one journal capture.
        log_wg_endpoint_set_transition("snapshot-refresh", &self.forwarding, &new_forwarding);
        log_ambiguous_fabric_zone_transition("snapshot-refresh", &self.forwarding, &new_forwarding);
        // #1873 R-D: compute the remap purge set BEFORE the swap, and
        // PURGE before any store (Codex code-review r1). The worker
        // loop reads the forwarding Arc, drains commands, THEN runs the
        // RX sweep — so a worker that observes the new state in
        // iteration N drains these DeleteSynced commands in the same
        // iteration before processing a single packet with it. The
        // purge is CLEANUP (shared maps, worker tables, HA delete
        // propagation), not the correctness boundary: a stale session
        // that escapes any purge window can never mis-encapsulate,
        // because re-resolution and the encap builders refuse an id
        // whose owning netdev ifindex differs from the one stored in
        // the session's resolution (Codex code-review r2 — the r1
        // rotation-barrier approach was unsound: workers can hold
        // private fabric-overlay Arc clones, and a barrier timeout was
        // fail-open).
        // New-appearance purging is gated on a previously-installed
        // snapshot (Codex code r3): a DISARMED helper stores synced
        // sessions before its first coordinator apply (reconcile never
        // ran — `self.forwarding` is still default), so a same-plan
        // disarmed refresh would otherwise see every configured id as
        // "new" and wipe those boot-time entries.
        let tunnel_purge_ids =
            tunnel_remap_purge_ids(&self.forwarding, &new_forwarding, prior_snapshot_installed);
        // #8138: `self.forwarding` is still the live PREVIOUS state here (the
        // swap is the next line), so unlike the reconcile caller it is not
        // defaulted. `new_forwarding` is passed anyway, for one reason: the
        // allocators are the SAME objects either way (`Arc::clone` carryover),
        // and taking the argument from the same expression at both call sites
        // removes the chance of one drifting to the state that frees nothing.
        self.purge_remapped_tunnel_sessions(&tunnel_purge_ids, &new_forwarding);
        // #19034: the fabric links a cached FabricRedirect took its MACs
        // from, judged against the final set after the preserved-link merge.
        let old_fabrics = self.forwarding.fabrics.clone();
        self.gre_seq_cache.adopt_forwarding(&mut new_forwarding);
        self.forwarding = new_forwarding;
        self.lease_export_captures.clear();
        self.set_ipsec_tunnel_rows_from_snapshot(snapshot);
        // #6832 fold r5: the refresh's commit point for the #3651 per-zone
        // counters. Unlike the full reconcile there is no worker bring-up after
        // this swap — a same-plan refresh keeps the live workers — so the swap
        // itself IS the commit and the destructive prune is safe here. The
        // additive get-or-create already ran inside the build; see
        // `forwarding_build::commit_zone_counter_prune` for why the two halves
        // are split.
        crate::afxdp::forwarding_build::commit_zone_counter_prune(&self.forwarding);
        // #7010: the policy / NAT hit-counter prune, moved down from above the
        // swap to sit beside the zone one. BEHAVIOUR-NEUTRAL on this path —
        // nothing between the old position and here can return, so the prune
        // already ran only on a committed refresh — but leaving it above the
        // swap left two counter families pruning at two different points in one
        // function, which is the shape that let the reconcile path drift.
        crate::afxdp::forwarding_build::commit_rule_counter_prune(
            &self.policy_counters,
            &self.nat_counters,
            snapshot,
        );
        if self.forwarding.fabrics.is_empty() && !preserved_fabrics.is_empty() {
            self.forwarding.fabrics = preserved_fabrics;
        } else {
            // #16023: the new build's rows already carry the incoming
            // snapshot's attestation (populate_fabrics), but a preserved
            // link merged below — or a new-build row the merge leaves in
            // place — must never outlive a revocation. Re-stamp EVERY
            // surviving entry from the snapshot map (absent = false)
            // before merging preserved links, so revocation forces false
            // on both the freshly-built and the preserved entry for a
            // parent. Without this the gate would approve by overlay
            // (fabric_for_ingress matches parent OR overlay) on the
            // survivor the map never touched.
            restamp_fabric_link_authentication(&mut self.forwarding.fabrics, &snapshot.fabrics);
            // Merge: for each preserved fabric, if the new snapshot
            // doesn't have a matching parent_ifindex, keep the old one.
            // Preserved entries were already re-stamped above.
            for old in &preserved_fabrics {
                if !self
                    .forwarding
                    .fabrics
                    .iter()
                    .any(|f| f.parent_ifindex == old.parent_ifindex)
                {
                    self.forwarding.fabrics.push(*old);
                }
            }
        }
        // #3773 (M13): the new build's `populate_fabrics` recorded its skips in
        // `self.forwarding.fabric_skips`. After the preserved-fabric merge
        // above, prune any skip whose parent is now present in the final
        // fabric set (a link kept from the prior resolved set is not reported
        // as skipped), then log the transition against the prior skip set —
        // once per change, not per route-churn `bump_fib`.
        let final_parents: Vec<i32> = self
            .forwarding
            .fabrics
            .iter()
            .map(|f| f.parent_ifindex)
            .collect();
        self.forwarding
            .fabric_skips
            .retain(|s| !final_parents.contains(&s.parent_ifindex));
        log_fabric_skip_transition(
            "snapshot-refresh",
            &old_fabric_skips,
            &self.forwarding.fabric_skips,
        );
        // #5166: publish the derived CoS owner/live/lease/backlog/vtime
        // maps AND the fabric-link set BEFORE making the new
        // ForwardingState worker-visible. A live worker refreshes its
        // per-tick view in a FIXED order — it loads the `RuntimeView`
        // first, then the CoS map Arcs (worker/loop_body/mod.rs), and
        // rebuilds `cos_fast_interfaces` from whichever CoS maps it holds.
        // With the pre-#5166 order (forwarding published first, CoS maps
        // refreshed after), a worker could observe the new queue config
        // while the CoS owner/lease maps still reflect the OLD generation
        // for a tick: a newly added queue would have NO owner (transient
        // class blackhole), an unchanged queue would meter at the stale
        // rate, and per-worker leases could over-admit across N workers.
        // `refresh_cos_owner_worker_map_from_identities` builds the maps
        // off `self.forwarding` — already the new state since the swap
        // above — so storing them first makes the invariant hold: because
        // the worker loads the view then CoS in the same tick and the
        // coordinator now stores CoS then the view, any worker that
        // observes the new forwarding is guaranteed by ArcSwap acquire/
        // release ordering to also observe the matching CoS maps. The
        // reverse window (new CoS maps visible while a worker still reads
        // the old view) is benign: added queues are not classified
        // to until forwarding rotates, and a removed queue merely loses a
        // dying CoS entry for one tick. Pure reordering of coordinator-side
        // stores — no new hot-path cost, no worker-side lock. The full
        // reconcile path (reconcile/bringup.rs) already refreshes the CoS
        // maps before spawning workers, so this brings the in-place refresh
        // in line with that atomic-publish discipline.
        self.refresh_cos_owner_worker_map_from_identities();
        self.ha
            .fabrics
            .store(Arc::new(self.forwarding.fabrics.clone()));
        // #5166 test seam: capture the CoS owner map at the instant just
        // before the new forwarding becomes worker-visible. With the
        // CoS-before-view order above it already reflects the new
        // generation; reverting the order captures the stale map, so the
        // ordering regression test goes RED. Absent from release builds.
        #[cfg(test)]
        {
            self.cos_owner_at_forwarding_publish =
                Some(self.cos.owner_worker_by_queue.load().as_ref().clone());
        }
        // #6592: ONE worker-visible store carrying BOTH halves. `self.validation`
        // was assigned above (the atomic commit to the new generation) and
        // `self.forwarding` is the new table, so the view this publishes is the
        // new generation's coherent pair. A worker observes that pair as a unit
        // — it cannot hold this refresh's validation with the previous
        // forwarding, nor the reverse. Both torn orientations (#6291 and its
        // mirror #6592) are structurally impossible, so no store/load ordering
        // discipline is needed between these two values any more; the #5166
        // CoS-then-view order above still is, and this store is still the gate
        // it rides.
        //
        // The `#[cfg(test)] runtime_view_at_publish` seam inside
        // `store_runtime_view` records the intended pair + the previous view
        // for the RED-on-revert test.
        if let Some((fd, pin)) = refreshed_ctrl_gen_fd {
            self.ctrl_stamp.install_fd(Some(fd), Some(pin));
        }
        self.publish_runtime_view();
        // #19034 (Codex review of 1f6c9fa7f1): a cached FabricRedirect takes
        // its MACs from the fabric link, not from the neighbor tables, and
        // stamps the `(parent_ifindex, peer_addr)` shard. The neighbor
        // comparison above cannot see a fabric peer MAC change, and before
        // #19034 only the removal of every present manager row covered it,
        // incidentally. Publish first, bump second (Release); the worker
        // stamps from its tick's pre-view-load snapshot
        // (`BindingWorker::tick_neighbor_epochs`), so a stamp that shows this
        // bump implies the new links (R4 review of b5a55949e3).
        //
        // The changed neighbor keys are bumped AGAIN here (Codex review F6-1).
        // Their early bump above, in `bulk_remove_manager_keys`, has to stay:
        // a removed dynamic row must never leave silently. But it lands
        // BEFORE this publish. A worker tick whose snapshot falls between the
        // two loads the old view, seeds the old resolution with the
        // early-bump epoch, and keeps it. An ordinary G+1 pass never hits
        // that G entry, but a #18560 held pass under the retained old view
        // does, for up to MATCHED_VIEW_GRACE_NS. This post-publish bump
        // (Release, like the other publishers) makes that entry stale. Only
        // changed keys are bumped; unchanged manager keys still are not.
        let mut published_changes =
            fabric_changed_neighbor_keys(&old_fabrics, &self.forwarding.fabrics);
        published_changes.extend(changed.iter().copied());
        self.neighbors
            .dynamic
            .bump_resolution_changed(&published_changes);
        // #15188 (C08-02): the publish above shipped this apply's single-use
        // rename metadata on its clone. Strip the retained copies now so a
        // later helper-internal republish (neighbor push, HA fabric refresh)
        // cannot re-ship them to every worker's rotation branch.
        self.clear_single_use_policy_metadata();
        // #15093: after the worker-visible store, record the era so a
        // re-introduced scheduled snapshot does not publish already expired.
        self.publish_snapshot_policy();
        // #9506 S5: rotate reinject authority at the same committed
        // snapshot boundary as the worker-visible runtime view.
        if let Some(slow_path) = self.slow_path.as_ref() {
            let queue_epochs: Vec<(u16, u64)> = snapshot
                .queue_epochs
                .iter()
                .map(|entry| (entry.queue, entry.epoch))
                .collect();
            slow_path.publish_reinject_epochs(snapshot.permit_epoch, &queue_epochs);
        }
        if let Some(slow_path) = self.slow_path.as_ref() {
            // Same-plan refresh preserves the live reinjector. Reconcile its
            // TUN after the new runtime view is published, matching the
            // successful full-apply path.
            super::reconcile::snapshot::reconcile_preserved_slow_path_mtu(
                slow_path,
                snapshot.slow_path_mtu(),
                &mut self.last_slow_path_mtu_reconciled,
                crate::slowpath::set_if_mtu,
            );
            self.last_slow_path_status = slow_path.status();
            self.last_slow_path_delegated_status = slow_path.delegated_status();
            self.last_s5_reinject_status = slow_path.reinject_status();
        }
        // #1432 S2a (Copilot C1): reconcile WG control threads on every
        // runtime-snapshot refresh, not just initial bring-up, so a
        // same-plan apply that adds/removes/changes a WG endpoint starts,
        // stops, or restarts the matching UDP/TUN control thread.
        // #1866 (Codex code-r2): NEVER on a disarmed helper — not even
        // transiently (the control loop binds + may emit an initiation
        // before its first stop check); stop anything present instead.
        //
        // #5166: still runs AFTER the forwarding store above — a fresh
        // WG/GRE control thread's first `load_full()` must see the new
        // forwarding state (the store-to-join window is covered by the
        // thread-side rotation gate, tunnel.rs endpoint_attachment_valid).
        if spawn_wg {
            self.spawn_wg_control_threads();
            // #1881: reconcile GRE local-origin threads on every armed
            // runtime-snapshot refresh — tunnel interfaces are excluded
            // from the binding plan, so tunnel add/remove/reattach
            // commits reach ONLY this path.
            self.reconcile_local_tunnel_sources();
        } else {
            self.stop_all_wg_control_threads("disarmed");
            // #1881: a disarmed helper must not hold GRE TUN reader
            // fds either (mirrors the WG rule; in practice a no-op —
            // reconcile_status_bindings → stop() already cleared them).
            self.stop_all_local_tunnel_sources("disarmed");
        }
        // #1636 option C: proactively warm configured next-hops so the
        // neighbor cache is hot before the first user flow. Non-forced:
        // the 1s snapshot-level rate-limit coalesces config storms.
        self.queue_warm_pass(false);
        Ok(())
    }
}

/// #19034: the neighbor keys whose resolution a full-snapshot refresh
/// changes, judged key by key with `lookup_neighbor_entry`, the forwarding
/// path's own reader:
///
/// - before: `old_forwarding`'s static table first, then the dynamic map as
///   it is now;
/// - after: `new_forwarding`'s static table first, then the dynamic map as
///   it will be, i.e. without the previous snapshot's manager rows, which
///   the caller removes.
///
/// A key is changed when it resolved to a MAC before and resolves to a
/// different MAC, or to nothing, after. Every key either table names, plus
/// every previous manager key, is judged, whether or not the dynamic map
/// holds it. A neighbor that only the static table carried still counts
/// when the snapshot withdraws it.
///
/// A key that resolved to nothing before is not a change: no cached flow can
/// hold a MAC for it (a `MissingNeighbor` decision is never cached).
///
/// A concurrent dynamic-map update cannot be lost by reading outside the
/// caller's bulk lock: a MAC replacement or removal there bumps its own shard
/// (#5147).
pub(super) fn refresh_changed_neighbor_keys(
    old_forwarding: &ForwardingState,
    new_forwarding: &ForwardingState,
    dynamic: &Arc<crate::afxdp::ShardedNeighborMap>,
    old_manager_keys: &[(i32, IpAddr)],
) -> FastSet<(i32, IpAddr)> {
    let removed: FastSet<(i32, IpAddr)> = old_manager_keys.iter().copied().collect();
    let mut keys = removed.clone();
    keys.extend(old_forwarding.neighbors.keys().copied());
    keys.extend(new_forwarding.neighbors.keys().copied());
    keys.into_iter()
        .filter(|&key| {
            let before = resolved_neighbor_mac(old_forwarding, Some(dynamic), key);
            let after_dynamic = (!removed.contains(&key)).then_some(dynamic);
            let after = resolved_neighbor_mac(new_forwarding, after_dynamic, key);
            before.is_some() && before != after
        })
        .collect()
}

/// #19034: the MAC the dataplane resolves for `key`: the static table first,
/// then `dynamic` (`lookup_neighbor_entry`, the lookup a flow-cache seed
/// used). Both #19034 change tests compare this before and after a write.
pub(super) fn resolved_neighbor_mac(
    forwarding: &ForwardingState,
    dynamic: Option<&Arc<crate::afxdp::ShardedNeighborMap>>,
    key: (i32, IpAddr),
) -> Option<[u8; 6]> {
    crate::afxdp::forwarding::lookup_neighbor_entry(forwarding, dynamic, key.0, key.1)
        .map(|entry| entry.mac)
}

/// #19034: the neighbor keys whose cached FabricRedirect resolutions a fabric
/// link replacement invalidates. `resolve_fabric_redirect_from_list` builds
/// the resolution from one link:
/// - `next_hop = peer_addr` and `egress_ifindex = parent_ifindex`, so the
///   flow cache stamps the `(parent_ifindex, peer_addr)` shard;
/// - `neighbor_mac = peer_mac` and `src_mac = local_mac`;
/// - which link it picks depends on `up`.
///
/// An old link counts when no new link has the same parent, peer address,
/// MACs and `up` state, so a withdrawn link counts too. A new link with no
/// old twin does not: no cached flow used it. `link_authenticated` gates
/// fabric ingress, not this resolution, so it is not compared.
///
/// `up` covers failover: when the preferred link (fab0) goes down, its key
/// advances and the flows cached on it re-resolve to fab1. Failback does not
/// move them back. When fab0 recovers, fab0's own key advances (its old
/// tuple had `up = false`), but fab1's tuple is unchanged, so flows cached on
/// fab1 stay there until something else invalidates them. That is not
/// fail-open: fab1 is up and still a valid redirect target. It is only not
/// the preferred one (R4 review of b5a55949e3).
pub(super) fn fabric_changed_neighbor_keys(
    old_fabrics: &[FabricLink],
    new_fabrics: &[FabricLink],
) -> FastSet<(i32, IpAddr)> {
    let resolution = |link: &FabricLink| {
        (link.parent_ifindex, link.peer_addr, link.peer_mac, link.local_mac, link.up)
    };
    old_fabrics
        .iter()
        .filter(|old| {
            !new_fabrics
                .iter()
                .any(|new| resolution(new) == resolution(old))
        })
        .map(|old| (old.parent_ifindex, old.peer_addr))
        .collect()
}

#[cfg(test)]
mod slow_path_mtu_refresh_tests {
    use super::*;

    #[test]
    fn runtime_snapshot_refresh_reconciles_preserved_slow_path_mtu_13528() {
        let mut coord = Coordinator::new();
        let preserved = Arc::new(crate::slowpath::SlowPathReinjector::new_without_worker(1500));
        coord.slow_path = Some(Arc::clone(&preserved));
        let snapshot = crate::ConfigSnapshot {
            interfaces: vec![crate::InterfaceSnapshot {
                name: "eth0".into(),
                linux_name: "eth0".into(),
                ifindex: 2,
                mtu: 9000,
                ..Default::default()
            }],
            ..Default::default()
        };
        assert_eq!(snapshot.slow_path_mtu(), 9000);

        coord
            .refresh_runtime_snapshot_disarmed(&snapshot)
            .expect("runtime snapshot refresh succeeds");

        assert_eq!(
            coord.last_slow_path_mtu_reconciled, 9000,
            "the fast refresh must attempt the preserved-TUN MTU reconcile"
        );
        assert_eq!(
            preserved.mtu(), 1500,
            "the test reinjector has no real TUN name; failed ioctl retains its live MTU"
        );
        assert!(
            preserved.status().degraded,
            "the injected constructor's empty device name makes the attempted SIOCSIFMTU fail"
        );
    }
}
