use crate::afxdp::*;

/// #19575 / #19994: project authoritative `rg_runtime` HA group states into the
/// L2 runtime's lease table. Shared by both the locked `Coordinator::update_ha_state`
/// path and the lock-free session-socket `SessionDomain::try_refresh_ha_leases`
/// fast path so bridge domains with RETH members never drift out of sync with
/// `rg_runtime` when periodic lease refreshes extend active deadlines.
pub(super) fn build_l2_ha_group_leases(
    state: &BTreeMap<i32, HAGroupRuntime>,
) -> BTreeMap<i32, crate::l2::L2HaGroupLease> {
    let mut l2_groups = BTreeMap::new();
    for (&rg_id, rt) in state.iter() {
        let active_until_secs = match rt.lease {
            HAForwardingLease::ActiveUntil(until) => until,
            HAForwardingLease::Inactive => 0,
        };
        l2_groups.insert(
            rg_id,
            crate::l2::L2HaGroupLease {
                active: rt.active,
                active_until_secs,
            },
        );
    }
    l2_groups
}

impl crate::afxdp::Coordinator {
    pub fn update_ha_state(&self, groups: &[HAGroupStatus]) -> Result<(), String> {
        // #9629: hold the HA leaf mutex across load→diff→store (+ epoch bumps),
        // serializing against the session fast path. Lock-first: acquired BEFORE
        // the `rg_runtime` load. µs hold (local builds + ArcSwap/atomics only;
        // the debug print below is hoisted past release).
        let _held = crate::afxdp::coordinator::lock_ha_recover(&self.ha.ha_mutex);
        let previous = self.ha.rg_runtime.load();
        let now_secs = monotonic_nanos() / 1_000_000_000;
        let mut state = BTreeMap::new();
        for group in groups {
            // Treat every active HA state update as a lease refresh. Packet-time
            // HA now consults a single applied lease state: active-until
            // or inactive.
            let lease = if group.active {
                HAGroupRuntime::active_lease_until(group.watchdog_timestamp, now_secs)
            } else {
                HAForwardingLease::Inactive
            };
            state.insert(
                group.rg_id,
                HAGroupRuntime {
                    active: group.active,
                    watchdog_timestamp: group.watchdog_timestamp,
                    lease,
                },
            );
        }
        let demoted_rgs = demoted_owner_rgs(previous.as_ref(), &state);
        let activated_rgs = activated_owner_rgs(previous.as_ref(), &state);
        // Debug: collect RG0-2 transition lines inside the hold, print after
        // release (eprintln takes the stderr lock; holding `ha_mutex` across
        // it would turn the µs hold unbounded under journal backpressure).
        let mut debug_lines: Vec<String> = Vec::new();
        for rg_id in 0..=2i32 {
            let prev_active = previous.get(&rg_id).map(|r| r.active);
            let curr_active = state.get(&rg_id).map(|r| r.active);
            if prev_active != curr_active {
                debug_lines.push(format!(
                    "xpf-ha: RG{} state changed: {:?} -> {:?} (demoted={:?} activated={:?})",
                    rg_id, prev_active, curr_active, demoted_rgs, activated_rgs
                ));
            }
        }
        // #2120 (MANDATORY): bump rg_epochs for every demoted AND
        // activated RG, plus the node-level rg_epochs[0] on ANY
        // activation, BEFORE publishing the new rg_runtime. This makes
        // the standby-retention self-heal edge airtight: a worker that
        // observes the active rg_runtime (ArcSwap acquire) is guaranteed
        // to also observe the bumped epoch (the Release store below is
        // ordered before the runtime publish), so the expire pass never
        // sees new-rg + old-epoch (the "AGE a session this node now
        // forwards" hole). The flow-cache invalidation these bumps also
        // drive is unaffected by the earlier timing — workers re-stamp on
        // the next lookup. The node-level rg_epochs[0] edge lets the
        // self-heal fire for owner_rg_id==0 fabric/reverse entries.
        //
        // These bumps replace the previously-after-store demote loop and
        // the handle_activated_rgs activation loop (removed below) so each
        // RG is incremented exactly once per transition.
        let mut demoted_out_of_range = false;
        for rg_id in &demoted_rgs {
            let idx = *rg_id as usize;
            if *rg_id > 0 && idx < MAX_RG_EPOCHS {
                self.rg_epochs[idx].fetch_add(1, Ordering::Release);
            } else {
                demoted_out_of_range = true;
            }
        }
        if demoted_out_of_range {
            // #2466 + #18641 (B1): out-of-range RGs (`rg <= 0` or
            // `rg >= MAX_RG_EPOCHS`) share the node-level `rg_epochs[0]` slot.
            // Bumping it on demotion fences deferred `PrewarmKeys` jobs for
            // those RGs under the same worker-queue lock ordering.
            self.rg_epochs[0].fetch_add(1, Ordering::Release);
        }
        let mut activated_epochs: BTreeMap<i32, u32> = BTreeMap::new();
        for rg_id in &activated_rgs {
            let idx = *rg_id as usize;
            if *rg_id > 0 && idx < MAX_RG_EPOCHS {
                let prev = self.rg_epochs[idx].fetch_add(1, Ordering::Release);
                activated_epochs.insert(*rg_id, prev.wrapping_add(1));
            }
        }
        if !activated_rgs.is_empty() {
            // Node-level "started forwarding something" edge so the
            // standby self-heal can release HELD owner_rg_id==0 entries.
            let node_epoch = self.rg_epochs[0]
                .fetch_add(1, Ordering::Release)
                .wrapping_add(1);
            for rg_id in &activated_rgs {
                let idx = *rg_id as usize;
                if *rg_id <= 0 || idx >= MAX_RG_EPOCHS {
                    activated_epochs.insert(*rg_id, node_epoch);
                }
            }
        }
        // #20100: advance RFC 2890 GRE TX sequence counters for newly activated
        // HA redundancy groups BEFORE publishing the active `rg_runtime` so the
        // first post-takeover packet can never carry a zero/behind sequence
        // number against a strict Linux `ip_gre` `iseq` receiver.
        if !activated_rgs.is_empty() {
            let live_runtime = self.ha.runtime_reader().load();
            self.gre_seq_cache.advance_for_activated_rgs(
                &activated_rgs,
                &self.forwarding,
                Some(live_runtime.forwarding()),
            );
        }
        let state = Arc::new(state);
        self.ha.rg_runtime.store(Arc::clone(&state));
        // #19575 / #19994: propagate lease-aware HA RG state to the shared L2 runtime and
        // purge dynamic MAC entries on demoted RGs so failover never leaves stale blackholes.
        {
            let l2_groups = build_l2_ha_group_leases(state.as_ref());
            self.forwarding
                .l2_runtime
                .set_ha_groups(l2_groups.clone());
            let live_l2 = Arc::clone(&self.ha.runtime_reader().load().forwarding().l2_runtime);
            if !Arc::ptr_eq(&self.forwarding.l2_runtime, &live_l2) {
                live_l2.set_ha_groups(l2_groups);
            }
            for &rg_id in &demoted_rgs {
                let _ = self.forwarding.l2_runtime.purge_rg(rg_id);
                if !Arc::ptr_eq(&self.forwarding.l2_runtime, &live_l2) {
                    let _ = live_l2.purge_rg(rg_id);
                }
            }
        }
        drop(_held);
        if state.is_empty() {
            // #18621: HA -> standalone transition; purge all peer-synced
            // standby neighbor hints so standalone forwarding never uses them.
            let _ = self.neighbors.dynamic.purge_all_peer_synced_neighbors();
        }
        for line in debug_lines {
            eprintln!("{line}");
        }
        if !demoted_rgs.is_empty() {
            // #6242: fan out demote commands via each worker's runtime record.
            for (worker_id, rec) in self.workers.records().iter() {
                // #9900 F-093: shed dead workers (2 pushes skipped: demote + vacate).
                if rec.shed_if_dead(2) {
                    continue;
                }
                // #1790/#1807: recover from a poisoned worker command mutex
                // instead of early-returning. The new HA state was already
                // published via rg_runtime.store above, so an Err here would
                // make a retry diff against the demoted state (empty
                // demoted_rgs) and permanently skip the remaining workers'
                // demote commands, demote_shared_owner_rgs, and the
                // rg_epochs bumps. lock_recover applies the uniform
                // committed-prefix + clear_poison policy (worker_queue.rs).
                // #9720: a refused Demote/Vacate is recorded as that worker's
                // transition debt, positioned after the backlog ahead of it —
                // the stored runtime above already reflects the demotion, so
                // without the debt a dropped pair would never run. The queue
                // length at each refusal is the op's countdown (every queued
                // command predates the transition); the queue guard is dropped
                // BEFORE recording: the debt lock is a leaf (worker_queue.rs)
                // and recording under the queue guard would invent a
                // queue→debt lock edge.
                let (demote_queued, demote_backlog, vacate_queued, vacate_backlog) = {
                    let mut pending = worker_queue::lock_recover(&rec.handle.commands);
                    let demote_queued = worker_queue::push_bounded(
                        &mut pending,
                        WorkerCommand::DemoteOwnerRGS {
                            owner_rgs: demoted_rgs.clone(),
                        },
                    );
                    let demote_backlog = pending.len();
                    // #941 Work item C: vacate V_min slots on demotion.
                    // Stale-low slot values would cause peer workers to
                    // throttle unnecessarily until the first post-settle
                    // publish from this worker after re-promotion.
                    let vacate_queued = worker_queue::push_bounded(
                        &mut pending,
                        WorkerCommand::VacateAllSharedExactSlots,
                    );
                    let vacate_backlog = pending.len();
                    (demote_queued, demote_backlog, vacate_queued, vacate_backlog)
                };
                if !demote_queued {
                    worker_queue::HA_TRANSITION_DEMOTE_DROPPED.fetch_add(1, Ordering::Relaxed);
                    worker_queue::record_transition_debt(
                        *worker_id,
                        &demoted_rgs,
                        &[],
                        false,
                        demote_backlog,
                    );
                }
                if !vacate_queued {
                    worker_queue::HA_TRANSITION_VACATE_DROPPED.fetch_add(1, Ordering::Relaxed);
                    worker_queue::record_transition_debt(
                        *worker_id,
                        &[],
                        &[],
                        true,
                        vacate_backlog,
                    );
                }
            }
            demote_shared_owner_rgs(
                &self.sessions.synced,
                &self.sessions.nat,
                &self.sessions.forward_wire,
                &self.sessions.owner_rg_indexes,
                &self.forwarding,
                self.dynamic_neighbors_ref(),
                &demoted_rgs,
            );
            // #2120: the demote rg_epochs bump moved BEFORE rg_runtime.store
            // above (epoch-before-publish ordering). O(1) flow-cache
            // invalidation is preserved — only the timing changed.
            // Record cache flush timestamp for observability (#312).
            self.last_cache_flush_at.store(now_secs, Ordering::Relaxed);
        }
        if !activated_rgs.is_empty() {
            eprintln!(
                "xpf-ha: RG activation detected: {:?}, workers={}, shared_sessions={}",
                activated_rgs,
                self.workers.records().len(),
                // #6653 sweep: log-only, but the same non-recovering pattern —
                // a poisoned mutex reported shared_sessions=0 in the RG
                // activation line, which is the single most misleading number
                // to get wrong during a failover post-mortem.
                self.sessions.synced.len(),
            );
            self.handle_activated_rgs(&activated_rgs, activated_epochs, &state, now_secs);
        }
        Ok(())
    }

    /// #9900 F-093 (GPT-7) / #18792 (P3): the command queues of LIVE workers
    /// only, for RG-activation Refresh fan-out (1 per dead worker since P3
    /// removed eager reverse-prewarm fan-out).
    #[cfg(test)]
    pub(super) fn collect_live_worker_commands(
        records: &std::collections::BTreeMap<
            u32,
            std::sync::Arc<crate::afxdp::coordinator::WorkerRuntimeRecord>,
        >,
    ) -> Vec<std::sync::Arc<crate::afxdp::WorkerCommandQueue>> {
        records
            .values()
            .filter(|rec| !rec.shed_if_dead(1))
            .map(|rec| rec.handle.commands.clone())
            .collect()
    }

    fn handle_activated_rgs(
        &self,
        activated_rgs: &[i32],
        _activated_epochs: BTreeMap<i32, u32>,
        current: &BTreeMap<i32, HAGroupRuntime>,
        now_secs: u64,
    ) {
        if activated_rgs.is_empty() {
            return;
        }
        // #16876: the Go manager publishes the seeded configured HA inventory,
        // not unused fixed-array map slots. A lease has no RG identity, so
        // partial activation cannot safely promote a node-wide imported set.
        if !current.is_empty()
            && current
                .values()
                .all(|group| group.is_forwarding_active(now_secs))
        {
            self.promote_imported_persistent_nat_leases();
            self.promote_imported_pba_leases();
        }
        // #2120: the activated rg_epochs bump (and the node-level
        // rg_epochs[0] edge) moved to update_ha_state BEFORE
        // rg_runtime.store, so it is NOT repeated here — a double
        // increment would still invalidate correctly but is avoided for
        // clarity and to keep each transition a single epoch step.

        // #9900 F-093 (GPT-7) / #18792 (P3): shed dead workers inline (1
        // RefreshOwnerRGS fan-out per dead worker; eager prewarm fan-out was
        // removed in P3).
        let records = self.workers.records();
        for (worker_id, rec) in records.iter() {
            if rec.shed_if_dead(1) {
                continue;
            }
            // #1790/#1807: uniform poison recovery (worker_queue.rs).
            // #9720: a refused Refresh is that worker's transition debt (same
            // positional countdown as the demote pair); the queue guard drops
            // before the record (leaf-lock discipline, worker_queue.rs).
            let (refresh_queued, refresh_backlog) = {
                let mut pending = worker_queue::lock_recover(&rec.handle.commands);
                let refresh_queued = worker_queue::push_bounded(
                    &mut pending,
                    WorkerCommand::RefreshOwnerRGS {
                        owner_rgs: activated_rgs.to_vec(),
                    },
                );
                (refresh_queued, pending.len())
            };
            if !refresh_queued {
                worker_queue::HA_TRANSITION_REFRESH_DROPPED.fetch_add(1, Ordering::Relaxed);
                worker_queue::record_transition_debt(
                    *worker_id,
                    &[],
                    activated_rgs,
                    false,
                    refresh_backlog,
                );
            }
        }
        // #7209: hold the loaded set for as long as the raw fd is used below —
        // the `Arc` is what keeps the descriptor open across a concurrent
        // teardown, so extracting the raw `fd` and dropping the guard would
        // reintroduce the use-after-close this publish exists to prevent.
        let maps = self.bpf_maps.load();
        let session_map = SteeringMap {
            fd: maps.session_map_fd.as_ref().map(|fd| fd.fd).unwrap_or(-1),
            owners: &self.steering_owners,
            holder: crate::afxdp::bpf_map::SteeringHolder::Coordinator,
        };

        // RG activation is still allowed to be a narrow ownership transition,
        // but split-RG continuity depends on rewarming the derived reverse
        // entries and restoring any redirect aliases that were removed during
        // demotion. This is not the old worker-wide HA refresh scan.
        // #9720 scope note (reviews A4/B5): the prewarm below pushes per-entry
        // `UpsertSynced`s with the same ignored-refusal shape, and RG-list
        // debt cannot hold per-entry payloads — so a full-queue activation
        // still drops prewarms. That is the #8586 case, not this issue's:
        // Upsert content survives in the shared maps (measured: 85,668
        // establishment upserts discarded over 32,768 creates with zero
        // deletes lost), the prewarm is a window optimization, and on-demand
        // materialize heals the window. Extending debt to per-entry payloads
        // is out of scope — the named members are the three transition
        // commands only.
        // #18641: time each activation phase. Both the prewarm and the
        // republish write the USERSPACE_SESSIONS steering rows the XDP shim
        // redirects on, and they run before Go sees `SetRGActive` return and
        // moves the VIPs. On a steering miss, a TCP/UDP packet still reaches
        // the helper (which materializes from the shared map), but an ICMP
        // echo to an interface-NAT address is passed to the kernel
        // (userspace-xdp/src/lib.rs). So these phases sit on the
        // crash-takeover path either way.
        // #18792 Phase 1 (P3): pass `worker_count = 0` so all synchronous
        // in-request activation work (reverse synthesis, shared publication,
        // split-RG/reverse BPF steering) runs identically while skipping eager
        // per-worker `PrewarmKeys` fan-out. Takeover workers materialize lazily
        // on packet hit from `ShardedSharedSessions` without draining 100k+
        // prewarm commands.
        let prewarm_started = std::time::Instant::now();
        let prewarm_outcome = prewarm_reverse_synced_sessions_in_request(
            &self.sessions.synced,
            &self.sessions.nat,
            &self.sessions.forward_wire,
            &self.sessions.owner_rg_indexes,
            0,
            session_map,
            &self.forwarding,
            current,
            self.dynamic_neighbors_ref(),
            &self.rg_epochs,
            activated_rgs,
            now_secs,
        );
        let prewarm = prewarm_outcome.timings;
        let deferred_key_count = prewarm_outcome.deferred_keys.len();
        let prewarm_elapsed = prewarm_started.elapsed();
        let mut republished = 0;
        let mut republish_elapsed = std::time::Duration::ZERO;
        // #18641 step 1: this republish is the ONLY publish of the forward
        // steering row of every key in the `sessions` owner-RG index. The
        // prewarm above leaves those rows to it, so it must keep running on
        // exactly the prewarm's `fd >= 0` condition, right after it.
        if session_map.fd >= 0 {
            let republish_started = std::time::Instant::now();
            republished = republish_bpf_session_entries_for_owner_rgs(
                &self.sessions.synced,
                &self.sessions.owner_rg_indexes,
                session_map,
                activated_rgs,
                &self.forwarding,
            );
            republish_elapsed = republish_started.elapsed();
        }
        // #18641: one line per activation (RG edges only, so rare), and
        // ALWAYS, so an activation that republished nothing still reports
        // where its prewarm went. The crash-takeover A/B reads it.
        eprintln!(
            "xpf-ha: RG activation {:?} timing: prewarm {} us (collect {} us; {} forwards: steering {} us for {} publishes, fanout {} us; {} reverses: shared {} us, steering {} us, fanout {} us; {} workers; {} deferred_keys), republish {} us for {} entries",
            activated_rgs,
            prewarm_elapsed.as_micros(),
            prewarm.collect.as_micros(),
            prewarm.forwards,
            prewarm.forward_steering.as_micros(),
            prewarm.forward_steering_writes,
            prewarm.forward_fanout.as_micros(),
            prewarm.reverses,
            prewarm.reverse_shared.as_micros(),
            prewarm.reverse_steering.as_micros(),
            prewarm.reverse_fanout.as_micros(),
            prewarm.workers,
            deferred_key_count,
            republish_elapsed.as_micros(),
            republished,
        );
        // #18792 Phase 1 (P3): eager `DeferredPrewarmExecutor` / `PrewarmKeys`
        // worker fan-out is removed; packets hit `ShardedSharedSessions` and
        // materialize on the receiving worker on first packet.
        // #18621: clamp remaining TTL of peer-synced standby neighbor hints on
        // the newly-activated RGs' egress interfaces to the bounded 30 s
        // post-promotion grace window. First packets hit them immediately with
        // 0 misses while the warm pass below solicits local ARP/ND confirmation
        // in the background; any unreachable peer hint expires cleanly at 30 s.
        let mut activated_ifindexes: FastSet<i32> = FastSet::default();
        for (&ifindex, iface) in &self.forwarding.egress {
            if ifindex > 0 && activated_rgs.contains(&iface.redundancy_group) {
                activated_ifindexes.insert(ifindex);
            }
        }
        if !activated_ifindexes.is_empty() {
            self.neighbors.dynamic.clamp_peer_synced_ttl_for_ifindexes(
                &activated_ifindexes,
                monotonic_nanos(),
                crate::afxdp::sharded_neighbor::PEER_SYNCED_POST_PROMOTE_GRACE_NS,
            );
        }
        // #1636 option C: an RG just became forwarding-active on this
        // node. Repopulate the kernel neighbor cache for the now-active
        // next-hops (entries may have aged to NUD_FAILED while this node
        // was standby). Clears the per-key rate-limit and fires a forced
        // warm pass so this does not wait for the next snapshot apply.
        // queue_warm_pass re-checks each next-hop's RG via the freshly
        // stored rg_runtime, so standby RGs are not warmed.
        self.on_rg_promote_active();
    }

    pub fn ha_groups(&self) -> Vec<HAGroupStatus> {
        let now_secs = monotonic_nanos() / 1_000_000_000;
        self.ha
            .rg_runtime
            .load()
            .iter()
            .map(|(rg_id, runtime)| {
                let (lease_state, lease_until) = match runtime.lease {
                    HAForwardingLease::Inactive => ("inactive".to_string(), 0),
                    HAForwardingLease::ActiveUntil(until) => ("active".to_string(), until),
                };
                HAGroupStatus {
                    rg_id: *rg_id,
                    active: runtime.active,
                    watchdog_timestamp: runtime.watchdog_timestamp,
                    forwarding_active: runtime.is_forwarding_active(now_secs),
                    lease_state,
                    lease_until,
                }
            })
            .collect()
    }

    /// Returns the monotonic timestamp (secs) of the last HA flow cache flush.
    pub fn last_cache_flush_at(&self) -> u64 {
        self.last_cache_flush_at.load(Ordering::Relaxed)
    }

    /// Record a peer-synced (or restart-persisted) RFC 2890 GRE TX sequence
    /// high-water mark onto this coordinator's cache and live forwarding state (#20100/#20724).
    /// Returns `false` if an unknown identity was dropped at `GRE_SEQ_ACTIVE_PEER_CAP`.
    pub(in crate::afxdp) fn sync_gre_tx_seq(
        &self,
        ident: crate::afxdp::types::GreSeqIdentity,
        peer_tx_seq: u32,
    ) -> bool {
        let live_runtime = self.ha.runtime_reader().load();
        self.gre_seq_cache.sync_peer_tx_seq(
            ident,
            peer_tx_seq,
            &self.forwarding,
            Some(live_runtime.forwarding()),
        )
    }

    /// Snapshot live initialized RFC 2890 GRE TX sequence counters keyed by
    /// stable tunnel identity for HA sync or helper restart persistence (#20100/#20724).
    pub(in crate::afxdp) fn snapshot_gre_tx_seqs(
        &self,
    ) -> Vec<(crate::afxdp::types::GreSeqIdentity, u32)> {
        let live_runtime = self.ha.runtime_reader().load();
        self.gre_seq_cache
            .snapshot_tx_seqs(&self.forwarding, Some(live_runtime.forwarding()))
    }

    /// Export initialized RFC 2890 GRE TX sequence watermarks for HA peer
    /// replication (#20724). When HA redundancy-group state is populated,
    /// exports only tunnels backed by a locally active RG (either direct
    /// `ep.redundancy_group` or RETH outer underlay `tunnel_outer_egress_rgs`)
    /// so a standby never echoes peer-imported watermarks back to the primary.
    pub fn export_gre_tx_seqs(&self) -> Vec<crate::protocol::GreTxSeqWire> {
        let ha_state = self.ha.rg_runtime.load();
        let now_secs = monotonic_nanos() / 1_000_000_000;
        let live_runtime = self.ha.runtime_reader().load();
        let active_idents: Option<FastSet<crate::afxdp::types::GreSeqIdentity>> =
            if ha_state.is_empty() {
                None
            } else {
                let mut set = FastSet::default();
                let mut collect = |fwd: &ForwardingState| {
                    for (&id, ep) in &fwd.tunnel_endpoints {
                        if ep.kind != TunnelKind::Gre {
                            continue;
                        }
                        let ep_rg = ep.redundancy_group;
                        let outer_rg = fwd.tunnel_outer_egress_rgs.get(&id).copied().unwrap_or(0);
                        let is_rg_active = |rg: i32| {
                            rg > 0
                                && ha_state
                                    .get(&rg)
                                    .is_some_and(|rt| rt.active || rt.is_forwarding_active(now_secs))
                        };
                        let active_in_ha = (ep_rg > 0 || outer_rg > 0)
                            && (ep_rg <= 0 || is_rg_active(ep_rg))
                            && (outer_rg <= 0 || is_rg_active(outer_rg));
                        if active_in_ha {
                            set.insert(crate::afxdp::types::GreSeqIdentity::from_endpoint(ep));
                        }
                    }
                };
                collect(&self.forwarding);
                collect(live_runtime.forwarding());
                Some(set)
            };

        let mut rows: Vec<crate::protocol::GreTxSeqWire> = self
            .snapshot_gre_tx_seqs()
            .into_iter()
            .filter(|(ident, _)| {
                active_idents
                    .as_ref()
                    .is_none_or(|allowed| allowed.contains(ident))
            })
            .filter_map(|(ident, tx_seq)| {
                let outer_family = match ident.outer_family {
                    libc::AF_INET => "inet",
                    libc::AF_INET6 => "inet6",
                    _ => return None,
                };
                Some(crate::protocol::GreTxSeqWire {
                    outer_family: outer_family.to_string(),
                    source: ident.source.to_string(),
                    destination: ident.destination.to_string(),
                    key: ident.key,
                    transport_table: ident.transport_instance.to_string(),
                    tx_seq,
                })
            })
            .collect();
        rows.sort_by(|a, b| {
            (
                &a.outer_family,
                &a.source,
                &a.destination,
                a.key,
                &a.transport_table,
            )
                .cmp(&(
                    &b.outer_family,
                    &b.source,
                    &b.destination,
                    b.key,
                    &b.transport_table,
                ))
        });
        rows
    }

    /// Import peer-synced RFC 2890 GRE TX sequence watermarks onto this
    /// coordinator's `GreSeqCache` and live forwarding state (#20724).
    /// Returns the number of valid entries applied.
    pub fn import_gre_tx_seqs(&self, entries: &[crate::protocol::GreTxSeqWire]) -> usize {
        let mut applied = 0usize;
        for entry in entries.iter().take(crate::afxdp::types::GRE_SEQ_ACTIVE_PEER_CAP) {
            let outer_family = match entry.outer_family.as_str() {
                "inet" => libc::AF_INET,
                "inet6" => libc::AF_INET6,
                _ => continue,
            };
            let Ok(source) = entry.source.parse::<IpAddr>() else {
                continue;
            };
            let Ok(destination) = entry.destination.parse::<IpAddr>() else {
                continue;
            };
            let family_ok = match outer_family {
                libc::AF_INET => source.is_ipv4() && destination.is_ipv4(),
                libc::AF_INET6 => source.is_ipv6() && destination.is_ipv6(),
                _ => false,
            };
            if !family_ok || entry.transport_table.len() > 128 {
                continue;
            }
            let ident = crate::afxdp::types::GreSeqIdentity::new(
                outer_family,
                source,
                destination,
                entry.key,
                &entry.transport_table,
            );
            if self.sync_gre_tx_seq(ident, entry.tx_seq) {
                applied += 1;
            }
        }
        applied
    }
}
