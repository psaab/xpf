use crate::afxdp::*;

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
        let state = Arc::new(state);
        self.ha.rg_runtime.store(Arc::clone(&state));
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
                lock_shared_recover(&self.sessions.synced).len(),
            );
            self.handle_activated_rgs(&activated_rgs, activated_epochs, &state, now_secs);
        }
        Ok(())
    }

    /// #9900 F-093 (GPT-7): the command queues of LIVE workers only, for fan-outs
    /// that push to every queue they are given (RG-activation Refresh + reverse
    /// prewarm). Dead workers are shed + counted (2 per worker: one per fan-out,
    /// operation-level) and their queues excluded, so neither fan-out feeds a
    /// queue no thread will ever drain.
    pub(super) fn collect_live_worker_commands(
        records: &std::collections::BTreeMap<
            u32,
            std::sync::Arc<crate::afxdp::coordinator::WorkerRuntimeRecord>,
        >,
    ) -> Vec<std::sync::Arc<crate::afxdp::WorkerCommandQueue>> {
        records
            .values()
            .filter(|rec| !rec.shed_if_dead(2))
            .map(|rec| rec.handle.commands.clone())
            .collect()
    }

    fn handle_activated_rgs(
        &self,
        activated_rgs: &[i32],
        activated_epochs: BTreeMap<i32, u32>,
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
        }
        // #2120: the activated rg_epochs bump (and the node-level
        // rg_epochs[0] edge) moved to update_ha_state BEFORE
        // rg_runtime.store, so it is NOT repeated here — a double
        // increment would still invalidate correctly but is avoided for
        // clarity and to keep each transition a single epoch step.

        // #9900 F-093 (GPT-7): shed dead workers up front and hand the
        // prewarm ONLY live queues — it pushes to every queue it is given
        // with no shed check of its own, so a full list would feed dead
        // queues (bounded, then overflow-misattributed as DROPS).
        // #9720 (review A3): ONE records snapshot feeds BOTH the live-queue
        // collect and the id-keyed Refresh loop below — two snapshots could
        // straddle a death or an id reuse and leave a worker refreshed but
        // not prewarmed (or shed-counted but pushed).
        let records = self.workers.records();
        let live_commands = Self::collect_live_worker_commands(&records);
        let live_prewarm_workers: Vec<crate::afxdp::shared_ops::DeferredPrewarmWorker> = records
            .values()
            .filter(|rec| !rec.is_dead())
            .map(|rec| crate::afxdp::shared_ops::DeferredPrewarmWorker {
                commands: Arc::clone(&rec.handle.commands),
                runtime_atomics: Some(Arc::clone(&rec.handle.runtime_atomics)),
            })
            .collect();
        for (worker_id, rec) in records.iter() {
            // Dead workers were already shed (and counted, Refresh share
            // included) by the collect above — skip without counting again.
            if rec.is_dead() {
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
        let prewarm_started = std::time::Instant::now();
        let prewarm_outcome = prewarm_reverse_synced_sessions_in_request(
            &self.sessions.synced,
            &self.sessions.nat,
            &self.sessions.forward_wire,
            &self.sessions.owner_rg_indexes,
            live_commands.len(),
            session_map,
            &self.forwarding,
            current,
            self.dynamic_neighbors_ref(),
            &self.rg_epochs,
            activated_rgs,
            now_secs,
        );
        let prewarm = prewarm_outcome.timings;
        let deferred_keys = prewarm_outcome.deferred_keys;
        let deferred_key_count = deferred_keys.len();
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
        // #18641 (B1): enqueue deferred per-worker key installs onto the single
        // FIFO background executor, partitioned ONE job per activated RG so
        // demoting RG2 in a multi-RG `[RG1, RG2]` activation never aborts
        // still-active RG1. `update_ha_state` returns to Go without waiting for
        // the per-worker fan-out; the background thread checks each job's
        // `activated_epochs` (`Ordering::Acquire`) under each worker's queue
        // lock before pushing each bounded `PrewarmKeys` chunk.
        if !deferred_keys.is_empty() && !live_prewarm_workers.is_empty() {
            let mut per_rg_keys: BTreeMap<i32, Vec<crate::afxdp::types::PrewarmKeyItem>> =
                BTreeMap::new();
            for item in deferred_keys {
                per_rg_keys.entry(item.batch_rg_id).or_default().push(item);
            }
            for &rg_id in activated_rgs {
                let Some(rg_keys) = per_rg_keys.remove(&rg_id) else {
                    continue;
                };
                if rg_keys.is_empty() {
                    continue;
                }
                let expected_epoch = activated_epochs.get(&rg_id).copied().unwrap_or_else(|| {
                    self.rg_epochs[crate::afxdp::flow_cache::rg_epoch_index(rg_id)]
                        .load(Ordering::Acquire)
                });
                let context = Arc::new(crate::afxdp::types::PrewarmBatchContext {
                    activated_rgs: vec![rg_id],
                    activated_epochs: vec![(rg_id, expected_epoch)],
                    rg_epochs: crate::afxdp::types::RgEpochsHandle(Arc::clone(&self.rg_epochs)),
                    rg_runtime: crate::afxdp::types::HaRuntimeHandle(Arc::clone(
                        &self.ha.rg_runtime,
                    )),
                    shared: SharedSessionsHandle(Arc::clone(&self.sessions.synced)),
                    unowned_local_authority: crate::afxdp::types::UnownedLocalAuthorityHandle(
                        Arc::clone(&self.sessions.owner_rg_indexes.unowned_local_authority),
                    ),
                    live_served_clocks: crate::afxdp::types::LiveServedRegistryHandle(Arc::clone(
                        &self.sessions.owner_rg_indexes.live_served_clocks,
                    )),
                });
                self.deferred_prewarm
                    .enqueue(crate::afxdp::ha::DeferredPrewarmJob {
                        activated_rgs: vec![rg_id],
                        deferred_keys: rg_keys,
                        workers: live_prewarm_workers.clone(),
                        context,
                    });
            }
        }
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
}
