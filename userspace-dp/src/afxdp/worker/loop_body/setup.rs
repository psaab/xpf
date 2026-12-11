// #1776 — one-shot `worker_loop` setup, extracted from
// loop_body/mod.rs (pure code motion per the converged v3.1 plan on
// research/1776-loop-body-decomp).
//
// Everything here runs EXACTLY ONCE per worker thread, before the
// main `loop {}` in `worker_loop`: thread pinning, cold-path TSC
// calibration, the initial ArcSwap `load_full`s, binding
// construction from plans, CoS fast-interface wiring, the
// interrupt-mode pollfd set, the BPF-map-FD cache, and the initial
// `cos_status` publish. The returned `WorkerLoopSetup` is
// destructured back into the same-named locals in `worker_loop`, so
// the loop body itself is textually unchanged.
//
// Cold by construction (`#[inline(never)]`): hoisting this out of
// `worker_loop` shrinks the hot function without adding any call
// boundary to the per-tick path.
//
// `use super::*;` chains through loop_body/mod.rs to worker/mod.rs —
// the same glob pattern lifecycle.rs and loop_body/mod.rs use.

use super::*;

use crate::afxdp::worker_runtime::current_tid;

/// Epoch trackers for every `EpochArcSwap` / `RuntimeViewReader` polled in
/// `worker_loop`, initialized alongside the initial snapshot loads in setup.
pub(super) struct WorkerSharedEpochs {
    pub(super) runtime_view: u64,
    pub(super) cos_owner_worker: u64,
    pub(super) cos_owner_live: u64,
    pub(super) cos_root_leases: u64,
    pub(super) cos_exact_backlogs: u64,
    pub(super) cos_queue_leases: u64,
    pub(super) cos_queue_vtime_floors: u64,
    pub(super) mirror_targets: u64,
    pub(super) fabrics: u64,
    pub(super) wg_uncovered: u64,
    pub(super) ipsec_queues: u64,
}

/// Initial mutable state for the worker loop, produced once by
/// [`worker_loop_setup`]. Field order mirrors construction order in
/// the original inline setup block.
pub(super) struct WorkerLoopSetup {
    pub(super) ha_startup_grace_until_secs: u64,
    pub(super) epochs: WorkerSharedEpochs,
    pub(super) validation: ValidationState,
    pub(super) forwarding: Arc<ForwardingState>,
    pub(super) cos_owner_worker_by_queue: Arc<BTreeMap<(i32, u8), u32>>,
    pub(super) cos_owner_live_by_queue: Arc<BTreeMap<(i32, u8), Arc<BindingLiveState>>>,
    pub(super) cos_shared_root_leases: Arc<BTreeMap<i32, Arc<SharedCoSRootLease>>>,
    pub(super) cos_shared_exact_backlogs: Arc<BTreeMap<i32, Arc<SharedCoSExactBacklog>>>,
    pub(super) cos_shared_queue_leases: Arc<BTreeMap<(i32, u8), Arc<SharedCoSQueueLease>>>,
    pub(super) cos_shared_queue_vtime_floors:
        Arc<BTreeMap<(i32, u8), Arc<SharedCoSQueueVtimeFloor>>>,
    pub(super) mirror_targets: Arc<MirrorTargetMap>,
    pub(super) sessions: SessionTable,
    pub(super) screen_state: ScreenState,
    pub(super) bindings: Vec<BindingWorker>,
    pub(super) binding_lookup: WorkerBindingLookup,
    pub(super) interrupt_poll_fds: Vec<libc::pollfd>,
    pub(super) session_map: crate::afxdp::bpf_map::SteeringMapRef,
    pub(super) conntrack_v4_fd: c_int,
    pub(super) conntrack_v6_fd: c_int,
    pub(super) last_cos_status_ns: u64,
    pub(super) cos_sojourn_peaks: WorkerCoSSojournPeakState,
    // #6245: EXPLICIT per-slot terminal binding-setup failures (private
    // bind, or a shared-group bind whose private fallback also failed).
    // Pre-#6245 these were recorded ONLY by leaving the failed slot out of
    // `bindings`; now they are carried through to the WorkerStartupReport so
    // the readiness barrier's fail-closed diagnostic names the cause. Sorted
    // by slot before return for a stable report.
    pub(super) binding_failures: Vec<BindingSetupFailure>,
    // #6245: shared-UMEM groups that failed their group bind but fully
    // recovered via private fallback — a diagnostic degradation, NOT a
    // failure (all slots still bound). Sorted by group before return.
    pub(super) recovered_fallbacks: Vec<BindingRecoveredFallback>,
}

/// One-shot worker setup (moved verbatim from the head of
/// `worker_loop`; only binding `mut`-ness and variable access
/// changed — statements, order, and side-effect sequence are
/// preserved).
#[inline(never)]
#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
pub(super) fn worker_loop_setup(
    worker_id: u32,
    node_id: u8,
    binding_plans: Vec<BindingPlan>,
    shared_runtime: &RuntimeViewReader,
    shared_cos_owner_worker_by_queue: &EpochArcSwap<BTreeMap<(i32, u8), u32>>,
    shared_cos_owner_live_by_queue: &EpochArcSwap<BTreeMap<(i32, u8), Arc<BindingLiveState>>>,
    shared_cos_root_leases: &EpochArcSwap<BTreeMap<i32, Arc<SharedCoSRootLease>>>,
    shared_cos_exact_backlogs: &EpochArcSwap<BTreeMap<i32, Arc<SharedCoSExactBacklog>>>,
    shared_cos_queue_leases: &EpochArcSwap<BTreeMap<(i32, u8), Arc<SharedCoSQueueLease>>>,
    shared_cos_queue_vtime_floors: &EpochArcSwap<BTreeMap<(i32, u8), Arc<SharedCoSQueueVtimeFloor>>>,
    shared_mirror_targets: &EpochArcSwap<MirrorTargetMap>,
    poll_mode: crate::PollMode,
    cos_status: &WorkerCoSStatusSlot,
    runtime_atomics: &crate::afxdp::worker_runtime::WorkerRuntimeAtomics,
    cold_path_atomics: &crate::afxdp::cold_path_hist::WorkerColdPathAtomics,
    // #18550: the coordinator's RG activation epochs, for the session table's
    // import-triggered SELF-HEAL re-stamp (`restamp_lapsed_peer_synced`).
    rg_epochs: &Arc<[AtomicU32; MAX_RG_EPOCHS]>,
    // #18640: this worker's (rank, width) in the bring-up's worker set.
    session_limit_shard: (u32, u32),
    // #19312: worker stop signal so sequential binds and EBUSY retry sleeps
    // abort promptly when `WorkerManager::stop_and_clear` tears down a
    // bring-up instead of stalling `join.join()` behind multi-second sleeps.
    stop: &AtomicBool,
    // #19241: node-shared lock-free SYN-cookie validated-client whitelist.
    shared_syn_cookie_validated: &Arc<crate::screen::SynCookieValidatedCache>,
) -> WorkerLoopSetup {
    pin_current_thread(worker_id);
    // #1620: per-worker cold-path TSC calibration. Runs ONCE at
    // worker_loop entry, AFTER pin_current_thread has pinned the
    // worker to its core (so the Instant↔TSC ratio reflects this
    // core's clock). The probe + calibrate together take ~10 ms
    // (one-shot 10 ms sleep window + ~80 µs of back-to-back rdtscp
    // pairs); workers calibrate concurrently across cores so the
    // wall-clock startup overhead stays at ~10 ms total.
    //
    // Per plan v4 §4.6: probe_clock_source runs once; calibration is
    // skipped (returning 0) when the clock source is not TSC, avoiding
    // redundant /proc/cpuinfo + /sys probes inside the calibrators.
    let cp_clock_source = crate::afxdp::cold_path_hist::probe_clock_source();
    let (cp_ns_per_tsc_q32, cp_wrapper_baseline) =
        if !stop.load(Ordering::Relaxed)
            && cp_clock_source == crate::afxdp::cold_path_hist::ClockSource::Tsc
        {
            let q32 = crate::afxdp::cold_path_hist::calibrate_ns_per_tsc_q32();
            let baseline = crate::afxdp::cold_path_hist::calibrate_wrapper_baseline_ns(q32);
            (q32, baseline)
        } else {
            (0, 0)
        };
    // Single-line startup log per worker (~6 lines total per daemon
    // startup). Goes to journald via stderr per project logging rules.
    eprintln!(
        "xpf-cold-path: worker={} clock_source={} ns_per_tsc_q32={} wrapper_ns_baseline={}",
        worker_id,
        cp_clock_source.as_str(),
        cp_ns_per_tsc_q32,
        cp_wrapper_baseline,
    );
    let ha_startup_grace_until_secs =
        (monotonic_nanos() / 1_000_000_000).saturating_add(TUNNEL_HA_STARTUP_GRACE_SECS);
    // #6592: seed BOTH halves from ONE view load, exactly as the per-tick
    // refresh does (`refresh_runtime_view`, loop_body/mod.rs). Two separate
    // loads here would let a coordinator publish land between them and seed a
    // brand-new worker with a torn pair — in either orientation — before it
    // has processed a single packet. The CoS `load_full`s below still follow
    // this load per #5166.
    let (runtime_view_epoch, validation, forwarding) = {
        let epoch = shared_runtime.epoch();
        let view = shared_runtime.load();
        (epoch, view.validation(), view.forwarding().clone())
    };
    let (cos_owner_worker_by_queue, cos_owner_worker_epoch) =
        shared_cos_owner_worker_by_queue.load_initial();
    let (cos_owner_live_by_queue, cos_owner_live_epoch) =
        shared_cos_owner_live_by_queue.load_initial();
    let (cos_shared_root_leases, cos_root_leases_epoch) = shared_cos_root_leases.load_initial();
    let (cos_shared_exact_backlogs, cos_exact_backlogs_epoch) =
        shared_cos_exact_backlogs.load_initial();
    let (cos_shared_queue_leases, cos_queue_leases_epoch) = shared_cos_queue_leases.load_initial();
    let (cos_shared_queue_vtime_floors, cos_queue_vtime_floors_epoch) =
        shared_cos_queue_vtime_floors.load_initial();
    let (mirror_targets, mirror_targets_epoch) = shared_mirror_targets.load_initial();
    let mut sessions = SessionTable::new();
    // #4915 + #6311: namespace this worker's session ids so the STABLE session
    // id (`SessionEntry.session_id`, encoded on the RT_FLOW SESSION_CREATE/CLOSE
    // wire) is unique across the node's shared-nothing per-worker session tables
    // AND across the two cluster nodes. The node half is what keeps a peer id
    // adopted verbatim on import (#5212) from colliding with a local id — both
    // nodes run the same worker set with counters that both start at 1.
    sessions.set_session_id_namespace(node_id, worker_id);
    // #18550: the same epoch reader the wheel's SELF-HEAL gate uses
    // (`housekeeping.rs` `epoch_of`, same `rg_epoch_index` mapping), so an
    // import-triggered re-stamp records the activation edge it spends.
    {
        let rg_epochs = Arc::clone(rg_epochs);
        sessions.set_rg_epoch_reader(Arc::new(move |rg| {
            rg_epochs[crate::afxdp::flow_cache::rg_epoch_index(rg)].load(Ordering::Relaxed)
        }));
    }
    let mut screen_state =
        ScreenState::with_shared_syn_cookie_validated(Arc::clone(shared_syn_cookie_validated));
    screen_state.set_syn_cookie_cache_publish_epoch(forwarding.publish_epoch);
    screen_state.update_profiles_with_gens(
        forwarding.screen_profiles.clone(),
        forwarding.syn_cookie_profile_gens.as_ref(),
    );
    // #3082: thread the references-missing-profile set so the screen None
    // branch can WARN (still Pass) for the lenient/HA-sync fail-open.
    screen_state.update_missing_profiles(forwarding.screen_missing_profiles.clone());
    screen_state.update_inert_profiles(forwarding.screen_inert_profiles.clone());
    screen_state.update_syn_cookie_keys(
        forwarding.syn_cookie_master_key.0,
        forwarding.syn_cookie_key_ring.clone(),
    );
    sessions.set_timeouts(forwarding.session_timeouts);
    // #3527: push the per-screened-zone half-open (`syn-flood timeout`)
    // overrides next to `set_timeouts`. Empty in the common case (no zone
    // configures a syn-flood timeout).
    sessions.set_opening_overrides(forwarding.session_opening_overrides.clone());
    // #2134/#11057: enable optional destination-IP accounting only when a
    // screen profile configures a destination session limit. Source-IP counts
    // remain always maintained for the default per-source quota.
    sessions.set_session_limit_active(screen_state.any_session_limit_dst_configured());
    // #18640: HA session sync installs every peer session on every worker of
    // this bring-up set; only the worker this slot designates charges a copy
    // toward the per-source quota, so the node charges each session once.
    sessions.set_session_limit_shard(session_limit_shard.0, session_limit_shard.1);
    let mut bindings = Vec::with_capacity(binding_plans.len());
    // #6245: accumulate EXPLICIT per-slot terminal failures and recovered
    // shared-group fallbacks so the WorkerStartupReport can carry the causal
    // error, not just the survivor set. Empty in the common (all-bound) case.
    let mut binding_failures: Vec<BindingSetupFailure> = Vec::new();
    let mut recovered_fallbacks: Vec<BindingRecoveredFallback> = Vec::new();
    let (private_plans, shared_groups) = partition_binding_plans(binding_plans);
    // #19312: share one stop-aware EBUSY retry budget across every sequential
    // binding this worker creates (private plans, shared-UMEM groups, and
    // shared->private fallbacks) so durable EBUSY across >=2 bindings finishes
    // well inside the 10 s startup readiness barrier and unblocks promptly on
    // `stop`.
    let retry_ctx = BindRetryContext::new(stop, WORKER_EBUSY_RETRY_BUDGET);
    for plan in private_plans {
        if retry_ctx.is_stopped() {
            break;
        }
        let live = plan.live.clone();
        // #6245: capture the slot BEFORE `plan` is moved into the bind call so
        // a failure can be reported explicitly (was lost with the moved plan).
        let _slot = plan.status.slot;
        // #7497: the NIC coordinate, captured at the same moment and for the
        // same reason — `plan` is moved into the bind call below.
        let coord = BindingCoordinate::of(&plan.status);
        match create_private_binding_from_plan(plan, retry_ctx) {
            Ok(binding) => bindings.push(binding),
            Err(err) => {
                // #5143: an in-thread XSK/UMEM bind failure. Continuing past it
                // (rather than aborting the whole worker) is intentional — but
                // the failed binding is NOT pushed into `bindings`, so its slot
                // is ABSENT from the startup readiness report `worker_loop`
                // sends to the `bring_up_workers` barrier. That OMISSION is how
                // the barrier learns this worker came up with a PARTIAL binding
                // set and fails the reconcile closed (HEARTBEAT != READINESS).
                // #6245: ALSO record the failure EXPLICITLY (slot + phase +
                // owned error) so the barrier's fail-closed diagnostic can name
                // the cause instead of inferring it from the missing slot.
                let reason = err.to_string();
                eprintln!("xpf-userspace-dp: private binding creation failed: {reason}");
                live.set_error(reason.clone());
                binding_failures.push(BindingSetupFailure::at(
                    &coord,
                    BindingSetupPhase::Private,
                    reason,
                ));
            }
        }
    }
    for (group_key, plans) in shared_groups {
        if retry_ctx.is_stopped() {
            break;
        }
        match create_shared_binding_group(&group_key, plans, retry_ctx) {
            Ok(mut group_bindings) => bindings.append(&mut group_bindings),
            Err(err) => fallback_shared_group_to_private(
                err,
                retry_ctx,
                &mut bindings,
                &mut binding_failures,
                &mut recovered_fallbacks,
            ),
        }
    }
    bindings.sort_by_key(|binding| (binding.queue_id, binding.ifindex, binding.slot));
    // #1620: install per-worker cold-path calibration into each
    // binding's worker-local counters. The calibration values are
    // shared across all bindings owned by this worker — they reflect
    // the worker thread's pinned core, not the binding identity.
    for binding in bindings.iter_mut() {
        binding.cold_path.ns_per_tsc_q32 = cp_ns_per_tsc_q32;
        binding.cold_path.wrapper_ns_baseline = cp_wrapper_baseline;
        binding.cold_path.clock_source = cp_clock_source;
    }
    // #1621: install the same calibration into the sibling atomics
    // so the first /metrics scrape sees q32 + clock_source even
    // before the first publish-tick fires. install_calibration writes
    // outside the cold_window_gen seqlock (calibration is set-once;
    // readers always observe a consistent value).
    cold_path_atomics.install_calibration(cp_ns_per_tsc_q32, cp_wrapper_baseline, cp_clock_source);
    let binding_lookup = WorkerBindingLookup::from_bindings(&bindings);
    let cos_owner_live_by_tx_ifindex = build_worker_cos_owner_live_by_tx_ifindex(
        bindings
            .iter()
            .map(|binding| (binding.ifindex, binding.live.clone())),
    );
    let cos_fast_interfaces = build_worker_cos_fast_interfaces(
        forwarding.as_ref(),
        worker_id,
        &cos_owner_live_by_tx_ifindex,
        cos_owner_worker_by_queue.as_ref(),
        cos_owner_live_by_queue.as_ref(),
        cos_shared_root_leases.as_ref(),
        cos_shared_exact_backlogs.as_ref(),
        cos_shared_queue_leases.as_ref(),
        cos_shared_queue_vtime_floors.as_ref(),
    );
    for binding in bindings.iter_mut() {
        binding.cos.cos_fast_interfaces = cos_fast_interfaces.clone();
        // #13073: pair every fast-map assignment with the runtime root-lease
        // re-snapshot (no-op while cos_interfaces is still empty; keeps the
        // swap-site invariant total).
        refresh_cos_runtime_shared_root_leases(binding);
    }
    let interrupt_poll_fds = if poll_mode == crate::PollMode::Interrupt {
        bindings
            .iter()
            .map(|binding| libc::pollfd {
                fd: binding.xsk.device.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            })
            .collect::<Vec<_>>()
    } else {
        Vec::new()
    };
    // Cache BPF map FDs — they don't change during the worker's lifetime.
    let session_map = bindings
        .first()
        .map(|binding| binding.bpf_maps.session_map.clone())
        .unwrap_or_else(|| crate::afxdp::bpf_map::SteeringMapRef::unbound());
    let conntrack_v4_fd = bindings
        .first()
        .map(|binding| binding.bpf_maps.conntrack_v4_fd)
        .unwrap_or(-1);
    let conntrack_v6_fd = bindings
        .first()
        .map(|binding| binding.bpf_maps.conntrack_v6_fd)
        .unwrap_or(-1);
    let last_cos_status_ns = monotonic_nanos();
    let mut cos_sojourn_peaks = WorkerCoSSojournPeakState::default();
    publish_worker_cos_statuses(
        &mut bindings,
        forwarding.as_ref(),
        last_cos_status_ns,
        cos_status,
        &mut cos_sojourn_peaks,
    );
    runtime_atomics.set_tid(current_tid());
    // #6245: stable ordering for the startup report — failures by slot,
    // recovered fallbacks by group — so the surfaced diagnostic is
    // deterministic regardless of plan/partition iteration order.
    binding_failures.sort_by_key(|failure| failure.slot);
    recovered_fallbacks.sort_by(|a, b| a.group.cmp(&b.group));
    WorkerLoopSetup {
        ha_startup_grace_until_secs,
        epochs: WorkerSharedEpochs {
            runtime_view: runtime_view_epoch,
            cos_owner_worker: cos_owner_worker_epoch,
            cos_owner_live: cos_owner_live_epoch,
            cos_root_leases: cos_root_leases_epoch,
            cos_exact_backlogs: cos_exact_backlogs_epoch,
            cos_queue_leases: cos_queue_leases_epoch,
            cos_queue_vtime_floors: cos_queue_vtime_floors_epoch,
            mirror_targets: mirror_targets_epoch,
            fabrics: 0,
            wg_uncovered: 0,
            ipsec_queues: 0,
        },
        validation,
        forwarding,
        cos_owner_worker_by_queue,
        cos_owner_live_by_queue,
        cos_shared_root_leases,
        cos_shared_exact_backlogs,
        cos_shared_queue_leases,
        cos_shared_queue_vtime_floors,
        mirror_targets,
        sessions,
        screen_state,
        bindings,
        binding_lookup,
        interrupt_poll_fds,
        session_map,
        conntrack_v4_fd,
        conntrack_v6_fd,
        last_cos_status_ns,
        cos_sojourn_peaks,
        binding_failures,
        recovered_fallbacks,
    }
}

#[cfg(test)]
mod worker_setup_harness {
    use super::*;
    /// The Send-able observations of one `worker_loop_setup` run.
    ///
    /// `WorkerLoopSetup` itself is NOT `Send` — it owns an
    /// `Rc<WorkerUmemInner>` — so it cannot cross the thread boundary and the
    /// facts a cell wants have to be reduced inside the closure rather than
    /// carried out of it.
    pub(super) struct SetupObservation {
        pub(super) binding_failures: usize,
        pub(super) bindings: usize,
        pub(super) elapsed_ns: u64,
        pub(super) returned_at_ns: u64,
        /// #18550: the session table's epoch reader for RG 1 and for the
        /// node-level fallback (RG 0), read back from the REAL setup.
        pub(super) rg_epoch_rg1: Option<u32>,
        pub(super) rg_epoch_rg0: Option<u32>,
        /// #18640: the session table's per-source quota shard, read back from
        /// the REAL setup.
        pub(super) session_limit_shard: (u32, u32),
        /// #19241: true iff the worker's `ScreenState` shares the exact
        /// coordinator `Arc<SynCookieValidatedCache>` passed into setup.
        pub(super) syn_cookie_validated_shared: bool,
        /// #19241: the zone profile generation and forwarding publish epoch
        /// applied by `worker_loop_setup` to `ScreenState`.
        pub(super) untrust_syn_cookie_profile_gen: u64,
        pub(super) syn_cookie_cache_publish_epoch: u64,
    }

    /// Drive the REAL `worker_loop_setup`.
    ///
    /// WHY THIS EXISTS. Until now `worker_loop` and `worker_loop_setup` had NO
    /// test callers anywhere in the tree — they were reachable only from
    /// `reconcile/bringup.rs`, and the spawn seams that exercise the #5143
    /// readiness barrier substitute STUB threads rather than the real body. So
    /// every cell over this code was green BY CONSTRUCTION rather than by
    /// coverage: a mutation that deleted a load-bearing line from worker setup
    /// passed the entire suite, because nothing ran it.
    ///
    /// Runs on its OWN thread, deliberately. `worker_loop_setup` opens with
    /// `pin_current_thread(worker_id)`, and pinning a cargo test thread would
    /// outlive the cell and follow whatever test that thread is reused for.
    /// Spawning also matches production, where setup always runs on a freshly
    /// spawned worker.
    pub(super) fn drive_worker_setup(binding_plans: Vec<BindingPlan>) -> SetupObservation {
        drive_worker_setup_with_shard(binding_plans, (0, 1))
    }

    /// `drive_worker_setup` with an explicit #18640 quota shard.
    pub(super) fn drive_worker_setup_with_shard(
        binding_plans: Vec<BindingPlan>,
        session_limit_shard: (u32, u32),
    ) -> SetupObservation {
        drive_worker_setup_with_shard_and_stop(binding_plans, session_limit_shard, false)
    }

    pub(super) fn drive_worker_setup_with_shard_and_stop(
        binding_plans: Vec<BindingPlan>,
        session_limit_shard: (u32, u32),
        stop_signalled: bool,
    ) -> SetupObservation {
        let shared_syn_cookie_validated = Arc::new(crate::screen::SynCookieValidatedCache::default());
        drive_worker_setup_with_forwarding_and_stop(
            binding_plans,
            session_limit_shard,
            shared_syn_cookie_validated,
            Arc::new(ForwardingState::default()),
            stop_signalled,
        )
    }

    pub(super) fn drive_worker_setup_with_shared_cache(
        binding_plans: Vec<BindingPlan>,
        session_limit_shard: (u32, u32),
        shared_syn_cookie_validated: Arc<crate::screen::SynCookieValidatedCache>,
    ) -> SetupObservation {
        drive_worker_setup_with_forwarding(
            binding_plans,
            session_limit_shard,
            shared_syn_cookie_validated,
            Arc::new(ForwardingState::default()),
        )
    }

    pub(super) fn drive_worker_setup_with_forwarding(
        binding_plans: Vec<BindingPlan>,
        session_limit_shard: (u32, u32),
        shared_syn_cookie_validated: Arc<crate::screen::SynCookieValidatedCache>,
        forwarding: Arc<ForwardingState>,
    ) -> SetupObservation {
        drive_worker_setup_with_forwarding_and_stop(
            binding_plans,
            session_limit_shard,
            shared_syn_cookie_validated,
            forwarding,
            false,
        )
    }

    fn drive_worker_setup_with_forwarding_and_stop(
        binding_plans: Vec<BindingPlan>,
        session_limit_shard: (u32, u32),
        shared_syn_cookie_validated: Arc<crate::screen::SynCookieValidatedCache>,
        forwarding: Arc<ForwardingState>,
        stop_signalled: bool,
    ) -> SetupObservation {
        // DO NOT "simplify" this to an inline call. `worker_loop_setup` opens
        // with `pin_current_thread(worker_id)`, so calling it on the cargo test
        // thread PINS that thread — and the pin outlives this cell and follows
        // the thread into whatever test the runner reuses it for. The symptom
        // would be an unrelated timing flake, weeks later, in a file with no
        // connection to this one. Spawning also matches production, where setup
        // always runs on a freshly spawned worker.
        std::thread::spawn(move || {
            let t0 = crate::afxdp::monotonic_nanos();
            let runtime = RuntimeViewChannel::default();
            runtime.publish_for_test(ValidationState::default(), forwarding);
            let shared_runtime = runtime.reader();
            let owner_worker_by_queue = EpochArcSwap::from_pointee(BTreeMap::new());
            let owner_live_by_queue = EpochArcSwap::from_pointee(BTreeMap::new());
            let root_leases = EpochArcSwap::from_pointee(BTreeMap::new());
            let exact_backlogs = EpochArcSwap::from_pointee(BTreeMap::new());
            let queue_leases = EpochArcSwap::from_pointee(BTreeMap::new());
            let queue_vtime_floors = EpochArcSwap::from_pointee(BTreeMap::new());
            let mirror_targets = EpochArcSwap::from_pointee(MirrorTargetMap::default());
            let cos_status = WorkerCoSStatusSlot::new();
            let runtime_atomics = crate::afxdp::worker_runtime::WorkerRuntimeAtomics::new();
            let cold_path_atomics = crate::afxdp::cold_path_hist::WorkerColdPathAtomics::new();
            let rg_epochs: Arc<[AtomicU32; MAX_RG_EPOCHS]> =
                Arc::new(std::array::from_fn(|_| AtomicU32::new(0)));
            let stop = AtomicBool::new(stop_signalled);
            rg_epochs[0].store(RG0_EPOCH_18550, Ordering::Relaxed);
            rg_epochs[1].store(RG1_EPOCH_18550, Ordering::Relaxed);
            let setup = worker_loop_setup(
                0,
                0,
                binding_plans,
                &shared_runtime,
                &owner_worker_by_queue,
                &owner_live_by_queue,
                &root_leases,
                &exact_backlogs,
                &queue_leases,
                &queue_vtime_floors,
                &mirror_targets,
                crate::PollMode::Interrupt,
                &cos_status,
                &runtime_atomics,
                &cold_path_atomics,
                &rg_epochs,
                session_limit_shard,
                &stop,
                &shared_syn_cookie_validated,
            );
            let returned_at_ns = crate::afxdp::monotonic_nanos();
            SetupObservation {
                binding_failures: setup.binding_failures.len(),
                bindings: setup.bindings.len(),
                elapsed_ns: returned_at_ns - t0,
                returned_at_ns,
                rg_epoch_rg1: setup.sessions.current_rg_epoch(1),
                rg_epoch_rg0: setup.sessions.current_rg_epoch(0),
                session_limit_shard: setup.sessions.session_limit_shard(),
                syn_cookie_validated_shared: Arc::ptr_eq(
                    setup.screen_state.syn_cookie_validated_cache(),
                    &shared_syn_cookie_validated,
                ),
                untrust_syn_cookie_profile_gen: setup
                    .screen_state
                    .syn_cookie_profile_gen_for_test("untrust"),
                syn_cookie_cache_publish_epoch: setup
                    .screen_state
                    .syn_cookie_cache_publish_epoch_for_test(),
            }
        })
        .join()
        .expect("worker setup thread")
    }

    /// One private-UMEM plan with closed (-1) map fds on a nonexistent ifindex,
    /// so the real bind is ATTEMPTED and fails.
    pub(super) fn unbindable_plan() -> BindingPlan {
        BindingPlan {
            status: BindingStatus {
                slot: 0,
                ifindex: 999_000,
                queue_id: 0,
                ..BindingStatus::default()
            },
            live: Arc::new(BindingLiveState::new()),
            xsk_map_fd: -1,
            heartbeat_map_fd: -1,
            session_map: crate::afxdp::bpf_map::SteeringMapRef::unbound(),
            conntrack_v4_fd: -1,
            conntrack_v6_fd: -1,
            ring_entries: 256,
            bind_strategy: AfXdpBindStrategy::UmemOwnerSocket,
            poll_mode: crate::PollMode::Interrupt,
            shared_umem: SharedUmemBindingPlan::private(),
        }
    }

    /// THE POSITIVE CONTROL FOR THE HARNESS ITSELF, and the reason this file
    /// is worth landing on its own.
    ///
    /// A harness that ran `worker_loop_setup` but returned before the bind
    /// partition would look exactly like coverage while testing nothing — which
    /// is the failure mode the existing stub-thread seams already have. So
    /// assert something ONLY the real body produces: an explicit per-slot
    /// `BindingSetupFailure` for a plan whose map fds are all closed.
    ///
    /// If this ever goes empty, the harness stopped reaching the bind and every
    /// future cell built on it is vacuous.
    /// #18640: the worker's session table takes the (rank, width) its launch
    /// plan carries, so a fanned-out HA copy charges the per-source quota on
    /// one worker of the node only. Fails if setup stops applying it.
    #[test]
    fn worker_setup_applies_the_session_limit_shard_18640() {
        let setup = drive_worker_setup_with_shard(vec![unbindable_plan()], (2, 6));
        assert_eq!(setup.session_limit_shard, (2, 6));
    }

    /// #19241: the real worker setup wires `ScreenState` to the coordinator's
    /// shared `Arc<SynCookieValidatedCache>` and applies the published
    /// `ForwardingState`'s `publish_epoch` and authoritative per-zone
    /// `syn_cookie_profile_gens`.
    #[test]
    fn worker_setup_wires_shared_syn_cookie_validated_cache_19241() {
        let shared = Arc::new(crate::screen::SynCookieValidatedCache::default());
        let mut fw = ForwardingState::default();
        fw.publish_epoch = 7;
        let mut profile = crate::screen::ScreenProfile::default();
        profile.syn_cookie = true;
        profile.syn_flood_threshold = 10;
        fw.screen_profiles.insert("untrust".to_string(), profile);
        let mut gens = rustc_hash::FxHashMap::default();
        gens.insert("untrust".to_string(), 42u64);
        fw.syn_cookie_profile_gens = Arc::new(gens);
        fw.syn_cookie_master_key =
            crate::afxdp::types::forwarding::SynCookieMasterKey(Some([0x55u8; 16]));
        let fw = Arc::new(fw);

        let w0 = drive_worker_setup_with_forwarding(
            Vec::new(),
            (0, 2),
            Arc::clone(&shared),
            Arc::clone(&fw),
        );
        let w1 = drive_worker_setup_with_forwarding(
            Vec::new(),
            (1, 2),
            Arc::clone(&shared),
            fw,
        );
        assert!(
            w0.syn_cookie_validated_shared && w1.syn_cookie_validated_shared,
            "both workers must share the coordinator's SynCookieValidatedCache"
        );
        assert_eq!(w0.untrust_syn_cookie_profile_gen, 42);
        assert_eq!(w1.untrust_syn_cookie_profile_gen, 42);
        assert_eq!(w0.syn_cookie_cache_publish_epoch, 7);
        assert_eq!(w1.syn_cookie_cache_publish_epoch, 7);
    }

    #[test]
    fn the_harness_reaches_the_real_bind_path() {
        let setup = drive_worker_setup(vec![unbindable_plan()]);
        assert!(
            setup.binding_failures > 0,
            "the harness returned with NO per-slot binding failure for a plan \
             whose map fds are all -1. The real body records an explicit \
             BindingSetupFailure for such a slot, so an empty list means setup \
             returned before the bind partition and this harness is not \
             reaching the code it claims to"
        );
        assert_eq!(
            setup.bindings, 0,
            "an unbindable plan produced a live binding, so the fixture is not \
             exercising the failure path it was built for"
        );
    }

    const RG0_EPOCH_18550: u32 = 5;
    const RG1_EPOCH_18550: u32 = 7;

    /// #18550: the real setup wires the session table's RG-epoch reader to the
    /// coordinator's `rg_epochs`, with the wheel's index mapping (RG 0 is the
    /// node-level edge). Without the wiring, `restamp_lapsed_peer_synced` cannot
    /// spend the activation edge and a revived dead row gets a second idle
    /// window from SELF-HEAL.
    #[test]
    fn setup_wires_session_rg_epoch_reader_18550() {
        let setup = drive_worker_setup(Vec::new());
        assert_eq!(setup.rg_epoch_rg1, Some(RG1_EPOCH_18550));
        assert_eq!(setup.rg_epoch_rg0, Some(RG0_EPOCH_18550));
    }

    /// The complement: with NOTHING to bind, setup still completes and reports
    /// neither a binding nor a failure.
    ///
    /// Without this the control above cannot distinguish "the bind path ran and
    /// failed" from "the bind path fails for everything, including nothing" —
    /// a body that pushed a failure unconditionally would satisfy it.
    #[test]
    fn the_harness_reports_no_failure_when_there_is_nothing_to_bind() {
        let setup = drive_worker_setup(Vec::new());
        assert_eq!(
            setup.binding_failures, 0,
            "setup reported a per-slot binding failure with NO plans to bind, \
             so the failure list is not attributable to a slot"
        );
        assert_eq!(setup.bindings, 0, "no plans must produce no bindings");
        assert!(
            setup.returned_at_ns >= setup.elapsed_ns,
            "monotonic clock sanity"
        );
    }

    /// #19312: once worker `stop` is signalled, `worker_loop_setup` must break
    /// out of its sequential binding loops immediately rather than continuing
    /// to allocate UMEMs and enter new bind ladders while `stop_and_clear` is
    /// waiting on `join.join()`.
    #[test]
    fn worker_setup_skips_binds_when_stop_already_set_19312() {
        let setup = drive_worker_setup_with_shard_and_stop(
            vec![unbindable_plan(), unbindable_plan()],
            (0, 1),
            true,
        );
        assert_eq!(
            setup.bindings, 0,
            "a stopped worker setup must not create bindings"
        );
        assert_eq!(
            setup.binding_failures, 0,
            "a worker stopped before binding must break before attempting plans"
        );
    }

    /// #19312: if worker stop fires after a shared-UMEM group fails with EBUSY
    /// (before private fallback runs), `fallback_shared_group_to_private` must
    /// skip private UMEM allocation/binds AND preserve the shared group's EBUSY
    /// reason in `binding_failures` rather than dropping it or reporting
    /// `recovered_fallbacks`.
    #[test]
    fn shared_group_fallback_preserves_ebusy_and_skips_binds_on_stop_19312() {
        let stop = AtomicBool::new(true);
        let retry_ctx = BindRetryContext::new(&stop, WORKER_EBUSY_RETRY_BUDGET);
        let mut plan1 = unbindable_plan();
        plan1.status.slot = 1;
        let mut plan2 = unbindable_plan();
        plan2.status.slot = 2;
        let err = SharedGroupBindError::new(
            "mlx5:0000:01:00.0",
            vec![plan1, plan2],
            "libxdp shared-owner bind(flags=0x0004): Device or resource busy".to_string(),
        );
        let mut bindings = Vec::new();
        let mut binding_failures = Vec::new();
        let mut recovered_fallbacks = Vec::new();

        fallback_shared_group_to_private(
            err,
            retry_ctx,
            &mut bindings,
            &mut binding_failures,
            &mut recovered_fallbacks,
        );

        assert!(bindings.is_empty(), "stopped fallback must bind nothing");
        assert!(
            recovered_fallbacks.is_empty(),
            "stopped fallback must not be marked recovered"
        );
        assert_eq!(
            binding_failures.len(),
            2,
            "stopped fallback must preserve the shared-group failure cause across every remaining member without attempting binds"
        );
        for (idx, expected_slot) in [1u32, 2].into_iter().enumerate() {
            assert_eq!(binding_failures[idx].slot, expected_slot);
            assert_eq!(
                binding_failures[idx].phase,
                BindingSetupPhase::SharedFallback
            );
            assert!(
                binding_failures[idx]
                    .reason
                    .contains("Device or resource busy"),
                "fallback failure on slot {expected_slot} must preserve EBUSY cause, got {:?}",
                binding_failures[idx].reason
            );
        }
    }

    /// #19312: if private fallback fails with a non-EBUSY error (e.g. UMEM
    /// allocation, ifindex lookup, or mid-fallback worker stop) after a
    /// shared-UMEM group failed with EBUSY, the recorded failure must still
    /// retain the shared group's EBUSY `reason`.
    #[test]
    fn shared_group_fallback_preserves_shared_ebusy_when_private_fails_non_ebusy_19312() {
        let stop = AtomicBool::new(false);
        let retry_ctx = BindRetryContext::new(&stop, WORKER_EBUSY_RETRY_BUDGET);
        let mut plan = unbindable_plan();
        plan.status.slot = 7;
        let err = SharedGroupBindError::new(
            "mlx5:0000:01:00.0",
            vec![plan],
            "libxdp shared-owner bind(flags=0x0004): Device or resource busy".to_string(),
        );
        let mut bindings = Vec::new();
        let mut binding_failures = Vec::new();
        let mut recovered_fallbacks = Vec::new();

        fallback_shared_group_to_private(
            err,
            retry_ctx,
            &mut bindings,
            &mut binding_failures,
            &mut recovered_fallbacks,
        );

        assert!(bindings.is_empty());
        assert!(recovered_fallbacks.is_empty());
        assert_eq!(binding_failures.len(), 1);
        assert_eq!(binding_failures[0].slot, 7);
        assert!(
            binding_failures[0]
                .reason
                .contains("Device or resource busy"),
            "non-EBUSY private fallback failure must retain shared UMEM EBUSY cause, got {:?}",
            binding_failures[0].reason
        );
    }
}
