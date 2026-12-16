// BindingWorker per-poll lifecycle (Issue 73 step 2). The function
// `poll_binding` was the central RX/TX orchestrator extracted from
// the root afxdp/mod.rs. It is called once per BindingWorker per
// worker-loop iteration from worker/mod.rs::worker_loop().
//
// `use super::*;` brings every type, helper, and sibling-submodule
// item from worker/mod.rs into scope (which itself does
// `use super::*;` to pull from afxdp/mod.rs). Pure relocation —
// no production logic touched.

use super::*;
use crate::afxdp::poll_descriptor::poll_binding_process_descriptor_in_view;

// Pins the invariant that `poll_binding` relies on: the RX batch loop
// must run at least once. Cheap compile-time guard.
const _: () = assert!(MAX_RX_BATCHES_PER_POLL >= 1);

/// #18560: the view a batch runs under. With parked packets it is the
/// retained view matching the first parked stamp (its tables and its
/// validation); with none, or when that view has expired, the current pair.
pub(in crate::afxdp) fn held_pass_view<'a>(
    view_held: &[(XdpDesc, UserspaceDpMeta)],
    prev_views: &'a crate::afxdp::PrevViews,
    now_ns: u64,
    forwarding: &'a ForwardingState,
    validation: ValidationState,
) -> (Option<usize>, &'a ForwardingState, ValidationState) {
    let held_view = view_held.first().and_then(|(_, meta)| {
        prev_views.find(meta.config_generation, meta.fib_generation, now_ns)
    });
    match held_view.and_then(|index| prev_views.get(index)) {
        Some(view) => (held_view, view.forwarding.as_ref(), view.validation),
        None => (None, forwarding, validation),
    }
}

/// #19536: fold this worker thread's coalesced per-zone traffic and flood
/// deltas through `forwarding`'s own `ZoneSlotCaches`.
#[inline]
pub(in crate::afxdp) fn flush_pending_zone_and_flood_counters(forwarding: &ForwardingState) {
    crate::afxdp::zone_counters::flush_recorded_zone_counters(
        &forwarding.zone_counter_store,
        &forwarding.zone_counter_slot_map,
        &forwarding.zone_counter_caches,
    );
    crate::afxdp::flood_counters::flush_recorded_flood_counters(
        &forwarding.flood_counter_store,
        &forwarding.flood_counter_slot_map,
        &forwarding.flood_counter_caches,
    );
}

/// #19536: before entering a `#18560` held pass under a rotated retained view
/// (`!std::ptr::eq(pass_forwarding, current_forwarding)`), flush any pending
/// thread-local zone/flood deltas accumulated by earlier ordinary passes in
/// this worker tick (earlier bindings or earlier batches in `poll_binding`)
/// through `current_forwarding`'s caches. Without this, the held pass's own
/// exit flush would fold those ordinary-pass slots through `pass_forwarding`'s
/// older slot caches (or mix two incompatible slot numberings in TLS).
///
/// When `std::ptr::eq(pass_forwarding, current_forwarding)` (validation-only
/// FIB bumps or expired-view fallback), both passes share the exact same
/// `ZoneSlotMap` and `ZoneSlotCaches`, so no pre-flush is needed.
#[inline]
pub(in crate::afxdp) fn flush_current_view_counters_before_held_pass(
    current_forwarding: &ForwardingState,
    pass_forwarding: &ForwardingState,
) {
    if !std::ptr::eq(pass_forwarding, current_forwarding) {
        flush_pending_zone_and_flood_counters(current_forwarding);
    }
}

/// #19311: total TX-side frame backlog holding frames from `binding`:
/// pre-CoS local/prepared staging lists plus RX fill frames of `binding.slot`
/// currently pinned inside CoS queues across all bindings sharing `binding.umem`.
///
/// Because CoS admission caps `cos_pinned_fill_frames(binding.slot)` at
/// `rx_fill_frames / 2` (`== ring_entries`), while `max_pending_tx` is
/// `2 * ring_entries`, CoS backlog alone never pauses RX polling (preventing
/// cross-class head-of-line blocking of strict-high / control traffic), while
/// combined pre-CoS + CoS pressure still triggers backpressure before the RX
/// fill ring empties.
#[inline]
pub(in crate::afxdp) fn rx_backpressure_backlog(binding: &BindingWorker) -> usize {
    binding.tx_pipeline.pending_tx_local.len()
        + binding.tx_pipeline.pending_tx_prepared.len()
        + binding.umem.cos_pinned_fill_frames(binding.slot) as usize
}

pub(super) fn poll_binding(
    binding_index: usize,
    bindings: &mut [BindingWorker],
    binding_lookup: &WorkerBindingLookup,
    mirror_targets: &MirrorTargetMap,
    sessions: &mut SessionTable,
    screen: &mut ScreenState,
    validation: &mut ValidationState,
    now_ns: u64,
    now_secs: u64,
    ha_startup_grace_until_secs: u64,
    forwarding: &Arc<ForwardingState>,
    ha_runtime: &mut Arc<BTreeMap<i32, HAGroupRuntime>>,
    cached_ha_epoch: &mut u64,
    cached_forwarding_active_rgs: &mut ForwardingActiveRgs,
    cached_forwarding_active_secs: &mut u64,
    ha_state_fresh: &Arc<EpochArcSwap<BTreeMap<i32, HAGroupRuntime>>>,
    dynamic_neighbors: &Arc<ShardedNeighborMap>,
    pptp_control: &Arc<crate::session::pptp_control::PptpControlInbox>,
    neighbor_resolver: Option<&Arc<NeighborResolver>>,
    shared_sessions: &Arc<crate::afxdp::shared_ops::ShardedSharedSessions>,
    shared_nat_sessions: &Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    shared_forward_wire_sessions: &Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    shared_owner_rg_indexes: &SharedSessionOwnerRgIndexes,
    ike_exchanges: &crate::afxdp::forwarding::SharedIkeExchangeTable,
    slow_path: Option<&Arc<SlowPathReinjector>>,
    event_stream: Option<&crate::event_stream::EventStreamWorkerHandle>,
    local_tunnel_deliveries: &Arc<ArcSwap<BTreeMap<i32, LocalTunnelDelivery>>>,
    recent_exceptions: &Arc<Mutex<ExceptionEventRing>>,
    _recent_session_deltas: &Arc<Mutex<VecDeque<SessionDeltaInfo>>>,
    last_resolution: &Arc<Mutex<Option<ResolutionEvent>>>,
    peer_worker_commands: &[Arc<crate::afxdp::WorkerCommandQueue>],
    worker_id: u32,
    worker_commands_by_id: &WorkerCommandQueues,
    shared_recycles: &mut Vec<(u32, u64)>,
    conntrack_v4_fd: c_int,
    conntrack_v6_fd: c_int,
    dbg: &mut DebugPollCounters,
    rg_epochs: &[AtomicU32; MAX_RG_EPOCHS],
    cold_path_sample_mask: u64,
    injected_packet: Option<(Vec<u8>, UserspaceDpMeta)>,
    // #18560: the forwarding views this worker has left (matched-view grace).
    prev_views: &mut crate::afxdp::PrevViews,
    // #19059: read-only view handle for eager validation-only FIB adoption.
    shared_runtime: &RuntimeViewReader,
    // Actual packet-processing work flag (excludes passive waiting on
    // `binding_has_pending_tx_work` so parked CoS queues / in-flight TX
    // completions do not inflate the CPU-saturation duty cycle).
    did_real_work: &mut bool,
    observability: &crate::afxdp::ObservabilityHub,
) -> bool {
    let (left, rest) = bindings.split_at_mut(binding_index);
    let Some((binding, right)) = rest.split_first_mut() else {
        return false;
    };
    // #16184: mint the owned UMEM-area handle BEFORE `binding` is
    // handed out mutably below. The handle is an `Rc<WorkerUmemInner>`
    // clone, so it keeps the mmap'd area alive independently of the
    // `&mut BindingWorker` borrows the poll helpers take; every
    // reborrow on this path goes through `area.area()`. The only
    // `&mut Umem` escape hatch (`WorkerUmem::umem_mut`, a `RefCell`
    // borrow — #15730) runs solely at bind time, never while
    // polling, so those shared reborrows cannot alias it.
    // #16217 (ownership lag): authoritative RG forwarding-active set
    // epoch-gated from the coordinator snapshot for THIS poll -- any
    // coordinator update between bindings bumps the epoch and refreshes
    // immediately (zero lag), while steady-state polls execute one L1 load
    // with zero ArcSwap::load() and zero BTreeMap walk.
    if let Some(new_ha) = ha_state_fresh.load_if_epoch_changed(cached_ha_epoch) {
        *ha_runtime = new_ha;
        *cached_forwarding_active_secs = u64::MAX;
    }
    if *cached_forwarding_active_secs != now_secs {
        *cached_forwarding_active_rgs = ha_runtime
            .iter()
            .filter(|(_, g)| g.is_forwarding_active(now_secs))
            .map(|(rg, _)| *rg)
            .collect();
        *cached_forwarding_active_secs = now_secs;
    }
    let ha_state: &BTreeMap<i32, HAGroupRuntime> = ha_runtime.as_ref();
    let forwarding_active_rgs: &ForwardingActiveRgs = &*cached_forwarding_active_rgs;
    maybe_touch_heartbeat(binding, now_ns);
    let tx_outcome = crate::afxdp::tx::drain::drain_pending_tx_with_work(
        binding,
        now_ns,
        shared_recycles,
        forwarding,
        worker_id,
        worker_commands_by_id,
    );
    apply_shared_recycles(
        left,
        binding_index,
        binding,
        right,
        binding_lookup,
        shared_recycles,
    );
    let fill_work = drain_pending_fill(binding, now_ns);
    let mut did_work = tx_outcome.keep_polling || fill_work;
    let mut local_real_work = tx_outcome.did_real_work || fill_work;
    binding.telemetry.dbg_poll_cycles += 1;
    // Zero-cost empty-RX fast path: avoid zeroing 816 B `BatchCounters` and
    // cloning/dropping `UmemAreaHandle` (`Rc<WorkerUmemInner>`) on empty RX
    // polls. Only allocate/mint them if `pending_neigh` is non-empty or when
    // entering the non-empty RX/backpressure path below.
    if rx_backpressure_backlog(binding) < binding.tx_pipeline.max_pending_tx
        && binding.xsk.rx.available() == 0
        && binding.view_held.is_empty()
        && injected_packet.is_none()
        && !crate::afxdp::loopback_pair::has_worker_loopback_reinject()
        && binding.pending_pmech_reverse.is_empty()
    {
        if cfg!(feature = "debug-log") {
            binding.telemetry.dbg_fill_pending = binding.xsk.device.pending();
            binding.telemetry.dbg_device_avail = binding.xsk.device.available();
        }
        binding.telemetry.dbg_rx_empty += 1;
        maybe_wake_rx(binding, false, now_ns);
        if !binding.pending_neigh.is_empty() {
            let area = UmemAreaHandle::from_umem(&binding.umem);
            let mut counters = BatchCounters::default();
            retry_pending_neigh_with_sessions(
                binding,
                left,
                binding_index,
                right,
                binding_lookup,
                mirror_targets,
                forwarding,
                dynamic_neighbors,
                neighbor_resolver,
                now_ns,
                area.area(),
                shared_recycles,
                event_stream,
                &mut counters,
                recent_exceptions,
                dbg,
                Some(&*sessions),
            );
            counters.flush(&binding.live);
        }
        binding
            .neigh_probe_budget
            .flush_drops_to(neighbor_resolver.map(Arc::as_ref));
        update_binding_idle_debug_state(binding, now_ns);
        *did_real_work |= local_real_work;
        return did_work;
    }
    let area = UmemAreaHandle::from_umem(&binding.umem);
    let mut counters = BatchCounters::default();
    let mut injected_packet = injected_packet;
    let mut ident: Option<BindingIdentity> = None;
    let (max_rx_batches, rx_batch_cap) =
        cos_rx_poll_limits(!forwarding.cos.interfaces.is_empty());
    let mut rx_budget = RxPollPassBudget::new(max_rx_batches);
    while rx_budget.can_continue() {
        // Backpressure: skip RX when TX queues (including CoS-pinned fill
        // frames for this ingress slot, #19311) are heavily loaded to prevent
        // fill ring exhaustion. The NIC holds packets until we refill (#201).
        let tx_backlog = rx_backpressure_backlog(binding);
        if tx_backlog >= binding.tx_pipeline.max_pending_tx && injected_packet.is_none() {
            binding.telemetry.dbg_backpressure += 1;
            // Try to drain TX first — completions free frames for both TX and fill.
            let bp_tx = crate::afxdp::tx::drain::drain_pending_tx_with_work(
                binding,
                now_ns,
                shared_recycles,
                forwarding,
                worker_id,
                worker_commands_by_id,
            );
            apply_shared_recycles(
                left,
                binding_index,
                binding,
                right,
                binding_lookup,
                shared_recycles,
            );
            // Critical: drain fill ring even under backpressure so the NIC can
            // still receive packets. With no free fill-ring frames, mlx5 cannot
            // post RX WQEs: it counts `rx_xsk_buff_alloc_err` and drops the
            // incoming packets (see `maybe_wake_rx` in `tx/rings.rs`). There is
            // no fallback to the regular RQ in upstream v6.18 (#9695).
            let bp_fill = drain_pending_fill(binding, now_ns);
            local_real_work |= bp_tx.did_real_work || bp_fill;
            counters.flush(&binding.live);
            update_binding_debug_state(binding);
            *did_real_work |= local_real_work;
            return did_work;
        }

        let raw_avail = binding.xsk.rx.available();
        let available = raw_avail.min(rx_batch_cap);
        if raw_avail > 0 && !binding.bind_meta.xsk_rx_confirmed {
            binding.bind_meta.xsk_rx_confirmed = true;
        }
        // #18560: packets an earlier batch parked (stamped with a forwarding
        // view this worker has left) run first, in a held pass under that
        // view's tables and validation. No RX is read in that batch.
        let shape = crate::afxdp::BatchShape::for_binding(binding.view_held.len(), available);
        let held_pass = shape.held_pass;
        let available = shape.available;
        if cfg!(feature = "debug-log") {
            if raw_avail > 0 {
                binding.telemetry.dbg_rx_avail_nonzero += 1;
                if raw_avail > binding.telemetry.dbg_rx_avail_max {
                    binding.telemetry.dbg_rx_avail_max = raw_avail;
                }
            }
            // Ring diagnostics are only consumed by debug-log summaries.
            binding.telemetry.dbg_fill_pending = binding.xsk.device.pending();
            binding.telemetry.dbg_device_avail = binding.xsk.device.available();
        }
        if available == 0
            && !held_pass
            && injected_packet.is_none()
            && !crate::afxdp::loopback_pair::has_worker_loopback_reinject()
            && binding.pending_pmech_reverse.is_empty()
        {
            binding.telemetry.dbg_rx_empty += 1;
            maybe_wake_rx(binding, false, now_ns);
            // Check pending neighbor buffer even when RX is empty.
            // Without this, buffered SYN packets wait until the next
            // RX packet arrives (TCP retransmit ~1s) instead of being
            // retried as soon as the netlink monitor resolves ARP.
            retry_pending_neigh_with_sessions(
                binding,
                left,
                binding_index,
                right,
                binding_lookup,
                mirror_targets,
                forwarding,
                dynamic_neighbors,
                neighbor_resolver,
                now_ns,
                area.area(),
                shared_recycles,
                event_stream,
                &mut counters,
                recent_exceptions,
                dbg,
                Some(&*sessions),
            );
            binding
                .neigh_probe_budget
                .flush_drops_to(neighbor_resolver.map(Arc::as_ref));
            counters.flush(&binding.live);
            update_binding_idle_debug_state(binding, now_ns);
            *did_real_work |= local_real_work;
            return did_work;
        }
        binding.timers.empty_rx_polls = 0;
        if ident.is_none() {
            ident = Some(binding.identity());
        }
        let ident = ident
            .as_ref()
            .expect("identity initialized for RX work or PMech replay");
        let had_injected_packet = injected_packet.is_some();
        let pending_pmech_before = binding.pending_pmech_reverse.len();

        // #945: WorkerContext groups the shared/passed-through references
        // (interior mutability via locks is preserved). TelemetryContext
        // groups the two mutable counter sinks. Named-field shorthand
        // ensures the compiler verifies field name == local-variable
        // name; any swap of two shared-typed fields would require
        // renaming a local elsewhere and break compilation.
        // #18560: the held pass's view. An expired view (or a parked packet
        // whose view is gone) falls back to the current one, which then drops
        // the packet as a generation mismatch, as before.
        // #19059: ordinary passes borrow `forwarding` (not `prev_views`) for
        // `WorkerContext`, leaving `prev_views` and `validation` mutably
        // available for eager validation-only FIB adoption.
        let mut telemetry = TelemetryContext {
            dbg,
            counters: &mut counters,
        };
        let injected_for_pass = if shape.take_injected { injected_packet.take() } else { None };
        if held_pass {
            let (held_view, pass_forwarding, pass_validation) =
                held_pass_view(&binding.view_held, prev_views, now_ns, forwarding, *validation);
            flush_current_view_counters_before_held_pass(forwarding.as_ref(), pass_forwarding);
            let pass = crate::afxdp::PassView {
                prev_views: (!prev_views.is_empty()).then_some(&*prev_views),
                held_pass: true,
                view: held_view,
            };
            let worker_ctx = WorkerContext {
                ident,
                binding_lookup,
                mirror_targets,
                forwarding: pass_forwarding,
                ha_state,
                forwarding_active_rgs,
                dynamic_neighbors,
                pptp_control,
                neighbor_resolver,
                shared_sessions,
                shared_nat_sessions,
                shared_forward_wire_sessions,
                shared_owner_rg_indexes,
                ike_exchanges,
                slow_path,
                event_stream,
                local_tunnel_deliveries,
                recent_exceptions,
                last_resolution,
                peer_worker_commands,
                worker_commands_by_id,
                rg_epochs,
                cold_path_sample_mask,
            };
            poll_binding_process_descriptor_in_view(
                binding,
                binding_index,
                left,
                right,
                &area,
                available,
                injected_for_pass,
                sessions,
                screen,
                pass_validation,
                now_ns,
                now_secs,
                ha_startup_grace_until_secs,
                worker_id,
                conntrack_v4_fd,
                conntrack_v6_fd,
                &worker_ctx,
                &mut telemetry,
                pass,
                None,
                Some(observability),
            );
        } else {
            let pass_validation = *validation;
            let pass = crate::afxdp::PassView {
                prev_views: None,
                held_pass: false,
                view: None,
            };
            let eager_fib = crate::afxdp::EagerFibAdoption {
                forwarding,
                shared_runtime,
                validation,
                prev_views,
            };
            let worker_ctx = WorkerContext {
                ident,
                binding_lookup,
                mirror_targets,
                forwarding: forwarding.as_ref(),
                ha_state,
                forwarding_active_rgs,
                dynamic_neighbors,
                pptp_control,
                neighbor_resolver,
                shared_sessions,
                shared_nat_sessions,
                shared_forward_wire_sessions,
                shared_owner_rg_indexes,
                ike_exchanges,
                slow_path,
                event_stream,
                local_tunnel_deliveries,
                recent_exceptions,
                last_resolution,
                peer_worker_commands,
                worker_commands_by_id,
                rg_epochs,
                cold_path_sample_mask,
            };
            poll_binding_process_descriptor_in_view(
                binding,
                binding_index,
                left,
                right,
                &area,
                available,
                injected_for_pass,
                sessions,
                screen,
                pass_validation,
                now_ns,
                now_secs,
                ha_startup_grace_until_secs,
                worker_id,
                conntrack_v4_fd,
                conntrack_v6_fd,
                &worker_ctx,
                &mut telemetry,
                pass,
                Some(eager_fib),
                Some(observability),
            );
        }
        if available == 0 {
            let pmech_drained = binding.pending_pmech_reverse.len() < pending_pmech_before;
            did_work |= pmech_drained;
            local_real_work |= pmech_drained;
        }
        let mut pending_forwards = core::mem::take(&mut binding.scratch.scratch_forwards);
        drain_rst_teardowns(
            left,
            binding,
            right,
            sessions,
            shared_sessions,
            shared_nat_sessions,
            shared_forward_wire_sessions,
            &shared_owner_rg_indexes,
            peer_worker_commands,
            &mut pending_forwards,
            shared_recycles,
            forwarding,
            worker_commands_by_id,
            worker_id,
            now_ns,
        );
        // #7212: evict the flow-cache slots backing every session this pass
        // REVOKED against a changed static interface INPUT filter.
        //
        // This runs on EVERY binding of this worker — `left`, the current
        // binding, and `right` — because the session key does not carry the
        // ingress ifindex the cache is keyed on, and the forward and reverse
        // directions of one flow are routinely cached on different bindings.
        // `invalidate_slot` drops only a slot whose key AND ingress_ifindex both
        // match, and the session table is keyed by the 5-tuple alone, so at most
        // one VALID descriptor exists per key: on a non-owning binding the call
        // either no-ops or drops a stale prior-flow slot with the same tuple,
        // never another live flow's entry. Same ownership argument as the #3776
        // GC-reap and #6457 delete-sync evictions.
        //
        // It runs in the SAME tick as the teardown, before another packet is
        // processed, so the revoked flow cannot be served off a cached
        // `RewriteDescriptor` on this worker even once. Sibling WORKERS evict on
        // their next tick via the `replicate_session_delete` -> `DeleteSynced`
        // -> #6457 path the teardown already queued.
        drain_revoked_flow_cache_keys(left, binding, right);
        if !pending_forwards.is_empty() {
            // Use raw pointer to avoid Arc::clone (~5% CPU from lock incq).
            // Safety: the Arc<BindingLiveState> outlives this function call;
            // binding is borrowed mutably by enqueue_pending_forwards but
            // ingress_live is only used for read-only error logging inside it.
            let ingress_live: *const BindingLiveState = &*binding.live;
            let mut scratch_post_recycles =
                core::mem::take(&mut binding.scratch.scratch_post_recycles);
            enqueue_pending_forwards_with_dynamic(
                left,
                binding_index,
                binding,
                right,
                binding_lookup,
                mirror_targets,
                &mut pending_forwards,
                &mut scratch_post_recycles,
                now_ns,
                forwarding,
                event_stream,
                &ident,
                unsafe { &*ingress_live },
                slow_path,
                local_tunnel_deliveries,
                recent_exceptions,
                dbg,
                &mut counters,
                worker_id,
                worker_commands_by_id,
                Some(dynamic_neighbors),
                Some(forwarding_active_rgs),
            );
            binding.scratch.scratch_post_recycles = scratch_post_recycles;
        }
        binding.scratch.scratch_forwards = pending_forwards;
        // #14945 (3): cross-binding in-place TX from the flow-cache fast
        // path is live above (shared-UMEM targets only); a foreign-UMEM
        // target still goes through enqueue_pending_forwards.
        // Eager TX completion reaping: free TX frames immediately after
        // enqueueing forwards so they can be recycled to fill ring within
        // the same poll cycle. Without this, completions wait until next
        // poll entry, starving the fill ring during sustained forwarding.
        let mut reaped = reap_tx_completions(binding, shared_recycles) > 0;
        // Also reap completions on the egress bindings that just transmitted.
        for other in left.iter_mut().chain(right.iter_mut()) {
            reaped |= reap_tx_completions(other, shared_recycles) > 0;
        }
        apply_shared_recycles(
            left,
            binding_index,
            binding,
            right,
            binding_lookup,
            shared_recycles,
        );
        if !binding.scratch.scratch_recycle.is_empty() {
            binding
                .tx_pipeline
                .pending_fill_frames
                .extend(binding.scratch.scratch_recycle.drain(..));
        }
        let post_fill = drain_pending_fill(binding, now_ns);
        rx_budget.record_pass(held_pass);
        if !held_pass {
            counters.rx_batches += 1;
        }
        let rx_real_work = available > 0
            || held_pass
            || had_injected_packet
            || binding.pending_pmech_reverse.len() < pending_pmech_before;
        did_work |= rx_real_work;
        local_real_work |= rx_real_work || reaped || post_fill;
        if !shape.loop_continues() {
            break;
        }
    }
    retry_pending_neigh_with_sessions(
        binding,
        left,
        binding_index,
        right,
        binding_lookup,
        mirror_targets,
        forwarding,
        dynamic_neighbors,
        neighbor_resolver,
        now_ns,
        area.area(),
        shared_recycles,
        event_stream,
        &mut counters,
        recent_exceptions,
        dbg,
        Some(&*sessions),
    );
    binding
        .neigh_probe_budget
        .flush_drops_to(neighbor_resolver.map(Arc::as_ref));
    counters.flush(&binding.live);
    update_binding_debug_state(binding);
    *did_real_work |= local_real_work;
    did_work
}
/// #16504: drain one batch's queued RST teardowns and return both
/// scratch buffers to `current` with their capacities intact.
///
/// A named helper rather than inline statements in `poll_binding` for
/// the same reason as `drain_revoked_flow_cache_keys` below: the poll
/// function is not callable from a test (it needs live XSK rings), so
/// with the take/drain/restore inline, dropping the restore left every
/// existing cell green while the next RST batch reallocated both
/// buffers from zero. This helper IS the production path — the test
/// drives it directly and asserts the capacities survive.
#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
pub(super) fn drain_rst_teardowns(
    left: &mut [BindingWorker],
    current: &mut BindingWorker,
    right: &mut [BindingWorker],
    sessions: &mut SessionTable,
    shared_sessions: &Arc<crate::afxdp::shared_ops::ShardedSharedSessions>,
    shared_nat_sessions: &Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    shared_forward_wire_sessions: &Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    shared_owner_rg_indexes: &SharedSessionOwnerRgIndexes,
    peer_worker_commands: &[Arc<crate::afxdp::WorkerCommandQueue>],
    pending_forwards: &mut Vec<PendingForwardRequest>,
    shared_recycles: &mut Vec<(u32, u64)>,
    forwarding: &ForwardingState,
    worker_commands_by_id: &WorkerCommandQueues,
    worker_id: u32,
    now_ns: u64,
) {
    let mut rst_teardowns = core::mem::take(&mut current.scratch.scratch_rst_teardowns);
    // #15947 (H29-01): two accepted RSTs for one session in the same
    // batch must not cross-cancel. Collect every triggering request's
    // (flow key, desc.addr) exception BEFORE any teardown mutates
    // pending_forwards; each teardown then keeps that batch's entire
    // trigger set (duplicates are harmless), rather than only its own.
    // #16504: fill the reusable scratch keeps buffer instead of a
    // per-batch `collect`, and return both buffers to the binding
    // below so their pre-sized capacities survive the take/drain
    // cycle (a dropped Vec here forced the next RST batch to
    // reallocate both from zero).
    let mut rst_trigger_keeps = core::mem::take(&mut current.scratch.scratch_rst_trigger_keeps);
    rst_trigger_keeps.clear();
    rst_trigger_keeps.extend(
        rst_teardowns
            .iter()
            .filter_map(|(_, _, trigger)| trigger.clone()),
    );
    for (forward_key, nat, _trigger) in rst_teardowns.drain(..) {
        // Evict from flow cache so stale entries aren't used after RST.
        // #918: 4-way set-associative cache requires walking the set
        // for the matching key — `invalidate_slot` does that.
        invalidate_rst_flow_cache_slot(current, &forward_key);
        teardown_tcp_rst_flow(
            left,
            current,
            right,
            sessions,
            shared_sessions,
            shared_nat_sessions,
            shared_forward_wire_sessions,
            shared_owner_rg_indexes,
            peer_worker_commands,
            &forward_key,
            nat,
            pending_forwards,
            shared_recycles,
            &rst_trigger_keeps,
            forwarding,
            worker_commands_by_id,
            worker_id,
            now_ns,
        );
    }
    current.scratch.scratch_rst_teardowns = rst_teardowns;
    current.scratch.scratch_rst_trigger_keeps = rst_trigger_keeps;
}

/// #7212: evict the flow-cache slots backing every session the poll pass
/// REVOKED against a changed static interface INPUT filter, on EVERY binding of
/// this worker.
///
/// A named helper rather than an inline loop so the all-binding property is
/// bindable by a test: the enclosing poll function is not callable on its own,
/// and an inline `for` over `left`/`current`/`right` can be narrowed to the
/// current binding alone with no test going red.
///
/// Every binding is walked because a session key does not carry the ingress
/// ifindex the cache is keyed on, and the forward and reverse directions of one
/// flow are routinely cached on different bindings. `invalidate_slot` drops only
/// a slot whose key AND ingress_ifindex both match, and the session table is
/// keyed by the 5-tuple alone, so at most one VALID descriptor exists per key:
/// on a non-owning binding the call either no-ops or drops a stale prior-flow
/// slot with the same tuple, never another live flow's entry. Same ownership
/// argument as the #3776 GC-reap and #6457 delete-sync evictions.
///
/// `keys` is DRAINED so the caller can hand its scratch vector straight back to
/// the binding with its capacity intact.
/// #7212: take the revoked keys `current` accumulated during its RX batch,
/// evict them from every binding of this worker, and hand the emptied vector
/// back so its capacity is reused.
///
/// The take/evict/restore is ONE named function rather than three statements at
/// the call site because the call site is inside a poll function no test can
/// invoke: with it inline, deleting it left every #7212 cell green while the
/// revoked flow kept forwarding off a cached descriptor AND the scratch vector
/// grew without bound, since nothing else clears it. This is the repo's
/// "bind the WIRING, not the function it calls" rule — the cell that drives this
/// starts from a binding whose scratch is populated, which is the state the poll
/// pass actually leaves behind.
/// #8114 item 3: the exact extent of the same-worker revocation window,
/// derived rather than written down.
///
/// [`drain_revoked_flow_cache_keys`] runs INSIDE `poll_binding`, after that
/// binding's descriptor loop and before the worker polls any other binding. So
/// the slots a revocation leaves live are live for exactly the descriptors that
/// were already queued behind the revoking one in THIS `poll_binding` call —
/// at most `MAX_RX_BATCHES_PER_POLL` batches of `RX_BATCH_SIZE`, minus the
/// revoking descriptor itself.
///
/// Two things this bound is NOT, both worth stating because #8114 states the
/// first and a reader would assume the second:
///
/// - It is not a SIBLING-BINDING window. #8114 describes "a later descriptor in
///   the same batch, arriving on a sibling binding of the same worker". No such
///   descriptor exists: one `poll_binding` call processes ONE binding's ring,
///   and the drain below evicts across `left` + `current` + `right` before the
///   worker's loop reaches any sibling. A sibling's slot is already gone by the
///   time its own poll runs. The window is on the SAME binding — the revoked
///   flow's own packets, already in the ring.
/// - It is not a SIBLING-WORKER window. Those evict on their next tick through
///   the `replicate_session_delete` -> `DeleteSynced` -> #6457 path, which is a
///   different (larger) window and is entangled with #8114 item 4: a delete a
///   full queue refuses is never delivered at all.
///
/// Expressed as a product of the two constants that actually bound it, so a
/// change to either moves this figure instead of leaving a stale number in a
/// comment. Today that is **255**.
///
/// A companion cell asserting `== 255` was WRITTEN AND THEN REMOVED, and the
/// reason is worth keeping: `afxdp/mod.rs` already carries
/// `const _: () = assert!(RX_BATCH_SIZE == 64, ..)`, so the figure cannot move
/// without failing to COMPILE. A runtime assertion behind a compile-time gate
/// can never fail, and a check that cannot fail is not a guard — it is a
/// sentence that looks like one. The derivation above is the guard; the
/// compile-time pin is what makes 255 stable.
pub(crate) const REVOCATION_FLOW_CACHE_WINDOW_DESCRIPTORS: usize =
    MAX_RX_BATCHES_PER_POLL * (RX_BATCH_SIZE as usize) - 1;

pub(super) fn drain_revoked_flow_cache_keys(
    left: &mut [BindingWorker],
    current: &mut BindingWorker,
    right: &mut [BindingWorker],
) {
    let mut keys = core::mem::take(&mut current.scratch.scratch_filter_revoked_keys);
    invalidate_flow_cache_slots_for_revoked_sessions(left, current, right, &mut keys);
    current.scratch.scratch_filter_revoked_keys = keys;
}

pub(super) fn invalidate_flow_cache_slots_for_revoked_sessions(
    left: &mut [BindingWorker],
    current: &mut BindingWorker,
    right: &mut [BindingWorker],
    keys: &mut Vec<SessionKey>,
) {
    if keys.is_empty() {
        return;
    }
    for key in keys.drain(..) {
        for binding in left
            .iter_mut()
            .chain(core::iter::once(&mut *current))
            .chain(right.iter_mut())
        {
            invalidate_flow_cache_key_on_binding(binding, &key);
        }
    }
}

/// The per-binding step of both eviction walks, single-sourced.
///
/// `invalidate_slot` drops only a slot whose key AND ingress_ifindex both match,
/// so a call on a non-owning binding either no-ops or drops a stale prior-flow
/// slot with the same tuple — never another live flow's entry.
#[inline]
pub(super) fn invalidate_flow_cache_key_on_binding(binding: &mut BindingWorker, key: &SessionKey) {
    binding
        .flow
        .flow_cache
        .invalidate_slot(key, binding.ifindex);
}
/// The per-binding flow-cache eviction in the TCP RST teardown path.
///
/// This is the exact helper called by `poll_binding`, and gives its targeted
/// invalidation a direct behavioral test without constructing the full poll
/// loop.
#[inline]
fn invalidate_rst_flow_cache_slot(binding: &mut BindingWorker, key: &SessionKey) {
    binding
        .flow
        .flow_cache
        .invalidate_slot(key, binding.ifindex);
}

/// #8586: the FLAT sibling of `invalidate_flow_cache_slots_for_revoked_sessions`.
///
/// The split-borrow form exists because `poll_binding` holds one binding
/// mutably and its siblings as `left`/`right` slices. The #8586 reconcile runs
/// from the worker LOOP, which owns the whole `bindings` vector, so it needs no
/// split — and forcing one would be a workaround for a borrow shape that is not
/// there. Both walk every binding and share the per-binding step above, so they
/// cannot drift on WHAT an eviction does.
pub(in crate::afxdp) fn invalidate_flow_cache_slots_for_keys(
    bindings: &mut [BindingWorker],
    keys: &[SessionKey],
) {
    if keys.is_empty() {
        return;
    }
    for key in keys {
        for binding in bindings.iter_mut() {
            invalidate_flow_cache_key_on_binding(binding, key);
        }
    }
}

/// CoS-active RX pacing limits: cap each `poll_binding` tick to 1 RX batch of
/// 32 frames when CoS is configured so heavy multi-flow workers return to CoS
/// drain / `acquire_v8` well within the 100 us v8 grace window (matching mlx5e
/// rx-frames=32 coalescing); non-CoS bindings keep `MAX_RX_BATCHES_PER_POLL`
/// x `RX_BATCH_SIZE` unchanged.
pub(in crate::afxdp) const COS_ACTIVE_RX_BATCHES_PER_POLL: usize = 1;
pub(in crate::afxdp) const COS_ACTIVE_RX_BATCH_SIZE: u32 = 32;

#[inline]
pub(in crate::afxdp) fn cos_rx_poll_limits(has_cos_interfaces: bool) -> (usize, u32) {
    if has_cos_interfaces {
        (COS_ACTIVE_RX_BATCHES_PER_POLL, COS_ACTIVE_RX_BATCH_SIZE)
    } else {
        (MAX_RX_BATCHES_PER_POLL, RX_BATCH_SIZE)
    }
}

/// Pass budget for `poll_binding`: counts only non-held RX passes against
/// `max_rx_batches`, while keeping a defensive `max_total_passes` ceiling so
/// `#18560` held-view passes never starve a single CoS-paced RX batch or drop
/// an `injected_packet`, and consecutive held passes cannot spin unboundedly.
#[derive(Clone, Copy, Debug)]
struct RxPollPassBudget {
    rx_batches_done: usize,
    total_passes: usize,
    max_rx_batches: usize,
    max_total_passes: usize,
}

impl RxPollPassBudget {
    #[inline]
    fn new(max_rx_batches: usize) -> Self {
        Self {
            rx_batches_done: 0,
            total_passes: 0,
            max_rx_batches,
            max_total_passes: max_rx_batches.max(MAX_RX_BATCHES_PER_POLL),
        }
    }

    #[inline]
    fn can_continue(&self) -> bool {
        self.rx_batches_done < self.max_rx_batches && self.total_passes < self.max_total_passes
    }

    #[inline]
    fn record_pass(&mut self, held_pass: bool) {
        self.total_passes += 1;
        if !held_pass {
            self.rx_batches_done += 1;
        }
    }
}

#[cfg(test)]
mod cos_rx_pacing_tests {
    use super::*;

    #[test]
    fn cos_rx_poll_limits_caps_batches_and_frames_only_when_cos_active() {
        assert_eq!(cos_rx_poll_limits(true), (1, 32));
        assert_eq!(
            cos_rx_poll_limits(false),
            (MAX_RX_BATCHES_PER_POLL, RX_BATCH_SIZE)
        );
    }

    #[test]
    fn held_pass_does_not_consume_cos_rx_batch_budget() {
        let (max_rx_batches, _) = cos_rx_poll_limits(true);
        let mut budget = RxPollPassBudget::new(max_rx_batches);
        assert!(budget.can_continue());
        // Pass 1 is a #18560 held-view pass (`take_injected == false`, no RX read):
        // must NOT consume the single CoS RX batch so injected_packet + RX run next.
        budget.record_pass(true);
        assert!(
            budget.can_continue(),
            "held_pass must not exhaust max_rx_batches=1 before non-held RX/injected pass"
        );
        // Pass 2 is the non-held RX / injected pass: consumes the CoS RX batch.
        budget.record_pass(false);
        assert!(
            !budget.can_continue(),
            "single non-held RX pass must satisfy CoS max_rx_batches=1"
        );

        // Defensive ceiling: consecutive held passes stop at MAX_RX_BATCHES_PER_POLL.
        let mut held_only = RxPollPassBudget::new(max_rx_batches);
        for _ in 0..MAX_RX_BATCHES_PER_POLL {
            assert!(held_only.can_continue());
            held_only.record_pass(true);
        }
        assert!(
            !held_only.can_continue(),
            "defensive max_total_passes must bound consecutive held passes"
        );
    }
}

// #7212: the all-binding, same-tick eviction of a revoked session's flow-cache
// slots.
#[cfg(test)]
#[path = "lifecycle_revoked_flow_cache_7212_tests.rs"]
mod lifecycle_revoked_flow_cache_7212_tests;

// #16504: the RST teardown drain returns both scratch buffers with
// their capacities intact, without a per-batch collect.
#[cfg(test)]
#[path = "lifecycle_rst_scratch_16504_tests.rs"]
mod lifecycle_rst_scratch_16504_tests;
