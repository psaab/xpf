// Neighbor-dispatch helpers extracted from afxdp.rs (Issue 67.2).
//
// `retry_pending_neigh` is the post-poll loop that walks the
// per-binding pending-neighbor queue, re-issues bpf_fib_lookup +
// neighbor lookups, and resumes any flow whose neighbor has now
// resolved (or drops it if the cap is exceeded).
//
// `learn_dynamic_neighbor*` are called from the RX descriptor
// path when an inbound ARP/NDP advert resolves a previously
// missing neighbor — they upsert into the dynamic neighbor map.
// #1787: the upsert is cheap-first — 1-2 single-shard reads elide
// the write entirely when every key already maps to src_mac, so
// the 64-shard bulk lock is only taken for genuine changes.
//
// The MissingNeighbor seed's SessionMetadata is built by
// `session_glue::forward_session_metadata` (#17021), the same builder
// the transit ForwardCandidate install uses.
//
// Pure relocation. `use super::*;` brings every type, helper,
// and sibling-submodule item from afxdp.rs into scope.

use super::*;
use crate::afxdp::neigh_schedule::{PENDING_NEIGH_SWEEP_BUDGET, next_due_for_pending};

/// GEMINI-NEXT.md Section 3 cold-start: re-fire ARP/NDP solicitation
/// at exponential intervals after the initial probe in
/// `poll_descriptor.rs`. Each entry is the cumulative ns delay from
/// `PendingNeighPacket::queued_ns` at which to issue the next
/// `trigger_kernel_arp_probe()`. After all entries elapse, no further
/// probes — the packet just waits for kernel resolution or the
/// PENDING_NEIGH_TIMEOUT.
///
/// 10/60/260 ms covers a 4-probe schedule (initial + 3 retries) over
/// 260 ms total. The deltas (10, 50, 200 ms) match the cold-start
/// exponential design in GEMINI-NEXT.md and give the kernel three
/// retransmits if the first solicitation is dropped.
pub(super) const PROBE_SCHEDULE_NS: &[u64] = &[
    10_000_000,  // first retry at queued + 10 ms
    60_000_000,  // second retry at queued + 60 ms (delta 50 ms)
    260_000_000, // third retry at queued + 260 ms (delta 200 ms)
];

/// #1636 option D: the drop timeout comes per snapshot from the kernel
/// retrans_time_ms sysctls (800 ms when fast-retrans is confirmed, else
/// 2000 ms). `0` means a snapshot predating the field (e.g. a test-built
/// `ForwardingState::default()`) — fall back to the compile-time constant.
///
/// #7156: extracted because the deadline-queue ARM site (`poll_descriptor`'s
/// MissingNeighbor arm) and this sweep must compute the same timeout. If the
/// arm used a longer one the key would be visited only after it had already
/// timed out; if shorter, it would be popped, found not-yet-timed-out, and
/// re-armed — burning budget for nothing.
#[inline]
pub(super) fn effective_pending_neigh_timeout_ns(forwarding: &ForwardingState) -> u64 {
    if forwarding.pending_neigh_timeout_ns != 0 {
        forwarding.pending_neigh_timeout_ns
    } else {
        PENDING_NEIGH_TIMEOUT_NS
    }
}

/// Returns true when the next scheduled probe is due. Pure function —
/// no side effects, easy to unit-test the schedule edges.
fn probe_due(elapsed_ns: u64, attempts: u8) -> bool {
    PROBE_SCHEDULE_NS
        .get(attempts as usize)
        .is_some_and(|&target| elapsed_ns >= target)
}

/// #1771 §2.2/§2.4: the pure `pending_neigh` buffer-admission decision
/// used at the `MissingNeighbor` handler in `poll_descriptor`. Extracted
/// (behavior-identical) so invariant N1's second half — "`pending_neigh`
/// admits at most ONE packet per `(egress_ifindex, next_hop)`" — is a
/// tested decision rather than an inline branch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum PendingNeighAdmission {
    /// Key absent and below cap → buffer this packet (it becomes the
    /// per-key representative driving the probe/dwell clock).
    Buffer,
    /// Key already pending → duplicate sibling: drop + recycle now
    /// (keep-OLDEST; the buffered representative is never replaced, so
    /// each unresolved hop pins at most one UMEM frame).
    DuplicateDrop,
    /// New key but the map is at the BINDING's effective cap (#15096:
    /// `pending_neigh_cap_for_rx_fill` — at most one quarter of the
    /// binding's RX fill pool, never more than `MAX_PENDING_NEIGH`)
    /// distinct hops → capacity drop (counted SEPARATELY in
    /// `pending_neigh_capacity_drops` per the #2375 split; the duplicate
    /// counter must not conflate this case).
    CapacityDrop,
}

/// Pure admission decision over the two map facts the caller reads
/// (`contains_key`, `len`) and the binding's effective cap
/// `cap = min(MAX_PENDING_NEIGH, rx_fill_frames / 4)` — computed once
/// at bind time by `BindingWorker` (#15096), so the hot path stays one
/// comparison. `#[inline]` — compiles to the identical branch pair the
/// inline code had.
#[inline]
pub(super) fn pending_neigh_admission(
    already_pending: bool,
    len: usize,
    cap: usize,
) -> PendingNeighAdmission {
    if already_pending {
        PendingNeighAdmission::DuplicateDrop
    } else if len < cap {
        PendingNeighAdmission::Buffer
    } else {
        PendingNeighAdmission::CapacityDrop
    }
}

/// #2375: record the per-binding drop counter for a non-buffered
/// `pending_neigh` admission decision. Extracted (behavior-identical to
/// the inline `fetch_add`s) so the two drop counters are a tested
/// side-effect rather than an inline branch — a unit test FAILS if
/// either increment is removed. `Buffer` is not a drop, so it is a
/// no-op here (the caller does the insert). The two drop cases are kept
/// SEPARATE per the #1782/#2375 split:
///   - `DuplicateDrop` (`pending_neigh_duplicate_drops`) — the key was
///     already pending: normal cold-start sibling coalescing.
///   - `CapacityDrop` (`pending_neigh_capacity_drops`) — a NEW distinct
///     hop refused because the map is at the binding's effective cap
///     (#15096: `min(MAX_PENDING_NEIGH, rx_fill_frames / 4)`):
///     distinct-hop neighbor exhaustion (the scan/upstream-outage
///     failure mode).
#[inline]
pub(super) fn record_pending_neigh_admission_drop(
    live: &BindingLiveState,
    admission: PendingNeighAdmission,
) {
    match admission {
        PendingNeighAdmission::DuplicateDrop => {
            live.pending_neigh_duplicate_drops
                .fetch_add(1, Ordering::Relaxed);
        }
        PendingNeighAdmission::CapacityDrop => {
            live.pending_neigh_capacity_drops
                .fetch_add(1, Ordering::Relaxed);
        }
        PendingNeighAdmission::Buffer => {}
    }
}

/// The flow key stored on a buffered `PendingNeighPacket` (next-hop
/// unresolved). `retry_pending_neigh` later feeds this key into CoS / TX
/// output-filter classification (`resolve_cos_tx_selection_at`) and the
/// prepared TX request, so a fabricated tuple here misclassifies the flushed
/// packet exactly like the immediate forward path would.
///
/// Precedence (highest first), behavior-identical to the inline closure it
/// replaces:
///   1. a real conntrack/frame-derived `flow` → its `forward_key`;
///   2. otherwise, the metadata fallback — but gated:
///      - a non-first IP fragment (#2344/#2357) → `None` (no L4 header);
///      - a non-identifier-bearing ICMP/ICMPv6 packet (#3290 — error /
///        control / ND/MLD / truncated query) → `None`. The XDP shim stamps
///        `meta.flow_src_port` from bytes [l4+4..l4+6] for EVERY ICMP type
///        with no query-type gate, so trusting it here would buffer a fake
///        pseudo-port. This is the SAME gate the conntrack-side
///        `parse_session_flow_from_bytes` and the immediate
///        `build_live_forward_request_from_frame` meta-fallback apply, keeping
///        all three pending/immediate/conntrack paths consistent;
///      - a TCP/UDP packet whose stamped ports lie outside the IP-declared
///        datagram (#9894 — short total_len/payload_len + slack) → `None`.
///        The shim reads L4 against the frame end including slack, so the
///        tuple is phantom and the primary `flow` is already `None` for it
///        (conntrack-side fast-path gate). Same gate as the immediate path;
///      - otherwise the metadata tuple (legitimate flowless TCP/UDP or an
///        identifier-bearing ICMP query) → its `forward_key`.
pub(super) fn pending_neigh_flow_key(
    flow: Option<&SessionFlow>,
    raw_frame: &[u8],
    meta: UserspaceDpMeta,
) -> Option<SessionKey> {
    flow.map(|flow| flow.forward_key.clone()).or_else(|| {
        if frame_is_non_first_fragment(raw_frame, meta) {
            None
        } else if matches!(meta.protocol, PROTO_ICMP | PROTO_ICMPV6)
            && !meta_icmp_identifier_bearing(raw_frame, meta)
        {
            None
        } else if matches!(meta.protocol, PROTO_TCP | PROTO_UDP)
            && !meta_l4_ports_in_declared_end(raw_frame, meta)
        {
            None
        } else {
            parse_session_flow_from_meta(meta).map(|flow| flow.forward_key)
        }
    })
}

/// #19995: Recycle a `PendingNeighPacket`'s UMEM descriptor back to its true
/// origin pool — `free_tx_frames` when staged from an `lt-*` loopback reinject,
/// or `pending_fill_frames` (RX fill ring) for normal RX descriptors.
#[inline]
fn recycle_pending_neigh_source(binding: &mut BindingWorker, pkt: &PendingNeighPacket, now_ns: u64) {
    let source_is_tx_pool =
        (pkt.meta.meta_flags & crate::afxdp::loopback_pair::LOOPBACK_REINJECT_INGRESS_FLAG) != 0;
    crate::afxdp::tx::recycle_ingress_source_frame(binding, pkt.addr, source_is_tx_pool, now_ns);
}

fn pending_neighbor_mac(
    forwarding: &ForwardingState,
    dynamic_neighbors: &Arc<ShardedNeighborMap>,
    key: (i32, IpAddr),
) -> Option<[u8; 6]> {
    lookup_neighbor_entry(forwarding, Some(dynamic_neighbors), key.0, key.1).map(|entry| entry.mac)
}

#[cfg(test)]
#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
pub(super) fn retry_pending_neigh(
    binding: &mut BindingWorker,
    left: &mut [BindingWorker],
    binding_index: usize,
    right: &mut [BindingWorker],
    binding_lookup: &WorkerBindingLookup,
    mirror_targets: &MirrorTargetMap,
    forwarding: &ForwardingState,
    dynamic_neighbors: &Arc<ShardedNeighborMap>,
    neighbor_resolver: Option<&Arc<NeighborResolver>>,
    now_ns: u64,
    area: &MmapArea,
    shared_recycles: &mut Vec<(u32, u64)>,
    event_stream: Option<&crate::event_stream::EventStreamWorkerHandle>,
    counters: &mut BatchCounters,
    recent_exceptions: &Arc<Mutex<ExceptionEventRing>>,
    dbg: &mut DebugPollCounters,
) {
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
        area,
        shared_recycles,
        event_stream,
        counters,
        recent_exceptions,
        dbg,
        None,
    );
}

#[expect(clippy::too_many_arguments, reason = "#20063: threads worker SessionTable for deferred-neighbor DPI filter matching")]
pub(super) fn retry_pending_neigh_with_sessions(
    binding: &mut BindingWorker,
    left: &mut [BindingWorker],
    binding_index: usize,
    right: &mut [BindingWorker],
    binding_lookup: &WorkerBindingLookup,
    mirror_targets: &MirrorTargetMap,
    forwarding: &ForwardingState,
    dynamic_neighbors: &Arc<ShardedNeighborMap>,
    // #1772: optional latency-telemetry handle. `None` when the resolver
    // thread failed to spawn (telemetry simply not recorded; no
    // forwarding-behavior change). Recording fires only on the rare
    // retry-sweep events (timeout drop, successful resolve dispatch), all
    // off the per-packet forwarded fast path.
    neighbor_resolver: Option<&Arc<NeighborResolver>>,
    now_ns: u64,
    area: &MmapArea,
    shared_recycles: &mut Vec<(u32, u64)>,
    // #7176 (C179-001): a buffered packet's output filter is evaluated HERE and
    // nowhere else, so this path owes the same `then reject` reply and `then
    // log` event the immediate forward path emits. Both need context the flush
    // did not previously carry: the event stream to publish the filter-log
    // event on, the exception ring for forwarded-egress PTB, the debug counters
    // for generated replies, and the batch counters for synthesized replies.
    event_stream: Option<&crate::event_stream::EventStreamWorkerHandle>,
    counters: &mut BatchCounters,
    recent_exceptions: &Arc<Mutex<ExceptionEventRing>>,
    dbg: &mut DebugPollCounters,
    sessions: Option<&SessionTable>,
) {
    if binding.pending_neigh.is_empty() {
        return;
    }
    // #1772: observe the pending-neigh queue depth at sweep entry for the
    // high-water gauge (after the empty-queue early-out so an idle binding
    // never touches the atomic).
    if let Some(resolver) = neighbor_resolver {
        resolver.observe_pending_depth(binding.pending_neigh.len() as u64);
    }
    let ingress_slot = binding.slot;
    let ingress_ifindex = binding.ifindex;
    // §8916: cloned (an Rc bump) so the cross-binding push below can ask
    // whether the target shares this binding's UMEM while `binding` is
    // mutably borrowed inside the loop.
    //
    // `shares_allocation_with` rather than comparing `allocation_ptr()`: the
    // codebase already expresses this question, and re-deriving it here would
    // be a second implementation of the same predicate that can drift from the
    // first.
    let ingress_umem = binding.umem.clone();
    let ingress_queue = binding.queue_id;
    // #1636 option D: the drop timeout is computed per snapshot from the
    // kernel retrans_time_ms sysctls (800ms when fast-retrans is
    // confirmed, else 2000ms). `0` means a snapshot that predates the
    // field (e.g. a test-built ForwardingState::default()) — fall back
    // to the compile-time PENDING_NEIGH_TIMEOUT_NS.
    let pending_neigh_timeout_ns = effective_pending_neigh_timeout_ns(forwarding);
    // #1771 §2.2: pending_neigh is keyed by (egress_ifindex, next_hop) with
    // ONE representative packet per hop, so the per-sweep probe-dedup
    // BTreeSet is gone (each hop fires at most one probe naturally).
    //
    // #7156: and the key sweep that replaced the old O(n²) rotation is itself
    // now deadline-driven and budgeted. It used to collect EVERY unresolved key
    // into a fresh Vec and walk all of them on every sweep, twice per poll —
    // measured at ~182 us and ~98 KiB per sweep at the MAX_PENDING_NEIGH cap,
    // against 8 ns for the empty-map early-out above. See `neigh_schedule` for
    // the table and for why the heap needs no tombstone handling.
    //
    // Nothing due costs one heap peek. The budget bounds the worst case, and
    // because the heap is deadline-ordered a truncated sweep leaves the
    // LATEST-deadline keys unvisited: timeouts and due probes always win.
    // #7156: has any neighbour been INSERTED since this worker last swept?
    //
    // This is the whole point. The old sweep's cost was a resolution check per
    // pending key — a `forwarding.neighbors` hash lookup plus a
    // `dynamic_neighbors` lookup that takes a shard MUTEX — and it ran whether
    // or not anything had resolved. One relaxed-Acquire load answers "could any
    // buffered next-hop have become resolvable?", and when the answer is no the
    // sweep only services deadline-due keys: timeouts and probes.
    //
    // That is exactly the attacker's case. Filling MAX_PENDING_NEIGH with
    // distinct unresolvable hops produces NO neighbour inserts, so it now buys
    // no walks at all — where before it bought a full 4096-key walk twice per
    // poll, ~182 us each.
    //
    // And when a neighbour DOES appear, the walk is the old one: every pending
    // key is re-checked on that very sweep, so a resolved packet is dispatched
    // with the same latency as before. Deadline order alone could not do that —
    // a key has nothing scheduled between its last probe (queued + 260 ms) and
    // its timeout, so a neighbour resolving at 300 ms would go unnoticed until
    // the key timed out and its packet was DROPPED.
    //
    // Known residual, not closed here: an on-link attacker who can force real
    // neighbour churn (answering ARP/NDP for many addresses) can drive walks.
    // That is a strictly harder position than the one this issue describes — it
    // requires answering probes rather than merely being unreachable — and it
    // is separately bounded by MAX_DYNAMIC_NEIGHBORS_PER_SHARD and the #5673
    // learn cap.
    // Two signals, because there are two neighbour maps and the sweep consults
    // both in `lookup_neighbor_entry` order. `dynamic_neighbors` is the runtime
    // learn/resolve path and carries a true insert counter. `forwarding.neighbors`
    // is the STATIC/permanent config-derived map, rebuilt wholesale on commit and
    // reaching the worker as a fresh snapshot, so it has no counter to bump — its
    // length stands in, which is exact for the add and remove that a config change
    // actually performs. A same-size REPLACEMENT is the one static edit this misses,
    // and RESOLUTION_RECHECK_INTERVAL_NS is the backstop for it: 50 ms, against a
    // pending timeout of 800 ms-2 s, so such a packet still dispatches rather than
    // being dropped. Stated rather than papered over — the dynamic path, which is
    // the one on the packet-latency critical path, is exact.
    let neigh_generation = (
        dynamic_neighbors.insert_generation(),
        forwarding.neighbors.len(),
    );
    let resolution_pass = neigh_generation != binding.last_neigh_generation;
    binding.last_neigh_generation = neigh_generation;
    if resolution_pass {
        // Reuse the scratch so the walk allocates nothing steady-state. The old
        // sweep built a fresh Vec of every key on EVERY sweep (~98 KiB at the
        // cap, ~196 KiB per poll); this one reuses its capacity and only runs
        // when a neighbour actually appeared. `mem::take` because the fill
        // borrows `pending_neigh` while writing `pending_neigh_scan`.
        let mut scan = std::mem::take(&mut binding.pending_neigh_scan);
        scan.clear();
        scan.extend(binding.pending_neigh.keys().copied());
        binding.pending_neigh_scan = scan;
    }
    let mut scan_idx = 0usize;
    let mut budget = PENDING_NEIGH_SWEEP_BUDGET;
    loop {
        let key = if resolution_pass {
            // A resolution pass covers every key: it is the path that must not
            // miss a newly-resolvable hop, and it is rare by construction.
            let next = binding.pending_neigh_scan.get(scan_idx).copied();
            scan_idx += 1;
            match next {
                Some(k) => k,
                None => break,
            }
        } else {
            let (live_key, _stale_pops) = binding
                .pending_neigh_schedule
                .pop_due_budgeted(now_ns, &mut budget);
            match live_key {
                Some(k) => k,
                None => break,
            }
        };
        // #7156: count the visit before any early-out, so this measures work
        // ATTEMPTED per sweep rather than work that happened to find something.
        binding
            .live
            .pending_neigh_visits
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        // Peek queued_ns / probe_attempts without holding a borrow across
        // the dispatch tail.
        let (queued_ns, probe_attempts) = match binding.pending_neigh.get(&key) {
            Some(p) => (p.queued_ns, p.probe_attempts),
            // A removal during a RESOLUTION PASS leaves its heap entry behind,
            // since that path does not pop. This is where such an entry is
            // discarded. Self-limiting rather than an unbounded tombstone leak:
            // at most one entry per removal, and each is reclaimed the first
            // time its own deadline comes up, which is bounded by the key's
            // timeout.
            None => continue,
        };
        // Timeout: recycle frame and drop.
        if now_ns.saturating_sub(queued_ns) > pending_neigh_timeout_ns {
            // #1651 B3: this dst timed out after best-effort ARP/NDP probes
            // and never resolved — negatively cache (egress_ifindex,
            // next_hop) so subsequent cold packets fast-fail at the
            // MissingNeighbor buffer site instead of re-buffering for
            // another full PENDING_NEIGH_TIMEOUT. The timeout (not the probe
            // count) is the signal: the dst never landed in the neighbor
            // maps within the window. The map key IS (egress_ifindex,
            // next_hop) — the same lookup key the fast-fail gate uses.
            let pkt = binding
                .pending_neigh
                .remove(&key)
                .expect("key from this map");
            binding.pending_neigh_schedule.disarm(key);
            // #6710: do NOT arm the dead-host cache against an egress that has
            // no link-layer address by construction (an IPsec xfrmi).
            //
            // The cache exists to stop packets to a host that is NOT ANSWERING
            // from re-buffering every window, and its escape hatch is
            // resolved-neighbor-wins: the entry is evicted the moment the host
            // answers. An xfrmi has nothing to answer with, so that escape can
            // never fire and the arm/expire cycle repeats for as long as the
            // tunnel carries traffic.
            //
            // That is not a 3 s penalty, it is a permanent one, because the
            // fast-fail recycles the frame at the top of the MissingNeighbor
            // arm and so skips the fall-through to the slow-path reinject —
            // and the reinject is the ONLY way a LAN→tunnel packet reaches the
            // kernel XFRM stack, since an xfrmi gets no AF_XDP binding
            // (`userspace_unbindable_netdev`). Every armed window drops
            // permitted, policy-evaluated traffic on a healthy tunnel.
            //
            // Skipping the arming costs nothing the cache was buying. Its
            // stated purpose is protecting the BOUNDED pending_neigh map from
            // a multi-hop scan, and post-#1771 §2.2 that map holds ONE
            // representative packet per (egress_ifindex, next_hop) — so an
            // xfrmi hop pins exactly one entry whether or not it is cached.
            // The probe and resolver enqueue are separately rate-limited.
            if !forwarding.lladdrless_egress.contains(&key.0) {
                neg_neigh_record(&mut binding.neg_neigh_cache, key, now_ns);
            }
            // #1772: count the never-resolved timeout drop.
            if let Some(resolver) = neighbor_resolver {
                resolver.record_pending_timeout_drop();
            }
            recycle_pending_neigh_source(binding, &pkt, now_ns);
            continue;
        }
        // Check if neighbor MAC is now available, mirroring the lookup
        // order from lookup_neighbor_entry(): static/permanent neighbors
        // first, then dynamic_neighbors. The map key IS the neighbor key.
        let mac = pending_neighbor_mac(forwarding, dynamic_neighbors, key);

        let Some(neighbor_mac) = mac else {
            // Still pending — re-fire the ARP/NDP probe if the next slot in
            // the exponential schedule is due (GEMINI-NEXT.md Section 3
            // cold-start). One entry per (egress_ifindex, next_hop) means at
            // most one probe per hop per sweep with no extra dedup. Advance
            // probe_attempts in place so each schedule slot fires once.
            if probe_due(now_ns.saturating_sub(queued_ns), probe_attempts) {
                if forwarding.ifindex_to_name.contains_key(&key.0) {
                    let _ = try_trigger_budgeted_kernel_probe(
                        &mut binding.neigh_probe_budget,
                        forwarding,
                        dynamic_neighbors,
                        key,
                        true,
                        now_ns,
                    );
                    if let Some(p) = binding.pending_neigh.get_mut(&key) {
                        p.probe_attempts = p.probe_attempts.saturating_add(1);
                    }
                }
                // else: iface lookup miss → no probe fires, probe_attempts
                // NOT advanced; the key retries this slot next sweep.
            }
            // #7156: this is the ONLY path on which the key stays in the map,
            // so it is the only re-arm. Both removals below drop the key, and
            // no path in the dispatch tail re-inserts it (every failure there
            // recycles the frame), so re-arming anywhere else would create the
            // stale entry this design otherwise cannot produce.
            //
            // Re-read probe_attempts rather than reusing the value peeked
            // above: a probe may have just advanced it, and arming against the
            // stale count would re-arm on the slot that has already fired.
            let attempts_now = binding
                .pending_neigh
                .get(&key)
                .map_or(probe_attempts, |p| p.probe_attempts);
            // Only the deadline path re-arms. A resolution pass reaches keys by
            // walking the map WITHOUT popping them, so their heap entry is still
            // live; arming again there would put a second entry on one key and
            // manufacture exactly the duplicate this design otherwise cannot
            // produce.
            if !resolution_pass {
                let due = next_due_for_pending(
                    now_ns,
                    queued_ns,
                    attempts_now,
                    pending_neigh_timeout_ns,
                    PROBE_SCHEDULE_NS,
                );
                binding.pending_neigh_schedule.arm(key, due);
            }
            continue;
        };
        // #19232: release the resolved host's outstanding-unresolved probe slot
        // immediately so legitimate live hosts do not consume scan budget.
        binding.neigh_probe_budget.mark_resolved(key);
        // #1772: the neighbor is now usable — record the pending-neigh
        // dwell (`now_ns - queued_ns`). This is THE key metric: how long
        // the buffered packet waited for its neighbor to resolve. Both
        // timestamps come from the same CLOCK_MONOTONIC source so the
        // saturating_sub cannot underflow. Recorded at the resolved point
        // (not after the subsequent rare cos/slice/target early-outs) so
        // it measures resolution latency rather than dispatch success.
        if let Some(resolver) = neighbor_resolver {
            resolver.record_pending_dwell(now_ns.saturating_sub(queued_ns));
        }
        // Own the packet (removes it from the map) so the dispatch tail can
        // borrow `&mut binding` freely.
        let pkt = binding
            .pending_neigh
            .remove(&key)
            .expect("key from this map");
        binding.pending_neigh_schedule.disarm(key);
        let pending_meta: ForwardPacketMeta = pkt.meta.into();
        let mut decision = pkt.decision;
        if pending_meta
            .l3_addrs_unfiltered()
            .is_some_and(|(source, _)| {
                super::poll_descriptor::transit_source_class_drop(
                    forwarding,
                    decision.resolution.disposition,
                    source,
                    pkt.flow_key.as_ref().map_or(0, |flow| flow.routing_domain),
                    pending_meta,
                    pkt.fabric_ingress_zone,
                )
            })
        {
            counters.record_transit_source_martian_drop();
            record_exception(
                recent_exceptions,
                &binding.identity(),
                "transit_source_martian",
                pkt.meta.pkt_len as u32,
                Some(pkt.meta),
                None,
                forwarding,
            );
            recycle_pending_neigh_source(binding, &pkt, now_ns);
            continue;
        }
        // #1873 R-E defense-in-depth: tunnel-marked entries are excluded
        // at admission (poll_descriptor), so this should be unreachable —
        // but an in-place rewrite of a tunnel inner packet transmits it
        // PLAINTEXT (rewrite_forwarded_frame_in_place does MAC/VLAN/NAT
        // only, no encapsulation), so a stray entry is dropped + counted,
        // never TXed.
        if decision.resolution.tunnel_endpoint_id != 0 {
            binding
                .live
                .tunnel_encap_unresolved_drops
                .fetch_add(1, Ordering::Relaxed);
            recycle_pending_neigh_source(binding, &pkt, now_ns);
            continue;
        }
        // #9752 round 5 item 3: revalidate the installing table on retry.
        // The buffered decision was stamped when the packet was buffered;
        // the table may have been removed/re-homed since, and serving the
        // buffered egress unchecked forwards stale (the types/mod.rs
        // contract says a retried packet re-resolves in its installing
        // table). Unresolvable → drop + count + arm the purge (D8); the
        // frame is recycled like every other retry failure. Keyless
        // (flowless) packets keep legacy behavior — only keyed flows can
        // carry a stamp to revalidate.
        if let Some(flow_key) = pkt.flow_key.as_ref() {
            let target = decision.nat.rewrite_dst.unwrap_or(flow_key.dst_ip);
            if matches!(
                super::session_glue::resolve_install_table_for_session(
                    forwarding, decision, target
                ),
                super::session_glue::InstallTable::Unresolvable
            ) {
                binding
                    .live
                    .table_unavailable_packets
                    .fetch_add(1, Ordering::Relaxed);
                super::session_glue::flag_install_table_purge(binding.worker_id);
                recycle_pending_neigh_source(binding, &pkt, now_ns);
                continue;
            }
        }
        decision.resolution.neighbor_mac = Some(neighbor_mac);
        decision.resolution.disposition = ForwardingDisposition::ForwardCandidate;
        let expected_ports = None;
        let Some(source_frame) = area.slice(pkt.desc.addr as usize, pkt.desc.len as usize) else {
            // #15941 (B4 twin): held descriptor no longer addressable.
            counters.record_forward_build_failure();
            record_exception(
                recent_exceptions,
                &binding.identity(),
                "forward_live_slice_failed",
                pkt.meta.pkt_len as u32,
                Some(pkt.meta),
                None,
                forwarding,
            );
            recycle_pending_neigh_source(binding, &pkt, now_ns);
            continue;
        };
        // A flowless non-first fragment can be parked before its NAT rules
        // are knowable (notably blanket interface SNAT). Once the neighbor
        // resolves, recover the wire protocol and reconstruct only a concrete
        // source rewrite; never transmit a candidate with its internal source.
        let mut retry_nat_counter = None;
        if super::poll_descriptor::frag_assoc::same_family_nat_configured(forwarding)
            && pkt.flow_key.is_none()
            && decision.nat == crate::nat::NatDecision::default()
        {
            let l3_start =
                verified_l3_or_stamp(source_frame, pkt.meta.l3_offset, pkt.meta.addr_family);
            if let Some(l3) = source_frame.get(l3_start..)
                && crate::afxdp::frame::is_non_first_fragment(l3, pkt.meta.addr_family)
            {
                // #15787: `packet_rel_l4_offset_and_protocol` now
                // reports the fragment-no-L4 sentinel (255) for a
                // non-first fragment, not the wire protocol this retry
                // needs to decide ESP/AH passthrough vs NAT. Recover
                // the real protocol from the declared header (IPv4
                // Protocol byte / IPv6 Fragment Next Header), exactly
                // as `flowless_effective_protocol` does for sentinel
                // meta. An unreadable header fails closed as before.
                let Some(protocol) = crate::afxdp::frame::fragment_protocol_from_frame(
                    source_frame,
                    pkt.meta.l3_offset,
                    pkt.meta.addr_family,
                ) else {
                    counters.record_nat_frag_untranslated_dropped();
                    recycle_pending_neigh_source(binding, &pkt, now_ns);
                    continue;
                };
                let Some(mut flow) =
                    crate::afxdp::frame::l3_enforcement_flow_from_frame(source_frame, pkt.meta)
                else {
                    counters.record_nat_frag_untranslated_dropped();
                    recycle_pending_neigh_source(binding, &pkt, now_ns);
                    continue;
                };
                let mut meta = pkt.meta;
                meta.protocol = protocol;
                flow.forward_key.protocol = protocol;
                flow.forward_key.routing_domain = crate::afxdp::forwarding::ingress_routing_domain(
                    forwarding,
                    meta.ingress_ifindex as i32,
                    meta.ingress_vlan_id,
                    pkt.fabric_ingress_zone,
                );
                let ingress_logical = crate::afxdp::forwarding::resolve_ingress_logical_ifindex(
                    forwarding,
                    meta.ingress_ifindex as i32,
                    meta.ingress_vlan_id,
                )
                .unwrap_or(meta.ingress_ifindex as i32);
                let (from_zone_id, to_zone_id) =
                    crate::afxdp::forwarding::zone_pair_ids_for_flow_with_override(
                        forwarding,
                        ingress_logical,
                        None,
                        decision.resolution.egress_ifindex,
                    );
                match super::poll_descriptor::frag_assoc::retry_flowless_fragment_nat(
                    forwarding,
                    &flow,
                    meta,
                    super::poll_descriptor::policy_packet_icmp(source_frame, meta),
                    pkt.fabric_ingress_zone,
                    from_zone_id,
                    to_zone_id,
                    decision.resolution.egress_ifindex,
                    now_ns,
                    binding.worker_id,
                ) {
                    super::poll_descriptor::frag_assoc::RetryFlowlessFragmentNat::Unchanged => {}
                    super::poll_descriptor::frag_assoc::RetryFlowlessFragmentNat::Translate {
                        decision: nat,
                        counter,
                    } => {
                        retry_nat_counter = counter;
                        decision.nat = nat;
                    }
                    super::poll_descriptor::frag_assoc::RetryFlowlessFragmentNat::Drop => {
                        counters.record_nat_frag_untranslated_dropped();
                        recycle_pending_neigh_source(binding, &pkt, now_ns);
                        continue;
                    }
                    super::poll_descriptor::frag_assoc::RetryFlowlessFragmentNat::SourceNatFailure(
                        failure,
                    ) => {
                        super::poll_descriptor::nat_exception::record_source_nat_failure_for_binding(
                            super::poll_descriptor::nat_exception::SourceNatFailureSink {
                                counters,
                                recent_exceptions,
                                ident: &binding.identity(),
                                forwarding,
                            },
                            meta,
                            &flow,
                            from_zone_id,
                            to_zone_id,
                            pkt.desc.len,
                            &failure,
                        );
                        counters.record_nat_frag_untranslated_dropped();
                        recycle_pending_neigh_source(binding, &pkt, now_ns);
                        continue;
                    }
                }
            }
        }
        // #10683 + #13527: recheck the selector fence after retry-time
        // flowless NAT has populated `decision.nat`. The fence examines both
        // the original and translated tuples, so running it above the
        // retry_flowless_fragment_nat block would miss selectors reached only
        // by the deferred source rewrite.
        // This is the same late TX safety check as #10683's initial site.
        if matches!(
            decision.resolution.disposition,
            ForwardingDisposition::MissingNeighbor
                | ForwardingDisposition::ForwardCandidate
                | ForwardingDisposition::FabricRedirect
        ) && pending_meta
            .l3_addrs_unfiltered()
            .is_some_and(|(source, destination)| {
                forwarding.bindless_ipsec_selector_fence.matches_with_nat(
                    source,
                    destination,
                    decision.nat,
                )
            })
        {
            counters.record_transit_ipsec_fence_drop();
            record_exception(
                recent_exceptions,
                &binding.identity(),
                "transit_ipsec_selector_fence",
                pkt.meta.pkt_len as u32,
                Some(pkt.meta),
                None,
                forwarding,
            );
            recycle_pending_neigh_source(binding, &pkt, now_ns);
            continue;
        }
        if let Some(counter) = retry_nat_counter {
            counter.add(pkt.desc.len as u64);
        }
        // #10659 (residual of #9950 F-035): retry-time overlap re-check. A
        // fragment admitted via the MissingNeighbor park-and-retry path was
        // transmitted here without planting its range in the overlap tracker
        // (`PendingNeighPacket` carries no admission and both TX builders below
        // used `overlap_admissions: None`), so a later overlapping fragment of
        // the same datagram was admitted — #9950's "denied in both fragment
        // orders" failed when the head parked. Re-parse the geometry from the
        // buffered frame (the park plants nothing, so this record cannot
        // self-collide) and record it exactly like the ForwardCandidate
        // post-commit hook (`poll_descriptor/mod.rs`): pre-translation range
        // plus the translated re-check. A drop recycles + continues BEFORE
        // CoS/mirror, mirroring the forward path's pre-accounting drop; an
        // admission rides the TX request below and is committed by the queue
        // service on TX accept (or RAII-failed on any later drop, pinning the
        // ranges as protection until TTL — the same lifecycle as the forward
        // queue's reservations).
        let mut retry_overlap_admissions_10659: Option<
            Box<crate::fragment_overlap::OverlapAdmissionTokens>,
        > = None;
        if let crate::fragment_overlap::OverlapParse::Fragment(
            mut okey,
            fragment_next_header,
            start,
            end,
            is_last,
        ) = source_frame
            .get(verified_l3_or_stamp(source_frame, pkt.meta.l3_offset, pkt.meta.addr_family)..)
            .map(|l3| crate::fragment_overlap::overlap_parse(l3, pkt.meta.addr_family as i32))
            .unwrap_or(crate::fragment_overlap::OverlapParse::Unreadable)
        {
            // Routing domain from the ingress SSOT unconditionally — the same
            // expression the inline hook falls back to when `flow` is None, which
            // is every fragment (#2344). The buffered `flow_key` is NOT a safe
            // substitute: a parked first fragment carries the meta-fallback key
            // (`parse_session_flow_from_meta`), which stamps `routing_domain: 0`,
            // while its inline sibling may key under the ingress domain. The
            // validated fabric stamp is carried separately from stage 9 so this
            // retry derives the encoded zone's domain instead of the fabric link's.
            okey.routing_domain = crate::afxdp::forwarding::ingress_routing_domain(
                forwarding,
                pkt.meta.ingress_ifindex as i32,
                pkt.meta.ingress_vlan_id,
                pkt.fabric_ingress_zone,
            );
            // #14321: same ingress-zone stamp as the inline hook (the
            // validated fabric zone carried on the parked packet, else the
            // logical unit's configured zone), so the retry keys under the
            // same zone membership/quota as its inline sibling.
            okey.ingress_zone = crate::afxdp::poll_descriptor::frag_assoc::frag_ingress_zone(
                forwarding,
                pkt.meta,
                pkt.fabric_ingress_zone,
            );
            let mut pre_overlap = forwarding
                .nat64
                .frag_overlap
                .check_and_record_fragment_detailed(
                    okey,
                    start,
                    end,
                    is_last,
                    now_ns,
                    &crate::fragment_overlap::FRAG_OVERLAP_DROPPED,
                );
            let pre_admission = pre_overlap.admission.take();
            let pre_overlap_dropped = pre_overlap.dropped;
            counters.record_frag_overlap_result(pre_overlap, false);
            if pre_overlap_dropped {
                recycle_pending_neigh_source(binding, &pkt, now_ns);
                continue;
            }
            let egress_domain = if forwarding.has_routing_domains {
                forwarding
                    .ifindex_to_routing_domain
                    .get(&decision.resolution.egress_ifindex)
                    .copied()
                    .unwrap_or(0)
            } else {
                0
            };
            let frag_overlap = forwarding.nat64.frag_overlap.clone();
            let mut admissions = crate::fragment_overlap::OverlapAdmissionTokens::new(
                frag_overlap.clone(),
                pre_admission,
                None,
            );
            match crate::fragment_overlap::translated_overlap_key(
                &okey,
                fragment_next_header,
                &decision.nat,
                egress_domain,
            ) {
                crate::fragment_overlap::TranslatedOverlapKey::Key(post_key)
                    if !crate::fragment_overlap::overlap_same_datagram(&post_key, &okey) =>
                {
                    let mut post_overlap = forwarding
                        .nat64
                        .frag_overlap
                        .check_and_record_fragment_detailed(
                            post_key,
                            start,
                            end,
                            is_last,
                            now_ns,
                            &crate::fragment_overlap::FRAG_OVERLAP_POST_NAT_DROPPED,
                        );
                    admissions.post = post_overlap.admission.take();
                    let post_overlap_dropped = post_overlap.dropped;
                    counters.record_frag_overlap_result(post_overlap, true);
                    if post_overlap_dropped {
                        recycle_pending_neigh_source(binding, &pkt, now_ns);
                        continue;
                    }
                }
                crate::fragment_overlap::TranslatedOverlapKey::DropMissingNat64Rewrite => {
                    recycle_pending_neigh_source(binding, &pkt, now_ns);
                    continue;
                }
                _ => {}
            }
            retry_overlap_admissions_10659 = Some(Box::new(admissions));
        }
        // #2362 fold B / #20063: this is the ARP/NDP-resolved retransmit of a
        // real buffered transit frame — build the fragment-safe per-packet match
        // inputs from that frame and stamp the driving session's DPI app/category
        // IDs so dynamic-application terms and deferred input policers match on
        // the deferred-neighbor path identically to the immediate path.
        let mut cos_extra = crate::afxdp::frame::term_match_extra_from_frame(source_frame, pkt.meta);
        if forwarding.has_dpi {
            let dpi_app_id = if pkt.dpi_app_id != 0 {
                pkt.dpi_app_id
            } else {
                sessions
                    .and_then(|s| pkt.flow_key.as_ref().map(|k| s.dpi_state_for(k).0))
                    .unwrap_or(0)
            };
            crate::afxdp::forward_request::stamp_term_match_extra_dpi(
                &mut cos_extra,
                forwarding,
                dpi_app_id,
            );
        }
        // #3642: this is the ARP/NDP-resolved retransmit of a buffered transit
        // frame — the egress output filter must match the POST-NAT on-wire tuple.
        // Derive the egress wire key from the pre-NAT buffered key + this frame's
        // NAT decision (apply-to-this-packet form, correct for both directions).
        // #5158: pass the POST-NAT wire key for the egress output filter but the
        // pre-NAT buffered `flow_key` as the ingress re-walk key — the ingress
        // INPUT filter matched this packet on its pre-NAT tuple.
        let tx_selection_wire_key = pkt
            .flow_key
            .as_ref()
            .map(|key| crate::session::forward_wire_key(key, decision.nat));
        // #7656: the buffered frame can also be FLOWLESS (a non-first fragment
        // whose association carried no key). It has the same defect as the
        // immediate path — every downstream read falls back to the ingress meta,
        // which under NAT64 is the pre-translation family/addresses/protocol —
        // and `decision.nat` is available here just as it is there, so it gets
        // the same synthesized post-NAT tuple rather than a `None` that would
        // leave this path quietly wrong.
        let flowless_wire_flow = if pkt.flow_key.is_none() {
            crate::afxdp::forward_request::l3_wire_session_flow_from_frame(
                source_frame,
                pkt.meta,
                decision.nat,
            )
        } else {
            None
        };
        let flowless_ingress_flow = if pkt.flow_key.is_none() {
            crate::afxdp::frame::l3_enforcement_flow_from_frame(source_frame, pkt.meta)
        } else {
            None
        };
        let logical_ingress = if pkt.meta.fabric_ingress_ifindex == 0 {
            resolve_ingress_logical_ifindex_with_frame(
                forwarding,
                pkt.meta.ingress_ifindex as i32,
                pkt.meta.ingress_vlan_id,
                source_frame,
            )
        } else {
            None
        };
        let cos = resolve_cos_tx_selection_at_prenat_with_logical(
            forwarding,
            decision.resolution.egress_ifindex,
            pkt.meta,
            tx_selection_wire_key.as_ref(),
            pkt.flow_key.as_ref(),
            cos_extra,
            now_ns,
            flowless_wire_flow.as_ref().map(|f| &f.forward_key),
            flowless_ingress_flow.as_ref().map(|flow| &flow.forward_key),
            logical_ingress,
        );
        if cos.drop {
            // #7176 (C179-001): apply the SAME reject-reply / filter-log side
            // effects the immediate forward path applies. Before this, a
            // dropping verdict here recycled the frame silently, so an output
            // filter `then reject` degraded to `then discard` and a `then log`
            // term emitted nothing — for every packet unlucky enough to arrive
            // before its neighbor resolved. `cos` is resolved from the same
            // `resolve_cos_tx_selection_at_prenat` the immediate path uses, so
            // the verdict is identical; only the handling of it diverged.
            //
            // The flow is rebuilt from the buffered pre-NAT session key, which
            // is the deferred equivalent of the immediate path's
            // `tx_selection_flow`. A packet buffered without a key (a non-first
            // fragment, #2357) yields `None` and keeps the silent drop, which
            // matches the immediate path's flowless behaviour (#3615 -- no L4
            // header to synthesize a reply from).
            let deferred_flow = pkt.flow_key.as_ref().map(|key| SessionFlow {
                src_ip: key.src_ip,
                dst_ip: key.dst_ip,
                forward_key: key.clone(),
            });
            crate::afxdp::forward_request::apply_cos_drop_side_effects(
                &cos,
                crate::afxdp::forward_request::CoSDropSideEffects {
                    forwarding,
                    meta: pkt.meta,
                    ingress_ifindex: pkt.meta.ingress_ifindex as i32,
                    egress_ifindex: decision.resolution.egress_ifindex,
                    // A deferred packet is never a fabric ingress: the fabric
                    // redirect path forwards immediately and never buffers.
                    fabric_ingress_zone: None,
                    now_ns,
                    flowless_wire_flow,
                },
                source_frame,
                deferred_flow.as_ref(),
                Some(crate::afxdp::forward_request::ForwardRejectReply {
                    tx_pipeline: &mut binding.tx_pipeline,
                    counters,
                }),
                event_stream,
            );
            // #15941: ring attribution for the deferred output-filter drop
            // (counted in apply_cos_drop_side_effects above).
            record_exception(
                recent_exceptions,
                &binding.identity(),
                "transit_output_filter_drop",
                pkt.meta.pkt_len as u32,
                Some(pkt.meta),
                None,
                forwarding,
            );
            recycle_pending_neigh_source(binding, &pkt, now_ns);
            continue;
        }
        // #20159: L3 -> IRB/BVI egress bridging on deferred neighbor replay.
        // Mirror the immediate dispatcher before generic `target_index` lookup
        // because virtual `irb.<unit>` has no AF_XDP binding.
        if forwarding.l2.has_bridge_domains
            && forwarding
                .l2
                .bvi_by_ifindex
                .contains_key(&decision.resolution.egress_ifindex)
        {
            let ingress_area = UmemAreaHandle::from_umem(&ingress_umem);
            retry_ext::dispatch_retry_bvi(
                left,
                binding,
                right,
                &ingress_area,
                ingress_queue,
                pkt,
                decision,
                cos.queue_id,
                cos.dscp_rewrite,
                expected_ports,
                &mut retry_overlap_admissions_10659,
                now_ns,
                forwarding,
                dynamic_neighbors,
                counters,
                recent_exceptions,
            );
            continue;
        }
        let target_ifindex = if decision.resolution.tx_ifindex > 0 {
            decision.resolution.tx_ifindex
        } else {
            resolve_tx_binding_ifindex(forwarding, decision.resolution.egress_ifindex)
        };
        let Some(target_idx) = binding_lookup.target_index(
            binding_index,
            ingress_ifindex,
            ingress_queue,
            target_ifindex,
        ) else {
            counters.record_no_egress_binding_drop();
            record_exception(
                recent_exceptions,
                &binding.identity(),
                "missing_egress_binding",
                pkt.meta.pkt_len as u32,
                Some(pkt.meta),
                None,
                forwarding,
            );
            recycle_pending_neigh_source(binding, &pkt, now_ns);
            continue;
        };
        let mut staged_mirror = stage_sampled_mirror_clone(
            forwarding,
            pkt.meta.ingress_ifindex as i32,
            pkt.meta.ingress_vlan_id,
            binding.mirror_sample_counter,
            source_frame,
            pkt.meta.into(),
            pkt.flow_key.as_ref(),
        );
        if let Some(staged) = staged_mirror.as_mut() {
            snapshot_staged_mirror_clone(staged, source_frame);
        }
        // #19972: detect MPLS label imposition once for this deferred retry so
        // both TCP segmentation (above) and normal retry (below) preserve labels.
        let retry_mpls_overhead = if forwarding.has_mpls {
            crate::afxdp::mpls_stage::mpls_imposition_overhead_for_frame(
                source_frame,
                pkt.meta.into(),
                &decision,
                forwarding,
            )
        } else {
            0
        };
        // Match the immediate TX path's TCP segmentation before PMTU/PTB:
        // without this deferred path submits the oversized whole frame even
        // when the ordinary dispatcher can split it to the egress MTU.
        if pkt.meta.protocol == PROTO_TCP && !decision.nat.nat64 {
            if let Some(segments) =
                crate::afxdp::frame::segment_forwarded_tcp_frames_from_frame_with_dscp(
                    source_frame,
                    pkt.meta,
                    &decision,
                    forwarding,
                    false,
                    None,
                    Some(dynamic_neighbors),
                    cos.dscp_rewrite,
                )
            {
                let target = binding_by_index_mut(left, binding_index, binding, right, target_idx)
                    .expect("target index resolved from current binding set");
                let mut first_segment = true;
                for (bytes, wg_commit) in segments {
                    #[cfg(any(test, feature = "debug-log"))]
                    let len = bytes.len();
                    // #14661: the retry overlap admission was recorded for
                    // the whole parked datagram; ride it on the FIRST
                    // segment only (mirroring the immediate copy-fallback
                    // at tx/dispatch, which attaches it to enqueued == 0).
                    // Dropping it here failed the admission (Drop = fail),
                    // pinning a transmitted datagram as failed until TTL.
                    let segment_overlap = if first_segment {
                        first_segment = false;
                        retry_overlap_admissions_10659.take()
                    } else {
                        None
                    };
                    let seg_req = TxRequest {
                        bytes,
                        expected_ports: None,
                        expected_addr_family: pkt.meta.addr_family,
                        expected_protocol: pkt.meta.protocol,
                        flow_key: pkt.flow_key.clone(),
                        egress_ifindex: decision.resolution.egress_ifindex,
                        cos_queue_id: cos.queue_id,
                        dscp_rewrite: if decision.resolution.tunnel_endpoint_id != 0
                            || retry_mpls_overhead > 0
                        {
                            None
                        } else {
                            cos.dscp_rewrite
                        },
                        mirror_clone: false,
                        overlap_admissions: segment_overlap,
                        enqueue_ns: 0,
                    };
                    enqueue_retry_local_tx_request(
                        target,
                        seg_req,
                        forwarding,
                        decision.resolution.tunnel_endpoint_id,
                        Some(mirror_targets),
                    );
                    if let Some(commit) = wg_commit {
                        if let Some(engine) = forwarding
                            .wg_engines
                            .get(&decision.resolution.tunnel_endpoint_id)
                        {
                            engine.note_encap_sent(&commit.peer_pubkey, commit.outcome);
                        }
                    }
                    target.tx_counters.pending_copy_tx_packets += 1;
                    dbg_count! {
                        dbg.enqueue_ok += 1;
                        dbg.enqueue_copy += 1;
                        dbg.tx_bytes_total += len as u64;
                        dbg.tx_max_frame = dbg.tx_max_frame.max(len as u32);
                    }
                }
                if let Some(staged) = staged_mirror {
                    commit_staged_mirror_clone(
                        left,
                        binding_index,
                        binding,
                        right,
                        binding_lookup,
                        mirror_targets,
                        forwarding,
                        ingress_queue,
                        staged,
                        source_frame,
                        now_ns,
                    );
                }
                counters.touched = true;
                recycle_pending_neigh_source(binding, &pkt, now_ns);
                continue;
            }
        }
        // #11410: match the immediate forward ordering. The replay output
        // verdict and target binding have both been resolved above; a
        // discard/reject or missing target binding must not trigger a PTB.
        // Only permitted, deliverable candidates reach this PMTU decision.
        let ingress_ident = binding.identity();
        let ptb_outcome =
            super::tx::dispatch::compute_forwarded_egress_ptb_with_dynamic_and_dscp(
                source_frame,
                pkt.meta.into(),
                &decision,
                forwarding,
                decision.nat.nat64,
                decision.resolution.tunnel_endpoint_id != 0,
                &ingress_ident,
                recent_exceptions,
                Some(dynamic_neighbors),
                cos.dscp_rewrite,
            );
        let ptb_reply = ptb_outcome.ptb_reply;
        let mtu_signalled = ptb_outcome.mtu_signalled;
        let outer_fragments = ptb_outcome.outer_fragments;
        let outer_wg_commit = ptb_outcome.outer_wg_commit;
        if let Some(ptb_bytes) = ptb_reply {
            super::tx::dispatch::enqueue_forwarded_ptb_reply(
                binding,
                forwarding,
                event_stream,
                &ingress_ident,
                pkt.meta.into(),
                ptb_bytes,
                now_ns,
                dbg,
                counters,
            );
        }

        // #16512: sub-1280 tunnel delivery via fragmented outers.
        if !outer_fragments.is_empty() {
            let ctx = OuterFragReplayTarget {
                forwarding,
                decision: &decision,
                meta: pkt.meta,
                flow_key: pkt.flow_key.as_ref(),
                cos_queue_id: cos.queue_id,
                dscp_rewrite: None,
                mirror_targets: Some(mirror_targets),
            };
            let delivered = if target_idx == binding_index {
                enqueue_replayed_outer_fragments(
                    binding,
                    outer_fragments,
                    outer_wg_commit,
                    &mut retry_overlap_admissions_10659,
                    &ctx,
                    dbg,
                );
                true
            } else if let Some(target) =
                binding_by_index_mut(left, binding_index, binding, right, target_idx)
            {
                enqueue_replayed_outer_fragments(
                    target,
                    outer_fragments,
                    outer_wg_commit,
                    &mut retry_overlap_admissions_10659,
                    &ctx,
                    dbg,
                );
                true
            } else {
                false
            };
            if delivered {
                counters.touched = true;
                recycle_pending_neigh_source(binding, &pkt, now_ns);
                continue;
            }
        }
        if mtu_signalled {
            counters.touched = true;
            recycle_pending_neigh_source(binding, &pkt, now_ns);
            continue;
        }
        // #19972: labelled routes cannot rewrite in place (label stack grows L2
        // headroom and flips EtherType to 0x8847); delegate to generic labelled builder.
        if retry_mpls_overhead > 0 {
            if retry_ext::dispatch_retry_mpls_labelled(
                left,
                binding_index,
                binding,
                right,
                target_idx,
                forwarding,
                dynamic_neighbors,
                source_frame,
                &pkt,
                &decision,
                cos.queue_id,
                cos.dscp_rewrite,
                expected_ports,
                &mut retry_overlap_admissions_10659,
                counters,
                recent_exceptions,
                dbg,
            ) && let Some(staged) = staged_mirror
            {
                commit_staged_mirror_clone(
                    left,
                    binding_index,
                    binding,
                    right,
                    binding_lookup,
                    mirror_targets,
                    forwarding,
                    ingress_queue,
                    staged,
                    source_frame,
                    now_ns,
                );
            }
            continue;
        }
        // #20191: QinQ egress is excluded from in-place rewrite (14/18B only).
        // Build via the pooled copy builder so stacked S-TAG + C-TAG headers match immediate TX.
        if forwarding.parity.qinq_egress_tag(decision.resolution.egress_ifindex).is_some() {
            let built = area
                .slice(pkt.desc.addr as usize, pkt.desc.len as usize)
                .and_then(|raw| {
                    crate::afxdp::frame::build_forwarded_frame_from_frame_with_options(
                        raw, pkt.meta, &decision, forwarding,
                        crate::afxdp::frame::ForwardFrameBuildOptions {
                            apply_nat_on_fabric: false,
                            expected_ports,
                            dscp_rewrite: cos.dscp_rewrite,
                            allow_sub1280_outer_frag: false,
                        },
                        Some(dynamic_neighbors),
                    )
                });
            if let Some((built_bytes, _)) = built {
                let target_binding = if target_idx == binding_index {
                    Some(&mut *binding)
                } else {
                    binding_by_index_mut(left, binding_index, binding, right, target_idx)
                };
                let forwarded = if let Some(target) = target_binding {
                    #[cfg(any(test, feature = "debug-log"))]
                    let len = built_bytes.len();
                    let qinq_req = TxRequest {
                        bytes: built_bytes,
                        expected_ports: None,
                        expected_addr_family: pkt.meta.addr_family,
                        expected_protocol: pkt.meta.protocol,
                        flow_key: pkt.flow_key.clone(),
                        egress_ifindex: decision.resolution.egress_ifindex,
                        cos_queue_id: cos.queue_id,
                        dscp_rewrite: cos.dscp_rewrite,
                        mirror_clone: false,
                        overlap_admissions: retry_overlap_admissions_10659.take(),
                        enqueue_ns: 0,
                    };
                    enqueue_retry_local_tx_request(
                        target,
                        qinq_req,
                        forwarding,
                        decision.resolution.tunnel_endpoint_id,
                        Some(mirror_targets),
                    );
                    target.tx_counters.pending_copy_tx_packets += 1;
                    dbg_count! {
                        dbg.enqueue_ok += 1;
                        dbg.enqueue_copy += 1;
                        dbg.tx_bytes_total += len as u64;
                        dbg.tx_max_frame = dbg.tx_max_frame.max(len as u32);
                    }
                    counters.touched = true;
                    true
                } else {
                    crate::afxdp::cos::redirect_pool::recycle(built_bytes);
                    counters.record_no_egress_binding_drop();
                    record_exception(
                        recent_exceptions, &binding.identity(), "missing_egress_binding",
                        pkt.meta.pkt_len as u32, Some(pkt.meta), None, forwarding,
                    );
                    false
                };
                if forwarded {
                    if let Some(staged) = staged_mirror {
                        commit_staged_mirror_clone(
                            left, binding_index, binding, right, binding_lookup, mirror_targets,
                            forwarding, ingress_queue, staged, source_frame, now_ns,
                        );
                    }
                }
            } else {
                counters.record_forward_build_failure();
                record_exception(
                    recent_exceptions, &binding.identity(), "forward_build_failed",
                    pkt.meta.pkt_len as u32, Some(pkt.meta), None, forwarding,
                );
            }
            recycle_pending_neigh_source(binding, &pkt, now_ns);
            continue;
        }
        let selected_tcp_mss = select_tcp_mss(forwarding, &decision, &pkt.meta.into());
        let Some(rewrite_result) = rewrite_forwarded_frame_in_place(
            &*area,
            pkt.desc,
            pkt.meta,
            &decision,
            false,
            expected_ports,
            selected_tcp_mss,
        ) else {
            // #15941: deferred in-place rewrite declined (TTL/hop <= 1,
            // L2 plan, malformed frame) — the immediate twin funnels to
            // the counted build-failure handler; name it here too.
            counters.record_forward_build_failure();
            record_exception(
                recent_exceptions,
                &binding.identity(),
                "forward_build_failed",
                pkt.meta.pkt_len as u32,
                Some(pkt.meta),
                None,
                forwarding,
            );
            recycle_pending_neigh_source(binding, &pkt, now_ns);
            continue;
        };
        let mut req = PreparedTxRequest {
            offset: rewrite_result.offset,
            len: rewrite_result.len,
            recycle: PreparedTxRecycle::fill_on_slot(
                ingress_slot,
                rewrite_result.offset,
                pkt.desc.addr,
            ),
            expected_ports: None,
            expected_addr_family: pkt.meta.addr_family,
            expected_protocol: pkt.meta.protocol,
            flow_key: pkt.flow_key.clone(),
            egress_ifindex: decision.resolution.egress_ifindex,
            cos_queue_id: cos.queue_id,
            dscp_rewrite: cos.dscp_rewrite,
            mirror_clone: false,
            overlap_admissions: retry_overlap_admissions_10659.take(),
            enqueue_ns: 0,
        };
        let mut forwarded = false;
        let source_is_tx_pool =
            (pkt.meta.meta_flags & crate::afxdp::loopback_pair::LOOPBACK_REINJECT_INGRESS_FLAG) != 0;
        if let Some(target) =
            binding_by_index_mut(left, binding_index, binding, right, target_idx)
        {
            let same_binding = target_idx == binding_index;
            // §8916 / #19995: prepared zero-copy TX requires an RX-origin
            // descriptor (`!source_is_tx_pool`, so `FillOnSlot` never migrates
            // an `lt-*` TX-pool descriptor into RX fill) AND a shared UMEM
            // allocation. Otherwise fall back to the single-copy local TX path
            // and recycle `pkt.addr` to its true origin pool.
            if !source_is_tx_pool
                && (same_binding || target.umem.shares_allocation_with(&ingress_umem))
            {
                forwarded = true;
                target.tx_pipeline.pending_tx_prepared.push_back(req);
                bound_pending_tx_prepared(target, shared_recycles);
                target.tx_counters.pending_in_place_tx_packets += 1;
                target
                    .tx_counters
                    .record_in_place_l2_rewrite(rewrite_result.l2_rewrite);
            } else if let Some(bytes) =
                area.slice(rewrite_result.offset as usize, rewrite_result.len as usize)
            {
                #[cfg(any(test, feature = "debug-log"))]
                let len = bytes.len();
                target.tx_pipeline.pending_tx_local.push_back(TxRequest {
                    bytes: bytes.to_vec().into(),
                    expected_ports: req.expected_ports,
                    expected_addr_family: req.expected_addr_family,
                    expected_protocol: req.expected_protocol,
                    flow_key: req.flow_key,
                    egress_ifindex: req.egress_ifindex,
                    cos_queue_id: req.cos_queue_id,
                    dscp_rewrite: req.dscp_rewrite,
                    mirror_clone: req.mirror_clone,
                    overlap_admissions: req.overlap_admissions.take(),
                    enqueue_ns: req.enqueue_ns,
                });
                bound_pending_tx_local(target);
                forwarded = true;
                target.tx_counters.pending_copy_tx_packets += 1;
                if !same_binding {
                    target.tx_counters.neighbor_retry_cross_umem_copies += 1;
                }
                dbg_count! {
                    dbg.enqueue_ok += 1;
                    dbg.enqueue_copy += 1;
                    dbg.tx_bytes_total += len as u64;
                    dbg.tx_max_frame = dbg.tx_max_frame.max(len as u32);
                }
                recycle_pending_neigh_source(binding, &pkt, now_ns);
            } else {
                // The rewritten extent is not addressable in our own area --
                // recycle rather than submit anything. #15941 (B4 twin).
                counters.record_forward_build_failure();
                record_exception(
                    recent_exceptions,
                    &binding.identity(),
                    "forward_live_slice_failed",
                    pkt.meta.pkt_len as u32,
                    Some(pkt.meta),
                    None,
                    forwarding,
                );
                recycle_pending_neigh_source(binding, &pkt, now_ns);
            }
        } else {
            // #15941: target binding vanished between lookup and use.
            counters.record_no_egress_binding_drop();
            record_exception(
                recent_exceptions,
                &binding.identity(),
                "missing_egress_binding",
                pkt.meta.pkt_len as u32,
                Some(pkt.meta),
                None,
                forwarding,
            );
            recycle_pending_neigh_source(binding, &pkt, now_ns);
        }
        if forwarded {
            if let Some(staged) = staged_mirror {
                commit_staged_mirror_clone(
                    left,
                    binding_index,
                    binding,
                    right,
                    binding_lookup,
                    mirror_targets,
                    forwarding,
                    ingress_queue,
                    staged,
                    source_frame,
                    now_ns,
                );
            }
        }
    }
    apply_shared_recycles(
        left,
        binding_index,
        binding,
        right,
        binding_lookup,
        shared_recycles,
    );
}

pub(in crate::afxdp) struct OuterFragReplayTarget<'a> {
    pub(in crate::afxdp) forwarding: &'a ForwardingState,
    pub(in crate::afxdp) decision: &'a SessionDecision,
    pub(in crate::afxdp) meta: UserspaceDpMeta,
    pub(in crate::afxdp) flow_key: Option<&'a SessionKey>,
    pub(in crate::afxdp) cos_queue_id: Option<u8>,
    pub(in crate::afxdp) dscp_rewrite: Option<u8>,
    pub(in crate::afxdp) mirror_targets: Option<&'a MirrorTargetMap>,
}

/// #20099: enqueue a neighbor-retry TX request onto its canonical sequenced-GRE
/// TX owner binding when applicable, falling back to `target.tx_pipeline.pending_tx_local`.
#[inline]
fn enqueue_retry_local_tx_request(
    target: &mut BindingWorker,
    req: TxRequest,
    forwarding: &ForwardingState,
    tunnel_endpoint_id: u16,
    mirror_targets: Option<&MirrorTargetMap>,
) {
    if let Some(mirror_targets) = mirror_targets
        && let Some(owner_live) = crate::afxdp::gre_seq_tx::gre_seq_tx_owner_live(
            forwarding,
            tunnel_endpoint_id,
            target.ifindex,
            mirror_targets,
        )
        && !Arc::ptr_eq(owner_live, &target.live)
    {
        if let Err(rejected) = owner_live.try_enqueue_tx_owned(req) {
            crate::afxdp::cos::redirect_pool::recycle(rejected.bytes);
        }
        return;
    }
    target.tx_pipeline.pending_tx_local.push_back(req);
    bound_pending_tx_local(target);
}

/// #16512 / #19530: enqueue sub-1280 fragmented tunnel outers onto `target`
/// by value (zero per-fragment clone), attaching retry fragment-overlap
/// admission tokens to fragment 0 only and committing the deferred WireGuard
/// encap stats after TX admission.
pub(in crate::afxdp) fn enqueue_replayed_outer_fragments(
    target: &mut BindingWorker,
    outer_fragments: Vec<Vec<u8>>,
    outer_wg_commit: Option<crate::afxdp::frame::WgEncapCommit>,
    overlap_admissions: &mut Option<Box<crate::fragment_overlap::OverlapAdmissionTokens>>,
    ctx: &OuterFragReplayTarget<'_>,
    dbg: &mut DebugPollCounters,
) {
    #[cfg(not(any(test, feature = "debug-log")))]
    let _ = dbg;
    for frag in outer_fragments {
        #[cfg(any(test, feature = "debug-log"))]
        let len = frag.len();
        let req = TxRequest {
            bytes: frag.into(),
            expected_ports: None,
            expected_addr_family: ctx.meta.addr_family,
            expected_protocol: ctx.meta.protocol,
            flow_key: ctx.flow_key.cloned(),
            egress_ifindex: ctx.decision.resolution.egress_ifindex,
            cos_queue_id: ctx.cos_queue_id,
            dscp_rewrite: ctx.dscp_rewrite,
            mirror_clone: false,
            overlap_admissions: overlap_admissions.take(),
            enqueue_ns: 0,
        };
        enqueue_retry_local_tx_request(
            target,
            req,
            ctx.forwarding,
            ctx.decision.resolution.tunnel_endpoint_id,
            ctx.mirror_targets,
        );
        target.tx_counters.pending_copy_tx_packets += 1;
        dbg_count! {
            dbg.enqueue_ok += 1;
            dbg.enqueue_copy += 1;
            dbg.tx_bytes_total += len as u64;
            dbg.tx_max_frame = dbg.tx_max_frame.max(len as u32);
        }
    }
    if let Some(commit) = outer_wg_commit {
        if let Some(engine) = ctx
            .forwarding
            .wg_engines
            .get(&ctx.decision.resolution.tunnel_endpoint_id)
        {
            engine.note_encap_sent(&commit.peer_pubkey, commit.outcome);
        }
    }
}

#[path = "neighbor_dispatch_qinq.rs"]
mod qinq;
#[path = "neighbor_dispatch_retry_ext.rs"]
mod retry_ext;
pub(in crate::afxdp) use qinq::{
    learn_dynamic_neighbor_after_admission_ref_with_logical,
    learn_dynamic_neighbor_after_admission_with_logical,
    learn_dynamic_neighbor_from_packet_with_logical,
};
use qinq::{rx_learn_keys_with_logical, rx_src_ip_on_link};

#[cfg(test)]
pub(super) fn learn_dynamic_neighbor_from_packet(
    area: &MmapArea,
    desc: XdpDesc,
    meta: UserspaceDpMeta,
    src_ip: IpAddr,
    now_ns: u64,
    last_learned_neighbor: &mut LearnedNeighborDedup,
    forwarding: &ForwardingState,
    dynamic_neighbors: &Arc<ShardedNeighborMap>,
) {
    learn_dynamic_neighbor_from_packet_with_logical(
        area,
        desc,
        meta,
        None,
        src_ip,
        now_ns,
        last_learned_neighbor,
        forwarding,
        dynamic_neighbors,
    );
}

#[cfg(test)]
thread_local! {
    /// #18533 round 2 test instrument: post-admission learns that went past
    /// the fresh-duplicate fast path to the on-link test and full learn.
    pub(in crate::afxdp) static POST_ADMISSION_FULL_LEARNS_FOR_TEST: std::cell::Cell<u64> =
        const { std::cell::Cell::new(0) };
}

/// Outcome of `learn_dynamic_neighbor_after_admission_ref_with_logical`, used by
/// `FlowCacheEntry` to memoize off-link negative verdicts and positive fresh
/// learns per published forwarding epoch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::afxdp) enum PostAdmissionNeighborLearnOutcome {
    Fresh,
    OffLink,
    Learned,
    Skipped,
}

/// Learn only after policy admission, and only for an address in the directly
/// connected ingress prefix. Transit packets pair remote source IPs with the
/// upstream router MAC, poisoning neighbors and consuming bounded capacity.
#[cfg(test)]
#[inline]
pub(super) fn learn_dynamic_neighbor_after_admission(
    meta: UserspaceDpMeta,
    src_ip: IpAddr,
    src_mac: [u8; 6],
    now_ns: u64,
    last_learned_neighbor: &mut LearnedNeighborDedup,
    forwarding: &ForwardingState,
    dynamic_neighbors: &Arc<ShardedNeighborMap>,
) {
    let _ = learn_dynamic_neighbor_after_admission_ref_with_logical(
        &meta,
        None,
        src_ip,
        src_mac,
        now_ns,
        last_learned_neighbor,
        forwarding,
        dynamic_neighbors,
    );
}

#[expect(
    clippy::too_many_arguments,
    reason = "#17200: wide dataplane signature; census in docs/log/17200.md"
)]
fn learn_dynamic_neighbor_from_frame(
    area: &MmapArea,
    desc: XdpDesc,
    meta: UserspaceDpMeta,
    logical_override: Option<i32>,
    src_ip: IpAddr,
    now_ns: u64,
    last_learned_neighbor: &mut LearnedNeighborDedup,
    forwarding: &ForwardingState,
    dynamic_neighbors: &Arc<ShardedNeighborMap>,
) {
    let Some(frame) = area.slice(desc.addr as usize, desc.len as usize) else {
        return;
    };
    if frame.len() < 12 {
        return;
    }
    let mut src_mac = [0u8; 6];
    src_mac.copy_from_slice(&frame[6..12]);
    // #13948/#19728: validate on-link membership against the resolved QinQ
    // logical unit when present while preserving synthetic fabric source MACs.
    if !crate::afxdp::forwarding::is_synthetic_fabric_source_mac(&src_mac)
        && !rx_src_ip_on_link(forwarding, &meta, logical_override, src_ip)
    {
        return;
    }
    let _ = learn_dynamic_neighbor_with_mac(
        &meta,
        logical_override,
        src_ip,
        src_mac,
        last_learned_neighbor,
        forwarding,
        dynamic_neighbors,
        now_ns,
    );
}

#[expect(
    clippy::too_many_arguments,
    reason = "#17200: wide dataplane signature; census in docs/log/17200.md"
)]
fn learn_dynamic_neighbor_with_mac(
    meta: &UserspaceDpMeta,
    logical_override: Option<i32>,
    src_ip: IpAddr,
    src_mac: [u8; 6],
    last_learned_neighbor: &mut LearnedNeighborDedup,
    forwarding: &ForwardingState,
    dynamic_neighbors: &Arc<ShardedNeighborMap>,
    now_ns: u64,
) -> bool {
    // #3075/#11337: skip xpf's own synthetic fabric-zone (V1) or
    // interface-scope (V2) source MAC (#12051 shares the predicate but keeps
    // this skip's original ingress-agnostic semantics: a forwarded admitted
    // fabric frame reaches this leg too, so the guard stays in the shared MAC
    // path).
    if crate::afxdp::forwarding::is_synthetic_fabric_source_mac(&src_mac) {
        return false;
    }
    if !crate::afxdp::frame::neighbor_mac_is_learnable(src_mac) {
        return false;
    }
    let dedup_ingress_ifindex = logical_override.unwrap_or(meta.ingress_ifindex as i32);
    let learned = LearnedNeighborKey {
        ingress_ifindex: dedup_ingress_ifindex,
        ingress_vlan_id: meta.ingress_vlan_id,
        src_ip,
        src_mac,
    };
    if last_learned_neighbor.key == Some(learned)
        && neighbor_ip_is_learnable(src_ip)
        && !forwarding.owns_configured_ip(src_ip)
    {
        let (keys, n) = rx_learn_keys_with_logical(
            forwarding,
            meta.ingress_ifindex as i32,
            meta.ingress_vlan_id,
            logical_override,
            src_ip,
        );
        let epochs = rx_learn_epochs(dynamic_neighbors, &keys[..n]);
        let logical_alias_ifindex = if n == 2 { keys[1].0 } else { 0 };
        let same_keys = last_learned_neighbor.logical_alias_ifindex == logical_alias_ifindex;
        if same_keys
            && now_ns.saturating_sub(last_learned_neighbor.last_refresh_ns)
                < super::sharded_neighbor::RX_LEARNED_NEIGHBOR_REFRESH_INTERVAL_NS
            && epochs[..n] == last_learned_neighbor.epochs[..n]
        {
            last_learned_neighbor.forwarding_epoch = forwarding.publish_epoch;
            return true;
        }
        if dynamic_neighbors.refresh_rx_learned_pair(&keys[..n], src_mac, now_ns) {
            *last_learned_neighbor = rx_learn_dedup_state(
                dedup_ingress_ifindex,
                meta.ingress_vlan_id,
                src_ip,
                src_mac,
                keys,
                n,
                now_ns,
                epochs,
                forwarding.publish_epoch,
            );
            return true;
        }
    }
    if let Some(refreshed) = learn_dynamic_neighbor_with_mode(
        forwarding,
        dynamic_neighbors,
        meta.ingress_ifindex as i32,
        meta.ingress_vlan_id,
        logical_override,
        src_ip,
        src_mac,
        now_ns,
    ) {
        *last_learned_neighbor = refreshed;
        return true;
    }
    false
}

/// Test helper matching the production create/refresh-only RX source-learn
/// contract (#10854/#13644/#20300): creates missing entries and refreshes the
/// same MAC, but refuses to replace an existing differing MAC.
#[cfg(test)]
pub(super) fn learn_dynamic_neighbor(
    forwarding: &ForwardingState,
    dynamic_neighbors: &Arc<ShardedNeighborMap>,
    ingress_ifindex: i32,
    ingress_vlan_id: u16,
    src_ip: IpAddr,
    src_mac: [u8; 6],
) {
    let _ = learn_dynamic_neighbor_with_mode(
        forwarding,
        dynamic_neighbors,
        ingress_ifindex,
        ingress_vlan_id,
        None,
        src_ip,
        src_mac,
        monotonic_nanos(),
    );
}

/// #1787: pure decision helper for the cheap-first RX learn pre-check.
/// `current` holds the pre-read MAC (or `None` on miss) for each
/// candidate key; a bulk write is needed iff ANY entry is missing or
/// differs from `src_mac`. Factored out so the elision decision is
/// unit-testable directly — an elided write and an idempotent
/// overwrite leave identical map contents (RX learn bumps no
/// generation), so map-state comparison alone cannot prove elision.
pub(super) fn pair_write_needed(current: &[Option<[u8; 6]>], src_mac: [u8; 6]) -> bool {
    current.iter().any(|mac| *mac != Some(src_mac))
}

fn rx_learn_keys(
    forwarding: &ForwardingState,
    ingress_ifindex: i32,
    ingress_vlan_id: u16,
    src_ip: IpAddr,
) -> ([(i32, IpAddr); 2], usize) {
    let mut keys = [(ingress_ifindex, src_ip), (0, src_ip)];
    let mut n = 1;
    if let Some(logical_ifindex) =
        resolve_ingress_logical_ifindex(forwarding, ingress_ifindex, ingress_vlan_id)
        && logical_ifindex > 0
        && logical_ifindex != ingress_ifindex
    {
        keys[1] = (logical_ifindex, src_ip);
        n = 2;
    }
    (keys, n)
}

fn rx_learn_epochs(dynamic_neighbors: &ShardedNeighborMap, keys: &[(i32, IpAddr)]) -> [u32; 2] {
    let mut epochs = [0; 2];
    for (slot, key) in epochs.iter_mut().zip(keys) {
        *slot = dynamic_neighbors.mac_change_epoch_for(key);
    }
    epochs
}

#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
fn rx_learn_dedup_state(
    ingress_ifindex: i32,
    ingress_vlan_id: u16,
    src_ip: IpAddr,
    src_mac: [u8; 6],
    keys: [(i32, IpAddr); 2],
    key_count: usize,
    now_ns: u64,
    epochs: [u32; 2],
    forwarding_epoch: u64,
) -> LearnedNeighborDedup {
    let mut shard_indices = [0u16; 2];
    for (slot, key) in shard_indices.iter_mut().zip(keys[..key_count].iter()) {
        *slot = ShardedNeighborMap::shard_index(key) as u16;
    }
    LearnedNeighborDedup {
        key: Some(LearnedNeighborKey {
            ingress_ifindex,
            ingress_vlan_id,
            src_ip,
            src_mac,
        }),
        last_refresh_ns: now_ns,
        logical_alias_ifindex: if key_count == 2 { keys[1].0 } else { 0 },
        epochs,
        shard_indices,
        forwarding_epoch,
    }
}

/// #18533 round 2: is this packet's source a FRESH duplicate of the last
/// learn, so the learn would coalesce to a no-op?
///
/// True only when all of these hold: the stored state was derived under the
/// live published forwarding snapshot (nonzero `publish_epoch`), its key is
/// this packet's `(ingress, VLAN, source IP, source MAC)`, the coalescing
/// interval has not elapsed, and the neighbor epochs of the stored keys are
/// unchanged. Both learn paths (`learn_dynamic_neighbor_after_admission`,
/// `learn_dynamic_neighbor_from_frame`) store a state only after the source
/// passed the on-link test (the frame path skips it only for a synthetic
/// fabric MAC, which `learn_dynamic_neighbor_with_mac` then refuses before
/// storing), the source-MAC gates, the learnable-class and owned-IP gates and
/// the alias resolution. The non-MAC ones are pure functions of the snapshot
/// and the MAC is part of the key — so under the same snapshot they still hold,
/// and `learn_dynamic_neighbor_with_mac`'s dedup leg would return at the
/// same interval/epoch test. A MAC replacement or removal bumps a neighbor
/// epoch and fails this test on the next packet, exactly as it bypasses that
/// leg. Unpublished snapshots (fixtures) never take this path.
#[inline]
#[expect(
    clippy::too_many_arguments,
    reason = "#19728: carries resolved QinQ logical ingress into dedup check"
)]
fn learned_neighbor_is_fresh(
    dedup: &LearnedNeighborDedup,
    meta: &UserspaceDpMeta,
    logical_override: Option<i32>,
    src_ip: IpAddr,
    src_mac: [u8; 6],
    now_ns: u64,
    forwarding: &ForwardingState,
    dynamic_neighbors: &ShardedNeighborMap,
) -> bool {
    let epoch = forwarding.publish_epoch;
    let dedup_ingress_ifindex = logical_override.unwrap_or(meta.ingress_ifindex as i32);
    if epoch == 0
        || dedup.forwarding_epoch != epoch
        || now_ns.saturating_sub(dedup.last_refresh_ns)
            >= super::sharded_neighbor::RX_LEARNED_NEIGHBOR_REFRESH_INTERVAL_NS
        || dedup.key
            != Some(LearnedNeighborKey {
                ingress_ifindex: dedup_ingress_ifindex,
                ingress_vlan_id: meta.ingress_vlan_id,
                src_ip,
                src_mac,
            })
    {
        return false;
    }
    let n = if dedup.logical_alias_ifindex != 0 {
        2
    } else {
        1
    };
    dynamic_neighbors.shard_mac_epoch(dedup.shard_indices[0] as usize) == dedup.epochs[0]
        && (n == 1
            || dynamic_neighbors.shard_mac_epoch(dedup.shard_indices[1] as usize)
                == dedup.epochs[1])
}

#[expect(
    clippy::too_many_arguments,
    reason = "#19728: carries resolved QinQ logical ingress into neighbor insert"
)]
fn learn_dynamic_neighbor_with_mode(
    forwarding: &ForwardingState,
    dynamic_neighbors: &Arc<ShardedNeighborMap>,
    ingress_ifindex: i32,
    ingress_vlan_id: u16,
    logical_override: Option<i32>,
    src_ip: IpAddr,
    src_mac: [u8; 6],
    now_ns: u64,
) -> Option<LearnedNeighborDedup> {
    // #4889: illegitimate source-IP CLASS gate on the #1787 RX source-MAC
    // learn path, mirroring the #2790 unicast-only gate the ARP-reply and
    // NDP-NA learn arms already apply in poll_stages.rs. Unlike those L2
    // advert paths, this 5th learn path derives the neighbor identity from
    // a LIVE transit frame's L3 source (`flow.src_ip`) — an attacker can
    // therefore send a normal TCP/UDP packet with a unicast source MAC but
    // a spoofed source IP whose CLASS can never name a real next-hop host
    // (unspecified `0.0.0.0`/`::`, loopback `127/8`/`::1`, multicast
    // `224/4`/`ff00::/8`, or the IPv4 limited broadcast
    // `255.255.255.255`). Caching such a `(ingress_ifindex, spoofed_ip) ->
    // src_mac` entry poisons the userspace `dynamic_neighbors` map (and,
    // via `add_kernel_neighbor` on the ARP/NDP siblings, could feed the
    // kernel table) with an impossible next-hop identity. Reuse the single
    // source of truth `neighbor_ip_is_learnable` (handles v4+v6) rather
    // than re-deriving the class checks. Runs BEFORE the own-IP gate and
    // the `learn_pair_if_changed` insert so a rejected learn neither caches
    // nor bumps `mac_change_epoch` (#3048/#3169). Rejection means
    // do-not-learn only — the packet still forwards; this is a learn-path
    // guard, not a packet filter.
    if !neighbor_ip_is_learnable(src_ip) {
        return None;
    }
    // #3182: anti-poisoning own-IP gate on the #1787 RX source-MAC learn
    // path, mirroring the #2851 ARP/NDP gate in poll_stages.rs. An attacker
    // can spoof a transit packet whose SOURCE IP is one of the router's own
    // configured interface IPs; never cache `(ingress_ifindex, our_own_ip)
    // -> attacker_mac`. Driven from the NAT-decoupled
    // `configured_iface_v*` set (via `owns_configured_ip`) so the
    // NAT-excluded WAN/SNAT interface IP — the only forwarding-relevant
    // own-IP overlap on this path — is rejected too. Runs BEFORE the
    // dedup pre-check / `learn_pair_if_changed` insert so a rejected own-IP
    // neither caches nor bumps `mac_change_epoch` (#3048/#3169). Genuine
    // non-own neighbors are unaffected.
    if forwarding.owns_configured_ip(src_ip) {
        return None;
    }
    let dedup_ingress_ifindex = logical_override.unwrap_or(ingress_ifindex);
    // #1787: stack array, no per-packet heap alloc. At most 2 keys:
    // the physical ingress ifindex plus the resolved logical (VLAN
    // sub-) ifindex when it differs (or the resolved QinQ synthetic
    // unit alone when `logical_override` is set). keys[1] stays an unused
    // placeholder when n == 1.
    let (keys, n) = rx_learn_keys_with_logical(
        forwarding,
        ingress_ifindex,
        ingress_vlan_id,
        logical_override,
        src_ip,
    );
    // Capture epochs before the map precheck/write. A concurrent mutation
    // leaves this stamp stale and makes the next duplicate take the slow leg.
    let epochs = rx_learn_epochs(dynamic_neighbors, &keys[..n]);
    // #1787 cheap-first pre-check: 1-2 single-shard reads replace the
    // unconditional 64-shard bulk acquisition in the steady state
    // (every key already maps to src_mac → return with no write, no
    // bulk lock, no alloc).
    //
    // A no-op learn linearizes at the locked precheck. Epochs were sampled
    // before it, so a concurrent removal/replacement advances the live stamp
    // beyond the per-binding copy and forces the next packet through refresh
    // or the full pair-learn path.
    //
    // For an unchanged source and effective VLAN alias, repeated packets use
    // the lock-free per-binding leg for at most one second. At its boundary the
    // existing single-shard refresh is tried; a missing or changed key falls
    // through here to the established cap/admission-guarded pair writer.
    let mut current: [Option<[u8; 6]>; 2] = [None, None];
    // #5673: track whether EVERY candidate key is a NEW learn whose shard is
    // already at the per-shard cap. `get_with_capacity` reads the MAC and the
    // shard fullness under ONE shard lock (same cost as the former `get`), so
    // the pre-check pays no extra lock. Starts true and is cleared the moment
    // any key is already present (an update, not growth) OR any key's shard
    // still has room (a learnable new key).
    let mut all_new_at_cap = n > 0;
    for (slot, key) in current.iter_mut().zip(keys[..n].iter()) {
        let (entry, shard_full) =
            dynamic_neighbors.get_with_capacity_for_rx_learn(key, src_mac, now_ns);
        *slot = entry.map(|e| e.mac);
        if entry.is_some() || !shard_full {
            all_new_at_cap = false;
        }
    }
    if !pair_write_needed(&current[..n], src_mac) {
        return Some(rx_learn_dedup_state(
            dedup_ingress_ifindex,
            ingress_vlan_id,
            src_ip,
            src_mac,
            keys,
            n,
            now_ns,
            epochs,
            forwarding.publish_epoch,
        ));
    }
    // #10854/#13644/#20300: RX source learning may create a missing entry or
    // refresh the same MAC, but a transit packet must not replace a live
    // binding. The all-shard method below repeats this guard atomically to
    // close the precheck/write race.
    if current[..n]
        .iter()
        .any(|mac| mac.is_some_and(|mac| mac != src_mac))
    {
        dynamic_neighbors.note_rx_learn_overwrite_refusal();
        return None;
    }
    // #5673: pure spoofed-source flood — every candidate key is a NEW learn
    // whose shard is at the per-shard cap, so `learn_pair_if_changed` would
    // refuse the pair wholesale. Skip the 64-shard `with_all_shards`
    // acquisition entirely: taking that bulk lock on every flood packet is
    // the all-shard serialization the M02/#5673 DoS relied on. Account the
    // refusal so it is observable, exactly like the authoritative refusal in
    // `learn_pair_if_changed` (which still covers the mixed-key and TOCTOU
    // cases where a shard fills between this pre-check and the bulk lock).
    if all_new_at_cap {
        dynamic_neighbors.note_learn_cap_drop();
        return None;
    }
    // #10854/#13644/#20300: all production RX source-learn paths (both
    // pre-admission and post-admission) are create/refresh-only and refuse to
    // overwrite a live differing MAC. Genuine MAC moves converge through
    // solicited ARP/NDP and the #19231 held-MAC verification path.
    let installed = dynamic_neighbors.learn_pair_if_absent_or_same_at(
        &keys[..n],
        NeighborEntry { mac: src_mac },
        now_ns,
    );
    if installed {
        Some(rx_learn_dedup_state(
            dedup_ingress_ifindex,
            ingress_vlan_id,
            src_ip,
            src_mac,
            keys,
            n,
            now_ns,
            epochs,
            forwarding.publish_epoch,
        ))
    } else {
        None
    }
}


#[cfg(test)]
#[path = "neighbor_dispatch_mirror_tests.rs"]
mod mirror_tests;

#[cfg(test)]
#[path = "neighbor_dispatch_deferred_verdict_tests.rs"]
mod deferred_verdict_tests;
#[cfg(test)]
#[path = "neighbor_dispatch_ipsec_selector_fence_10683_tests.rs"]
mod ipsec_selector_fence_10683_tests;
#[cfg(test)]
#[path = "neighbor_dispatch_retry_nat_fence_13527_tests.rs"]
mod retry_nat_fence_13527_tests;
#[cfg(test)]
#[path = "neighbor_dispatch_seed_timeout_10267_tests.rs"]
mod seed_timeout_10267_tests;

#[cfg(test)]
mod cold_start_probe_schedule_tests {
    use super::{PROBE_SCHEDULE_NS, probe_due};

    #[test]
    fn schedule_values_match_design() {
        // Pin the exact schedule so accidental edits fail the build
        // rather than silently regressing the cold-start design from
        // GEMINI-NEXT.md Section 3.
        assert_eq!(
            PROBE_SCHEDULE_NS,
            &[10_000_000u64, 60_000_000u64, 260_000_000u64],
        );
    }

    #[test]
    fn schedule_is_strictly_monotonic() {
        for window in PROBE_SCHEDULE_NS.windows(2) {
            assert!(
                window[0] < window[1],
                "PROBE_SCHEDULE_NS must be strictly increasing: {:?}",
                PROBE_SCHEDULE_NS
            );
        }
    }

    #[test]
    fn probe_due_fires_only_at_or_after_schedule_boundary() {
        let first = PROBE_SCHEDULE_NS[0];
        assert!(!probe_due(first - 1, 0));
        assert!(probe_due(first, 0));
        assert!(probe_due(first + 1, 0));
    }

    #[test]
    fn probe_due_walks_each_schedule_slot() {
        // After attempts=0 fires, probe_due(elapsed, 1) must wait until
        // PROBE_SCHEDULE_NS[1]; same for each subsequent slot.
        for (idx, &target) in PROBE_SCHEDULE_NS.iter().enumerate() {
            let attempts = idx as u8;
            assert!(
                !probe_due(target.saturating_sub(1), attempts),
                "slot {idx} should not fire one ns before target",
            );
            assert!(
                probe_due(target, attempts),
                "slot {idx} should fire at target",
            );
        }
    }

    #[test]
    fn probe_due_returns_false_after_schedule_exhausted() {
        let exhausted = PROBE_SCHEDULE_NS.len() as u8;
        // Even with elapsed_ns = u64::MAX, no further probes once
        // every slot has fired.
        assert!(!probe_due(u64::MAX, exhausted));
        assert!(!probe_due(u64::MAX, exhausted.saturating_add(1)));
    }

    #[test]
    fn schedule_total_window_under_pending_neigh_timeout() {
        // The schedule must finish before the SMALLEST possible
        // PENDING_NEIGH_TIMEOUT so all 3 retries fire while the packet
        // is still queued, regardless of whether option D's fast 800ms
        // timeout (kernel retrans confirmed <=250ms) or the 2000ms
        // fallback is active (#1636). We gate on the 800ms fast value
        // minus a 100ms margin so the assertion holds under both paths.
        let last = *PROBE_SCHEDULE_NS.last().expect("schedule non-empty");
        let min_timeout = super::super::forwarding_build::PENDING_NEIGH_TIMEOUT_FAST_NS;
        assert!(
            min_timeout < super::PENDING_NEIGH_TIMEOUT_NS,
            "fast timeout must be below the 2s fallback",
        );
        assert!(
            last < min_timeout.saturating_sub(100_000_000),
            "last probe slot {last}ns must be < min PENDING_NEIGH_TIMEOUT ({min_timeout}ns) - 100ms",
        );
    }

    // #1771 §2.2: the former `simulate_sweep_for_neighbor` helper and its
    // `dedup_emits_one_probe_*` / `iface_miss_*` tests modeled the OLD
    // per-sweep BTreeSet probe-dedup over many packets sharing one
    // `(egress_ifindex, next_hop)`. That dedup no longer exists: the keyed
    // `pending_neigh` map holds exactly ONE entry per hop, so "one probe per
    // neighbor per slot" is now a structural invariant rather than a
    // runtime-deduped property. The probe schedule itself stays covered by
    // the `PROBE_SCHEDULE_NS` / `probe_due` bound tests above, and the live
    // sweep (incl. the iface-miss no-advance branch) by the
    // `retry_pending_*` dispatch tests in `mirror_tests`. Removed rather than
    // left asserting impossible multi-packet-same-key state (Codex r2).
}

#[cfg(test)]
mod learn_precheck_tests {
    use super::pair_write_needed;

    const MAC: [u8; 6] = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];
    const OTHER: [u8; 6] = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66];

    #[test]
    fn single_key_current_needs_no_write() {
        assert!(!pair_write_needed(&[Some(MAC)], MAC));
    }

    #[test]
    fn single_key_miss_needs_write() {
        assert!(pair_write_needed(&[None], MAC));
    }

    #[test]
    fn single_key_stale_needs_write() {
        assert!(pair_write_needed(&[Some(OTHER)], MAC));
    }

    #[test]
    fn pair_matrix_any_miss_or_stale_needs_write() {
        // Full 3x3 matrix over {current, stale, miss} per slot: a
        // write is needed unless BOTH slots already carry src_mac.
        let states: [Option<[u8; 6]>; 3] = [Some(MAC), Some(OTHER), None];
        for a in states {
            for b in states {
                let expected = !(a == Some(MAC) && b == Some(MAC));
                assert_eq!(
                    pair_write_needed(&[a, b], MAC),
                    expected,
                    "slots {a:?}/{b:?}",
                );
            }
        }
    }

    #[test]
    fn empty_slice_needs_no_write() {
        // Degenerate: learn_dynamic_neighbor always passes n >= 1.
        // Pinned so the `any`-over-slice semantics stay explicit.
        assert!(!pair_write_needed(&[], MAC));
    }
}

#[cfg(test)]
mod pending_admission_tests {
    use super::{PendingNeighAdmission, pending_neigh_admission};
    use crate::afxdp::{
        MAX_PENDING_NEIGH, binding_frame_count_for_driver, pending_neigh_cap_for_rx_fill,
        reserved_tx_frames_for_driver, rx_fill_frames_for_driver,
    };

    /// Invariant N1's buffering half (#1771 §2.4): exactly one buffered
    /// packet per `(egress_ifindex, next_hop)` — the first packet
    /// buffers, every same-key sibling is a DuplicateDrop regardless of
    /// how much room remains.
    #[test]
    fn first_packet_buffers_siblings_duplicate_drop() {
        assert_eq!(
            pending_neigh_admission(false, 0, MAX_PENDING_NEIGH),
            PendingNeighAdmission::Buffer
        );
        assert_eq!(
            pending_neigh_admission(true, 1, MAX_PENDING_NEIGH),
            PendingNeighAdmission::DuplicateDrop
        );
        // Duplicate wins even with plenty of room…
        assert_eq!(
            pending_neigh_admission(true, 10, MAX_PENDING_NEIGH),
            PendingNeighAdmission::DuplicateDrop
        );
        // …and even at the cap (the duplicate counter must not be
        // conflated with the capacity case — #1782 split).
        assert_eq!(
            pending_neigh_admission(true, MAX_PENDING_NEIGH, MAX_PENDING_NEIGH),
            PendingNeighAdmission::DuplicateDrop
        );
    }

    /// The cap applies only to NEW keys: the last slot below the cap
    /// buffers, at the cap a new key is a CapacityDrop.
    #[test]
    fn new_key_capacity_boundary() {
        assert_eq!(
            pending_neigh_admission(false, MAX_PENDING_NEIGH - 1, MAX_PENDING_NEIGH),
            PendingNeighAdmission::Buffer
        );
        assert_eq!(
            pending_neigh_admission(false, MAX_PENDING_NEIGH, MAX_PENDING_NEIGH),
            PendingNeighAdmission::CapacityDrop
        );
    }

    /// #15096 acceptance cell: a binding built for ring=1024 parks at
    /// most one quarter of its RX fill pool. Pre-fix the admission
    /// helper took no cap and compared `len < MAX_PENDING_NEIGH`
    /// (4096), so a 4096-deep distinct-hop sweep parked twice the
    /// whole 2048-frame fill pool (fill = 2*ring on every driver).
    /// This cell drives the
    /// same `pending_neigh_admission` the poll loop calls, with the
    /// cap derived from the same bind arithmetic
    /// (`binding_frame_count_for_driver` / `rx_fill_frames_for_driver`)
    /// the worker constructor uses — so it fails on revert of either
    /// the derivation or the admission threading.
    #[test]
    fn ring_1024_binding_parks_at_most_quarter_of_fill_pool_15096() {
        for driver in [None, Some("virtio_net"), Some("mlx5_core")] {
            let ring = 1024u32;
            let total = binding_frame_count_for_driver(driver, ring);
            let reserved = reserved_tx_frames_for_driver(driver, ring);
            let rx_fill = rx_fill_frames_for_driver(driver, ring);
            assert_eq!(rx_fill, total - reserved, "fill derivation for {driver:?}");
            let cap = pending_neigh_cap_for_rx_fill(rx_fill);
            assert_eq!(cap, (rx_fill / 4).max(1) as usize, "cap for {driver:?}");
            assert!(
                cap < MAX_PENDING_NEIGH,
                "ring=1024 cap must bind below the global ceiling for {driver:?}"
            );
            assert!(
                cap <= rx_fill as usize / 4,
                "parked <= rx_frames/4 for {driver:?}"
            );
            // Exactly `cap` distinct hops buffer; the next new hop is a
            // capacity drop, and a duplicate is never a capacity drop.
            assert_eq!(
                pending_neigh_admission(false, cap - 1, cap),
                PendingNeighAdmission::Buffer,
                "last slot below the derived cap buffers for {driver:?}",
            );
            assert_eq!(
                pending_neigh_admission(false, cap, cap),
                PendingNeighAdmission::CapacityDrop,
                "new hop at the derived cap is refused for {driver:?}",
            );
            assert_eq!(
                pending_neigh_admission(true, cap, cap),
                PendingNeighAdmission::DuplicateDrop,
                "duplicate at the derived cap stays a duplicate for {driver:?}",
            );
        }
        // Large rings keep the historical ceiling: the per-binding cap
        // never exceeds MAX_PENDING_NEIGH.
        assert_eq!(pending_neigh_cap_for_rx_fill(1_000_000), MAX_PENDING_NEIGH);
        // Degenerate pools still admit one representative rather than
        // wedging admission at zero.
        assert_eq!(pending_neigh_cap_for_rx_fill(0), 1);
        assert_eq!(pending_neigh_cap_for_rx_fill(3), 1);
    }

    /// #15096 binding-level cell: a real `BindingWorker` built the way
    /// the mirror fixture builds one (its synthetic 256-frame pool
    /// models all frames as fill) parks at most `rx_frames / 4`
    /// distinct hops through the production admission helper, and the
    /// refusal past the cap is a capacity drop counted on the binding's
    /// own live state. Pre-fix `BindingWorker` had no per-binding cap
    /// at all, so this cell fails to compile on the base — the RED
    /// evidence is the two-arg helper cell above
    /// (`ring_1024_...`), whose pre-fix form admits
    /// `len < MAX_PENDING_NEIGH` regardless of the fill pool.
    #[test]
    fn binding_worker_parks_at_most_quarter_of_its_pool_15096() {
        use super::record_pending_neigh_admission_drop;
        use crate::afxdp::worker::BindingWorker;
        use std::sync::atomic::Ordering;

        let binding = BindingWorker::new_for_mirror_test(0, 0, 11, 0);
        // new_for_mirror_test: ring=128, total_frames=256, all fill.
        let rx_frames = 256usize;
        assert_eq!(binding.pending_neigh_cap, rx_frames / 4);
        assert_eq!(
            pending_neigh_admission(false, binding.pending_neigh_cap, binding.pending_neigh_cap),
            PendingNeighAdmission::CapacityDrop,
        );
        record_pending_neigh_admission_drop(
            &binding.live,
            pending_neigh_admission(false, binding.pending_neigh_cap, binding.pending_neigh_cap),
        );
        assert_eq!(
            binding
                .live
                .pending_neigh_capacity_drops
                .load(Ordering::Relaxed),
            1
        );
        assert_eq!(
            binding
                .live
                .pending_neigh_duplicate_drops
                .load(Ordering::Relaxed),
            0
        );
    }

    /// #2375 fail-on-revert: the capacity-drop branch increments
    /// `pending_neigh_capacity_drops` and ONLY that counter, kept
    /// distinct from `pending_neigh_duplicate_drops`. This test drives
    /// the same `record_pending_neigh_admission_drop` helper the poll
    /// loop calls, so deleting the capacity increment (the original
    /// silent `CapacityDrop => {}` bug) fails here. Buffer is a no-op.
    #[test]
    fn record_drop_counts_capacity_separately() {
        use super::record_pending_neigh_admission_drop;
        use crate::afxdp::binding_state::BindingLiveState;
        use std::sync::atomic::Ordering;

        let live = BindingLiveState::new();
        assert_eq!(live.pending_neigh_capacity_drops.load(Ordering::Relaxed), 0);
        assert_eq!(
            live.pending_neigh_duplicate_drops.load(Ordering::Relaxed),
            0
        );

        // Buffer is not a drop — neither counter moves.
        record_pending_neigh_admission_drop(&live, PendingNeighAdmission::Buffer);
        assert_eq!(live.pending_neigh_capacity_drops.load(Ordering::Relaxed), 0);
        assert_eq!(
            live.pending_neigh_duplicate_drops.load(Ordering::Relaxed),
            0
        );

        // A capacity drop bumps ONLY the capacity counter.
        record_pending_neigh_admission_drop(&live, PendingNeighAdmission::CapacityDrop);
        assert_eq!(live.pending_neigh_capacity_drops.load(Ordering::Relaxed), 1);
        assert_eq!(
            live.pending_neigh_duplicate_drops.load(Ordering::Relaxed),
            0,
            "capacity drop must not be conflated with the duplicate counter"
        );

        // Three more distinct-hop capacity drops → exactly 4 total
        // (mirrors the issue's MAX_PENDING_NEIGH-then-one-more scenario
        // repeated; the increment is per refused new key).
        for _ in 0..3 {
            record_pending_neigh_admission_drop(&live, PendingNeighAdmission::CapacityDrop);
        }
        assert_eq!(live.pending_neigh_capacity_drops.load(Ordering::Relaxed), 4);

        // A duplicate drop bumps ONLY the duplicate counter, leaving the
        // capacity counter narrow.
        record_pending_neigh_admission_drop(&live, PendingNeighAdmission::DuplicateDrop);
        assert_eq!(
            live.pending_neigh_duplicate_drops.load(Ordering::Relaxed),
            1
        );
        assert_eq!(live.pending_neigh_capacity_drops.load(Ordering::Relaxed), 4);
    }
}

#[cfg(test)]
mod pending_neigh_flow_key_tests {
    use super::*;

    /// Full (non-fragment) IPv4 ICMP frame: eth(14) + IPv4(20, proto=ICMP) +
    /// 8-byte ICMP header of the given type. `total_len` covers the ICMP
    /// header so the type byte and the [l4+4..l4+6] word both lie inside the
    /// declared datagram. Bytes [l4+4..l4+6] are 0xBEEF — the ungated
    /// pseudo source port the shim stamps for every ICMP type.
    fn eth_ipv4_icmp_frame(icmp_type: u8) -> Vec<u8> {
        let mut f = vec![
            0x02, 0xbf, 0x72, 0x00, 0x80, 0x08, 0xba, 0x86, 0xe9, 0xf6, 0x4b, 0xd5, 0x08, 0x00,
        ];
        let icmp = [icmp_type, 0x00, 0x00, 0x00, 0xbe, 0xef, 0x00, 0x01];
        let mut ip = vec![0u8; 20];
        ip[0] = 0x45;
        let total = (20 + icmp.len()) as u16;
        ip[2..4].copy_from_slice(&total.to_be_bytes());
        ip[8] = 64; // ttl
        ip[9] = PROTO_ICMP;
        ip[12..16].copy_from_slice(&[10, 0, 61, 100]); // src
        ip[16..20].copy_from_slice(&[172, 16, 80, 200]); // dst
        f.extend_from_slice(&ip);
        f.extend_from_slice(&icmp);
        f
    }

    fn hostile_meta(protocol: u8) -> UserspaceDpMeta {
        UserspaceDpMeta {
            addr_family: libc::AF_INET as u8,
            protocol,
            l3_offset: 14,
            l4_offset: 34,
            flow_src_port: 0xBEEF,
            flow_dst_port: 0,
            flow_src_addr: [10, 0, 61, 100, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            flow_dst_addr: [172, 16, 80, 200, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            ..UserspaceDpMeta::default()
        }
    }

    #[test]
    fn control_icmp_buffers_no_synthesized_flow_key() {
        // #3290 (pending-neigh path): a non-query ICMPv4 control packet
        // (Time-Exceeded) whose next-hop is UNRESOLVED must NOT buffer the
        // shim's fake pseudo-port as PendingNeighPacket.flow_key. The primary
        // flow is None for these packets (conntrack-side #3290 gate); the
        // metadata fallback must therefore also yield None so retry_pending_neigh
        // feeds None into CoS/TX. Reverting the ICMP gate makes the fallback
        // synthesize Some(src_port=0xBEEF) -> RED.
        let frame = eth_ipv4_icmp_frame(11);
        assert_eq!(
            pending_neigh_flow_key(None, &frame, hostile_meta(PROTO_ICMP)),
            None,
            "control ICMP must buffer no metadata-derived pending flow key"
        );
    }

    #[test]
    fn echo_icmp_keeps_identifier_pending_flow_key() {
        // Identifier-bearing query (Echo Request) keeps its meta tuple — the
        // gate must not over-suppress legitimate query flows.
        let frame = eth_ipv4_icmp_frame(8);
        let key = pending_neigh_flow_key(None, &frame, hostile_meta(PROTO_ICMP))
            .expect("ICMP echo keeps its identifier pending flow key");
        assert_eq!(key.src_port, 0xBEEF);
        assert_eq!(key.dst_port, 0);
    }

    #[test]
    fn flowless_tcp_keeps_meta_pending_flow_key() {
        // The ICMP gate is protocol-scoped: a flowless TCP packet with
        // in-declared ports still buffers its real meta-derived ports. (#9894
        // reads the frame for the declared-end check now, but this fixture's
        // [l4,l4+4) lies inside its total_len=28, so the fallback is kept.)
        let frame = eth_ipv4_icmp_frame(8);
        let key = pending_neigh_flow_key(None, &frame, hostile_meta(PROTO_TCP))
            .expect("flowless TCP keeps its meta pending flow key");
        assert_eq!(key.src_port, 0xBEEF);
    }

    /// Short-total_len TCP frame: total_len=20 (no declared L4) with 4
    /// trailing slack bytes spelling (1111, 443) — what the shim copies
    /// into metadata from beyond the declared datagram.
    fn eth_ipv4_slack_tcp_frame() -> Vec<u8> {
        let mut f = vec![
            0x02, 0xbf, 0x72, 0x00, 0x80, 0x08, 0xba, 0x86, 0xe9, 0xf6, 0x4b, 0xd5, 0x08, 0x00,
        ];
        let mut ip = vec![0u8; 20];
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&20u16.to_be_bytes());
        ip[8] = 64; // ttl
        ip[9] = PROTO_TCP;
        ip[12..16].copy_from_slice(&[10, 0, 61, 100]); // src
        ip[16..20].copy_from_slice(&[172, 16, 80, 200]); // dst
        f.extend_from_slice(&ip);
        f.extend_from_slice(&[0x04, 0x57, 0x01, 0xbb]); // slack (1111, 443)
        f
    }

    #[test]
    fn slack_tcp_buffers_no_synthesized_flow_key_9894() {
        // #9894 (GPT-3, deferred path): a short-total_len TCP packet whose
        // next-hop is UNRESOLVED must NOT buffer the shim's slack-spelled
        // tuple as PendingNeighPacket.flow_key. The primary flow is None
        // for it (conntrack-side fast-path gate); the metadata fallback
        // must therefore also yield None so retry_pending_neigh feeds None
        // into CoS/TX — the same gate the immediate path applies. Reverting
        // it buffers Some((1111, 443)) -> RED.
        let frame = eth_ipv4_slack_tcp_frame();
        let meta = UserspaceDpMeta {
            addr_family: libc::AF_INET as u8,
            protocol: PROTO_TCP,
            l3_offset: 14,
            l4_offset: 34,
            flow_src_port: 1111,
            flow_dst_port: 443,
            flow_src_addr: [10, 0, 61, 100, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            flow_dst_addr: [172, 16, 80, 200, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            ..UserspaceDpMeta::default()
        };
        assert_eq!(
            pending_neigh_flow_key(None, &frame, meta),
            None,
            "slack TCP must buffer no metadata-derived pending flow key"
        );
    }
}

#[cfg(test)]
mod directed_broadcast_pending_neighbor_tests_11033 {
    use super::*;

    // RED-on-revert: remove the egress-scoped gate and a pending packet resumes
    // from either the static snapshot map or the dynamic neighbor cache.

    #[test]
    fn pending_directed_broadcast_stays_unresolved_with_static_or_dynamic_entry() {
        let mut forwarding = ForwardingState::default();
        let broadcast = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 255));
        let unicast = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 42));
        forwarding
            .connected_v4_directed_broadcast_neighbor_keys
            .insert((7, Ipv4Addr::new(192, 0, 2, 255)));
        forwarding.neighbors.insert(
            (7, broadcast),
            NeighborEntry {
                mac: [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01],
            },
        );
        let dynamic = Arc::new(ShardedNeighborMap::new());
        dynamic.insert_if_changed(
            (7, broadcast),
            NeighborEntry {
                mac: [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x02],
            },
        );

        assert_eq!(
            pending_neighbor_mac(&forwarding, &dynamic, (7, broadcast)),
            None,
            "a connected directed broadcast must not resume from a snapshot/static neighbor"
        );
        forwarding.neighbors.remove(&(7, broadcast));
        assert_eq!(
            pending_neighbor_mac(&forwarding, &dynamic, (7, broadcast)),
            None,
            "a connected directed broadcast must not resume from a runtime/dynamic neighbor"
        );

        let other_egress_mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x05];
        forwarding.neighbors.insert(
            (8, broadcast),
            NeighborEntry {
                mac: other_egress_mac,
            },
        );
        assert_eq!(
            pending_neighbor_mac(&forwarding, &dynamic, (8, broadcast)),
            Some(other_egress_mac),
            "the same address remains usable on an egress where it is not a directed broadcast"
        );

        let unicast_mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x03];
        forwarding
            .neighbors
            .insert((7, unicast), NeighborEntry { mac: unicast_mac });
        dynamic.insert_if_changed(
            (7, unicast),
            NeighborEntry {
                mac: [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x04],
            },
        );
        assert_eq!(
            pending_neighbor_mac(&forwarding, &dynamic, (7, unicast)),
            Some(unicast_mac),
            "an ordinary connected unicast must still resolve static-first"
        );
    }
}
