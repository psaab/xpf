// Session-delta processing extracted from afxdp.rs (Issue 67.1).
// `flush_session_deltas` is the workhorse: it drains the per-binding
// SessionDelta queues, applies them to the SessionTable, and emits
// the corresponding session-life events to the event-stream channel.
// `purge_queued_flows_for_closed_deltas` post-processes per-binding
// pending-forward queues to drop frames whose flow is now closed,
// and `session_delta_event` is a tiny string-mapping helper.
//
// Pure relocation. `use super::*;` brings every type, helper, and
// sibling-submodule item from afxdp.rs into scope.

use super::*;
// #6949: the single-source HA attribution shared with the binary open-frame
// producer. Named explicitly rather than left to the glob so the coupling
// between the two session-delta legs is visible at the top of this file.
use crate::session::{SessionSyncAttribution, nat64_snat_v4_string};

/// #5290: fairly drain up to `max` session deltas across `bindings` using a
/// rotating cursor and a per-binding quantum, instead of handing the whole
/// budget to each binding in slot order with an early break.
///
/// The old whole-budget-first-binding drain let a single low-slot worker with
/// many pending deltas consume the entire caller-wide budget during the
/// event-stream RPC fallback, starving higher-slot workers so HA state quality
/// depended on worker-slot assignment. This spreads a `budget / num_bindings`
/// quantum across every live binding per pass, and returns the cursor to resume
/// from next call so no binding is perpetually starved across successive drains
/// (a budget < num_bindings still makes progress and the remainder is served
/// first next time).
///
/// Returns `(drained, next_cursor, overflow)`:
/// - `drained`: the deltas popped (at most `max`), in fair round-robin order.
/// - `next_cursor`: the binding index to resume from on the next call.
/// - `overflow`: true when the budget was exhausted AND at least one binding
///   still holds an undrained INCREMENTAL delta (#16630). Bulk-export residue
///   does not count: those entries are the resync's own output, and arming on
///   them re-runs the resync that produced them. The steady-state RPC-fallback
///   caller (`Coordinator::drain_session_deltas`) uses this to arm loss-of-sync
///   on the residual incremental bindings so a full owner-RG resync recovers
///   them (never a silent drop). The bulk owner-RG export caller ignores it —
///   that path IS the resync, and its completeness is governed by the
///   caller-supplied `max`.
pub(in crate::afxdp) fn drain_session_deltas_fair(
    bindings: &[&BindingLiveState],
    max: usize,
    start_cursor: usize,
) -> (Vec<SessionDeltaInfo>, usize, bool) {
    let (out, cursor, overflow, _contributed) =
        drain_session_deltas_fair_tracked(bindings, max, start_cursor);
    (out, cursor, overflow)
}

/// #16584: [`drain_session_deltas_fair`] plus the indexes (into `bindings`)
/// of every binding that contributed at least one drained delta, in first-
/// contribution order. The RPC-fallback dispatcher uses this to arm
/// loss-of-sync on exactly the contributing bindings when the response
/// carrying the destructively-drained batch fails to reach the peer.
pub(in crate::afxdp) fn drain_session_deltas_fair_tracked(
    bindings: &[&BindingLiveState],
    max: usize,
    start_cursor: usize,
) -> (Vec<SessionDeltaInfo>, usize, bool, Vec<usize>) {
    let n = bindings.len();
    if n == 0 {
        return (Vec::new(), start_cursor, false, Vec::new());
    }
    let mut budget = max.max(1);
    // Per-turn quantum: spread the budget across all live bindings so no single
    // binding drains more than its fair share before the others get a turn. At
    // least 1 so a budget < n still makes progress (the cursor covers the
    // remaining bindings on the next call).
    let quantum = (budget / n).max(1);
    let mut out = Vec::new();
    let mut contributed: Vec<usize> = Vec::new();
    let mut cursor = start_cursor % n;
    loop {
        let mut progressed = false;
        for _ in 0..n {
            if budget == 0 {
                break;
            }
            let take = quantum.min(budget);
            let drained_from = cursor;
            let drained = bindings[cursor].drain_session_deltas(take);
            cursor = (cursor + 1) % n;
            let got = drained.len();
            if got > 0 {
                progressed = true;
                if !contributed.contains(&drained_from) {
                    contributed.push(drained_from);
                }
                // got <= take <= budget, so this never underflows.
                budget = budget.saturating_sub(got);
                out.extend(drained);
            }
        }
        // Stop once the budget is spent or a full pass drained nothing (every
        // binding is now empty).
        if budget == 0 || !progressed {
            break;
        }
    }
    // Overflow only matters when the budget capped us: if we stopped because a
    // full pass drained nothing, every binding is empty and no delta was left
    // behind. The scan re-locks each buffer (cold control path only).
    // #16630: only INCREMENTAL residue counts — bulk-export residue is the
    // resync's own buffered output and must not re-arm it.
    let overflow = budget == 0
        && bindings
            .iter()
            .any(|b| b.has_pending_incremental_session_deltas());
    (out, cursor, overflow, contributed)
}

/// #9752 round 4 item 3: TABLE leg of purge-close staleness — the predicate
/// fails under CURRENT forwarding. Re-read under the drain via
/// `shared_runtime` (the same latest-view load the purge's in-lock fence
/// uses), never the worker-cached snapshot. Lock-free (ArcSwap); the
/// presence leg below is what needs the lock.
pub(super) fn purge_close_table_leg_is_stale(
    shared_runtime: &RuntimeViewReader,
    delta: &SessionDelta,
) -> bool {
    !super::session_glue::install_table_purge_predicate(
        shared_runtime.load().forwarding(),
        &delta.key,
        &delta.decision,
    )
}

/// #9752 round 3: is this purge-retirement close STALE — i.e. must the
/// pre-flush flow cleanup cancel nothing for it?
///
/// TWO ways a purge close goes stale between the walk and the drain:
///   1. TABLE RE-ADD: `purge_close_table_leg_is_stale` above.
///   2. REINSTALL: the PRIMARY shared map holds the key. The purge REMOVED
///      shared authority on accept (and emits no close on decline), so
///      presence at drain proves a post-purge republish — the close predates
///      the live entry. The purge close carries session_id 0 (the entry was
///      already removed when it was emitted), so presence alone is the
///      incarnation fence; no id comparison is needed or possible.
///      ONLY the primary map is consulted: the nat/forward-wire maps hold
///      ALIASES keyed under derived keys, and a non-NAT forward's own key
///      doubles as its forward-wire alias — which the removal deliberately
///      leaves (`wire_key != entry.key`), so presence there proves nothing.
///
/// Check-then-act by necessity (flow cancellation cannot hold the shared
/// lock across per-binding queue walks): NECESSARY for republish-before-
/// cancel, INSUFFICIENT for the drain removal — which binds its own
/// authorization atomically (see the flush loop below) instead of trusting
/// this answer across the event-delivery block.
///
/// Close deltas carry the identity that produced them when available. If the
/// worker has already installed a different live identity for the same
/// canonical tuple (or the shared row proves a same-tuple replacement), the
/// close is stale. Stale does NOT mean droppable: purge and fully-stale
/// (identity-less) closes skip, but ordinary stale closes still owe scoped
/// teardown (exact-key shared removal + conditional replication + scoped
/// emit) while skipping only bare-keyed BPF/conntrack deletes — see the
/// flush loop. Wholesale-skip would strand the dead row and poison every
/// future close for the tuple via this same check (M1).
pub(super) fn close_delta_is_stale_incarnation(
    delta: &SessionDelta,
    current_sessions: Option<&crate::session::SessionTable>,
    shared_sessions: &Arc<crate::afxdp::shared_ops::ShardedSharedSessions>,
    shared_owner_rg_indexes: &SharedSessionOwnerRgIndexes,
) -> bool {
    if delta.kind != SessionDeltaKind::Close {
        return false;
    }
    if let Some(sessions) = current_sessions {
        let current_id = sessions.session_id_for_bare_tuple(&delta.key);
        if delta.session_id == 0 {
            if current_id.is_some() {
                return true;
            }
        } else if current_id.is_some_and(|id| id != 0 && id != delta.session_id) {
            return true;
        }
    }

    // Every writer acquires the primary map before its companion index. Keep
    // both guards together so this check cannot combine different publish or
    // removal generations.
    let sessions = shared_sessions.lock_shard_for(&delta.key);
    let bare_tuple_index =
        super::shared_ops::lock_shared_recover(&shared_owner_rg_indexes.bare_tuple_sessions);
    if bare_tuple_index.has_other_scope(&delta.key) {
        return true;
    }
    if delta.session_id == 0 {
        return false;
    }
    sessions
        .get(&delta.key)
        .is_some_and(|entry| entry.session_id != 0 && entry.session_id != delta.session_id)
}

/// #19026 (Codex R16 F1): the Close's EXACT key (routing domain and
/// discriminator included) now holds a different nonzero incarnation, in this
/// worker's table or in the shared primary map, AND that incarnation reaches
/// the peer's row for the key (`replacement_reaches_the_peer`). A replacement
/// under another scope of the same bare tuple does NOT count: the old key
/// keeps its own delete. (For a routing-domain-0 Close that delete is bare on
/// the peer, so it can retract another scope's peer row; that is #10512's
/// residual, stated in afxdp/README.md.)
pub(super) fn close_delta_is_superseded_on_exact_key(
    delta: &SessionDelta,
    current_sessions: Option<&crate::session::SessionTable>,
    shared_sessions: &Arc<crate::afxdp::shared_ops::ShardedSharedSessions>,
) -> bool {
    let other = |id: u64| id != 0 && id != delta.session_id;
    if delta.session_id == 0 {
        return false;
    }
    if current_sessions.is_some_and(|sessions| {
        sessions
            .exact_row_announcement(&delta.key)
            .is_some_and(|(id, origin, disposition)| {
                other(id) && replacement_reaches_the_peer(origin, disposition)
            })
    }) {
        return true;
    }
    shared_sessions.with_entry(&delta.key, |entry| {
        entry.is_some_and(|entry| {
            other(entry.session_id)
                && replacement_reaches_the_peer(entry.origin, entry.decision.resolution.disposition)
        })
    })
}

/// #19026 (R13 review of bbe57884f2, F1-gap): whether a same-key replacement
/// replaces the PEER's row for the key, which is what makes the old Close's
/// bare HA delete redundant (and harmful). A replacement the peer never hears
/// of does not: suppressing the old Close would leave A on the peer until its
/// own expiry.
/// - `MissingNeighborSeed`: telemetry-only here (#13974, `telemetry_only_seed`
///   below) and dropped by the Go sender (`isTransientLocalSeedOrigin`,
///   `pkg/daemon/daemon_ha_userspace_stream.go`). It never reaches the peer.
/// - `LocalDelivery` disposition: the Go sender drops it too.
/// - `FabricPuntSeed` is also dropped by the Go sender, but it stands for a
///   flow the PEER adjudicated (#7770, #18620). The peer's own row for the key
///   is the authority there, and a bare delete of the key would remove it, so
///   it still supersedes.
pub(super) fn replacement_reaches_the_peer(
    origin: crate::session::SessionOrigin,
    disposition: ForwardingDisposition,
) -> bool {
    origin != crate::session::SessionOrigin::MissingNeighborSeed
        && disposition != ForwardingDisposition::LocalDelivery
}

pub(super) fn purge_retirement_close_is_stale(
    shared_runtime: &RuntimeViewReader,
    shared_sessions: &Arc<crate::afxdp::shared_ops::ShardedSharedSessions>,
    delta: &SessionDelta,
) -> bool {
    if purge_close_table_leg_is_stale(shared_runtime, delta) {
        return true;
    }
    shared_sessions.contains_key(&delta.key)
}

/// #9752 round 3: the (forward, reverse) keys whose queued flows a close
/// delta cancels — or `None` when the drain will drop the delta. Pure over
/// the production key derivation so the gating is pinnable without a
/// `BindingWorker` (which needs real XSK rings and cannot be built in a
/// unit test): a stale purge close cancels nothing, a live one cancels
/// exactly its key (the purge already decided the companion), an ordinary
/// close cancels the pair.
pub(super) fn purge_close_cancel_keys(
    delta: &SessionDelta,
    stale: bool,
) -> Option<(SessionKey, SessionKey)> {
    if delta.kind != SessionDeltaKind::Close {
        return None;
    }
    if delta.purge_retirement {
        if stale {
            return None;
        }
        // The purge preserved or separately retired the companion, so
        // cancel exactly the forward key once.
        return Some((delta.key.clone(), delta.key.clone()));
    }
    Some((
        delta.key.clone(),
        reverse_session_key(&delta.key, delta.decision.nat),
    ))
}

/// The tuple keys fenced while retiring a Close. Purge-retirement closes
/// retire only their forward tuple; ordinary closes also own the reverse key.
pub(super) fn close_install_keys(delta: &SessionDelta) -> [SessionKey; 2] {
    let reverse = if delta.purge_retirement {
        delta.key.clone()
    } else {
        reverse_session_key(&delta.key, delta.decision.nat)
    };
    [delta.key.clone(), reverse]
}

pub(super) fn purge_queued_flows_for_closed_deltas(
    bindings: &mut [BindingWorker],
    binding_lookup: &WorkerBindingLookup,
    shared_recycles: &mut Vec<(u32, u64)>,
    shared_runtime: &RuntimeViewReader,
    shared_sessions: &Arc<crate::afxdp::shared_ops::ShardedSharedSessions>,
    shared_owner_rg_indexes: &SharedSessionOwnerRgIndexes,
    deltas: &[SessionDelta],
    current_sessions: Option<&mut crate::session::SessionTable>,
) -> usize {
    for (delta_index, delta) in deltas.iter().enumerate() {
        // Plan §2.2: worker-local mutation denial is non-blocking. A failed
        // InstallPermit enters the worker's bounded retry slot; it never
        // synchronously waits for a coordinator lease while the worker must
        // continue draining commands. The caller requeues this delta suffix
        // and retries on a later poll, preserving the close and its cleanup.
        let _close_install_permits = if delta.kind == SessionDeltaKind::Close {
            let close_keys = close_install_keys(delta);
            match crate::afxdp::bpf_map::global_tuple_gate().try_acquire_installs(close_keys) {
                Ok(permits) => permits,
                Err(_) => return delta_index,
            }
        } else {
            Vec::new()
        };
        if close_delta_is_stale_incarnation(
            delta,
            current_sessions.as_deref(),
            shared_sessions,
            shared_owner_rg_indexes,
        ) {
            continue;
        }
        // Cancelled flows are DROPPED, not requeued
        // (`cancel_queued_flow_on_binding` recycles only the UMEM frame), so
        // a close the drain will drop must cancel nothing: the session is
        // valid again and its queued packets are live traffic.
        let stale = delta.kind == SessionDeltaKind::Close
            && delta.purge_retirement
            && purge_retirement_close_is_stale(shared_runtime, shared_sessions, delta);
        let Some((forward_key, reverse_key)) = purge_close_cancel_keys(delta, stale) else {
            continue;
        };
        for binding in bindings.iter_mut() {
            cancel_queued_flow_on_binding(
                binding,
                &forward_key,
                &reverse_key,
                Some(shared_recycles),
            );
            // Pressure-shed closes can invalidate other per-binding cache
            // copies too; the descriptor path evicts its current binding
            // synchronously, and this worker-loop barrier covers its peers.
            binding
                .flow
                .flow_cache
                .invalidate_slot(&forward_key, binding.ifindex);
            if reverse_key != forward_key {
                binding
                    .flow
                    .flow_cache
                    .invalidate_slot(&reverse_key, binding.ifindex);
            }
        }
        apply_shared_recycles_to_bindings(bindings, binding_lookup, shared_recycles);
    }
    deltas.len()
}

/// Convert one internal `SessionDelta` into the JSON `SessionDeltaInfo` the
/// control-plane RPC legs carry: the `drain_session_deltas` polling fallback
/// used while the binary event stream is down, and the owner-RG resync export.
///
/// Split out of `flush_session_deltas` so the field-by-field wire mapping is
/// reachable on its own — that function needs live BPF map fds, per-binding
/// shared state and an event-stream handle, so nothing could test what this
/// leg actually puts on the wire (#6312).
pub(in crate::afxdp) fn session_delta_info(
    ident: &BindingIdentity,
    delta: &SessionDelta,
    zone_id_to_name: &FxHashMap<u32, String>,
) -> SessionDeltaInfo {
    // #919/#922: emit both the resolved zone NAMES (legacy field,
    // empty when the ID is unknown) and the u16 IDs. New daemons
    // prefer the IDs; older daemons read the names. The previous
    // code wrote `metadata.ingress_zone.to_string()` here, which
    // produced "1"/"2" string literals that broke `zoneIDs[name]`
    // on the Go side.
    let ingress_name = zone_id_to_name
        .get(&delta.metadata.ingress_zone)
        .cloned()
        .unwrap_or_default();
    let egress_name = zone_id_to_name
        .get(&delta.metadata.egress_zone)
        .cloned()
        .unwrap_or_default();
    // #6949: the HA-carried policy attribution comes from the SAME helper the
    // binary open frame uses (`event_stream::codec::encode_session_open`), so
    // the two legs cannot describe one session differently. The destructure is
    // EXHAUSTIVE on purpose — no `..` — so a field added to
    // `SessionSyncAttribution` fails to compile here until this leg carries it
    // too. Before #6949 this leg carried none of these five.
    let SessionSyncAttribution {
        policy_id,
        policy_rule_id,
        policy_counter_idx,
        inactivity_timeout_secs,
        app_timeout_log_stated,
        nat64,
        nat64_snat_v4,
        source_nat_icmp,
        nat_scope_ifindex,
    } = SessionSyncAttribution::from_session(&delta.decision, &delta.metadata);
    SessionDeltaInfo {
        timestamp: Utc::now(),
        slot: ident.slot,
        queue_id: ident.queue_id,
        worker_id: ident.worker_id,
        interface: ident.interface.to_string(),
        ifindex: ident.ifindex,
        event: session_delta_event(delta.kind).to_string(),
        addr_family: delta.key.addr_family,
        protocol: delta.key.protocol,
        src_ip: delta.key.src_ip.to_string(),
        dst_ip: delta.key.dst_ip.to_string(),
        src_port: delta.key.src_port,
        dst_port: delta.key.dst_port,
        ingress_zone: ingress_name,
        egress_zone: egress_name,
        ingress_zone_id: delta.metadata.ingress_zone,
        egress_zone_id: delta.metadata.egress_zone,
        ingress_ifindex: i32::try_from(delta.metadata.ingress_ifindex).unwrap_or(i32::MAX),
        ingress_vlan_id: delta.metadata.ingress_vlan_id,
        nat_scope_ifindex,
        owner_rg_id: delta.metadata.owner_rg_id,
        disposition: match delta.decision.resolution.disposition {
            ForwardingDisposition::ForwardCandidate => "forward_candidate",
            ForwardingDisposition::LocalDelivery => "local_delivery",
            ForwardingDisposition::NoRoute => "no_route",
            ForwardingDisposition::MissingNeighbor => "missing_neighbor",
            ForwardingDisposition::PolicyDenied => "policy_denied",
            ForwardingDisposition::FabricRedirect => "fabric_redirect",
            ForwardingDisposition::HAInactive
            | ForwardingDisposition::ClusterTerminalHAInactive => "ha_inactive",
            ForwardingDisposition::DiscardRoute => "discard_route",
            ForwardingDisposition::RejectRoute => "reject_route",
            ForwardingDisposition::NextTableUnsupported => "next_table_unsupported",
            ForwardingDisposition::TableUnavailable => "table_unavailable",
        }
        .to_string(),
        origin: delta.origin.as_str().to_string(),
        pptp_call_ids: delta.pptp_call_ids,
        egress_ifindex: delta.decision.resolution.egress_ifindex,
        tx_ifindex: delta.decision.resolution.tx_ifindex,
        tunnel_endpoint_id: delta.decision.resolution.tunnel_endpoint_id,
        tx_vlan_id: delta.decision.resolution.tx_vlan_id,
        next_hop: delta
            .decision
            .resolution
            .next_hop
            .map(|ip| ip.to_string())
            .unwrap_or_default(),
        neighbor_mac: delta
            .decision
            .resolution
            .neighbor_mac
            .map(format_mac)
            .unwrap_or_default(),
        src_mac: delta
            .decision
            .resolution
            .src_mac
            .map(format_mac)
            .unwrap_or_default(),
        nat_src_ip: delta
            .decision
            .nat
            .rewrite_src
            .map(|ip| ip.to_string())
            .unwrap_or_default(),
        nat_dst_ip: delta
            .decision
            .nat
            .rewrite_dst
            .map(|ip| ip.to_string())
            .unwrap_or_default(),
        nat_src_port: delta.decision.nat.rewrite_src_port.unwrap_or(0),
        nat_dst_port: delta.decision.nat.rewrite_dst_port.unwrap_or(0),
        fabric_redirect: delta.fabric_redirect_sync
            || delta.decision.resolution.disposition == ForwardingDisposition::FabricRedirect,
        fabric_ingress: delta.metadata.fabric_ingress,
        forward_wire_alias_origin: delta.metadata.forward_wire_alias_origin,
        // #2785: carry the per-policy log selection on the JSON fallback
        // delta so the synced session logs identically after failover.
        log_session_init: delta.metadata.log_session_init,
        log_session_close: delta.metadata.log_session_close,
        // #6312: carry the ORIGINATING node's stable RT_FLOW session id on the
        // JSON leg too. `SessionDelta.session_id` is the same value the binary
        // open frame's trailing u64 carries (#5212); before this the JSON leg
        // dropped it and a session recovered through a full resync lost its
        // cross-node correlation. 0 (a synthesized delta with no backing entry)
        // keeps the legacy "peer allocates a fresh local id" behaviour.
        rt_flow_session_id: delta.session_id,
        // #7239 (#7160/#2387): carry the key's ROUTING DOMAIN on the JSON leg
        // too, at parity with the binary open frame's trailing u32. The value
        // comes off the KEY, so it is the domain stamped at install from the
        // interface the flow actually arrived on — which is the whole reason it
        // is carried rather than re-derived on the peer from an ingress fold
        // that can name a recycled sibling.
        routing_domain: crate::session::routing_domain_to_wire(delta.key.routing_domain),
        // #6949: carry the admitting policy's firewall metadata on the JSON leg
        // too. The binary open frame has carried policy_id/policy_counter_idx
        // since #3301 and the app timeout since #3227; this leg carried none,
        // so a session recovered through the drain fallback or a FullResync
        // export imported policy 0 (rendered `unattributed`, and excluded from
        // the commit-time deletion-clear and the #4234 policy-rematch because
        // id 0 is skipped there), no per-rule hit counter, and the global idle
        // timeout instead of its per-application one.
        policy_id,
        policy_rule_id: policy_rule_id.to_string(),
        policy_counter_idx,
        app_timeout: inactivity_timeout_secs,
        app_timeout_log_stated,
        // #6949/#4565: without the pool source a NAT64 session promoted from
        // this leg cannot rebuild its reverse v4->v6 BIB at all — the standby
        // cannot derive it from the synced forward v6 key.
        nat64,
        nat64_snat_v4: nat64_snat_v4_string(nat64_snat_v4),
        source_nat_icmp_valid: source_nat_icmp.is_some(),
        source_nat_icmp_type: source_nat_icmp.map_or(0, |icmp| icmp.0),
        source_nat_icmp_code: source_nat_icmp.map_or(0, |icmp| icmp.1),
        // #7188: carry the session key's tunnel discriminator on the JSON leg.
        // Read from `delta.key`, the SAME key the binary open frame encodes, so
        // the two legs cannot describe one session's identity differently. A
        // non-GRE session encodes `None`, which is an EXPLICIT statement and not
        // the reserved absent tag 0 — that distinction is what lets the receiver
        // withhold a protocol-47 session from a peer that cannot express it
        // instead of importing it aliased onto another tunnel's key.
        tunnel_discriminator: delta.key.discriminator.to_wire(),
        // #9412: the close class, on the JSON leg exactly as on the binary frame.
        tcp_close_class: delta.tcp_close_class,
        // #10888: carry the independent handshake phase on the JSON leg.
        tcp_handshake_state: delta.tcp_handshake_state,
        // #9752: the installing-table identity, on the JSON leg exactly as on
        // the binary frame's trailing pair. Read from `delta.decision`, the
        // SAME decision the binary open frame encodes, so the two legs cannot
        // describe one session's table differently.
        install_table_domain: delta.decision.install_table_domain,
        install_table_check: delta.decision.install_table_check,
        // #9752: the purge-retirement marker, exactly as on the binary close
        // frame's trailing byte. Only meaningful on Close deltas; opens carry
        // false (the emit paths never set it there).
        purge_retirement: delta.purge_retirement,
        source_nat_provenance: crate::session::source_nat_provenance_to_wire(
            delta.source_nat_static,
        ),
        // #16217: live per-direction packet counters off the delta
        // (snapshotted at production from the serving entry / shared
        // row), at parity with the Go consumer's expectation that an
        // Open/Update delta states the service observed so far.
        fwd_packets: delta.counters.fwd_packets,
        rev_packets: delta.counters.rev_packets,
        // #16627: stamped by flush_session_deltas after the lossless
        // stream enqueue succeeds; 0 here means not (yet) stream-carried.
        stream_seq: 0,
        app_id: delta.app_id,
    }
}

/// #9856: direct CommandExport conversion — the CONTROL leg of the export.
/// Converts the SAME Open delta `open_export_delta` builds to
/// `SessionDeltaInfo` WITHOUT pushing ring/flush/echo itself (no
/// `push_delta`, no binding buffer). The worker loop runs paced ring+flush
/// echo slices ALONGSIDE for binding/recent consumers; the event-stream
/// HA/RT_FLOW branch is suppressed for `CommandExport` provenance (#9630).
/// Byte-equivalence with the ring leg holds by
/// construction (one delta builder + one converter). Returns None for
/// reverse entries.
pub(in crate::afxdp) fn export_open_direct(
    sessions: &crate::session::SessionTable,
    ident: &BindingIdentity,
    zone_id_to_name: &FxHashMap<u32, String>,
    key: SessionKey,
    decision: SessionDecision,
    metadata: SessionMetadata,
    origin: SessionOrigin,
    provenance: crate::session::ExportProvenance,
) -> Option<SessionDeltaInfo> {
    sessions
        .open_export_delta_with_provenance(key, decision, metadata, origin, true, provenance)
        .map(|delta| session_delta_info(ident, &delta, zone_id_to_name))
}

/// #9856: convert a terminal-removal tombstone into the CONTROL leg of
/// the active owner-RG export. Tombstones are deliberately not emitted
/// through the incremental ring or event stream: they repair a live
/// export window whose cursor may no longer visit the removed entry.
pub(in crate::afxdp) fn export_close_direct(
    ident: &BindingIdentity,
    zone_id_to_name: &FxHashMap<u32, String>,
    tombstone: &crate::session::ExpiredSession,
) -> SessionDeltaInfo {
    let delta = SessionDelta {
        provenance: crate::session::ExportProvenance::Incremental,
        kind: SessionDeltaKind::Close,
        key: tombstone.key.clone(),
        decision: tombstone.decision,
        metadata: tombstone.metadata.clone(),
        policy_generation: 0,
        origin: tombstone.origin,
        fabric_redirect_sync: false,
        created_ns: 0,
        last_seen_ns: 0,
        counters: crate::session::SessionCounters::default(),
        observed_tos: 0,
        observed_tcp_flags: 0,
        session_id: tombstone.session_id,
        bulk_resync: true,
        is_admission: false,
        tcp_close_class: tombstone.close_class,
        tcp_handshake_state: 0,
        pptp_call_ids: 0,
        purge_retirement: false,
        source_nat_static: None,
        app_id: 0,
    };
    session_delta_info(ident, &delta, zone_id_to_name)
}

// #2669: `live` is `Option` because a drain cycle can coincide with an
// empty `bindings` slice (XSK sockets admin-down / unconfigured during a
// reload or transaction while the session table is still aging entries
// out). The drained deltas MUST still reach every binding-independent
// consumer — the shared session/conntrack tables, the peer-worker command
// queues, the HA delete replication, the recent-deltas RPC buffer, and the
// event stream — so they are flushed unconditionally below. Only the
// per-binding RPC fallback push (`live.push_session_delta`) is gated on a
// binding existing: with no binding there is no interface-local RPC queue
// to push into. Previously the entire flush was skipped when `bindings`
// was empty, but the deltas were still drained off the ring — silently
// discarding session-close/expire events and desynchronizing peers,
// sibling workers, and CLI/gRPC visibility.
// Returns `true` if a correctness-critical HA session open/close delta could
// not be queued losslessly to the event-stream consumer (channel wedged or peer
// disconnected) — #2874. The caller latches loss-of-sync so the worker loop
// re-exports the full owner-RG snapshot (the #2442 recovery path) and the peer
// re-derives a complete session view instead of silently missing the delta.
//
// #5468 (aggregate bound): `worker_lossless_wedged` is an in/out per-drain-cycle
// latch shared by EVERY `flush_session_deltas` call the worker loop makes in one
// iteration (the steady-state incremental drain, the #2442 loss-of-sync resync,
// AND the #2653 command export). Each individual call already bounds its lossless
// backpressure to a single `WORKER_LOSSLESS_QUEUE_BUDGET` wait, but the resync /
// export paths call this ONCE PER 256-delta batch across the entire owned-session
// set — so for K owned sessions an unread peer would cost ~(K/256) budgets of
// worker-loop stall, re-crossing `HEARTBEAT_STALE_AFTER` for large K and
// re-triggering the SAME spurious failover via the resync path. To bound the
// AGGREGATE, the first wedged call sets `*worker_lossless_wedged`; every
// subsequent call this cycle inherits it and SKIPS the lossless wait entirely
// (it never attempts a push, so no further budget is spent), while still draining
// each delta to its other consumers — the per-binding live RPC buffer, the shared
// conntrack/session tables, peer-worker delete replication, and the best-effort
// RT_FLOW frames. Losslessness is preserved: every wedged call still returns
// `true` so the caller keeps the loss-of-sync latch set and the resync retries
// next cycle (deliver-or-resync, never a silent drop). Net effect: the worker
// loop's total lossless WAIT per drain cycle is ~1 budget regardless of K.
//
// #18780 (bulk aggregate): `bulk_lossless_wedged` is the same per-drain-cycle
// latch for the OTHER kind. #14646 split the attempt gate per kind so a bulk
// (LossResync) failure never arms loss-of-sync, but kept the bulk gate
// per-CALL (`bulk_loss_this_batch` started false in every call). The LossResync
// export flushes once per 256-delta batch, so against a connected-but-unread
// stream it paid one `WORKER_LOSSLESS_QUEUE_BUDGET` per batch: ~K/256 budgets
// for K exported sessions in ONE iteration, past `HEARTBEAT_STALE_AFTER` once K
// passes ~1000. The first bulk failure of a cycle now sets this latch and every
// later call this cycle seeds `bulk_loss_this_batch` from it, so the cycle's
// lossless wait is at most one budget per kind (two in all, pinned by the
// compile-time assert beside `WORKER_LOSSLESS_QUEUE_BUDGET`). A bulk failure
// still never sets `worker_lossless_wedged` or the return value (#14646).
// What happens to the rest of the export depends on the failure: a TIMEOUT
// (`LosslessSendError::TimedOut`: a CONNECTED stream stayed full) keeps the
// resync owed (`SessionTable::owe_resync_after_refused_export`) and records the
// refused row's slot, and the export stops after the current page; only the
// deltas already in the ring take the non-arming RPC-fallback route. The owed
// retry (review cycle 3) resumes at that slot and first PROBES with one
// zero-wait push, so a consumer that is still stalled costs no budget and
// recurring stalls cannot starve the suffix. An immediate failure (a
// DISCONNECTED stream) re-arms nothing (#14646: the reconnect FullResync
// covers it).
#[cfg(test)]
#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
pub(super) fn flush_session_deltas(
    ident: &BindingIdentity,
    live: Option<&BindingLiveState>,
    session_map: SteeringMap<'_>,
    conntrack_v4_fd: c_int,
    conntrack_v6_fd: c_int,
    deltas: &[SessionDelta],
    shared_sessions: &Arc<crate::afxdp::shared_ops::ShardedSharedSessions>,
    shared_nat_sessions: &Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    shared_forward_wire_sessions: &Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    shared_owner_rg_indexes: &SharedSessionOwnerRgIndexes,
    recent_session_deltas: &Arc<Mutex<VecDeque<SessionDeltaInfo>>>,
    peer_worker_commands: &[Arc<crate::afxdp::WorkerCommandQueue>],
    worker_commands_by_id: &BTreeMap<u32, Arc<crate::afxdp::WorkerCommandQueue>>,
    event_stream: &Option<crate::event_stream::EventStreamWorkerHandle>,
    forwarding: &ForwardingState,
    shared_runtime: &RuntimeViewReader,
    worker_lossless_wedged: &mut bool,
    bulk_lossless_wedged: &mut bool,
    current_sessions: Option<&mut crate::session::SessionTable>,
) -> bool {
    let mut lossless_wait_deadline: Option<std::time::Instant> = None;
    flush_session_deltas_inner(
        ident,
        live,
        session_map,
        conntrack_v4_fd,
        conntrack_v6_fd,
        deltas,
        shared_sessions,
        shared_nat_sessions,
        shared_forward_wire_sessions,
        shared_owner_rg_indexes,
        recent_session_deltas,
        peer_worker_commands,
        worker_commands_by_id,
        event_stream,
        forwarding,
        shared_runtime,
        worker_lossless_wedged,
        bulk_lossless_wedged,
        &mut lossless_wait_deadline,
        None,
        current_sessions,
        None,
    )
}

/// #19047: worker-loop twin of [`flush_session_deltas`] that also records any
/// locally retired re-materialized keys (plus forward-wire aliases, #18656)
/// into `deleted_local_keys` so the caller can invalidate its per-binding
/// flow caches immediately after the flush returns.
#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
pub(super) fn flush_session_deltas_with_local_invalidations(
    ident: &BindingIdentity,
    live: Option<&BindingLiveState>,
    session_map: SteeringMap<'_>,
    conntrack_v4_fd: c_int,
    conntrack_v6_fd: c_int,
    deltas: &[SessionDelta],
    shared_sessions: &Arc<crate::afxdp::shared_ops::ShardedSharedSessions>,
    shared_nat_sessions: &Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    shared_forward_wire_sessions: &Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    shared_owner_rg_indexes: &SharedSessionOwnerRgIndexes,
    recent_session_deltas: &Arc<Mutex<VecDeque<SessionDeltaInfo>>>,
    peer_worker_commands: &[Arc<crate::afxdp::WorkerCommandQueue>],
    worker_commands_by_id: &BTreeMap<u32, Arc<crate::afxdp::WorkerCommandQueue>>,
    event_stream: &Option<crate::event_stream::EventStreamWorkerHandle>,
    forwarding: &ForwardingState,
    shared_runtime: &RuntimeViewReader,
    worker_lossless_wedged: &mut bool,
    bulk_lossless_wedged: &mut bool,
    lossless_wait_deadline: &mut Option<std::time::Instant>,
    now_ns: Option<u64>,
    current_sessions: Option<&mut crate::session::SessionTable>,
    deleted_local_keys: &mut Vec<SessionKey>,
) -> bool {
    flush_session_deltas_inner(
        ident,
        live,
        session_map,
        conntrack_v4_fd,
        conntrack_v6_fd,
        deltas,
        shared_sessions,
        shared_nat_sessions,
        shared_forward_wire_sessions,
        shared_owner_rg_indexes,
        recent_session_deltas,
        peer_worker_commands,
        worker_commands_by_id,
        event_stream,
        forwarding,
        shared_runtime,
        worker_lossless_wedged,
        bulk_lossless_wedged,
        lossless_wait_deadline,
        now_ns,
        current_sessions,
        Some(deleted_local_keys),
    )
}

#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
fn flush_session_deltas_inner(
    ident: &BindingIdentity,
    live: Option<&BindingLiveState>,
    session_map: SteeringMap<'_>,
    conntrack_v4_fd: c_int,
    conntrack_v6_fd: c_int,
    deltas: &[SessionDelta],
    shared_sessions: &Arc<crate::afxdp::shared_ops::ShardedSharedSessions>,
    shared_nat_sessions: &Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    shared_forward_wire_sessions: &Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    shared_owner_rg_indexes: &SharedSessionOwnerRgIndexes,
    recent_session_deltas: &Arc<Mutex<VecDeque<SessionDeltaInfo>>>,
    peer_worker_commands: &[Arc<crate::afxdp::WorkerCommandQueue>],
    // #8114 item 4: the same queues keyed by worker id, so a `DeleteSynced` a
    // full sibling queue REFUSES can be attributed and that sibling's NAT
    // holder bit released on its behalf.
    worker_commands_by_id: &BTreeMap<u32, Arc<crate::afxdp::WorkerCommandQueue>>,
    event_stream: &Option<crate::event_stream::EventStreamWorkerHandle>,
    forwarding: &ForwardingState,
    // #9752 round 3: the CURRENT runtime view. `forwarding` is the
    // worker-cached snapshot (stale by the time the drain runs); the
    // purge-close staleness fence MUST re-read under the drain, so it
    // loads through here instead of trusting the snapshot.
    shared_runtime: &RuntimeViewReader,
    // #5468: per-drain-cycle aggregate lossless-wedge latch (see doc above).
    worker_lossless_wedged: &mut bool,
    // #18780: per-drain-cycle bulk (LossResync) lossless-wedge latch (see doc above).
    bulk_lossless_wedged: &mut bool,
    // #19045: single per-iteration lossless-wait deadline shared by both kinds
    // (including slow-drain successes). Lazily armed on the first Full wait.
    lossless_wait_deadline: &mut Option<std::time::Instant>,
    // #19225: worker-loop monotonic timestamp (`loop_now_ns`) used to pace
    // cross-iteration zero-wait probing for incremental deltas while the
    // connected event stream is stalled (`None` in direct unit-test wrappers).
    now_ns: Option<u64>,
    mut current_sessions: Option<&mut crate::session::SessionTable>,
    mut deleted_local_keys: Option<&mut Vec<SessionKey>>,
) -> bool {
    let zone_name_to_id = &forwarding.zone_name_to_id;
    let zone_id_to_name = &forwarding.zone_id_to_name;
    // #2874: set the moment a session open/close (non-bulk) delta cannot be
    // queued losslessly to the event-stream consumer. Once set we stop attempting
    // further lossless pushes this batch — the full owner-RG resync the caller
    // schedules supersedes the remaining incremental deltas, and this bounds the
    // worst-case producer backpressure to a single lossless wait per drain
    // cycle even when the consumer is genuinely wedged. #5468: that single wait
    // is itself bounded to `WORKER_LOSSLESS_QUEUE_BUDGET` (well below
    // `HEARTBEAT_STALE_AFTER`), so the worst case is one short worker stall per
    // drain cycle rather than a full 5 s heartbeat-threatening block.
    //
    // #5468 (aggregate): seed the flag from the per-drain-cycle wedge latch so a
    // resync/export that calls this once per 256-delta batch does NOT pay a fresh
    // budget wait on every batch. If a prior batch this cycle already wedged, we
    // start out-of-sync and never attempt another lossless push — the aggregate
    // worker-loop wait stays ~1 budget regardless of the owned-session count K.
    // A prior non-bulk failure this cycle may have pre-seeded the wedge;
    // the first bulk failure in this batch must not be masked by it (#14646).
    let mut event_stream_out_of_sync = *worker_lossless_wedged;
    // #18780: and the bulk kind's first failure this cycle closes the bulk gate
    // for every later call this cycle (one bulk budget per cycle, not per batch).
    let mut bulk_loss_this_batch = *bulk_lossless_wedged;
    // #19047: `(key, session_id)` pairs whose retiring Close must suppress any
    // trailing same-id `Open`/`Update` in `deltas` (and, on a mid-batch permit
    // race requeue, cancel them out of the requeued suffix) so HA never sees
    // `[Close, Open]` (`ha=[2,1]`). Zero-alloc when no trailing non-Close exists.
    let batch_has_non_close = deltas.iter().any(|d| d.kind != SessionDeltaKind::Close);
    let mut cancelled_same_id_opens: Vec<(SessionKey, u64)> = Vec::new();
    for (delta_index, delta) in deltas.iter().enumerate() {
        if !cancelled_same_id_opens.is_empty()
            && delta.kind != SessionDeltaKind::Close
            && delta.session_id != 0
            && cancelled_same_id_opens
                .iter()
                .any(|(key, id)| *id == delta.session_id && *key == delta.key)
        {
            continue;
        }
        // #10512: the plan's bounded worker retry contract forbids dropping a
        // close when its install permit is busy. Requeue this suffix before
        // returning so the next worker poll retries cleanup and flush.
        // The caller's current SessionTable is the durable retry slot.
        // Non-worker test callers pass None and only exercise non-contention
        // paths.
        if delta.kind == SessionDeltaKind::Close
            && delta.purge_retirement
            && purge_close_table_leg_is_stale(shared_runtime, delta)
        {
            continue;
        }
        let _close_install_permits = if delta.kind == SessionDeltaKind::Close {
            let close_keys = close_install_keys(delta);
            match crate::afxdp::bpf_map::global_tuple_gate().try_acquire_installs(close_keys) {
                Ok(permits) => permits,
                Err(_) => {
                    let fully_requeued = if let Some(sessions) = current_sessions.as_deref_mut() {
                        let ok = sessions.requeue_deltas_front(&deltas[delta_index..]);
                        // #19047 (Seat 1 P1 / Seat 2 P1-2): replay batch-local
                        // same-id Open/Update cancellations AFTER requeueing so
                        // `#19064`'s `last_drained_seqs` indexing stays exact
                        // and a trailing same-id Open behind this permit-raced
                        // Close is never resurrected on a later pass.
                        for (key, id) in &cancelled_same_id_opens {
                            sessions.cancel_pending_non_close_deltas(key, *id);
                        }
                        ok
                    } else {
                        false
                    };
                    // A retry slot only preserves the suffix if it retains
                    // every delta. Overflow drops still require LossResync.
                    event_stream_out_of_sync |= !fully_requeued;
                    break;
                }
            }
        } else {
            Vec::new()
        };
        if delta.kind == SessionDeltaKind::Close && delta.purge_retirement {
            if matches!(
                super::shared_ops::remove_shared_session_if(
                    shared_sessions,
                    shared_nat_sessions,
                    shared_forward_wire_sessions,
                    shared_owner_rg_indexes,
                    &delta.key,
                    |_| false,
                ),
                super::shared_ops::SharedRemoval::Declined
            ) {
                continue;
            }
        }
        let stale = close_delta_is_stale_incarnation(
            delta,
            current_sessions.as_deref(),
            shared_sessions,
            shared_owner_rg_indexes,
        );
        // #19026 (Codex R16 F1): a stale Close whose EXACT key (scope included)
        // now holds a different incarnation is SUPERSEDED. Its HA session-sync
        // close would be a bare delete on the peer (the binary close carries no
        // id, and the peer's id-conditional delete exists only for stated
        // routing domains), so it would delete the replacement when it arrives
        // after the replacement's Open, and it is redundant before it: that
        // Open overwrites the peer's row for this exact key, and the
        // replacement's own Close retracts it. Skip only the HA legs (stream
        // and RPC fallback); the id-conditional local teardown and the RT_FLOW
        // close still run.
        let ha_superseded = stale
            && delta.kind == SessionDeltaKind::Close
            && close_delta_is_superseded_on_exact_key(
                delta,
                current_sessions.as_deref(),
                shared_sessions,
            );
        if stale && delta.purge_retirement {
            drop(_close_install_permits);
            event_stream_out_of_sync = true;
            continue;
        }
        // Stale ordinary closes still owe scoped teardown (M1), authorized
        // ONLY by delta-carried identity. Never infer it from current
        // rows: a same-scoped-key reincarnation would hand back the
        // SURVIVOR's id and this close would delete it. Explicit closes
        // capture the removed entry's id at delete time; 0 = fully
        // stale: legacy drop; the resync heals the peer.
        let scoped_id = delta.session_id;
        if stale && scoped_id == 0 {
            drop(_close_install_permits);
            event_stream_out_of_sync = true;
            continue;
        }
        // #19318: harvest any residual sibling-worker counters / TCP flags
        // BEFORE local close retirement or sibling delete fan-out (e.g., a
        // stray reply accounted between Close enqueue and flush, or a Close
        // flushed directly against shared indexes). The owning SessionTable's
        // Close harvest already removed the incarnation in the common case, so
        // this is an O(1) empty no-op with zero double-counting.
        let residual_sibling_counters = if delta.kind == SessionDeltaKind::Close
            && scoped_id != 0
            && shared_owner_rg_indexes.session_counters.has_any()
        {
            shared_owner_rg_indexes.session_counters.harvest_and_remove(
                &delta.key,
                scoped_id,
                0,
                None,
            )
        } else {
            crate::session::SiblingCounterSnapshot::default()
        };
        // A MissingNeighborSeed's local Close is telemetry-only. Its expiry
        // path already reaps local BPF/conntrack state and retires its local
        // shared publication; running ordinary teardown here would derive a
        // reverse-key delete and replicate it to workers that may own the real
        // session. Keep this branch for authoritative session closes only.
        if delta.kind == SessionDeltaKind::Close
            && delta.origin != crate::session::SessionOrigin::MissingNeighborSeed
        {
            let reverse_key = (!delta.purge_retirement)
                .then(|| reverse_session_key(&delta.key, delta.decision.nat));
            // #19047: capture the local reverse half's expected identity BEFORE
            // any shared removal. Fast path (`0` or `== scoped_id`) touches no
            // shared lock. Only a distinct nonzero local reverse id consults
            // `shared_sessions` (pre-removal) to verify it is this closing
            // forward's own two-id companion rather than a replacement or
            // NAT-colliding flow.
            let local_reverse_expected_id = if scoped_id != 0
                && let Some(rev_key) = reverse_key.as_ref().filter(|rk| *rk != &delta.key)
                && let Some(sessions) = current_sessions.as_deref()
            {
                match sessions.session_id_for(rev_key) {
                    0 => 0,
                    id if id == scoped_id => scoped_id,
                    local_rev_id => shared_sessions.with_two_keys(
                        &delta.key,
                        rev_key,
                        |fwd_opt, rev_opt| {
                            let fwd_matches = fwd_opt.is_some_and(|e| e.session_id == scoped_id);
                            let rev_matches = fwd_matches
                                && rev_opt.is_some_and(|e| {
                                    e.session_id == local_rev_id
                                        && e.metadata.is_reverse
                                        && reverse_session_key(rev_key, e.decision.nat) == delta.key
                                });
                            if rev_matches { local_rev_id } else { 0 }
                        },
                    ),
                }
            } else {
                0
            };
            let mut removed_shared_forward: Option<Box<SyncedSessionEntry>> = None;
            let teardown_ok = if stale {
                match super::shared_ops::remove_shared_session_if(
                    shared_sessions,
                    shared_nat_sessions,
                    shared_forward_wire_sessions,
                    shared_owner_rg_indexes,
                    &delta.key,
                    |current| current.session_id == scoped_id,
                ) {
                    super::shared_ops::SharedRemoval::Removed(entry) => {
                        removed_shared_forward = Some(entry);
                        true
                    }
                    _ => false,
                }
            } else {
                true
            };
            if cfg!(feature = "debug-log") {
                debug_log!(
                    "SESS_DELETE: proto={} {}:{} -> {}:{} nat_src={:?} nat_dst={:?} bpf_entries_before={}",
                    delta.key.protocol,
                    delta.key.src_ip,
                    delta.key.src_port,
                    delta.key.dst_ip,
                    delta.key.dst_port,
                    delta.decision.nat.rewrite_src,
                    delta.decision.nat.rewrite_dst,
                    count_bpf_session_entries(session_map.fd),
                );
            }
            if !stale {
                delete_live_session_entry(
                    session_map,
                    &delta.key,
                    delta.decision.nat,
                    delta.metadata.is_reverse,
                );
                crate::afxdp::bpf_map::delete_bpf_conntrack_entry_under_gate(
                    conntrack_v4_fd,
                    conntrack_v6_fd,
                    &delta.key,
                );
            }
            // #9752 round 4 item 3: purge-retirement closes skip BOTH shared
            // teardowns here. The atomic presence leg above already decided
            // this key under one lock hold (decline-and-drop on republish,
            // absent-authorized otherwise); re-removing unconditionally now
            // would reintroduce exactly the race it closed — a republish
            // between the authorization and here must survive. The purge
            // step removed shared authority AND released the coordinator
            // rows on accept, so nothing here is owed.
            if !delta.purge_retirement {
                if !stale {
                    if let super::shared_ops::SharedRemoval::Removed(entry) =
                        super::shared_ops::remove_shared_session_if(
                            shared_sessions,
                            shared_nat_sessions,
                            shared_forward_wire_sessions,
                            &shared_owner_rg_indexes,
                            &delta.key,
                            |_| true,
                        )
                    {
                        removed_shared_forward = Some(entry);
                    }
                }
                // #18792: release `NatHolder::SharedAuthority` (+ imported
                // persistent lease hold) whenever a Close delta authoritatively
                // removes a shared forward row that held it. No-op when the row
                // never held `SharedAuthority`.
                if let Some(removed_entry) = removed_shared_forward.as_ref()
                    && !removed_entry.metadata.is_reverse
                    && !crate::session::is_forward_wire_alias(
                        &removed_entry.key,
                        removed_entry.decision.nat,
                    )
                {
                    let release_now_ns = now_ns.unwrap_or_else(monotonic_nanos);
                    crate::nat::release_synced_source_nat_allocation_shared_authority_with_hold(
                        &forwarding.iface_nat_allocators,
                        &forwarding.source_nat_rules,
                        &removed_entry.key,
                        removed_entry.decision.nat,
                        removed_entry.metadata.is_reverse,
                        release_now_ns,
                        removed_entry.persistent_lease_hold,
                    );
                    crate::nat64::release_synced_nat64_allocation_shared_authority(
                        &forwarding.nat64,
                        &removed_entry.key,
                        removed_entry.decision.nat,
                        removed_entry.metadata.is_reverse,
                        release_now_ns,
                    );
                }
                if teardown_ok {
                    release_coordinator_session_rows(session_map, &delta.key);
                }
            }
            // #9752: a purge-retirement close covers exactly `delta.key`. The
            // purge already decided the pair (fenced forward removal, linked or
            // deliberately preserved companion, CONDITIONAL sibling delete),
            // so deriving the reverse half here would destroy an ambiguous
            // companion the purge preserved, and repairing replicates would
            // fan out UNCONDITIONAL deletes + free possibly-live NAT ports.
            // The forward-half BPF alias deletes above (idempotent) and every
            // outward leg (event-stream HA close, RT_FLOW, RPC, recent-deltas)
            // still run — only the shared teardowns (authorized up front) and
            if let Some(reverse_key) = reverse_key {
                // #15784 / #19068: capture the companion incarnation BEFORE
                // the reverse shared entry is removed below ONLY when this
                // stale Close actually owned shared teardown (`teardown_ok`).
                // When `stale && !teardown_ok` (e.g., G1-lite forward-resume
                // where replacement `B` already owns `shared_sessions[&reverse_key]`),
                // reading `shared_sessions` would capture `B`'s `session_id`
                // and delete live `B_rev` on sibling workers; bind the
                // conditional sibling delete to `scoped_id` instead.
                let companion_expected_id = if stale {
                    if teardown_ok {
                        super::shared_ops::lookup_shared_session(shared_sessions, &reverse_key)
                            .map(|e| e.session_id)
                            .unwrap_or(0)
                    } else {
                        scoped_id
                    }
                } else {
                    0
                };
                if !stale {
                    delete_live_session_entry(session_map, &reverse_key, delta.decision.nat, true);
                    crate::afxdp::bpf_map::delete_bpf_conntrack_entry_under_gate(
                        conntrack_v4_fd,
                        conntrack_v6_fd,
                        &reverse_key,
                    );
                }
                let mut rev_materialized_workers = 0u128;
                if teardown_ok {
                    if let super::shared_ops::SharedRemoval::Removed(rev_entry) =
                        super::shared_ops::remove_shared_session_if(
                            shared_sessions,
                            shared_nat_sessions,
                            shared_forward_wire_sessions,
                            &shared_owner_rg_indexes,
                            &reverse_key,
                            |_| true,
                        )
                    {
                        rev_materialized_workers = rev_entry.materialized_workers;
                    }
                    // #9560 round 3: same for the reverse half's own shared entry.
                    release_coordinator_session_rows(session_map, &reverse_key);
                }
                // #19047: while a Close waited across an RX poll (parked behind
                // a held tuple permit, left in the ring by a parking-budget
                // exit, or in a deferred #10309 overflow suffix), a packet of
                // its tuple could re-materialize a same-id row (forward,
                // reverse, or both — including promoting to `SharedPromote`)
                // from the still-published shared copy. Sibling fan-out below
                // reaches only peer workers, so synchronously retire any
                // matching same-id local row(s) on THIS worker right here while
                // `_close_install_permits` is held and `&mut SessionTable` is
                // already borrowed: zero command-queue round-trip, zero
                // queue-full hazard, zero duplicate Close deltas, and any
                // replacement incarnation (`session_id != scoped_id`) stays
                // untouched. Forward and reverse are checked independently so a
                // reverse-only re-materialization is retired even when the
                // forward half is already absent locally.
                if scoped_id != 0
                    && let Some(sessions) = current_sessions.as_deref_mut()
                {
                    let mut local_deleted_scratch = Vec::new();
                    let deleted_keys = deleted_local_keys
                        .as_deref_mut()
                        .unwrap_or(&mut local_deleted_scratch);
                    let _ = super::session_glue::commands::handle_delete_local_close_retirement_conditional(
                        sessions,
                        session_map,
                        forwarding,
                        &delta.key,
                        scoped_id,
                        teardown_ok,
                        deleted_keys,
                        ident.worker_id,
                    );
                    if local_reverse_expected_id != 0 {
                        let _ = super::session_glue::commands::handle_delete_local_close_retirement_conditional(
                            sessions,
                            session_map,
                            forwarding,
                            &reverse_key,
                            local_reverse_expected_id,
                            teardown_ok,
                            deleted_keys,
                            ident.worker_id,
                        );
                    }
                    // #19047 (Seat 1 P2): O(1) when `pending_non_close_deltas == 0`,
                    // so run unconditionally for every retiring Close with a
                    // nonzero id even if the local row was already gone before
                    // this parked/waiting Close flushed.
                    sessions.cancel_pending_non_close_deltas(&delta.key, scoped_id);
                    if batch_has_non_close
                        && deltas[delta_index + 1..].iter().any(|d| {
                            d.kind != SessionDeltaKind::Close
                                && d.session_id == scoped_id
                                && d.key == delta.key
                        })
                    {
                        cancelled_same_id_opens.push((delta.key.clone(), scoped_id));
                    }
                }
                // Replicate + emit below are mismatch-safe (conditional on
                // scoped_id), so they run on Absent too — only the
                // destructive-unconditional local ops above need Removed.
                if stale {
                    // One conditional forward command carrying the derived
                    // reverse key, named with the companion incarnation
                    // captured above (before the reverse removal); 0 when
                    // the shared map held no reverse row at capture (the
                    // worker then preserves any live companion, bounded
                    // leak healed by sweep/age-out).
                    super::session_glue::replicate_session_delete_conditional(
                        peer_worker_commands,
                        worker_commands_by_id,
                        forwarding,
                        &delta.key,
                        delta.decision.nat,
                        delta.metadata.is_reverse,
                        crate::afxdp::wg::counters::monotonic_now_ns(),
                        scoped_id,
                        Some(reverse_key),
                        companion_expected_id,
                    );
                } else {
                    // #18792 Phase 2: when `removed_shared_forward` is `Some(fwd)`,
                    // filter `DeleteLocalSibling` fan-out to only sibling workers
                    // present in `(fwd | rev).materialized_workers & !(1 << self)`.
                    // Treating `combined == 0` as `Some(0)` keeps single-worker
                    // normal expiries & pressure sheds at 0 sibling queue locks even
                    // after `reap_expired_sessions` cleared `self`'s own bit.
                    // Broadcast (`None`) is reserved strictly for `removed_shared_forward.is_none()`.
                    let target_sibling_mask = removed_shared_forward.as_ref().map(|fwd| {
                        let combined = fwd.materialized_workers | rev_materialized_workers;
                        let self_bit = 1u128.checked_shl(ident.worker_id).unwrap_or(0);
                        combined & !self_bit
                    });
                    let delete_now_ns = crate::afxdp::wg::counters::monotonic_now_ns();
                    // #8114 item 4: repair the sibling NAT holder bit a refused
                    // `DeleteSynced` would otherwise strand. The forward key carries
                    // the reservation; the reverse call self-gates on `is_reverse` and
                    // is a no-op for it, exactly as `handle_delete_synced` is.
                    super::session_glue::replicate_session_delete_repairing_for_mask(
                        peer_worker_commands,
                        worker_commands_by_id,
                        forwarding,
                        &delta.key,
                        delta.decision.nat,
                        delta.metadata.is_reverse,
                        delete_now_ns,
                        target_sibling_mask,
                    );
                    // #1069: reuse the reverse_key already computed above instead of
                    // recomputing it. reverse_session_key is pure on its inputs and
                    // delta + nat are not modified between the two replicate calls.
                    super::session_glue::replicate_session_delete_repairing_for_mask(
                        peer_worker_commands,
                        worker_commands_by_id,
                        forwarding,
                        &reverse_key,
                        delta.decision.nat,
                        true,
                        delete_now_ns,
                        target_sibling_mask,
                    );
                }
            }
            if cfg!(feature = "debug-log") {
                debug_log!(
                    "SESS_DELETE_DONE: bpf_entries_after={}",
                    count_bpf_session_entries(session_map.fd),
                );
            }
        }
        // Stale-ordinary resolved above always carries a usable identity
        // into the emit legs: patch it in when the delta itself has none
        // (explicit closes emit 0). The Go walk routes identity-carrying
        // closes to conditional deletes; emitting bare would kill the
        // survivor's peer row.
        let emit_owned: SessionDelta;
        let delta: &SessionDelta = if (stale && scoped_id != delta.session_id)
            || !residual_sibling_counters.is_empty()
        {
            let mut owned = delta.clone();
            if stale && scoped_id != owned.session_id {
                owned.session_id = scoped_id;
            }
            residual_sibling_counters.merge_into_counters(&mut owned.counters);
            owned.observed_tcp_flags |= residual_sibling_counters.observed_tcp_flags;
            emit_owned = owned;
            &emit_owned
        } else {
            delta
        };
        let mut info = session_delta_info(ident, delta, zone_id_to_name);
        let telemetry_only_seed =
            delta.origin == crate::session::SessionOrigin::MissingNeighborSeed;
        drop(_close_install_permits);
        // #13974: seed deltas are only input to the local RT_FLOW/event
        // channel below. They are never session-sync RPC or recent-delta
        // records, which are consumed by HA/control-plane paths.
        // #16627: `streamed_seq` records the event-stream sequence this
        // delta is actually enqueued with below (0 = not stream-carried).
        // The RPC-fallback mirror is deferred until after the stream
        // attempt: mirror UNLESS the lossless enqueue succeeded.
        let mut streamed_seq: u64 = 0;
        // Push to event stream (new path) alongside existing RPC fallback.
        // #9630: CommandExport has a complete, paged control response
        // (including its fail-closed token/drop accounting). Re-announcing
        // the same deltas on the event stream duplicates the completed
        // control result and can force a replay-gap FullResync cascade.
        // Keep Incremental and LossResync provenance on the full event-stream
        // path; only explicit CommandExport origin is suppressed.
        if !matches!(
            delta.provenance,
            crate::session::ExportProvenance::CommandExport(_)
        ) {
            if let Some(es) = event_stream {
                // #2874: route the correctness-critical HA session open/close delta
                // through the LOSSLESS producer instead of the lossy `push_delta`.
                // `push_delta`'s `try_send` silently drops on a full channel AFTER
                // burning a sequence number, leaving a hole the Go consumer then
                // cumulatively ACKs past — permanently trimming the helper replay
                // window over a missing open/close (silent standby session loss,
                // the #2874 defect). `push_delta_lossless` applies the producer's
                // bounded backpressure and PROPAGATES a genuine failure (peer
                // disconnect / queue timeout) as an error instead of swallowing it.
                // On failure of a non-bulk (incremental) delta we latch out-of-sync;
                // the caller then re-exports the full owner-RG snapshot (the #2442
                // recovery path) so the peer re-derives a complete session view.
                // Bulk-resync failures count but do not latch (#14646, below).
                // The RT_FLOW telemetry frames below stay best-effort (`try_send`) —
                // a dropped flow-export record is not a correctness loss and must
                // not force a resync.
                //
                // #5468: this runs on the PACKET WORKER LOOP, so the lossless send is
                // BOUNDED to `WORKER_LOSSLESS_QUEUE_BUDGET` (well below
                // `HEARTBEAT_STALE_AFTER`) instead of the 5 s `LOSSLESS_QUEUE_TIMEOUT`.
                // A connected-but-unread peer (full lossless queue) that blocked the
                // worker for the full 5 s would stop the loop stamping its heartbeat,
                // the peer would mark this node stale, and a spurious failover would
                // fire. On the bounded timeout we latch out-of-sync exactly as on any
                // other lossless failure — deliver-or-resync, never a silent drop, so
                // the #2874 losslessness contract holds.
                // #13974: a MissingNeighborSeed delta exists to drive local
                // RT_FLOW and flow export, not to claim HA authority. Keep it
                // out of the lossless session-sync stream while letting the
                // best-effort telemetry frames below run normally.
                // #14646: a bulk_resync (LossResync) delta that cannot be
                // queued while the stream is DISCONNECTED does NOT re-arm
                // the latch — the same non-arming contract as the RPC
                // fallback leg above (#8593). During this very resync the
                // caller has already consumed the latch
                // (`take_delta_loss`), and reconnect triggers a
                // FullResync, so re-arming here would make every worker
                // re-export its whole owned table on every pass for the
                // whole event-stream outage. A genuinely new incremental
                // drop (bulk_resync=false) still arms.
                // #18780: a bulk push that TIMED OUT (a CONNECTED stream
                // stayed full: `LosslessSendError::TimedOut`) is different:
                // no reconnect follows a stall that simply ends, so no
                // FullResync covers the rest of the export. It keeps the
                // resync owed (`owe_resync_after_refused_export`, resuming at
                // the refused row) and the export stops instead of filling
                // the bounded fallback; the owed retry probes at zero wait
                // and is deferred between attempts, so a stalled consumer
                // costs no further budget. An immediate failure (not
                // connected, or a dead producer) does not re-arm. It still
                // never sets the return value or the #5468 incremental
                // wedge.
                // The event-stream gate therefore cannot be the shared
                // `event_stream_out_of_sync` flag: a still-unfired prior
                // wedge (this cycle) must not mask the first bulk attempt,
                // and bulk failures must not set the flag that suppresses
                // a later incremental attempt in the same drain (its
                // return value, and the #5468 wedge, stay attributable to
                // non-bulk failures only). Attempts stop at the first
                // failure of EITHER kind this drain — the remainder is
                // superseded by the resync the genuine drop schedules, by
                // the owed resync a connected bulk timeout re-arms
                // (#18780), or by the reconnect FullResync for bulk loss
                // on a disconnected stream — and
                // BOTH gates are seeded from per-drain-cycle latches
                // (#5468 incremental, #18780 bulk), so the per-cycle
                // lossless wait is at most one budget per kind:
                //   bulk delta:        attempted unless bulk_loss_this_batch
                //   incremental delta: attempted unless event_stream_out_of_sync
                let gate_open = if delta.bulk_resync {
                    !bulk_loss_this_batch
                } else {
                    !event_stream_out_of_sync
                };
                if gate_open
                    && !ha_superseded
                    && delta.origin != crate::session::SessionOrigin::MissingNeighborSeed
                {
                    // #19225: when the connected event stream has already timed
                    // out within the stream-scoped probe horizon, incremental
                    // deltas must NOT re-arm `WORKER_LOSSLESS_QUEUE_BUDGET`
                    // (1 s) on every worker-loop iteration — doing so collapses
                    // forwarding to <= 1 RX sweep/s (and starves CommandExport
                    // while Go holds `userspaceDeltaSyncMu`). Inside the 10 ms
                    // pacing window (`SkipDeferred`) skip the lossless push
                    // completely (zero lossless `producer_seq_lock`, zero
                    // lossless `EventFrame` encode/alloc, zero sleep) and latch
                    // out-of-sync (local/shared teardown, best-effort RT_FLOW
                    // emit, and RPC fallback mirroring still run, and
                    // `LossResync` stays owed); past the pacing window
                    // (`ProbeZeroWait`) try a zero-wait push so recovery is
                    // observed within <= 10 ms with zero worker sleep.
                    let incremental_mode = if !delta.bulk_resync {
                        match (current_sessions.as_deref_mut(), now_ns) {
                            (Some(table), Some(now_ns)) => table.incremental_lossless_mode(now_ns),
                            _ => crate::session::IncrementalLosslessMode::NormalWait,
                        }
                    } else {
                        crate::session::IncrementalLosslessMode::NormalWait
                    };
                    if incremental_mode == crate::session::IncrementalLosslessMode::SkipDeferred {
                        #[cfg(test)]
                        INCREMENTAL_LOSSLESS_SKIPS_19225.with(|c| c.set(c.get() + 1));
                        event_stream_out_of_sync = true;
                    } else {
                        // #18780 (review cycle 3) / #19048 / #19225: within the
                        // stream refusal horizon, both bulk LossResync exports
                        // and incremental flushes probe at ZERO wait instead of
                        // spending another `WORKER_LOSSLESS_QUEUE_BUDGET`.
                        let probe = if delta.bulk_resync {
                            current_sessions
                                .as_deref_mut()
                                .is_some_and(|table| table.take_loss_resync_probe())
                        } else {
                            incremental_mode
                                == crate::session::IncrementalLosslessMode::ProbeZeroWait
                        };
                        let budget = if probe {
                            std::time::Duration::ZERO
                        } else {
                            WORKER_LOSSLESS_QUEUE_BUDGET
                        };
                        // Test counters are classified by the BUDGET handed to
                        // the push, not by the probe flag (#18780 minor fold,
                        // R8 J1): a flagged probe that is given a non-zero
                        // budget counts as a wait, so a cell can see that
                        // regression.
                        #[cfg(test)]
                        if budget.is_zero() {
                            if delta.bulk_resync {
                                LOSS_RESYNC_PROBES_18780.with(|c| {
                                    let (attempts, refused) = c.get();
                                    c.set((attempts + 1, refused));
                                });
                            } else {
                                INCREMENTAL_LOSSLESS_PROBES_19225.with(|c| {
                                    let (attempts, refused) = c.get();
                                    c.set((attempts + 1, refused));
                                });
                            }
                        }
                        let shared_deadline = if probe {
                            None
                        } else {
                            Some(&mut *lossless_wait_deadline)
                        };
                        match es.push_delta_lossless_within_seq_deadline(
                            delta,
                            zone_name_to_id,
                            budget,
                            shared_deadline,
                        ) {
                            Ok(seq) => {
                                // #16627: the stream now carries this delta;
                                // stamp its sequence and skip the fallback
                                // mirror below.
                                streamed_seq = seq;
                                // #19225 (R1 Seat 1): sustained consecutive
                                // incremental `ProbeZeroWait` successes prove
                                // the consumer drained and restore `NormalWait`
                                // even when `LossResync` pushes 0 rows or is
                                // deferred by `CommandExport`.
                                if !delta.bulk_resync
                                    && probe
                                    && let Some(table) = current_sessions.as_deref_mut()
                                {
                                    table.note_incremental_probe_success();
                                }
                            }
                            Err(err) => {
                                #[cfg(test)]
                                if budget.is_zero() {
                                    if delta.bulk_resync {
                                        LOSS_RESYNC_PROBES_18780.with(|c| {
                                            let (attempts, refused) = c.get();
                                            c.set((attempts, refused + 1));
                                        });
                                    } else {
                                        INCREMENTAL_LOSSLESS_PROBES_19225.with(|c| {
                                            let (attempts, refused) = c.get();
                                            c.set((attempts, refused + 1));
                                        });
                                    }
                                } else {
                                    LOSSLESS_FAILURES_18780.with(|c| {
                                        let (incremental, bulk) = c.get();
                                        c.set(if delta.bulk_resync {
                                            (incremental, bulk + 1)
                                        } else {
                                            (incremental + 1, bulk)
                                        });
                                    });
                                }
                                let timed_out = err.is_timeout();
                                if delta.bulk_resync {
                                    bulk_loss_this_batch = true;
                                    // #18780: a TIMEOUT means a CONNECTED stream
                                    // stayed full (`LosslessSendError::TimedOut`;
                                    // a not-connected stream or a dead producer
                                    // fails with another kind). Keep the resync
                                    // owed and record this row as where the owed
                                    // retry resumes (see above). A full-budget
                                    // timeout re-arms at most once per budget,
                                    // and a refused probe costs no wait.
                                    if timed_out
                                        && let Some(table) = current_sessions.as_deref_mut()
                                    {
                                        table.owe_resync_after_refused_export(&delta.key);
                                    } else if !timed_out
                                        && let Some(table) = current_sessions.as_deref_mut()
                                    {
                                        table.clear_loss_resync_probe_horizon();
                                    }
                                    if probe && timed_out {
                                        // A refused PROBE is not a lost delta:
                                        // the owed resync still covers this row,
                                        // from this row's slot. Mirroring it
                                        // into the fallback, or counting it as
                                        // a drop, would repeat on every retry
                                        // of the stall.
                                        continue;
                                    }
                                    es.record_dropped_frames(1);
                                } else {
                                    event_stream_out_of_sync = true;
                                    let should_warn = if let (Some(table), Some(now_ns)) =
                                        (current_sessions.as_deref_mut(), now_ns)
                                    {
                                        if timed_out {
                                            table.note_connected_incremental_lossless_timeout(
                                                now_ns,
                                                crate::afxdp::LOSS_RESYNC_RETRY_INTERVAL_NS,
                                                crate::afxdp::LOSS_RESYNC_PROBE_HORIZON_NS,
                                            );
                                        } else {
                                            table.clear_loss_resync_probe_horizon();
                                        }
                                        table.take_lossless_warn_if_due(
                                            now_ns,
                                            crate::afxdp::LOSS_RESYNC_PROBE_HORIZON_NS,
                                        )
                                    } else {
                                        Some(0)
                                    };
                                    if let Some(suppressed) = should_warn {
                                        #[cfg(test)]
                                        LOSSLESS_WARNS_EMITTED_19225
                                            .with(|c| c.set(c.get() + 1));
                                        if suppressed > 0 {
                                            eprintln!(
                                                "xpf-event-stream: HA session-sync delta could not be queued losslessly ({err}; suppressed={suppressed}); latching out-of-sync to force a full owner-RG resync"
                                            );
                                        } else {
                                            eprintln!(
                                                "xpf-event-stream: HA session-sync delta could not be queued losslessly ({err}); latching out-of-sync to force a full owner-RG resync"
                                            );
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                // #2460: a Close delta also emits a SEPARATE RT_FLOW
                // SESSION_CLOSE frame (type 14) on the raw dataplane-event
                // channel. `push_delta` above already sent the type-2 HA
                // session-sync close delta unchanged; this is ADDITIVE and
                // feeds the Go NetFlow/IPFIX session-close exporters, which only
                // fire on a `Type == "SESSION_CLOSE"` EventRecord (never
                // produced in userspace mode before this). The two frames are a
                // 1:1 pair per close — no double-counting on the HA channel.
                // #19068: claim the node-wide RT_FLOW close slot strictly here,
                // after all permit/requeue/stale guards have passed and inside
                // `if let Some(es) = event_stream`, so a restored session's
                // RT_FLOW SESSION_CLOSE is emitted at most once per non-zero
                // `session_id` without altering HA delete authority.
                if delta.kind == SessionDeltaKind::Close
                    && shared_owner_rg_indexes
                        .rt_flow_close_claims
                        .try_claim(delta.session_id)
                {
                    // #2520: resolve the AppID for the closing 5-tuple with the
                    // SAME app_catalog the forwarding hot path runs, so the
                    // SESSION_CLOSE RT_FLOW record carries the application instead
                    // of UNKNOWN. 0 (no match) keeps the prior UNKNOWN rendering.
                    // #3321: resolve directionally off the delta's own direction
                    // flag (service = dst forward / src reverse) so a forward flow
                    // with a service-valued source port is not mislabeled.
                    // #3416: resolve the FORWARD service port from the
                    // post-translation destination (the DNAT-rewritten port the
                    // policy admitted the session under), mirroring the deny side,
                    // so a port-forwarded service is not mislabeled UNKNOWN/public.
                    let app_id = if delta.app_id != 0 {
                        delta.app_id
                    } else {
                        forwarding.app_catalog.lookup_admitted(
                            delta.key.protocol,
                            delta.key.src_port,
                            delta.key.dst_port,
                            delta.metadata.is_reverse,
                            delta.decision.nat.rewrite_dst_port,
                        )
                    };
                    // #3395: re-resolve the admitting policy's CURRENT positional id
                    // from the session's bound rule handle against the live rule
                    // table. A live mid-list policy insert/delete renumbers every
                    // later rule, so the frozen `delta.metadata.policy_id` would name
                    // the wrong policy on the close log; the close path already holds
                    // `forwarding.policy`, so this needs no new plumbing. A deleted
                    // admitting rule resolves to the unattributed default-policy
                    // sentinel (never a reassigned index); an unbound (non-policy /
                    // peer-synced) session keeps its frozen id.
                    let reresolved_policy_id = forwarding.policy.reresolve_session_policy_id(
                        delta.metadata.policy_counter.as_ref(),
                        delta.metadata.policy_id,
                    );
                    let policy_generation = if delta.metadata.policy_counter.is_some() {
                        forwarding.config_generation
                    } else {
                        delta.policy_generation
                    };
                    // #19319: thread the session's true resolved ingress ifindex
                    // (logical VLAN/RETH/tunnel unit, or 0 for fabric-ingress /
                    // unknown) so SESSION_CLOSE RT_FLOW `packet-incoming-interface`,
                    // NetFlow/IPFIX `InIf`, and per-interface sampling reflect the
                    // session's admitting interface rather than `bindings.first()`
                    // (or `-1 as u32` when the worker holds no bindings).
                    let rt_flow_ingress_ifindex =
                        resolve_rt_flow_ingress_ifindex(forwarding, &delta.metadata);
                    es.emit_session_close_rt_flow(
                        delta,
                        app_id,
                        rt_flow_ingress_ifindex,
                        reresolved_policy_id,
                        policy_generation,
                    );
                }
                // #2508/#15946: a fresh admission emits an RT_FLOW
                // SESSION_CREATE frame (type 15) on the same raw
                // dataplane-event channel. Since #15946 flowexport's
                // tracker is a real SESSION_OPEN consumer, the create is
                // NOT gated on `then log session-init` at the producer;
                // the per-policy syslog selection rides the frame's gate
                // byte and is enforced on the Go side, as for closes.
                // #15126: only a fresh admission may emit CREATE. A
                // LossResync re-export (bulk_resync) or a peer->local
                // promote re-announces a session already created and
                // logged; emitting again duplicates the audit record on
                // every failover/failback. The HA sync frame above still
                // fires for those legs — only the CREATE is suppressed.
                // #15946: flowexport's tracker is a real SESSION_OPEN
                // consumer, so the log_session_init gate would starve
                // timeout export for policies without session-init logging.
                // Emit for every fresh admission; the Go log path gates
                // rendering on its gate byte as for closes.
                if delta.kind == SessionDeltaKind::Open && delta.is_admission {
                    // #2615/#19319: resolve the AppID for the new 5-tuple with the
                    // SAME app_catalog the forwarding hot path runs (mirroring the
                    // #2520 close-side fix), and resolve the session's true ingress
                    // ifindex from `delta.metadata` (never `ident.ifindex`, which is
                    // only `bindings.first()` or `-1` when bindings is empty).
                    // #3321: directional resolution off the delta's direction flag
                    // (service = dst forward / src reverse).
                    // #3416: forward service port from the post-translation
                    // (DNAT-rewritten) destination — the port the policy admitted
                    // the session under — so a port-forwarded create record carries
                    // the admitting application instead of UNKNOWN/the public port.
                    let app_id = if delta.app_id != 0 {
                        delta.app_id
                    } else {
                        forwarding.app_catalog.lookup_admitted(
                            delta.key.protocol,
                            delta.key.src_port,
                            delta.key.dst_port,
                            delta.metadata.is_reverse,
                            delta.decision.nat.rewrite_dst_port,
                        )
                    };
                    let rt_flow_ingress_ifindex =
                        resolve_rt_flow_ingress_ifindex(forwarding, &delta.metadata);
                    es.emit_session_create_rt_flow(delta, app_id, rt_flow_ingress_ifindex);
                }
            }
        }
        // #16627: mirror into the per-binding RPC-fallback buffer ONLY
        // when the lossless stream enqueue did not succeed. Stream-carried
        // deltas must not leave a duplicate here: the Go connected drain
        // would later re-stamp it with a FRESH generation, letting a replayed
        // open out-rank a streamed close or a replayed close delete a live
        // same-tuple successor.
        //
        // CommandExport is the other non-fallback case (#17751). Its stream
        // echo is intentionally suppressed (#9630), but the complete paged
        // control response is already authoritative delivery. The provenance
        // is stripped before the wire, so a seq-0 echo left in this FIFO would
        // be treated as a fresh fallback delta after a later streamed close.
        // For all other non-stream-carried deltas, including a connected but
        // full stream queue, fallback mirroring remains required. Keep the
        // push routing on `bulk_resync` so only incremental drops arm loss of
        // sync (#8593). A failed lossless enqueue also latches loss-of-sync
        // above, so the #2442 owner-RG resync re-exports table truth.
        if streamed_seq != 0 {
            info.stream_seq = streamed_seq;
        }
        // #19045 (Item 1): once a connected stream refuses a bulk LossResync
        // push, `owe_resync_after_refused_export` records the refused row's
        // slab slot and re-arms the resync. Do NOT mirror the refused row or
        // the remainder of its page into the binding's RPC fallback with
        // `stream_seq = 0` — a later connected drain could apply those stale
        // bulk Opens after a newer streamed Close and resurrect closed
        // sessions on the peer. On a disconnected stream
        // `is_resync_export_refused()` stays false, so bulk deltas continue to
        // reach the fallback (#14646).
        let bulk_superseded_by_owed_resync = delta.bulk_resync
            && current_sessions
                .as_deref()
                .is_some_and(|table| table.is_resync_export_refused());
        if !telemetry_only_seed
            && !ha_superseded
            && streamed_seq == 0
            && !bulk_superseded_by_owed_resync
            && !matches!(
                delta.provenance,
                crate::session::ExportProvenance::CommandExport(_)
            )
        {
            if let Some(live) = live {
                // #8593: route on the DELTA, not on a flag the call site chose.
                // A bulk owner-RG export delta whose push is refused must not
                // arm the loss-of-sync latch — that latch triggers its export.
                if delta.bulk_resync {
                    live.push_session_delta_bulk_export(info.clone());
                } else {
                    live.push_session_delta(info.clone());
                }
            }
        }
        if !telemetry_only_seed {
            push_recent_session_delta(
                &mut crate::sync_util::lock_tolerant(recent_session_deltas),
                info,
            );
        }
    }
    // #5468: propagate this batch's wedge into the per-drain-cycle latch so the
    // NEXT `flush_session_deltas` call this cycle (the next resync/export batch)
    // inherits it and skips the lossless wait — bounding the aggregate worker-loop
    // wait to ~1 budget regardless of the owned-session count.
    if event_stream_out_of_sync {
        *worker_lossless_wedged = true;
    }
    // #18780: the bulk kind's wedge carries to the next batch of this cycle too,
    // but never into the return value (#14646: bulk loss does not arm).
    if bulk_loss_this_batch {
        *bulk_lossless_wedged = true;
    }
    event_stream_out_of_sync
}

// #18780 (review cycle 3): zero-BUDGET lossless pushes on this thread (the
// owed-retry probes), as (attempted, refused). Classified by the budget the
// push was given, not by the probe flag, so a probe that is handed a full
// budget lands in `LOSSLESS_FAILURES_18780` instead (test-only).
#[cfg(test)]
thread_local! {
    pub(in crate::afxdp) static LOSS_RESYNC_PROBES_18780: std::cell::Cell<(u64, u64)> =
        const { std::cell::Cell::new((0, 0)) };
}

// #18780: failed lossless event-stream pushes on this thread, as
// (incremental, bulk). Against a connected-but-unread stream each one is one
// `WORKER_LOSSLESS_QUEUE_BUDGET` wait, so this counts the worker-loop stall in
// budgets rather than timing it (test-only work counter, #8218).
#[cfg(test)]
thread_local! {
    pub(in crate::afxdp) static LOSSLESS_FAILURES_18780: std::cell::Cell<(u64, u64)> =
        const { std::cell::Cell::new((0, 0)) };
}

// #19225: zero-budget incremental lossless probes on this thread, as
// (attempted, refused), plus quiet-window skips and rate-limited stderr warns.
#[cfg(test)]
thread_local! {
    pub(in crate::afxdp) static INCREMENTAL_LOSSLESS_PROBES_19225: std::cell::Cell<(u64, u64)> =
        const { std::cell::Cell::new((0, 0)) };
    pub(in crate::afxdp) static INCREMENTAL_LOSSLESS_SKIPS_19225: std::cell::Cell<u64> =
        const { std::cell::Cell::new(0) };
    pub(in crate::afxdp) static LOSSLESS_WARNS_EMITTED_19225: std::cell::Cell<u64> =
        const { std::cell::Cell::new(0) };
}

/// #19319: resolve a session's true ingress interface index for RT_FLOW
/// `SESSION_CREATE` / `SESSION_CLOSE` wire frames (`[128:132]`).
///
/// `flush_session_deltas_loop` passes `bindings.first().identity()` (or a
/// synthetic `ifindex = -1` when `bindings` is empty) across the worker's
/// entire delta batch, even though a worker owns AF_XDP bindings across
/// multiple physical interfaces (`worker_id = queue_id % workers`). Using
/// `ident.ifindex` misattributed non-first-binding sessions'
/// `packet-incoming-interface`, NetFlow/IPFIX `InIf`, and per-interface
/// sampling decisions — and cast `-1` to `0xFFFF_FFFF` when bindings were empty.
///
/// Resolution rules:
/// - `metadata.fabric_ingress || metadata.ingress_ifindex == 0` -> `0` (unknown /
///   #7096 fabric-ingress sentinel; never leak binding 0 or a local fabric NIC).
/// - `metadata.ingress_ifindex > i32::MAX as u32` -> `0` (Linux ifindexes are
///   strictly `1..=i32::MAX`; fail closed rather than emit a wrapped sentinel).
/// - Otherwise resolve `(metadata.ingress_ifindex, metadata.ingress_vlan_id)`
///   through `forwarding.ingress_logical_ifindex` so tagged VLAN / native-VLAN
///   units emit their logical child ifindex (matching Go `EventReader::InterfaceName`
///   / `SessionIfNamesByIfindex`, #16065, which refuses multi-unit trunk parents).
/// - On a miss, consult `crate::afxdp::forwarding::unknown_ingress_vlan`:
///   return `0` for any unconfigured/deleted VLAN identity (on tagged-only,
///   native-VLAN, or hybrid unit-0 trunks) so the trunk parent ifindex is never
///   leaked (which Go could alias to a sole surviving sibling unit), while still
///   admitting a generic-XDP VLAN child netdev (`egress[raw].bind_ifindex != raw
///   && egress[raw].vlan_id == ingress_vlan_id`).
/// - Otherwise fall back to `metadata.ingress_ifindex` (untagged physical port,
///   tunnel logical ifindex, or minimal forwarding state).
pub(in crate::afxdp) fn resolve_rt_flow_ingress_ifindex(
    forwarding: &ForwardingState,
    metadata: &SessionMetadata,
) -> u32 {
    if metadata.fabric_ingress || metadata.ingress_ifindex == 0 {
        return 0;
    }
    let Ok(raw_ifindex) = i32::try_from(metadata.ingress_ifindex) else {
        return 0;
    };
    if let Some(logical) =
        resolve_ingress_logical_ifindex(forwarding, raw_ifindex, metadata.ingress_vlan_id)
    {
        return u32::try_from(logical).unwrap_or(0);
    }
    if crate::afxdp::forwarding::unknown_ingress_vlan(
        forwarding,
        raw_ifindex,
        metadata.ingress_vlan_id,
    ) {
        return 0;
    }
    metadata.ingress_ifindex
}

fn session_delta_event(kind: SessionDeltaKind) -> &'static str {
    match kind {
        SessionDeltaKind::Open => "open",
        SessionDeltaKind::Close => "close",
        // #9412: the JSON leg names it; the Go walker syncs it like an open.
        SessionDeltaKind::Update => "update",
    }
}

#[cfg(test)]
#[path = "session_delta_rt_flow_ingress_19319_tests.rs"]
mod rt_flow_ingress_19319_tests;

#[cfg(test)]
#[path = "session_delta_rt_flow_counters_19318_tests.rs"]
mod rt_flow_counters_19318_tests;
