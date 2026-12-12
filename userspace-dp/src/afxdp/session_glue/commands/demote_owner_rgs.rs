use super::super::*;

/// Apply `WorkerCommand::DemoteOwnerRGS`: walk each demoted owner RG,
/// re-resolve forwarding for every demoted session, re-publish the
/// kernel session-map entry, and append demoted keys (deduped) to
/// `cancelled_keys`.
///
/// Lifted verbatim from `apply_worker_commands` at the
/// `WorkerCommand::DemoteOwnerRGS` match arm. Takes a narrow
/// `&mut Vec<SessionKey>` because the dispatcher builds the
/// `WorkerCommandResults` accumulator after the loop (per #1346
/// plan v2).
///
/// #5155: the dedup uses a companion
/// `cancelled_keys_seen` `FastSet` for an O(1) membership test rather than
/// a linear scan. `SessionTable::demote_owner_rg` retags every ordinary origin
/// (including `WorkerLocalImport`) as `SyncImport` but preserves node-local
/// `TunOrigin` and transient local seeds; it does NOT remove the entry from
/// `owner_rg_sessions[rg]` — so a repeated `Demote{[rg]}` in the same command
/// stream re-discovers the same key and the dedup is load-bearing (see the
/// dispatcher order-pin test).
/// The old scan was
/// O(N^2) over the growing `cancelled_keys` Vec: `demote_owner_rg`
/// yields unique keys per RG, so every `.any()` reached the tail. With
/// `max_sessions` = 131072 that is ~8.6e9 `SessionKey` comparisons on
/// the packet worker before the heartbeat store — a failover-time
/// stall. The set makes the whole pass O(N). The set is threaded from
/// the caller so the dedup persists across the multiple
/// `handle_demote_owner_rgs` calls in one dispatch loop, exactly as the
/// shared `cancelled_keys` Vec did. `cancelled_keys` stays a Vec so the
/// first-occurrence output order is preserved (the downstream
/// `cancel_queued_flow_on_binding` iteration and the order-pin test both
/// observe it).
pub(in crate::afxdp::session_glue) fn handle_demote_owner_rgs(
    sessions: &mut SessionTable,
    session_map: SteeringMap<'_>,
    conntrack_v4_fd: c_int,
    conntrack_v6_fd: c_int,
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    dynamic_neighbors: &Arc<ShardedNeighborMap>,
    owner_rgs: Vec<i32>,
    now_ns: u64,
    now_secs: u64,
    cancelled_keys: &mut Vec<SessionKey>,
    cancelled_keys_seen: &mut FastSet<SessionKey>,
) -> bool {
    // #9752: report terminal observations (see refresh path above).
    let mut observed_terminal = false;
    let mut seen_owner_rgs = std::collections::BTreeSet::new();
    for owner_rg_id in owner_rgs {
        if !seen_owner_rgs.insert(owner_rg_id) {
            continue;
        }
        for demoted_key in sessions.demote_owner_rg(owner_rg_id) {
            let Some((decision, mut metadata, origin)) = sessions.entry_with_origin(&demoted_key)
            else {
                continue;
            };
            // #19187: preserve the pre-demotion local forwarding egress as
            // `peer_egress_ifindex` before `reresolve_stored_session` can
            // rewrite the demoted row onto a split-FIB fallback line.
            if metadata.peer_egress_ifindex.is_none()
                && matches!(
                    decision.resolution.disposition,
                    ForwardingDisposition::ForwardCandidate | ForwardingDisposition::MissingNeighbor
                )
            {
                metadata.peer_egress_ifindex = super::upsert_synced::validated_peer_egress_ifindex(
                    forwarding,
                    origin,
                    metadata.is_reverse,
                    metadata.egress_zone,
                    decision.resolution,
                );
            }
            // Keep the kernel receiver-origin bit aligned with the resulting
            // provenance. Ordinary local demotions become SyncImport, while
            // preserved TunOrigin rows and transient local seeds must remain
            // node-local.
            crate::afxdp::bpf_map::update_session_cluster_synced_origin(
                conntrack_v4_fd,
                conntrack_v6_fd,
                &demoted_key,
                origin.is_cluster_synced_origin(),
            );
            let flow = SessionFlow {
                src_ip: demoted_key.src_ip,
                dst_ip: demoted_key.dst_ip,
                forward_key: demoted_key.clone(),
            };
            let resolution_target = resolution_target_for_session(&flow, decision);
            let looked_up_resolution = lookup_forwarding_resolution_for_session_without_cache(
                forwarding,
                dynamic_neighbors,
                &flow,
                decision,
            )
            .resolution;
            // #17047: single consolidated pipeline (lookup supplied
            // above); #15958b/#16524 verdicts unchanged.
            let resolution = super::super::reresolve_stored_session(
                forwarding,
                ha_state,
                dynamic_neighbors,
                now_secs,
                &decision,
                &metadata,
                &demoted_key,
                resolution_target,
                looked_up_resolution,
                super::super::FabricArrival::Command {
                    fabric_ingress: metadata.fabric_ingress,
                },
            );
            let refreshed_decision = SessionDecision {
                resolution,
                ..decision
            };
            observed_terminal |= refreshed_decision.resolution.disposition
                == ForwardingDisposition::TableUnavailable;
            // #9752: terminal joins the HAInactive exclusion (same HOLD-clock
            // reasoning as the refresh path above).
            let rewrote_session = !matches!(
                refreshed_decision.resolution.disposition,
                ForwardingDisposition::HAInactive | ForwardingDisposition::TableUnavailable
            )
                && sessions.refresh_for_ha_transition(
                    &demoted_key,
                    refreshed_decision,
                    metadata.clone(),
                    now_ns,
                );
            // #19187: even when `refresh_for_ha_transition` is skipped on
            // `HAInactive | TableUnavailable` (preserving `first_held_ns`),
            // persist the pre-demotion `peer_egress_ifindex` onto the stored
            // row so a subsequent pre-FRR refresh/re-resolve still sees it.
            if !rewrote_session && metadata.peer_egress_ifindex.is_some() {
                sessions.set_peer_egress_ifindex(&demoted_key, metadata.peer_egress_ifindex);
            }
            let Some((decision, metadata, origin)) = sessions.entry_with_origin(&demoted_key)
            else {
                continue;
            };
            let owner_rg_id = metadata.owner_rg_id;
            let publish_decision = if rewrote_session {
                decision
            } else {
                refreshed_decision
            };
            let publish_metadata = if rewrote_session {
                metadata
            } else {
                metadata.clone()
            };
            publish_worker_session_map_entry(
                session_map,
                forwarding,
                &demoted_key,
                publish_decision,
                &publish_metadata,
                origin,
                synced_entry_allows_local_replace(ha_state, owner_rg_id, now_secs),
            );
            // #5155: O(1) membership via the companion set. `insert`
            // returns true only on first sight of the key, so the Vec
            // still records each key once in first-occurrence order.
            if cancelled_keys_seen.insert(demoted_key.clone()) {
                cancelled_keys.push(demoted_key);
            }
        }
    }
    observed_terminal
}
