//! Cold/warm-path orchestration for L7 DPI inspection, late-binding policy
//! revalidation, non-dynamic security-policy steering/CoS overrides, and
//! forwarding-group re-walks extracted from `poll_descriptor/mod.rs`
//! (#19977, #19978, #19984, #19985, #20035, #20083, #20084, #20167, #20177).

use super::*;

/// Outcome of the post-gate session-hit or session-miss DPI + forwarding-group stage.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum DpiFwdGroupStageOutcome {
    Continue,
    DropPacket,
}

/// #20035 (N09-F4): resolve `(app_id, finalized, observed_host)` for an
/// established session across worker-local `SessionTable` (forward or reverse)
/// and `ShardedSharedSessions` (split-RSS / HA import). Returns `None` only
/// when neither local nor shared state holds a DPI record for this flow.
pub(super) fn resolve_session_dpi_state_for_revalidation(
    sessions: &SessionTable,
    shared_sessions: Option<&crate::afxdp::shared_ops::ShardedSharedSessions>,
    canonical_key: &SessionKey,
    fallback_key: Option<&SessionKey>,
) -> Option<(u16, bool, crate::dpi::InlineHostBuf)> {
    let mut sid = sessions.session_id_for(canonical_key);
    let (mut app_id, mut finalized, mut pending) = sessions.dpi_state_for(canonical_key);
    if !finalized && app_id == 0 {
        if let Some(fb) = fallback_key.filter(|k| *k != canonical_key) {
            let (fb_app, fb_fin, fb_pend) = sessions.dpi_state_for(fb);
            if fb_fin || fb_app != 0 || fb_pend {
                app_id = fb_app;
                finalized = fb_fin;
                pending |= fb_pend;
                if sid == 0 {
                    sid = sessions.session_id_for(fb);
                }
            }
        }
    }
    if !finalized
        && app_id == 0
        && let Some(shared) = shared_sessions
        && let Some(sd) = shared
            .synced_dpi_state(canonical_key)
            .or_else(|| fallback_key.and_then(|fb| shared.synced_dpi_state(fb)))
        && sd.finalized
        && (sd.session_id == 0 || sid == 0 || sd.session_id == sid)
    {
        app_id = sd.app_id;
        finalized = true;
    }
    if finalized || app_id != 0 || pending || sid != 0 {
        let host = sessions.dpi.observed_host(sid);
        Some((app_id, finalized, host))
    } else {
        None
    }
}

/// #20035 (N09-F4): re-adjudicate a provisional `pending_appid` dynamic-app
/// policy match during established-session revalidation against the session's
/// known L7 identity rather than stamping a newly committed deny rule Fresh.
#[cold]
#[inline(never)]
pub(super) fn rejudge_pending_appid_for_revalidation(
    forwarding: &ForwardingState,
    query: &crate::policy::PolicyQuery,
    dpi_state: Option<(u16, bool, crate::dpi::InlineHostBuf)>,
) -> policy_revalidation::ZonePolicyJudgment {
    use policy_revalidation::ZonePolicyJudgment;
    // Sessionless / unmaterialized hit with no local or shared DPI state:
    // decline (do not stamp Fresh, do not unconditionally kill a live flow).
    let Some((app_id, finalized, host)) = dpi_state else {
        return ZonePolicyJudgment::Decline;
    };
    if !finalized && app_id == 0 {
        return ZonePolicyJudgment::PendingAppId;
    }
    let category_id = forwarding.dpi_catalog.category_id_for_app(app_id);
    let proto = forwarding.dpi_catalog.proto_for_app(app_id);
    let matched = forwarding.policy.evaluate_dynamic_app_rules(
        &forwarding.dpi_catalog,
        query.from_id,
        query.to_id,
        query.src_ip,
        query.dst_ip,
        query.protocol,
        query.src_port,
        query.dst_port,
        query.packet_icmp,
        app_id,
        category_id,
        proto,
        &host,
        0,
        query.now_ns,
        0,
        false,
    );
    match matched {
        Some(m) if matches!(m.action, PolicyAction::Permit) => ZonePolicyJudgment::Permit,
        Some(m)
            if m.policy_id == crate::policy::DEFAULT_POLICY_SENTINEL_ID
                && host.is_empty()
                && forwarding
                    .policy
                    .zone_pair_has_host_dynamic_rules(query.from_id, query.to_id) =>
        {
            // Replica / HA import did not retain the original SNI/Host string,
            // and no explicit Deny/Reject rule matched — preserve host-permitted
            // flows across unrelated commits rather than falsely revoking on
            // implicit default-deny.
            ZonePolicyJudgment::Decline
        }
        Some(_) => ZonePolicyJudgment::Revoke,
        None => ZonePolicyJudgment::Revoke,
    }
}

/// Extract the L4 payload slice from a raw Ethernet frame clamped strictly to
/// the IP-declared datagram end (stripping Ethernet padding) and honoring
/// `meta.l4_offset` so IPv6 extension headers are traversed cleanly.
#[inline]
pub(super) fn extract_l4_payload_from_frame<'a>(
    frame: &'a [u8],
    meta: UserspaceDpMeta,
    protocol: u8,
) -> &'a [u8] {
    let l3_offset = usize::from(meta.l3_offset);
    if l3_offset >= frame.len() {
        return &[];
    }
    let l3 = &frame[l3_offset..];
    let is_v6 = meta.addr_family == libc::AF_INET6 as u8;
    let declared_end = if !is_v6 {
        if l3.len() < 20 {
            return &[];
        }
        let total_len = u16::from_be_bytes([l3[2], l3[3]]) as usize;
        if total_len < 20 {
            return &[];
        }
        l3_offset.saturating_add(total_len).min(frame.len())
    } else {
        if l3.len() < 40 {
            return &[];
        }
        let payload_len = u16::from_be_bytes([l3[4], l3[5]]) as usize;
        l3_offset
            .saturating_add(40)
            .saturating_add(payload_len)
            .min(frame.len())
    };
    let l4_abs = if usize::from(meta.l4_offset) > l3_offset {
        usize::from(meta.l4_offset)
    } else if !is_v6 {
        let ihl = ((l3[0] & 0x0f) as usize) * 4;
        if ihl < 20 {
            return &[];
        }
        l3_offset.saturating_add(ihl)
    } else {
        l3_offset.saturating_add(40)
    };
    if l4_abs >= declared_end {
        return &[];
    }
    let l4 = &frame[l4_abs..declared_end];
    match protocol {
        6 => {
            if l4.len() < 20 {
                return &[];
            }
            let doff = ((l4[12] >> 4) as usize) * 4;
            if doff < 20 || doff > l4.len() {
                return &[];
            }
            &l4[doff..]
        }
        17 => {
            if l4.len() <= 8 {
                return &[];
            }
            &l4[8..]
        }
        _ => &[],
    }
}

/// Resolve a late-binding `then forwarding-class <name>` override into the
/// concrete egress CoS queue ID and optional DSCP rewrite code-point.
pub(super) fn resolve_dpi_cos_override(
    forwarding: &ForwardingState,
    egress_ifindex: i32,
    fc_name: &str,
) -> (Option<u8>, Option<u8>) {
    let queue_id = forwarding
        .cos
        .interfaces
        .get(&egress_ifindex)
        .and_then(|iface| iface.queue_by_forwarding_class.get(fc_name).copied())
        .or_else(|| forwarding.cos.forwarding_class_queue.get(fc_name).copied());
    let dscp_rewrite = queue_id.and_then(|q| {
        forwarding
            .cos
            .lp_rewrite
            .get(&egress_ifindex)
            .and_then(|rw| rw.dscp_rewrite_by_queue_lp.get(&(q, 0)).copied())
    });
    (queue_id, dscp_rewrite)
}

#[inline]
pub(super) fn publish_shared_dpi_verdict(
    shared_sessions: Option<&crate::afxdp::shared_ops::ShardedSharedSessions>,
    canonical: &dpi_hook::CanonicalDpiContext,
    session_id: u64,
    app_id: u16,
    cos_queue_id: Option<u8>,
    dscp_rewrite: Option<u8>,
) {
    if let Some(shared) = shared_sessions {
        shared.set_synced_dpi_verdict(
            &canonical.forward_key,
            session_id,
            app_id,
            cos_queue_id,
            dscp_rewrite,
        );
        if let Some(ref companion) = canonical.companion_key {
            shared.set_synced_dpi_verdict(
                companion,
                session_id,
                app_id,
                cos_queue_id,
                dscp_rewrite,
            );
        }
    }
}

#[inline]
pub(super) fn persist_local_dpi_verdict(
    sessions: &mut SessionTable,
    canonical: &dpi_hook::CanonicalDpiContext,
    session_id: u64,
    app_id: u16,
    cos_queue_id: Option<u8>,
    dscp_rewrite: Option<u8>,
    defer_ha_delta: bool,
) {
    // #20177: when a forwarding-group late-DPI rewalk is about to run on this
    // same packet, defer `record_dpi_finalization` (HA `SessionDeltaKind::Update`)
    // until AFTER the rewalk persists the post-steer egress resolution.
    if defer_ha_delta && app_id != 0 {
        sessions.seed_dpi_app_id_for_key(&canonical.forward_key, app_id);
        if let Some(ref comp) = canonical.companion_key {
            sessions.seed_dpi_app_id_for_key(comp, app_id);
        }
        if cos_queue_id.is_some() || dscp_rewrite.is_some() {
            sessions
                .dpi
                .set_rehydrated_cos_override(session_id, (cos_queue_id, dscp_rewrite));
        }
        return;
    }
    sessions.record_dpi_finalization(
        &canonical.forward_key,
        canonical.companion_key.as_ref(),
        app_id,
        cos_queue_id,
        dscp_rewrite,
    );
}

#[inline]
pub(super) fn adopt_shared_dpi_verdict(
    sessions: &mut SessionTable,
    canonical: &dpi_hook::CanonicalDpiContext,
    key: &SessionKey,
    is_reverse: bool,
    session_id: u64,
    shared_dpi: crate::afxdp::shared_ops::SyncedDpiState,
) {
    let local_key = if is_reverse {
        key
    } else {
        &canonical.forward_key
    };
    if shared_dpi.app_id != 0 {
        sessions.seed_dpi_app_id_for_key(local_key, shared_dpi.app_id);
        if shared_dpi.cos_queue_id.is_some() || shared_dpi.dscp_rewrite.is_some() {
            sessions.dpi.set_rehydrated_cos_override(
                session_id,
                (shared_dpi.cos_queue_id, shared_dpi.dscp_rewrite),
            );
        }
    } else {
        sessions.record_dpi_finalization(
            local_key,
            canonical.companion_key.as_ref().filter(|c| *c != local_key),
            0,
            shared_dpi.cos_queue_id,
            shared_dpi.dscp_rewrite,
        );
    }
}

/// #20177 (X09-F7): resolve cached CoS overrides on a finalized session bypass,
/// running one-shot HA CoS rehydration at most once per `session_id` (including
/// `(None, None)` misses), using the forward egress interface even on reverse
/// packets, and NEVER emitting a duplicate HA `SessionDeltaKind::Update`.
#[inline]
#[allow(clippy::too_many_arguments)]
pub(super) fn resolve_finalized_dpi_cos(
    sessions: &mut SessionTable,
    forwarding: &ForwardingState,
    canonical: &dpi_hook::CanonicalDpiContext,
    key: &SessionKey,
    decision: SessionDecision,
    metadata: &SessionMetadata,
    session_id: u64,
    entry_app_id: u16,
    now_ns: u64,
) -> (Option<u8>, Option<u8>) {
    let (mut cos_queue_id, mut dscp_rewrite) = sessions.dpi_cos_for(&canonical.forward_key);
    if metadata.is_reverse && cos_queue_id.is_none() && dscp_rewrite.is_none() {
        (cos_queue_id, dscp_rewrite) = sessions.dpi_cos_for(key);
    }
    if cos_queue_id.is_some() || dscp_rewrite.is_some() {
        return (cos_queue_id, dscp_rewrite);
    }
    if let Some(cached) = sessions.dpi.rehydrated_cos_override(session_id) {
        return cached;
    }
    if entry_app_id != 0
        && forwarding.policy.has_policy_cos_overrides
        && forwarding.policy.has_dynamic_app_rules()
    {
        let fwd_egress_ifindex = if metadata.is_reverse {
            sessions
                .entry_with_origin_quiet(&canonical.forward_key)
                .map_or(decision.resolution.egress_ifindex, |(d, _, _)| {
                    d.resolution.egress_ifindex
                })
        } else {
            decision.resolution.egress_ifindex
        };
        return rehydrate_synced_dpi_cos(
            sessions,
            forwarding,
            canonical,
            fwd_egress_ifindex,
            session_id,
            entry_app_id,
            metadata.policy_counter_idx,
            now_ns,
        );
    }
    (None, None)
}

/// #20177 (X09-F7): rehydrate a late-binding CoS override on an HA-imported
/// finalized session AT MOST ONCE using its synced `app_id`, caching the result
/// (including `(None, None)`) in `sessions.dpi` without emitting any HA delta.
#[cold]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
pub(super) fn rehydrate_synced_dpi_cos(
    sessions: &mut SessionTable,
    forwarding: &ForwardingState,
    canonical: &dpi_hook::CanonicalDpiContext,
    egress_ifindex: i32,
    session_id: u64,
    entry_app_id: u16,
    policy_counter_idx: u32,
    now_ns: u64,
) -> (Option<u8>, Option<u8>) {
    let cat_id = forwarding.dpi_catalog.category_id_for_app(entry_app_id);
    let proto = forwarding.dpi_catalog.proto_for_app(entry_app_id);
    let host = sessions.dpi.observed_host(session_id);
    let res = forwarding
        .policy
        .evaluate_dynamic_app_rules(
            &forwarding.dpi_catalog,
            canonical.from_zone_id,
            canonical.to_zone_id,
            canonical.policy_src_ip,
            canonical.policy_dst_ip,
            canonical.forward_key.protocol,
            canonical.policy_src_port,
            canonical.policy_dst_port,
            None,
            entry_app_id,
            cat_id,
            proto,
            &host,
            0,
            now_ns,
            policy_counter_idx,
            false,
        )
        .and_then(|m| m.cos_forwarding_class)
        .map(|fc| resolve_dpi_cos_override(forwarding, egress_ifindex, fc))
        .unwrap_or((None, None));
    sessions.dpi.set_rehydrated_cos_override(session_id, res);
    res
}

/// #19985 (N12-F3): judge a late forwarding-group re-steer against zone policy
/// for the candidate new egress resolution BEFORE persisting the new pin or
/// forwarding the packet. Returns `Some(new_egress_zone)` on Permit/Decline/
/// same-zone short-circuit (and rebinds + re-stamps), or `None` on Revoke.
#[cold]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
pub(super) fn judge_late_resteer_zone_policy(
    forwarding: &ForwardingState,
    shared_sessions: Option<&crate::afxdp::shared_ops::ShardedSharedSessions>,
    sessions: &mut SessionTable,
    canonical_key: &SessionKey,
    metadata: &SessionMetadata,
    candidate_decision: SessionDecision,
    flow: &SessionFlow,
    packet_frame: &[u8],
    meta: UserspaceDpMeta,
    packet_fabric_ingress: bool,
    now_ns: u64,
) -> Option<u32> {
    let new_zone =
        hit_policy::hit_egress_zone_for(forwarding, metadata.egress_zone, candidate_decision);
    // #19985: same-zone re-steer (both non-zero, locally forwarding) cannot
    // alter the security zone pair — short-circuit Permit so ICMP-type and
    // host-pattern dynamic-app flows survive intra-zone uplink steering.
    if new_zone != 0
        && new_zone == metadata.egress_zone
        && policy_revalidation::resolution_is_locally_forwarding(candidate_decision.resolution)
    {
        return Some(new_zone);
    }
    let dpi_state =
        resolve_session_dpi_state_for_revalidation(sessions, shared_sessions, canonical_key, None);
    let from_source = if packet_fabric_ingress {
        policy_revalidation::FromZoneSource::RecordedZone(metadata.ingress_zone)
    } else {
        policy_revalidation::FromZoneSource::LiveIfindex {
            ifindex: meta.ingress_ifindex as i32,
            vlan: meta.ingress_vlan_id,
        }
    };
    // #19985 Gate 1b: when cross-zone re-steer touches a policy set with
    // ICMP type/code rules, evaluate with the real packet ICMP type/code.
    if forwarding
        .policy
        .icmp_verdict_may_depend_on_type(canonical_key.protocol)
    {
        let (from_id, _) = match from_source {
            policy_revalidation::FromZoneSource::RecordedZone(z) => (z, 0),
            policy_revalidation::FromZoneSource::LiveIfindex { ifindex, vlan } => {
                let arrival_logical =
                    resolve_ingress_logical_ifindex(forwarding, ifindex, vlan).unwrap_or(ifindex);
                zone_pair_ids_for_flow_with_override(
                    forwarding,
                    arrival_logical,
                    None,
                    candidate_decision.resolution.egress_ifindex,
                )
            }
            policy_revalidation::FromZoneSource::Resolved(z) => (z, 0),
        };
        if from_id == 0 || new_zone == 0 {
            return None;
        }
        let query = hit_policy::hit_policy_query(
            forwarding,
            metadata,
            candidate_decision,
            policy_revalidation::FromZoneSource::Resolved(from_id),
            hit_policy::JudgedSource::new(canonical_key.src_ip, canonical_key.src_port),
            flow.dst_ip,
            flow.forward_key.dst_port,
            canonical_key.protocol,
            hit_policy::QueryDirection::ForwardPostDnat,
            policy_packet_icmp(packet_frame, meta),
            now_ns,
        );
        let res = crate::policy::evaluate_policy_query(&forwarding.policy, &query);
        let judgment = if matches!(res.action, PolicyAction::Permit) && res.pending_appid {
            rejudge_pending_appid_for_revalidation(forwarding, &query, dpi_state)
        } else if matches!(res.action, PolicyAction::Permit) {
            policy_revalidation::ZonePolicyJudgment::Permit
        } else {
            policy_revalidation::ZonePolicyJudgment::Revoke
        };
        return match judgment {
            policy_revalidation::ZonePolicyJudgment::Revoke => None,
            policy_revalidation::ZonePolicyJudgment::PendingAppId => {
                sessions.mark_dpi_pending_appid(canonical_key);
                let _ = sessions.rebind_forward_egress_zone(canonical_key, new_zone);
                Some(new_zone)
            }
            policy_revalidation::ZonePolicyJudgment::Permit
            | policy_revalidation::ZonePolicyJudgment::Decline => {
                let _ = sessions.rebind_forward_egress_zone(canonical_key, new_zone);
                sessions.mark_policy_revalidated(
                    canonical_key,
                    policy_revalidation::policy_kind_for_resolution(candidate_decision.resolution),
                );
                Some(new_zone)
            }
        };
    }
    let input = policy_revalidation::PolicyJudgmentInput {
        decision: candidate_decision,
        metadata: metadata.clone(),
        protocol: canonical_key.protocol,
        src_ip: canonical_key.src_ip,
        dst_ip: flow.dst_ip,
        src_port: canonical_key.src_port,
        dst_port: flow.forward_key.dst_port,
        from_source,
        now_ns,
        dpi_state,
    };
    match policy_revalidation::zone_policy_deny_on_session_hit(forwarding, &input) {
        policy_revalidation::ZonePolicyJudgment::Revoke => None,
        policy_revalidation::ZonePolicyJudgment::PendingAppId => {
            sessions.mark_dpi_pending_appid(canonical_key);
            if new_zone != 0 {
                let _ = sessions.rebind_forward_egress_zone(canonical_key, new_zone);
            }
            Some(new_zone)
        }
        policy_revalidation::ZonePolicyJudgment::Permit => {
            if policy_revalidation::resolution_is_locally_forwarding(candidate_decision.resolution)
                || candidate_decision.resolution.disposition
                    == ForwardingDisposition::FabricRedirect
            {
                let _ = sessions.rebind_forward_egress_zone(canonical_key, new_zone);
            }
            sessions.mark_policy_revalidated(
                canonical_key,
                policy_revalidation::policy_kind_for_resolution(candidate_decision.resolution),
            );
            Some(new_zone)
        }
        policy_revalidation::ZonePolicyJudgment::Decline => Some(new_zone),
    }
}

/// #20167 (X05-F4): apply `then routing-instance` and `then forwarding-class`
/// configured on a non-dynamic security policy rule at session-miss admission
/// (even when DPI is disabled or no dynamic-application rule exists). Returns
/// `true` if `decision.resolution` was rewritten by `then routing-instance`.
#[inline]
#[allow(clippy::too_many_arguments)]
pub(super) fn apply_non_dynamic_policy_overrides_on_miss(
    sessions: &SessionTable,
    forwarding: &ForwardingState,
    dynamic_neighbors: &Arc<ShardedNeighborMap>,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    now_secs: u64,
    flow: &SessionFlow,
    policy_result: &crate::policy::PolicyEvaluationResult,
    from_zone_id: u32,
    to_zone_id: u32,
    decision: &mut SessionDecision,
    dpi_cos_override: &mut (Option<u8>, Option<u8>),
    flow_cache_install_failed: &mut bool,
) -> bool {
    if policy_result.pending_appid {
        return false;
    }
    let (pbr_ri, cos_fc) = forwarding
        .policy
        .rule_overrides_by_counter_idx(policy_result.policy_counter_idx);
    if pbr_ri.is_none() && cos_fc.is_none() {
        return false;
    }
    let mut pbr_steered = false;
    if let Some(ri) = pbr_ri {
        let canonical = dpi_hook::CanonicalDpiContext {
            forward_key: flow.forward_key.clone(),
            companion_key: None,
            from_zone_id,
            to_zone_id,
            policy_src_ip: flow.forward_key.src_ip,
            policy_dst_ip: decision.nat.rewrite_dst.unwrap_or(flow.forward_key.dst_ip),
            policy_src_port: flow.forward_key.src_port,
            policy_dst_port: decision
                .nat
                .rewrite_dst_port
                .unwrap_or(flow.forward_key.dst_port),
        };
        if let Some((new_res, tbl_domain, tbl_check)) = dpi_hook::resolve_dpi_pbr_override(
            sessions,
            forwarding,
            dynamic_neighbors,
            ha_state,
            now_secs,
            &canonical,
            false,
            flow,
            *decision,
            ri,
        ) {
            decision.resolution = new_res;
            decision.install_table_domain = tbl_domain;
            decision.install_table_check = tbl_check;
            pbr_steered = true;
        }
    }
    if let Some(fc) = cos_fc {
        let (q, d) =
            resolve_dpi_cos_override(forwarding, decision.resolution.egress_ifindex, fc);
        if q.is_some() || d.is_some() {
            *dpi_cos_override = (q, d);
            *flow_cache_install_failed = true;
        }
    }
    pbr_steered
}

#[allow(clippy::too_many_arguments)]
fn teardown_and_evict_dpi_or_fg_session(
    sessions: &mut SessionTable,
    session_map: crate::afxdp::bpf_map::SteeringMap<'_>,
    scratch_filter_revoked_keys: &mut Vec<SessionKey>,
    worker_ctx: &WorkerContext<'_>,
    conntrack_v4_fd: c_int,
    conntrack_v6_fd: c_int,
    worker_id: u32,
    now_ns: u64,
    session_id: u64,
    key: &SessionKey,
    canonical_forward_key: &SessionKey,
    decision: SessionDecision,
    metadata: &SessionMetadata,
    origin: SessionOrigin,
    may_revoke: bool,
) {
    sessions.dpi.remove_session(session_id);
    if may_revoke {
        delete_terminal_filtered_session(
            sessions,
            session_map,
            crate::afxdp::session_glue::SharedSessionRefs {
                sessions: worker_ctx.shared_sessions,
                nat_sessions: worker_ctx.shared_nat_sessions,
                forward_wire_sessions: worker_ctx.shared_forward_wire_sessions,
                owner_rg_indexes: &worker_ctx.shared_owner_rg_indexes,
                peer_worker_commands: worker_ctx.peer_worker_commands,
                worker_commands_by_id: worker_ctx.worker_commands_by_id,
                conntrack: crate::afxdp::session_glue::ConntrackFds {
                    v4: conntrack_v4_fd,
                    v6: conntrack_v6_fd,
                },
                tick: crate::afxdp::session_glue::Tick::from_ns(now_ns),
            },
            worker_ctx.forwarding,
            key,
            decision,
            metadata,
            origin,
            worker_id,
        );
        collect_revoked_flow_cache_keys(
            key,
            canonical_forward_key,
            decision.nat,
            scratch_filter_revoked_keys,
        );
    }
}

/// Post-gate session-hit DPI + forwarding-group stage (#20083, #19977, #19978,
/// #19984, #19985, #20084, #20167, #20177).
///
/// MUST run ONLY after input filter, SNAT revocation, zone-policy revalidation,
/// foreign-hit authority, and owner-ICMP gates have admitted the packet, and
/// strictly for owner-authority hits (`foreign_arrival_zone.is_none()`).
#[inline]
#[allow(clippy::too_many_arguments)]
pub(super) fn run_session_hit_dpi_and_fwd_groups(
    sessions: &mut SessionTable,
    tx_pipeline: &mut super::worker::WorkerTxPipeline,
    scratch_filter_revoked_keys: &mut Vec<SessionKey>,
    session_map: crate::afxdp::bpf_map::SteeringMap<'_>,
    binding_ifindex: i32,
    worker_ctx: &WorkerContext<'_>,
    telemetry: &mut TelemetryContext<'_>,
    conntrack_v4_fd: c_int,
    conntrack_v6_fd: c_int,
    worker_id: u32,
    logical_ingress_ifindex: i32,
    packet_fabric_ingress: bool,
    may_revoke: bool,
    resolved: &mut ResolvedFlowSessionDecision,
    flow: &SessionFlow,
    packet_frame: &[u8],
    meta: UserspaceDpMeta,
    now_ns: u64,
    now_secs: u64,
    dpi_cos_override: &mut (Option<u8>, Option<u8>),
    session_dpi_app_id: &mut u16,
    session_fwd_group_decision: &mut crate::forwarding_groups::FwdDecision,
    flow_cache_install_failed: &mut bool,
) -> DpiFwdGroupStageOutcome {
    // #20167: non-dynamic security-policy `then forwarding-class` bound at
    // admission by `session_id` (immune to positional `policy_counter_idx`
    // drift and dynamic-app CoS theft), applies even when DPI is disabled.
    if let Some((q, d)) = sessions.dpi.policy_cos_override(resolved.session_id) {
        *dpi_cos_override = (q, d);
        *flow_cache_install_failed = true;
    }

    let standing_fg_before_dpi = if !resolved.metadata.is_reverse
        && worker_ctx.forwarding.forwarding_groups.is_configured()
    {
        crate::forwarding_groups::FwdDecision(sessions.fwd_group_decision_for(&flow.forward_key))
    } else {
        crate::forwarding_groups::FwdDecision::UNDECIDED
    };
    let defer_fg_ha_delta = !resolved.metadata.is_reverse
        && worker_ctx.forwarding.forwarding_groups.is_configured()
        && !standing_fg_before_dpi.is_undecided()
        && !standing_fg_before_dpi.app_bound();
    let (_, dpi_finalized_before, _) = if defer_fg_ha_delta {
        sessions.dpi_state_for(&flow.forward_key)
    } else {
        (0, false, false)
    };

    if worker_ctx.forwarding.has_dpi {
        let dpi_disp = dpi_hook::inspect_session_packet_dpi_with_ha_defer(
            sessions,
            Some(worker_ctx.shared_sessions),
            worker_ctx.forwarding,
            worker_ctx.dynamic_neighbors,
            worker_ctx.ha_state,
            conntrack_v4_fd,
            conntrack_v6_fd,
            &resolved.key,
            flow,
            resolved.decision,
            &resolved.metadata,
            resolved.session_id,
            packet_frame,
            meta,
            now_ns,
            now_secs,
            false,
            defer_fg_ha_delta,
        );
        match dpi_disp {
            dpi_hook::DpiHookDisposition::Continue {
                cos_queue_id,
                dscp_rewrite,
            } => {
                if cos_queue_id.is_some() || dscp_rewrite.is_some() {
                    *dpi_cos_override = (cos_queue_id, dscp_rewrite);
                    *flow_cache_install_failed = true;
                }
            }
            dpi_hook::DpiHookDisposition::Pending => {
                *flow_cache_install_failed = true;
            }
            dpi_hook::DpiHookDisposition::Steer {
                cos_queue_id,
                dscp_rewrite,
                pbr_override,
            } => {
                if cos_queue_id.is_some() || dscp_rewrite.is_some() {
                    *dpi_cos_override = (cos_queue_id, dscp_rewrite);
                }
                if let Some((new_res, tbl_domain, tbl_check)) = pbr_override {
                    let canonical = dpi_hook::canonical_forward_dpi_context(
                        &resolved.key,
                        resolved.decision,
                        &resolved.metadata,
                    );
                    if !resolved.metadata.is_reverse {
                        resolved.decision.resolution = new_res;
                        resolved.decision.install_table_domain = tbl_domain;
                        resolved.decision.install_table_check = tbl_check;
                    }
                    collect_revoked_flow_cache_keys(
                        &resolved.key,
                        &canonical.forward_key,
                        resolved.decision.nat,
                        scratch_filter_revoked_keys,
                    );
                }
                *flow_cache_install_failed = true;
            }
            dpi_hook::DpiHookDisposition::Deny { policy_id, app_id }
            | dpi_hook::DpiHookDisposition::Reject { policy_id, app_id } => {
                let action = if matches!(dpi_disp, dpi_hook::DpiHookDisposition::Reject { .. }) {
                    PolicyAction::Reject
                } else {
                    PolicyAction::Deny
                };
                let canonical = dpi_hook::canonical_forward_dpi_context(
                    &resolved.key,
                    resolved.decision,
                    &resolved.metadata,
                );
                let owner_rg_id =
                    owner_rg_for_resolution(worker_ctx.forwarding, resolved.decision.resolution);
                deny_reply_and_emit(
                    tx_pipeline,
                    worker_ctx.forwarding,
                    worker_ctx.event_stream,
                    binding_ifindex,
                    packet_frame,
                    meta,
                    flow,
                    telemetry.counters,
                    &resolved.decision.nat,
                    canonical.from_zone_id,
                    canonical.to_zone_id,
                    owner_rg_id,
                    policy_id,
                    action,
                    app_id,
                    now_ns,
                );
                telemetry.counters.cold().policy_denied_packets += 1;
                teardown_and_evict_dpi_or_fg_session(
                    sessions,
                    session_map,
                    scratch_filter_revoked_keys,
                    worker_ctx,
                    conntrack_v4_fd,
                    conntrack_v6_fd,
                    worker_id,
                    now_ns,
                    resolved.session_id,
                    &resolved.key,
                    &canonical.forward_key,
                    resolved.decision,
                    &resolved.metadata,
                    resolved.origin,
                    may_revoke,
                );
                dbg_count!(telemetry.dbg.policy_deny += 1);
                return DpiFwdGroupStageOutcome::DropPacket;
            }
        }
        // #20063: capture the canonical matched-session DPI application ID for
        // downstream TX-selection, lladdrless output-filter, and pending_neigh.
        *session_dpi_app_id = sessions.dpi_state_for(&resolved.key).0;
    }

    if !resolved.metadata.is_reverse && worker_ctx.forwarding.forwarding_groups.is_configured() {
        let mut standing_fg =
            crate::forwarding_groups::FwdDecision(sessions.fwd_group_decision_for(&flow.forward_key));
        if standing_fg.decision() == crate::forwarding_groups::policy::DECISION_USE_DROP {
            collect_revoked_flow_cache_keys(
                &resolved.key,
                &flow.forward_key,
                resolved.decision.nat,
                scratch_filter_revoked_keys,
            );
            return DpiFwdGroupStageOutcome::DropPacket;
        }
        let fg_target = resolved
            .decision
            .nat
            .rewrite_dst
            .unwrap_or(flow.forward_key.dst_ip);
        let (dpi_app_id, dpi_finalized, _) = sessions.dpi_state_for(&flow.forward_key);
        let resolve_app_id = || -> u32 {
            if dpi_app_id != 0 {
                dpi_app_id as u32
            } else {
                worker_ctx.forwarding.app_catalog.lookup_admitted(
                    flow.forward_key.protocol,
                    flow.forward_key.src_port,
                    flow.forward_key.dst_port,
                    false,
                    None,
                ) as u32
            }
        };

        // #19984 (N12-F2): if the pinned member became disabled, link-down, or
        // BMP-ineligible, re-decide on this hit rather than staying pinned.
        let rewalk_opt = if !standing_fg.is_undecided()
            && !worker_ctx
                .forwarding
                .forwarding_groups
                .is_decision_usable(standing_fg, fg_target)
        {
            let app_final = !worker_ctx.forwarding.has_dpi || dpi_finalized;
            Some(forwarding_groups_stage::rewalk_forwarding_groups_on_member_unusable(
                worker_ctx.forwarding,
                worker_ctx.ha_state,
                worker_ctx.dynamic_neighbors,
                now_secs,
                logical_ingress_ifindex,
                &flow.forward_key,
                fg_target,
                meta.protocol,
                resolve_app_id(),
                app_final,
                packet_frame.len() as u64,
                standing_fg,
                resolved.decision,
            ))
        } else if worker_ctx.forwarding.has_dpi
            && !standing_fg.is_undecided()
            && !standing_fg.app_bound()
        {
            if !dpi_finalized {
                *flow_cache_install_failed = true;
                None
            } else {
                Some(forwarding_groups_stage::rewalk_forwarding_groups_on_dpi_final_in_table(
                    worker_ctx.forwarding,
                    worker_ctx.ha_state,
                    worker_ctx.dynamic_neighbors,
                    now_secs,
                    logical_ingress_ifindex,
                    &flow.forward_key,
                    fg_target,
                    meta.protocol,
                    resolve_app_id(),
                    packet_frame.len() as u64,
                    standing_fg,
                    Some(resolved.decision),
                ))
            }
        } else {
            None
        };

        if let Some(rewalk) = rewalk_opt {
            match rewalk {
                forwarding_groups_stage::ForwardingGroupRewalkOutcome::Unchanged(dec) => {
                    standing_fg = dec;
                    sessions.set_fwd_group_decision(&flow.forward_key, dec.0);
                    worker_ctx
                        .shared_sessions
                        .set_fwd_group_decision_for_session(
                            &flow.forward_key,
                            resolved.session_id,
                            dec.0,
                        );
                }
                forwarding_groups_stage::ForwardingGroupRewalkOutcome::Resteered {
                    decision: dec,
                    resolution: new_res,
                } => {
                    // #19985 (N12-F3): judge zone policy for the new egress
                    // BEFORE installing the new pin or forwarding the packet.
                    let mut candidate_decision = resolved.decision;
                    candidate_decision.resolution = new_res;
                    let Some(new_egress_zone) = judge_late_resteer_zone_policy(
                        worker_ctx.forwarding,
                        Some(worker_ctx.shared_sessions),
                        sessions,
                        &flow.forward_key,
                        &resolved.metadata,
                        candidate_decision,
                        flow,
                        packet_frame,
                        meta,
                        packet_fabric_ingress,
                        now_ns,
                    ) else {
                        telemetry.counters.cold().policy_denied_packets += 1;
                        teardown_and_evict_dpi_or_fg_session(
                            sessions,
                            session_map,
                            scratch_filter_revoked_keys,
                            worker_ctx,
                            conntrack_v4_fd,
                            conntrack_v6_fd,
                            worker_id,
                            now_ns,
                            resolved.session_id,
                            &resolved.key,
                            &flow.forward_key,
                            resolved.decision,
                            &resolved.metadata,
                            resolved.origin,
                            may_revoke,
                        );
                        dbg_count!(telemetry.dbg.policy_deny += 1);
                        return DpiFwdGroupStageOutcome::DropPacket;
                    };
                    standing_fg = dec;
                    sessions.set_fwd_group_decision(&flow.forward_key, dec.0);
                    worker_ctx
                        .shared_sessions
                        .set_fwd_group_decision_for_session(
                            &flow.forward_key,
                            resolved.session_id,
                            dec.0,
                        );
                    sessions.update_decision_for_dpi_pbr(
                        &flow.forward_key,
                        new_res,
                        resolved.decision.install_table_domain,
                        resolved.decision.install_table_check,
                    );
                    resolved.decision.resolution = new_res;
                    if new_egress_zone != 0 {
                        resolved.metadata.egress_zone = new_egress_zone;
                    }
                    if let Some(ref mut promo) = resolved.deferred_synced_promotion {
                        promo.decision.resolution = new_res;
                        if new_egress_zone != 0 {
                            promo.metadata.egress_zone = new_egress_zone;
                        }
                    }
                    collect_revoked_flow_cache_keys(
                        &resolved.key,
                        &flow.forward_key,
                        resolved.decision.nat,
                        scratch_filter_revoked_keys,
                    );
                    *flow_cache_install_failed = true;
                }
                forwarding_groups_stage::ForwardingGroupRewalkOutcome::Drop(dec) => {
                    sessions.set_fwd_group_decision(&flow.forward_key, dec.0);
                    worker_ctx
                        .shared_sessions
                        .set_fwd_group_decision_for_session(
                            &flow.forward_key,
                            resolved.session_id,
                            dec.0,
                        );
                    teardown_and_evict_dpi_or_fg_session(
                        sessions,
                        session_map,
                        scratch_filter_revoked_keys,
                        worker_ctx,
                        conntrack_v4_fd,
                        conntrack_v6_fd,
                        worker_id,
                        now_ns,
                        resolved.session_id,
                        &resolved.key,
                        &flow.forward_key,
                        resolved.decision,
                        &resolved.metadata,
                        resolved.origin,
                        may_revoke,
                    );
                    return DpiFwdGroupStageOutcome::DropPacket;
                }
            }
        }
        *session_fwd_group_decision = standing_fg;
        // #20177: emit the deferred HA `SessionDeltaKind::Update` ONCE now that
        // any late-DPI forwarding-group re-steer has updated the entry's egress.
        if defer_fg_ha_delta && !dpi_finalized_before && dpi_finalized && dpi_app_id != 0 {
            sessions.record_dpi_finalization(
                &flow.forward_key,
                None,
                dpi_app_id,
                dpi_cos_override.0,
                dpi_cos_override.1,
            );
        }
    }

    DpiFwdGroupStageOutcome::Continue
}

/// Session-miss Packet-1 L7 DPI + forwarding-group late-binding stage
/// (#19583, #19645, #19977, #19978, #19985, #20084, #20177).
#[inline]
#[allow(clippy::too_many_arguments)]
pub(super) fn run_session_miss_dpi_and_fwd_groups(
    sessions: &mut SessionTable,
    tx_pipeline: &mut super::worker::WorkerTxPipeline,
    scratch_filter_revoked_keys: &mut Vec<SessionKey>,
    session_map: crate::afxdp::bpf_map::SteeringMap<'_>,
    binding_ifindex: i32,
    worker_ctx: &WorkerContext<'_>,
    telemetry: &mut TelemetryContext<'_>,
    conntrack_v4_fd: c_int,
    conntrack_v6_fd: c_int,
    worker_id: u32,
    logical_ingress_ifindex: i32,
    packet_fabric_ingress: bool,
    from_zone_id: u32,
    to_zone_id: u32,
    owner_rg_id: i32,
    miss_sid: u64,
    pending_appid: bool,
    flow: &SessionFlow,
    effective_resolution_target: IpAddr,
    decision: &mut SessionDecision,
    packet_frame: &[u8],
    meta: UserspaceDpMeta,
    now_ns: u64,
    now_secs: u64,
    dpi_cos_override: &mut (Option<u8>, Option<u8>),
    session_dpi_app_id: &mut u16,
    session_fwd_group_decision: &mut crate::forwarding_groups::FwdDecision,
    flow_cache_install_failed: &mut bool,
) -> DpiFwdGroupStageOutcome {
    if pending_appid {
        sessions.mark_dpi_pending_appid(&flow.forward_key);
    }
    let Some(miss_meta) = sessions
        .entry_with_origin(&flow.forward_key)
        .map(|(_, md, _)| md)
    else {
        return DpiFwdGroupStageOutcome::Continue;
    };
    let defer_fg_ha_delta = worker_ctx.forwarding.forwarding_groups.is_configured()
        && !session_fwd_group_decision.is_undecided()
        && !session_fwd_group_decision.app_bound();
    let dpi_disp = dpi_hook::inspect_session_packet_dpi_with_ha_defer(
        sessions,
        Some(worker_ctx.shared_sessions),
        worker_ctx.forwarding,
        worker_ctx.dynamic_neighbors,
        worker_ctx.ha_state,
        conntrack_v4_fd,
        conntrack_v6_fd,
        &flow.forward_key,
        flow,
        *decision,
        &miss_meta,
        miss_sid,
        packet_frame,
        meta,
        now_ns,
        now_secs,
        pending_appid,
        defer_fg_ha_delta,
    );
    match dpi_disp {
        dpi_hook::DpiHookDisposition::Continue {
            cos_queue_id,
            dscp_rewrite,
        } => {
            if cos_queue_id.is_some() || dscp_rewrite.is_some() {
                *dpi_cos_override = (cos_queue_id, dscp_rewrite);
                *flow_cache_install_failed = true;
            }
        }
        dpi_hook::DpiHookDisposition::Pending => {
            *flow_cache_install_failed = true;
        }
        dpi_hook::DpiHookDisposition::Steer {
            cos_queue_id,
            dscp_rewrite,
            pbr_override,
        } => {
            if cos_queue_id.is_some() || dscp_rewrite.is_some() {
                *dpi_cos_override = (cos_queue_id, dscp_rewrite);
            }
            if let Some((new_res, tbl_domain, tbl_check)) = pbr_override {
                decision.resolution = new_res;
                decision.install_table_domain = tbl_domain;
                decision.install_table_check = tbl_check;
            }
            *flow_cache_install_failed = true;
        }
        dpi_hook::DpiHookDisposition::Deny { policy_id, app_id }
        | dpi_hook::DpiHookDisposition::Reject { policy_id, app_id } => {
            let action = if matches!(dpi_disp, dpi_hook::DpiHookDisposition::Reject { .. }) {
                PolicyAction::Reject
            } else {
                PolicyAction::Deny
            };
            deny_reply_and_emit(
                tx_pipeline,
                worker_ctx.forwarding,
                worker_ctx.event_stream,
                binding_ifindex,
                packet_frame,
                meta,
                flow,
                telemetry.counters,
                &decision.nat,
                from_zone_id,
                to_zone_id,
                owner_rg_id,
                policy_id,
                action,
                app_id,
                now_ns,
            );
            telemetry.counters.cold().policy_denied_packets += 1;
            teardown_and_evict_dpi_or_fg_session(
                sessions,
                session_map,
                scratch_filter_revoked_keys,
                worker_ctx,
                conntrack_v4_fd,
                conntrack_v6_fd,
                worker_id,
                now_ns,
                miss_sid,
                &flow.forward_key,
                &flow.forward_key,
                *decision,
                &miss_meta,
                SessionOrigin::ForwardFlow,
                true,
            );
            dbg_count!(telemetry.dbg.policy_deny += 1);
            return DpiFwdGroupStageOutcome::DropPacket;
        }
    }
    // #20063: capture the canonical matched-session DPI application ID on miss.
    *session_dpi_app_id = sessions.dpi_state_for(&flow.forward_key).0;

    if worker_ctx.forwarding.forwarding_groups.is_configured()
        && !session_fwd_group_decision.is_undecided()
        && !session_fwd_group_decision.app_bound()
    {
        let (dpi_app_id, dpi_finalized, _) = sessions.dpi_state_for(&flow.forward_key);
        if !dpi_finalized {
            *flow_cache_install_failed = true;
        } else {
            let rewalk_app_id = if dpi_app_id != 0 {
                dpi_app_id as u32
            } else {
                worker_ctx.forwarding.app_catalog.lookup_admitted(
                    flow.forward_key.protocol,
                    flow.forward_key.src_port,
                    flow.forward_key.dst_port,
                    false,
                    None,
                ) as u32
            };
            match forwarding_groups_stage::rewalk_forwarding_groups_on_dpi_final_in_table(
                worker_ctx.forwarding,
                worker_ctx.ha_state,
                worker_ctx.dynamic_neighbors,
                now_secs,
                logical_ingress_ifindex,
                &flow.forward_key,
                effective_resolution_target,
                meta.protocol,
                rewalk_app_id,
                packet_frame.len() as u64,
                *session_fwd_group_decision,
                Some(*decision),
            ) {
                forwarding_groups_stage::ForwardingGroupRewalkOutcome::Unchanged(dec) => {
                    *session_fwd_group_decision = dec;
                    sessions.set_fwd_group_decision(&flow.forward_key, dec.0);
                    worker_ctx
                        .shared_sessions
                        .set_fwd_group_decision_for_session(&flow.forward_key, miss_sid, dec.0);
                }
                forwarding_groups_stage::ForwardingGroupRewalkOutcome::Resteered {
                    decision: dec,
                    resolution: new_res,
                } => {
                    let mut candidate_decision = *decision;
                    candidate_decision.resolution = new_res;
                    if judge_late_resteer_zone_policy(
                        worker_ctx.forwarding,
                        Some(worker_ctx.shared_sessions),
                        sessions,
                        &flow.forward_key,
                        &miss_meta,
                        candidate_decision,
                        flow,
                        packet_frame,
                        meta,
                        packet_fabric_ingress,
                        now_ns,
                    )
                    .is_none()
                    {
                        telemetry.counters.cold().policy_denied_packets += 1;
                        teardown_and_evict_dpi_or_fg_session(
                            sessions,
                            session_map,
                            scratch_filter_revoked_keys,
                            worker_ctx,
                            conntrack_v4_fd,
                            conntrack_v6_fd,
                            worker_id,
                            now_ns,
                            miss_sid,
                            &flow.forward_key,
                            &flow.forward_key,
                            *decision,
                            &miss_meta,
                            SessionOrigin::ForwardFlow,
                            true,
                        );
                        dbg_count!(telemetry.dbg.policy_deny += 1);
                        return DpiFwdGroupStageOutcome::DropPacket;
                    }
                    *session_fwd_group_decision = dec;
                    sessions.set_fwd_group_decision(&flow.forward_key, dec.0);
                    worker_ctx
                        .shared_sessions
                        .set_fwd_group_decision_for_session(&flow.forward_key, miss_sid, dec.0);
                    sessions.update_decision_for_dpi_pbr(
                        &flow.forward_key,
                        new_res,
                        decision.install_table_domain,
                        decision.install_table_check,
                    );
                    decision.resolution = new_res;
                    *flow_cache_install_failed = true;
                }
                forwarding_groups_stage::ForwardingGroupRewalkOutcome::Drop(dec) => {
                    sessions.set_fwd_group_decision(&flow.forward_key, dec.0);
                    worker_ctx
                        .shared_sessions
                        .set_fwd_group_decision_for_session(&flow.forward_key, miss_sid, dec.0);
                    teardown_and_evict_dpi_or_fg_session(
                        sessions,
                        session_map,
                        scratch_filter_revoked_keys,
                        worker_ctx,
                        conntrack_v4_fd,
                        conntrack_v6_fd,
                        worker_id,
                        now_ns,
                        miss_sid,
                        &flow.forward_key,
                        &flow.forward_key,
                        *decision,
                        &miss_meta,
                        SessionOrigin::ForwardFlow,
                        true,
                    );
                    return DpiFwdGroupStageOutcome::DropPacket;
                }
            }
            if defer_fg_ha_delta && dpi_finalized && dpi_app_id != 0 {
                sessions.record_dpi_finalization(
                    &flow.forward_key,
                    None,
                    dpi_app_id,
                    dpi_cos_override.0,
                    dpi_cos_override.1,
                );
            }
        }
    }
    DpiFwdGroupStageOutcome::Continue
}

/// #20301: Cold-neighbor `MissingNeighborSeed` DPI pending mark + packet-1 gate.
/// Marks `DPI_AUX_PENDING_APPID` when `pending_appid` is true so subsequent hits
/// enforce `pending-action deny`, and inspects the initial packet before buffering
/// into `pending_neigh` so unclassified first-packet payloads are denied instead
/// of buffered and replayed on neighbor resolution.
#[cold]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
pub(super) fn run_missing_neighbor_seed_dpi(
    sessions: &mut SessionTable,
    tx_pipeline: &mut super::worker::WorkerTxPipeline,
    scratch_filter_revoked_keys: &mut Vec<SessionKey>,
    session_map: crate::afxdp::bpf_map::SteeringMap<'_>,
    binding_ifindex: i32,
    worker_ctx: &WorkerContext<'_>,
    telemetry: &mut TelemetryContext<'_>,
    conntrack_v4_fd: c_int,
    conntrack_v6_fd: c_int,
    worker_id: u32,
    from_zone_id: u32,
    to_zone_id: u32,
    owner_rg_id: i32,
    seed_sid: u64,
    pending_appid: bool,
    flow: &SessionFlow,
    decision: SessionDecision,
    packet_frame: &[u8],
    meta: UserspaceDpMeta,
    now_ns: u64,
    now_secs: u64,
    session_dpi_app_id: &mut u16,
) -> DpiFwdGroupStageOutcome {
    if pending_appid {
        sessions.mark_dpi_pending_appid(&flow.forward_key);
    }
    if !worker_ctx.forwarding.has_dpi {
        return DpiFwdGroupStageOutcome::Continue;
    }
    let Some(seed_meta) = sessions
        .entry_with_origin(&flow.forward_key)
        .map(|(_, md, _)| md)
    else {
        return DpiFwdGroupStageOutcome::Continue;
    };
    let dpi_disp = dpi_hook::inspect_session_packet_dpi_with_ha_defer(
        sessions,
        Some(worker_ctx.shared_sessions),
        worker_ctx.forwarding,
        worker_ctx.dynamic_neighbors,
        worker_ctx.ha_state,
        conntrack_v4_fd,
        conntrack_v6_fd,
        &flow.forward_key,
        flow,
        decision,
        &seed_meta,
        seed_sid,
        packet_frame,
        meta,
        now_ns,
        now_secs,
        pending_appid,
        false,
    );
    match dpi_disp {
        dpi_hook::DpiHookDisposition::Deny { policy_id, app_id }
        | dpi_hook::DpiHookDisposition::Reject { policy_id, app_id } => {
            let action = if matches!(dpi_disp, dpi_hook::DpiHookDisposition::Reject { .. }) {
                PolicyAction::Reject
            } else {
                PolicyAction::Deny
            };
            deny_reply_and_emit(
                tx_pipeline,
                worker_ctx.forwarding,
                worker_ctx.event_stream,
                binding_ifindex,
                packet_frame,
                meta,
                flow,
                telemetry.counters,
                &decision.nat,
                from_zone_id,
                to_zone_id,
                owner_rg_id,
                policy_id,
                action,
                app_id,
                now_ns,
            );
            telemetry.counters.cold().policy_denied_packets += 1;
            teardown_and_evict_dpi_or_fg_session(
                sessions,
                session_map,
                scratch_filter_revoked_keys,
                worker_ctx,
                conntrack_v4_fd,
                conntrack_v6_fd,
                worker_id,
                now_ns,
                seed_sid,
                &flow.forward_key,
                &flow.forward_key,
                decision,
                &seed_meta,
                SessionOrigin::MissingNeighborSeed,
                true,
            );
            dbg_count!(telemetry.dbg.policy_deny += 1);
            DpiFwdGroupStageOutcome::DropPacket
        }
        _ => {
            *session_dpi_app_id = sessions.dpi_state_for(&flow.forward_key).0;
            DpiFwdGroupStageOutcome::Continue
        }
    }
}
