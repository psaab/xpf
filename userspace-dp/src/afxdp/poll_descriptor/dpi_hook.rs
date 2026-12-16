//! Fast-path L7 DPI inspection and late-binding policy/steering hook (#19583).
//!
//! Kept as a dedicated sibling module under `poll_descriptor/` so
//! `poll_descriptor/mod.rs` remains clean and bounded.
//!
//! Zero-overhead contract when disabled: callers guard on the inline
//! `forwarding.has_dpi` boolean directly on `ForwardingState` (zero `Arc` chase).

use std::net::IpAddr;
use std::os::raw::c_int;
use std::sync::Arc;

use crate::afxdp::bpf_map::restamp_bpf_conntrack_app_id;
use crate::afxdp::forwarding::enforce_ha_resolution_snapshot;
use crate::afxdp::session_glue::lookup_forwarding_resolution_for_session_with_cache;
use crate::afxdp::sharded_neighbor::ShardedNeighborMap;
use crate::afxdp::types::{
    ForwardingDisposition, ForwardingResolution, ForwardingState, HAGroupRuntime, UserspaceDpMeta,
};
use crate::afxdp::SessionFlow;
use crate::dpi::{
    evaluate_late_binding_policy, DpiPacketOutcome, LateBindingAction, LateBindingPolicyContext,
};
use crate::session::{SessionDecision, SessionKey, SessionMetadata, SessionTable};

/// Action returned to `poll_descriptor` after L7 DPI inspection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum DpiHookDisposition {
    /// Proceed with normal forwarding (flow already finalized or DPI disabled).
    Continue {
        cos_queue_id: Option<u8>,
        dscp_rewrite: Option<u8>,
    },
    /// Flow is still within its DPI packet/byte budget — defer flow-cache seeding
    /// so subsequent packets remain visible to DPI until classification finalizes.
    Pending,
    /// Late-binding policy denied this flow once L7 identity resolved.
    Deny { policy_id: u32, app_id: u16 },
    /// Late-binding policy rejected this flow once L7 identity resolved.
    Reject { policy_id: u32, app_id: u16 },
    /// Late-binding policy applied CoS / PBR steering overrides.
    Steer {
        cos_queue_id: Option<u8>,
        dscp_rewrite: Option<u8>,
        pbr_override: Option<(ForwardingResolution, u32, u32)>,
    },
}

/// Forward-direction canonical tuple & post-DNAT policy context for DPI.
#[derive(Clone, Debug)]
pub(super) struct CanonicalDpiContext {
    pub(super) forward_key: SessionKey,
    pub(super) companion_key: Option<SessionKey>,
    pub(super) from_zone_id: u32,
    pub(super) to_zone_id: u32,
    pub(super) policy_src_ip: IpAddr,
    pub(super) policy_dst_ip: IpAddr,
    pub(super) policy_src_port: u16,
    pub(super) policy_dst_port: u16,
}

/// Resolve the canonical FORWARD tuple, zones, and post-DNAT destination even
/// when the inspected packet is a server-speaks-first reverse-direction packet
/// (e.g., SSH banner, SMTP 220, MySQL handshake).
pub(super) fn canonical_forward_dpi_context(
    key: &SessionKey,
    decision: SessionDecision,
    metadata: &SessionMetadata,
) -> CanonicalDpiContext {
    if !metadata.is_reverse {
        let policy_dst_ip = decision.nat.rewrite_dst.unwrap_or(key.dst_ip);
        let policy_dst_port = decision.nat.rewrite_dst_port.unwrap_or(key.dst_port);
        // #19978: compute the exact reverse companion key (NAT44/NAT66/NAT64)
        // so forward finalization also publishes the reverse key into
        // `ShardedSharedSessions` for split-RSS Worker B materialization.
        let rev_key = crate::session::reverse_session_key(key, decision.nat);
        let companion_key = (rev_key != *key).then_some(rev_key);
        return CanonicalDpiContext {
            forward_key: key.clone(),
            companion_key,
            from_zone_id: metadata.ingress_zone,
            to_zone_id: metadata.egress_zone,
            policy_src_ip: key.src_ip,
            policy_dst_ip,
            policy_src_port: key.src_port,
            policy_dst_port,
        };
    }
    // Reverse-direction packet: invert key & zone pair so custom rules,
    // late-binding policy, and BPF conntrack restamping ALWAYS operate on
    // the forward client->server 5-tuple and forward zone direction.
    let fwd_src_ip = decision.nat.rewrite_dst.unwrap_or(key.dst_ip);
    let fwd_src_port = decision.nat.rewrite_dst_port.unwrap_or(key.dst_port);
    let fwd_dst_ip = decision.nat.rewrite_src.unwrap_or(key.src_ip);
    let fwd_dst_port = decision.nat.rewrite_src_port.unwrap_or(key.src_port);
    let forward_key = SessionKey {
        addr_family: key.addr_family,
        protocol: key.protocol,
        src_ip: fwd_src_ip,
        dst_ip: fwd_dst_ip,
        src_port: fwd_src_port,
        dst_port: fwd_dst_port,
        discriminator: key.discriminator,
        routing_domain: key.routing_domain,
    };
    CanonicalDpiContext {
        forward_key,
        companion_key: Some(key.clone()),
        from_zone_id: metadata.egress_zone,
        to_zone_id: metadata.ingress_zone,
        policy_src_ip: fwd_src_ip,
        policy_dst_ip: key.src_ip,
        policy_src_port: fwd_src_port,
        policy_dst_port: key.src_port,
    }
}

pub(super) use super::dpi_stage::{extract_l4_payload_from_frame, resolve_dpi_cos_override};

/// Resolve a late-binding `then routing-instance <name>` PBR steering override
/// using the HA-judged session resolution path (respecting `#19171`).
/// When `is_reverse` is true, resolves using the canonical forward 5-tuple and
/// the forward session entry's `SessionDecision` so a server-speaks-first
/// reverse packet never overwrites the forward route with a client-bound route.
#[allow(clippy::too_many_arguments)]
pub(crate) fn resolve_dpi_pbr_override(
    sessions: &SessionTable,
    forwarding: &ForwardingState,
    dynamic_neighbors: &Arc<ShardedNeighborMap>,
    ha_state: &std::collections::BTreeMap<i32, HAGroupRuntime>,
    now_secs: u64,
    canonical: &CanonicalDpiContext,
    is_reverse: bool,
    flow: &SessionFlow,
    decision: SessionDecision,
    ri_name: &str,
) -> Option<(ForwardingResolution, u32, u32)> {
    let (fwd_flow_owned, base_decision) = if is_reverse {
        let (fwd_decision, _, _) = sessions.entry_with_origin_quiet(&canonical.forward_key)?;
        (
            Some(SessionFlow {
                src_ip: canonical.policy_src_ip,
                dst_ip: canonical.policy_dst_ip,
                forward_key: canonical.forward_key.clone(),
            }),
            fwd_decision,
        )
    } else {
        (None, decision)
    };
    let effective_flow = fwd_flow_owned.as_ref().unwrap_or(flow);
    let (domain, check) = crate::session::install_table_identity(ri_name);
    let mut probe_decision = base_decision;
    probe_decision.install_table_domain = domain;
    probe_decision.install_table_check = check;
    let lookup = lookup_forwarding_resolution_for_session_with_cache(
        forwarding,
        dynamic_neighbors,
        effective_flow,
        probe_decision,
        false,
        false,
    );
    let judged = enforce_ha_resolution_snapshot(forwarding, ha_state, now_secs, lookup.resolution);
    if matches!(
        judged.disposition,
        ForwardingDisposition::ForwardCandidate | ForwardingDisposition::FabricRedirect
    ) {
        Some((judged, domain, check))
    } else {
        None
    }
}

use super::dpi_stage::{
    adopt_shared_dpi_verdict, persist_local_dpi_verdict, publish_shared_dpi_verdict,
};

/// Apply finalized DPI verdict + late-binding policy/CoS/PBR re-evaluation.
#[allow(clippy::too_many_arguments)]
fn apply_finalized_dpi_verdict(
    sessions: &mut SessionTable,
    shared_sessions: Option<&crate::afxdp::shared_ops::ShardedSharedSessions>,
    forwarding: &ForwardingState,
    dynamic_neighbors: &Arc<ShardedNeighborMap>,
    ha_state: &std::collections::BTreeMap<i32, HAGroupRuntime>,
    conntrack_v4_fd: c_int,
    conntrack_v6_fd: c_int,
    canonical: &CanonicalDpiContext,
    is_reverse: bool,
    session_id: u64,
    flow: &SessionFlow,
    decision: SessionDecision,
    initial_policy_counter_idx: u32,
    packet_icmp: Option<(u8, u8)>,
    packet_len: u64,
    now_ns: u64,
    now_secs: u64,
    verdict: crate::dpi::DpiVerdict,
    was_pending_appid: bool,
    defer_ha_delta: bool,
) -> DpiHookDisposition {
    if !verdict.host.is_empty() {
        sessions.dpi.set_observed_host(session_id, verdict.host);
    }
    if verdict.app_id != 0 {
        let _ = restamp_bpf_conntrack_app_id(
            conntrack_v4_fd,
            conntrack_v6_fd,
            &canonical.forward_key,
            verdict.app_id,
        );
    }
    // #19977 (N09-F2): never run transit zone-pair late binding for
    // LocalDelivery (host-bound) sessions (including split-RSS reverse rows
    // holding only the reverse LocalDelivery entry) or non-pending sessions.
    let is_local_delivery = decision.resolution.disposition == ForwardingDisposition::LocalDelivery
        || (is_reverse
            && sessions
                .entry_with_origin_quiet(&canonical.forward_key)
                .is_some_and(|(d, _, _)| {
                    d.resolution.disposition == ForwardingDisposition::LocalDelivery
                }));
    if is_local_delivery || !was_pending_appid || !forwarding.policy.has_dynamic_app_rules() {
        persist_local_dpi_verdict(
            sessions,
            canonical,
            session_id,
            verdict.app_id,
            None,
            None,
            defer_ha_delta,
        );
        publish_shared_dpi_verdict(
            shared_sessions,
            canonical,
            session_id,
            verdict.app_id,
            None,
            None,
        );
        return DpiHookDisposition::Continue {
            cos_queue_id: None,
            dscp_rewrite: None,
        };
    }
    let ctx = LateBindingPolicyContext {
        from_zone_id: canonical.from_zone_id,
        to_zone_id: canonical.to_zone_id,
        src_ip: canonical.policy_src_ip,
        dst_ip: canonical.policy_dst_ip,
        protocol: canonical.forward_key.protocol,
        src_port: canonical.policy_src_port,
        dst_port: canonical.policy_dst_port,
        packet_icmp,
        packet_len,
        now_ns,
        initial_policy_counter_idx,
    };
    let lb = evaluate_late_binding_policy(&forwarding.policy, &forwarding.dpi_catalog, &ctx, &verdict);
    match lb.action {
        LateBindingAction::Unchanged => {
            persist_local_dpi_verdict(
                sessions,
                canonical,
                session_id,
                verdict.app_id,
                None,
                None,
                defer_ha_delta,
            );
            publish_shared_dpi_verdict(
                shared_sessions,
                canonical,
                session_id,
                verdict.app_id,
                None,
                None,
            );
            DpiHookDisposition::Continue {
                cos_queue_id: None,
                dscp_rewrite: None,
            }
        }
        LateBindingAction::Deny => {
            sessions.dpi.stats.late_binding_denies =
                sessions.dpi.stats.late_binding_denies.saturating_add(1);
            DpiHookDisposition::Deny {
                policy_id: lb.policy_id,
                app_id: verdict.app_id,
            }
        }
        LateBindingAction::Reject => {
            sessions.dpi.stats.late_binding_rejects =
                sessions.dpi.stats.late_binding_rejects.saturating_add(1);
            DpiHookDisposition::Reject {
                policy_id: lb.policy_id,
                app_id: verdict.app_id,
            }
        }
        LateBindingAction::Permit => {
            sessions.dpi.stats.late_binding_permits =
                sessions.dpi.stats.late_binding_permits.saturating_add(1);
            let pbr_override = lb.pbr_routing_instance.and_then(|ri| {
                sessions.dpi.stats.late_binding_pbr_overrides = sessions
                    .dpi
                    .stats
                    .late_binding_pbr_overrides
                    .saturating_add(1);
                resolve_dpi_pbr_override(
                    sessions,
                    forwarding,
                    dynamic_neighbors,
                    ha_state,
                    now_secs,
                    canonical,
                    is_reverse,
                    flow,
                    decision,
                    ri,
                )
            });
            let base_egress = if is_reverse {
                sessions
                    .entry_with_origin_quiet(&canonical.forward_key)
                    .map_or(decision.resolution.egress_ifindex, |(d, _, _)| {
                        d.resolution.egress_ifindex
                    })
            } else {
                decision.resolution.egress_ifindex
            };
            let eff_egress = pbr_override
                .as_ref()
                .map_or(base_egress, |(r, _, _)| r.egress_ifindex);
            let (cos_queue_id, dscp_rewrite) = match lb.cos_forwarding_class {
                Some(fc) => {
                    sessions.dpi.stats.late_binding_cos_overrides = sessions
                        .dpi
                        .stats
                        .late_binding_cos_overrides
                        .saturating_add(1);
                    resolve_dpi_cos_override(forwarding, eff_egress, fc)
                }
                None => (None, None),
            };
            // #20177 (X09-F7): apply late PBR decision update BEFORE
            // `record_dpi_finalization` emits the HA `SessionDeltaKind::Update`.
            if let Some((new_res, tbl_domain, tbl_check)) = pbr_override {
                sessions.update_decision_for_dpi_pbr(
                    &canonical.forward_key,
                    new_res,
                    tbl_domain,
                    tbl_check,
                );
            }
            persist_local_dpi_verdict(
                sessions,
                canonical,
                session_id,
                verdict.app_id,
                cos_queue_id,
                dscp_rewrite,
                defer_ha_delta,
            );
            publish_shared_dpi_verdict(
                shared_sessions,
                canonical,
                session_id,
                verdict.app_id,
                cos_queue_id,
                dscp_rewrite,
            );
            if cos_queue_id.is_some() || dscp_rewrite.is_some() || pbr_override.is_some() {
                DpiHookDisposition::Steer {
                    cos_queue_id,
                    dscp_rewrite,
                    pbr_override,
                }
            } else {
                DpiHookDisposition::Continue {
                    cos_queue_id: None,
                    dscp_rewrite: None,
                }
            }
        }
    }
}

/// Inspect one packet for an installed session when DPI is enabled.
#[cfg(test)]
#[inline]
#[allow(clippy::too_many_arguments)]
pub(super) fn inspect_session_packet_dpi(
    sessions: &mut SessionTable,
    shared_sessions: Option<&crate::afxdp::shared_ops::ShardedSharedSessions>,
    forwarding: &ForwardingState,
    dynamic_neighbors: &Arc<ShardedNeighborMap>,
    ha_state: &std::collections::BTreeMap<i32, HAGroupRuntime>,
    conntrack_v4_fd: c_int,
    conntrack_v6_fd: c_int,
    key: &SessionKey,
    flow: &SessionFlow,
    decision: SessionDecision,
    metadata: &SessionMetadata,
    session_id: u64,
    frame: &[u8],
    meta: UserspaceDpMeta,
    now_ns: u64,
    now_secs: u64,
    pending_appid_hint: bool,
) -> DpiHookDisposition {
    inspect_session_packet_dpi_with_ha_defer(
        sessions,
        shared_sessions,
        forwarding,
        dynamic_neighbors,
        ha_state,
        conntrack_v4_fd,
        conntrack_v6_fd,
        key,
        flow,
        decision,
        metadata,
        session_id,
        frame,
        meta,
        now_ns,
        now_secs,
        pending_appid_hint,
        false,
    )
}

#[inline]
#[allow(clippy::too_many_arguments)]
pub(super) fn inspect_session_packet_dpi_with_ha_defer(
    sessions: &mut SessionTable,
    shared_sessions: Option<&crate::afxdp::shared_ops::ShardedSharedSessions>,
    forwarding: &ForwardingState,
    dynamic_neighbors: &Arc<ShardedNeighborMap>,
    ha_state: &std::collections::BTreeMap<i32, HAGroupRuntime>,
    conntrack_v4_fd: c_int,
    conntrack_v6_fd: c_int,
    key: &SessionKey,
    flow: &SessionFlow,
    decision: SessionDecision,
    metadata: &SessionMetadata,
    session_id: u64,
    frame: &[u8],
    meta: UserspaceDpMeta,
    now_ns: u64,
    now_secs: u64,
    pending_appid_hint: bool,
    defer_ha_delta: bool,
) -> DpiHookDisposition {
    if !forwarding.has_dpi {
        return DpiHookDisposition::Continue {
            cos_queue_id: None,
            dscp_rewrite: None,
        };
    }
    let canonical = canonical_forward_dpi_context(key, decision, metadata);
    let (mut entry_app_id, mut entry_finalized, mut entry_pending) =
        sessions.dpi_state_for(&canonical.forward_key);
    if metadata.is_reverse && !entry_finalized && entry_app_id == 0 {
        let (rev_app, rev_fin, rev_pend) = sessions.dpi_state_for(key);
        entry_app_id = rev_app;
        entry_finalized = rev_fin;
        entry_pending |= rev_pend;
    }
    let pending_appid = entry_pending || pending_appid_hint;
    let is_l7_transport = matches!(
        canonical.forward_key.protocol,
        crate::ip_proto::PROTO_TCP | crate::ip_proto::PROTO_UDP
    );
    // #19978: never acquire `shared_sessions` shard locks on non-TCP/UDP flows
    // (ICMP/GRE/ESP) that are not awaiting pending AppID resolution.
    if !is_l7_transport && !pending_appid {
        let (cos_queue_id, dscp_rewrite) = sessions.dpi_cos_for(&canonical.forward_key);
        return DpiHookDisposition::Continue {
            cos_queue_id,
            dscp_rewrite,
        };
    }
    // #19978: adopt a sibling worker's finalized verdict from `shared_sessions`
    // only when `session_id == 0` (HA wildcard) or exact incarnation match
    // (preventing 5-tuple-reuse ABA), without emitting duplicate HA deltas.
    if !entry_finalized
        && entry_app_id == 0
        && let Some(shared_dpi) = shared_sessions.and_then(|s| {
            s.synced_dpi_state(&canonical.forward_key)
                .or_else(|| metadata.is_reverse.then(|| s.synced_dpi_state(key)).flatten())
        })
        && shared_dpi.finalized
        && (shared_dpi.session_id == 0 || shared_dpi.session_id == session_id)
    {
        adopt_shared_dpi_verdict(
            sessions,
            &canonical,
            key,
            metadata.is_reverse,
            session_id,
            shared_dpi,
        );
        sessions.dpi.stats.flows_bypassed_finalized =
            sessions.dpi.stats.flows_bypassed_finalized.saturating_add(1);
        return DpiHookDisposition::Continue {
            cos_queue_id: shared_dpi.cos_queue_id,
            dscp_rewrite: shared_dpi.dscp_rewrite,
        };
    }
    if entry_finalized || entry_app_id != 0 {
        let (cos_queue_id, dscp_rewrite) = super::dpi_stage::resolve_finalized_dpi_cos(
            sessions,
            forwarding,
            &canonical,
            key,
            decision,
            metadata,
            session_id,
            entry_app_id,
            now_ns,
        );
        sessions.dpi.stats.flows_bypassed_finalized =
            sessions.dpi.stats.flows_bypassed_finalized.saturating_add(1);
        return DpiHookDisposition::Continue {
            cos_queue_id,
            dscp_rewrite,
        };
    }
    let (payload, outcome) = if !is_l7_transport {
        // #19977: non-TCP/UDP flows (ICMP, GRE, ESP) carry no L7 payload;
        // finalize immediately as Unknown when pending_appid so late-binding
        // evaluates with real ICMP type/code instead of staying Pending.
        let outcome = DpiPacketOutcome::FinalizedNow {
            verdict: crate::dpi::DpiVerdict {
                proto: crate::dpi::L7Proto::Unknown,
                app_id: 0,
                category_id: 0,
                finalized: true,
                custom_match: false,
                host: crate::dpi::InlineHostBuf::empty(),
            },
            was_pending_appid: true,
        };
        (&[][..], outcome)
    } else {
        let payload = extract_l4_payload_from_frame(frame, meta, canonical.forward_key.protocol);
        let outcome = sessions.dpi.inspect_packet_with_session_state(
            &forwarding.dpi_catalog,
            session_id,
            entry_app_id,
            entry_finalized,
            canonical.forward_key.protocol,
            canonical.policy_src_port,
            canonical.policy_dst_port,
            payload,
            pending_appid,
        );
        (payload, outcome)
    };
    match outcome {
        DpiPacketOutcome::Disabled | DpiPacketOutcome::AlreadyFinalized { .. } => {
            let (cos_queue_id, dscp_rewrite) = sessions.dpi_cos_for(&canonical.forward_key);
            DpiHookDisposition::Continue {
                cos_queue_id,
                dscp_rewrite,
            }
        }
        DpiPacketOutcome::StillPending { .. } => {
            if pending_appid
                && forwarding.dpi_catalog.pending_action == crate::dpi::DpiPendingAction::Deny
                && !payload.is_empty()
            {
                DpiHookDisposition::Deny {
                    policy_id: metadata.policy_id,
                    app_id: 0,
                }
            } else {
                DpiHookDisposition::Pending
            }
        }
        DpiPacketOutcome::FinalizedNow {
            verdict,
            was_pending_appid,
        } => apply_finalized_dpi_verdict(
            sessions,
            shared_sessions,
            forwarding,
            dynamic_neighbors,
            ha_state,
            conntrack_v4_fd,
            conntrack_v6_fd,
            &canonical,
            metadata.is_reverse,
            session_id,
            flow,
            decision,
            metadata.policy_counter_idx,
            super::policy_packet_icmp(frame, meta),
            frame.len() as u64,
            now_ns,
            now_secs,
            verdict,
            was_pending_appid || entry_pending,
            defer_ha_delta,
        ),
    }
}

#[cfg(test)]
mod dpi_tests_reverse_pbr {
    use super::*;
    use crate::ip_proto::PROTO_TCP;
    use crate::protocol::{
        InterfaceAddressSnapshot, InterfaceSnapshot, NeighborSnapshot, RouteSnapshot, ZoneSnapshot,
    };
    use crate::session::{SessionOrigin, SessionTable};
    use std::net::{IpAddr, Ipv4Addr};

    #[test]
    fn dpi_reverse_packet_pbr_resolves_against_canonical_forward_flow() {
        const LAN_IF: i32 = 24;
        const BLUE_IF: i32 = 12;
        const DEFAULT_IF: i32 = 13;

        let mut snap = crate::afxdp::test_fixtures::policy_deny_snapshot();
        snap.zones = vec![
            ZoneSnapshot { name: "lan".into(), id: 1, ..Default::default() },
            ZoneSnapshot { name: "wan".into(), id: 2, ..Default::default() },
            ZoneSnapshot { name: "dmz".into(), id: 3, ..Default::default() },
        ];
        snap.interfaces = vec![
            InterfaceSnapshot {
                name: "ge-0/0/1".into(),
                zone: "lan".into(),
                egress_zone: "lan".into(),
                linux_name: "ge-0-0-1".into(),
                ifindex: LAN_IF,
                hardware_addr: "02:bf:72:00:01:18".into(),
                addresses: vec![InterfaceAddressSnapshot {
                    family: "inet".into(),
                    address: "10.0.1.1/24".into(),
                    ..Default::default()
                }],
                ..Default::default()
            },
            InterfaceSnapshot {
                name: "ge-0/0/2".into(),
                zone: "wan".into(),
                egress_zone: "wan".into(),
                linux_name: "ge-0-0-2".into(),
                ifindex: BLUE_IF,
                routing_instance: "blue".into(),
                hardware_addr: "02:bf:72:00:02:0c".into(),
                addresses: vec![InterfaceAddressSnapshot {
                    family: "inet".into(),
                    address: "172.16.50.1/24".into(),
                    ..Default::default()
                }],
                ..Default::default()
            },
            InterfaceSnapshot {
                name: "ge-0/0/3".into(),
                zone: "wan".into(),
                egress_zone: "wan".into(),
                linux_name: "ge-0-0-3".into(),
                ifindex: DEFAULT_IF,
                hardware_addr: "02:bf:72:00:03:0d".into(),
                addresses: vec![InterfaceAddressSnapshot {
                    family: "inet".into(),
                    address: "172.16.60.1/24".into(),
                    ..Default::default()
                }],
                ..Default::default()
            },
        ];
        snap.routes = vec![
            // Server destination in PBR table `blue.inet.0` -> BLUE_IF.
            RouteSnapshot {
                table: "blue.inet.0".into(),
                family: "inet".into(),
                destination: "198.51.100.20/32".into(),
                next_hops: vec!["172.16.50.254".into()],
                ..Default::default()
            },
            // Client destination in PBR table `blue.inet.0` -> LAN_IF (must NOT be chosen!).
            RouteSnapshot {
                table: "blue.inet.0".into(),
                family: "inet".into(),
                destination: "10.0.1.10/32".into(),
                next_hops: vec!["10.0.1.254".into()],
                ..Default::default()
            },
            RouteSnapshot {
                table: "inet.0".into(),
                family: "inet".into(),
                destination: "0.0.0.0/0".into(),
                next_hops: vec!["172.16.60.254".into()],
                ..Default::default()
            },
        ];
        snap.neighbors = vec![
            NeighborSnapshot {
                interface: "ge-0-0-2".into(),
                ifindex: BLUE_IF,
                family: "inet".into(),
                ip: "172.16.50.254".into(),
                mac: "00:aa:bb:cc:dd:01".into(),
                state: "reachable".into(),
                ..Default::default()
            },
            NeighborSnapshot {
                interface: "ge-0-0-1".into(),
                ifindex: LAN_IF,
                family: "inet".into(),
                ip: "10.0.1.254".into(),
                mac: "00:aa:bb:cc:dd:03".into(),
                state: "reachable".into(),
                ..Default::default()
            },
            NeighborSnapshot {
                interface: "ge-0-0-3".into(),
                ifindex: DEFAULT_IF,
                family: "inet".into(),
                ip: "172.16.60.254".into(),
                mac: "00:aa:bb:cc:dd:02".into(),
                state: "reachable".into(),
                ..Default::default()
            },
        ];

        let forwarding = crate::afxdp::forwarding_build::build_forwarding_state(&snap);
        let dynamic_neighbors = Arc::new(ShardedNeighborMap::default());
        let ha_state = std::collections::BTreeMap::new();

        let client_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 1, 10));
        let server_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20));
        let fwd_key = SessionKey {
            addr_family: libc::AF_INET as u8,
            protocol: PROTO_TCP,
            src_ip: client_ip,
            dst_ip: server_ip,
            src_port: 54321,
            dst_port: 22,
            discriminator: Default::default(),
            routing_domain: 0,
        };
        let rev_key = SessionKey {
            addr_family: libc::AF_INET as u8,
            protocol: PROTO_TCP,
            src_ip: server_ip,
            dst_ip: client_ip,
            src_port: 22,
            dst_port: 54321,
            discriminator: Default::default(),
            routing_domain: 0,
        };
        let mk_decision = |egress: i32| SessionDecision {
            resolution: ForwardingResolution {
                disposition: ForwardingDisposition::ForwardCandidate,
                local_ifindex: 0,
                egress_ifindex: egress,
                tx_ifindex: egress,
                tunnel_endpoint_id: 0,
                next_hop: None,
                neighbor_mac: None,
                src_mac: None,
                tx_vlan_id: 0,
                source_ifindex: 0,
                route_mtu: 0,
                transport_route_mtu: 0,
                outer_egress_ifindex: 0,
            },
            nat: crate::nat::NatDecision::default(),
            install_table_domain: 0,
            install_table_check: 0,
        };
        let mk_meta = |in_z: u32, out_z: u32, is_rev: bool| SessionMetadata {
            peer_egress_ifindex: None,
            forward_wire_alias_origin: false,
            ingress_zone: in_z,
            egress_zone: out_z,
            ingress_zone_check: 0,
            egress_zone_check: 0,
            ingress_ifindex: 0,
            ingress_vlan_id: 0,
            forward_ingress_vlan_id: None,
            owner_rg_id: 0,
            fabric_ingress: false,
            is_reverse: is_rev,
            nat64_reverse: None,
            log_session_init: false,
            log_session_close: false,
            policy_id: 0,
            inactivity_timeout_ns: None,
            policy_counter_idx: 0,
            policy_counter: None,
            nat_scope_ifindex: None,
        };
        let fwd_decision = mk_decision(DEFAULT_IF);
        let rev_decision = mk_decision(LAN_IF);
        let fwd_meta = mk_meta(1, 2, false);
        let rev_meta = mk_meta(2, 1, true);
        let canonical = canonical_forward_dpi_context(&rev_key, rev_decision, &rev_meta);
        assert_eq!(canonical.forward_key, fwd_key);

        let rev_flow = SessionFlow {
            src_ip: server_ip,
            dst_ip: client_ip,
            forward_key: rev_key.clone(),
        };

        // Without forward entry present, reverse PBR must return None (fail closed).
        let mut sessions = SessionTable::new();
        assert!(
            resolve_dpi_pbr_override(
                &sessions,
                &forwarding,
                &dynamic_neighbors,
                &ha_state,
                1,
                &canonical,
                true,
                &rev_flow,
                rev_decision,
                "blue",
            )
            .is_none()
        );

        // With forward entry installed, reverse packet PBR resolves server-bound BLUE_IF (never LAN_IF!).
        assert!(sessions.install_with_protocol_with_origin(
            fwd_key.clone(),
            fwd_decision,
            fwd_meta,
            SessionOrigin::ForwardFlow,
            1_000_000_000,
            PROTO_TCP,
            0x02,
        ));
        let (steered, tbl_domain, tbl_check) = resolve_dpi_pbr_override(
            &sessions,
            &forwarding,
            &dynamic_neighbors,
            &ha_state,
            1,
            &canonical,
            true,
            &rev_flow,
            rev_decision,
            "blue",
        )
        .expect("reverse-packet PBR must resolve forward route in table blue");
        assert_eq!(
            steered.egress_ifindex, BLUE_IF,
            "must resolve server-bound PBR egress BLUE_IF, not client-bound LAN_IF"
        );
        assert_eq!((tbl_domain, tbl_check), crate::session::install_table_identity("blue"));
    }

    fn build_ipv4_tcp_eth_frame(
        src_ip: Ipv4Addr,
        dst_ip: Ipv4Addr,
        src_port: u16,
        dst_port: u16,
        tcp_flags: u8,
        payload: &[u8],
    ) -> (Vec<u8>, UserspaceDpMeta) {
        let total_len = (20 + 20 + payload.len()) as u16;
        let mut frame = Vec::with_capacity(14 + total_len as usize);
        frame.extend_from_slice(&[0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01]);
        frame.extend_from_slice(&[0x02, 0x11, 0x22, 0x33, 0x44, 0x01]);
        frame.extend_from_slice(&0x0800u16.to_be_bytes());
        // IPv4 header
        frame.extend_from_slice(&[0x45, 0x00]);
        frame.extend_from_slice(&total_len.to_be_bytes());
        frame.extend_from_slice(&[0x00, 0x01, 0x40, 0x00, 64, PROTO_TCP, 0x00, 0x00]);
        frame.extend_from_slice(&src_ip.octets());
        frame.extend_from_slice(&dst_ip.octets());
        // TCP header (20 bytes)
        frame.extend_from_slice(&src_port.to_be_bytes());
        frame.extend_from_slice(&dst_port.to_be_bytes());
        frame.extend_from_slice(&1u32.to_be_bytes());
        frame.extend_from_slice(&1u32.to_be_bytes());
        frame.push(0x50); // data offset = 20 bytes
        frame.push(tcp_flags);
        frame.extend_from_slice(&65535u16.to_be_bytes());
        frame.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
        frame.extend_from_slice(payload);

        let meta = UserspaceDpMeta {
            addr_family: libc::AF_INET as u8,
            protocol: PROTO_TCP,
            l3_offset: 14,
            l4_offset: 34,
            ..Default::default()
        };
        (frame, meta)
    }

    fn build_tls_client_hello_20426(sni: &str) -> Vec<u8> {
        let sni_bytes = sni.as_bytes();
        let sni_entry_len = 1 + 2 + sni_bytes.len();
        let sni_ext_len = 2 + sni_entry_len;
        let exts_total = 4 + sni_ext_len;
        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]);
        body.extend_from_slice(&[0x22; 32]);
        body.push(0);
        body.extend_from_slice(&2u16.to_be_bytes());
        body.extend_from_slice(&[0x13, 0x01]);
        body.push(1);
        body.push(0);
        body.extend_from_slice(&(exts_total as u16).to_be_bytes());
        body.extend_from_slice(&0x0000u16.to_be_bytes());
        body.extend_from_slice(&(sni_ext_len as u16).to_be_bytes());
        body.extend_from_slice(&(sni_entry_len as u16).to_be_bytes());
        body.push(0x00);
        body.extend_from_slice(&(sni_bytes.len() as u16).to_be_bytes());
        body.extend_from_slice(sni_bytes);

        let hs_len = body.len();
        let mut hs = Vec::with_capacity(4 + hs_len);
        hs.push(0x01);
        hs.push(((hs_len >> 16) & 0xff) as u8);
        hs.push(((hs_len >> 8) & 0xff) as u8);
        hs.push((hs_len & 0xff) as u8);
        hs.extend_from_slice(&body);

        let mut rec = Vec::with_capacity(5 + hs.len());
        rec.push(0x16);
        rec.extend_from_slice(&[0x03, 0x01]);
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        rec
    }

    /// #20426: Drives the ACTUAL production HA seeding + materialization +
    /// `inspect_session_packet_dpi` chain:
    /// `SessionDomain::upsert_synced_session` -> `record_synced_dpi_app_id` ->
    /// `materialize_current_shared_under_permit` -> `inspect_session_packet_dpi`.
    /// Removing `materialize.rs:811-814` immediately fails this test.
    #[test]
    fn dpi_ha_sync_record_materialize_and_midstream_bypass_20426() {
        use crate::afxdp::SyncedSessionEntry;
        use crate::afxdp::bpf_map::global_tuple_gate;
        use crate::afxdp::coordinator::Coordinator;
        use crate::afxdp::session_glue::{
            CapturedIncarnation, MaterializeInstall, MaterializeOutcome,
            materialize_current_shared_under_permit,
        };
        use crate::protocol::DpiConfigSnapshot;
        use crate::session::reverse_session_key;

        let mut snap = crate::afxdp::test_fixtures::policy_deny_snapshot();
        snap.dpi_config = Some(DpiConfigSnapshot {
            enabled: true,
            ..Default::default()
        });
        let forwarding = crate::afxdp::forwarding_build::build_forwarding_state(&snap);
        assert!(forwarding.has_dpi);
        let tls_app_id = forwarding.dpi_catalog.app_id_for_proto(crate::dpi::L7Proto::Tls);
        assert_ne!(tls_app_id, 0);

        let coordinator = Coordinator::new();
        let dynamic_neighbors = Arc::new(ShardedNeighborMap::default());
        let ha_state = std::collections::BTreeMap::new();

        let client_ip = Ipv4Addr::new(10, 0, 1, 20);
        let server_ip = Ipv4Addr::new(198, 51, 100, 44);
        let mk_entry = |sport: u16, sid: u64| {
            let key = SessionKey {
                addr_family: libc::AF_INET as u8,
                protocol: PROTO_TCP,
                src_ip: IpAddr::V4(client_ip),
                dst_ip: IpAddr::V4(server_ip),
                src_port: sport,
                dst_port: 443,
                discriminator: Default::default(),
                routing_domain: 0,
            };
            let decision = SessionDecision {
                resolution: ForwardingResolution {
                    disposition: ForwardingDisposition::ForwardCandidate,
                    local_ifindex: 0,
                    egress_ifindex: 12,
                    tx_ifindex: 12,
                    tunnel_endpoint_id: 0,
                    next_hop: None,
                    neighbor_mac: None,
                    src_mac: None,
                    tx_vlan_id: 0,
                    source_ifindex: 0,
                    route_mtu: 0,
                    transport_route_mtu: 0,
                    outer_egress_ifindex: 0,
                },
                nat: crate::nat::NatDecision::default(),
                install_table_domain: 0,
                install_table_check: 0,
            };
            let metadata = SessionMetadata {
                peer_egress_ifindex: None,
                forward_wire_alias_origin: false,
                ingress_zone: 1,
                egress_zone: 2,
                ingress_zone_check: 0,
                egress_zone_check: 0,
                ingress_ifindex: 0,
                ingress_vlan_id: 0,
                forward_ingress_vlan_id: None,
                owner_rg_id: 1,
                fabric_ingress: false,
                is_reverse: false,
                nat64_reverse: None,
                log_session_init: false,
                log_session_close: false,
                policy_id: 0,
                inactivity_timeout_ns: None,
                policy_counter_idx: 0,
                policy_counter: None,
                nat_scope_ifindex: None,
            };
            SyncedSessionEntry {
                key,
                decision,
                metadata,
                source_nat_static: None,
                leak_incarnation: 0,
                origin: SessionOrigin::SyncImport,
                protocol: PROTO_TCP,
                tcp_flags: 0x10,
                generation: 1,
                session_id: sid,
                tcp_close_class: 0,
                tcp_handshake_state: 0,
                rev_packets: 0,
                fwd_packets: 0,
                sibling_last_seen_ns: 0,
                last_served_ns: 0,
                pptp_call_ids: 0,
                persistent_lease_hold: None,
                created_ns: 0,
                last_activity_ns: 0,
                first_held_ns: 0,
                expires_after_ns: 0,
                seen_rg_epoch: 0,
                materialized_workers: 0,
            }
        };

        // 1. Seeded synced session: upsert + record_synced_dpi_app_id -> materialize -> bypass.
        let seeded_entry = mk_entry(54001, 20426_01);
        assert_eq!(
            coordinator
                .session_domain
                .upsert_synced_session(seeded_entry.clone()),
            crate::afxdp::SyncedImportOutcome::Applied
        );
        coordinator
            .session_domain
            .record_synced_dpi_app_id(&seeded_entry.key, tls_app_id);

        let mut sessions = SessionTable::new();
        let comp = reverse_session_key(&seeded_entry.key, seeded_entry.decision.nat);
        let permits = global_tuple_gate()
            .try_acquire_installs([seeded_entry.key.clone(), comp])
            .expect("pair unleased");
        let (mat_outcome, _) = materialize_current_shared_under_permit(
            &mut sessions,
            &coordinator.session_domain.sessions.synced,
            &forwarding,
            &seeded_entry.key,
            Some(CapturedIncarnation::of(&seeded_entry)),
            None,
            MaterializeInstall {
                now_ns: 1_000_000_000,
                tcp_flags: 0x10,
                fabric_adopted: false,
                worker_id: 0,
            },
            &permits,
        );
        drop(permits);
        assert!(matches!(mat_outcome, MaterializeOutcome::Installed(_)));
        assert_eq!(
            sessions.dpi_state_for(&seeded_entry.key),
            (tls_app_id, true, false),
            "materialization must adopt HA-synced app_id onto SessionEntry"
        );

        let midstream_tls = [0x17, 0x03, 0x03, 0x00, 0x20, 0xaa, 0xbb, 0xcc, 0xdd];
        let (frame, meta) =
            build_ipv4_tcp_eth_frame(client_ip, server_ip, 54001, 443, 0x18, &midstream_tls);
        let flow = SessionFlow {
            src_ip: IpAddr::V4(client_ip),
            dst_ip: IpAddr::V4(server_ip),
            forward_key: seeded_entry.key.clone(),
        };
        let disp = inspect_session_packet_dpi(
            &mut sessions,
            Some(&coordinator.session_domain.sessions.synced),
            &forwarding,
            &dynamic_neighbors,
            &ha_state,
            -1,
            -1,
            &seeded_entry.key,
            &flow,
            seeded_entry.decision,
            &seeded_entry.metadata,
            seeded_entry.session_id,
            &frame,
            meta,
            2_000_000_000,
            2,
            false,
        );
        assert!(matches!(disp, DpiHookDisposition::Continue { .. }));
        assert_eq!(
            sessions.dpi.stats.packets_inspected, 0,
            "HA-seeded mid-stream TLS packet must bypass DPI inspection completely"
        );
        assert_eq!(sessions.dpi.stats.flows_bypassed_finalized, 1);

        // 2. Negative control: unseeded synced session MUST inspect mid-stream payload.
        let unseeded_entry = mk_entry(54002, 20426_02);
        assert_eq!(
            coordinator
                .session_domain
                .upsert_synced_session(unseeded_entry.clone()),
            crate::afxdp::SyncedImportOutcome::Applied
        );
        let comp2 = reverse_session_key(&unseeded_entry.key, unseeded_entry.decision.nat);
        let permits2 = global_tuple_gate()
            .try_acquire_installs([unseeded_entry.key.clone(), comp2])
            .expect("pair2 unleased");
        let (mat2, _) = materialize_current_shared_under_permit(
            &mut sessions,
            &coordinator.session_domain.sessions.synced,
            &forwarding,
            &unseeded_entry.key,
            Some(CapturedIncarnation::of(&unseeded_entry)),
            None,
            MaterializeInstall {
                now_ns: 1_000_000_000,
                tcp_flags: 0x10,
                fabric_adopted: false,
                worker_id: 0,
            },
            &permits2,
        );
        drop(permits2);
        assert!(matches!(mat2, MaterializeOutcome::Installed(_)));
        assert_eq!(sessions.dpi_state_for(&unseeded_entry.key), (0, false, false));

        let (frame2, meta2) =
            build_ipv4_tcp_eth_frame(client_ip, server_ip, 54002, 443, 0x18, &midstream_tls);
        let flow2 = SessionFlow {
            src_ip: IpAddr::V4(client_ip),
            dst_ip: IpAddr::V4(server_ip),
            forward_key: unseeded_entry.key.clone(),
        };
        let disp2 = inspect_session_packet_dpi(
            &mut sessions,
            Some(&coordinator.session_domain.sessions.synced),
            &forwarding,
            &dynamic_neighbors,
            &ha_state,
            -1,
            -1,
            &unseeded_entry.key,
            &flow2,
            unseeded_entry.decision,
            &unseeded_entry.metadata,
            unseeded_entry.session_id,
            &frame2,
            meta2,
            2_000_000_000,
            2,
            false,
        );
        assert_eq!(disp2, DpiHookDisposition::Pending);
        assert_eq!(sessions.dpi.stats.packets_inspected, 1);
    }

    /// #20426: Drives `inspect_session_packet_dpi` directly through live
    /// late-binding `Deny`, `Reject`, `Continue`, and `pending-action deny` arms.
    /// Turning `LateBindingAction::Deny`/`Reject` into `Continue` fails immediately.
    #[test]
    fn dpi_hook_live_late_binding_deny_reject_and_pending_enforcement_20426() {
        use crate::protocol::{
            DpiConfigSnapshot, DpiCustomSignatureSnapshot, PolicyRuleSnapshot,
        };

        let mut snap = crate::afxdp::test_fixtures::policy_deny_snapshot();
        snap.dpi_config = Some(DpiConfigSnapshot {
            enabled: true,
            pending_action: "permit".into(),
            custom_signatures: vec![
                DpiCustomSignatureSnapshot {
                    app_id: 60251,
                    name: "blocked-sni".into(),
                    category: "blocked".into(),
                    sni_patterns: vec!["blocked.example.com".into()],
                    ..Default::default()
                },
                DpiCustomSignatureSnapshot {
                    app_id: 60252,
                    name: "rejected-sni".into(),
                    category: "blocked".into(),
                    sni_patterns: vec!["rejected.example.com".into()],
                    ..Default::default()
                },
            ],
            ..Default::default()
        });
        snap.policies = vec![
            PolicyRuleSnapshot {
                name: "deny-blocked".into(),
                from_zone: "lan".into(),
                to_zone: "wan".into(),
                action: "deny".into(),
                dynamic_applications: vec!["blocked-sni".into()],
                ..Default::default()
            },
            PolicyRuleSnapshot {
                name: "reject-rejected".into(),
                from_zone: "lan".into(),
                to_zone: "wan".into(),
                action: "reject".into(),
                dynamic_applications: vec!["rejected-sni".into()],
                ..Default::default()
            },
            PolicyRuleSnapshot {
                name: "permit-rest".into(),
                from_zone: "lan".into(),
                to_zone: "wan".into(),
                action: "permit".into(),
                ..Default::default()
            },
        ];

        let forwarding = crate::afxdp::forwarding_build::build_forwarding_state(&snap);
        let dynamic_neighbors = Arc::new(ShardedNeighborMap::default());
        let ha_state = std::collections::BTreeMap::new();
        let mut sessions = SessionTable::new();

        let client_ip = Ipv4Addr::new(10, 0, 1, 30);
        let server_ip = Ipv4Addr::new(198, 51, 100, 44);
        let decision = SessionDecision {
            resolution: ForwardingResolution {
                disposition: ForwardingDisposition::ForwardCandidate,
                local_ifindex: 0,
                egress_ifindex: 12,
                tx_ifindex: 12,
                tunnel_endpoint_id: 0,
                next_hop: None,
                neighbor_mac: None,
                src_mac: None,
                tx_vlan_id: 0,
                source_ifindex: 0,
                route_mtu: 0,
                transport_route_mtu: 0,
                outer_egress_ifindex: 0,
            },
            nat: crate::nat::NatDecision::default(),
            install_table_domain: 0,
            install_table_check: 0,
        };
        let meta_sess = SessionMetadata {
            peer_egress_ifindex: None,
            forward_wire_alias_origin: false,
            ingress_zone: 1,
            egress_zone: 2,
            ingress_zone_check: 0,
            egress_zone_check: 0,
            ingress_ifindex: 0,
            ingress_vlan_id: 0,
            forward_ingress_vlan_id: None,
            owner_rg_id: 0,
            fabric_ingress: false,
            is_reverse: false,
            nat64_reverse: None,
            log_session_init: false,
            log_session_close: false,
            policy_id: 0,
            inactivity_timeout_ns: None,
            policy_counter_idx: 2,
            policy_counter: None,
            nat_scope_ifindex: None,
        };

        let run_sni = |sessions: &mut SessionTable, sport: u16, sid: u64, sni: &str| {
            let key = SessionKey {
                addr_family: libc::AF_INET as u8,
                protocol: PROTO_TCP,
                src_ip: IpAddr::V4(client_ip),
                dst_ip: IpAddr::V4(server_ip),
                src_port: sport,
                dst_port: 443,
                discriminator: Default::default(),
                routing_domain: 0,
            };
            assert!(sessions.install_with_protocol_with_origin(
                key.clone(),
                decision,
                meta_sess.clone(),
                SessionOrigin::ForwardFlow,
                1_000_000_000,
                PROTO_TCP,
                0x02,
            ));
            let ch = build_tls_client_hello_20426(sni);
            let (frame, pkt_meta) =
                build_ipv4_tcp_eth_frame(client_ip, server_ip, sport, 443, 0x18, &ch);
            let flow = SessionFlow {
                src_ip: IpAddr::V4(client_ip),
                dst_ip: IpAddr::V4(server_ip),
                forward_key: key.clone(),
            };
            let disp = inspect_session_packet_dpi(
                sessions,
                None,
                &forwarding,
                &dynamic_neighbors,
                &ha_state,
                -1,
                -1,
                &key,
                &flow,
                decision,
                &meta_sess,
                sid,
                &frame,
                pkt_meta,
                2_000_000_000,
                2,
                true,
            );
            (key, flow, disp)
        };

        // 1. Late-binding Deny arm.
        let (_, _, disp_deny) = run_sni(&mut sessions, 55001, 20426_11, "blocked.example.com");
        assert!(
            matches!(disp_deny, DpiHookDisposition::Deny { app_id: 60251, .. }),
            "expected DpiHookDisposition::Deny for blocked-sni, got {disp_deny:?}"
        );
        assert_eq!(sessions.dpi.stats.late_binding_denies, 1);

        // 2. Late-binding Reject arm.
        let (_, _, disp_reject) = run_sni(&mut sessions, 55002, 20426_12, "rejected.example.com");
        assert!(
            matches!(disp_reject, DpiHookDisposition::Reject { app_id: 60252, .. }),
            "expected DpiHookDisposition::Reject for rejected-sni, got {disp_reject:?}"
        );
        assert_eq!(sessions.dpi.stats.late_binding_rejects, 1);

        // 3. Allowed SNI finalizes Continue and subsequent packets bypass DPI.
        let (ok_key, ok_flow, disp_ok) =
            run_sni(&mut sessions, 55003, 20426_13, "allowed.example.com");
        assert!(matches!(disp_ok, DpiHookDisposition::Continue { .. }));
        let before_pkts = sessions.dpi.stats.packets_inspected;
        let (mid_frame, mid_meta) =
            build_ipv4_tcp_eth_frame(client_ip, server_ip, 55003, 443, 0x18, &[0x17, 0x03, 0x03]);
        let disp_bypass = inspect_session_packet_dpi(
            &mut sessions,
            None,
            &forwarding,
            &dynamic_neighbors,
            &ha_state,
            -1,
            -1,
            &ok_key,
            &ok_flow,
            decision,
            &meta_sess,
            20426_13,
            &mid_frame,
            mid_meta,
            3_000_000_000,
            3,
            false,
        );
        assert!(matches!(disp_bypass, DpiHookDisposition::Continue { .. }));
        assert_eq!(sessions.dpi.stats.packets_inspected, before_pkts);
        assert_eq!(sessions.dpi.stats.flows_bypassed_finalized, 1);

        // 4. `pending_action: "deny"` fail-closed arm on an incomplete/pending payload.
        let mut deny_snap = snap.clone();
        deny_snap.dpi_config.as_mut().unwrap().pending_action = "deny".into();
        let deny_forwarding = crate::afxdp::forwarding_build::build_forwarding_state(&deny_snap);
        let pending_key = SessionKey {
            addr_family: libc::AF_INET as u8,
            protocol: PROTO_TCP,
            src_ip: IpAddr::V4(client_ip),
            dst_ip: IpAddr::V4(server_ip),
            src_port: 55004,
            dst_port: 443,
            discriminator: Default::default(),
            routing_domain: 0,
        };
        assert!(sessions.install_with_protocol_with_origin(
            pending_key.clone(),
            decision,
            meta_sess.clone(),
            SessionOrigin::ForwardFlow,
            4_000_000_000,
            PROTO_TCP,
            0x02,
        ));
        let partial_ch = &build_tls_client_hello_20426("blocked.example.com")[..18];
        let (pend_frame, pend_meta) =
            build_ipv4_tcp_eth_frame(client_ip, server_ip, 55004, 443, 0x18, partial_ch);
        let pend_flow = SessionFlow {
            src_ip: IpAddr::V4(client_ip),
            dst_ip: IpAddr::V4(server_ip),
            forward_key: pending_key.clone(),
        };
        let disp_pending_deny = inspect_session_packet_dpi(
            &mut sessions,
            None,
            &deny_forwarding,
            &dynamic_neighbors,
            &ha_state,
            -1,
            -1,
            &pending_key,
            &pend_flow,
            decision,
            &meta_sess,
            20426_14,
            &pend_frame,
            pend_meta,
            4_000_000_000,
            4,
            true,
        );
        assert!(
            matches!(disp_pending_deny, DpiHookDisposition::Deny { app_id: 0, .. }),
            "expected DpiHookDisposition::Deny(app_id=0) for pending_action=deny, got {disp_pending_deny:?}"
        );
    }
}
