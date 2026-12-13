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
        return CanonicalDpiContext {
            forward_key: key.clone(),
            companion_key: None,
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
fn resolve_dpi_cos_override(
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

/// Apply finalized DPI verdict + late-binding policy/CoS/PBR re-evaluation.
#[allow(clippy::too_many_arguments)]
fn apply_finalized_dpi_verdict(
    sessions: &mut SessionTable,
    forwarding: &ForwardingState,
    dynamic_neighbors: &Arc<ShardedNeighborMap>,
    ha_state: &std::collections::BTreeMap<i32, HAGroupRuntime>,
    conntrack_v4_fd: c_int,
    conntrack_v6_fd: c_int,
    canonical: &CanonicalDpiContext,
    is_reverse: bool,
    flow: &SessionFlow,
    decision: SessionDecision,
    initial_policy_counter_idx: u32,
    packet_len: u64,
    now_ns: u64,
    now_secs: u64,
    verdict: crate::dpi::DpiVerdict,
    was_pending_appid: bool,
) -> DpiHookDisposition {
    if verdict.app_id != 0 {
        let _ = restamp_bpf_conntrack_app_id(
            conntrack_v4_fd,
            conntrack_v6_fd,
            &canonical.forward_key,
            verdict.app_id,
        );
    }
    if !was_pending_appid && !forwarding.policy.has_dynamic_app_rules() {
        sessions.record_dpi_finalization(
            &canonical.forward_key,
            canonical.companion_key.as_ref(),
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
        packet_len,
        now_ns,
        initial_policy_counter_idx,
    };
    let lb = evaluate_late_binding_policy(&forwarding.policy, &forwarding.dpi_catalog, &ctx, &verdict);
    match lb.action {
        LateBindingAction::Unchanged => {
            sessions.record_dpi_finalization(
                &canonical.forward_key,
                canonical.companion_key.as_ref(),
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
            sessions.record_dpi_finalization(
                &canonical.forward_key,
                canonical.companion_key.as_ref(),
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
#[inline]
#[allow(clippy::too_many_arguments)]
pub(super) fn inspect_session_packet_dpi(
    sessions: &mut SessionTable,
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
    if !forwarding.has_dpi {
        return DpiHookDisposition::Continue {
            cos_queue_id: None,
            dscp_rewrite: None,
        };
    }
    let canonical = canonical_forward_dpi_context(key, decision, metadata);
    let (entry_app_id, entry_finalized, entry_pending) = sessions.dpi_state_for(&canonical.forward_key);
    if entry_finalized || entry_app_id != 0 {
        let (cos_queue_id, dscp_rewrite) = sessions.dpi_cos_for(&canonical.forward_key);
        sessions.dpi.stats.flows_bypassed_finalized =
            sessions.dpi.stats.flows_bypassed_finalized.saturating_add(1);
        return DpiHookDisposition::Continue {
            cos_queue_id,
            dscp_rewrite,
        };
    }
    let pending_appid = entry_pending || pending_appid_hint;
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
            forwarding,
            dynamic_neighbors,
            ha_state,
            conntrack_v4_fd,
            conntrack_v6_fd,
            &canonical,
            metadata.is_reverse,
            flow,
            decision,
            metadata.policy_counter_idx,
            frame.len() as u64,
            now_ns,
            now_secs,
            verdict,
            was_pending_appid || entry_pending,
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
}
