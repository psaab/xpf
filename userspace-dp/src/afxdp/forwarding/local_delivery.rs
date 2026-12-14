//! #5650: host-local delivery session caching on session-miss (the
//! LocalDelivery / interface-address inbound path). Pure code-motion split out
//! of `forwarding/mod.rs` (behavior-identical).

use super::*;

/// #3769: count of `LocalDelivery` resolutions returned with `local_ifindex ==
/// 0` — i.e. a NAT/DNAT-only local target (no interface owns the address, so
/// the table-scoped connected scan cannot attribute an ifindex). This is
/// legitimate for a NAT/DNAT external IP owned in the resolving table (the NAT
/// subsystem owns it, there is no interface), but downstream zone / security-
/// policy / HA-RG-owner selection then operate on ifindex 0, so the count is
/// exposed as a diagnostic. A steadily climbing value on a router with per-VRF
/// NAT is expected; a climbing value that correlates with mis-attributed
/// sessions is the signal to inspect. `LocalDelivery` for a genuine interface
/// address always carries the real ifindex and does NOT bump this.
pub(in crate::afxdp) static LOCAL_DELIVERY_IFINDEX0: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// #16007: `tcp_flags_unknown` declines to cache — an unseen flags byte
/// is not a proven initial SYN, so no helper-local session may be seeded
/// off a tiny first fragment. The packet itself is still delivered to
/// the local stack (declining to cache never drops); only the screen /
/// admission drop in `poll_descriptor` stops the fragment outright.
pub(in crate::afxdp) fn should_cache_local_delivery_session_on_miss(
    state: &ForwardingState,
    resolution_target: IpAddr,
    resolution: ForwardingResolution,
    protocol: u8,
    tcp_flags: u8,
    tcp_flags_unknown: bool,
) -> bool {
    if tcp_flags_unknown && matches!(protocol, PROTO_TCP) {
        return false;
    }
    if resolution.disposition != ForwardingDisposition::LocalDelivery {
        return false;
    }
    // Non-TCP (ICMP / UDP) LocalDelivery always caches — the handshake gate
    // below is TCP-only and MUST NOT change non-TCP behavior.
    if !matches!(protocol, PROTO_TCP) {
        return true;
    }
    let _ = state;
    let _ = resolution_target;
    // #4539/#13941 (gate-consistency hardening): cache a host-inbound TCP
    // session ONLY off a non-closing handshake packet — an initial SYN, or a
    // SYN|ACK for the inbound leg of a firewall-originated flow. A SYN that
    // also carries FIN or RST is not a valid session opener and must not seed
    // an immediately-closing session.
    //
    // This declines every other TCP first packet: ACK/data, bare RST/FIN, and
    // anomalous packets that carry neither ACK nor SYN (pure PSH, null, URG,
    // or ECE/CWR-only). The packet is NOT dropped: a declined packet still
    // reaches the host via the LocalDelivery reinject chokepoint. This gate
    // only declines to CACHE, so policy remains in the session-hit path.
    //
    // Peer RST/FIN packets still reach the local stack so kernel sockets can
    // tear down firewall-originated flows; declining to cache never skips
    // policy because a later real SYN is re-evaluated by the `to-zone
    // junos-host` mandatory-teardown gate on every LocalDelivery session hit.
    crate::tcp_flags::has_syn(tcp_flags) && !crate::tcp_flags::is_closing(tcp_flags)
}

/// #19214: TCP flags that can legitimately belong to a reply/teardown segment
/// for a firewall-originated TCP flow arriving on a session-miss.
///
/// - Initial SYN (`SYN=1, ACK=0`) is NEVER a reply (always an unsolicited new
///   inbound connection attempt) and MUST stay subject to userspace
///   host-inbound and `to-zone junos-host` deny enforcement.
/// - `SYN|ACK` without FIN/RST is the peer's handshake reply to our outbound SYN.
/// - Non-SYN packets carrying ACK or RST (without illegal `FIN|RST`: `ACK`,
///   `PSH|ACK`, `FIN|ACK`, `RST`, `RST|ACK`) are established data, teardowns,
///   or connection-refused resets for a firewall-originated flow.
/// - Bare `FIN` (`0x01`), `FIN|RST` (`0x05`/`0x15`), anomalous segments with
///   no SYN/ACK/RST (null, pure PSH, pure URG, ECE/CWR-only), and closing-SYN
///   combinations (`SYN|FIN`, `SYN|RST`, `SYN|ACK|FIN`, `SYN|ACK|RST`) are
///   NEVER valid replies.
#[inline]
pub(in crate::afxdp) fn is_tcp_host_reply_flags(tcp_flags: u8, tcp_flags_unknown: bool) -> bool {
    if tcp_flags_unknown {
        return false;
    }
    let has_syn = crate::tcp_flags::has_syn(tcp_flags);
    let has_ack = crate::tcp_flags::has_ack(tcp_flags);
    let has_fin = crate::tcp_flags::has_fin(tcp_flags);
    let has_rst = crate::tcp_flags::has_rst(tcp_flags);
    if has_syn {
        has_ack && !has_fin && !has_rst
    } else {
        !(has_fin && has_rst) && (has_ack || has_rst)
    }
}

/// Inputs for [`is_interface_nat_host_reply_delegation_candidate`].
#[derive(Clone, Copy, Debug)]
pub(in crate::afxdp) struct InterfaceNatHostReplyContext<'a> {
    pub(in crate::afxdp) dst_ip: IpAddr,
    pub(in crate::afxdp) dst_port: u16,
    pub(in crate::afxdp) protocol: u8,
    pub(in crate::afxdp) tcp_flags: u8,
    pub(in crate::afxdp) tcp_flags_unknown: bool,
    pub(in crate::afxdp) has_inbound_nat_translation: bool,
    pub(in crate::afxdp) resolving_table: Option<&'a str>,
}

/// True iff `resolving_table` refers to the kernel MAIN routing table
/// (`None`, `""`, `"inet.0"`, or `"inet6.0"`). Non-MAIN VRF tables must never
/// be injected onto the MAIN-table `xpf-usp2` TUN.
#[inline]
fn is_main_route_table(resolving_table: Option<&str>) -> bool {
    matches!(
        resolving_table,
        None | Some("") | Some(DEFAULT_V4_TABLE) | Some(DEFAULT_V6_TABLE)
    )
}

/// #19214: reports whether a session-miss `LocalDelivery` TCP/UDP packet
/// addressed to an untranslated MAIN-table interface-SNAT local address may be
/// a reply to a firewall-originated flow and can safely be delegated to the
/// kernel via `SlowPathOutlet::HostReply` (`xpf-usp2`), where `inet
/// xpf_hostinbound` `chain host_reply_guard` (`hook input priority -5`,
/// strictly before `xpf_lo0` at 0 and `chain input` at 10) admits only
/// `ct state established,related ct direction reply` and drops every other
/// packet arriving on `xpf-usp2`.
///
/// Safety invariants:
/// 1. Untranslated MAIN-table interface-NAT target only
///    (`!has_inbound_nat_translation`, `is_main_route_table`, non-tunnel owner
///    interface in MAIN routing instance via `interface_nat_local_resolution`).
///    Pre-routing DNAT / NPTv6 and non-MAIN VRF targets never take this path.
/// 2. Protocol & reply shape:
///    - TCP: only reply/teardown flag combinations (`is_tcp_host_reply_flags`);
///      initial SYN, bare FIN, FIN|RST, and anomalous segments return false.
///    - UDP: excludes any configured WireGuard listener `(dst_ip, dst_port)`
///      across all zones so WG zone/owner enforcement stays authoritative.
///    - Other protocols return false.
/// 3. Unambiguous owner-zone fail-closed guard (`#6722`/`#7025`):
///    `state.egress_zone_id(owner_ifindex)` MUST resolve a non-zero
///    unambiguous zone ID (ambiguous/unzoned ifindexes fail closed), and the
///    destination owner interface/zone must NOT admit `(protocol, dst_port)` —
///    defense-in-depth alongside `xpf-usp2`'s kernel reply-only drops so
///    unsolicited probes to owner-admitted service ports drop immediately in
///    userspace with proper deny counters/events and zero TUN reinject work.
/// 4. Callers MUST skip userspace `lo0` (avoiding `#3485` reflection/forging on
///    unsolicited probes and double-counting on genuine replies — `inet
///    xpf_hostinbound` `chain host_reply_guard` at priority -5 drops every
///    non-reply on `xpf-usp2` strictly before `xpf_lo0` at priority 0, while
///    genuine replies evaluate `xpf_lo0` once), leave `host_inbound_gate_proof
///    = false`, route via `SlowPathOutlet::HostReply` (`xpf-usp2`), and NOT
///    cache `LocalMiss`.
#[cold]
#[inline(never)]
pub(in crate::afxdp) fn is_interface_nat_host_reply_delegation_candidate(
    state: &ForwardingState,
    ctx: &InterfaceNatHostReplyContext<'_>,
) -> bool {
    if ctx.has_inbound_nat_translation || !is_main_route_table(ctx.resolving_table) {
        return false;
    }
    match ctx.protocol {
        PROTO_TCP => {
            if !is_tcp_host_reply_flags(ctx.tcp_flags, ctx.tcp_flags_unknown) {
                return false;
            }
        }
        PROTO_UDP => {
            if crate::afxdp::wg::decap::is_configured_wg_listener_destination(
                ctx.dst_port,
                ctx.dst_ip,
                state,
            ) {
                return false;
            }
        }
        _ => return false,
    }
    let Some(owner_res) = interface_nat_local_resolution(state, ctx.dst_ip, None) else {
        return false;
    };
    if owner_res.tunnel_endpoint_id != 0 {
        return false;
    }
    let owner_ifindex = owner_res.local_ifindex;
    if state
        .ifindex_to_routing_instance
        .get(&owner_ifindex)
        .is_some_and(|ri| !ri.is_empty())
    {
        return false;
    }
    // #6722/#7025: read only the unambiguous zone ledger; never fall back to
    // the debug mirror `egress.zone_id` or ingress zone.
    let owner_zone_id = state.egress_zone_id(owner_ifindex);
    if owner_zone_id == 0 {
        return false;
    }
    !host_inbound_admits_iface_for_destination(
        state,
        owner_ifindex,
        owner_zone_id,
        ctx.protocol,
        ctx.dst_port,
        ctx.dst_ip.is_ipv6(),
        0,
        ctx.dst_ip,
    )
}

pub(in crate::afxdp) fn install_helper_local_session_on_miss(
    sessions: &mut SessionTable,
    session_map: SteeringMap<'_>,
    shared_sessions: &Arc<crate::afxdp::shared_ops::ShardedSharedSessions>,
    shared_nat_sessions: &Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    shared_forward_wire_sessions: &Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    shared_owner_rg_indexes: &SharedSessionOwnerRgIndexes,
    key: &SessionKey,
    decision: SessionDecision,
    metadata: SessionMetadata,
    origin: SessionOrigin,
    now_ns: u64,
    protocol: u8,
    tcp_flags: u8,
    // #9517: threaded, not a constant. The publish wrapper this reaches fixes
    // `SessionOrigin::ForwardFlow`, so the kernel-local predicate is inert here
    // TODAY -- but a constant would silently become the wrong answer if that
    // origin ever changed, and every other publish site carries the real flag.
    has_routing_domains: bool,
    has_multiple_zones: bool,
) -> bool {
    if let Some(previous) = sessions.take_synced_local(key) {
        remove_shared_session(
            shared_sessions,
            shared_nat_sessions,
            shared_forward_wire_sessions,
            shared_owner_rg_indexes,
            key,
        );
        delete_session_map_entry_for_removed_session(
            session_map,
            key,
            previous.decision,
            &previous.metadata,
        );
    }
    if !sessions.install_with_protocol_with_origin(
        key.clone(),
        decision,
        metadata.clone(),
        origin,
        now_ns,
        protocol,
        tcp_flags,
    ) {
        return false;
    }
    let local_entry = SyncedSessionEntry {
        sibling_last_seen_ns: 0,
        last_served_ns: 0,
        created_ns: now_ns,
        last_activity_ns: now_ns,
        first_held_ns: 0,
        expires_after_ns: u64::from(sessions.timeout_secs_for(key))
            .saturating_mul(1_000_000_000),
        seen_rg_epoch: 0,
        materialized_workers: 0,
        key: key.clone(),
    decision,
    metadata,
    leak_incarnation: 0,
    origin,
    protocol,
    tcp_flags,
    // Local forwarding-learn entry: no peer install generation (#2170).
    generation: 0,
    // #5212: a local-origin shared-map publish. The stable id is carried on
    // the wire straight off the live entry by the incremental Open delta
    // (`install_with_protocol_with_origin`) / the owner-RG cold-sync export
    // (`emit_open_delta_with_origin`), not via this shared replica — so 0
    // here (a cross-worker materialize of this entry re-allocs a local id).
    session_id: 0,
    tcp_close_class: 0, tcp_handshake_state: sessions.handshake_state_wire_for(key), rev_packets: sessions.rev_packets_for(key), fwd_packets: sessions.fwd_packets_for(key), pptp_call_ids: sessions.pptp_call_ids_wire_for(key),
    persistent_lease_hold: sessions.persistent_lease_hold_for(key),
    source_nat_static: None, };
    // #15950: publish LocalMiss to the shared map. The cross-worker
    // FragAssoc liveness callback consults shared_sessions (by key +
    // session_id); without this row a sibling worker's consult finds no
    // shared entry, evicts the association, and the non-first fragment
    // is dropped. Use the live session_id so that callback's id fence
    // matches; 0 would never match a live admitting session.
    if origin == SessionOrigin::LocalMiss {
        let mut shared_entry = local_entry.clone();
        shared_entry.session_id = sessions.session_id_for(key);
        publish_shared_session(
        shared_sessions,
        shared_nat_sessions,
        shared_forward_wire_sessions,
        shared_owner_rg_indexes,
            &shared_entry,
        );
    }
    // #1789: count a failed helper-local session publish (same
    // shim-missing-key consequence as every other publish site).
    if publish_session_map_entry_for_session(
        session_map,
        key,
        decision,
        &local_entry.metadata,
        has_routing_domains,
        has_multiple_zones,
    )
    .is_err()
    {
        crate::afxdp::bpf_map::SESSION_PUBLISH_ERRORS_SHARED
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
    true
}

pub(in crate::afxdp) fn ingress_interface_local_resolution_for_logical(
    state: &ForwardingState,
    logical_ifindex: i32,
    dst: IpAddr,
) -> Option<ForwardingResolution> {
    let iface = state.egress.get(&logical_ifindex)?;
    let matches_local = match dst {
        IpAddr::V4(ip) => iface.primary_v4 == Some(ip),
        IpAddr::V6(ip) => iface.primary_v6 == Some(ip),
    };
    if !matches_local {
        return None;
    }
    Some(ForwardingResolution {
        disposition: ForwardingDisposition::LocalDelivery,
        local_ifindex: logical_ifindex,
        egress_ifindex: logical_ifindex,
        tx_ifindex: logical_ifindex,
        tunnel_endpoint_id: state
            .tunnel_endpoint_by_ifindex
            .get(&logical_ifindex)
            .copied()
            .unwrap_or_default(),
        next_hop: None,
        neighbor_mac: None,
        src_mac: None,
        tx_vlan_id: 0,
        source_ifindex: 0,
        route_mtu: 0,
        transport_route_mtu: 0,
        outer_egress_ifindex: 0,
    })
}

pub(in crate::afxdp) fn ingress_interface_local_resolution(
    state: &ForwardingState,
    ingress_ifindex: i32,
    ingress_vlan_id: u16,
    dst: IpAddr,
) -> Option<ForwardingResolution> {
    let logical_ifindex = resolve_ingress_logical_ifindex(state, ingress_ifindex, ingress_vlan_id)
        .or_else(|| {
            state.egress.iter().find_map(|(ifindex, iface)| {
                ((iface.bind_ifindex == ingress_ifindex || *ifindex == ingress_ifindex)
                    && iface.vlan_id == ingress_vlan_id)
                    .then_some(*ifindex)
            })
        })
        .filter(|ifindex| *ifindex > 0)
        .unwrap_or(ingress_ifindex);
    ingress_interface_local_resolution_for_logical(state, logical_ifindex, dst)
}

pub(in crate::afxdp) fn ingress_interface_local_resolution_on_session_miss(
    state: &ForwardingState,
    ingress_ifindex: i32,
    ingress_vlan_id: u16,
    dst: IpAddr,
    _protocol: u8,
) -> Option<ForwardingResolution> {
    ingress_interface_local_resolution(state, ingress_ifindex, ingress_vlan_id, dst)
}
