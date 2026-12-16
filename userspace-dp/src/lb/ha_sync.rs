//! Async HA replication of stateful LB DNAT bindings over the existing
//! `SessionDelta` -> `SessionDomain::upsert_synced_session` path (#20173).
//!
//! Design invariants:
//! - Bounded & off the DNAT write lock: active workers emit `SessionDelta`
//!   (`Open` on new binding, `Update` on TCP `Established`/`Closing`, `Close` on
//!   `Reset`) strictly AFTER `commit_forward_v4`/`v6` returns, with zero steady-
//!   state emissions or heap allocations on Established data packets.
//! - Standby pollution guard: standby ingress traffic is still dropped before
//!   touching `LbDnatStore`, and `try_import_synced_dnat_session` admits a
//!   replicated binding ONLY when `(routing_domain, vip_ip, proto, vip_port)`
//!   matches a configured `LbMode::Dnat` VIP AND `backend_ip` is present in that
//!   VIP's `by_addr` table.
//! - Hitless failover: standby hydrates BOTH the reverse shard entry and the
//!   lock-free forward bucket (`fwd_v4`/`fwd_v6`), preserving backend identity,
//!   original client tuple, SNAT/PAT translated source port, target port remap,
//!   TCP state (7440s established timeout), routing domain, and RG ownership so
//!   server-first replies, PAT-remapped flows, and flows under weight changes or
//!   graceful drain all survive active takeover without disruption.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};

use rustc_hash::FxHashMap;

use crate::afxdp::{ForwardingDisposition, ForwardingResolution, SyncedSessionEntry};
use crate::event_stream::EventStreamWorkerHandle;
use crate::nat::NatDecision;
use crate::session::{
    ExportProvenance, SessionCounters, SessionDecision, SessionDelta, SessionDeltaKind,
    SessionKey, SessionMetadata, SessionOrigin, TcpCloseClass, TcpHandshakeState,
};

use super::dnat::{
    DnatForwardKeyV4, DnatForwardKeyV6, DnatForwardRecord, DnatHaMeta, DnatReverseEntryV4,
    DnatReverseEntryV6, DnatReverseKeyV4, DnatReverseKeyV6, DnatReverseReceiptV4,
    DnatReverseReceiptV6, LB_DNAT_MAX_PER_SHARD, LB_DNAT_REAP_STACK_CAP, LbDnatStore,
    LbDnatTcpState,
};
use super::{
    LbEngine, LbForwardPlanV4, LbForwardPlanV6, LbMode, PROTO_TCP, VipKeyV4, VipKeyV6,
};

#[inline]
fn wire_tcp_state_from_dnat(proto: u8, state: LbDnatTcpState) -> (u8, u8) {
    if proto != PROTO_TCP {
        let hs = if state == LbDnatTcpState::Replied || state == LbDnatTcpState::Established {
            TcpHandshakeState::Established.to_wire()
        } else {
            TcpHandshakeState::Opening.to_wire()
        };
        return (hs, 0);
    }
    match state {
        LbDnatTcpState::New => (TcpHandshakeState::Opening.to_wire(), 0),
        LbDnatTcpState::Replied => (TcpHandshakeState::HandshakePending.to_wire(), 0),
        LbDnatTcpState::Established => (TcpHandshakeState::Established.to_wire(), 0),
        LbDnatTcpState::Closing => (
            TcpHandshakeState::Established.to_wire(),
            TcpCloseClass::Closing.to_wire(),
        ),
        LbDnatTcpState::Reset => (
            TcpHandshakeState::Established.to_wire(),
            TcpCloseClass::Reset.to_wire(),
        ),
    }
}

#[inline]
pub(crate) fn dnat_state_from_synced_wire(
    proto: u8,
    tcp_handshake_state: u8,
    tcp_close_class: u8,
) -> LbDnatTcpState {
    if let Some(close) = TcpCloseClass::from_wire(tcp_close_class) {
        return match close {
            TcpCloseClass::Reset => LbDnatTcpState::Reset,
            TcpCloseClass::Closing | TcpCloseClass::TimeWait => LbDnatTcpState::Closing,
        };
    }
    if proto != PROTO_TCP {
        return match TcpHandshakeState::from_wire(tcp_handshake_state) {
            Some(TcpHandshakeState::Established | TcpHandshakeState::HandshakePending) => {
                LbDnatTcpState::Replied
            }
            _ => LbDnatTcpState::New,
        };
    }
    match TcpHandshakeState::from_wire(tcp_handshake_state) {
        Some(TcpHandshakeState::Established) => LbDnatTcpState::Established,
        Some(TcpHandshakeState::HandshakePending | TcpHandshakeState::SynAckFirstPending) => {
            LbDnatTcpState::Replied
        }
        Some(TcpHandshakeState::Opening) => LbDnatTcpState::New,
        // Legacy wire value 0 means Established on synced TCP entries.
        None => LbDnatTcpState::Established,
    }
}

#[inline]
fn delta_kind_for_record(rec: DnatForwardRecord) -> Option<SessionDeltaKind> {
    if rec.state == LbDnatTcpState::Reset && rec.prev_state != LbDnatTcpState::Reset {
        return Some(SessionDeltaKind::Close);
    }
    if rec.is_new {
        return Some(SessionDeltaKind::Open);
    }
    if rec.state != rec.prev_state
        && matches!(
            rec.state,
            LbDnatTcpState::Established | LbDnatTcpState::Closing
        )
    {
        return Some(SessionDeltaKind::Update);
    }
    None
}

#[inline]
fn reverse_delta_kind(
    proto: u8,
    prev: LbDnatTcpState,
    next: LbDnatTcpState,
) -> Option<SessionDeltaKind> {
    if next == prev {
        return None;
    }
    if next == LbDnatTcpState::Reset {
        return Some(SessionDeltaKind::Close);
    }
    if next == LbDnatTcpState::Closing {
        return Some(SessionDeltaKind::Update);
    }
    if proto != PROTO_TCP && prev == LbDnatTcpState::New && next == LbDnatTcpState::Replied {
        return Some(SessionDeltaKind::Update);
    }
    None
}

#[inline]
fn lb_resolution_from_meta(ha_meta: DnatHaMeta) -> ForwardingResolution {
    ForwardingResolution {
        disposition: ForwardingDisposition::ForwardCandidate,
        local_ifindex: 0,
        egress_ifindex: ha_meta.egress_ifindex,
        tx_ifindex: ha_meta.tx_ifindex,
        tunnel_endpoint_id: 0,
        next_hop: None,
        neighbor_mac: None,
        src_mac: None,
        tx_vlan_id: 0,
        source_ifindex: 0,
        route_mtu: 0,
        transport_route_mtu: 0,
        outer_egress_ifindex: 0,
    }
}

#[inline]
fn lb_metadata_from_meta(owner_rg_id: i32, ha_meta: DnatHaMeta) -> SessionMetadata {
    SessionMetadata {
        peer_egress_ifindex: None,
        forward_wire_alias_origin: false,
        ingress_zone: ha_meta.ingress_zone,
        egress_zone: ha_meta.egress_zone,
        ingress_zone_check: 0,
        egress_zone_check: 0,
        ingress_ifindex: u32::try_from(ha_meta.ingress_ifindex).unwrap_or(0),
        ingress_vlan_id: ha_meta.ingress_vlan_id,
        forward_ingress_vlan_id: None,
        owner_rg_id,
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
    }
}

/// Build an async HA `SessionDelta` for a stateful IPv4 DNAT commit when its
/// lifecycle changed (`Open` on create, `Update` on Established/Closing,
/// `Close` on Reset). Returns `None` on steady-state packets (#20173).
pub(crate) fn build_dnat_ha_delta_v4(
    plan: &LbForwardPlanV4,
    rec: DnatForwardRecord,
    translated_sport: Option<u16>,
    ha_meta: DnatHaMeta,
    now_ns: u64,
) -> Option<SessionDelta> {
    if plan.mode != LbMode::Dnat {
        return None;
    }
    let kind = delta_kind_for_record(rec)?;
    let (tcp_handshake_state, tcp_close_class) =
        wire_tcp_state_from_dnat(plan.flow_key.proto, rec.state);
    let client_ip = IpAddr::V4(Ipv4Addr::from(plan.flow_key.src_ip));
    let key = SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: plan.flow_key.proto,
        src_ip: client_ip,
        dst_ip: IpAddr::V4(plan.vip_ip),
        src_port: plan.flow_key.src_port,
        dst_port: plan.vip_port,
        discriminator: Default::default(),
        routing_domain: plan.flow_key.routing_domain,
    };
    let decision = SessionDecision {
        resolution: lb_resolution_from_meta(ha_meta),
        nat: NatDecision {
            rewrite_src: plan.snat_source.map(IpAddr::V4),
            rewrite_dst: Some(IpAddr::V4(plan.backend_ip)),
            rewrite_src_port: translated_sport,
            rewrite_dst_port: (plan.target_port != 0).then_some(plan.target_port),
            ..Default::default()
        },
        install_table_domain: 0,
        install_table_check: 0,
    };
    let metadata = lb_metadata_from_meta(plan.redundancy_group, ha_meta);
    Some(SessionDelta {
        kind,
        key,
        decision,
        metadata,
        source_nat_static: None,
        policy_generation: 0,
        origin: SessionOrigin::ForwardFlow,
        fabric_redirect_sync: false,
        provenance: ExportProvenance::Incremental,
        created_ns: now_ns,
        last_seen_ns: now_ns,
        counters: SessionCounters::default(),
        observed_tos: 0,
        observed_tcp_flags: 0,
        session_id: rec.generation,
        bulk_resync: false,
        is_admission: false,
        tcp_close_class,
        tcp_handshake_state,
        purge_retirement: false,
        pptp_call_ids: 0,
        app_id: 0,
    })
}

/// Build an async HA `SessionDelta` for a stateful IPv6 DNAT commit (#20173).
pub(crate) fn build_dnat_ha_delta_v6(
    plan: &LbForwardPlanV6,
    rec: DnatForwardRecord,
    translated_sport: Option<u16>,
    ha_meta: DnatHaMeta,
    now_ns: u64,
) -> Option<SessionDelta> {
    if plan.mode != LbMode::Dnat {
        return None;
    }
    let kind = delta_kind_for_record(rec)?;
    let (tcp_handshake_state, tcp_close_class) =
        wire_tcp_state_from_dnat(plan.flow_key.proto, rec.state);
    let client_ip = IpAddr::V6(Ipv6Addr::from(plan.flow_key.src_ip));
    let key = SessionKey {
        addr_family: libc::AF_INET6 as u8,
        protocol: plan.flow_key.proto,
        src_ip: client_ip,
        dst_ip: IpAddr::V6(plan.vip_ip),
        src_port: plan.flow_key.src_port,
        dst_port: plan.vip_port,
        discriminator: Default::default(),
        routing_domain: plan.flow_key.routing_domain,
    };
    let decision = SessionDecision {
        resolution: lb_resolution_from_meta(ha_meta),
        nat: NatDecision {
            rewrite_src: plan.snat_source.map(IpAddr::V6),
            rewrite_dst: Some(IpAddr::V6(plan.backend_ip)),
            rewrite_src_port: translated_sport,
            rewrite_dst_port: (plan.target_port != 0).then_some(plan.target_port),
            ..Default::default()
        },
        install_table_domain: 0,
        install_table_check: 0,
    };
    let metadata = lb_metadata_from_meta(plan.redundancy_group, ha_meta);
    Some(SessionDelta {
        kind,
        key,
        decision,
        metadata,
        source_nat_static: None,
        policy_generation: 0,
        origin: SessionOrigin::ForwardFlow,
        fabric_redirect_sync: false,
        provenance: ExportProvenance::Incremental,
        created_ns: now_ns,
        last_seen_ns: now_ns,
        counters: SessionCounters::default(),
        observed_tos: 0,
        observed_tcp_flags: 0,
        session_id: rec.generation,
        bulk_resync: false,
        is_admission: false,
        tcp_close_class,
        tcp_handshake_state,
        purge_retirement: false,
        pptp_call_ids: 0,
        app_id: 0,
    })
}

#[allow(clippy::too_many_arguments)]
fn build_dnat_delta_from_parts_v4(
    kind: SessionDeltaKind,
    rkey: DnatReverseKeyV4,
    vip_ip: Ipv4Addr,
    vip_port: u16,
    orig_client_ip: Option<Ipv4Addr>,
    orig_client_port: u16,
    redundancy_group: i32,
    ha_meta: DnatHaMeta,
    generation: u64,
    state: LbDnatTcpState,
    now_ns: u64,
    bulk_resync: bool,
) -> SessionDelta {
    let (tcp_handshake_state, tcp_close_class) = wire_tcp_state_from_dnat(rkey.proto, state);
    let client_ip = orig_client_ip.unwrap_or(Ipv4Addr::from(rkey.client_ip));
    let client_port = if orig_client_port != 0 {
        orig_client_port
    } else {
        rkey.client_port
    };
    let dst_port = if vip_port != 0 {
        vip_port
    } else {
        rkey.backend_port
    };
    let key = SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: rkey.proto,
        src_ip: IpAddr::V4(client_ip),
        dst_ip: IpAddr::V4(vip_ip),
        src_port: client_port,
        dst_port,
        discriminator: Default::default(),
        routing_domain: rkey.routing_domain,
    };
    let decision = SessionDecision {
        resolution: lb_resolution_from_meta(ha_meta),
        nat: NatDecision {
            rewrite_src: orig_client_ip.map(|_| IpAddr::V4(Ipv4Addr::from(rkey.client_ip))),
            rewrite_dst: Some(IpAddr::V4(Ipv4Addr::from(rkey.backend_ip))),
            rewrite_src_port: (orig_client_port != 0).then_some(rkey.client_port),
            rewrite_dst_port: (vip_port != 0).then_some(rkey.backend_port),
            ..Default::default()
        },
        install_table_domain: 0,
        install_table_check: 0,
    };
    let metadata = lb_metadata_from_meta(redundancy_group, ha_meta);
    SessionDelta {
        kind,
        key,
        decision,
        metadata,
        source_nat_static: None,
        policy_generation: 0,
        origin: SessionOrigin::ForwardFlow,
        fabric_redirect_sync: false,
        provenance: ExportProvenance::Incremental,
        created_ns: now_ns,
        last_seen_ns: now_ns,
        counters: SessionCounters::default(),
        observed_tos: 0,
        observed_tcp_flags: 0,
        session_id: generation,
        bulk_resync,
        is_admission: false,
        tcp_close_class,
        tcp_handshake_state,
        purge_retirement: false,
        pptp_call_ids: 0,
        app_id: 0,
    }
}

#[allow(clippy::too_many_arguments)]
fn build_dnat_delta_from_parts_v6(
    kind: SessionDeltaKind,
    rkey: DnatReverseKeyV6,
    vip_ip: Ipv6Addr,
    vip_port: u16,
    orig_client_ip: Option<Ipv6Addr>,
    orig_client_port: u16,
    redundancy_group: i32,
    ha_meta: DnatHaMeta,
    generation: u64,
    state: LbDnatTcpState,
    now_ns: u64,
    bulk_resync: bool,
) -> SessionDelta {
    let (tcp_handshake_state, tcp_close_class) = wire_tcp_state_from_dnat(rkey.proto, state);
    let client_ip = orig_client_ip.unwrap_or(Ipv6Addr::from(rkey.client_ip));
    let client_port = if orig_client_port != 0 {
        orig_client_port
    } else {
        rkey.client_port
    };
    let dst_port = if vip_port != 0 {
        vip_port
    } else {
        rkey.backend_port
    };
    let key = SessionKey {
        addr_family: libc::AF_INET6 as u8,
        protocol: rkey.proto,
        src_ip: IpAddr::V6(client_ip),
        dst_ip: IpAddr::V6(vip_ip),
        src_port: client_port,
        dst_port,
        discriminator: Default::default(),
        routing_domain: rkey.routing_domain,
    };
    let decision = SessionDecision {
        resolution: lb_resolution_from_meta(ha_meta),
        nat: NatDecision {
            rewrite_src: orig_client_ip.map(|_| IpAddr::V6(Ipv6Addr::from(rkey.client_ip))),
            rewrite_dst: Some(IpAddr::V6(Ipv6Addr::from(rkey.backend_ip))),
            rewrite_src_port: (orig_client_port != 0).then_some(rkey.client_port),
            rewrite_dst_port: (vip_port != 0).then_some(rkey.backend_port),
            ..Default::default()
        },
        install_table_domain: 0,
        install_table_check: 0,
    };
    let metadata = lb_metadata_from_meta(redundancy_group, ha_meta);
    SessionDelta {
        kind,
        key,
        decision,
        metadata,
        source_nat_static: None,
        policy_generation: 0,
        origin: SessionOrigin::ForwardFlow,
        fabric_redirect_sync: false,
        provenance: ExportProvenance::Incremental,
        created_ns: now_ns,
        last_seen_ns: now_ns,
        counters: SessionCounters::default(),
        observed_tos: 0,
        observed_tcp_flags: 0,
        session_id: generation,
        bulk_resync,
        is_admission: false,
        tcp_close_class,
        tcp_handshake_state,
        purge_retirement: false,
        pptp_call_ids: 0,
        app_id: 0,
    }
}

/// Stack-allocated snapshot of an expired IPv4 DNAT binding for off-lock HA Close emission.
#[derive(Clone, Copy)]
pub(crate) struct ExpiredDnatV4 {
    rkey: DnatReverseKeyV4,
    vip_ip: Ipv4Addr,
    vip_port: u16,
    orig_client_ip: Option<Ipv4Addr>,
    orig_client_port: u16,
    redundancy_group: i32,
    ha_meta: DnatHaMeta,
    generation: u64,
    state: LbDnatTcpState,
}

impl ExpiredDnatV4 {
    #[inline]
    pub(crate) fn from_entry(rkey: DnatReverseKeyV4, e: &DnatReverseEntryV4) -> Self {
        Self {
            rkey,
            vip_ip: e.vip_ip,
            vip_port: e.vip_port,
            orig_client_ip: e.orig_client_ip,
            orig_client_port: e.orig_client_port,
            redundancy_group: e.redundancy_group,
            ha_meta: e.ha_meta,
            generation: e.generation,
            state: e.tcp_state(),
        }
    }
}

/// Stack-allocated snapshot of an expired IPv6 DNAT binding for off-lock HA Close emission.
#[derive(Clone, Copy)]
pub(crate) struct ExpiredDnatV6 {
    rkey: DnatReverseKeyV6,
    vip_ip: Ipv6Addr,
    vip_port: u16,
    orig_client_ip: Option<Ipv6Addr>,
    orig_client_port: u16,
    redundancy_group: i32,
    ha_meta: DnatHaMeta,
    generation: u64,
    state: LbDnatTcpState,
}

impl ExpiredDnatV6 {
    #[inline]
    pub(crate) fn from_entry(rkey: DnatReverseKeyV6, e: &DnatReverseEntryV6) -> Self {
        Self {
            rkey,
            vip_ip: e.vip_ip,
            vip_port: e.vip_port,
            orig_client_ip: e.orig_client_ip,
            orig_client_port: e.orig_client_port,
            redundancy_group: e.redundancy_group,
            ha_meta: e.ha_meta,
            generation: e.generation,
            state: e.tcp_state(),
        }
    }
}

pub(crate) fn emit_expired_dnat_deltas_v4(
    es: &EventStreamWorkerHandle,
    expired: &[Option<ExpiredDnatV4>],
    now_ns: u64,
) {
    let empty_zones = FxHashMap::default();
    for item in expired.iter().flatten() {
        let delta = build_dnat_delta_from_parts_v4(
            SessionDeltaKind::Close,
            item.rkey,
            item.vip_ip,
            item.vip_port,
            item.orig_client_ip,
            item.orig_client_port,
            item.redundancy_group,
            item.ha_meta,
            item.generation,
            item.state,
            now_ns,
            false,
        );
        es.push_delta(&delta, &empty_zones);
    }
}

pub(crate) fn emit_expired_dnat_deltas_v6(
    es: &EventStreamWorkerHandle,
    expired: &[Option<ExpiredDnatV6>],
    now_ns: u64,
) {
    let empty_zones = FxHashMap::default();
    for item in expired.iter().flatten() {
        let delta = build_dnat_delta_from_parts_v6(
            SessionDeltaKind::Close,
            item.rkey,
            item.vip_ip,
            item.vip_port,
            item.orig_client_ip,
            item.orig_client_port,
            item.redundancy_group,
            item.ha_meta,
            item.generation,
            item.state,
            now_ns,
            false,
        );
        es.push_delta(&delta, &empty_zones);
    }
}

impl LbDnatStore {
    /// Advance reverse IPv4 DNAT state under a shared read lock and emit an HA
    /// lifecycle delta on backend TCP `RST`/`FIN` or UDP reply (`New -> Replied`) (#20173).
    pub(crate) fn advance_reverse_v4_with_delta(
        &self,
        receipt: DnatReverseReceiptV4,
        tcp_flags: u8,
        now_ns: u64,
    ) -> (bool, Option<SessionDelta>) {
        let shard = &self.shards_v4[receipt.key.shard_idx()];
        let r = shard.inner.read().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = r.map.get(&receipt.key)
            && entry.generation == receipt.generation
            && !entry.is_expired(receipt.key.proto, now_ns)
        {
            let prev = entry.tcp_state();
            entry.advance_reverse(receipt.key.proto, tcp_flags, now_ns);
            let next = entry.tcp_state();
            let delta = reverse_delta_kind(receipt.key.proto, prev, next).map(|kind| {
                build_dnat_delta_from_parts_v4(
                    kind,
                    receipt.key,
                    entry.vip_ip,
                    entry.vip_port,
                    entry.orig_client_ip,
                    entry.orig_client_port,
                    entry.redundancy_group,
                    entry.ha_meta,
                    entry.generation,
                    next,
                    now_ns,
                    false,
                )
            });
            return (true, delta);
        }
        (false, None)
    }

    /// Advance reverse IPv6 DNAT state under a shared read lock and emit an HA
    /// lifecycle delta on backend TCP `RST`/`FIN` or UDP reply (`New -> Replied`) (#20173).
    pub(crate) fn advance_reverse_v6_with_delta(
        &self,
        receipt: DnatReverseReceiptV6,
        tcp_flags: u8,
        now_ns: u64,
    ) -> (bool, Option<SessionDelta>) {
        let shard = &self.shards_v6[receipt.key.shard_idx()];
        let r = shard.inner.read().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = r.map.get(&receipt.key)
            && entry.generation == receipt.generation
            && !entry.is_expired(receipt.key.proto, now_ns)
        {
            let prev = entry.tcp_state();
            entry.advance_reverse(receipt.key.proto, tcp_flags, now_ns);
            let next = entry.tcp_state();
            let delta = reverse_delta_kind(receipt.key.proto, prev, next).map(|kind| {
                build_dnat_delta_from_parts_v6(
                    kind,
                    receipt.key,
                    entry.vip_ip,
                    entry.vip_port,
                    entry.orig_client_ip,
                    entry.orig_client_port,
                    entry.redundancy_group,
                    entry.ha_meta,
                    entry.generation,
                    next,
                    now_ns,
                    false,
                )
            });
            return (true, delta);
        }
        (false, None)
    }

    /// Collect all live qualifying DNAT bindings as `Open` `SessionDelta`s with
    /// `bulk_resync = true` for `ExportOwnerRGSessions` and peer-connect resyncs (#20173).
    pub(crate) fn collect_export_deltas(
        &self,
        rg_qualifies: impl Fn(i32) -> bool,
        now_ns: u64,
    ) -> Vec<SessionDelta> {
        let mut out = Vec::new();
        if self.has_active_v4() {
            for shard in self.shards_v4.iter() {
                let r = shard.inner.read().unwrap_or_else(|e| e.into_inner());
                for (&rkey, entry) in &r.map {
                    if entry.is_expired(rkey.proto, now_ns) || entry.is_reset() {
                        continue;
                    }
                    if !rg_qualifies(entry.redundancy_group) {
                        continue;
                    }
                    out.push(build_dnat_delta_from_parts_v4(
                        SessionDeltaKind::Open,
                        rkey,
                        entry.vip_ip,
                        entry.vip_port,
                        entry.orig_client_ip,
                        entry.orig_client_port,
                        entry.redundancy_group,
                        entry.ha_meta,
                        entry.generation,
                        entry.tcp_state(),
                        now_ns,
                        true,
                    ));
                }
            }
        }
        if self.has_active_v6() {
            for shard in self.shards_v6.iter() {
                let r = shard.inner.read().unwrap_or_else(|e| e.into_inner());
                for (&rkey, entry) in &r.map {
                    if entry.is_expired(rkey.proto, now_ns) || entry.is_reset() {
                        continue;
                    }
                    if !rg_qualifies(entry.redundancy_group) {
                        continue;
                    }
                    out.push(build_dnat_delta_from_parts_v6(
                        SessionDeltaKind::Open,
                        rkey,
                        entry.vip_ip,
                        entry.vip_port,
                        entry.orig_client_ip,
                        entry.orig_client_port,
                        entry.redundancy_group,
                        entry.ha_meta,
                        entry.generation,
                        entry.tcp_state(),
                        now_ns,
                        true,
                    ));
                }
            }
        }
        out
    }

    /// Clear every DNAT reverse shard and forward bucket on standby `clear_mirror` (#20173).
    pub(crate) fn clear_all(&self) {
        for shard in self.shards_v4.iter() {
            let mut g = shard.inner.write().unwrap_or_else(|e| e.into_inner());
            g.map.clear();
            g.new_fifo.clear();
            g.last_full_scan_ns = 0;
        }
        self.active_v4.store(0, Ordering::Relaxed);
        if let Some(table) = self.fwd_v4.get() {
            for b in table.iter() {
                b.clear();
            }
        }
        for shard in self.shards_v6.iter() {
            let mut g = shard.inner.write().unwrap_or_else(|e| e.into_inner());
            g.map.clear();
            g.new_fifo.clear();
            g.last_full_scan_ns = 0;
        }
        self.active_v6.store(0, Ordering::Relaxed);
        if let Some(table) = self.fwd_v6.get() {
            for b in table.iter() {
                b.clear();
            }
        }
    }

    /// Hydrate an HA-replicated IPv4 DNAT reverse + forward binding on standby (#20173).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn import_synced_binding_v4(
        &self,
        rkey: DnatReverseKeyV4,
        vip_ip: Ipv4Addr,
        vip_port: u16,
        orig_client_ip: Option<Ipv4Addr>,
        orig_client_port: u16,
        redundancy_group: i32,
        ha_meta: DnatHaMeta,
        tcp_state: LbDnatTcpState,
        now_ns: u64,
    ) -> bool {
        let shard = &self.shards_v4[rkey.shard_idx()];
        let mut expired_fwds = [(
            DnatForwardKeyV4::default(),
            DnatReverseKeyV4::default(),
            0u64,
        ); LB_DNAT_REAP_STACK_CAP];
        let mut expired_len = 0usize;
        let inserted_fwd: DnatForwardKeyV4;
        let entry_gen: u64;
        {
            let mut guard = shard.inner.write().unwrap_or_else(|e| e.into_inner());
            if let Some(existing) = guard.map.get(&rkey) {
                let expired = existing.is_expired(rkey.proto, now_ns);
                let same_owner = existing.vip_ip == vip_ip
                    && existing.vip_port == vip_port
                    && existing.orig_client_ip == orig_client_ip
                    && existing.orig_client_port == orig_client_port
                    && existing.redundancy_group == redundancy_group;
                if !expired && !same_owner {
                    return false;
                }
                let existing_state = existing.tcp_state();
                // Allow a fresh re-open (`New`) to replace a `Closing`/`Reset` entry
                // rather than leaving `is_reset()` stuck true via `fetch_max` (#20173).
                let is_reopen = tcp_state == LbDnatTcpState::New
                    && matches!(existing_state, LbDnatTcpState::Closing | LbDnatTcpState::Reset);
                if !expired && same_owner && !is_reopen {
                    existing
                        .state
                        .fetch_max(tcp_state as u8, Ordering::Relaxed);
                    existing.last_seen_ns.fetch_max(now_ns, Ordering::Relaxed);
                    let fwd = existing.forward_key(&rkey);
                    let existing_gen = existing.generation;
                    drop(guard);
                    self.insert_forward_v4(fwd, rkey, existing_gen);
                    return true;
                }
                if expired && !same_owner && expired_len < LB_DNAT_REAP_STACK_CAP {
                    expired_fwds[expired_len] =
                        (existing.forward_key(&rkey), rkey, existing.generation);
                    expired_len += 1;
                }
                let already_embryonic = !expired && same_owner && existing_state == LbDnatTcpState::New;
                entry_gen = self.next_gen.fetch_add(1, Ordering::Relaxed);
                let entry = DnatReverseEntryV4 {
                    vip_ip,
                    vip_port,
                    orig_client_ip,
                    orig_client_port,
                    redundancy_group,
                    ha_meta,
                    generation: entry_gen,
                    state: AtomicU8::new(tcp_state as u8),
                    last_seen_ns: AtomicU64::new(now_ns),
                };
                inserted_fwd = entry.forward_key(&rkey);
                guard.map.insert(rkey, entry);
                if tcp_state == LbDnatTcpState::New && !already_embryonic {
                    guard.push_embryonic(rkey);
                }
            } else {
                if guard.map.len() >= LB_DNAT_MAX_PER_SHARD
                    && !guard.try_make_room(
                        now_ns,
                        &self.active_v4,
                        &self.embryonic_evictions,
                        &self.full_shard_scans,
                        &mut expired_fwds,
                        &mut expired_len,
                    )
                {
                    drop(guard);
                    for &(old_fwd, old_rkey, old_gen) in &expired_fwds[..expired_len] {
                        self.remove_forward_if_matches_v4(old_fwd, old_rkey, old_gen);
                    }
                    self.saturation_drops.fetch_add(1, Ordering::Relaxed);
                    return false;
                }
                entry_gen = self.next_gen.fetch_add(1, Ordering::Relaxed);
                let entry = DnatReverseEntryV4 {
                    vip_ip,
                    vip_port,
                    orig_client_ip,
                    orig_client_port,
                    redundancy_group,
                    ha_meta,
                    generation: entry_gen,
                    state: AtomicU8::new(tcp_state as u8),
                    last_seen_ns: AtomicU64::new(now_ns),
                };
                inserted_fwd = entry.forward_key(&rkey);
                guard.map.insert(rkey, entry);
                if tcp_state == LbDnatTcpState::New {
                    guard.push_embryonic(rkey);
                }
                self.active_v4.fetch_add(1, Ordering::Relaxed);
            }
        }
        for &(old_fwd, old_rkey, old_gen) in &expired_fwds[..expired_len] {
            self.remove_forward_if_matches_v4(old_fwd, old_rkey, old_gen);
        }
        self.insert_forward_v4(inserted_fwd, rkey, entry_gen);
        true
    }

    /// Hydrate an HA-replicated IPv6 DNAT reverse + forward binding on standby (#20173).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn import_synced_binding_v6(
        &self,
        rkey: DnatReverseKeyV6,
        vip_ip: Ipv6Addr,
        vip_port: u16,
        orig_client_ip: Option<Ipv6Addr>,
        orig_client_port: u16,
        redundancy_group: i32,
        ha_meta: DnatHaMeta,
        tcp_state: LbDnatTcpState,
        now_ns: u64,
    ) -> bool {
        let shard = &self.shards_v6[rkey.shard_idx()];
        let mut expired_fwds = [(
            DnatForwardKeyV6::default(),
            DnatReverseKeyV6::default(),
            0u64,
        ); LB_DNAT_REAP_STACK_CAP];
        let mut expired_len = 0usize;
        let inserted_fwd: DnatForwardKeyV6;
        let entry_gen: u64;
        {
            let mut guard = shard.inner.write().unwrap_or_else(|e| e.into_inner());
            if let Some(existing) = guard.map.get(&rkey) {
                let expired = existing.is_expired(rkey.proto, now_ns);
                let same_owner = existing.vip_ip == vip_ip
                    && existing.vip_port == vip_port
                    && existing.orig_client_ip == orig_client_ip
                    && existing.orig_client_port == orig_client_port
                    && existing.redundancy_group == redundancy_group;
                if !expired && !same_owner {
                    return false;
                }
                let existing_state = existing.tcp_state();
                let is_reopen = tcp_state == LbDnatTcpState::New
                    && matches!(existing_state, LbDnatTcpState::Closing | LbDnatTcpState::Reset);
                if !expired && same_owner && !is_reopen {
                    existing
                        .state
                        .fetch_max(tcp_state as u8, Ordering::Relaxed);
                    existing.last_seen_ns.fetch_max(now_ns, Ordering::Relaxed);
                    let fwd = existing.forward_key(&rkey);
                    let existing_gen = existing.generation;
                    drop(guard);
                    self.insert_forward_v6(fwd, rkey, existing_gen);
                    return true;
                }
                if expired && !same_owner && expired_len < LB_DNAT_REAP_STACK_CAP {
                    expired_fwds[expired_len] =
                        (existing.forward_key(&rkey), rkey, existing.generation);
                    expired_len += 1;
                }
                let already_embryonic = !expired && same_owner && existing_state == LbDnatTcpState::New;
                entry_gen = self.next_gen.fetch_add(1, Ordering::Relaxed);
                let entry = DnatReverseEntryV6 {
                    vip_ip,
                    vip_port,
                    orig_client_ip,
                    orig_client_port,
                    redundancy_group,
                    ha_meta,
                    generation: entry_gen,
                    state: AtomicU8::new(tcp_state as u8),
                    last_seen_ns: AtomicU64::new(now_ns),
                };
                inserted_fwd = entry.forward_key(&rkey);
                guard.map.insert(rkey, entry);
                if tcp_state == LbDnatTcpState::New && !already_embryonic {
                    guard.push_embryonic(rkey);
                }
            } else {
                if guard.map.len() >= LB_DNAT_MAX_PER_SHARD
                    && !guard.try_make_room(
                        now_ns,
                        &self.active_v6,
                        &self.embryonic_evictions,
                        &self.full_shard_scans,
                        &mut expired_fwds,
                        &mut expired_len,
                    )
                {
                    drop(guard);
                    for &(old_fwd, old_rkey, old_gen) in &expired_fwds[..expired_len] {
                        self.remove_forward_if_matches_v6(old_fwd, old_rkey, old_gen);
                    }
                    self.saturation_drops.fetch_add(1, Ordering::Relaxed);
                    return false;
                }
                entry_gen = self.next_gen.fetch_add(1, Ordering::Relaxed);
                let entry = DnatReverseEntryV6 {
                    vip_ip,
                    vip_port,
                    orig_client_ip,
                    orig_client_port,
                    redundancy_group,
                    ha_meta,
                    generation: entry_gen,
                    state: AtomicU8::new(tcp_state as u8),
                    last_seen_ns: AtomicU64::new(now_ns),
                };
                inserted_fwd = entry.forward_key(&rkey);
                guard.map.insert(rkey, entry);
                if tcp_state == LbDnatTcpState::New {
                    guard.push_embryonic(rkey);
                }
                self.active_v6.fetch_add(1, Ordering::Relaxed);
            }
        }
        for &(old_fwd, old_rkey, old_gen) in &expired_fwds[..expired_len] {
            self.remove_forward_if_matches_v6(old_fwd, old_rkey, old_gen);
        }
        self.insert_forward_v6(inserted_fwd, rkey, entry_gen);
        true
    }

    /// Retract a replicated IPv4 DNAT binding on HA Close/delete (#20173).
    /// Fast path resolves in O(1) via `fwd_v4`; when `allow_shard_scan` is true
    /// (confirmed `LbMode::Dnat` VIP) and the lossy 4-way forward cache evicted
    /// the hint, falls back to a read-first shard scan so reverse entries never leak.
    /// Non-VIP ordinary firewall deletes pass `allow_shard_scan = false` and stay O(1).
    pub(crate) fn remove_synced_forward_v4(
        &self,
        fwd_key: DnatForwardKeyV4,
        allow_shard_scan: bool,
    ) -> bool {
        if let Some(table) = self.fwd_v4.get()
            && let Some((rkey, fwd_gen)) = table[fwd_key.bucket_idx()].read_match(fwd_key)
        {
            let removed = {
                let shard = &self.shards_v4[rkey.shard_idx()];
                let mut guard = shard.inner.write().unwrap_or_else(|e| e.into_inner());
                let matches = guard
                    .map
                    .get(&rkey)
                    .is_some_and(|e| e.generation == fwd_gen && e.forward_key(&rkey) == fwd_key);
                if matches {
                    guard.map.remove(&rkey);
                    self.active_v4.fetch_sub(1, Ordering::Relaxed);
                    true
                } else {
                    false
                }
            };
            if removed {
                self.remove_forward_if_matches_v4(fwd_key, rkey, fwd_gen);
                return true;
            }
        }
        if !allow_shard_scan || !self.has_active_v4() {
            return false;
        }
        for shard in self.shards_v4.iter() {
            let matched = {
                let r = shard.inner.read().unwrap_or_else(|e| e.into_inner());
                r.map
                    .iter()
                    .find_map(|(&rk, e)| (e.forward_key(&rk) == fwd_key).then_some(rk))
            };
            if let Some(rk) = matched {
                let removed_gen = {
                    let mut guard = shard.inner.write().unwrap_or_else(|e| e.into_inner());
                    if guard
                        .map
                        .get(&rk)
                        .is_some_and(|e| e.forward_key(&rk) == fwd_key)
                    {
                        let old = guard.map.remove(&rk);
                        if let Some(e) = old {
                            self.active_v4.fetch_sub(1, Ordering::Relaxed);
                            Some(e.generation)
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                };
                if let Some(old_gen) = removed_gen {
                    self.remove_forward_if_matches_v4(fwd_key, rk, old_gen);
                    return true;
                }
            }
        }
        false
    }

    /// Retract a replicated IPv6 DNAT binding on HA Close/delete (#20173).
    pub(crate) fn remove_synced_forward_v6(
        &self,
        fwd_key: DnatForwardKeyV6,
        allow_shard_scan: bool,
    ) -> bool {
        if let Some(table) = self.fwd_v6.get()
            && let Some((rkey, fwd_gen)) = table[fwd_key.bucket_idx()].read_match(fwd_key)
        {
            let removed = {
                let shard = &self.shards_v6[rkey.shard_idx()];
                let mut guard = shard.inner.write().unwrap_or_else(|e| e.into_inner());
                let matches = guard
                    .map
                    .get(&rkey)
                    .is_some_and(|e| e.generation == fwd_gen && e.forward_key(&rkey) == fwd_key);
                if matches {
                    guard.map.remove(&rkey);
                    self.active_v6.fetch_sub(1, Ordering::Relaxed);
                    true
                } else {
                    false
                }
            };
            if removed {
                self.remove_forward_if_matches_v6(fwd_key, rkey, fwd_gen);
                return true;
            }
        }
        if !allow_shard_scan || !self.has_active_v6() {
            return false;
        }
        for shard in self.shards_v6.iter() {
            let matched = {
                let r = shard.inner.read().unwrap_or_else(|e| e.into_inner());
                r.map
                    .iter()
                    .find_map(|(&rk, e)| (e.forward_key(&rk) == fwd_key).then_some(rk))
            };
            if let Some(rk) = matched {
                let removed_gen = {
                    let mut guard = shard.inner.write().unwrap_or_else(|e| e.into_inner());
                    if guard
                        .map
                        .get(&rk)
                        .is_some_and(|e| e.forward_key(&rk) == fwd_key)
                    {
                        let old = guard.map.remove(&rk);
                        if let Some(e) = old {
                            self.active_v6.fetch_sub(1, Ordering::Relaxed);
                            Some(e.generation)
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                };
                if let Some(old_gen) = removed_gen {
                    self.remove_forward_if_matches_v6(fwd_key, rk, old_gen);
                    return true;
                }
            }
        }
        false
    }
}

impl LbEngine {
    /// Attempt to import a peer-synced `SyncedSessionEntry` into `LbDnatStore`
    /// when it matches a configured `LbMode::Dnat` VIP and valid backend (#20173).
    ///
    /// Returns:
    /// - `None`: not an LB DNAT VIP (ordinary firewall session import proceeds)
    /// - `Some(true)`: valid LB DNAT binding imported into `LbDnatStore`
    /// - `Some(false)`: matched LB DNAT VIP but rejected (unknown backend / shard full)
    pub(crate) fn try_import_synced_dnat_session(
        &self,
        entry: &SyncedSessionEntry,
        now_ns: u64,
    ) -> Option<bool> {
        let guard = self.load_table();
        let table = guard.as_deref()?;
        let rewrite_dst = entry.decision.nat.rewrite_dst?;
        let state = dnat_state_from_synced_wire(
            entry.key.protocol,
            entry.tcp_handshake_state,
            entry.tcp_close_class,
        );
        let ha_meta = DnatHaMeta {
            ingress_zone: entry.metadata.ingress_zone,
            egress_zone: entry.metadata.egress_zone,
            ingress_ifindex: i32::try_from(entry.metadata.ingress_ifindex).unwrap_or(0),
            ingress_vlan_id: entry.metadata.ingress_vlan_id,
            egress_ifindex: entry.decision.resolution.egress_ifindex,
            tx_ifindex: entry.decision.resolution.tx_ifindex,
        };
        match (entry.key.src_ip, entry.key.dst_ip, rewrite_dst) {
            (IpAddr::V4(client_ip), IpAddr::V4(vip_ip), IpAddr::V4(backend_ip)) => {
                let vip_key = VipKeyV4 {
                    routing_domain: entry.key.routing_domain,
                    addr: vip_ip,
                    proto: entry.key.protocol,
                    port: entry.key.dst_port,
                };
                let vip = table.vips_v4.get(&vip_key)?;
                if vip.mode != LbMode::Dnat {
                    return None;
                }
                if !vip.by_addr.contains_key(&backend_ip) {
                    return Some(false);
                }
                let snat_ip = match entry.decision.nat.rewrite_src {
                    Some(IpAddr::V4(ip)) => Some(ip),
                    Some(IpAddr::V6(_)) => return Some(false),
                    None => None,
                };
                let effective_client = snat_ip.unwrap_or(client_ip);
                let orig_client_ip = snat_ip.is_some().then_some(client_ip);
                let (effective_sport, orig_client_port) = match entry.decision.nat.rewrite_src_port
                {
                    Some(pat_port) if pat_port != entry.key.src_port => {
                        (pat_port, entry.key.src_port)
                    }
                    _ => (entry.key.src_port, 0),
                };
                let (be_port, restore_vip_port) = match entry.decision.nat.rewrite_dst_port {
                    Some(tp) if tp != 0 && tp != vip.port => (tp, vip.port),
                    _ => (vip.port, 0),
                };
                let rg = if entry.metadata.owner_rg_id > 0 {
                    entry.metadata.owner_rg_id
                } else {
                    vip.redundancy_group
                };
                let rkey = DnatReverseKeyV4 {
                    routing_domain: entry.key.routing_domain,
                    proto: entry.key.protocol,
                    backend_ip: u32::from(backend_ip),
                    client_ip: u32::from(effective_client),
                    backend_port: be_port,
                    client_port: effective_sport,
                };
                Some(self.dnat.import_synced_binding_v4(
                    rkey,
                    vip_ip,
                    restore_vip_port,
                    orig_client_ip,
                    orig_client_port,
                    rg,
                    ha_meta,
                    state,
                    now_ns,
                ))
            }
            (IpAddr::V6(client_ip), IpAddr::V6(vip_ip), IpAddr::V6(backend_ip)) => {
                let vip_key = VipKeyV6 {
                    routing_domain: entry.key.routing_domain,
                    addr: vip_ip,
                    proto: entry.key.protocol,
                    port: entry.key.dst_port,
                };
                let vip = table.vips_v6.get(&vip_key)?;
                if vip.mode != LbMode::Dnat {
                    return None;
                }
                if !vip.by_addr.contains_key(&backend_ip) {
                    return Some(false);
                }
                let snat_ip = match entry.decision.nat.rewrite_src {
                    Some(IpAddr::V6(ip)) => Some(ip),
                    Some(IpAddr::V4(_)) => return Some(false),
                    None => None,
                };
                let effective_client = snat_ip.unwrap_or(client_ip);
                let orig_client_ip = snat_ip.is_some().then_some(client_ip);
                let (effective_sport, orig_client_port) = match entry.decision.nat.rewrite_src_port
                {
                    Some(pat_port) if pat_port != entry.key.src_port => {
                        (pat_port, entry.key.src_port)
                    }
                    _ => (entry.key.src_port, 0),
                };
                let (be_port, restore_vip_port) = match entry.decision.nat.rewrite_dst_port {
                    Some(tp) if tp != 0 && tp != vip.port => (tp, vip.port),
                    _ => (vip.port, 0),
                };
                let rg = if entry.metadata.owner_rg_id > 0 {
                    entry.metadata.owner_rg_id
                } else {
                    vip.redundancy_group
                };
                let rkey = DnatReverseKeyV6 {
                    routing_domain: entry.key.routing_domain,
                    proto: entry.key.protocol,
                    backend_ip: backend_ip.octets(),
                    client_ip: effective_client.octets(),
                    backend_port: be_port,
                    client_port: effective_sport,
                };
                Some(self.dnat.import_synced_binding_v6(
                    rkey,
                    vip_ip,
                    restore_vip_port,
                    orig_client_ip,
                    orig_client_port,
                    rg,
                    ha_meta,
                    state,
                    now_ns,
                ))
            }
            _ => None,
        }
    }

    /// Retract a replicated DNAT binding matching `key` on HA delete (#20173).
    /// Non-VIP ordinary firewall session deletes check only the O(1) lock-free
    /// `fwd_v4`/`fwd_v6` bucket (`allow_shard_scan = false`); the 256-shard
    /// fallback scan runs ONLY when `(routing_domain, dst_ip, protocol, dst_port)`
    /// matches a configured `LbMode::Dnat` VIP.
    pub(crate) fn remove_synced_dnat_session(&self, key: &SessionKey) -> bool {
        let guard = self.load_table();
        match (key.src_ip, key.dst_ip) {
            (IpAddr::V4(client_ip), IpAddr::V4(vip_ip)) => {
                let allow_shard_scan = guard.as_deref().is_some_and(|table| {
                    table
                        .vips_v4
                        .get(&VipKeyV4 {
                            routing_domain: key.routing_domain,
                            addr: vip_ip,
                            proto: key.protocol,
                            port: key.dst_port,
                        })
                        .is_some_and(|vip| vip.mode == LbMode::Dnat)
                });
                self.dnat.remove_synced_forward_v4(
                    DnatForwardKeyV4 {
                        routing_domain: key.routing_domain,
                        proto: key.protocol,
                        client_ip: u32::from(client_ip),
                        vip_ip: u32::from(vip_ip),
                        client_port: key.src_port,
                        vip_port: key.dst_port,
                    },
                    allow_shard_scan,
                )
            }
            (IpAddr::V6(client_ip), IpAddr::V6(vip_ip)) => {
                let allow_shard_scan = guard.as_deref().is_some_and(|table| {
                    table
                        .vips_v6
                        .get(&VipKeyV6 {
                            routing_domain: key.routing_domain,
                            addr: vip_ip,
                            proto: key.protocol,
                            port: key.dst_port,
                        })
                        .is_some_and(|vip| vip.mode == LbMode::Dnat)
                });
                self.dnat.remove_synced_forward_v6(
                    DnatForwardKeyV6 {
                        routing_domain: key.routing_domain,
                        proto: key.protocol,
                        client_ip: client_ip.octets(),
                        vip_ip: vip_ip.octets(),
                        client_port: key.src_port,
                        vip_port: key.dst_port,
                    },
                    allow_shard_scan,
                )
            }
            _ => false,
        }
    }

    /// Collect live DNAT bindings for HA bulk export (`ExportOwnerRGSessions` / resync, #20173).
    pub(crate) fn collect_export_deltas(
        &self,
        rg_qualifies: impl Fn(i32) -> bool,
        now_ns: u64,
    ) -> Vec<SessionDelta> {
        self.dnat.collect_export_deltas(rg_qualifies, now_ns)
    }

    /// Clear all standby DNAT state during `SessionDomain::clear_mirror` (#20173).
    pub(crate) fn clear_dnat_store(&self) {
        self.dnat.clear_all();
    }
}
