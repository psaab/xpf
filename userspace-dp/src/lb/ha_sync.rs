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

use crate::afxdp::{ForwardingDisposition, ForwardingResolution, SyncedSessionEntry};
use crate::nat::NatDecision;
use crate::session::{
    ExportProvenance, SessionCounters, SessionDecision, SessionDelta, SessionDeltaKind,
    SessionKey, SessionMetadata, SessionOrigin, TcpCloseClass, TcpHandshakeState,
};

use super::dnat::{
    DnatForwardKeyV4, DnatForwardKeyV6, DnatForwardRecord, DnatReverseEntryV4, DnatReverseEntryV6,
    DnatReverseKeyV4, DnatReverseKeyV6, LB_DNAT_MAX_PER_SHARD, LB_DNAT_REAP_STACK_CAP, LbDnatStore,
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
fn empty_lb_resolution() -> ForwardingResolution {
    ForwardingResolution {
        disposition: ForwardingDisposition::ForwardCandidate,
        local_ifindex: 0,
        egress_ifindex: 0,
        tx_ifindex: 0,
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
fn empty_lb_metadata(owner_rg_id: i32) -> SessionMetadata {
    SessionMetadata {
        peer_egress_ifindex: None,
        forward_wire_alias_origin: false,
        ingress_zone: 0,
        egress_zone: 0,
        ingress_zone_check: 0,
        egress_zone_check: 0,
        ingress_ifindex: 0,
        ingress_vlan_id: 0,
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
        resolution: empty_lb_resolution(),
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
    let metadata = empty_lb_metadata(plan.redundancy_group);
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
        resolution: empty_lb_resolution(),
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
    let metadata = empty_lb_metadata(plan.redundancy_group);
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

impl LbDnatStore {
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
                if !expired && same_owner {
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
                entry_gen = self.next_gen.fetch_add(1, Ordering::Relaxed);
                let entry = DnatReverseEntryV4 {
                    vip_ip,
                    vip_port,
                    orig_client_ip,
                    orig_client_port,
                    redundancy_group,
                    generation: entry_gen,
                    state: AtomicU8::new(tcp_state as u8),
                    last_seen_ns: AtomicU64::new(now_ns),
                };
                inserted_fwd = entry.forward_key(&rkey);
                guard.map.insert(rkey, entry);
                if tcp_state == LbDnatTcpState::New {
                    guard.push_embryonic(rkey, entry_gen);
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
                    generation: entry_gen,
                    state: AtomicU8::new(tcp_state as u8),
                    last_seen_ns: AtomicU64::new(now_ns),
                };
                inserted_fwd = entry.forward_key(&rkey);
                guard.map.insert(rkey, entry);
                if tcp_state == LbDnatTcpState::New {
                    guard.push_embryonic(rkey, entry_gen);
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
                if !expired && same_owner {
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
                entry_gen = self.next_gen.fetch_add(1, Ordering::Relaxed);
                let entry = DnatReverseEntryV6 {
                    vip_ip,
                    vip_port,
                    orig_client_ip,
                    orig_client_port,
                    redundancy_group,
                    generation: entry_gen,
                    state: AtomicU8::new(tcp_state as u8),
                    last_seen_ns: AtomicU64::new(now_ns),
                };
                inserted_fwd = entry.forward_key(&rkey);
                guard.map.insert(rkey, entry);
                if tcp_state == LbDnatTcpState::New {
                    guard.push_embryonic(rkey, entry_gen);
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
                    generation: entry_gen,
                    state: AtomicU8::new(tcp_state as u8),
                    last_seen_ns: AtomicU64::new(now_ns),
                };
                inserted_fwd = entry.forward_key(&rkey);
                guard.map.insert(rkey, entry);
                if tcp_state == LbDnatTcpState::New {
                    guard.push_embryonic(rkey, entry_gen);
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
    pub(crate) fn remove_synced_forward_v4(&self, fwd_key: DnatForwardKeyV4) -> bool {
        let Some(table) = self.fwd_v4.get() else {
            return false;
        };
        let Some((rkey, fwd_gen)) = table[fwd_key.bucket_idx()].read_match(fwd_key) else {
            return false;
        };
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
        }
        removed
    }

    /// Retract a replicated IPv6 DNAT binding on HA Close/delete (#20173).
    pub(crate) fn remove_synced_forward_v6(&self, fwd_key: DnatForwardKeyV6) -> bool {
        let Some(table) = self.fwd_v6.get() else {
            return false;
        };
        let Some((rkey, fwd_gen)) = table[fwd_key.bucket_idx()].read_match(fwd_key) else {
            return false;
        };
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
        }
        removed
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
                    state,
                    now_ns,
                ))
            }
            _ => None,
        }
    }

    /// Retract a replicated DNAT binding matching `key` on HA delete (#20173).
    pub(crate) fn remove_synced_dnat_session(&self, key: &SessionKey) -> bool {
        match (key.src_ip, key.dst_ip) {
            (IpAddr::V4(client_ip), IpAddr::V4(vip_ip)) => {
                self.dnat.remove_synced_forward_v4(DnatForwardKeyV4 {
                    routing_domain: key.routing_domain,
                    proto: key.protocol,
                    client_ip: u32::from(client_ip),
                    vip_ip: u32::from(vip_ip),
                    client_port: key.src_port,
                    vip_port: key.dst_port,
                })
            }
            (IpAddr::V6(client_ip), IpAddr::V6(vip_ip)) => {
                self.dnat.remove_synced_forward_v6(DnatForwardKeyV6 {
                    routing_domain: key.routing_domain,
                    proto: key.protocol,
                    client_ip: client_ip.octets(),
                    vip_ip: vip_ip.octets(),
                    client_port: key.src_port,
                    vip_port: key.dst_port,
                })
            }
            _ => false,
        }
    }
}
