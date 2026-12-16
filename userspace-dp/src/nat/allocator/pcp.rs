//! RFC 6887 Port Control Protocol (PCP v2) dataplane mapping pinning,
//! atomic `PREFER_FAILURE`, `FILTER` remote-peer enforcement on inbound fast
//! path, outbound reuse on dynamic pools, renewal/deletion, and HA lease
//! replication (#19582).

use super::{
    ALLOCATION_GC_BUDGET, MAX_PERSISTENT_NAT_LEASE_LIFETIME_NS,
    MIN_PERSISTENT_NAT_LEASE_TIMEOUT_NS, PERSISTENT_NAT_EGRESS_UNSCOPED, PersistentLease,
    PersistentSourceKey, PortAllocator, PortAllocatorLiveState, ReverseIdentityBaseKey,
    SourceNatFlowKey, TranslatedTuple, lease_table, occupancy, quarantine_tag,
};
use rustc_hash::FxHashSet;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};

/// Monotonic per-pin PCP incarnation counter (0 reserved for absent). Bumped
/// on every fresh pin creation and every non-imported pin renewal/re-adoption
/// so an in-flight or retried `pcp_unpin` for an older pin cannot clobber a
/// brand-new mapping created with the same 96-bit Mapping Nonce (#19735).
static NEXT_PCP_PIN_INCARNATION: AtomicU64 = AtomicU64::new(1);

#[inline]
fn next_pcp_pin_incarnation() -> u64 {
    let v = NEXT_PCP_PIN_INCARNATION.fetch_add(1, Ordering::Relaxed);
    if v == 0 {
        NEXT_PCP_PIN_INCARNATION.fetch_add(1, Ordering::Relaxed)
    } else {
        v
    }
}

/// Borrowed outbound rule/zone identity checked against a PCP pin's originating
/// binding on shared-pool outbound reuse (zero heap allocations, #19734).
#[derive(Clone, Copy, Debug)]
pub(crate) struct PcpOutboundScope<'a> {
    pub(crate) to_zone: &'a str,
    pub(crate) rule_set: &'a str,
    pub(crate) rule_name: &'a str,
}

/// RFC 6887 §11.3: ports 5350 (PCP client) and 5351 (PCP server) are never mapped.
pub(crate) const PCP_CLIENT_PORT: u16 = 5350;
pub(crate) const PCP_SERVER_PORT: u16 = 5351;

/// Maximum number of FILTER entries accepted per PCP mapping.
pub(crate) const MAX_PCP_FILTERS: usize = 16;

/// Bounded retry attempts when a lock-free candidate port collides locally
/// inside `self.live`.
const MAX_PCP_CLAIM_RETRIES: usize = 16;

/// One RFC 6887 §13.3 FILTER remote-peer constraint.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct PcpFilter {
    pub(crate) remote_ip: IpAddr,
    /// Native prefix length: `0..=32` for IPv4, `0..=128` for IPv6.
    pub(crate) prefix_len: u8,
    /// `0` matches any remote port; non-zero requires an exact remote port match.
    pub(crate) remote_port: u16,
}

impl PcpFilter {
    /// Fast-path bitwise remote-peer match (zero heap allocations).
    #[inline]
    pub(crate) fn matches(&self, remote_ip: IpAddr, remote_port: u16) -> bool {
        if self.remote_port != 0 && self.remote_port != remote_port {
            return false;
        }
        match (self.remote_ip, remote_ip) {
            (IpAddr::V4(filter_v4), IpAddr::V4(pkt_v4)) => {
                if self.prefix_len == 0 {
                    return true;
                }
                if self.prefix_len >= 32 {
                    return filter_v4 == pkt_v4;
                }
                let mask = u32::MAX << (32 - self.prefix_len);
                (u32::from(filter_v4) & mask) == (u32::from(pkt_v4) & mask)
            }
            (IpAddr::V6(filter_v6), IpAddr::V6(pkt_v6)) => {
                if self.prefix_len == 0 {
                    return true;
                }
                if self.prefix_len >= 128 {
                    return filter_v6 == pkt_v6;
                }
                let mask = u128::MAX << (128 - self.prefix_len);
                (u128::from(filter_v6) & mask) == (u128::from(pkt_v6) & mask)
            }
            _ => false,
        }
    }
}

/// Side-table metadata for a PCP-pinned `PersistentLease` (keeps `PersistentLease`
/// `Copy` and compact on the hot path).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PcpLeaseMeta {
    pub(crate) nonce: [u8; 12],
    /// `1` = MAP, `2` = PEER.
    pub(crate) opcode: u8,
    /// Remote-peer FILTER list; empty means any remote peer is permitted.
    pub(crate) filters: Vec<PcpFilter>,
    /// Monotonic expiry deadline granted by the PCP server.
    pub(crate) expires_at_ns: u64,
    /// Optional egress-zone / rule scope restricting inbound admission.
    pub(crate) allowed_egress_scope: Option<u32>,
    /// Optional external arrival zone restricting inbound admission.
    pub(crate) allowed_to_zone: Option<String>,
    /// Optional originating source-NAT rule selector (`"<rule_set>/<name>"`)
    /// restricting inbound admission when multiple rules share a pool (#19734).
    pub(crate) allowed_rule: Option<String>,
    /// Monotonic PCP pin incarnation fencing stale unpin retries (#19735).
    pub(crate) incarnation: u64,
}

impl PcpLeaseMeta {
    #[inline]
    pub(crate) fn permits_inbound(&self, remote_ip: IpAddr, remote_port: u16) -> bool {
        if self.filters.is_empty() {
            return true;
        }
        self.filters
            .iter()
            .any(|f| f.matches(remote_ip, remote_port))
    }

    #[inline]
    pub(crate) fn permits_rule(&self, rule: &super::super::source::SourceNatRule) -> bool {
        match self.allowed_rule.as_deref() {
            Some(sel) if !sel.is_empty() => rule.matches_pcp_rule_selector(sel),
            _ => true,
        }
    }

    #[inline]
    pub(crate) fn permits_outbound_scope(&self, scope: Option<PcpOutboundScope<'_>>) -> bool {
        let Some(scope) = scope else {
            return true;
        };
        if let Some(ref to_zone) = self.allowed_to_zone {
            if !to_zone.is_empty() && !scope.to_zone.is_empty() && to_zone != scope.to_zone {
                return false;
            }
        }
        if let Some(ref want_rule) = self.allowed_rule {
            if !want_rule.is_empty() {
                if let Some((rs, rn)) = want_rule.split_once('/') {
                    if rs != scope.rule_set || rn != scope.rule_name {
                        return false;
                    }
                } else if want_rule != scope.rule_name {
                    return false;
                }
            }
        }
        true
    }

    #[inline]
    pub(crate) fn permits_scope(&self, arrival_scope: u32, ingress_zone: &str) -> bool {
        if let Some(ref to_zone) = self.allowed_to_zone {
            if !to_zone.is_empty() && !ingress_zone.is_empty() && to_zone != ingress_zone {
                return false;
            }
        }
        if let Some(scope) = self.allowed_egress_scope {
            if scope != PERSISTENT_NAT_EGRESS_UNSCOPED
                && arrival_scope != PERSISTENT_NAT_EGRESS_UNSCOPED
                && scope != arrival_scope
            {
                return false;
            }
        }
        true
    }
}

/// Compact zero-allocation FNV-1a tags identifying the originating source-NAT
/// rule and destination zone of a dynamically minted flow so PCP `PEER`
/// adoption enforces shared-pool rule/zone boundaries without heap allocation (#20013).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct PcpOriginTags {
    pub(super) rule_selector_tag: u64,
    pub(super) rule_name_tag: u64,
    pub(super) to_zone_tag: u64,
}

impl PcpOriginTags {
    #[inline]
    fn fnv1a_nonzero(s: &str) -> u64 {
        if s.is_empty() {
            return 0;
        }
        let mut h = 0xcbf2_9ce4_8422_2325u64;
        for &b in s.as_bytes() {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
        if h == 0 { 1 } else { h }
    }

    #[inline]
    fn fnv1a_pair_nonzero(a: &str, b: &str) -> u64 {
        if a.is_empty() {
            return Self::fnv1a_nonzero(b);
        }
        let mut h = 0xcbf2_9ce4_8422_2325u64;
        for &byte in a.as_bytes() {
            h ^= u64::from(byte);
            h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
        h ^= u64::from(b'/');
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
        for &byte in b.as_bytes() {
            h ^= u64::from(byte);
            h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
        if h == 0 { 1 } else { h }
    }

    #[inline]
    pub(super) fn from_outbound(scope: Option<PcpOutboundScope<'_>>) -> Self {
        let Some(scope) = scope else {
            return Self::default();
        };
        Self {
            rule_selector_tag: Self::fnv1a_pair_nonzero(scope.rule_set, scope.rule_name),
            rule_name_tag: Self::fnv1a_nonzero(scope.rule_name),
            to_zone_tag: Self::fnv1a_nonzero(scope.to_zone),
        }
    }

    #[inline]
    pub(super) fn matches_allowed(
        &self,
        allowed_to_zone: Option<&str>,
        allowed_rule: Option<&str>,
    ) -> bool {
        if let Some(to_zone) = allowed_to_zone {
            if !to_zone.is_empty()
                && self.to_zone_tag != 0
                && self.to_zone_tag != Self::fnv1a_nonzero(to_zone)
            {
                return false;
            }
        }
        if let Some(want_rule) = allowed_rule {
            if !want_rule.is_empty() && (self.rule_selector_tag != 0 || self.rule_name_tag != 0) {
                let want_tag = Self::fnv1a_nonzero(want_rule);
                let matched = if want_rule.contains('/') {
                    self.rule_selector_tag == want_tag
                } else {
                    self.rule_name_tag == want_tag || self.rule_selector_tag == want_tag
                };
                if !matched {
                    return false;
                }
            }
        }
        true
    }
}

/// Control-plane request to pin (or renew/adopt) a PCP mapping in a pool allocator.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PcpPinRequest {
    pub(crate) protocol: u8,
    pub(crate) internal_ip: IpAddr,
    pub(crate) internal_port: u16,
    pub(crate) routing_scope: u32,
    /// Remote peer `(ip, port)` for PCP PEER pins (`#19733`); `None` for MAP.
    pub(crate) remote: Option<(IpAddr, u16)>,
    pub(crate) suggested_ip: Option<IpAddr>,
    pub(crate) suggested_port: u16,
    pub(crate) prefer_failure: bool,
    pub(crate) lifetime_ns: u64,
    pub(crate) nonce: [u8; 12],
    pub(crate) opcode: u8,
    pub(crate) filters: Vec<PcpFilter>,
}

/// Result of a granted PCP pin/renew operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PcpPinGrant {
    pub(crate) translated_ip: IpAddr,
    pub(crate) translated_port: u16,
    pub(crate) addr_index: usize,
    pub(crate) created: bool,
    pub(crate) incarnation: u64,
}

/// Typed refusal from `PortAllocator::pin_pcp_mapping` / `import_pcp_lease`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PcpPinError {
    CannotProvideExternal,
    QuotaExceeded,
    NoResources,
    AlreadyPinned,
    InvalidRequest,
}

/// HA-replicated PCP lease record carrying remaining lifetime (never a
/// node-local monotonic deadline or pool address index).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PcpSyncRecord {
    pub(crate) rule_name: String,
    pub(crate) protocol: u8,
    pub(crate) internal_ip: IpAddr,
    pub(crate) internal_port: u16,
    pub(crate) routing_scope: u32,
    /// Remote peer `(ip, port)` for PCP PEER pins (`#19733`); `None` for MAP.
    pub(crate) remote: Option<(IpAddr, u16)>,
    pub(crate) translated_ip: IpAddr,
    pub(crate) translated_port: u16,
    pub(crate) nonce: [u8; 12],
    pub(crate) opcode: u8,
    pub(crate) filters: Vec<PcpFilter>,
    pub(crate) remaining_ns: u64,
}

#[inline]
fn is_reserved_pcp_port(port: u16) -> bool {
    port == PCP_CLIENT_PORT || port == PCP_SERVER_PORT
}

fn clamp_pcp_lifetime_ns(lifetime_ns: u64) -> u64 {
    lifetime_ns
        .max(MIN_PERSISTENT_NAT_LEASE_TIMEOUT_NS)
        .min(MAX_PERSISTENT_NAT_LEASE_LIFETIME_NS)
}

fn pcp_quarantine_query_tag(protocol: u8) -> Option<u32> {
    if protocol == crate::ip_proto::PROTO_TCP {
        // #18713: TCP skips the 60 s small-pool quarantine hold.
        None
    } else {
        Some(quarantine_tag::quarantine_tag_for_protocol(protocol))
    }
}

fn pcp_key_hash(key: &PersistentSourceKey) -> u64 {
    let ip_mix: u64 = match key.src_ip {
        IpAddr::V4(v4) => u32::from(v4) as u64,
        IpAddr::V6(v6) => {
            let bits = u128::from(v6);
            (bits as u64) ^ ((bits >> 64) as u64)
        }
    };
    let remote_mix: u64 = match key.remote {
        Some((IpAddr::V4(v4), port)) => {
            ((u32::from(v4) as u64) << 16) ^ (port as u64).rotate_left(7) ^ 0x9e37_79b9_7f4a_7c15
        }
        Some((IpAddr::V6(v6), port)) => {
            let bits = u128::from(v6);
            (bits as u64)
                ^ ((bits >> 64) as u64)
                ^ (port as u64).rotate_left(7)
                ^ 0x9e37_79b9_7f4a_7c15
        }
        None => 0,
    };
    ip_mix
        ^ ((key.src_port as u64) << 32)
        ^ ((key.protocol as u64) << 48)
        ^ (key.routing_scope as u64).rotate_left(17)
        ^ remote_mix
}

impl PortAllocator {
    /// Lock-free fast-path hint: `true` iff this allocator currently holds at
    /// least one active PCP-pinned mapping. Single `Acquire` atomic load.
    #[inline]
    pub(crate) fn has_pcp_pins(&self) -> bool {
        self.shared.pcp_pinned_count.load(Ordering::Acquire) != 0
    }

    /// Number of active PCP-pinned mappings in this allocator.
    #[cfg(test)]
    #[inline]
    pub(crate) fn pcp_pinned_count(&self) -> u64 {
        self.shared.pcp_pinned_count.load(Ordering::Acquire)
    }

    #[inline]
    pub(super) fn sync_pcp_pinned_count_locked(&self, live: &PortAllocatorLiveState) {
        self.shared
            .pcp_pinned_count
            .store(live.pcp_metadata.len() as u64, Ordering::Release);
    }

    /// Atomically create, adopt, or renew a PCP-pinned mapping in this pool.
    #[cfg(test)]
    pub(crate) fn pin_pcp_mapping(
        &self,
        pool_ips: &[IpAddr],
        req: &PcpPinRequest,
        now_ns: u64,
    ) -> Result<PcpPinGrant, PcpPinError> {
        self.pin_pcp_mapping_scoped(pool_ips, req, now_ns, None, None, None, None)
    }

    /// Scoped, overlap-aware production entry point for `Coordinator::pcp_pin`.
    ///
    /// - Honors `PREFER_FAILURE` atomically: if the suggested external IP or
    ///   port cannot be granted, no port bit or lease entry is left allocated.
    /// - Enforces strict same address-family (no IPv4<->IPv6 cross-AF pin).
    /// - Evaluates `external_excluded` **outside** `self.live` to uphold
    ///   `#19244` lock ordering (no nested peer-allocator locks).
    /// - Shares per-subscriber (`MAX_PERSISTENT_LEASES_PER_SOURCE`) and pool
    ///   (`max_tracked_flows`) quotas with CGNAT/persistent-NAT, running
    ///   pressure GC before refusing.
    #[expect(
        clippy::too_many_arguments,
        reason = "#19582: scoped PCP pin takes explicit zone/rule/exclusion parameters"
    )]
    pub(crate) fn pin_pcp_mapping_scoped(
        &self,
        pool_ips: &[IpAddr],
        req: &PcpPinRequest,
        now_ns: u64,
        allowed_egress_scope: Option<u32>,
        allowed_to_zone: Option<String>,
        allowed_rule: Option<String>,
        external_excluded: Option<&dyn Fn(IpAddr, u16) -> bool>,
    ) -> Result<PcpPinGrant, PcpPinError> {
        self.pin_pcp_mapping_inner(
            pool_ips,
            req,
            now_ns,
            false,
            allowed_egress_scope,
            allowed_to_zone,
            allowed_rule,
            external_excluded,
        )
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "#19582: internal PCP pin implementation shares scoped/import parameters"
    )]
    fn pin_pcp_mapping_inner(
        &self,
        pool_ips: &[IpAddr],
        req: &PcpPinRequest,
        now_ns: u64,
        imported: bool,
        allowed_egress_scope: Option<u32>,
        allowed_to_zone: Option<String>,
        allowed_rule: Option<String>,
        external_excluded: Option<&dyn Fn(IpAddr, u16) -> bool>,
    ) -> Result<PcpPinGrant, PcpPinError> {
        if pool_ips.is_empty()
            || pool_ips.len() != self.shared.occupancy.len()
            || req.internal_port == 0
            || (req.protocol != 6 && req.protocol != 17)
            || req.filters.len() > MAX_PCP_FILTERS
        {
            return Err(PcpPinError::InvalidRequest);
        }
        // Strict same address-family enforcement: PCP on a dynamic SNAT pool
        // never pins an IPv4 internal socket onto an IPv6 external address or
        // vice versa.
        if let Some(sug_ip) = req.suggested_ip {
            if sug_ip.is_ipv4() != req.internal_ip.is_ipv4() {
                return Err(if req.prefer_failure {
                    PcpPinError::CannotProvideExternal
                } else {
                    PcpPinError::InvalidRequest
                });
            }
        }
        let same_af_indices: Vec<usize> = pool_ips
            .iter()
            .enumerate()
            .filter_map(|(i, ip)| (ip.is_ipv4() == req.internal_ip.is_ipv4()).then_some(i))
            .collect();
        if same_af_indices.is_empty() {
            return Err(if req.prefer_failure {
                PcpPinError::CannotProvideExternal
            } else {
                PcpPinError::NoResources
            });
        }

        if let Some((remote_ip, remote_port)) = req.remote {
            if remote_port == 0 || remote_ip.is_ipv4() != req.internal_ip.is_ipv4() {
                return Err(PcpPinError::InvalidRequest);
            }
        }
        let lifetime_ns = clamp_pcp_lifetime_ns(req.lifetime_ns);
        let expires_at_ns = now_ns.saturating_add(lifetime_ns);
        let key = PersistentSourceKey {
            protocol: req.protocol,
            src_ip: req.internal_ip,
            src_port: req.internal_port,
            routing_scope: req.routing_scope,
            remote: req.remote,
        };

        // #20013 (RFC 6887 §12.2-12.3): for local PCP PEER (`!imported && req.remote.is_some()`),
        // peek the live flow table BEFORE locking `live` so any PBA/overload hold
        // conversion runs in `#19244` lock order (never holding `live` while locking
        // PBA shards). Never adopt or mutate a `remote == None` persistent-NAT or
        // PCP `MAP` lease.
        let mut pcp_peer_candidate: Option<(SourceNatFlowKey, usize, u16, bool)> = None;
        if let Some((remote_ip, remote_port)) = req.remote.filter(|_| !imported) {
            let flow_key = SourceNatFlowKey {
                protocol: req.protocol,
                src_ip: req.internal_ip,
                src_port: req.internal_port,
                dst_ip: remote_ip,
                dst_port: remote_port,
                routing_scope: req.routing_scope,
            };
            let peek = {
                let shard = self.shared.flows.shard_guard(&flow_key);
                shard.map.get(&flow_key).copied()
            };
            if let Some(flow_alloc) = peek {
                if flow_alloc.address_only
                    || flow_alloc.deterministic
                    || flow_alloc.persistent_key.is_some_and(|pk| pk != key)
                {
                    return Err(PcpPinError::CannotProvideExternal);
                }
                if flow_alloc.persistent_key.is_none() {
                    if !flow_alloc.origin_pcp_scope.matches_allowed(
                        allowed_to_zone.as_deref(),
                        allowed_rule.as_deref(),
                    ) {
                        return Err(PcpPinError::CannotProvideExternal);
                    }
                    if req.prefer_failure
                        && (is_reserved_pcp_port(req.suggested_port)
                            || (req.suggested_port != 0
                                && req.suggested_port != flow_alloc.translated.port)
                            || req
                                .suggested_ip
                                .is_some_and(|ip| ip != flow_alloc.translated.ip))
                    {
                        return Err(PcpPinError::CannotProvideExternal);
                    }
                    // Run pressure GC before adopting if at lease/flow cap.
                    let need_gc = {
                        let live = self.lock_live();
                        live.persistent_source_at_lease_cap(&key)
                            || (self.shared.max_tracked_flows > 0
                                && live.persistent_by_source.len()
                                    >= self.shared.max_tracked_flows)
                    };
                    if need_gc {
                        self.gc_expired_chunked(now_ns, ALLOCATION_GC_BUDGET);
                    }
                    // Convert unshared dynamic flow into a PBA PCP hold (rejects
                    // overloaded ports shared by >1 remote and keeps `blk.active_ports`
                    // held in PBA mode until this PCP lease retires).
                    let held_pba_block = match self.try_convert_flow_to_pcp_hold(
                        &flow_key,
                        flow_alloc.addr_index,
                        flow_alloc.translated.port,
                    ) {
                        Ok(held) => held,
                        Err(()) => return Err(PcpPinError::CannotProvideExternal),
                    };
                    pcp_peer_candidate = Some((
                        flow_key,
                        flow_alloc.addr_index,
                        flow_alloc.translated.port,
                        held_pba_block,
                    ));
                }
            }
        }

        // Fast-check existing lease / live dynamic flow adoption (RFC 6887 §12.3
        // PEER) / clear-fence before claiming any new port bit.
        let mut rollback_hold = pcp_peer_candidate;
        let mut restore_remote = false;
        let mut adopted_hairpin_remove: Option<(SourceNatFlowKey, TranslatedTuple)> = None;
        let adopted_result: Option<Result<PcpPinGrant, PcpPinError>> = {
            let mut live = self.lock_live();
            self.reclaim_expired_pcp_key_locked(&mut live, key, now_ns);
            if imported {
                live.prune_expired_persistent_nat_clear_fences(now_ns);
                if live.persistent_nat_import_is_clear_fenced(&key, now_ns) {
                    return Err(PcpPinError::AlreadyPinned);
                }
            }
            if let Some(existing) = live.persistent_by_source.get(&key).copied() {
                if let Some((flow_key, expected_ai, expected_port, _)) = pcp_peer_candidate {
                    let shard = self.shared.flows.shard_guard(&flow_key);
                    restore_remote = shard.map.get(&flow_key).is_some_and(|s| {
                        s.addr_index == expected_ai
                            && s.translated.port == expected_port
                            && s.persistent_key.is_none()
                    });
                }
                if !existing.revoked {
                    let res = self.renew_or_adopt_existing_pcp_locked(
                        &mut live,
                        key,
                        existing,
                        req,
                        lifetime_ns,
                        expires_at_ns,
                        imported,
                        allowed_egress_scope,
                        allowed_to_zone.clone(),
                        allowed_rule.clone(),
                    );
                    Some(res)
                } else {
                    Some(Err(PcpPinError::NoResources))
                }
            } else if let Some((flow_key, expected_ai, expected_port, held_pba_block)) =
                pcp_peer_candidate
            {
                let mut shard = self.shared.flows.get_mut_shard(&flow_key);
                if let Some(slot) = shard.map.get_mut(&flow_key) {
                    let flow_alloc = *slot;
                    let same_live_dynamic = !flow_alloc.address_only
                        && !flow_alloc.deterministic
                        && flow_alloc.persistent_key.is_none()
                        && flow_alloc.addr_index == expected_ai
                        && flow_alloc.translated.port == expected_port;
                    let rev = ReverseIdentityBaseKey {
                        protocol: req.protocol,
                        translated_ip: flow_alloc.translated.ip,
                        translated_port: flow_alloc.translated.port,
                    };
                    if !same_live_dynamic
                        || !flow_alloc.origin_pcp_scope.matches_allowed(
                            allowed_to_zone.as_deref(),
                            allowed_rule.as_deref(),
                        )
                        || live.reverse_identities.base_owner_count(&rev) != 1
                        || live.persistent_by_translated.contains_key(&rev)
                        || live.address_only_owner_counts_by_base.contains_key(&rev)
                    {
                        restore_remote = same_live_dynamic;
                        Some(Err(PcpPinError::CannotProvideExternal))
                    } else if live.persistent_source_at_lease_cap(&key) {
                        restore_remote = true;
                        Some(Err(PcpPinError::QuotaExceeded))
                    } else if self.shared.max_tracked_flows > 0
                        && live.persistent_by_source.len() >= self.shared.max_tracked_flows
                    {
                        restore_remote = true;
                        Some(Err(PcpPinError::NoResources))
                    } else {
                        slot.persistent_key = Some(key);
                        let lease = PersistentLease {
                            translated: flow_alloc.translated,
                            incarnation: 0,
                            addr_index: flow_alloc.addr_index,
                            expires_at_ns,
                            timeout_ns: lifetime_ns,
                            active_flows: 1,
                            inbound_flows: 0,
                            completed_flows: 0,
                            activation_saw_completion: false,
                            activation_previous_expires_at_ns: 0,
                            activation_had_previous_lease: false,
                            activation_previous_timeout_ns: 0,
                            deterministic: false,
                            deterministic_identity: None,
                            address_only: false,
                            imported,
                            revoked: false,
                            pcp_pinned: true,
                        };
                        let _ = live.insert_persistent_lease(key, lease);
                        if held_pba_block {
                            live.pba_held_pcp_leases.insert(key);
                        }
                        let pcp_incarnation = next_pcp_pin_incarnation();
                        live.pcp_metadata.insert(
                            key,
                            PcpLeaseMeta {
                                nonce: req.nonce,
                                opcode: req.opcode,
                                filters: req.filters.clone(),
                                expires_at_ns,
                                allowed_egress_scope,
                                allowed_to_zone: allowed_to_zone.clone(),
                                allowed_rule: allowed_rule.clone(),
                                incarnation: pcp_incarnation,
                            },
                        );
                        self.sync_pcp_pinned_count_locked(&live);
                        rollback_hold = None;
                        adopted_hairpin_remove = Some((flow_key, flow_alloc.translated));
                        Some(Ok(PcpPinGrant {
                            translated_ip: flow_alloc.translated.ip,
                            translated_port: flow_alloc.translated.port,
                            addr_index: flow_alloc.addr_index,
                            created: false,
                            incarnation: pcp_incarnation,
                        }))
                    }
                } else {
                    None
                }
            } else {
                None
            }
        };
        if let Some((flow_key, ai, port, held_pba_block)) = rollback_hold {
            self.rollback_pcp_hold(&flow_key, ai, port, held_pba_block, restore_remote);
        }
        if let Some(res) = adopted_result {
            if let Some((flow_key, translated)) = adopted_hairpin_remove {
                self.remove_hairpin_live_entry(&flow_key, translated);
            }
            return res;
        }
        let need_gc = {
            let live = self.lock_live();
            live.persistent_source_at_lease_cap(&key)
                || (self.shared.max_tracked_flows > 0
                    && live.persistent_by_source.len() >= self.shared.max_tracked_flows)
        };
        if need_gc {
            self.gc_expired_chunked(now_ns, ALLOCATION_GC_BUDGET);
        }

        // Atomic PREFER_FAILURE validation for reserved PCP ports.
        if req.prefer_failure && is_reserved_pcp_port(req.suggested_port) {
            return Err(PcpPinError::CannotProvideExternal);
        }

        let want_port = if is_reserved_pcp_port(req.suggested_port) {
            0
        } else {
            req.suggested_port
        };

        // Resolve same-AF candidate pool address ordering.
        let addr_candidates: Vec<usize> = if let Some(sug_ip) = req.suggested_ip {
            if let Some(pos) = same_af_indices
                .iter()
                .copied()
                .find(|&i| pool_ips[i] == sug_ip)
            {
                if req.prefer_failure {
                    vec![pos]
                } else {
                    let mut v = Vec::with_capacity(same_af_indices.len());
                    v.push(pos);
                    for i in same_af_indices {
                        if i != pos {
                            v.push(i);
                        }
                    }
                    v
                }
            } else if req.prefer_failure {
                return Err(PcpPinError::CannotProvideExternal);
            } else {
                same_af_indices
            }
        } else {
            let start = (pcp_key_hash(&key) as usize) % same_af_indices.len();
            (0..same_af_indices.len())
                .map(|off| same_af_indices[(start + off) % same_af_indices.len()])
                .collect()
        };

        let query_tag = if imported {
            // #18713: HA standby imports are exempt from small-pool hold.
            None
        } else {
            pcp_quarantine_query_tag(req.protocol)
        };
        let base_hash = pcp_key_hash(&key);

        let mut rejected: FxHashSet<(usize, u16)> = FxHashSet::default();
        let mut did_pressure_gc = need_gc;

        for attempt in 0..MAX_PCP_CLAIM_RETRIES {
            // Step A: Claim candidate (addr_index, ip, port) OUTSIDE `self.live`
            // so cross-allocator overlap probes (`external_excluded`) never
            // violate `#19244` lock ordering.
            let pcp_requester = super::pba::PbaSubscriberKey {
                ip: req.internal_ip,
                routing_scope: req.routing_scope,
            };
            let claimed = self.claim_pcp_candidate_unlocked(
                pool_ips,
                &addr_candidates,
                want_port,
                req.prefer_failure,
                base_hash ^ occupancy::occupancy_next_probe(attempt as u64),
                now_ns,
                query_tag,
                Some(pcp_requester),
                external_excluded,
                &rejected,
            );
            let Some((addr_index, translated_ip, translated_port)) = claimed else {
                if !did_pressure_gc {
                    did_pressure_gc = true;
                    self.gc_expired_chunked(now_ns, ALLOCATION_GC_BUDGET);
                    continue;
                }
                return Err(if req.prefer_failure {
                    PcpPinError::CannotProvideExternal
                } else {
                    PcpPinError::NoResources
                });
            };

            // Step B: Re-verify under `self.live` and commit atomically.
            let mut live = self.lock_live();
            self.reclaim_expired_pcp_key_locked(&mut live, key, now_ns);
            if imported {
                live.prune_expired_persistent_nat_clear_fences(now_ns);
                if live.persistent_nat_import_is_clear_fenced(&key, now_ns) {
                    drop(live);
                    let _ = self.shared.occupancy[addr_index]
                        .free_unstamped_at(translated_port, now_ns);
                    return Err(PcpPinError::AlreadyPinned);
                }
            }
            // Race check: another caller may have installed `key` while we claimed.
            if let Some(existing) = live.persistent_by_source.get(&key).copied() {
                if !existing.revoked {
                    let res = self.renew_or_adopt_existing_pcp_locked(
                        &mut live,
                        key,
                        existing,
                        req,
                        lifetime_ns,
                        expires_at_ns,
                        imported,
                        allowed_egress_scope,
                        allowed_to_zone.clone(),
                        allowed_rule.clone(),
                    );
                    drop(live);
                    let _ = self.shared.occupancy[addr_index]
                        .free_unstamped_at(translated_port, now_ns);
                    return res;
                }
                drop(live);
                let _ =
                    self.shared.occupancy[addr_index].free_unstamped_at(translated_port, now_ns);
                return Err(PcpPinError::NoResources);
            }

            if live.persistent_source_at_lease_cap(&key) {
                drop(live);
                let _ =
                    self.shared.occupancy[addr_index].free_unstamped_at(translated_port, now_ns);
                return Err(PcpPinError::QuotaExceeded);
            }
            if self.shared.max_tracked_flows > 0
                && live.persistent_by_source.len() >= self.shared.max_tracked_flows
            {
                drop(live);
                let _ =
                    self.shared.occupancy[addr_index].free_unstamped_at(translated_port, now_ns);
                return Err(PcpPinError::NoResources);
            }

            let rev = ReverseIdentityBaseKey {
                protocol: req.protocol,
                translated_ip,
                translated_port,
            };
            if live.reverse_identities.owns_base(&rev)
                || live.persistent_by_translated.contains_key(&rev)
                || live.address_only_owner_counts_by_base.contains_key(&rev)
            {
                drop(live);
                let _ =
                    self.shared.occupancy[addr_index].free_unstamped_at(translated_port, now_ns);
                if req.prefer_failure && want_port != 0 {
                    return Err(PcpPinError::CannotProvideExternal);
                }
                rejected.insert((addr_index, translated_port));
                continue;
            }

            let lease = PersistentLease {
                translated: TranslatedTuple {
                    ip: translated_ip,
                    port: translated_port,
                },
                incarnation: 0,
                addr_index,
                expires_at_ns,
                timeout_ns: lifetime_ns,
                active_flows: 0,
                inbound_flows: 0,
                completed_flows: 0,
                activation_saw_completion: false,
                activation_previous_expires_at_ns: 0,
                activation_had_previous_lease: false,
                activation_previous_timeout_ns: 0,
                deterministic: false,
                deterministic_identity: None,
                address_only: false,
                imported,
                revoked: false,
                pcp_pinned: true,
            };
            let _ = live.insert_persistent_lease(key, lease);
            let pcp_incarnation = next_pcp_pin_incarnation();
            Self::insert_lease_expiration_locked(&mut live, addr_index, expires_at_ns, key);
            live.pcp_metadata.insert(
                key,
                PcpLeaseMeta {
                    nonce: req.nonce,
                    opcode: req.opcode,
                    filters: req.filters.clone(),
                    expires_at_ns,
                    allowed_egress_scope,
                    allowed_to_zone,
                    allowed_rule,
                    incarnation: pcp_incarnation,
                },
            );
            self.sync_pcp_pinned_count_locked(&live);
            self.shared
                .allocations_total
                .fetch_add(1, Ordering::Relaxed);

            return Ok(PcpPinGrant {
                translated_ip,
                translated_port,
                addr_index,
                created: true,
                incarnation: pcp_incarnation,
            });
        }

        Err(if req.prefer_failure {
            PcpPinError::CannotProvideExternal
        } else {
            PcpPinError::NoResources
        })
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "#19582: unlocked PCP candidate claim takes explicit probe/PBA/exclusion context"
    )]
    fn claim_pcp_candidate_unlocked(
        &self,
        pool_ips: &[IpAddr],
        addr_candidates: &[usize],
        want_port: u16,
        prefer_failure: bool,
        probe_key: u64,
        now_ns: u64,
        query_tag: Option<u32>,
        pcp_requester: Option<super::pba::PbaSubscriberKey>,
        external_excluded: Option<&dyn Fn(IpAddr, u16) -> bool>,
        rejected: &FxHashSet<(usize, u16)>,
    ) -> Option<(usize, IpAddr, u16)> {
        if want_port != 0 {
            for &idx in addr_candidates {
                let ip = pool_ips[idx];
                if rejected.contains(&(idx, want_port)) {
                    continue;
                }
                // #19581 C5: bidirectional PCP <-> PBA coexistence — never pin a
                // port inside another subscriber's active or quarantined PBA block.
                if self.shared.pba.is_port_owned_by_other_subscriber(
                    idx,
                    want_port,
                    pcp_requester,
                    now_ns,
                ) {
                    continue;
                }
                if external_excluded.is_some_and(|ex| ex(ip, want_port)) {
                    continue;
                }
                if self.shared.occupancy[idx].claim_specific_port_at(want_port, now_ns, query_tag) {
                    return Some((idx, ip, want_port));
                }
            }
            if prefer_failure {
                return None;
            }
        }

        for &idx in addr_candidates {
            let ip = pool_ips[idx];
            let occ = &self.shared.occupancy[idx];
            let ex = |offset: u32| {
                let Some(port) = occ.port_of(offset) else {
                    return true;
                };
                if is_reserved_pcp_port(port) || rejected.contains(&(idx, port)) {
                    return true;
                }
                if self.shared.pba.is_port_owned_by_other_subscriber(
                    idx,
                    port,
                    pcp_requester,
                    now_ns,
                ) {
                    return true;
                }
                external_excluded.is_some_and(|f| f(ip, port))
            };
            if let Some(port) = occ.claim_filtered_for_at(probe_key, &ex, now_ns, query_tag) {
                return Some((idx, ip, port));
            }
        }
        None
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "#19582: PCP renewal/adoption carries explicit zone/rule/lifetime metadata"
    )]
    fn renew_or_adopt_existing_pcp_locked(
        &self,
        live: &mut PortAllocatorLiveState,
        key: PersistentSourceKey,
        existing: PersistentLease,
        req: &PcpPinRequest,
        lifetime_ns: u64,
        expires_at_ns: u64,
        imported: bool,
        allowed_egress_scope: Option<u32>,
        allowed_to_zone: Option<String>,
        allowed_rule: Option<String>,
    ) -> Result<PcpPinGrant, PcpPinError> {
        if existing.pcp_pinned {
            if let Some(meta) = live.pcp_metadata.get(&key) {
                if meta.nonce != req.nonce {
                    return Err(PcpPinError::AlreadyPinned);
                }
            }
        }
        if req.prefer_failure {
            if is_reserved_pcp_port(req.suggested_port) {
                return Err(PcpPinError::CannotProvideExternal);
            }
            if req.suggested_port != 0 && req.suggested_port != existing.translated.port {
                return Err(PcpPinError::CannotProvideExternal);
            }
            if let Some(sug_ip) = req.suggested_ip {
                if sug_ip != existing.translated.ip {
                    return Err(PcpPinError::CannotProvideExternal);
                }
            }
        }
        let was_pcp = existing.pcp_pinned;
        let was_idle = existing.active_flows == 0 && existing.inbound_flows == 0;
        let old_expires = existing.expires_at_ns;
        // #19582: an HA import MUST NEVER shorten an unexpired local lease's
        // deadline; local refreshes set the newly granted lifetime directly.
        let new_expires = if imported || !was_pcp {
            old_expires.max(expires_at_ns)
        } else {
            expires_at_ns
        };
        if let Some(slot) = live.persistent_by_source.get_mut(&key) {
            slot.pcp_pinned = true;
            slot.expires_at_ns = new_expires;
            if !imported {
                slot.timeout_ns = lifetime_ns;
                slot.imported = false;
            }
        }
        if was_idle && new_expires != old_expires {
            Self::remove_lease_expiration_locked(live, existing.addr_index, old_expires, key);
            Self::insert_lease_expiration_locked(live, existing.addr_index, new_expires, key);
        }
        let prev_scope = live
            .pcp_metadata
            .get(&key)
            .and_then(|m| m.allowed_egress_scope);
        let prev_zone = live
            .pcp_metadata
            .get(&key)
            .and_then(|m| m.allowed_to_zone.clone());
        let prev_rule = live
            .pcp_metadata
            .get(&key)
            .and_then(|m| m.allowed_rule.clone());
        let prev_incarnation = live
            .pcp_metadata
            .get(&key)
            .map(|m| m.incarnation)
            .unwrap_or(0);
        let pcp_incarnation = if !imported || prev_incarnation == 0 {
            next_pcp_pin_incarnation()
        } else {
            prev_incarnation
        };
        live.pcp_metadata.insert(
            key,
            PcpLeaseMeta {
                nonce: req.nonce,
                opcode: req.opcode,
                filters: req.filters.clone(),
                expires_at_ns: new_expires,
                allowed_egress_scope: allowed_egress_scope.or(prev_scope),
                allowed_to_zone: allowed_to_zone.or(prev_zone),
                allowed_rule: allowed_rule.or(prev_rule),
                incarnation: pcp_incarnation,
            },
        );
        self.sync_pcp_pinned_count_locked(live);
        Ok(PcpPinGrant {
            translated_ip: existing.translated.ip,
            translated_port: existing.translated.port,
            addr_index: existing.addr_index,
            created: false,
            incarnation: pcp_incarnation,
        })
    }

    /// Release a PCP-pinned mapping. If idle, retires immediately through
    /// `lease_table::retire_idle_lease_locked` and returns its port using
    /// `free_persistent_lease_port_at` (preserving `#18713` TCP vs non-TCP
    /// small-pool quarantine); if live flows remain, revokes it so no new
    /// inbound traffic matches and the port frees immediately on drain.
    pub(crate) fn unpin_pcp_mapping(
        &self,
        key: PersistentSourceKey,
        expected_nonce: Option<[u8; 12]>,
        expected_incarnation: Option<u64>,
        now_ns: u64,
    ) -> bool {
        let mut live = self.lock_live();
        let Some(existing) = live.persistent_by_source.get(&key).copied() else {
            return false;
        };
        if !existing.pcp_pinned {
            return false;
        }
        if let Some(meta) = live.pcp_metadata.get(&key) {
            if let Some(want) = expected_nonce {
                if meta.nonce != want {
                    return false;
                }
            }
            if let Some(want_inc) = expected_incarnation {
                if want_inc != 0 && meta.incarnation != want_inc {
                    return false;
                }
            }
        }
        let idle = existing.active_flows == 0 && existing.inbound_flows == 0;
        if idle {
            if live.pba_held_pcp_leases.remove(&key) {
                live.pending_pba_unlinks
                    .push(super::pba_bridge::DeferredPbaUnlink::PcpHoldRelease {
                        sub_key: super::pba::PbaSubscriberKey {
                            ip: key.src_ip,
                            routing_scope: key.routing_scope,
                        },
                        addr_index: existing.addr_index,
                        port: existing.translated.port,
                        now_ns,
                    });
            }
            if let Some(retired) = lease_table::retire_idle_lease_locked(&mut live, &key) {
                self.sync_pcp_pinned_count_locked(&live);
                drop(live);
                if let Some((addr_index, port)) = retired.freed_port {
                    let _ =
                        self.free_persistent_lease_port_at(addr_index, port, key.protocol, now_ns);
                }
                return true;
            }
            return false;
        }
        if let Some(slot) = live.persistent_by_source.get_mut(&key) {
            slot.pcp_pinned = false;
            slot.revoked = true;
        }
        live.pcp_metadata.remove(&key);
        self.sync_pcp_pinned_count_locked(&live);
        true
    }

    /// Export all locally-owned active PCP-pinned mappings with remaining
    /// lifetimes for HA sync (`#10789-F4`: skips `lease.imported` to prevent
    /// standby ping-pong echoing).
    pub(crate) fn export_pcp_leases(&self, now_ns: u64) -> Vec<PcpSyncRecord> {
        let live = self.read_live();
        let mut out = Vec::new();
        for (key, meta) in &live.pcp_metadata {
            let Some(lease) = live.persistent_by_source.get(key) else {
                continue;
            };
            if !lease.pcp_pinned || lease.revoked || lease.imported {
                continue;
            }
            let remaining_ns = meta.expires_at_ns.saturating_sub(now_ns);
            if remaining_ns == 0 {
                continue;
            }
            out.push(PcpSyncRecord {
                rule_name: meta.allowed_rule.clone().unwrap_or_default(),
                protocol: key.protocol,
                internal_ip: key.src_ip,
                internal_port: key.src_port,
                routing_scope: key.routing_scope,
                remote: key.remote,
                translated_ip: lease.translated.ip,
                translated_port: lease.translated.port,
                nonce: meta.nonce,
                opcode: meta.opcode,
                filters: meta.filters.clone(),
                remaining_ns,
            });
        }
        out
    }

    /// Import an HA-replicated PCP-pinned mapping on the standby with exact
    /// external IP:port, 96-bit nonce, and FILTER list. Marks the lease
    /// `imported: true`, honors persistent-NAT clear fences, and never shortens
    /// an unexpired local deadline.
    #[expect(
        clippy::too_many_arguments,
        reason = "#19582: PCP pin import carries explicit zone/rule/exclusion parameters"
    )]
    pub(crate) fn import_pcp_lease_scoped(
        &self,
        pool_ips: &[IpAddr],
        rec: &PcpSyncRecord,
        now_ns: u64,
        allowed_egress_scope: Option<u32>,
        allowed_to_zone: Option<String>,
        allowed_rule: Option<String>,
        external_excluded: Option<&dyn Fn(IpAddr, u16) -> bool>,
    ) -> Result<PcpPinGrant, PcpPinError> {
        if rec.remaining_ns == 0 {
            return Err(PcpPinError::InvalidRequest);
        }
        self.pin_pcp_mapping_inner(
            pool_ips,
            &PcpPinRequest {
                protocol: rec.protocol,
                internal_ip: rec.internal_ip,
                internal_port: rec.internal_port,
                routing_scope: rec.routing_scope,
                remote: rec.remote,
                suggested_ip: Some(rec.translated_ip),
                suggested_port: rec.translated_port,
                prefer_failure: true,
                lifetime_ns: rec.remaining_ns,
                nonce: rec.nonce,
                opcode: rec.opcode,
                filters: rec.filters.clone(),
            },
            now_ns,
            true,
            allowed_egress_scope,
            allowed_to_zone,
            allowed_rule,
            external_excluded,
        )
    }

    #[cfg(test)]
    pub(crate) fn import_pcp_lease(
        &self,
        pool_ips: &[IpAddr],
        rec: &PcpSyncRecord,
        now_ns: u64,
    ) -> Result<PcpPinGrant, PcpPinError> {
        self.import_pcp_lease_scoped(pool_ips, rec, now_ns, None, None, None, None)
    }

    fn reclaim_expired_pcp_key_locked(
        &self,
        live: &mut PortAllocatorLiveState,
        key: PersistentSourceKey,
        now_ns: u64,
    ) {
        if let Some(retired) = lease_table::reclaim_expired_idle_lease_locked(live, key, now_ns) {
            self.sync_pcp_pinned_count_locked(live);
            if let Some((addr_index, port)) = retired.freed_port {
                let _ = self.free_persistent_lease_port_at(addr_index, port, key.protocol, now_ns);
            }
        }
    }

    /// #19582 / #19733: outbound SNAT reuse of an active PCP-pinned mapping.
    /// Checks an exact PEER pin (`remote: Some((dst_ip, dst_port))`) first in
    /// O(1), then falls back to a MAP pin (`remote: None`) when `allow_map` is
    /// true (non-`persistent-nat` pools). Joins the PCP lease without altering
    /// its granted PCP expiry deadline.
    pub(super) fn try_reuse_pcp_pin_for_outbound_locked(
        &self,
        live: &mut PortAllocatorLiveState,
        shard: &mut super::flows::LiveFlowShard,
        flow: super::SourceNatFlowKey,
        now_ns: u64,
        holder: super::NatHolder,
        allow_map: bool,
        pcp_scope: Option<PcpOutboundScope<'_>>,
    ) -> Option<Result<TranslatedTuple, super::super::source::SourceNatFailureReason>> {
        let peer_key = PersistentSourceKey {
            protocol: flow.protocol,
            src_ip: flow.src_ip,
            src_port: flow.src_port,
            routing_scope: flow.routing_scope,
            remote: Some((flow.dst_ip, flow.dst_port)),
        };
        let map_key = PersistentSourceKey {
            protocol: flow.protocol,
            src_ip: flow.src_ip,
            src_port: flow.src_port,
            routing_scope: flow.routing_scope,
            remote: None,
        };
        let candidates: [Option<PersistentSourceKey>; 2] =
            [Some(peer_key), allow_map.then_some(map_key)];
        let mut selected: Option<(PersistentSourceKey, PersistentLease)> = None;
        for cand in candidates.into_iter().flatten() {
            let Some(lease) = live.persistent_by_source.get(&cand).copied() else {
                continue;
            };
            if !lease.pcp_pinned || lease.revoked || lease.address_only {
                continue;
            }
            let Some(meta) = live.pcp_metadata.get(&cand) else {
                continue;
            };
            if meta.expires_at_ns <= now_ns || !meta.permits_outbound_scope(pcp_scope) {
                continue;
            }
            if live.address_only_owns_wire_identity(&flow, lease.translated) {
                continue;
            }
            selected = Some((cand, lease));
            break;
        }
        let (pcp_key, lease) = selected?;
        if !self.shared.flows.admit_one(self.shared.max_tracked_flows) {
            self.shared.exhaustion_total.fetch_add(1, Ordering::Relaxed);
            return Some(Err(
                super::super::source::SourceNatFailureReason::AllocatorExhausted,
            ));
        }
        let lease_table::JoinOutcome::Joined {
            translated,
            addr_index,
            promotion_timeout_ns,
            ..
        } = lease_table::join_persistent_lease_locked(
            live,
            pcp_key,
            lease_table::JoinPolicy {
                timeout_ns: lease.timeout_ns,
                promote_imported: false,
                refresh_expiry: false,
            },
            now_ns,
        )
        else {
            self.shared.flows.unadmit_one();
            return None;
        };
        self.shared.flows.insert_admitted_in_shard(
            shard,
            flow,
            super::LiveAllocation {
                translated,
                persistent_key: Some(pcp_key),
                addr_index,
                deterministic: false,
                address_only: false,
                promotion_timeout_ns,
                holders: holder.bit(),
                shared_held: holder.is_shared_authority(),
                origin_pcp_scope: PcpOriginTags::default(),
            },
        );
        live.record_pat_owner(&flow, translated);
        self.shared.reuses_total.fetch_add(1, Ordering::Relaxed);
        Some(Ok(translated))
    }

    /// #19582: carry an unexpired idle PCP-pinned mapping across a pool edit
    /// (`reseed_retained_from`) onto the new generation allocator while
    /// preserving its exact external tuple, nonce, FILTER list, expiry, and
    /// `imported` origin.
    pub(super) fn carry_idle_pcp_lease_from_reseed(
        &self,
        key: PersistentSourceKey,
        prev_lease: PersistentLease,
        meta: PcpLeaseMeta,
        new_index: usize,
        now_ns: u64,
    ) -> bool {
        let Some(occ) = self.shared.occupancy.get(new_index) else {
            return false;
        };
        if !occ.claim_specific_port_at(prev_lease.translated.port, now_ns, None) {
            return false;
        }
        let mut live = self.lock_live();
        if live.persistent_by_source.contains_key(&key) {
            drop(live);
            let _ = occ.free_unstamped_at(prev_lease.translated.port, now_ns);
            return false;
        }
        let carried = PersistentLease {
            translated: prev_lease.translated,
            incarnation: 0,
            addr_index: new_index,
            expires_at_ns: meta.expires_at_ns,
            timeout_ns: prev_lease.timeout_ns,
            active_flows: 0,
            inbound_flows: 0,
            completed_flows: 0,
            activation_saw_completion: false,
            activation_previous_expires_at_ns: 0,
            activation_had_previous_lease: false,
            activation_previous_timeout_ns: 0,
            deterministic: false,
            deterministic_identity: None,
            address_only: false,
            imported: prev_lease.imported,
            revoked: false,
            pcp_pinned: true,
        };
        let _ = live.insert_persistent_lease(key, carried);
        Self::insert_lease_expiration_locked(&mut live, new_index, meta.expires_at_ns, key);
        live.pcp_metadata.insert(key, meta);
        self.sync_pcp_pinned_count_locked(&live);
        true
    }
}

#[cfg(test)]
#[path = "pcp_tests.rs"]
mod tests;
