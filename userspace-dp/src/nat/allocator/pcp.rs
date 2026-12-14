//! RFC 6887 Port Control Protocol (PCP v2) dataplane mapping pinning,
//! atomic `PREFER_FAILURE`, `FILTER` remote-peer enforcement on inbound fast
//! path, outbound reuse on dynamic pools, renewal/deletion, and HA lease
//! replication (#19582).

use super::{
    ALLOCATION_GC_BUDGET, MAX_PERSISTENT_NAT_LEASE_LIFETIME_NS,
    MIN_PERSISTENT_NAT_LEASE_TIMEOUT_NS, PERSISTENT_NAT_EGRESS_UNSCOPED, PersistentLease,
    PersistentSourceKey, PortAllocator, PortAllocatorLiveState, ReverseIdentityBaseKey,
    TranslatedTuple, lease_table, occupancy, quarantine_tag,
};
use rustc_hash::FxHashSet;
use std::net::IpAddr;
use std::sync::atomic::Ordering;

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
    #[expect(clippy::too_many_arguments)]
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

    #[expect(clippy::too_many_arguments)]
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

        // Fast-check existing lease / clear-fence / pressure GC before claiming
        // any new port bit.
        let need_gc = {
            let mut live = self.lock_live();
            self.reclaim_expired_pcp_key_locked(&mut live, key, now_ns);
            if imported {
                live.prune_expired_persistent_nat_clear_fences(now_ns);
                if live.persistent_nat_import_is_clear_fenced(&key, now_ns) {
                    return Err(PcpPinError::AlreadyPinned);
                }
            }
            if let Some(existing) = live.persistent_by_source.get(&key).copied() {
                if !existing.revoked {
                    return self.renew_or_adopt_existing_pcp_locked(
                        &mut live,
                        key,
                        existing,
                        req,
                        lifetime_ns,
                        expires_at_ns,
                        imported,
                        allowed_egress_scope,
                        allowed_to_zone,
                        allowed_rule,
                    );
                }
                return Err(PcpPinError::NoResources);
            }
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
                        allowed_to_zone,
                        allowed_rule,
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
            let incarnation = live
                .persistent_by_source
                .get(&key)
                .map(|l| l.incarnation)
                .unwrap_or(0);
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
                incarnation,
            });
        }

        Err(if req.prefer_failure {
            PcpPinError::CannotProvideExternal
        } else {
            PcpPinError::NoResources
        })
    }

    #[expect(clippy::too_many_arguments)]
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

    #[expect(clippy::too_many_arguments)]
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
            },
        );
        self.sync_pcp_pinned_count_locked(live);
        Ok(PcpPinGrant {
            translated_ip: existing.translated.ip,
            translated_port: existing.translated.port,
            addr_index: existing.addr_index,
            created: false,
            incarnation: existing.incarnation,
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
        now_ns: u64,
    ) -> bool {
        let mut live = self.lock_live();
        let Some(existing) = live.persistent_by_source.get(&key).copied() else {
            return false;
        };
        if !existing.pcp_pinned {
            return false;
        }
        if let Some(want) = expected_nonce {
            if let Some(meta) = live.pcp_metadata.get(&key) {
                if meta.nonce != want {
                    return false;
                }
            }
        }
        let idle = existing.active_flows == 0 && existing.inbound_flows == 0;
        if idle {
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
    #[expect(clippy::too_many_arguments)]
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
            if meta.expires_at_ns <= now_ns {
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
mod tests {
    use super::*;
    use crate::nat::allocator::{NatHolder, PersistentInbound, PoolAddressFamily};
    use crate::nat::source::{PersistentNatPermit, SourceNatFlowKey};
    use rustc_hash::FxHashMap;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn v4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(a, b, c, d))
    }

    fn v6(s: &str) -> IpAddr {
        IpAddr::V6(s.parse::<Ipv6Addr>().unwrap())
    }

    #[test]
    fn pcp_pin_prefer_failure_atomic_quarantine_and_unpin() {
        let alloc = PortAllocator::new(1, 40000, 40010);
        let pool_ips = vec![v4(203, 0, 113, 1)];
        let nonce1 = [1u8; 12];
        let nonce2 = [2u8; 12];
        let t0 = 1_000_000_000u64;

        let grant = alloc
            .pin_pcp_mapping(
                &pool_ips,
                &PcpPinRequest {
                    protocol: 17,
                    internal_ip: v4(100, 64, 0, 10),
                    internal_port: 5060,
                    routing_scope: 0,
                    remote: None,
                    suggested_ip: Some(v4(203, 0, 113, 1)),
                    suggested_port: 40005,
                    prefer_failure: true,
                    lifetime_ns: 300 * 1_000_000_000,
                    nonce: nonce1,
                    opcode: 1,
                    filters: vec![],
                },
                t0,
            )
            .expect("pin should succeed");
        assert_eq!(grant.translated_port, 40005);
        assert!(grant.created);
        assert!(alloc.has_pcp_pins());
        assert_eq!(alloc.pcp_pinned_count(), 1);

        // Cross-AF suggestion must fail closed.
        let cross_af = alloc
            .pin_pcp_mapping(
                &pool_ips,
                &PcpPinRequest {
                    protocol: 17,
                    internal_ip: v6("2001:db8::1"),
                    internal_port: 5060,
                    routing_scope: 0,
                    remote: None,
                    suggested_ip: Some(v4(203, 0, 113, 1)),
                    suggested_port: 40006,
                    prefer_failure: true,
                    lifetime_ns: 300 * 1_000_000_000,
                    nonce: nonce2,
                    opcode: 1,
                    filters: vec![],
                },
                t0,
            )
            .unwrap_err();
        assert_eq!(cross_af, PcpPinError::CannotProvideExternal);

        // Second subscriber requesting the same port with PREFER_FAILURE fails
        // atomically without occupying any port or adding any lease.
        let err = alloc
            .pin_pcp_mapping(
                &pool_ips,
                &PcpPinRequest {
                    protocol: 17,
                    internal_ip: v4(100, 64, 0, 11),
                    internal_port: 5060,
                    routing_scope: 0,
                    remote: None,
                    suggested_ip: Some(v4(203, 0, 113, 1)),
                    suggested_port: 40005,
                    prefer_failure: true,
                    lifetime_ns: 300 * 1_000_000_000,
                    nonce: nonce2,
                    opcode: 1,
                    filters: vec![],
                },
                t0,
            )
            .unwrap_err();
        assert_eq!(err, PcpPinError::CannotProvideExternal);
        assert_eq!(alloc.pcp_pinned_count(), 1);
        assert_eq!(alloc.debug_occupied_count(), 1);

        // Unpin frees port and stamps small-pool UDP quarantine (#18713).
        let key = PersistentSourceKey {
            protocol: 17,
            src_ip: v4(100, 64, 0, 10),
            src_port: 5060,
            routing_scope: 0,
            remote: None,
        };
        assert!(!alloc.unpin_pcp_mapping(key, Some(nonce2), t0 + 1));
        assert!(alloc.unpin_pcp_mapping(key, Some(nonce1), t0 + 1));
        assert!(!alloc.has_pcp_pins());
        assert_eq!(alloc.debug_occupied_count(), 0);

        // Immediate PREFER_FAILURE reuse of the just-freed small-pool UDP port
        // is rejected while quarantined, and succeeds once quarantine expires.
        let quarantined = alloc
            .pin_pcp_mapping(
                &pool_ips,
                &PcpPinRequest {
                    protocol: 17,
                    internal_ip: v4(100, 64, 0, 12),
                    internal_port: 5061,
                    routing_scope: 0,
                    remote: None,
                    suggested_ip: Some(v4(203, 0, 113, 1)),
                    suggested_port: 40005,
                    prefer_failure: true,
                    lifetime_ns: 300 * 1_000_000_000,
                    nonce: nonce2,
                    opcode: 1,
                    filters: vec![],
                },
                t0 + 2,
            )
            .unwrap_err();
        assert_eq!(quarantined, PcpPinError::CannotProvideExternal);

        let after_hold = alloc
            .pin_pcp_mapping(
                &pool_ips,
                &PcpPinRequest {
                    protocol: 17,
                    internal_ip: v4(100, 64, 0, 12),
                    internal_port: 5061,
                    routing_scope: 0,
                    remote: None,
                    suggested_ip: Some(v4(203, 0, 113, 1)),
                    suggested_port: 40005,
                    prefer_failure: true,
                    lifetime_ns: 300 * 1_000_000_000,
                    nonce: nonce2,
                    opcode: 1,
                    filters: vec![],
                },
                t0 + 61 * 1_000_000_000,
            )
            .expect("pin after quarantine window");
        assert_eq!(after_hold.translated_port, 40005);
    }

    #[test]
    fn pcp_outbound_reuse_on_dynamic_pool_and_expiry_blocks_new_inbound() {
        let alloc = PortAllocator::new(1, 40000, 40010);
        let pool_v4 = [Ipv4Addr::new(203, 0, 113, 7)];
        let pool_ips = vec![IpAddr::V4(pool_v4[0])];
        let nonce = [0x55; 12];
        let t0 = 5_000_000_000u64;
        let lt_ns = 120 * 1_000_000_000u64;

        let grant = alloc
            .pin_pcp_mapping(
                &pool_ips,
                &PcpPinRequest {
                    protocol: 17,
                    internal_ip: v4(100, 64, 0, 50),
                    internal_port: 5000,
                    routing_scope: 0,
                    remote: None,
                    suggested_ip: Some(v4(203, 0, 113, 7)),
                    suggested_port: 40009,
                    prefer_failure: true,
                    lifetime_ns: lt_ns,
                    nonce,
                    opcode: 1,
                    filters: vec![],
                },
                t0,
            )
            .expect("pin");
        assert_eq!(grant.translated_port, 40009);

        // Outbound SNAT on a NON-persistent-nat pool (`persistent_nat = false`)
        // MUST reuse the PCP-pinned external IP:port!
        let flow = SourceNatFlowKey {
            protocol: 17,
            src_ip: v4(100, 64, 0, 50),
            src_port: 5000,
            dst_ip: v4(198, 51, 100, 9),
            dst_port: 53,
            routing_scope: 0,
        };
        let out = alloc
            .allocate_translation(
                flow,
                PoolAddressFamily::V4(&pool_v4),
                0,
                false,
                false, // NOT persistent_nat!
                PersistentNatPermit::AnyRemoteHost,
                0,
                0,
                t0 + 1_000,
                NatHolder::Worker(0),
                0,
            )
            .expect("outbound dynamic SNAT should reuse PCP pin");
        assert_eq!(out.ip, v4(203, 0, 113, 7));
        assert_eq!(out.port, 40009);

        // Even while that outbound flow is still live (`active_flows == 1`),
        // NEW inbound admissions MUST be rejected once `meta.expires_at_ns <= now_ns`!
        assert_eq!(
            alloc.persistent_inbound_lookup(
                17,
                v4(203, 0, 113, 7),
                40009,
                v4(198, 51, 100, 88),
                4444,
                t0 + lt_ns + 1,
                "trust",
                "untrust",
            ),
            PersistentInbound::Miss
        );
    }

    #[test]
    fn pcp_filter_ha_no_echo_8121_isolation_and_reseed_carry() {
        let active = PortAllocator::new(1, 40000, 40010);
        let standby = PortAllocator::new(1, 40000, 40010);
        let pool_ips = vec![v4(203, 0, 113, 5)];
        let nonce = [0xab; 12];
        let t0 = 10_000_000_000u64;

        let filter = PcpFilter {
            remote_ip: v4(198, 51, 100, 0),
            prefix_len: 24,
            remote_port: 443,
        };

        let grant = active
            .pin_pcp_mapping_scoped(
                &pool_ips,
                &PcpPinRequest {
                    protocol: 6,
                    internal_ip: v4(100, 64, 1, 20),
                    internal_port: 8443,
                    routing_scope: 0,
                    remote: None,
                    suggested_ip: Some(v4(203, 0, 113, 5)),
                    suggested_port: 40008,
                    prefer_failure: true,
                    lifetime_ns: 600 * 1_000_000_000,
                    nonce,
                    opcode: 1,
                    filters: vec![filter],
                },
                t0,
                None,
                Some("untrust".to_string()),
                None,
                None,
            )
            .expect("pin with filter");
        assert_eq!(grant.translated_port, 40008);

        // #8121 idle-lease export MUST exclude PCP-pinned leases.
        assert!(active.export_idle_leases(t0 + 1_000).is_empty());

        // Matching zone & filter -> Permitted; wrong external zone -> Miss.
        assert!(matches!(
            active.persistent_inbound_lookup(
                6,
                v4(203, 0, 113, 5),
                40008,
                v4(198, 51, 100, 42),
                443,
                t0 + 1_000,
                "trust",
                "untrust",
            ),
            PersistentInbound::Permitted {
                internal_ip,
                internal_port: 8443,
                ..
            } if internal_ip == v4(100, 64, 1, 20)
        ));
        assert_eq!(
            active.persistent_inbound_lookup(
                6,
                v4(203, 0, 113, 5),
                40008,
                v4(198, 51, 100, 42),
                443,
                t0 + 1_000,
                "trust",
                "dmz",
            ),
            PersistentInbound::Miss
        );

        // HA export -> standby import marks imported=true (#10789-F4 no-echo!).
        let exported = active.export_pcp_leases(t0 + 10_000_000_000);
        assert_eq!(exported.len(), 1);
        let standby_t = 999_000_000_000u64;
        standby
            .import_pcp_lease(&pool_ips, &exported[0], standby_t)
            .expect("standby import");
        // Standby MUST NOT echo imported PCP lease back until promoted!
        assert!(standby.export_pcp_leases(standby_t + 1_000).is_empty());
        standby.promote_imported_persistent_leases();
        assert_eq!(standby.export_pcp_leases(standby_t + 1_000).len(), 1);

        // Pool reload (`reseed_retained_from`) carries idle PCP pins & FILTERs!
        let next_gen = PortAllocator::new(1, 40000, 40020);
        let mut index_map = FxHashMap::default();
        index_map.insert(0usize, 0usize);
        let outcome = next_gen.reseed_retained_from(&active, &index_map, t0 + 2_000);
        assert_eq!(outcome.dropped_persistent_on_retained, 0);
        assert!(next_gen.has_pcp_pins());
        assert_eq!(next_gen.pcp_pinned_count(), 1);
        assert!(matches!(
            next_gen.persistent_inbound_lookup(
                6,
                v4(203, 0, 113, 5),
                40008,
                v4(198, 51, 100, 55),
                443,
                t0 + 3_000,
                "trust",
                "untrust",
            ),
            PersistentInbound::Permitted {
                internal_port: 8443,
                ..
            }
        ));
        assert_eq!(
            next_gen.persistent_inbound_lookup(
                6,
                v4(203, 0, 113, 5),
                40008,
                v4(198, 51, 101, 55),
                443,
                t0 + 3_000,
                "trust",
                "untrust",
            ),
            PersistentInbound::Denied
        );
    }

    #[test]
    fn pcp_first_flow_rollback_preserves_pin_and_clear_syncs_count() {
        let alloc = PortAllocator::new(1, 40000, 40020);
        let pool_ips = [v4(203, 0, 113, 9)];
        let pool_v4 = [Ipv4Addr::new(203, 0, 113, 9)];
        let t0 = 1_000_000_000u64;

        let grant = alloc
            .pin_pcp_mapping(
                &pool_ips,
                &PcpPinRequest {
                    protocol: 17,
                    internal_ip: v4(100, 64, 0, 77),
                    internal_port: 6000,
                    routing_scope: 0,
                    remote: None,
                    suggested_ip: Some(v4(203, 0, 113, 9)),
                    suggested_port: 40011,
                    prefer_failure: true,
                    lifetime_ns: 120 * 1_000_000_000u64,
                    nonce: [0x5a; 12],
                    opcode: 1,
                    filters: Vec::new(),
                },
                t0,
            )
            .expect("pin should succeed");
        assert_eq!(grant.translated_port, 40011);
        assert_eq!(alloc.pcp_pinned_count(), 1);

        // First outbound flow joins the PCP pin without ever completing,
        // then rolls back via release_flow. The PCP pin MUST remain alive!
        let flow = SourceNatFlowKey {
            protocol: 17,
            src_ip: v4(100, 64, 0, 77),
            src_port: 6000,
            dst_ip: v4(198, 51, 100, 1),
            dst_port: 53,
            routing_scope: 0,
        };
        let out = alloc
            .allocate_translation(
                flow,
                PoolAddressFamily::V4(&pool_v4),
                0,
                false,
                false,
                PersistentNatPermit::AnyRemoteHost,
                0,
                0,
                t0 + 1_000,
                NatHolder::Worker(0),
                0,
            )
            .expect("outbound reuse of PCP pin");
        assert_eq!(out.port, 40011);
        assert!(alloc.release_flow(flow, out, t0 + 2_000, NatHolder::Worker(0)));

        // Pin must survive first-flow rollback and remain inbound-reachable.
        assert!(alloc.has_pcp_pins());
        assert_eq!(alloc.pcp_pinned_count(), 1);
        assert!(matches!(
            alloc.persistent_inbound_lookup(
                17,
                v4(203, 0, 113, 9),
                40011,
                v4(198, 51, 100, 2),
                12345,
                t0 + 3_000,
                "trust",
                "untrust",
            ),
            PersistentInbound::Permitted {
                internal_port: 6000,
                ..
            }
        ));

        // Explicit pool clear must drop the pin and sync pcp_pinned_count to 0.
        assert_eq!(alloc.clear_persistent_leases(t0 + 4_000), 1);
        assert!(!alloc.has_pcp_pins());
        assert_eq!(alloc.pcp_pinned_count(), 0);
    }

    #[test]
    fn pcp_peer_distinct_remotes_and_map_coexist_with_independent_lifecycle_19733() {
        let alloc = PortAllocator::new(1, 40000, 40020);
        let pool_v4 = [Ipv4Addr::new(203, 0, 113, 10)];
        let pool_ips = vec![IpAddr::V4(pool_v4[0])];
        let sub_ip = v4(100, 64, 2, 10);
        let remote1 = (v4(198, 51, 100, 11), 443);
        let remote2 = (v4(198, 51, 100, 22), 8443);
        let nonce1 = [0x11; 12];
        let nonce2 = [0x22; 12];
        let nonce_map = [0x33; 12];
        let t0 = 10_000_000_000u64;

        let g1 = alloc
            .pin_pcp_mapping(
                &pool_ips,
                &PcpPinRequest {
                    protocol: 17,
                    internal_ip: sub_ip,
                    internal_port: 5060,
                    routing_scope: 0,
                    remote: Some(remote1),
                    suggested_ip: None,
                    suggested_port: 0,
                    prefer_failure: false,
                    lifetime_ns: 300 * 1_000_000_000,
                    nonce: nonce1,
                    opcode: 2,
                    filters: vec![PcpFilter {
                        remote_ip: remote1.0,
                        prefix_len: 32,
                        remote_port: remote1.1,
                    }],
                },
                t0,
            )
            .expect("first PEER pin");

        // Second PEER from the SAME internal socket to a DIFFERENT remote with a
        // DIFFERENT nonce MUST succeed and get an independent external port (#19733).
        let g2 = alloc
            .pin_pcp_mapping(
                &pool_ips,
                &PcpPinRequest {
                    protocol: 17,
                    internal_ip: sub_ip,
                    internal_port: 5060,
                    routing_scope: 0,
                    remote: Some(remote2),
                    suggested_ip: None,
                    suggested_port: 0,
                    prefer_failure: false,
                    lifetime_ns: 300 * 1_000_000_000,
                    nonce: nonce2,
                    opcode: 2,
                    filters: vec![PcpFilter {
                        remote_ip: remote2.0,
                        prefix_len: 32,
                        remote_port: remote2.1,
                    }],
                },
                t0 + 1,
            )
            .expect("second PEER pin to distinct remote must succeed");
        assert_ne!(g1.translated_port, g2.translated_port);

        // A MAP pin on the same internal socket also coexists independently.
        let g_map = alloc
            .pin_pcp_mapping(
                &pool_ips,
                &PcpPinRequest {
                    protocol: 17,
                    internal_ip: sub_ip,
                    internal_port: 5060,
                    routing_scope: 0,
                    remote: None,
                    suggested_ip: None,
                    suggested_port: 0,
                    prefer_failure: false,
                    lifetime_ns: 300 * 1_000_000_000,
                    nonce: nonce_map,
                    opcode: 1,
                    filters: vec![],
                },
                t0 + 2,
            )
            .expect("MAP pin must coexist with PEER pins");
        assert_ne!(g_map.translated_port, g1.translated_port);
        assert_ne!(g_map.translated_port, g2.translated_port);
        assert_eq!(alloc.pcp_pinned_count(), 3);

        // Same-remote renewal is idempotent; wrong nonce for same remote fails AlreadyPinned.
        let g1_renew = alloc
            .pin_pcp_mapping(
                &pool_ips,
                &PcpPinRequest {
                    protocol: 17,
                    internal_ip: sub_ip,
                    internal_port: 5060,
                    routing_scope: 0,
                    remote: Some(remote1),
                    suggested_ip: Some(g1.translated_ip),
                    suggested_port: g1.translated_port,
                    prefer_failure: true,
                    lifetime_ns: 600 * 1_000_000_000,
                    nonce: nonce1,
                    opcode: 2,
                    filters: vec![PcpFilter {
                        remote_ip: remote1.0,
                        prefix_len: 32,
                        remote_port: remote1.1,
                    }],
                },
                t0 + 3,
            )
            .expect("same-remote renewal");
        assert!(!g1_renew.created);
        assert_eq!(g1_renew.translated_port, g1.translated_port);

        let wrong_nonce = alloc
            .pin_pcp_mapping(
                &pool_ips,
                &PcpPinRequest {
                    protocol: 17,
                    internal_ip: sub_ip,
                    internal_port: 5060,
                    routing_scope: 0,
                    remote: Some(remote1),
                    suggested_ip: None,
                    suggested_port: 0,
                    prefer_failure: false,
                    lifetime_ns: 300 * 1_000_000_000,
                    nonce: nonce2,
                    opcode: 2,
                    filters: vec![],
                },
                t0 + 4,
            )
            .unwrap_err();
        assert_eq!(wrong_nonce, PcpPinError::AlreadyPinned);

        // Outbound reuse picks exact PEER grant for remote1/remote2 and MAP for remote3.
        let out1 = alloc
            .allocate_translation(
                SourceNatFlowKey {
                    protocol: 17,
                    src_ip: sub_ip,
                    src_port: 5060,
                    dst_ip: remote1.0,
                    dst_port: remote1.1,
                    routing_scope: 0,
                },
                PoolAddressFamily::V4(&pool_v4),
                0,
                false,
                false,
                PersistentNatPermit::AnyRemoteHost,
                0,
                0,
                t0 + 5,
                NatHolder::Worker(0),
                0,
            )
            .expect("outbound to remote1");
        assert_eq!(out1.port, g1.translated_port);

        let out2 = alloc
            .allocate_translation(
                SourceNatFlowKey {
                    protocol: 17,
                    src_ip: sub_ip,
                    src_port: 5060,
                    dst_ip: remote2.0,
                    dst_port: remote2.1,
                    routing_scope: 0,
                },
                PoolAddressFamily::V4(&pool_v4),
                0,
                false,
                false,
                PersistentNatPermit::AnyRemoteHost,
                0,
                0,
                t0 + 6,
                NatHolder::Worker(0),
                0,
            )
            .expect("outbound to remote2");
        assert_eq!(out2.port, g2.translated_port);

        let out_other = alloc
            .allocate_translation(
                SourceNatFlowKey {
                    protocol: 17,
                    src_ip: sub_ip,
                    src_port: 5060,
                    dst_ip: v4(198, 51, 100, 99),
                    dst_port: 9999,
                    routing_scope: 0,
                },
                PoolAddressFamily::V4(&pool_v4),
                0,
                false,
                false,
                PersistentNatPermit::AnyRemoteHost,
                0,
                0,
                t0 + 7,
                NatHolder::Worker(0),
                0,
            )
            .expect("outbound to other remote uses MAP");
        assert_eq!(out_other.port, g_map.translated_port);

        // Inbound lookup admits each peer on its own external port and denies cross-remote.
        assert!(matches!(
            alloc.persistent_inbound_lookup(
                17,
                g1.translated_ip,
                g1.translated_port,
                remote1.0,
                remote1.1,
                t0 + 8,
                "trust",
                "untrust",
            ),
            PersistentInbound::Permitted {
                internal_port: 5060,
                ..
            }
        ));
        assert_eq!(
            alloc.persistent_inbound_lookup(
                17,
                g1.translated_ip,
                g1.translated_port,
                remote2.0,
                remote2.1,
                t0 + 8,
                "trust",
                "untrust",
            ),
            PersistentInbound::Denied
        );

        // HA export + standby import preserves all 3 distinct leases including remotes.
        let exported = alloc.export_pcp_leases(t0 + 10);
        assert_eq!(exported.len(), 3);
        let standby = PortAllocator::new(1, 40000, 40020);
        for rec in &exported {
            standby
                .import_pcp_lease(&pool_ips, rec, t0 + 10)
                .expect("standby import of PEER/MAP lease");
        }
        assert_eq!(standby.pcp_pinned_count(), 3);

        // Independent unpin of remote1 on standby leaves remote2 and MAP intact.
        let key1 = PersistentSourceKey {
            protocol: 17,
            src_ip: sub_ip,
            src_port: 5060,
            routing_scope: 0,
            remote: Some(remote1),
        };
        assert!(standby.unpin_pcp_mapping(key1, Some(nonce1), t0 + 11));
        assert_eq!(standby.pcp_pinned_count(), 2);
        assert!(matches!(
            standby.persistent_inbound_lookup(
                17,
                g2.translated_ip,
                g2.translated_port,
                remote2.0,
                remote2.1,
                t0 + 12,
                "trust",
                "untrust",
            ),
            PersistentInbound::Permitted {
                internal_port: 5060,
                ..
            }
        ));
    }
}
