//! Native userspace L2 switching, bridge domains, stateless L2 ACLs, and IRB/BVI (#19575).
//!
//! Architecture:
//! - [`fib`]: 64-shard cache-line-padded (`#[repr(align(128))]`) open-addressed
//!   MAC learning table (`ShardedL2Fib`) with seeded shard+slot hashing,
//!   backward-shift deletion, read-lock steady-state refresh debounce, lock-free
//!   exact per-BD dynamic caps, atomic epoch static MAC reconciliation, aging
//!   sweeps, and HA RG purges. [`L2Endpoint`] includes `RemoteVtep` for `#19576`.
//! - [`acl`]: Stateless `firewall family bridge` / `ethernet-switching` filter
//!   compiler & fail-closed evaluator with persistent counters/policers.
//! - [`vlan`]: 802.1Q VLAN push/pop/swap + native-VLAN untagged egress + UMEM/MTU guard.
//! - [`ndp`]: Userspace BVI ARP & IPv6 NDP Neighbor Solicitation responders.
//! - [`forward`]: Bridge-domain ingress switching, hairpin/split-horizon filtering,
//!   bounded BUM flood fan-out (pooled buffers), and IRB/BVI L2<->L3 bridging.

pub(crate) mod acl;
pub(crate) mod build;
pub(crate) mod fib;
pub(crate) mod forward;
pub(crate) mod ndp;
pub(crate) mod vlan;
pub(crate) mod vxlan;
pub(crate) mod vxlan_pmtu;

#[cfg(test)]
mod evpn_local_export_19809_tests;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_c2_l2;
#[cfg(test)]
mod vxlan_tests;

use arc_swap::ArcSwap;
use crate::afxdp::binding_state::BindingLiveState;
use rustc_hash::{FxHashMap, FxHashSet};
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};

pub(crate) use acl::{L2AclCounter, L2AclPolicer, L2AclState, L2PolicerSpec};
pub(crate) use fib::{L2Endpoint, ShardedL2Fib};
pub(crate) use forward::{
    L2DropReason, L2IngressAction, L2TxTarget, L3ToBviAction, evaluate_l2_ingress,
    evaluate_l3_to_bvi_egress,
};
pub(crate) use vlan::L2VlanRewriteAction;

/// Bit 63 in `SharedL2Runtime::ha_state_packed` marks HA cluster mode active.
/// Bits 0..63 mirror active RG IDs `0..62` atomically with zero torn reads.
const HA_STATE_CONFIGURED_BIT: u64 = 1u64 << 63;

/// Per-RG lease mirror for lock-free watchdog-lease-aware HA checks (including RG >= 63).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct L2HaGroupLease {
    pub(crate) active: bool,
    pub(crate) active_until_secs: u64,
}

impl L2HaGroupLease {
    #[inline]
    pub(crate) fn is_forwarding_active(self, now_secs: u64) -> bool {
        self.active && self.active_until_secs != 0 && now_secs <= self.active_until_secs
    }
}

/// Wire-ready snapshot of aggregate L2 dataplane counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct L2StatsSnapshot {
    pub(crate) known_unicast: u64,
    pub(crate) flooded: u64,
    pub(crate) flood_copies: u64,
    pub(crate) flood_capped: u64,
    pub(crate) hairpin_dropped: u64,
    pub(crate) split_horizon_dropped: u64,
    pub(crate) no_members_dropped: u64,
    pub(crate) learned: u64,
    pub(crate) moved: u64,
    pub(crate) aged: u64,
    pub(crate) learn_full: u64,
    pub(crate) acl_dropped: u64,
    pub(crate) acl_policed_dropped: u64,
    pub(crate) ha_inactive_dropped: u64,
    pub(crate) vlan_rewrite_errors: u64,
    pub(crate) mtu_dropped: u64,
    pub(crate) bvi_punt: u64,
    pub(crate) bvi_inject: u64,
    pub(crate) bvi_arp_replied: u64,
}

/// #20413: Number of cache-line-aligned per-worker L2 stat shards.
pub(crate) const L2_STATS_SHARDS: usize = 64;

static NEXT_L2_STATS_SHARD: AtomicUsize = AtomicUsize::new(0);
thread_local! {
    static L2_STATS_SHARD_IDX: usize =
        NEXT_L2_STATS_SHARD.fetch_add(1, Ordering::Relaxed) & (L2_STATS_SHARDS - 1);
}

/// One worker-private cache-line-aligned counter shard (eliminates cross-core MESI RFO bouncing).
#[repr(align(64))]
#[derive(Debug, Default)]
pub(crate) struct L2StatsShard {
    pub(crate) known_unicast: AtomicU64,
    pub(crate) flooded: AtomicU64,
    pub(crate) flood_copies: AtomicU64,
    pub(crate) flood_capped: AtomicU64,
    pub(crate) hairpin_dropped: AtomicU64,
    pub(crate) split_horizon_dropped: AtomicU64,
    pub(crate) no_members_dropped: AtomicU64,
    pub(crate) learned: AtomicU64,
    pub(crate) moved: AtomicU64,
    pub(crate) aged: AtomicU64,
    pub(crate) learn_full: AtomicU64,
    pub(crate) acl_dropped: AtomicU64,
    pub(crate) acl_policed_dropped: AtomicU64,
    pub(crate) ha_inactive_dropped: AtomicU64,
    pub(crate) vlan_rewrite_errors: AtomicU64,
    pub(crate) mtu_dropped: AtomicU64,
    pub(crate) bvi_punt: AtomicU64,
    pub(crate) bvi_inject: AtomicU64,
    pub(crate) bvi_arp_replied: AtomicU64,
}

const _: () = assert!(std::mem::align_of::<L2StatsShard>() >= 64);
const _: () = assert!(std::mem::size_of::<L2StatsShard>() % 64 == 0);

/// Per-worker sharded lock-free L2 dataplane counters (#20413).
/// Hot-path updates touch only the calling thread's 64-byte-aligned shard;
/// cold status/metrics scrapes sum across all shards with zero drift.
#[derive(Debug)]
pub(crate) struct L2AtomicStats {
    shards: Box<[L2StatsShard; L2_STATS_SHARDS]>,
}

impl Default for L2AtomicStats {
    fn default() -> Self {
        let mut vec = Vec::with_capacity(L2_STATS_SHARDS);
        for _ in 0..L2_STATS_SHARDS {
            vec.push(L2StatsShard::default());
        }
        Self {
            shards: vec
                .into_boxed_slice()
                .try_into()
                .expect("exact L2_STATS_SHARDS length"),
        }
    }
}

impl L2AtomicStats {
    #[inline(always)]
    pub(crate) fn local(&self) -> &L2StatsShard {
        let idx = L2_STATS_SHARD_IDX.with(|&i| i);
        &self.shards[idx]
    }

    #[cfg(test)]
    pub(crate) fn current_thread_shard_index() -> usize {
        L2_STATS_SHARD_IDX.with(|&i| i)
    }

    #[inline]
    pub(crate) fn snapshot(&self) -> L2StatsSnapshot {
        let mut out = L2StatsSnapshot::default();
        for s in self.shards.iter() {
            out.known_unicast += s.known_unicast.load(Ordering::Relaxed);
            out.flooded += s.flooded.load(Ordering::Relaxed);
            out.flood_copies += s.flood_copies.load(Ordering::Relaxed);
            out.flood_capped += s.flood_capped.load(Ordering::Relaxed);
            out.hairpin_dropped += s.hairpin_dropped.load(Ordering::Relaxed);
            out.split_horizon_dropped += s.split_horizon_dropped.load(Ordering::Relaxed);
            out.no_members_dropped += s.no_members_dropped.load(Ordering::Relaxed);
            out.learned += s.learned.load(Ordering::Relaxed);
            out.moved += s.moved.load(Ordering::Relaxed);
            out.aged += s.aged.load(Ordering::Relaxed);
            out.learn_full += s.learn_full.load(Ordering::Relaxed);
            out.acl_dropped += s.acl_dropped.load(Ordering::Relaxed);
            out.acl_policed_dropped += s.acl_policed_dropped.load(Ordering::Relaxed);
            out.ha_inactive_dropped += s.ha_inactive_dropped.load(Ordering::Relaxed);
            out.vlan_rewrite_errors += s.vlan_rewrite_errors.load(Ordering::Relaxed);
            out.mtu_dropped += s.mtu_dropped.load(Ordering::Relaxed);
            out.bvi_punt += s.bvi_punt.load(Ordering::Relaxed);
            out.bvi_inject += s.bvi_inject.load(Ordering::Relaxed);
            out.bvi_arp_replied += s.bvi_arp_replied.load(Ordering::Relaxed);
        }
        out
    }

    #[inline]
    pub(crate) fn inc_drop(&self, reason: L2DropReason) {
        let s = self.local();
        match reason {
            L2DropReason::Hairpin => {
                s.hairpin_dropped.fetch_add(1, Ordering::Relaxed);
            }
            L2DropReason::SplitHorizon => {
                s.split_horizon_dropped.fetch_add(1, Ordering::Relaxed);
            }
            L2DropReason::NoMembers => {
                s.no_members_dropped.fetch_add(1, Ordering::Relaxed);
            }
            L2DropReason::AclDiscard => {
                s.acl_dropped.fetch_add(1, Ordering::Relaxed);
            }
            L2DropReason::AclPolicer => {
                s.acl_policed_dropped.fetch_add(1, Ordering::Relaxed);
            }
            L2DropReason::HaInactive => {
                s.ha_inactive_dropped.fetch_add(1, Ordering::Relaxed);
            }
            L2DropReason::VlanRewrite | L2DropReason::Malformed => {
                s.vlan_rewrite_errors.fetch_add(1, Ordering::Relaxed);
            }
            L2DropReason::MtuExceeded => {
                s.mtu_dropped.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

/// Ingress classification key for bridged ports: `(bind_ifindex, outer_vlan_id)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct L2IngressKey {
    pub(crate) bind_ifindex: i32,
    pub(crate) vlan_id: u16,
}

/// One member port in a bridge domain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct L2MemberRuntime {
    pub(crate) name: String,
    pub(crate) ifindex: i32,
    pub(crate) bind_ifindex: i32,
    /// Configured wire VLAN ID (0 = untagged / access port).
    pub(crate) vlan_id: u16,
    /// Native VLAN ID on a trunk port (0 = none).
    pub(crate) native_vlan_id: u16,
    /// Effective egress MTU (L3 payload bytes; 0 defaults to 1500).
    pub(crate) mtu: usize,
    /// Redundancy group ID (0 = standalone / always active; >0 = gated by HA).
    pub(crate) redundancy_group: i32,
    /// Split-horizon group (0 = local port; >0 = suppress forwarding within group).
    pub(crate) split_horizon_group: u16,
    /// Explicit egress VLAN rewrite action (default derived from `vlan_id` & `native_vlan_id`).
    pub(crate) egress_vlan_rewrite: L2VlanRewriteAction,
    /// Optional per-member L2 ingress filter index into `L2AclState::filters`.
    pub(crate) filter_input: Option<usize>,
    /// Optional per-member L2 egress filter index into `L2AclState::filters`.
    pub(crate) filter_output: Option<usize>,
    /// Admin/link operational usability.
    pub(crate) link_up: bool,
    /// Future `#19576` VXLAN remote VTEP descriptor (None for local ports).
    pub(crate) remote_vtep: Option<(u32, IpAddr)>,
}

impl L2MemberRuntime {
    #[inline]
    pub(crate) fn effective_mtu(&self) -> usize {
        if self.mtu > 0 { self.mtu } else { 1500 }
    }

    #[inline]
    pub(crate) fn to_endpoint(&self) -> L2Endpoint {
        if let Some((vni, vtep_ip)) = self.remote_vtep {
            L2Endpoint::RemoteVtep {
                vni,
                vtep_ip,
                split_horizon_group: self.split_horizon_group,
                redundancy_group: self.redundancy_group,
            }
        } else {
            L2Endpoint::LocalPort {
                ifindex: self.ifindex,
                bind_ifindex: self.bind_ifindex,
                vlan_id: self.vlan_id,
                redundancy_group: self.redundancy_group,
                split_horizon_group: self.split_horizon_group,
            }
        }
    }

    /// Effective domain VLAN identity of this member for multi-VLAN bridge-domain
    /// FDB/BUM isolation (#20028).
    #[inline]
    pub(crate) fn effective_vlan_id(&self, ingress_vlan_id: u16) -> u16 {
        if self.vlan_id != 0 {
            self.vlan_id
        } else if self.native_vlan_id != 0 {
            self.native_vlan_id
        } else {
            ingress_vlan_id
        }
    }

    /// True iff this member participates in BUM flooding for `vid` inside a
    /// multi-VLAN bridge domain (#20028).
    #[inline]
    pub(crate) fn participates_in_vlan(&self, vid: u16) -> bool {
        if vid == 0 {
            return true;
        }
        self.vlan_id == vid || (self.vlan_id == 0 && self.native_vlan_id == vid)
    }
}

/// One VRRP virtual router attached to a bridge domain's IRB/BVI gateway (#20934).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct L2BviVrrpGroup {
    pub(crate) is_v6: bool,
    pub(crate) active: bool,
    pub(crate) vmac: [u8; 6],
    pub(crate) ipv4_addrs: Vec<Ipv4Addr>,
    pub(crate) ipv6_addrs: Vec<Ipv6Addr>,
}

impl L2BviVrrpGroup {
    /// RFC 3768 / RFC 5798 / RFC 9568 virtual router MAC:
    /// `00:00:5e:00:01:<vrid>` (IPv4) or `00:00:5e:00:02:<vrid>` (IPv6).
    #[inline]
    pub(crate) fn rfc_vmac(is_v6: bool, vrid: u8) -> [u8; 6] {
        [0x00, 0x00, 0x5e, 0x00, if is_v6 { 0x02 } else { 0x01 }, vrid]
    }

    /// RFC 9568 §5.2.9 link-local address derived from the IPv6 virtual router MAC.
    #[inline]
    pub(crate) fn rfc_v6_link_local(vrid: u8) -> Ipv6Addr {
        Ipv6Addr::from([
            0xfe, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x5e, 0xff, 0xfe, 0x00,
            0x02, vrid,
        ])
    }
}

/// Bridge Virtual Interface (IRB) binding attached to a bridge domain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct L2BviRuntime {
    pub(crate) irb_name: String,
    pub(crate) irb_ifindex: i32,
    pub(crate) bd_id: u16,
    pub(crate) mac: [u8; 6],
    pub(crate) ipv4_addrs: Vec<Ipv4Addr>,
    pub(crate) ipv6_addrs: Vec<Ipv6Addr>,
    pub(crate) redundancy_group: i32,
    pub(crate) vrrp_groups: Vec<L2BviVrrpGroup>,
}

impl L2BviRuntime {
    /// Reports whether `dst_mac` matches `self.mac` or any Active VRRP virtual MAC (#20934).
    #[inline]
    pub(crate) fn matches_gateway_mac(&self, dst_mac: [u8; 6]) -> bool {
        if dst_mac == self.mac {
            return true;
        }
        if self.vrrp_groups.is_empty() {
            return false;
        }
        self.vrrp_groups
            .iter()
            .any(|vg| vg.active && vg.vmac == dst_mac)
    }

    /// Returns the source/sender MAC to use when answering an ARP Request for
    /// `target_ip` on this BVI (#20934): an Active IPv4 VRRP group's virtual
    /// MAC wins for its VIPs, an inactive (BACKUP) VRRP group's non-own VIP is
    /// not answered, and the BVI's own IPv4 addresses answer with `self.mac`.
    #[inline]
    pub(crate) fn arp_reply_mac_for_v4(&self, target_ip: Ipv4Addr) -> Option<[u8; 6]> {
        for vg in &self.vrrp_groups {
            if !vg.is_v6 && vg.ipv4_addrs.contains(&target_ip) {
                if vg.active {
                    return Some(vg.vmac);
                }
                return None;
            }
        }
        if self.ipv4_addrs.contains(&target_ip) {
            return Some(self.mac);
        }
        None
    }

    /// Returns the source/TLLADDR MAC to use when answering an IPv6 Neighbor
    /// Solicitation for `target_ip` on this BVI (#20934).
    #[inline]
    pub(crate) fn ndp_reply_mac_for_v6(&self, target_ip: Ipv6Addr) -> Option<[u8; 6]> {
        for vg in &self.vrrp_groups {
            if vg.is_v6 && vg.ipv6_addrs.contains(&target_ip) {
                if vg.active {
                    return Some(vg.vmac);
                }
                return None;
            }
        }
        if self.ipv6_addrs.contains(&target_ip) {
            return Some(self.mac);
        }
        None
    }
}

/// Static MAC entry configured on a bridge domain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct L2StaticMacRuntime {
    pub(crate) mac: [u8; 6],
    pub(crate) vlan_id: u16,
    pub(crate) endpoint: L2Endpoint,
    pub(crate) member_name: String,
}

/// Compiled runtime configuration for a single bridge domain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct BridgeDomainRuntime {
    pub(crate) bd_id: u16,
    pub(crate) name: String,
    pub(crate) vlan_ids: Vec<u16>,
    pub(crate) mac_aging_ns: u64,
    pub(crate) mac_table_size: usize,
    pub(crate) members: Vec<L2MemberRuntime>,
    pub(crate) bvi: Option<L2BviRuntime>,
    pub(crate) static_macs: Vec<L2StaticMacRuntime>,
    pub(crate) filter_input: Option<usize>,
    pub(crate) filter_output: Option<usize>,
    pub(crate) vxlan: Option<vxlan::VxlanDomainRuntime>,
}

impl BridgeDomainRuntime {
    /// True when this bridge domain carries multiple distinct VLANs (`vlan-id-list`
    /// with > 1 VID), requiring per-VLAN FDB and BUM flood isolation (#20028).
    #[inline]
    pub(crate) fn is_multi_vlan(&self) -> bool {
        self.vlan_ids.len() > 1
    }
    #[inline]
    pub(crate) fn find_member_by_endpoint(&self, ep: L2Endpoint) -> Option<&L2MemberRuntime> {
        match ep {
            L2Endpoint::LocalPort {
                ifindex,
                bind_ifindex,
                vlan_id,
                ..
            } => self.members.iter().find(|m| {
                m.remote_vtep.is_none()
                    && m.ifindex == ifindex
                    && m.bind_ifindex == bind_ifindex
                    && m.vlan_id == vlan_id
            }),
            L2Endpoint::RemoteVtep { vni, vtep_ip, .. } => self
                .members
                .iter()
                .find(|m| m.remote_vtep == Some((vni, vtep_ip))),
            L2Endpoint::Bvi { .. } => None,
        }
    }
}

/// Resolved ingress binding: `(bd_idx, member_idx)` into `L2State::domains`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct L2IngressBinding {
    pub(crate) bd_idx: u16,
    pub(crate) member_idx: u16,
}

/// Immutable per-snapshot L2 state held inside `ForwardingState`.
#[derive(Clone, Debug, Default)]
pub(crate) struct L2State {
    /// Fast-path gate: false when zero bridge domains are configured.
    pub(crate) has_bridge_domains: bool,
    /// Dense bridge-domain table; each domain carries a stable monotonic `bd_id`.
    pub(crate) domains: Vec<BridgeDomainRuntime>,
    /// Lookup from bridge domain name -> dense index in `domains`.
    pub(crate) domain_by_name: FxHashMap<String, u16>,
    /// Lookup from stable `bd_id` -> dense index in `domains`.
    pub(crate) domain_by_id: FxHashMap<u16, u16>,
    /// Set of physical/bind ifindexes participating in at least one bridge domain.
    pub(crate) bridge_bind_ifindexes: FxHashSet<i32>,
    /// Ingress classification map: `(bind_ifindex, outer_vlan_id)` -> `(bd_idx, member_idx)`.
    pub(crate) ingress_map: FxHashMap<L2IngressKey, L2IngressBinding>,
    /// Reverse lookup from IRB logical ifindex -> dense `bd_idx` (for L3 -> BVI egress).
    pub(crate) bvi_by_ifindex: FxHashMap<i32, u16>,
    /// Lookup from logical member ifindex -> member name (for display/status).
    pub(crate) member_name_by_ifindex: FxHashMap<i32, String>,
    /// Compiled stateless L2 ACL filters (`firewall family bridge` / `ethernet-switching`).
    pub(crate) acls: L2AclState,
    /// Compiled VXLAN overlay lookup tables (`#19576`).
    pub(crate) vxlan: vxlan::VxlanState,
}

impl L2State {
    #[inline]
    pub(crate) fn is_bridge_port(&self, bind_ifindex: i32) -> bool {
        self.has_bridge_domains && self.bridge_bind_ifindexes.contains(&bind_ifindex)
    }

    #[inline]
    pub(crate) fn lookup_ingress(
        &self,
        bind_ifindex: i32,
        vlan_id: u16,
    ) -> Option<(&BridgeDomainRuntime, &L2MemberRuntime)> {
        if !self.has_bridge_domains {
            return None;
        }
        let binding = self.ingress_map.get(&L2IngressKey {
            bind_ifindex,
            vlan_id,
        })?;
        let bd = self.domains.get(binding.bd_idx as usize)?;
        let member = bd.members.get(binding.member_idx as usize)?;
        Some((bd, member))
    }

    #[inline]
    pub(crate) fn lookup_bvi(
        &self,
        irb_ifindex: i32,
    ) -> Option<(&BridgeDomainRuntime, &L2BviRuntime)> {
        if !self.has_bridge_domains {
            return None;
        }
        let &bd_idx = self.bvi_by_ifindex.get(&irb_ifindex)?;
        let bd = self.domains.get(bd_idx as usize)?;
        let bvi = bd.bvi.as_ref()?;
        Some((bd, bvi))
    }

    #[inline]
    pub(crate) fn domain_name(&self, bd_id: u16) -> &str {
        self.domain_by_id
            .get(&bd_id)
            .and_then(|&idx| self.domains.get(idx as usize))
            .map(|d| d.name.as_str())
            .unwrap_or("")
    }

    #[inline]
    pub(crate) fn domain_id_by_name(&self, name: &str) -> Option<u16> {
        let &idx = self.domain_by_name.get(name)?;
        self.domains.get(idx as usize).map(|d| d.bd_id)
    }

    /// Derive a non-colliding BVI MAC folding `(bd_name, first_member_mac)` via
    /// 24-bit folded FNV-1a so two redundant routers with identical bridge-domain
    /// config and different physical port MACs never collide (#20934).
    /// Matches Go `DeriveBridgeDomainBVIMAC` / `DeriveBridgeDomainBVIMACWithSeed` byte-for-byte.
    pub(crate) fn derive_bvi_mac_with_seed(
        bd_name: &str,
        first_member_mac: Option<[u8; 6]>,
    ) -> [u8; 6] {
        let mut h: u32 = 0x811c_9dc5;
        for b in bd_name.as_bytes() {
            h ^= u32::from(*b);
            h = h.wrapping_mul(0x0100_0193);
        }
        if let Some(seed_mac) = first_member_mac {
            h ^= 0xff;
            h = h.wrapping_mul(0x0100_0193);
            for b in seed_mac {
                h ^= u32::from(b);
                h = h.wrapping_mul(0x0100_0193);
            }
        }
        let mut m = (h ^ (h >> 24)) & 0x00ff_ffff;
        if m == 0 {
            m = 1;
        }
        [
            0x02,
            0xbf,
            0xbd,
            ((m >> 16) & 0xff) as u8,
            ((m >> 8) & 0xff) as u8,
            (m & 0xff) as u8,
        ]
    }
}

/// Monotonic bridge-domain name -> stable `bd_id` allocator (never reuses a deleted BD's ID
/// for another surviving BD across config reloads).
#[derive(Debug)]
struct BdIdAllocator {
    name_to_id: FxHashMap<String, u16>,
    next_id: u16,
}

impl Default for BdIdAllocator {
    fn default() -> Self {
        Self {
            name_to_id: FxHashMap::default(),
            next_id: 1,
        }
    }
}

impl BdIdAllocator {
    fn resolve_or_alloc(&mut self, name: &str) -> u16 {
        if let Some(&id) = self.name_to_id.get(name) {
            return id;
        }
        let mut candidate = self.next_id;
        for _ in 0..u16::MAX {
            if candidate == 0 {
                candidate = 1;
            }
            if !self.name_to_id.values().any(|&used| used == candidate) {
                self.next_id = candidate.wrapping_add(1);
                if self.next_id == 0 {
                    self.next_id = 1;
                }
                self.name_to_id.insert(name.to_string(), candidate);
                return candidate;
            }
            candidate = candidate.wrapping_add(1);
        }
        0
    }

    fn prune_except(&mut self, active_names: &[&str]) {
        self.name_to_id
            .retain(|name, _| active_names.iter().any(|&a| a == name.as_str()));
    }
}

/// Shared live L2 runtime owned by the Coordinator and passed by `Arc` to all workers.
/// Survives forwarding-state swaps (FDB, stable BD IDs, ACL counters/policers, HA leases).
pub(crate) struct SharedL2Runtime {
    pub(crate) fib: ShardedL2Fib,
    pub(crate) stats: L2AtomicStats,
    pub(crate) vxlan_stats: vxlan::VxlanAtomicStats,
    pub(crate) evpn_domains: ArcSwap<FxHashMap<u16, Arc<vxlan::EvpnLiveDomain>>>,
    bd_ids: RwLock<BdIdAllocator>,
    acl_counters: RwLock<FxHashMap<(String, String), Arc<L2AclCounter>>>,
    acl_policers: RwLock<FxHashMap<String, (L2PolicerSpec, Arc<L2AclPolicer>)>>,
    /// Single-word atomic HA mirror: bit 63 = HA configured, bits 0..62 = active RGs.
    ha_state_packed: AtomicU64,
    /// Full lease-aware HA RG table (handles watchdog lease expiry and RG IDs >= 63).
    ha_groups: ArcSwap<BTreeMap<i32, L2HaGroupLease>>,
    /// Cross-worker L2 TX lookup: `bind_ifindex -> Arc<BindingLiveState>`.
    tx_targets: ArcSwap<FxHashMap<i32, Arc<BindingLiveState>>>,
    last_sweep_ns: AtomicU64,
}

impl std::fmt::Debug for SharedL2Runtime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SharedL2Runtime")
            .field("stats", &self.stats)
            .field("tx_targets_len", &self.tx_targets.load().len())
            .finish()
    }
}

impl Default for SharedL2Runtime {
    fn default() -> Self {
        Self::new()
    }
}

impl SharedL2Runtime {
    pub(crate) fn new() -> Self {
        Self {
            fib: ShardedL2Fib::new(),
            stats: L2AtomicStats::default(),
            vxlan_stats: vxlan::VxlanAtomicStats::default(),
            evpn_domains: ArcSwap::from_pointee(FxHashMap::default()),
            bd_ids: RwLock::new(BdIdAllocator::default()),
            acl_counters: RwLock::new(FxHashMap::default()),
            acl_policers: RwLock::new(FxHashMap::default()),
            ha_state_packed: AtomicU64::new(0),
            ha_groups: ArcSwap::from_pointee(BTreeMap::new()),
            tx_targets: ArcSwap::from_pointee(FxHashMap::default()),
            last_sweep_ns: AtomicU64::new(0),
        }
    }

    /// Resolve or allocate a stable monotonic `bd_id` for `bd_name`.
    pub(crate) fn resolve_or_alloc_bd_id(&self, bd_name: &str) -> u16 {
        let mut guard = self.bd_ids.write().unwrap_or_else(|e| e.into_inner());
        guard.resolve_or_alloc(bd_name)
    }

    /// Reuse or create a persistent L2 ACL counter across `ForwardingState` swaps.
    pub(crate) fn get_or_create_acl_counter(
        &self,
        filter_name: &str,
        term_key: &str,
    ) -> Arc<L2AclCounter> {
        let key = (filter_name.to_string(), term_key.to_string());
        {
            let guard = self.acl_counters.read().unwrap_or_else(|e| e.into_inner());
            if let Some(c) = guard.get(&key) {
                return Arc::clone(c);
            }
        }
        let mut guard = self.acl_counters.write().unwrap_or_else(|e| e.into_inner());
        Arc::clone(
            guard
                .entry(key)
                .or_insert_with(|| Arc::new(L2AclCounter::default())),
        )
    }

    /// Clear all persistent L2 ACL counters across reloads (#20284).
    pub(crate) fn clear_acl_counters(&self) {
        let guard = self.acl_counters.read().unwrap_or_else(|e| e.into_inner());
        for counter in guard.values() {
            counter.clear();
        }
    }

    /// Reuse a live L2 ACL policer token bucket when spec matches, else allocate fresh (#19990).
    pub(crate) fn get_or_create_acl_policer(
        &self,
        name: &str,
        spec: L2PolicerSpec,
    ) -> Arc<L2AclPolicer> {
        {
            let guard = self.acl_policers.read().unwrap_or_else(|e| e.into_inner());
            if let Some((cur_spec, p)) = guard.get(name)
                && *cur_spec == spec
            {
                return Arc::clone(p);
            }
        }
        let mut guard = self.acl_policers.write().unwrap_or_else(|e| e.into_inner());
        if let Some((cur_spec, p)) = guard.get(name)
            && *cur_spec == spec
        {
            return Arc::clone(p);
        }
        let fresh = Arc::new(L2AclPolicer::from_spec(spec));
        guard.insert(name.to_string(), (spec, Arc::clone(&fresh)));
        fresh
    }

    /// Register active cross-worker TX targets (`bind_ifindex -> BindingLiveState`).
    pub(crate) fn set_tx_targets(&self, targets: FxHashMap<i32, Arc<BindingLiveState>>) {
        self.tx_targets.store(Arc::new(targets));
    }

    /// Look up a cross-worker TX target for `bind_ifindex`.
    #[inline]
    pub(crate) fn lookup_tx_target(&self, bind_ifindex: i32) -> Option<Arc<BindingLiveState>> {
        self.tx_targets.load().get(&bind_ifindex).cloned()
    }

    /// Update the live HA RG lease table and single-word packed active bitmask atomically.
    pub(crate) fn set_ha_groups(&self, groups: BTreeMap<i32, L2HaGroupLease>) {
        let mut packed = if groups.is_empty() {
            0u64
        } else {
            HA_STATE_CONFIGURED_BIT
        };
        for (&rg_id, lease) in &groups {
            if lease.active && (1..63).contains(&rg_id) {
                packed |= 1u64 << (rg_id as u32);
            }
        }
        if groups.is_empty() {
            self.ha_state_packed.store(0, Ordering::Release);
            self.ha_groups.store(Arc::new(groups));
        } else {
            self.ha_groups.store(Arc::new(groups));
            self.ha_state_packed.store(packed, Ordering::Release);
        }
    }

    /// Lock-free, watchdog-lease-aware check whether `rg_id` is forwarding-active at `now_secs`.
    #[inline]
    pub(crate) fn is_rg_active_at(&self, rg_id: i32, now_secs: u64) -> bool {
        if rg_id <= 0 {
            return true;
        }
        let packed = self.ha_state_packed.load(Ordering::Acquire);
        if (packed & HA_STATE_CONFIGURED_BIT) == 0 {
            return true;
        }
        // Fast reject when RG < 63 and bit is cleared in single-word atomic mask.
        if rg_id < 63 && (packed & (1u64 << (rg_id as u32))) == 0 {
            return false;
        }
        let groups = self.ha_groups.load();
        groups
            .get(&rg_id)
            .copied()
            .is_some_and(|lease| lease.is_forwarding_active(now_secs))
    }

    /// Reconcile static/BVI MACs atomically (mark-and-sweep via epoch, zero wipe window),
    /// prune removed bridge domains, prune VNI-mismatched live EVPN overlays (#19662),
    /// and prune deleted ACL counters/policers.
    pub(crate) fn reconcile_state(&self, state: &L2State, now_ns: u64) {
        self.fib.retain_domains_and_sync_limits(
            &state.domain_by_id,
            state
                .domains
                .iter()
                .map(|d| (d.bd_id, d.mac_table_size, d.mac_aging_ns)),
        );
        let active_names: Vec<&str> = state.domains.iter().map(|d| d.name.as_str()).collect();
        {
            let mut guard = self.bd_ids.write().unwrap_or_else(|e| e.into_inner());
            guard.prune_except(&active_names);
        }

        // Prune live EVPN domain entries whose BD was removed, disabled EVPN, or changed VNI (#19662).
        {
            let cur_evpn = self.evpn_domains.load();
            if !cur_evpn.is_empty() {
                let mut changed = false;
                let mut next: FxHashMap<u16, Arc<vxlan::EvpnLiveDomain>> =
                    FxHashMap::with_capacity_and_hasher(cur_evpn.len(), Default::default());
                for (&bd_id, dom) in cur_evpn.iter() {
                    let keep = state
                        .domain_by_id
                        .get(&bd_id)
                        .and_then(|&idx| state.domains.get(idx as usize))
                        .and_then(|bd| bd.vxlan.as_ref())
                        .is_some_and(|vx| vx.evpn_enabled && vx.vni == dom.vni);
                    if keep {
                        next.insert(bd_id, Arc::clone(dom));
                    } else {
                        changed = true;
                    }
                }
                if changed {
                    self.evpn_domains.store(Arc::new(next));
                }
            }
        }

        // Prune stale dynamic RemoteVtep entries BEFORE static/EVPN reconcile so
        // freed slots are immediately available on tight shards (#19663).
        self.prune_stale_dynamic_remote_vteps(state);
        self.reconcile_static_and_evpn_macs(state, now_ns);
        self.prune_acl_caches(&state.acls);
    }

    /// Prune dynamic data-learned `RemoteVtep` entries whose VNI no longer matches
    /// or whose VTEP is absent from the domain's effective remote VTEP set (#19663).
    fn prune_stale_dynamic_remote_vteps(&self, state: &L2State) {
        let _ = self.fib.prune_dynamic_remote_vteps(|bd_id, vni, vtep_ip| {
            let Some(&bd_idx) = state.domain_by_id.get(&bd_id) else {
                return false;
            };
            let Some(bd) = state.domains.get(bd_idx as usize) else {
                return false;
            };
            let Some(vx) = bd.vxlan.as_ref() else {
                return false;
            };
            vx.vni == vni && vx.has_effective_remote_vtep(bd_id, self, vtep_ip)
        });
    }

    /// Reconcile EVPN Type-2 remote MACs, configured static MACs, and BVI MACs atomically
    /// in a single epoch mark-and-sweep pass (zero disappearance window, #19575/#19576).
    /// Precedence: BVI > configured static MAC > EVPN Type-2 remote MAC (EVPN is inserted
    /// first so configured static MACs and BVI MACs always win).
    /// Entries rejected on pass 1 solely because a shard was full while stale static
    /// entries still occupied slots are retried immediately after the sweep (#19659).
    pub(crate) fn reconcile_static_and_evpn_macs(&self, state: &L2State, now_ns: u64) {
        let live_evpn = self.evpn_domains.load();
        let epoch = self.fib.next_static_epoch();
        let mut deferred_evpn: Vec<(u16, u16, [u8; 6], L2Endpoint)> = Vec::new();
        let mut deferred_static: Vec<(u16, u16, [u8; 6], L2Endpoint)> = Vec::new();
        let mut deferred_bvi: Vec<(u16, u16, [u8; 6], L2Endpoint)> = Vec::new();

        self.fib.sync_domain_limits(
            state
                .domains
                .iter()
                .map(|d| (d.bd_id, d.mac_table_size, d.mac_aging_ns)),
        );
        for bd in &state.domains {
            let multi_vlan = bd.is_multi_vlan();
            if let Some(vx) = &bd.vxlan
                && vx.evpn_enabled
            {
                let evpn_macs: &[([u8; 6], IpAddr)] = live_evpn
                    .get(&bd.bd_id)
                    .filter(|dom| dom.vni == vx.vni)
                    .map(|dom| dom.remote_macs.as_slice())
                    .unwrap_or_else(|| vx.snapshot_evpn_macs.as_slice());
                for &(mac, vtep_ip) in evpn_macs {
                    let ep = L2Endpoint::RemoteVtep {
                        vni: vx.vni,
                        vtep_ip,
                        split_horizon_group: vxlan::VXLAN_SPLIT_HORIZON_GROUP,
                        redundancy_group: vx.underlay_rg,
                    };
                    if !self
                        .fib
                        .insert_evpn_with_epoch(bd.bd_id, mac, ep, now_ns, epoch)
                    {
                        deferred_evpn.push((bd.bd_id, 0, mac, ep));
                    }
                }
            }
            for sm in &bd.static_macs {
                let vid = if multi_vlan { sm.vlan_id } else { 0 };
                if !self
                    .fib
                    .insert_static_with_epoch_vlan(bd.bd_id, vid, sm.mac, sm.endpoint, now_ns, epoch)
                {
                    deferred_static.push((bd.bd_id, vid, sm.mac, sm.endpoint));
                }
            }
            if let Some(bvi) = &bd.bvi {
                let ep = L2Endpoint::Bvi {
                    irb_ifindex: bvi.irb_ifindex,
                };
                let mut bvi_macs: smallvec::SmallVec<[[u8; 6]; 4]> = smallvec::SmallVec::new();
                bvi_macs.push(bvi.mac);
                for vg in &bvi.vrrp_groups {
                    if vg.active && !bvi_macs.contains(&vg.vmac) {
                        bvi_macs.push(vg.vmac);
                    }
                }
                for &mac in &bvi_macs {
                    if !self
                        .fib
                        .insert_static_with_epoch(bd.bd_id, mac, ep, now_ns, epoch)
                    {
                        deferred_bvi.push((bd.bd_id, 0, mac, ep));
                    }
                    if multi_vlan {
                        for &vid in &bd.vlan_ids {
                            if !self
                                .fib
                                .insert_static_with_epoch_vlan(bd.bd_id, vid, mac, ep, now_ns, epoch)
                            {
                                deferred_bvi.push((bd.bd_id, vid, mac, ep));
                            }
                        }
                    }
                }
            }
        }
        if deferred_bvi.is_empty() && deferred_static.is_empty() && deferred_evpn.is_empty() {
            let _ = self.fib.sweep_stale_static_entries(epoch);
            return;
        }
        let mut bvi_keys: FxHashSet<(u16, u16, [u8; 6])> = FxHashSet::default();
        let mut static_keys: FxHashSet<(u16, u16, [u8; 6])> = FxHashSet::default();
        for bd in &state.domains {
            let multi_vlan = bd.is_multi_vlan();
            if let Some(bvi) = &bd.bvi {
                let mut bvi_macs: smallvec::SmallVec<[[u8; 6]; 4]> = smallvec::SmallVec::new();
                bvi_macs.push(bvi.mac);
                for vg in &bvi.vrrp_groups {
                    if vg.active && !bvi_macs.contains(&vg.vmac) {
                        bvi_macs.push(vg.vmac);
                    }
                }
                for &mac in &bvi_macs {
                    bvi_keys.insert((bd.bd_id, 0, mac));
                    if multi_vlan {
                        for &vid in &bd.vlan_ids {
                            bvi_keys.insert((bd.bd_id, vid, mac));
                        }
                    }
                }
            }
            if !deferred_evpn.is_empty() {
                for sm in &bd.static_macs {
                    let vid = if multi_vlan { sm.vlan_id } else { 0 };
                    static_keys.insert((bd.bd_id, vid, sm.mac));
                }
            }
        }
        let mut ordered =
            Vec::with_capacity(deferred_bvi.len() + deferred_static.len() + deferred_evpn.len());
        for (bd_id, vlan_id, mac, endpoint) in deferred_bvi {
            ordered.push(fib::DeferredStaticUpsert {
                bd_id,
                vlan_id,
                mac,
                endpoint,
                high_priority: true,
                evpn_imported: false,
            });
        }
        for (bd_id, vlan_id, mac, endpoint) in deferred_static {
            if bvi_keys.contains(&(bd_id, vlan_id, mac)) {
                continue;
            }
            ordered.push(fib::DeferredStaticUpsert {
                bd_id,
                vlan_id,
                mac,
                endpoint,
                high_priority: true,
                evpn_imported: false,
            });
        }
        for (bd_id, vlan_id, mac, endpoint) in deferred_evpn {
            if bvi_keys.contains(&(bd_id, vlan_id, mac))
                || static_keys.contains(&(bd_id, vlan_id, mac))
            {
                continue;
            }
            ordered.push(fib::DeferredStaticUpsert {
                bd_id,
                vlan_id,
                mac,
                endpoint,
                high_priority: false,
                evpn_imported: true,
            });
        }
        let (_, failures) = self
            .fib
            .sweep_stale_static_and_retry_deferred(epoch, now_ns, &ordered);
        if failures > 0 {
            self.stats
                .local()
                .learn_full
                .fetch_add(failures as u64, Ordering::Relaxed);
        }
    }

    /// Apply a live `sync_evpn_fdb` push from the control plane and reconcile Type-2 MACs (#19576).
    /// Precomputes merged VTEP slice + O(1) hash set per domain for zero-alloc fast-path lookups.
    pub(crate) fn sync_evpn_domains(
        &self,
        state: &L2State,
        updates: &[crate::protocol::EvpnDomainSyncSnapshot],
        now_ns: u64,
    ) {
        let prev_live = self.evpn_domains.load();
        let mut next: FxHashMap<u16, Arc<vxlan::EvpnLiveDomain>> = FxHashMap::default();
        for upd in updates {
            let Some(bd_id) = state.domain_id_by_name(&upd.bridge_domain) else {
                continue;
            };
            let Some(&bd_idx) = state.domain_by_id.get(&bd_id) else {
                continue;
            };
            let Some(bd) = state.domains.get(bd_idx as usize) else {
                continue;
            };
            let Some(vx) = bd.vxlan.as_ref() else {
                continue;
            };
            if !vx.evpn_enabled {
                continue;
            }
            // Fence live sync updates by VNI (#19662): reject delayed updates from an
            // older VNI without clobbering any already-valid live state for the new VNI.
            if upd.vni != vx.vni {
                if let Some(prev) = prev_live.get(&bd_id)
                    && prev.vni == vx.vni
                {
                    next.insert(bd_id, Arc::clone(prev));
                }
                continue;
            }
            let valid_remote_vtep = |ip: IpAddr| -> bool {
                ip != vx.local_vtep
                    && ip.is_ipv4() == vx.local_vtep.is_ipv4()
                    && !ip.is_unspecified()
                    && !ip.is_loopback()
                    && !ip.is_multicast()
            };
            let mut remote_vteps: Vec<IpAddr> = Vec::with_capacity(upd.remote_vteps.len());
            for raw in &upd.remote_vteps {
                if let Ok(ip) = raw.trim().parse::<IpAddr>()
                    && valid_remote_vtep(ip)
                    && !remote_vteps.contains(&ip)
                {
                    remote_vteps.push(ip);
                }
            }
            let mut remote_macs: Vec<([u8; 6], IpAddr)> = Vec::with_capacity(upd.remote_macs.len());
            for m in &upd.remote_macs {
                if m.vni != 0 && m.vni != vx.vni {
                    continue;
                }
                if let Some(mac) = parse_mac(&m.mac)
                    && let Ok(ip) = m.remote_vtep.trim().parse::<IpAddr>()
                    && valid_remote_vtep(ip)
                    && fib::mac_is_learnable(mac)
                {
                    remote_macs.push((mac, ip));
                }
            }
            let (merged_vteps, merged_vtep_set) = vxlan::build_effective_vtep_index(
                vx.local_vtep,
                &vx.static_remote_vteps,
                &remote_vteps,
            );
            next.insert(
                bd_id,
                Arc::new(vxlan::EvpnLiveDomain {
                    vni: vx.vni,
                    remote_vteps,
                    merged_vteps,
                    merged_vtep_set,
                    remote_macs,
                }),
            );
        }
        self.evpn_domains.store(Arc::new(next));
        self.prune_stale_dynamic_remote_vteps(state);
        self.reconcile_static_and_evpn_macs(state, now_ns);
    }

    fn prune_acl_caches(&self, acls: &L2AclState) {
        let mut active_counters: FxHashSet<(String, String)> = FxHashSet::default();
        for f in &acls.filters {
            active_counters.insert((f.name.clone(), "__implicit_discard__".to_string()));
            for (ordinal, t) in f.terms.iter().enumerate() {
                active_counters.insert((f.name.clone(), format!("{ordinal}:{}", t.name)));
            }
        }
        {
            let mut guard = self.acl_counters.write().unwrap_or_else(|e| e.into_inner());
            guard.retain(|k, _| active_counters.contains(k));
        }
        {
            let mut guard = self.acl_policers.write().unwrap_or_else(|e| e.into_inner());
            guard.retain(|name, _| acls.policer_by_name.contains_key(name));
        }
    }

    /// Purge dynamic MACs belonging to a redundancy group that just lost active ownership.
    pub(crate) fn purge_rg(&self, rg_id: i32) -> usize {
        if rg_id <= 0 {
            return 0;
        }
        self.fib.purge_by_rg(rg_id)
    }

    /// Run aging sweep across all shards using each domain's configured aging timeout.
    pub(crate) fn sweep_aged(&self, now_ns: u64) -> usize {
        let removed = self.fib.sweep_aged(now_ns);
        if removed > 0 {
            self.stats.local().aged.fetch_add(removed as u64, Ordering::Relaxed);
        }
        removed
    }

    /// Periodic lock-free-gated MAC aging sweep (at most once every 5s across all workers).
    #[inline]
    pub(crate) fn maybe_sweep_aged(&self, now_ns: u64) -> usize {
        const SWEEP_INTERVAL_NS: u64 = 5_000_000_000;
        let last = self.last_sweep_ns.load(Ordering::Relaxed);
        if now_ns.saturating_sub(last) < SWEEP_INTERVAL_NS {
            return 0;
        }
        if self
            .last_sweep_ns
            .compare_exchange(last, now_ns, Ordering::AcqRel, Ordering::Relaxed)
            .is_ok()
        {
            self.sweep_aged(now_ns)
        } else {
            0
        }
    }
}

/// Format a 6-byte MAC address as lowercase colon-separated hex (`aa:bb:cc:dd:ee:ff`).
pub(crate) fn format_mac(mac: [u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

/// Parse a colon- or hyphen-separated MAC address string into `[u8; 6]`.
pub(crate) fn parse_mac(s: &str) -> Option<[u8; 6]> {
    let trimmed = s.trim();
    let sep = if trimmed.contains(':') {
        ':'
    } else if trimmed.contains('-') {
        '-'
    } else {
        return None;
    };
    let mut out = [0u8; 6];
    let mut count = 0usize;
    for part in trimmed.split(sep) {
        if count >= 6 || part.is_empty() || part.len() > 2 {
            return None;
        }
        out[count] = u8::from_str_radix(part, 16).ok()?;
        count += 1;
    }
    if count == 6 { Some(out) } else { None }
}

/// Reports whether an untagged L2 frame is a valid BVI local control frame
/// (ARP/GARP, RFC 3768/5798/9568 VRRP with TTL/HopLimit == 255 and multicast
/// dst `224.0.0.18` / `ff02::12`, or IPv6 ND RS/RA/NS/NA with HopLimit == 255).
/// MUST only be combined with a trusted `locally_originated == true` flag so
/// transit L3-forwarded packets can never spoof an output-ACL bypass (#20934).
#[inline]
pub(crate) fn is_bvi_local_control_frame(frame: &[u8]) -> bool {
    const VRRP_V4_MCAST: [u8; 4] = [224, 0, 0, 18];
    const VRRP_V6_MCAST: [u8; 16] = [
        0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x12,
    ];
    if frame.len() < 14 {
        return false;
    }
    let mut off = 12usize;
    let mut et = u16::from_be_bytes([frame[12], frame[13]]);
    if (et == 0x8100 || et == 0x88A8) && frame.len() >= 18 {
        et = u16::from_be_bytes([frame[16], frame[17]]);
        off = 16;
    }
    let l3 = &frame[off + 2..];
    match et {
        0x0806 => l3.len() >= 28,
        0x0800 => {
            l3.len() >= 20
                && (l3[0] >> 4) == 4
                && l3[8] == 255
                && l3[9] == 112
                && l3[16..20] == VRRP_V4_MCAST
        }
        0x86DD => {
            if l3.len() < 40 || (l3[0] >> 4) != 6 || l3[7] != 255 {
                return false;
            }
            match l3[6] {
                112 => l3[24..40] == VRRP_V6_MCAST,
                58 => l3.len() >= 44 && (133..=136).contains(&l3[40]),
                _ => false,
            }
        }
        _ => false,
    }
}

#[cfg(test)]
#[path = "vrrp_irb_20934_tests.rs"]
mod vrrp_irb_20934_tests;
