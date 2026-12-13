//! Native userspace LAG / link bundling (`BondTable`) for kernel-bypass ports.
//!
//! Fast-path lookups (`classify_rx`, `select_egress_port`) read lock-free,
//! dense-indexed `ArcSwap<BondLookupSnapshot>` tables with zero hashing and
//! zero locks. Active TX distribution uses a fixed 256-slot power-of-2 bucket
//! table so crossing any member-count boundary (e.g., 4<->5 or 8<->9) always
//! preserves `~1/K` minimal flow disruption.

use arc_swap::ArcSwap;
use std::collections::HashMap;
use std::sync::Arc;

/// Fixed power-of-2 bucket count per bond group so member additions/removals
/// never trigger a full-table power-of-2 resize cliff.
pub(crate) const BOND_BUCKET_COUNT: usize = 256;

/// Logical 802.1Q subinterface attached to a bond group.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct BondSubif {
    pub(crate) if_id: u16,
    pub(crate) vid: u16,
}

/// One userspace link-aggregation group (`ae*` / `bond*`).
#[derive(Clone, Debug)]
pub(crate) struct BondGroup {
    pub(crate) if_id: u16,
    pub(crate) name: String,
    pub(crate) mac: [u8; 6],
    members: Vec<u16>,
    active: Vec<u16>,
    buckets: Vec<u16>,
    subs: Vec<BondSubif>,
}

impl BondGroup {
    #[inline]
    pub(crate) fn members(&self) -> &[u16] {
        &self.members
    }

    #[inline]
    pub(crate) fn active_members(&self) -> &[u16] {
        &self.active
    }

    #[inline]
    pub(crate) fn buckets(&self) -> &[u16] {
        &self.buckets
    }

    #[inline]
    pub(crate) fn subinterfaces(&self) -> &[BondSubif] {
        &self.subs
    }

    #[inline]
    pub(crate) fn primary_member(&self) -> Option<u16> {
        self.active.first().copied()
    }

    #[inline]
    pub(crate) fn select_member(&self, flow_hash: u32) -> Option<u16> {
        if self.buckets.is_empty() {
            return None;
        }
        let mask = self.buckets.len() - 1;
        Some(self.buckets[(flow_hash as usize) & mask])
    }

    fn rebuild_buckets(&mut self) {
        if self.active.is_empty() {
            self.buckets.clear();
            return;
        }
        self.buckets.clear();
        self.buckets.reserve(BOND_BUCKET_COUNT);
        for i in 0..BOND_BUCKET_COUNT {
            self.buckets.push(self.active[i % self.active.len()]);
        }
    }

    /// Rebalances the fixed 256-slot bucket table onto `self.active` with
    /// minimal flow disruption (`~1/K` moves across every active count).
    fn update_buckets_minimal_disruption(&mut self) {
        if self.active.is_empty() {
            self.buckets.clear();
            return;
        }
        if self.buckets.len() != BOND_BUCKET_COUNT {
            self.rebuild_buckets();
            return;
        }
        let n = self.active.len();
        let base = BOND_BUCKET_COUNT / n;
        let extra = BOND_BUCKET_COUNT % n;
        let mut target: HashMap<u16, usize> = HashMap::with_capacity(n);
        for (i, &port) in self.active.iter().enumerate() {
            target.insert(port, base + usize::from(i < extra));
        }

        let mut have: HashMap<u16, usize> = HashMap::with_capacity(n);
        let mut free_slots = Vec::new();
        for (idx, &port) in self.buckets.iter().enumerate() {
            let want = target.get(&port).copied().unwrap_or(0);
            let cur = have.get(&port).copied().unwrap_or(0);
            if cur < want {
                have.insert(port, cur + 1);
            } else {
                free_slots.push(idx);
            }
        }

        let mut free_iter = free_slots.into_iter();
        for &port in &self.active {
            let want = target[&port];
            let mut cur = have.get(&port).copied().unwrap_or(0);
            while cur < want {
                if let Some(slot) = free_iter.next() {
                    self.buckets[slot] = port;
                }
                cur += 1;
            }
        }
    }
}

/// Computes a symmetric, non-cancelling 5-tuple IPv4 flow hash for LAG TX.
#[inline]
pub(crate) fn bond_flow_hash_v4(
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    src_port: u16,
    dst_port: u16,
    proto: u8,
) -> u32 {
    let s = u32::from_be_bytes(src_ip);
    let d = u32::from_be_bytes(dst_ip);
    // Symmetric even when `s == d` (sum + xor-of-rotated avoids self-cancellation).
    let ip_mix = s.wrapping_add(d) ^ (s.rotate_left(13).wrapping_add(d.rotate_left(13)));
    let p_sum = u32::from(src_port).wrapping_add(u32::from(dst_port));
    let p_xor = u32::from(src_port) ^ u32::from(dst_port);
    let mut h = ip_mix.wrapping_mul(0x9e37_79b1);
    h ^= ((p_sum << 16) | p_xor).wrapping_mul(0x85eb_ca77);
    h ^= u32::from(proto).wrapping_mul(0xc2b2_ae3d);
    h ^= h >> 16;
    h = h.wrapping_mul(0x7feb_352d);
    h ^= h >> 15;
    h
}

/// Computes a symmetric, non-cancelling 5-tuple IPv6 flow hash for LAG TX.
#[inline]
pub(crate) fn bond_flow_hash_v6(
    src_ip: [u8; 16],
    dst_ip: [u8; 16],
    src_port: u16,
    dst_port: u16,
    proto: u8,
) -> u32 {
    let mut ip_mix = 0u32;
    for chunk in 0..4 {
        let off = chunk * 4;
        let s = u32::from_be_bytes([src_ip[off], src_ip[off + 1], src_ip[off + 2], src_ip[off + 3]]);
        let d = u32::from_be_bytes([dst_ip[off], dst_ip[off + 1], dst_ip[off + 2], dst_ip[off + 3]]);
        let word_mix = s.wrapping_add(d) ^ (s.rotate_left(11).wrapping_add(d.rotate_left(11)));
        ip_mix = ip_mix.rotate_left(7) ^ word_mix.wrapping_mul(0x9e37_79b1);
    }
    let p_sum = u32::from(src_port).wrapping_add(u32::from(dst_port));
    let p_xor = u32::from(src_port) ^ u32::from(dst_port);
    let mut h = ip_mix ^ ((p_sum << 16) | p_xor).wrapping_mul(0x85eb_ca77);
    h ^= u32::from(proto).wrapping_mul(0xc2b2_ae3d);
    h ^= h >> 16;
    h = h.wrapping_mul(0x7feb_352d);
    h ^= h >> 15;
    h
}

/// Immutable lock-free fast-path lookup tables published via `ArcSwap`.
#[derive(Clone, Debug, Default)]
struct BondLookupSnapshot {
    /// Indexed by `phys_port`: `Some(parent_bond_if_id)`.
    untagged_rx: Vec<Option<u16>>,
    /// Indexed by `phys_port`: sorted `(vid, sub_if_id)` pairs (binary/linear scan on few VLANs).
    vlan_rx: Vec<Vec<(u16, u16)>>,
    /// Indexed by `logical_if_id`: `Some(bond_group_idx)`.
    if_to_bond: Vec<Option<usize>>,
    /// Per-bond active bucket tables (`BOND_BUCKET_COUNT` or empty when down).
    buckets: Vec<Vec<u16>>,
}

/// Table of userspace LAG/bond groups with lock-free flat fast-path lookups.
#[derive(Debug)]
pub(crate) struct BondTable {
    bonds: Vec<BondGroup>,
    parent_if_to_bond: HashMap<u16, usize>,
    sub_if_to_bond: HashMap<u16, usize>,
    port_owner: HashMap<u16, u16>, // phys_port -> owning parent bond_if_id
    carrier_up: HashMap<u16, bool>,
    fast: ArcSwap<BondLookupSnapshot>,
}

impl Default for BondTable {
    fn default() -> Self {
        Self::new()
    }
}

impl BondTable {
    pub(crate) fn new() -> Self {
        Self {
            bonds: Vec::new(),
            parent_if_to_bond: HashMap::new(),
            sub_if_to_bond: HashMap::new(),
            port_owner: HashMap::new(),
            carrier_up: HashMap::new(),
            fast: ArcSwap::from_pointee(BondLookupSnapshot::default()),
        }
    }

    /// Registers a new userspace bond group, rejecting duplicate `if_id` or
    /// any physical member port already owned by another bond.
    pub(crate) fn add_bond(
        &mut self,
        if_id: u16,
        name: impl Into<String>,
        mac: [u8; 6],
        members: &[u16],
    ) -> Result<(), &'static str> {
        if self.parent_if_to_bond.contains_key(&if_id) || self.sub_if_to_bond.contains_key(&if_id)
        {
            return Err("bond if_id already registered");
        }
        let mut dedup_members = Vec::with_capacity(members.len());
        for &m in members {
            if let Some(&owner) = self.port_owner.get(&m) {
                if owner != if_id {
                    return Err("member port already owned by another bond");
                }
            }
            if !dedup_members.contains(&m) {
                dedup_members.push(m);
            }
        }
        let active: Vec<u16> = dedup_members
            .iter()
            .copied()
            .filter(|m| *self.carrier_up.get(m).unwrap_or(&true))
            .collect();
        let mut group = BondGroup {
            if_id,
            name: name.into(),
            mac,
            members: dedup_members.clone(),
            active,
            buckets: Vec::new(),
            subs: Vec::new(),
        };
        group.rebuild_buckets();
        let idx = self.bonds.len();
        self.bonds.push(group);
        self.parent_if_to_bond.insert(if_id, idx);
        for port in dedup_members {
            self.carrier_up.entry(port).or_insert(true);
            self.port_owner.insert(port, if_id);
        }
        self.publish_snapshot();
        Ok(())
    }

    /// Creates an 802.1Q subinterface (`bond.<vid>`) on a parent bond.
    /// Rejects subinterface IDs passed as parent, invalid VIDs, and duplicate `(bond, vid)`.
    pub(crate) fn add_subif(
        &mut self,
        bond_if_id: u16,
        sub_if_id: u16,
        vid: u16,
    ) -> Result<(), &'static str> {
        let vid = vid & 0x0fff;
        if vid == 0 || vid == 0x0fff {
            return Err("invalid 802.1Q VLAN ID");
        }
        let Some(&idx) = self.parent_if_to_bond.get(&bond_if_id) else {
            return Err("unknown parent bond if_id (subinterfaces cannot own subinterfaces)");
        };
        if self.parent_if_to_bond.contains_key(&sub_if_id)
            || self.sub_if_to_bond.contains_key(&sub_if_id)
        {
            return Err("subinterface if_id already registered");
        }
        if self.bonds[idx].subs.iter().any(|s| s.vid == vid) {
            return Err("duplicate VLAN subinterface on bond");
        }
        self.bonds[idx].subs.push(BondSubif {
            if_id: sub_if_id,
            vid,
        });
        self.sub_if_to_bond.insert(sub_if_id, idx);
        self.publish_snapshot();
        Ok(())
    }

    /// Reconciles a parent bond's member list live. Rejects subinterface IDs
    /// and member ports already owned by a different bond.
    pub(crate) fn set_members(&mut self, bond_if_id: u16, new_members: &[u16]) -> bool {
        let Some(&idx) = self.parent_if_to_bond.get(&bond_if_id) else {
            return false;
        };
        let mut dedup = Vec::with_capacity(new_members.len());
        for &m in new_members {
            if let Some(&owner) = self.port_owner.get(&m) {
                if owner != bond_if_id {
                    return false;
                }
            }
            if !dedup.contains(&m) {
                dedup.push(m);
            }
        }
        let old_members = self.bonds[idx].members.clone();
        for &port in &old_members {
            if !dedup.contains(&port) {
                self.port_owner.remove(&port);
            }
        }
        for &port in &dedup {
            self.carrier_up.entry(port).or_insert(true);
            self.port_owner.insert(port, bond_if_id);
        }

        let active: Vec<u16> = dedup
            .iter()
            .copied()
            .filter(|m| *self.carrier_up.get(m).unwrap_or(&true))
            .collect();
        self.bonds[idx].members = dedup;
        self.bonds[idx].active = active;
        self.bonds[idx].update_buckets_minimal_disruption();
        self.publish_snapshot();
        true
    }

    /// Updates live carrier state for a physical member port, failing over its
    /// bond with minimal flow disruption.
    pub(crate) fn set_member_carrier(&mut self, phys_port: u16, up: bool) {
        self.carrier_up.insert(phys_port, up);
        let mut changed = false;
        for bond in &mut self.bonds {
            if !bond.members.contains(&phys_port) {
                continue;
            }
            bond.active = bond
                .members
                .iter()
                .copied()
                .filter(|m| *self.carrier_up.get(m).unwrap_or(&true))
                .collect();
            bond.update_buckets_minimal_disruption();
            changed = true;
        }
        if changed {
            self.publish_snapshot();
        }
    }

    /// Lock-free O(1) RX classification from physical port + optional 802.1Q VID.
    #[inline]
    pub(crate) fn classify_rx(&self, phys_port: u16, vlan_id: Option<u16>) -> Option<u16> {
        let snap = self.fast.load();
        let p = usize::from(phys_port);
        match vlan_id {
            None => snap.untagged_rx.get(p).copied().flatten(),
            Some(vid) => {
                let target = vid & 0x0fff;
                let list = snap.vlan_rx.get(p)?;
                list.binary_search_by_key(&target, |&(v, _)| v)
                    .ok()
                    .map(|i| list[i].1)
            }
        }
    }

    /// Lock-free O(1) egress port selection for a bond or bond VLAN subinterface.
    #[inline]
    pub(crate) fn select_egress_port(&self, logical_if_id: u16, flow_hash: u32) -> Option<u16> {
        let snap = self.fast.load();
        let idx = snap.if_to_bond.get(usize::from(logical_if_id)).copied().flatten()?;
        let buckets = snap.buckets.get(idx)?;
        if buckets.is_empty() {
            return None;
        }
        Some(buckets[(flow_hash as usize) & (buckets.len() - 1)])
    }

    pub(crate) fn get_bond(&self, logical_if_id: u16) -> Option<&BondGroup> {
        let idx = self
            .parent_if_to_bond
            .get(&logical_if_id)
            .or_else(|| self.sub_if_to_bond.get(&logical_if_id))
            .copied()?;
        self.bonds.get(idx)
    }

    fn publish_snapshot(&self) {
        let max_port = self.port_owner.keys().copied().max().map(|m| usize::from(m) + 1).unwrap_or(0);
        let max_if = self
            .parent_if_to_bond
            .keys()
            .chain(self.sub_if_to_bond.keys())
            .copied()
            .max()
            .map(|m| usize::from(m) + 1)
            .unwrap_or(0);

        let mut untagged_rx = vec![None; max_port];
        let mut vlan_rx: Vec<Vec<(u16, u16)>> = vec![Vec::new(); max_port];
        let mut if_to_bond = vec![None; max_if];
        let mut buckets = Vec::with_capacity(self.bonds.len());

        for (idx, bond) in self.bonds.iter().enumerate() {
            if_to_bond[usize::from(bond.if_id)] = Some(idx);
            for sub in &bond.subs {
                if_to_bond[usize::from(sub.if_id)] = Some(idx);
            }
            for &port in &bond.members {
                let p = usize::from(port);
                untagged_rx[p] = Some(bond.if_id);
                for sub in &bond.subs {
                    vlan_rx[p].push((sub.vid, sub.if_id));
                }
                vlan_rx[p].sort_unstable_by_key(|&(v, _)| v);
            }
            buckets.push(bond.buckets.clone());
        }

        self.fast.store(Arc::new(BondLookupSnapshot {
            untagged_rx,
            vlan_rx,
            if_to_bond,
            buckets,
        }));
    }
}
