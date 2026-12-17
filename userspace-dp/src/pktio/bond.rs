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

/// LACP RX gate per physical member port (packed `u8` for cache density).
pub(crate) const LACP_RX_OFF: u8 = 0; // not an LACP member (static bond or standalone)
pub(crate) const LACP_RX_BLOCKED: u8 = 1; // LACP member not collecting: drop non-0x8809
pub(crate) const LACP_RX_COLLECTING: u8 = 2; // LACP member collecting: accept frames

/// One userspace link-aggregation group (`ae*` / `bond*`).
#[derive(Clone, Debug)]
pub(crate) struct BondGroup {
    pub(crate) if_id: u16,
    pub(crate) min_links: u16,
    pub(crate) lacp_enabled: bool,
    members: Vec<u16>,
    collecting: Vec<u16>,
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

    #[cfg(test)]
    #[inline]
    pub(crate) fn buckets(&self) -> &[u16] {
        &self.buckets
    }

    #[cfg(test)]
    #[inline]
    pub(crate) fn primary_member(&self) -> Option<u16> {
        self.active.first().copied()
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

/// Computes a symmetric L2/L3/L4 flow hash directly from a raw Ethernet frame
/// (handling untagged, 802.1Q, and 802.1ad VLAN tags) with zero heap allocations.
#[inline]
pub(crate) fn bond_flow_hash_frame(frame: &[u8]) -> u32 {
    if frame.len() < 14 {
        return 0;
    }
    let mut off = 12usize;
    let mut ethertype = u16::from_be_bytes([frame[off], frame[off + 1]]);
    off += 2;
    // Strip up to two VLAN tags (802.1Q / 802.1ad / QinQ).
    for _ in 0..2 {
        if (ethertype == 0x8100 || ethertype == 0x88a8 || ethertype == 0x9100)
            && frame.len() >= off + 4
        {
            ethertype = u16::from_be_bytes([frame[off + 2], frame[off + 3]]);
            off += 4;
        } else {
            break;
        }
    }
    match ethertype {
        0x0800 if frame.len() >= off + 20 => {
            let ip = &frame[off..];
            let ihl = usize::from(ip[0] & 0x0f) * 4;
            let frag_offset = u16::from_be_bytes([ip[6], ip[7]]) & 0x1fff;
            let proto = ip[9];
            let src_ip = [ip[12], ip[13], ip[14], ip[15]];
            let dst_ip = [ip[16], ip[17], ip[18], ip[19]];
            let (src_port, dst_port) = if frag_offset == 0
                && ihl >= 20
                && (proto == 6 || proto == 17 || proto == 132)
                && ip.len() >= ihl + 4
            {
                    (
                        u16::from_be_bytes([ip[ihl], ip[ihl + 1]]),
                        u16::from_be_bytes([ip[ihl + 2], ip[ihl + 3]]),
                    )
                } else {
                    (0, 0)
                };
            bond_flow_hash_v4(src_ip, dst_ip, src_port, dst_port, proto)
        }
        0x86dd if frame.len() >= off + 40 => {
            let ip = &frame[off..];
            let proto = ip[6];
            let mut src_ip = [0u8; 16];
            let mut dst_ip = [0u8; 16];
            src_ip.copy_from_slice(&ip[8..24]);
            dst_ip.copy_from_slice(&ip[24..40]);
            let (src_port, dst_port) =
                if (proto == 6 || proto == 17 || proto == 132) && ip.len() >= 44 {
                    (
                        u16::from_be_bytes([ip[40], ip[41]]),
                        u16::from_be_bytes([ip[42], ip[43]]),
                    )
                } else {
                    (0, 0)
                };
            bond_flow_hash_v6(src_ip, dst_ip, src_port, dst_port, proto)
        }
        _ => {
            // Symmetric L2 MAC hash fallback for non-IP frames (ARP, MPLS, etc.).
            let mut h = u32::from(ethertype).wrapping_mul(0x9e37_79b1);
            for i in 0..6 {
                let a = u32::from(frame[i]);
                let b = u32::from(frame[6 + i]);
                h = h.rotate_left(5) ^ (a.wrapping_add(b) ^ ((a ^ b) << 8));
            }
            h ^= h >> 16;
            h = h.wrapping_mul(0x7feb_352d);
            h ^= h >> 15;
            h
        }
    }
}

/// Immutable lock-free fast-path lookup tables published via `ArcSwap`.
#[derive(Clone, Debug, Default)]
pub(crate) struct BondLookupSnapshot {
    /// Indexed by `phys_port`: `Some(parent_bond_if_id)`.
    untagged_rx: Vec<Option<u16>>,
    /// Indexed by `phys_port`: sorted `(vid, sub_if_id)` pairs (binary/linear scan on few VLANs).
    vlan_rx: Vec<Vec<(u16, u16)>>,
    /// Indexed by `logical_if_id`: `Some(bond_group_idx)`.
    if_to_bond: Vec<Option<usize>>,
    /// Per-bond active bucket tables (`BOND_BUCKET_COUNT` or empty when down).
    buckets: Vec<Vec<u16>>,
    /// Indexed by `phys_port`: `LACP_RX_OFF` / `LACP_RX_BLOCKED` / `LACP_RX_COLLECTING`.
    lacp_rx_gate: Vec<u8>,
    /// Indexed by `phys_port`: true when port is an LACP member NOT currently distributing.
    lacp_tx_blocked: Vec<bool>,
}

impl BondLookupSnapshot {
    #[inline]
    pub(crate) fn is_lacp_member(&self, phys_port: u16) -> bool {
        self.lacp_rx_gate
            .get(usize::from(phys_port))
            .copied()
            .unwrap_or(LACP_RX_OFF)
            != LACP_RX_OFF
    }

    #[inline]
    pub(crate) fn is_lacp_rx_blocked(&self, phys_port: u16, frame: &[u8]) -> bool {
        let gate = self
            .lacp_rx_gate
            .get(usize::from(phys_port))
            .copied()
            .unwrap_or(LACP_RX_OFF);
        if gate != LACP_RX_BLOCKED {
            return false;
        }
        !super::lacp::is_slow_protocol_frame(frame)
    }

    #[inline]
    pub(crate) fn is_lacp_tx_blocked(&self, phys_port: u16, frame: &[u8]) -> bool {
        let blocked = self
            .lacp_tx_blocked
            .get(usize::from(phys_port))
            .copied()
            .unwrap_or(false);
        if !blocked {
            return false;
        }
        !super::lacp::is_slow_protocol_frame(frame)
    }

    #[inline]
    pub(crate) fn is_bond_logical_if(&self, logical_if_id: u16) -> bool {
        self.if_to_bond
            .get(usize::from(logical_if_id))
            .copied()
            .flatten()
            .is_some()
    }

    #[inline]
    pub(crate) fn classify_rx(&self, phys_port: u16, vlan_id: Option<u16>) -> Option<u16> {
        let p = usize::from(phys_port);
        match vlan_id {
            None => self.untagged_rx.get(p).copied().flatten(),
            Some(vid) => {
                let target = vid & 0x0fff;
                let list = self.vlan_rx.get(p)?;
                list.binary_search_by_key(&target, |&(v, _)| v)
                    .ok()
                    .map(|i| list[i].1)
            }
        }
    }

    #[inline]
    pub(crate) fn select_egress_port(&self, logical_if_id: u16, flow_hash: u32) -> Option<u16> {
        let idx = self
            .if_to_bond
            .get(usize::from(logical_if_id))
            .copied()
            .flatten()?;
        let buckets = self.buckets.get(idx)?;
        if buckets.is_empty() {
            return None;
        }
        Some(buckets[(flow_hash as usize) & (buckets.len() - 1)])
    }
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
        _name: impl Into<String>,
        _mac: [u8; 6],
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
            min_links: 0,
            lacp_enabled: false,
            members: dedup_members.clone(),
            collecting: Vec::new(),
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
    #[cfg(test)]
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

    /// Reconciles a parent bond's member list live, preserving its 256-slot
    /// minimal-disruption bucket assignments. Rejects subinterface IDs and
    /// member ports already owned by a different bond.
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
        if self.bonds[idx].members == dedup {
            return true;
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

        self.bonds[idx].members = dedup.clone();
        if !self.bonds[idx].lacp_enabled {
            let up: Vec<u16> = dedup
                .iter()
                .copied()
                .filter(|m| *self.carrier_up.get(m).unwrap_or(&true))
                .collect();
            let min_links = self.bonds[idx].min_links;
            self.bonds[idx].active = if min_links > 1 && up.len() < usize::from(min_links) {
                Vec::new()
            } else {
                up
            };
            self.bonds[idx].update_buckets_minimal_disruption();
        }
        self.publish_snapshot();
        true
    }

    /// Removes a parent bond group and all of its subinterfaces & member claims.
    pub(crate) fn remove_bond(&mut self, bond_if_id: u16) -> bool {
        let Some(idx) = self.parent_if_to_bond.remove(&bond_if_id) else {
            return false;
        };
        let removed = self.bonds.swap_remove(idx);
        for port in &removed.members {
            if self.port_owner.get(port) == Some(&bond_if_id) {
                self.port_owner.remove(port);
            }
        }
        for sub in &removed.subs {
            self.sub_if_to_bond.remove(&sub.if_id);
        }
        // If `swap_remove` moved the former last bond into `idx`, fix its indices.
        if idx < self.bonds.len() {
            let moved_id = self.bonds[idx].if_id;
            self.parent_if_to_bond.insert(moved_id, idx);
            for sub in &self.bonds[idx].subs {
                self.sub_if_to_bond.insert(sub.if_id, idx);
            }
        }
        self.publish_snapshot();
        true
    }

    /// Replaces the VLAN subinterfaces attached to `bond_if_id` in place.
    /// Returns `true` if the subinterface list changed.
    pub(crate) fn sync_subifs(&mut self, bond_if_id: u16, desired_subs: &[(u16, u16)]) -> bool {
        let Some(&idx) = self.parent_if_to_bond.get(&bond_if_id) else {
            return false;
        };
        let mut next = Vec::with_capacity(desired_subs.len());
        for &(sub_if_id, raw_vid) in desired_subs {
            let vid = raw_vid & 0x0fff;
            if vid == 0 || vid == 0x0fff {
                continue;
            }
            if self.parent_if_to_bond.contains_key(&sub_if_id) {
                continue;
            }
            if let Some(&owner_idx) = self.sub_if_to_bond.get(&sub_if_id)
                && owner_idx != idx
            {
                continue;
            }
            if next.iter().any(|s: &BondSubif| s.vid == vid || s.if_id == sub_if_id) {
                continue;
            }
            next.push(BondSubif { if_id: sub_if_id, vid });
        }
        if self.bonds[idx].subs == next {
            return false;
        }
        for old in &self.bonds[idx].subs {
            self.sub_if_to_bond.remove(&old.if_id);
        }
        for sub in &next {
            self.sub_if_to_bond.insert(sub.if_id, idx);
        }
        self.bonds[idx].subs = next;
        self.publish_snapshot();
        true
    }

    /// Returns the latest immutable fast-path lookup snapshot (`Arc`).
    #[inline]
    pub(crate) fn snapshot(&self) -> Arc<BondLookupSnapshot> {
        self.fast.load_full()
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
            if bond.lacp_enabled {
                // LACP bonds derive active/collecting strictly from the 802.1AX state machine.
                continue;
            }
            let up_members: Vec<u16> = bond
                .members
                .iter()
                .copied()
                .filter(|m| *self.carrier_up.get(m).unwrap_or(&true))
                .collect();
            if bond.min_links > 1 && up_members.len() < usize::from(bond.min_links) {
                bond.active.clear();
            } else {
                bond.active = up_members;
            }
            bond.update_buckets_minimal_disruption();
            changed = true;
        }
        if changed {
            self.publish_snapshot();
        }
    }

    /// Configures static `min_links` for a bond group (recomputes active buckets
    /// immediately for non-LACP bonds).
    pub(crate) fn set_min_links(&mut self, bond_if_id: u16, min_links: u16) -> bool {
        let Some(&idx) = self.parent_if_to_bond.get(&bond_if_id) else {
            return false;
        };
        let bond = &mut self.bonds[idx];
        bond.min_links = min_links;
        if !bond.lacp_enabled {
            let up_members: Vec<u16> = bond
                .members
                .iter()
                .copied()
                .filter(|m| *self.carrier_up.get(m).unwrap_or(&true))
                .collect();
            if min_links > 1 && up_members.len() < usize::from(min_links) {
                bond.active.clear();
            } else {
                bond.active = up_members;
            }
            bond.update_buckets_minimal_disruption();
            self.publish_snapshot();
        }
        true
    }

    /// Applies LACP collecting and distributing member sets to a bond group,
    /// rebuilding the 256-slot bucket table over `distributing` with minimal
    /// flow disruption and publishing a new lock-free lookup snapshot.
    pub(crate) fn set_lacp_sets(
        &mut self,
        bond_if_id: u16,
        lacp_enabled: bool,
        collecting: &[u16],
        distributing: &[u16],
    ) -> bool {
        let Some(&idx) = self.parent_if_to_bond.get(&bond_if_id) else {
            return false;
        };
        let bond = &mut self.bonds[idx];
        let next_collecting: Vec<u16> = if lacp_enabled {
            bond.members
                .iter()
                .copied()
                .filter(|m| collecting.contains(m))
                .collect()
        } else {
            Vec::new()
        };
        let next_active: Vec<u16> = if lacp_enabled {
            bond.members
                .iter()
                .copied()
                .filter(|m| distributing.contains(m))
                .collect()
        } else {
            let up: Vec<u16> = bond
                .members
                .iter()
                .copied()
                .filter(|m| *self.carrier_up.get(m).unwrap_or(&true))
                .collect();
            if bond.min_links > 1 && up.len() < usize::from(bond.min_links) {
                Vec::new()
            } else {
                up
            }
        };
        if bond.lacp_enabled == lacp_enabled
            && bond.collecting == next_collecting
            && bond.active == next_active
        {
            return false;
        }
        bond.lacp_enabled = lacp_enabled;
        bond.collecting = next_collecting;
        bond.active = next_active;
        bond.update_buckets_minimal_disruption();
        self.publish_snapshot();
        true
    }

    /// Lock-free O(1) RX classification from physical port + optional 802.1Q VID.
    #[cfg(test)]
    #[inline]
    pub(crate) fn classify_rx(&self, phys_port: u16, vlan_id: Option<u16>) -> Option<u16> {
        self.fast.load().classify_rx(phys_port, vlan_id)
    }

    /// Lock-free O(1) egress port selection for a bond or bond VLAN subinterface.
    #[cfg(test)]
    #[inline]
    pub(crate) fn select_egress_port(&self, logical_if_id: u16, flow_hash: u32) -> Option<u16> {
        self.fast.load().select_egress_port(logical_if_id, flow_hash)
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
        let mut lacp_rx_gate = vec![LACP_RX_OFF; max_port];
        let mut lacp_tx_blocked = vec![false; max_port];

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
                if bond.lacp_enabled {
                    lacp_rx_gate[p] = if bond.collecting.contains(&port) {
                        LACP_RX_COLLECTING
                    } else {
                        LACP_RX_BLOCKED
                    };
                    lacp_tx_blocked[p] = !bond.active.contains(&port);
                }
            }
            buckets.push(bond.buckets.clone());
        }

        self.fast.store(Arc::new(BondLookupSnapshot {
            untagged_rx,
            vlan_rx,
            if_to_bond,
            buckets,
            lacp_rx_gate,
            lacp_tx_blocked,
        }));
    }
}
