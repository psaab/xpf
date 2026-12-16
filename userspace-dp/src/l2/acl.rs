//! Stateless L2 ACLs (`firewall family bridge` / `family ethernet-switching`) (#19575).
//!
//! Evaluates ordered terms on L2 ingress (before MAC learning/switching) and L2
//! egress (per member port before TX). Fail-closed on unresolved filter/policer
//! names or out-of-bounds indices, preserves fractional nanosecond remainder
//! in token-bucket policers, and rejects truncated VLAN headers cleanly.

use rustc_hash::FxHashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

const ETH_HDR_LEN: usize = 14;
const VLAN_TAG_LEN: usize = 4;
const TPID_8021Q: u16 = 0x8100;
const TPID_8021AD: u16 = 0x88A8;

/// Fail-closed sentinel stored when a configured filter name could not be resolved.
pub(crate) const L2_ACL_MISSING_FILTER_IDX: usize = usize::MAX;
/// Fail-closed sentinel stored when a configured policer name could not be resolved.
pub(crate) const L2_ACL_MISSING_POLICER_IDX: usize = usize::MAX;
/// Synthetic final implicit-discard term name matching Go `ImplicitDiscardTermName` (#18728, #20284).
pub(crate) const IMPLICIT_DISCARD_TERM_NAME: &str = "implicit-discard";

/// Zero-copy extracted L2 frame header fields for ACL evaluation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct L2FrameFields {
    pub(crate) dst_mac: [u8; 6],
    pub(crate) src_mac: [u8; 6],
    pub(crate) outer_tpid: Option<u16>,
    pub(crate) outer_vlan_id: u16,
    pub(crate) outer_pcp: u8,
    pub(crate) has_outer_vlan: bool,
    pub(crate) inner_tpid: Option<u16>,
    pub(crate) inner_vlan_id: u16,
    pub(crate) inner_pcp: u8,
    pub(crate) has_inner_vlan: bool,
    pub(crate) ether_type: u16,
    pub(crate) frame_len: u64,
}

impl L2FrameFields {
    /// Parse Ethernet + up to 2 VLAN tags (802.1Q / 802.1ad) in one pass.
    /// Rejects truncated outer/inner VLAN tags fail-closed (`None`).
    #[inline]
    pub(crate) fn parse(frame: &[u8]) -> Option<Self> {
        if frame.len() < ETH_HDR_LEN {
            return None;
        }
        let mut dst_mac = [0u8; 6];
        let mut src_mac = [0u8; 6];
        dst_mac.copy_from_slice(&frame[0..6]);
        src_mac.copy_from_slice(&frame[6..12]);

        let mut off = 12usize;
        let mut et = u16::from_be_bytes([frame[off], frame[off + 1]]);
        off += 2;

        let mut outer_tpid = None;
        let mut outer_vlan_id = 0u16;
        let mut outer_pcp = 0u8;
        let mut has_outer_vlan = false;
        let mut inner_tpid = None;
        let mut inner_vlan_id = 0u16;
        let mut inner_pcp = 0u8;
        let mut has_inner_vlan = false;

        if et == TPID_8021Q || et == TPID_8021AD {
            if frame.len() < off + VLAN_TAG_LEN {
                return None;
            }
            outer_tpid = Some(et);
            let tci = u16::from_be_bytes([frame[off], frame[off + 1]]);
            outer_vlan_id = tci & 0x0FFF;
            outer_pcp = ((tci >> 13) & 0x07) as u8;
            has_outer_vlan = true;
            et = u16::from_be_bytes([frame[off + 2], frame[off + 3]]);
            off += VLAN_TAG_LEN;

            if et == TPID_8021Q || et == TPID_8021AD {
                if frame.len() < off + VLAN_TAG_LEN {
                    return None;
                }
                inner_tpid = Some(et);
                let inner_tci = u16::from_be_bytes([frame[off], frame[off + 1]]);
                inner_vlan_id = inner_tci & 0x0FFF;
                inner_pcp = ((inner_tci >> 13) & 0x07) as u8;
                has_inner_vlan = true;
                et = u16::from_be_bytes([frame[off + 2], frame[off + 3]]);
            }
        }

        Some(Self {
            dst_mac,
            src_mac,
            outer_tpid,
            outer_vlan_id,
            outer_pcp,
            has_outer_vlan,
            inner_tpid,
            inner_vlan_id,
            inner_pcp,
            has_inner_vlan,
            ether_type: et,
            frame_len: frame.len() as u64,
        })
    }

    #[inline]
    pub(crate) fn matches_ether_type(&self, target: u16) -> bool {
        self.ether_type == target
            || self.outer_tpid == Some(target)
            || self.inner_tpid == Some(target)
    }
}

/// 48-bit MAC match with bitmask (packed as u64 for 1-instruction match).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct L2MacMatch {
    pub(crate) value: u64,
    pub(crate) mask: u64,
}

impl L2MacMatch {
    #[inline(always)]
    pub(crate) fn mac_to_u64(mac: [u8; 6]) -> u64 {
        (u64::from(mac[0]) << 40)
            | (u64::from(mac[1]) << 32)
            | (u64::from(mac[2]) << 24)
            | (u64::from(mac[3]) << 16)
            | (u64::from(mac[4]) << 8)
            | u64::from(mac[5])
    }

    #[inline(always)]
    pub(crate) fn matches(self, mac_u64: u64) -> bool {
        (mac_u64 & self.mask) == (self.value & self.mask)
    }

    /// Parse `"aa:bb:cc:dd:ee:ff"`, `"aa:bb:cc:00:00:00/ff:ff:ff:00:00:00"`, or
    /// `"aa:bb:cc:00:00:00/24"` (prefix-length mask).
    pub(crate) fn parse(spec: &str) -> Option<Self> {
        let trimmed = spec.trim();
        if let Some((addr_s, mask_s)) = trimmed.split_once('/') {
            let mac = super::parse_mac(addr_s)?;
            let mask_u64 = if let Some(m) = super::parse_mac(mask_s) {
                Self::mac_to_u64(m)
            } else {
                let prefix_len: u32 = mask_s.trim().parse().ok()?;
                if prefix_len > 48 {
                    return None;
                }
                if prefix_len == 0 {
                    0u64
                } else {
                    ((!0u64) << (48 - prefix_len)) & 0x0000_FFFF_FFFF_FFFF
                }
            };
            let value = Self::mac_to_u64(mac) & mask_u64;
            Some(Self {
                value,
                mask: mask_u64,
            })
        } else {
            let mac = super::parse_mac(trimmed)?;
            Some(Self {
                value: Self::mac_to_u64(mac),
                mask: 0x0000_FFFF_FFFF_FFFF,
            })
        }
    }
}

/// Parse an EtherType token (e.g. `"0x0806"`, `"2054"`, `"arp"`, `"ipv4"`, `"ipv6"`).
pub(crate) fn parse_ether_type(tok: &str) -> Option<u16> {
    let t = tok.trim().to_ascii_lowercase();
    match t.as_str() {
        "ipv4" | "ip" | "inet" => return Some(0x0800),
        "arp" => return Some(0x0806),
        "rarp" => return Some(0x8035),
        "vlan" | "802.1q" | "dot1q" => return Some(0x8100),
        "ipv6" | "inet6" => return Some(0x86DD),
        "mpls" | "mpls-unicast" => return Some(0x8847),
        "mpls-multicast" => return Some(0x8848),
        "lldp" => return Some(0x88CC),
        "qinq" | "802.1ad" => return Some(0x88A8),
        "lacp" | "slow-protocols" => return Some(0x8809),
        "eapol" | "802.1x" => return Some(0x888E),
        _ => {}
    }
    if let Some(hex) = t.strip_prefix("0x") {
        u16::from_str_radix(hex, 16).ok()
    } else {
        t.parse::<u16>().ok()
    }
}

/// Terminal action of an L2 ACL term.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum L2AclAction {
    Accept,
    Discard,
}

/// Result of evaluating an L2 ACL filter on a frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum L2AclVerdict {
    Accept,
    Discard,
    PolicerDiscard,
}

/// #19990: Compiled rate-mode and excess-action specification for an L2 ACL policer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct L2PolicerSpec {
    pub(crate) rate_units_per_sec: u64,
    pub(crate) burst_units: u64,
    pub(crate) is_pps: bool,
    pub(crate) discard_excess: bool,
}

impl L2PolicerSpec {
    pub(crate) fn from_snapshot(p: &crate::protocol::PolicerSnapshot) -> Self {
        let discard_excess = p.discard_excess || p.then_action.trim() == "discard";
        if p.pps_limit > 0 {
            let burst = if p.burst_packets == 0 {
                p.pps_limit.max(1)
            } else {
                p.burst_packets
            };
            Self {
                rate_units_per_sec: p.pps_limit,
                burst_units: burst,
                is_pps: true,
                discard_excess,
            }
        } else {
            let rate = if p.bandwidth_bps == 0 {
                0
            } else {
                (p.bandwidth_bps / 8).max(1)
            };
            let burst = if p.burst_bytes == 0 {
                1500
            } else {
                p.burst_bytes.max(64)
            };
            Self {
                rate_units_per_sec: rate,
                burst_units: burst,
                is_pps: false,
                discard_excess,
            }
        }
    }
}

/// Lock-free atomic token bucket for L2 ACL policers (byte-rate or PPS mode, #19990).
/// Preserves fractional nanosecond remainders and clamps `u128 -> u64` additions safely.
#[derive(Debug)]
pub(crate) struct L2AclPolicer {
    pub(crate) rate_bytes_per_sec: u64,
    pub(crate) burst_bytes: u64,
    pub(crate) is_pps: bool,
    pub(crate) discard_excess: bool,
    tokens: AtomicU64,
    last_ns: AtomicU64,
    pub(crate) conform_packets: AtomicU64,
    pub(crate) exceed_packets: AtomicU64,
}

impl L2AclPolicer {
    #[cfg(test)]
    pub(crate) fn new(rate_bytes_per_sec: u64, burst_bytes: u64) -> Self {
        let burst = if burst_bytes == 0 {
            1500
        } else {
            burst_bytes.max(64)
        };
        Self::from_spec(L2PolicerSpec {
            rate_units_per_sec: rate_bytes_per_sec,
            burst_units: burst,
            is_pps: false,
            discard_excess: true,
        })
    }

    pub(crate) fn from_spec(spec: L2PolicerSpec) -> Self {
        Self {
            rate_bytes_per_sec: spec.rate_units_per_sec,
            burst_bytes: spec.burst_units,
            is_pps: spec.is_pps,
            discard_excess: spec.discard_excess,
            tokens: AtomicU64::new(spec.burst_units),
            last_ns: AtomicU64::new(0),
            conform_packets: AtomicU64::new(0),
            exceed_packets: AtomicU64::new(0),
        }
    }

    /// Build from configured `bandwidth_bps` so non-zero rates `1..=7 bps` clamp to
    /// `1 B/s` instead of truncating to `0` (unlimited).
    #[cfg(test)]
    pub(crate) fn from_bandwidth_bps(bandwidth_bps: u64, burst_bytes: u64) -> Self {
        let rate_bytes_per_sec = if bandwidth_bps == 0 {
            0
        } else {
            (bandwidth_bps / 8).max(1)
        };
        Self::new(rate_bytes_per_sec, burst_bytes)
    }

    #[inline]
    pub(crate) fn discards_excess(&self) -> bool {
        self.discard_excess
    }

    /// Charge `bytes` (or 1 packet in PPS mode) at `now_ns`.
    /// Returns `true` if conforming, `false` if over-rate.
    #[inline]
    pub(crate) fn allow(&self, bytes: u64, now_ns: u64) -> bool {
        if self.rate_bytes_per_sec == 0 {
            self.conform_packets.fetch_add(1, Ordering::Relaxed);
            return true;
        }
        let cost = if self.is_pps { 1 } else { bytes };
        let prev_ns = self.last_ns.load(Ordering::Relaxed);
        if prev_ns == 0 {
            let _ = self
                .last_ns
                .compare_exchange(0, now_ns, Ordering::Relaxed, Ordering::Relaxed);
        } else if now_ns > prev_ns {
            let elapsed_ns = now_ns - prev_ns;
            let rate = u128::from(self.rate_bytes_per_sec);
            let added_u128 = (u128::from(elapsed_ns) * rate) / 1_000_000_000u128;
            if added_u128 > 0 {
                let burst_u128 = u128::from(self.burst_bytes);
                let (added, new_last_ns) = if added_u128 >= burst_u128 {
                    // Bucket fully refills; snap clock to now_ns with zero drift.
                    (self.burst_bytes, now_ns)
                } else {
                    // Preserve fractional nanosecond remainder: only advance last_ns by the
                    // exact nanoseconds that funded `added` whole bytes.
                    let consumed_ns = ((added_u128 * 1_000_000_000u128) / rate)
                        .min(u128::from(elapsed_ns)) as u64;
                    (added_u128 as u64, prev_ns.saturating_add(consumed_ns))
                };
                if self
                    .last_ns
                    .compare_exchange(prev_ns, new_last_ns, Ordering::Relaxed, Ordering::Relaxed)
                    .is_ok()
                {
                    let mut cur = self.tokens.load(Ordering::Relaxed);
                    loop {
                        let next = cur.saturating_add(added).min(self.burst_bytes);
                        match self.tokens.compare_exchange_weak(
                            cur,
                            next,
                            Ordering::Relaxed,
                            Ordering::Relaxed,
                        ) {
                            Ok(_) => break,
                            Err(actual) => cur = actual,
                        }
                    }
                }
            }
        }

        let mut cur = self.tokens.load(Ordering::Relaxed);
        loop {
            if cur < cost {
                self.exceed_packets.fetch_add(1, Ordering::Relaxed);
                return false;
            }
            match self.tokens.compare_exchange_weak(
                cur,
                cur - cost,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => {
                    self.conform_packets.fetch_add(1, Ordering::Relaxed);
                    return true;
                }
                Err(actual) => cur = actual,
            }
        }
    }
}

/// Atomic packet/byte counter for an L2 ACL term or named counter.
#[derive(Debug, Default)]
pub(crate) struct L2AclCounter {
    pub(crate) packets: AtomicU64,
    pub(crate) bytes: AtomicU64,
}

impl L2AclCounter {
    #[inline]
    pub(crate) fn clear(&self) {
        self.packets.store(0, Ordering::Relaxed);
        self.bytes.store(0, Ordering::Relaxed);
    }
}

#[cfg(test)]
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct L2AclCounterSnapshot {
    pub(crate) filter: String,
    pub(crate) term: String,
    pub(crate) counter_name: String,
    pub(crate) packets: u64,
    pub(crate) bytes: u64,
}

/// One compiled stateless L2 ACL term.
#[derive(Clone, Debug)]
pub(crate) struct L2AclTerm {
    pub(crate) name: String,
    pub(crate) src_macs: Vec<L2MacMatch>,
    pub(crate) dst_macs: Vec<L2MacMatch>,
    pub(crate) ether_types: Vec<u16>,
    pub(crate) outer_vlans: Vec<u16>,
    pub(crate) inner_vlans: Vec<u16>,
    pub(crate) pcps: Vec<u8>,
    pub(crate) action: L2AclAction,
    pub(crate) next_term: bool,
    pub(crate) count_name: String,
    pub(crate) policer_idx: Option<usize>,
    pub(crate) counter: Arc<L2AclCounter>,
    /// Fail-closed marker when a term had an unparseable match criterion.
    pub(crate) never_match: bool,
}

impl L2AclTerm {
    #[inline]
    pub(crate) fn has_count(&self) -> bool {
        !self.count_name.trim().is_empty()
    }

    /// True when this term terminates evaluation with no match constraints
    /// (matching Go `config.FirewallFilterHasCatchAll`).
    #[inline]
    pub(crate) fn is_unconstrained_terminal(&self) -> bool {
        !self.never_match
            && !self.next_term
            && self.src_macs.is_empty()
            && self.dst_macs.is_empty()
            && self.ether_types.is_empty()
            && self.outer_vlans.is_empty()
            && self.inner_vlans.is_empty()
            && self.pcps.is_empty()
    }

    #[inline]
    pub(crate) fn matches(&self, f: &L2FrameFields, src_u64: u64, dst_u64: u64) -> bool {
        if self.never_match {
            return false;
        }
        if !self.src_macs.is_empty() && !self.src_macs.iter().any(|m| m.matches(src_u64)) {
            return false;
        }
        if !self.dst_macs.is_empty() && !self.dst_macs.iter().any(|m| m.matches(dst_u64)) {
            return false;
        }
        if !self.ether_types.is_empty()
            && !self.ether_types.iter().any(|&et| f.matches_ether_type(et))
        {
            return false;
        }
        if !self.outer_vlans.is_empty()
            && (!f.has_outer_vlan || !self.outer_vlans.contains(&f.outer_vlan_id))
        {
            return false;
        }
        if !self.inner_vlans.is_empty()
            && (!f.has_inner_vlan || !self.inner_vlans.contains(&f.inner_vlan_id))
        {
            return false;
        }
        if !self.pcps.is_empty() && (!f.has_outer_vlan || !self.pcps.contains(&f.outer_pcp)) {
            return false;
        }
        true
    }
}

/// One compiled named `firewall family bridge` / `ethernet-switching` filter.
#[derive(Clone, Debug)]
pub(crate) struct L2AclFilter {
    pub(crate) name: String,
    pub(crate) terms: Vec<L2AclTerm>,
    pub(crate) implicit_discard_counter: Arc<L2AclCounter>,
}

impl L2AclFilter {
    #[inline]
    pub(crate) fn has_catch_all(&self) -> bool {
        self.terms.iter().any(L2AclTerm::is_unconstrained_terminal)
    }
}

/// Compiled L2 ACL program held inside `L2State`.
#[derive(Clone, Debug, Default)]
pub(crate) struct L2AclState {
    pub(crate) filters: Vec<L2AclFilter>,
    pub(crate) filter_by_name: FxHashMap<String, usize>,
    pub(crate) policers: Vec<Arc<L2AclPolicer>>,
    pub(crate) policer_by_name: FxHashMap<String, usize>,
}

impl L2AclState {
    /// Resolve a configured filter name. Non-empty unresolved names fail CLOSED
    /// via `Some(L2_ACL_MISSING_FILTER_IDX)` rather than silently bypassing ACLs.
    #[inline]
    pub(crate) fn filter_index(&self, name: &str) -> Option<usize> {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            return None;
        }
        Some(
            self.filter_by_name
                .get(trimmed)
                .copied()
                .unwrap_or(L2_ACL_MISSING_FILTER_IDX),
        )
    }

    /// Evaluate filter `filter_idx` against parsed `fields` at `now_ns`.
    /// Missing or out-of-bounds filter/policer indices fail CLOSED.
    #[inline]
    pub(crate) fn evaluate(
        &self,
        filter_idx: usize,
        fields: &L2FrameFields,
        now_ns: u64,
    ) -> L2AclVerdict {
        let Some(filter) = self.filters.get(filter_idx) else {
            return L2AclVerdict::Discard;
        };
        let src_u64 = L2MacMatch::mac_to_u64(fields.src_mac);
        let dst_u64 = L2MacMatch::mac_to_u64(fields.dst_mac);

        for term in &filter.terms {
            if !term.matches(fields, src_u64, dst_u64) {
                continue;
            }
            term.counter.packets.fetch_add(1, Ordering::Relaxed);
            term.counter
                .bytes
                .fetch_add(fields.frame_len, Ordering::Relaxed);
            if let Some(pidx) = term.policer_idx {
                let Some(policer) = self.policers.get(pidx) else {
                    return L2AclVerdict::PolicerDiscard;
                };
                if !policer.allow(fields.frame_len, now_ns) && policer.discards_excess() {
                    return L2AclVerdict::PolicerDiscard;
                }
            }
            if term.next_term {
                continue;
            }
            return match term.action {
                L2AclAction::Accept => L2AclVerdict::Accept,
                L2AclAction::Discard => L2AclVerdict::Discard,
            };
        }

        // Implicit final discard (standard Junos firewall filter semantics).
        filter
            .implicit_discard_counter
            .packets
            .fetch_add(1, Ordering::Relaxed);
        filter
            .implicit_discard_counter
            .bytes
            .fetch_add(fields.frame_len, Ordering::Relaxed);
        L2AclVerdict::Discard
    }

    /// Export per-term and implicit-discard L2 ACL counters for `ProcessStatus::filter_term_counters` (#20284).
    /// Matches `inet`/`inet6` export semantics (#16454, #16460, #18728):
    /// - Publishes `then count` authored terms (even when idle at 0).
    /// - Omits uncounted authored terms.
    /// - Appends synthetic `"implicit-discard"` at `term_ordinal == terms.len()` when the filter has no catch-all term.
    pub(crate) fn export_filter_term_counters(
        &self,
    ) -> Vec<crate::protocol::FirewallFilterTermCounterStatus> {
        let mut order: Vec<usize> = (0..self.filters.len()).collect();
        order.sort_by(|&a, &b| self.filters[a].name.cmp(&self.filters[b].name));
        let mut out = Vec::new();
        for idx in order {
            let filter = &self.filters[idx];
            for (ordinal, term) in filter.terms.iter().enumerate() {
                if !term.has_count() {
                    continue;
                }
                out.push(crate::protocol::FirewallFilterTermCounterStatus {
                    family: "bridge".to_string(),
                    filter_name: filter.name.clone(),
                    term_name: term.name.clone(),
                    term_ordinal: ordinal as u32,
                    packets: term.counter.packets.load(Ordering::Relaxed),
                    bytes: term.counter.bytes.load(Ordering::Relaxed),
                });
            }
            if !filter.has_catch_all() {
                out.push(crate::protocol::FirewallFilterTermCounterStatus {
                    family: "bridge".to_string(),
                    filter_name: filter.name.clone(),
                    term_name: IMPLICIT_DISCARD_TERM_NAME.to_string(),
                    term_ordinal: filter.terms.len() as u32,
                    packets: filter
                        .implicit_discard_counter
                        .packets
                        .load(Ordering::Relaxed),
                    bytes: filter
                        .implicit_discard_counter
                        .bytes
                        .load(Ordering::Relaxed),
                });
            }
        }
        out
    }

    /// Zero all live per-term and implicit-discard L2 ACL counters (#20284).
    pub(crate) fn clear_counters(&self) {
        for filter in &self.filters {
            for term in &filter.terms {
                term.counter.clear();
            }
            filter.implicit_discard_counter.clear();
        }
    }

    /// Snapshot all per-term L2 ACL counters for observability/tests.
    #[cfg(test)]
    pub(crate) fn snapshot_counters(&self) -> Vec<L2AclCounterSnapshot> {
        let mut out = Vec::new();
        for f in &self.filters {
            for t in &f.terms {
                out.push(L2AclCounterSnapshot {
                    filter: f.name.clone(),
                    term: t.name.clone(),
                    counter_name: t.count_name.clone(),
                    packets: t.counter.packets.load(Ordering::Relaxed),
                    bytes: t.counter.bytes.load(Ordering::Relaxed),
                });
            }
        }
        out
    }
}
