//! Zero-allocation packet capture filter matching (split out of `capture.rs` for modularity).

use super::{CAP_DIR_BOTH, MAX_CAPTURE_IFINDEXES};
use std::net::IpAddr;

/// Fixed-size, Copy IP prefix filter evaluated with zero allocation on the hot path.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct CapturePrefixFilter {
    pub active: bool,
    pub is_v6: bool,
    pub v4_addr: u32,
    pub v4_mask: u32,
    pub v6_addr: u128,
    pub v6_mask: u128,
}

impl CapturePrefixFilter {
    pub(crate) fn parse(spec: &str) -> Result<Self, String> {
        let trimmed = spec.trim();
        if trimmed.is_empty() {
            return Ok(Self::default());
        }
        if let Some((ip_str, prefix_str)) = trimmed.split_once('/') {
            let ip: IpAddr = ip_str
                .parse()
                .map_err(|_| format!("invalid IP prefix {trimmed:?}"))?;
            let prefix_len: u8 = prefix_str
                .parse()
                .map_err(|_| format!("invalid prefix length in {trimmed:?}"))?;
            match ip {
                IpAddr::V4(v4) => {
                    if prefix_len > 32 {
                        return Err(format!("IPv4 prefix length {prefix_len} out of range"));
                    }
                    let mask = if prefix_len == 0 {
                        0u32
                    } else {
                        u32::MAX << (32 - prefix_len)
                    };
                    Ok(Self {
                        active: true,
                        is_v6: false,
                        v4_addr: u32::from(v4) & mask,
                        v4_mask: mask,
                        v6_addr: 0,
                        v6_mask: 0,
                    })
                }
                IpAddr::V6(v6) => {
                    if prefix_len > 128 {
                        return Err(format!("IPv6 prefix length {prefix_len} out of range"));
                    }
                    let mask = if prefix_len == 0 {
                        0u128
                    } else {
                        u128::MAX << (128 - prefix_len)
                    };
                    Ok(Self {
                        active: true,
                        is_v6: true,
                        v4_addr: 0,
                        v4_mask: 0,
                        v6_addr: u128::from(v6) & mask,
                        v6_mask: mask,
                    })
                }
            }
        } else {
            let ip: IpAddr = trimmed
                .parse()
                .map_err(|_| format!("invalid IP address {trimmed:?}"))?;
            match ip {
                IpAddr::V4(v4) => Ok(Self {
                    active: true,
                    is_v6: false,
                    v4_addr: u32::from(v4),
                    v4_mask: u32::MAX,
                    v6_addr: 0,
                    v6_mask: 0,
                }),
                IpAddr::V6(v6) => Ok(Self {
                    active: true,
                    is_v6: true,
                    v4_addr: 0,
                    v4_mask: 0,
                    v6_addr: u128::from(v6),
                    v6_mask: u128::MAX,
                }),
            }
        }
    }

    #[inline]
    pub(crate) fn matches_v4(&self, ip: u32) -> bool {
        !self.active || (!self.is_v6 && (ip & self.v4_mask) == self.v4_addr)
    }

    #[inline]
    pub(crate) fn matches_v6(&self, ip: u128) -> bool {
        !self.active || (self.is_v6 && (ip & self.v6_mask) == self.v6_addr)
    }

    #[inline]
    pub(crate) fn matches_ip(&self, ip: IpAddr) -> bool {
        if !self.active {
            return true;
        }
        match ip {
            IpAddr::V4(v4) => self.matches_v4(u32::from(v4)),
            IpAddr::V6(v6) => self.matches_v6(u128::from(v6)),
        }
    }
}

/// Optional VLAN / QinQ unit scope enforced on raw parent-binding L2 frames
/// when a capture is requested on a named logical VLAN unit (#19697).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct CaptureVlanFilter {
    pub active: bool,
    pub outer_vid: u16,
    /// Inner C-TAG VID (`0` = single-tag 802.1Q; `> 0` = QinQ).
    pub inner_vid: u16,
    /// Outer S-TAG TPID (`0` = default `0x88a8` for QinQ or any 802.1Q/802.1ad for single-tag).
    pub outer_tpid: u16,
    /// True when the named single-tag VLAN unit is also the parent's `native_vlan_id`.
    pub accept_untagged: bool,
}

impl CaptureVlanFilter {
    #[inline]
    fn matches_tags(
        self,
        tag0: Option<(u16, u16)>,
        tag1: Option<(u16, u16)>,
        extra_tags: bool,
    ) -> bool {
        if !self.active {
            return true;
        }
        if extra_tags {
            return false;
        }
        if self.inner_vid > 0 {
            let (Some((t0, v0)), Some((t1, v1))) = (tag0, tag1) else {
                return false;
            };
            let exp_outer_tpid = if self.outer_tpid != 0 {
                self.outer_tpid
            } else {
                0x88a8
            };
            return t0 == exp_outer_tpid
                && v0 == self.outer_vid
                && t1 == 0x8100
                && v1 == self.inner_vid;
        }
        match (tag0, tag1) {
            (None, None) => self.accept_untagged,
            (Some((t0, v0)), None) => {
                (self.outer_tpid == 0 || t0 == self.outer_tpid) && v0 == self.outer_vid
            }
            _ => false,
        }
    }
}

/// Lightweight fast-path match filter for AF_XDP packet capture.
/// Zero-allocation and `Copy` so it lives inline in worker-hot config.
#[derive(Clone, Copy, Debug)]
pub(crate) struct CaptureFilter {
    pub direction_mask: u8,
    pub ifindexes: [i32; MAX_CAPTURE_IFINDEXES],
    pub ifindex_count: u8,
    pub vlan: CaptureVlanFilter,
    pub proto: u8,
    pub arp_only: bool,
    pub host: CapturePrefixFilter,
    pub src: CapturePrefixFilter,
    pub dst: CapturePrefixFilter,
    pub port: u16,
    pub src_port: u16,
    pub dst_port: u16,
}

impl Default for CaptureFilter {
    fn default() -> Self {
        Self {
            direction_mask: CAP_DIR_BOTH,
            ifindexes: [0; MAX_CAPTURE_IFINDEXES],
            ifindex_count: 0,
            vlan: CaptureVlanFilter::default(),
            proto: 0,
            arp_only: false,
            host: CapturePrefixFilter::default(),
            src: CapturePrefixFilter::default(),
            dst: CapturePrefixFilter::default(),
            port: 0,
            src_port: 0,
            dst_port: 0,
        }
    }
}

impl CaptureFilter {
    #[inline]
    pub(crate) fn matches_ifindex(&self, ifindex: i32) -> bool {
        if self.ifindex_count == 0 {
            return true;
        }
        let n = (self.ifindex_count as usize).min(MAX_CAPTURE_IFINDEXES);
        for &target in &self.ifindexes[..n] {
            if target == ifindex {
                return true;
            }
        }
        false
    }

    #[inline]
    pub(crate) fn pass_all_l3_l4(&self) -> bool {
        !self.arp_only
            && self.proto == 0
            && !self.host.active
            && !self.src.active
            && !self.dst.active
            && self.port == 0
            && self.src_port == 0
            && self.dst_port == 0
    }

    /// Match a full L2 Ethernet frame (enforcing optional VLAN/QinQ unit scope
    /// and skipping 802.1Q / QinQ VLAN tags for L3/L4 matching).
    #[inline]
    pub(crate) fn matches_l2(&self, data: &[u8]) -> bool {
        if !self.vlan.active && self.pass_all_l3_l4() {
            return true;
        }
        if data.len() < 14 {
            return false;
        }
        let mut et = u16::from_be_bytes([data[12], data[13]]);
        let mut off = 14usize;
        let mut tag0: Option<(u16, u16)> = None;
        let mut tag1: Option<(u16, u16)> = None;
        let mut extra_tags = false;
        while et == 0x8100 || et == 0x88a8 || (tag0.is_none() && et == 0x9100) {
            if data.len() < off + 4 {
                return false;
            }
            let vid = u16::from_be_bytes([data[off], data[off + 1]]) & 0x0fff;
            if tag0.is_none() {
                tag0 = Some((et, vid));
            } else if tag1.is_none() {
                tag1 = Some((et, vid));
            } else {
                extra_tags = true;
            }
            et = u16::from_be_bytes([data[off + 2], data[off + 3]]);
            off += 4;
        }
        if !self.vlan.matches_tags(tag0, tag1, extra_tags) {
            return false;
        }
        if self.pass_all_l3_l4() {
            return true;
        }
        if self.arp_only {
            return et == 0x0806;
        }
        match et {
            0x0800 => self.matches_ipv4(data, off),
            0x86dd => self.matches_ipv6(data, off),
            _ => false,
        }
    }

    /// Match a bare inner IP packet (tunnel-inner decap/encap payload).
    #[inline]
    pub(crate) fn matches_inner_ip(&self, data: &[u8]) -> bool {
        if self.pass_all_l3_l4() {
            return true;
        }
        if self.arp_only || data.is_empty() {
            return false;
        }
        match data[0] >> 4 {
            4 => self.matches_ipv4(data, 0),
            6 => self.matches_ipv6(data, 0),
            _ => false,
        }
    }

    #[inline]
    fn matches_ipv4(&self, data: &[u8], off: usize) -> bool {
        if data.len() < off + 20 {
            return false;
        }
        let ihl = ((data[off] & 0x0f) as usize) * 4;
        if ihl < 20 || data.len() < off + ihl {
            return false;
        }
        let proto = data[off + 9];
        if self.proto != 0 && proto != self.proto {
            return false;
        }
        let src = u32::from_be_bytes([
            data[off + 12],
            data[off + 13],
            data[off + 14],
            data[off + 15],
        ]);
        let dst = u32::from_be_bytes([
            data[off + 16],
            data[off + 17],
            data[off + 18],
            data[off + 19],
        ]);
        if self.host.active && !self.host.matches_v4(src) && !self.host.matches_v4(dst) {
            return false;
        }
        if self.src.active && !self.src.matches_v4(src) {
            return false;
        }
        if self.dst.active && !self.dst.matches_v4(dst) {
            return false;
        }
        // Non-initial IPv4 fragments carry payload bytes rather than an L4
        // header (#19688). Keep IP/protocol-only captures intact, but never
        // interpret fragment payload bytes as TCP/UDP ports.
        let frag_offset = u16::from_be_bytes([data[off + 6], data[off + 7]]) & 0x1fff;
        if frag_offset != 0 {
            return !self.has_port_filter();
        }
        self.matches_l4_ports(data, off + ihl, proto)
    }

    #[inline]
    fn matches_ipv6(&self, data: &[u8], off: usize) -> bool {
        if data.len() < off + 40 {
            return false;
        }
        let mut src_bytes = [0u8; 16];
        let mut dst_bytes = [0u8; 16];
        src_bytes.copy_from_slice(&data[off + 8..off + 24]);
        dst_bytes.copy_from_slice(&data[off + 24..off + 40]);
        let src = u128::from_be_bytes(src_bytes);
        let dst = u128::from_be_bytes(dst_bytes);
        if self.host.active && !self.host.matches_v6(src) && !self.host.matches_v6(dst) {
            return false;
        }
        if self.src.active && !self.src.matches_v6(src) {
            return false;
        }
        if self.dst.active && !self.dst.matches_v6(dst) {
            return false;
        }
        // Only walk IPv6 extension headers when armed filtering needs transport
        // protocol or L4 port inspection (#19687). Address-only filters exit
        // without walking extension chains.
        if self.proto == 0 && !self.has_port_filter() {
            return true;
        }
        let walk = crate::afxdp::walk_ipv6_ext_chain(data, off);
        if self.proto == 51 && walk.ah_present && !self.has_port_filter() {
            return true;
        }
        match walk.outcome {
            crate::afxdp::ExtChainOutcome::L4(l4_off, proto) => {
                if self.proto != 0 && proto != self.proto {
                    return false;
                }
                self.matches_l4_ports(data, l4_off, proto)
            }
            crate::afxdp::ExtChainOutcome::NoNextHeader => {
                self.proto == 59 && !self.has_port_filter()
            }
            crate::afxdp::ExtChainOutcome::NonFirstFragment => {
                // #20425: parity with IPv4 (#19688) — protocol-only captures keep
                // non-initial IPv6 fragments whose Fragment Next Header names an
                // unambiguous terminal protocol matching `self.proto`, while port
                // filters and further-extension-header chains still fail closed.
                if self.has_port_filter() {
                    return false;
                }
                let Some(frag_nh) = walk
                    .first_non_atomic_fragment
                    .or(walk.fragment)
                    .and_then(|f| f.bytes)
                    .map(|b| b[0])
                else {
                    return false;
                };
                if frag_nh == 51 {
                    return self.proto == 0 || self.proto == 51;
                }
                if crate::afxdp::ipv6_ext_header_is_traversable(frag_nh) || frag_nh == 59 {
                    return false;
                }
                self.proto == 0 || frag_nh == self.proto
            }
            crate::afxdp::ExtChainOutcome::Truncated
            | crate::afxdp::ExtChainOutcome::OverLimit => false,
        }
    }

    #[inline]
    fn has_port_filter(&self) -> bool {
        self.port != 0 || self.src_port != 0 || self.dst_port != 0
    }

    #[inline]
    fn matches_l4_ports(&self, data: &[u8], l4_off: usize, proto: u8) -> bool {
        if !self.has_port_filter() {
            return true;
        }
        if proto != 6 && proto != 17 {
            return false;
        }
        if data.len() < l4_off + 4 {
            return false;
        }
        let sp = u16::from_be_bytes([data[l4_off], data[l4_off + 1]]);
        let dp = u16::from_be_bytes([data[l4_off + 2], data[l4_off + 3]]);
        if self.port != 0 && sp != self.port && dp != self.port {
            return false;
        }
        if self.src_port != 0 && sp != self.src_port {
            return false;
        }
        if self.dst_port != 0 && dp != self.dst_port {
            return false;
        }
        true
    }
}
