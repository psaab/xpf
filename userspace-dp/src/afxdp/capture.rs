//! In-dataplane AF_XDP packet capture (`#19586`).
//!
//! Captures live RX, TX, and tunnel-inner (post-decap / pre-encap) packets
//! directly inside the AF_XDP userspace workers where kernel `AF_PACKET` /
//! `tcpdump` is blind.
//!
//! Hot-path invariants:
//! - When disarmed, workers execute a single relaxed atomic load
//!   (`is_armed()`), predicted not-taken — zero measurable overhead on
//!   line-rate forwarding benchmarks.
//! - Zero heap allocations and zero locks on worker threads: per-worker
//!   bounded SPSC rings are pre-allocated by the control thread before arming
//!   and written with relaxed 64-bit word stores + Release head publication.
//! - Auto-disarm on packet budget exhaustion, wall-clock timeout, or missing
//!   drainer heartbeat (client disconnect lease), so forgotten captures never
//!   linger.

use arc_swap::ArcSwap;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{
    AtomicI32, AtomicU8, AtomicU16, AtomicU32, AtomicU64, AtomicUsize, Ordering,
};
use std::time::{SystemTime, UNIX_EPOCH};

/// Maximum bytes captured per packet (padded to 8-byte words).
pub(crate) const MAX_CAPTURE_SNAPLEN: usize = 2048;
const MAX_CAPTURE_WORDS: usize = MAX_CAPTURE_SNAPLEN / 8;

/// Default snaplen when caller leaves snaplen unset (0).
pub(crate) const DEFAULT_CAPTURE_SNAPLEN: u16 = 256;

/// Minimum snaplen to preserve L2+L3+L4 headers.
pub(crate) const MIN_CAPTURE_SNAPLEN: u16 = 64;

/// Default bounded per-worker SPSC ring depth (power of two).
pub(crate) const DEFAULT_CAPTURE_RING_CAPACITY: usize = 256;

/// Hard upper bound on capture timeout (seconds) so captures always auto-disarm.
pub(crate) const MAX_CAPTURE_TIMEOUT_SECS: u64 = 600;
pub(crate) const DEFAULT_CAPTURE_TIMEOUT_SECS: u64 = 30;

/// Auto-disarm if no drain/poll arrives within this idle lease window (client
/// disconnect or crashed caller safety net).
pub(crate) const DEFAULT_CAPTURE_LEASE_TIMEOUT_NS: u64 = 5_000_000_000;

/// Maximum number of explicit interface ifindexes matched in a single capture.
pub(crate) const MAX_CAPTURE_IFINDEXES: usize = 8;

/// PCAP/PCAPNG link-layer header types.
pub(crate) const LINKTYPE_ETHERNET: u16 = 1;
pub(crate) const LINKTYPE_RAW: u16 = 101;

/// Capture direction bitmask flags.
pub(crate) const CAP_DIR_RX: u8 = 1 << 0;
pub(crate) const CAP_DIR_TX: u8 = 1 << 1;
pub(crate) const CAP_DIR_TUNNEL_IN: u8 = 1 << 2;
pub(crate) const CAP_DIR_TUNNEL_OUT: u8 = 1 << 3;
pub(crate) const CAP_DIR_BOTH: u8 = CAP_DIR_RX | CAP_DIR_TX;
pub(crate) const CAP_DIR_TUNNEL_INNER: u8 = CAP_DIR_TUNNEL_IN | CAP_DIR_TUNNEL_OUT;
pub(crate) const CAP_DIR_ALL: u8 = CAP_DIR_BOTH | CAP_DIR_TUNNEL_INNER;

/// Parse a CLI/API direction string into a capture direction bitmask.
pub(crate) fn parse_capture_direction(dir: &str) -> Result<u8, String> {
    match dir.trim().to_ascii_lowercase().as_str() {
        "" | "both" => Ok(CAP_DIR_BOTH),
        "rx" | "in" | "ingress" => Ok(CAP_DIR_RX),
        "tx" | "out" | "egress" => Ok(CAP_DIR_TX),
        "tunnel-inner" | "tunnel" => Ok(CAP_DIR_TUNNEL_INNER),
        "tunnel-in" | "decap" => Ok(CAP_DIR_TUNNEL_IN),
        "tunnel-out" | "encap" => Ok(CAP_DIR_TUNNEL_OUT),
        "all" => Ok(CAP_DIR_ALL),
        other => Err(format!(
            "unsupported capture direction {other:?} (expected rx|tx|both|tunnel-inner|tunnel-in|tunnel-out|all)"
        )),
    }
}

/// Human-readable direction label for PCAPNG comments and API payloads.
pub(crate) fn direction_label(dir_bit: u8) -> &'static str {
    match dir_bit {
        CAP_DIR_RX => "rx",
        CAP_DIR_TX => "tx",
        CAP_DIR_TUNNEL_IN => "tunnel-in",
        CAP_DIR_TUNNEL_OUT => "tunnel-out",
        _ => "unknown",
    }
}

/// PCAPNG `epb_flags` direction bits (1 = inbound, 2 = outbound).
#[cfg(test)]
pub(crate) fn epb_direction_flags(dir_bit: u8) -> u32 {
    match dir_bit {
        CAP_DIR_RX | CAP_DIR_TUNNEL_IN => 1,
        CAP_DIR_TX | CAP_DIR_TUNNEL_OUT => 2,
        _ => 0,
    }
}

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
        let walk = super::walk_ipv6_ext_chain(data, off);
        if self.proto == 51 && walk.ah_present && !self.has_port_filter() {
            return true;
        }
        match walk.outcome {
            super::ExtChainOutcome::L4(l4_off, proto) => {
                if self.proto != 0 && proto != self.proto {
                    return false;
                }
                self.matches_l4_ports(data, l4_off, proto)
            }
            super::ExtChainOutcome::NoNextHeader => self.proto == 59 && !self.has_port_filter(),
            super::ExtChainOutcome::NonFirstFragment => {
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
                if super::ipv6_ext_header_is_traversable(frag_nh) || frag_nh == 59 {
                    return false;
                }
                self.proto == 0 || frag_nh == self.proto
            }
            super::ExtChainOutcome::Truncated | super::ExtChainOutcome::OverLimit => false,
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

/// Configuration for one armed capture session.
#[derive(Clone, Debug)]
pub(crate) struct CaptureSessionConfig {
    pub filter: CaptureFilter,
    pub snaplen: u16,
    pub max_packets: u64,
    pub timeout_secs: u64,
    pub ring_capacity: usize,
    pub lease_timeout_ns: u64,
}

impl Default for CaptureSessionConfig {
    fn default() -> Self {
        Self {
            filter: CaptureFilter::default(),
            snaplen: DEFAULT_CAPTURE_SNAPLEN,
            max_packets: 1000,
            timeout_secs: DEFAULT_CAPTURE_TIMEOUT_SECS,
            ring_capacity: DEFAULT_CAPTURE_RING_CAPACITY,
            lease_timeout_ns: DEFAULT_CAPTURE_LEASE_TIMEOUT_NS,
        }
    }
}

/// One drained captured packet, owned by the control/exporter thread.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CapturedPacket {
    pub ts_sec: u64,
    pub ts_nsec: u32,
    pub ifindex: i32,
    pub queue_id: u32,
    pub direction: u8,
    pub link_type: u16,
    pub orig_len: u16,
    pub data: Vec<u8>,
}

/// Cache-line-isolated atomic u64 to prevent producer/consumer false sharing.
#[repr(C, align(64))]
struct PaddedAtomicU64(AtomicU64);

impl PaddedAtomicU64 {
    fn new(v: u64) -> Self {
        Self(AtomicU64::new(v))
    }
}

/// Single pre-allocated slot in a per-worker lock-free SPSC capture ring.
/// Written only by the owning worker (before `head` Release store) and read
/// only by the control/exporter drainer (after `head` Acquire load and before
/// `tail` Release store) — zero locks and zero `unsafe`.
struct CaptureSlot {
    ts_sec: AtomicU64,
    ts_nsec: AtomicU32,
    ifindex: AtomicI32,
    queue_id: AtomicU32,
    orig_len: AtomicU16,
    cap_len: AtomicU16,
    direction: AtomicU8,
    link_type: AtomicU16,
    words: [AtomicU64; MAX_CAPTURE_WORDS],
}

impl CaptureSlot {
    fn new() -> Self {
        Self {
            ts_sec: AtomicU64::new(0),
            ts_nsec: AtomicU32::new(0),
            ifindex: AtomicI32::new(0),
            queue_id: AtomicU32::new(0),
            orig_len: AtomicU16::new(0),
            cap_len: AtomicU16::new(0),
            direction: AtomicU8::new(0),
            link_type: AtomicU16::new(LINKTYPE_ETHERNET),
            words: std::array::from_fn(|_| AtomicU64::new(0)),
        }
    }

    #[inline]
    fn write_packet(
        &self,
        ts_sec: u64,
        ts_nsec: u32,
        ifindex: i32,
        queue_id: u32,
        direction: u8,
        link_type: u16,
        orig_len: u16,
        slice: &[u8],
    ) {
        let cap_len = slice.len().min(MAX_CAPTURE_SNAPLEN);
        self.ts_sec.store(ts_sec, Ordering::Relaxed);
        self.ts_nsec.store(ts_nsec, Ordering::Relaxed);
        self.ifindex.store(ifindex, Ordering::Relaxed);
        self.queue_id.store(queue_id, Ordering::Relaxed);
        self.orig_len.store(orig_len, Ordering::Relaxed);
        self.cap_len.store(cap_len as u16, Ordering::Relaxed);
        self.direction.store(direction, Ordering::Relaxed);
        self.link_type.store(link_type, Ordering::Relaxed);

        let full_words = cap_len / 8;
        for i in 0..full_words {
            let base = i * 8;
            let word = u64::from_ne_bytes([
                slice[base],
                slice[base + 1],
                slice[base + 2],
                slice[base + 3],
                slice[base + 4],
                slice[base + 5],
                slice[base + 6],
                slice[base + 7],
            ]);
            self.words[i].store(word, Ordering::Relaxed);
        }
        let rem = cap_len % 8;
        if rem > 0 {
            let mut tail_bytes = [0u8; 8];
            tail_bytes[..rem].copy_from_slice(&slice[full_words * 8..cap_len]);
            self.words[full_words].store(u64::from_ne_bytes(tail_bytes), Ordering::Relaxed);
        }
    }

    fn read_packet(&self) -> CapturedPacket {
        let cap_len = (self.cap_len.load(Ordering::Relaxed) as usize).min(MAX_CAPTURE_SNAPLEN);
        let mut data = Vec::with_capacity(cap_len);
        let full_words = cap_len / 8;
        for i in 0..full_words {
            let word = self.words[i].load(Ordering::Relaxed);
            data.extend_from_slice(&word.to_ne_bytes());
        }
        let rem = cap_len % 8;
        if rem > 0 {
            let word = self.words[full_words].load(Ordering::Relaxed);
            data.extend_from_slice(&word.to_ne_bytes()[..rem]);
        }
        CapturedPacket {
            ts_sec: self.ts_sec.load(Ordering::Relaxed),
            ts_nsec: self.ts_nsec.load(Ordering::Relaxed),
            ifindex: self.ifindex.load(Ordering::Relaxed),
            queue_id: self.queue_id.load(Ordering::Relaxed),
            direction: self.direction.load(Ordering::Relaxed),
            link_type: self.link_type.load(Ordering::Relaxed),
            orig_len: self.orig_len.load(Ordering::Relaxed),
            data,
        }
    }
}

/// Bounded lock-free SPSC ring owned by one worker producer and drained by one
/// control/exporter consumer.
pub(crate) struct CaptureWorkerRing {
    mask: usize,
    head: PaddedAtomicU64,
    tail: PaddedAtomicU64,
    dropped: PaddedAtomicU64,
    slots: Box<[CaptureSlot]>,
}

impl CaptureWorkerRing {
    pub(crate) fn new(capacity: usize) -> Self {
        let cap = capacity.max(8).next_power_of_two().min(4096);
        let mut slots = Vec::with_capacity(cap);
        for _ in 0..cap {
            slots.push(CaptureSlot::new());
        }
        Self {
            mask: cap - 1,
            head: PaddedAtomicU64::new(0),
            tail: PaddedAtomicU64::new(0),
            dropped: PaddedAtomicU64::new(0),
            slots: slots.into_boxed_slice(),
        }
    }

    #[inline]
    pub(crate) fn capacity(&self) -> usize {
        self.mask + 1
    }

    /// Producer push (called ONLY from the owning worker thread).
    /// Returns `true` if enqueued, `false` if ring was full (packet counted as dropped).
    #[inline]
    pub(crate) fn push(
        &self,
        ts_sec: u64,
        ts_nsec: u32,
        ifindex: i32,
        queue_id: u32,
        direction: u8,
        link_type: u16,
        orig_len: u16,
        slice: &[u8],
    ) -> bool {
        let head = self.head.0.load(Ordering::Relaxed);
        let tail = self.tail.0.load(Ordering::Acquire);
        if head.wrapping_sub(tail) >= self.capacity() as u64 {
            self.dropped.0.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        let slot = &self.slots[(head as usize) & self.mask];
        slot.write_packet(
            ts_sec, ts_nsec, ifindex, queue_id, direction, link_type, orig_len, slice,
        );
        self.head.0.store(head.wrapping_add(1), Ordering::Release);
        true
    }

    /// Consumer drain (called ONLY from the control/exporter thread).
    pub(crate) fn drain_into(&self, out: &mut Vec<CapturedPacket>, max_packets: usize) -> usize {
        if max_packets == 0 {
            return 0;
        }
        let tail = self.tail.0.load(Ordering::Relaxed);
        let head = self.head.0.load(Ordering::Acquire);
        let avail = head.wrapping_sub(tail) as usize;
        let to_read = avail.min(max_packets);
        for i in 0..to_read {
            let slot = &self.slots[(tail.wrapping_add(i as u64) as usize) & self.mask];
            out.push(slot.read_packet());
        }
        if to_read > 0 {
            self.tail
                .0
                .store(tail.wrapping_add(to_read as u64), Ordering::Release);
        }
        to_read
    }

    pub(crate) fn dropped(&self) -> u64 {
        self.dropped.0.load(Ordering::Relaxed)
    }

    pub(crate) fn pending(&self) -> usize {
        let head = self.head.0.load(Ordering::Acquire);
        let tail = self.tail.0.load(Ordering::Relaxed);
        head.wrapping_sub(tail) as usize
    }
}

/// Active capture state published atomically on `arm()`.
pub(crate) struct ActiveCapture {
    pub session_id: u64,
    pub filter: CaptureFilter,
    pub snaplen: u16,
    pub max_packets: u64,
    pub started_ns: u64,
    pub deadline_ns: u64,
    pub lease_timeout_ns: u64,
    pub last_poll_ns: AtomicU64,
    pub captured_total: AtomicU64,
    pub dropped_unmapped: AtomicU64,
    pub drain_cursor: AtomicUsize,
    pub rings: Vec<Arc<CaptureWorkerRing>>,
}

/// Drain result returned to the control socket handler.
#[derive(Clone, Debug, Default)]
pub(crate) struct CaptureDrainResult {
    pub session_id: u64,
    pub armed: bool,
    pub captured_total: u64,
    pub dropped_total: u64,
    pub pending_packets: u64,
    pub remaining_ms: u64,
    pub packets: Vec<CapturedPacket>,
}

/// Status summary for the capture hub.
#[derive(Clone, Debug, Default)]
pub(crate) struct CaptureStatusSnapshot {
    pub session_id: u64,
    pub armed: bool,
    pub captured_total: u64,
    pub dropped_total: u64,
    pub pending_packets: u64,
    pub max_packets: u64,
    pub snaplen: u16,
    pub remaining_ms: u64,
}

/// Linearizably synchronize a single bit in `ObservabilityHub::any_armed` with
/// `armed_session != 0`. Called ONLY on rare arm/disarm cold-path transitions,
/// guaranteeing an expiring worker from session N can never leave session N+1's
/// mask bit cleared.
pub(in crate::afxdp) fn sync_observability_mask_bit(
    armed_session: &AtomicU64,
    mask: Option<&AtomicU8>,
    bit: u8,
) {
    let Some(mask) = mask else {
        return;
    };
    loop {
        let is_armed = armed_session.load(Ordering::SeqCst) != 0;
        if is_armed {
            mask.fetch_or(bit, Ordering::SeqCst);
        } else {
            mask.fetch_and(!bit, Ordering::SeqCst);
        }
        if (armed_session.load(Ordering::SeqCst) != 0) == is_armed {
            break;
        }
    }
}

/// Immutable tombstone for the most recently completed (idle-released) capture
/// session so trailing session-scoped drains return an idempotent terminal
/// response and stale preempted callers can never overwrite newer sessions
/// backward (#19680).
#[derive(Clone, Copy)]
struct CompletedCaptureSummary {
    session_id: u64,
    captured_total: u64,
    dropped_total: u64,
}

/// Linearizable capture lifecycle state stored in a single `ArcSwap` so the
/// `Active -> Completed` transition is atomic with zero `Empty` race window
/// and stale preempted callers can never clobber a newer capture (#19680).
enum CaptureState {
    Empty,
    Active(Arc<ActiveCapture>),
    Completed(CompletedCaptureSummary),
}

/// Shared coordinator-owned packet capture hub.
#[repr(C, align(64))]
pub(crate) struct CaptureHub {
    /// `0` when disarmed; active `session_id` (> 0) when armed.
    armed_session: AtomicU64,
    generation: AtomicU64,
    state: ArcSwap<CaptureState>,
}

impl std::fmt::Debug for CaptureHub {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CaptureHub")
            .field("armed_session", &self.armed_session.load(Ordering::Relaxed))
            .field("generation", &self.generation.load(Ordering::Relaxed))
            .finish()
    }
}

impl CaptureHub {
    pub(crate) fn new() -> Self {
        Self {
            armed_session: AtomicU64::new(0),
            generation: AtomicU64::new(0),
            state: ArcSwap::from_pointee(CaptureState::Empty),
        }
    }

    #[inline]
    fn load_active(&self) -> Option<Arc<ActiveCapture>> {
        match self.state.load().as_ref() {
            CaptureState::Active(active) => Some(Arc::clone(active)),
            CaptureState::Empty | CaptureState::Completed(_) => None,
        }
    }

    #[cfg(test)]
    #[inline]
    pub(crate) fn is_armed(&self) -> bool {
        self.armed_session.load(Ordering::Relaxed) != 0
    }

    #[inline]
    pub(crate) fn generation(&self) -> u64 {
        self.generation.load(Ordering::Relaxed)
    }

    #[inline]
    fn disarm_if_session(&self, expected_sid: u64, shared_mask: Option<&AtomicU8>) -> bool {
        if expected_sid == 0 {
            return false;
        }
        let won = self
            .armed_session
            .compare_exchange(expected_sid, 0, Ordering::SeqCst, Ordering::Acquire)
            .is_ok();
        if won {
            sync_observability_mask_bit(
                &self.armed_session,
                shared_mask,
                super::stage_profile::OBS_BIT_CAPTURE,
            );
        }
        won
    }

    /// Atomically transition `Active(expected)` -> `Completed(summary)` (or
    /// `Empty` when `force_if_disarmed`) via a single `ArcSwap::rcu` once
    /// disarmed and idle so multi-MB rings are freed with zero `Empty` gap and
    /// stale preempted workers can never clobber a newer capture (#19680).
    fn release_active_if_idle(&self, expected: &Arc<ActiveCapture>, force_if_disarmed: bool) {
        if self.armed_session.load(Ordering::Acquire) != 0 {
            return;
        }
        if !force_if_disarmed && expected.rings.iter().any(|r| r.pending() > 0) {
            return;
        }
        let next = if force_if_disarmed {
            Arc::new(CaptureState::Empty)
        } else {
            let mut dropped_total = expected.dropped_unmapped.load(Ordering::Relaxed);
            for ring in &expected.rings {
                dropped_total = dropped_total.saturating_add(ring.dropped());
            }
            Arc::new(CaptureState::Completed(CompletedCaptureSummary {
                session_id: expected.session_id,
                captured_total: expected.captured_total.load(Ordering::Acquire),
                dropped_total,
            }))
        };
        self.state.rcu(|cur| match cur.as_ref() {
            CaptureState::Active(a) if Arc::ptr_eq(a, expected) => Arc::clone(&next),
            _ => Arc::clone(cur),
        });
    }

    /// Arm a new capture session, pre-allocating one bounded SPSC ring per worker.
    /// Rejects concurrent arm attempts while an unexpired capture is active.
    /// Runs ONLY on the control thread — never on worker threads.
    pub(crate) fn arm_with_mask(
        &self,
        cfg: CaptureSessionConfig,
        worker_count: usize,
        now_ns: u64,
        shared_mask: Option<&AtomicU8>,
    ) -> Result<u64, String> {
        if self.check_expiry_with_mask(now_ns, shared_mask) {
            return Err(
                "capture session already active; stop the active capture before starting another"
                    .to_string(),
            );
        }
        let max_workers = crate::nat::MAX_NAT_HOLDER_WORKERS as usize;
        let workers = worker_count.clamp(1, max_workers);
        let snaplen = if cfg.snaplen == 0 {
            DEFAULT_CAPTURE_SNAPLEN
        } else {
            cfg.snaplen
                .clamp(MIN_CAPTURE_SNAPLEN, MAX_CAPTURE_SNAPLEN as u16)
        };
        let timeout_secs = if cfg.timeout_secs == 0 {
            DEFAULT_CAPTURE_TIMEOUT_SECS
        } else {
            cfg.timeout_secs.min(MAX_CAPTURE_TIMEOUT_SECS)
        };
        let lease_timeout_ns = if cfg.lease_timeout_ns == 0 {
            DEFAULT_CAPTURE_LEASE_TIMEOUT_NS
        } else {
            cfg.lease_timeout_ns
        };
        let ring_capacity = if cfg.ring_capacity == 0 {
            DEFAULT_CAPTURE_RING_CAPACITY
        } else {
            cfg.ring_capacity
        };
        let mut rings = Vec::with_capacity(workers);
        for _ in 0..workers {
            rings.push(Arc::new(CaptureWorkerRing::new(ring_capacity)));
        }
        let mut session_id = self
            .generation
            .fetch_add(1, Ordering::AcqRel)
            .wrapping_add(1);
        if session_id == 0 {
            session_id = self
                .generation
                .fetch_add(1, Ordering::AcqRel)
                .wrapping_add(1);
        }
        let active = Arc::new(ActiveCapture {
            session_id,
            filter: cfg.filter,
            snaplen,
            max_packets: cfg.max_packets,
            started_ns: now_ns,
            deadline_ns: now_ns.saturating_add(timeout_secs.saturating_mul(1_000_000_000)),
            lease_timeout_ns,
            last_poll_ns: AtomicU64::new(now_ns),
            captured_total: AtomicU64::new(0),
            dropped_unmapped: AtomicU64::new(0),
            drain_cursor: AtomicUsize::new(0),
            rings,
        });
        self.state.store(Arc::new(CaptureState::Active(active)));
        self.armed_session.store(session_id, Ordering::SeqCst);
        sync_observability_mask_bit(
            &self.armed_session,
            shared_mask,
            super::stage_profile::OBS_BIT_CAPTURE,
        );
        Ok(session_id)
    }

    #[cfg(test)]
    pub(crate) fn arm(
        &self,
        cfg: CaptureSessionConfig,
        worker_count: usize,
        now_ns: u64,
    ) -> Result<u64, String> {
        self.arm_with_mask(cfg, worker_count, now_ns, None)
    }

    /// Disarm capture immediately (optionally scoped to a specific session_id)
    /// and release the active ring buffers once stopped.
    pub(crate) fn disarm_with_mask(
        &self,
        session_id: Option<u64>,
        shared_mask: Option<&AtomicU8>,
    ) -> bool {
        let cur = self.armed_session.load(Ordering::Acquire);
        if let Some(expected) = session_id {
            if cur != 0 && cur != expected {
                return false;
            }
            if cur == expected {
                self.disarm_if_session(expected, shared_mask);
            }
            if let Some(active) = self.load_active()
                && active.session_id == expected
            {
                self.release_active_if_idle(&active, true);
            }
            return true;
        }
        if cur != 0 {
            self.disarm_if_session(cur, shared_mask);
        }
        if let Some(active) = self.load_active() {
            self.release_active_if_idle(&active, true);
        }
        true
    }

    #[cfg(test)]
    pub(crate) fn disarm(&self, session_id: Option<u64>) -> bool {
        self.disarm_with_mask(session_id, None)
    }

    /// Check wall-clock timeout and client poll-lease expiry; auto-disarm if expired.
    #[inline]
    pub(crate) fn check_expiry_with_mask(
        &self,
        now_ns: u64,
        shared_mask: Option<&AtomicU8>,
    ) -> bool {
        let sid = self.armed_session.load(Ordering::Acquire);
        if sid == 0 {
            return false;
        }
        let Some(active) = self.load_active() else {
            self.disarm_if_session(sid, shared_mask);
            return false;
        };
        if active.session_id != sid {
            return false;
        }
        let last_poll = active.last_poll_ns.load(Ordering::Relaxed);
        let timed_out = now_ns >= active.deadline_ns;
        let lease_expired = now_ns.saturating_sub(last_poll) >= active.lease_timeout_ns;
        let budget_exhausted = active.max_packets > 0
            && active.captured_total.load(Ordering::Acquire) >= active.max_packets;
        if timed_out || lease_expired || budget_exhausted {
            self.disarm_if_session(sid, shared_mask);
            if lease_expired || timed_out {
                self.release_active_if_idle(&active, false);
            }
            return false;
        }
        true
    }

    /// Hot-path worker capture hook. Caller SHOULD guard with
    /// `obs.any_armed_mask() & OBS_BIT_CAPTURE != 0` so the disarmed case
    /// executes only a single relaxed byte load on cache line 0.
    #[inline]
    pub(crate) fn capture_packet_with_mask(
        &self,
        worker_id: u32,
        ifindex: i32,
        queue_id: u32,
        direction: u8,
        link_type: u16,
        data: &[u8],
        now_ns: u64,
        shared_mask: Option<&AtomicU8>,
    ) -> bool {
        let sid = self.armed_session.load(Ordering::Acquire);
        if sid == 0 {
            return false;
        }
        let guard = self.state.load();
        let CaptureState::Active(active) = guard.as_ref() else {
            self.disarm_if_session(sid, shared_mask);
            return false;
        };
        if active.session_id != sid {
            return false;
        }
        if now_ns >= active.deadline_ns {
            self.disarm_if_session(sid, shared_mask);
            return false;
        }
        let last_poll = active.last_poll_ns.load(Ordering::Relaxed);
        if now_ns.saturating_sub(last_poll) >= active.lease_timeout_ns {
            self.disarm_if_session(sid, shared_mask);
            return false;
        }
        if (active.filter.direction_mask & direction) == 0 {
            return false;
        }
        if !active.filter.matches_ifindex(ifindex) {
            return false;
        }
        let matched = if link_type == LINKTYPE_RAW {
            active.filter.matches_inner_ip(data)
        } else {
            active.filter.matches_l2(data)
        };
        if !matched {
            return false;
        }
        if active.max_packets > 0
            && active.captured_total.load(Ordering::Relaxed) >= active.max_packets
        {
            self.disarm_if_session(sid, shared_mask);
            return false;
        }

        // Fail closed on out-of-range worker_id rather than aliasing onto another
        // worker's SPSC ring with modulo.
        let Some(ring) = active.rings.get(worker_id as usize) else {
            active.dropped_unmapped.fetch_add(1, Ordering::Relaxed);
            return false;
        };

        let snap = (active.snaplen as usize)
            .min(data.len())
            .min(MAX_CAPTURE_SNAPLEN);
        let (ts_sec, ts_nsec) = wall_clock_unix_ns();
        let orig_len = data.len().min(u16::MAX as usize) as u16;
        // Push to the SPSC ring FIRST; increment captured_total and disarm ONLY
        // after publication so drain() never misses the final packet.
        if !ring.push(
            ts_sec,
            ts_nsec,
            ifindex,
            queue_id,
            direction,
            link_type,
            orig_len,
            &data[..snap],
        ) {
            return false;
        }
        let prev = active.captured_total.fetch_add(1, Ordering::AcqRel);
        if active.max_packets > 0 && prev + 1 >= active.max_packets {
            self.disarm_if_session(sid, shared_mask);
        }
        true
    }

    #[cfg(test)]
    pub(crate) fn capture_packet(
        &self,
        worker_id: u32,
        ifindex: i32,
        queue_id: u32,
        direction: u8,
        link_type: u16,
        data: &[u8],
        now_ns: u64,
    ) -> bool {
        self.capture_packet_with_mask(
            worker_id, ifindex, queue_id, direction, link_type, data, now_ns, None,
        )
    }

    /// Drain captured packets fairly (round-robin across worker SPSC rings) on
    /// the control thread. Verifies `expected_session_id` when non-zero,
    /// refreshes the client lease while armed, and frees rings once disarmed
    /// and empty.
    pub(crate) fn drain_with_mask(
        &self,
        expected_session_id: Option<u64>,
        max_packets: usize,
        now_ns: u64,
        shared_mask: Option<&AtomicU8>,
    ) -> Result<CaptureDrainResult, String> {
        let active = match self.state.load().as_ref() {
            CaptureState::Active(active) => Arc::clone(active),
            CaptureState::Completed(done) => {
                if let Some(exp) = expected_session_id
                    && exp != 0
                {
                    if done.session_id == exp {
                        return Ok(CaptureDrainResult {
                            session_id: exp,
                            armed: false,
                            captured_total: done.captured_total,
                            dropped_total: done.dropped_total,
                            pending_packets: 0,
                            remaining_ms: 0,
                            packets: Vec::new(),
                        });
                    }
                    return Err(format!(
                        "capture session {exp} is not active or has already been released"
                    ));
                }
                return Ok(CaptureDrainResult::default());
            }
            CaptureState::Empty => {
                if let Some(exp) = expected_session_id
                    && exp != 0
                {
                    return Err(format!(
                        "capture session {exp} is not active or has already been released"
                    ));
                }
                return Ok(CaptureDrainResult::default());
            }
        };
        if let Some(exp) = expected_session_id
            && exp != 0
            && active.session_id != exp
        {
            return Err(format!(
                "capture session mismatch: requested {exp}, active {}",
                active.session_id
            ));
        }
        if self.armed_session.load(Ordering::Acquire) == active.session_id {
            active.last_poll_ns.store(now_ns, Ordering::Relaxed);
        }
        let limit = max_packets.clamp(1, 4096);
        let mut packets = Vec::with_capacity(limit.min(256));
        let n_rings = active.rings.len();
        if n_rings > 0 {
            let start = active.drain_cursor.fetch_add(1, Ordering::Relaxed) % n_rings;
            let fair_quota = (limit / n_rings).max(1);
            // Pass 1: fair round-robin slice per worker ring so worker 0 cannot
            // starve workers 1..N under heavy load.
            for offset in 0..n_rings {
                if packets.len() >= limit {
                    break;
                }
                let ring = &active.rings[(start + offset) % n_rings];
                let want = fair_quota.min(limit - packets.len());
                ring.drain_into(&mut packets, want);
            }
            // Pass 2: fill any remaining caller budget from rings with backlog.
            for offset in 0..n_rings {
                if packets.len() >= limit {
                    break;
                }
                let ring = &active.rings[(start + offset) % n_rings];
                let want = limit - packets.len();
                ring.drain_into(&mut packets, want);
            }
        }
        // Check expiry/disarm BEFORE summing pending_packets so any packet
        // pushed by a worker just before disarm is observed in pending_packets
        // rather than raced past and lost on idle ring release (#19680).
        let armed = self.check_expiry_with_mask(now_ns, shared_mask);
        let mut dropped_total = active.dropped_unmapped.load(Ordering::Relaxed);
        let mut pending_packets = 0u64;
        for ring in &active.rings {
            dropped_total = dropped_total.saturating_add(ring.dropped());
            pending_packets = pending_packets.saturating_add(ring.pending() as u64);
        }
        // Sort across workers by nanosecond capture timestamp for clean PCAPNG order.
        packets.sort_unstable_by_key(|p| (p.ts_sec, p.ts_nsec));
        let remaining_ms = if armed {
            active.deadline_ns.saturating_sub(now_ns) / 1_000_000
        } else {
            0
        };
        let captured_total = active.captured_total.load(Ordering::Acquire);
        let session_id = active.session_id;
        if !armed && pending_packets == 0 {
            self.release_active_if_idle(&active, false);
        }
        Ok(CaptureDrainResult {
            session_id,
            armed,
            captured_total,
            dropped_total,
            pending_packets,
            remaining_ms,
            packets,
        })
    }

    #[cfg(test)]
    pub(crate) fn drain(&self, max_packets: usize, now_ns: u64) -> CaptureDrainResult {
        self.drain_with_mask(None, max_packets, now_ns, None)
            .unwrap_or_default()
    }

    /// Snapshot current capture status without draining packets.
    pub(crate) fn status_with_mask(
        &self,
        now_ns: u64,
        shared_mask: Option<&AtomicU8>,
    ) -> CaptureStatusSnapshot {
        let Some(active) = self.load_active() else {
            return CaptureStatusSnapshot::default();
        };
        let armed = self.check_expiry_with_mask(now_ns, shared_mask);
        let mut dropped_total = active.dropped_unmapped.load(Ordering::Relaxed);
        let mut pending = 0u64;
        for ring in &active.rings {
            dropped_total = dropped_total.saturating_add(ring.dropped());
            pending = pending.saturating_add(ring.pending() as u64);
        }
        CaptureStatusSnapshot {
            session_id: active.session_id,
            armed,
            captured_total: active.captured_total.load(Ordering::Acquire),
            dropped_total,
            pending_packets: pending,
            max_packets: active.max_packets,
            snaplen: active.snaplen,
            remaining_ms: if armed {
                active.deadline_ns.saturating_sub(now_ns) / 1_000_000
            } else {
                0
            },
        }
    }
}

#[inline]
fn wall_clock_unix_ns() -> (u64, u32) {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(d) => (d.as_secs(), d.subsec_nanos()),
        Err(_) => (0, 0),
    }
}

#[path = "capture_encode.rs"]
mod encode;

pub(in crate::afxdp) use encode::{
    capture_bvi_in, capture_bvi_out, capture_tunnel_inner_out, capture_tx_exact_local_batch,
    capture_tx_exact_prepared_batch, capture_tx_local_batch, capture_tx_prepared_batch,
};
#[allow(unused_imports)]
pub(crate) use encode::{format_ip_bytes, parse_proto_filter};
#[cfg(test)]
#[allow(unused_imports)]
pub(crate) use encode::{encode_pcap, encode_pcapng};

#[cfg(test)]
#[path = "capture_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "capture_bvi_19812_tests.rs"]
mod bvi_19812_tests;
