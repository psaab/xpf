//! Two-tier O(1) fixed-slot DISCO-priority punt queue, cache-line isolated
//! atomic counters, datagram classifier, and outer L2/L3/UDP wire framing for
//! native Tailscale AF_XDP termination (#19578).

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};

use zeroize::Zeroizing;

use crate::afxdp::frame::checksum::checksum16_ipv6;
use crate::afxdp::frame::{write_eth_header_slice, write_ipv4_tunnel_header, write_ipv6_header};
use crate::afxdp::wg::{
    POLY1305_TAG_LEN, WG_DATA_HEADER_LEN, WG_TYPE_COOKIE, WG_TYPE_DATA, WG_TYPE_INITIATION,
    WG_TYPE_RESPONSE,
};
use crate::ip_proto::PROTO_UDP;
use crate::protocol::TailscalePuntPacketWire;

/// 6-byte Tailscale DISCO magic prefix: ASCII `"TS"` + UTF-8 speech balloon `💬` (`F0 9F 92 AC`).
pub(crate) const DISCO_MAGIC: [u8; 6] = [b'T', b'S', 0xf0, 0x9f, 0x92, 0xac];

/// RFC 5389 STUN fixed magic cookie at payload bytes 4..8.
pub(crate) const STUN_MAGIC_COOKIE: [u8; 4] = [0x21, 0x12, 0xa4, 0x42];

/// 4-byte DERP-over-UDP encapsulation tag (`"DERP"`).
pub(crate) const DERP_FRAME_MAGIC: [u8; 4] = *b"DERP";

/// Default bounded punt queue capacity (frames).
pub(crate) const DEFAULT_PUNT_QUEUE_CAPACITY: usize = 1024;

/// Maximum punt queue capacity clamp to bound memory under hostile config.
pub(crate) const MAX_PUNT_QUEUE_CAPACITY: usize = 4096;

/// Maximum single UDP payload bytes copied into a fixed punt queue slot.
pub(crate) const MAX_PUNT_PAYLOAD_BYTES: usize = 2048;

/// Default outer IP TTL / Hop Limit for encapsulated Tailscale UDP packets.
const DEFAULT_OUTER_TTL: u8 = 64;

/// Classification of an inbound UDP payload arriving on the claimed Tailscale port.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TailscaleDatagramClass {
    /// WireGuard transport data (`[4, 0, 0, 0]`, len >= 32): stays on AF_XDP fast path.
    WgTransportData,
    /// Tailscale DISCO probe (`TS💬`): priority-admitted (O(1) evicts non-DISCO under saturation).
    Disco,
    /// RFC 5389 STUN packet: punted to Go magicsock/endpoint discovery.
    Stun,
    /// WireGuard handshake initiation/response/cookie (types 1, 2, 3): punted to Go controller.
    WgHandshake,
    /// Untrusted inbound UDP datagram carrying `"DERP"` magic: shed under queue
    /// pressure and never re-relayed as egress (#19619).
    Derp,
    /// Internally originated relay-only egress WireGuard/handshake payload framed as
    /// `"DERP" || dst_peer_pubkey[32] || wg_payload` for Go `DERPTransport` (#19619).
    DerpEgress,
    /// Other non-DISCO/non-STUN bulk control frame on the claimed UDP port.
    Control,
}

impl TailscaleDatagramClass {
    pub(crate) fn as_wire_str(self) -> &'static str {
        match self {
            Self::WgTransportData => "wg_data",
            Self::Disco => "disco",
            Self::Stun => "stun",
            Self::WgHandshake => "handshake",
            Self::Derp => "derp",
            Self::DerpEgress => "derp_egress",
            Self::Control => "control",
        }
    }

    #[inline]
    fn is_bulk_sheddable(self) -> bool {
        matches!(self, Self::Derp | Self::DerpEgress | Self::Control)
    }
}

/// Classify a UDP payload arriving on a claimed Tailscale listen port.
#[inline]
pub(crate) fn classify_tailscale_payload(payload: &[u8]) -> TailscaleDatagramClass {
    if payload.len() >= DISCO_MAGIC.len() && payload[..6] == DISCO_MAGIC {
        return TailscaleDatagramClass::Disco;
    }
    if payload.len() >= 20 && (payload[0] & 0xc0) == 0 && payload[4..8] == STUN_MAGIC_COOKIE {
        return TailscaleDatagramClass::Stun;
    }
    if payload.len() >= 4 && payload[1] == 0 && payload[2] == 0 && payload[3] == 0 {
        match payload[0] {
            WG_TYPE_DATA if payload.len() >= WG_DATA_HEADER_LEN + POLY1305_TAG_LEN => {
                return TailscaleDatagramClass::WgTransportData;
            }
            WG_TYPE_INITIATION | WG_TYPE_RESPONSE | WG_TYPE_COOKIE => {
                return TailscaleDatagramClass::WgHandshake;
            }
            _ => {}
        }
    }
    if payload.len() >= DERP_FRAME_MAGIC.len() && payload[..4] == DERP_FRAME_MAGIC {
        return TailscaleDatagramClass::Derp;
    }
    TailscaleDatagramClass::Control
}

/// Fixed-size inline punt slot — zero per-packet heap allocation on the RX path.
#[derive(Clone)]
struct PuntSlot {
    src_ip: IpAddr,
    src_port: u16,
    dst_ip: IpAddr,
    dst_port: u16,
    class: TailscaleDatagramClass,
    payload_len: u16,
    payload: [u8; MAX_PUNT_PAYLOAD_BYTES],
}

impl Default for PuntSlot {
    fn default() -> Self {
        Self {
            src_ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            src_port: 0,
            dst_ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            dst_port: 0,
            class: TailscaleDatagramClass::Control,
            payload_len: 0,
            payload: [0u8; MAX_PUNT_PAYLOAD_BYTES],
        }
    }
}

/// Fixed-capacity O(1) circular ring of `u32` slot indexes.
struct IndexRing {
    buf: Box<[u32]>,
    head: usize,
    len: usize,
}

impl IndexRing {
    fn new(cap: usize) -> Self {
        Self {
            buf: vec![0u32; cap.max(1)].into_boxed_slice(),
            head: 0,
            len: 0,
        }
    }

    #[inline]
    fn len(&self) -> usize {
        self.len
    }

    #[inline]
    fn push_back(&mut self, idx: u32) -> bool {
        let cap = self.buf.len();
        if self.len >= cap {
            return false;
        }
        let tail = (self.head + self.len) % cap;
        self.buf[tail] = idx;
        self.len += 1;
        true
    }

    #[inline]
    fn pop_front(&mut self) -> Option<u32> {
        if self.len == 0 {
            return None;
        }
        let idx = self.buf[self.head];
        self.head = (self.head + 1) % self.buf.len();
        self.len -= 1;
        Some(idx)
    }
}

/// Two-tier fixed-slot queue backing:
/// - `slots`: pre-allocated `Box<[PuntSlot]>` of length `cap` (zero RX heap alloc)
/// - `free`: O(1) free slot ring
/// - `disco`: O(1) high-priority DISCO queue
/// - `bulk`: O(1) STUN / WG handshake / Control / DERP queue
struct TwoTierPuntInner {
    capacity: usize,
    slots: Box<[PuntSlot]>,
    free: IndexRing,
    disco: IndexRing,
    bulk: IndexRing,
}

impl TwoTierPuntInner {
    fn new(cap: usize) -> Self {
        let cap = cap.clamp(16, MAX_PUNT_QUEUE_CAPACITY);
        let mut free = IndexRing::new(cap);
        for i in 0..cap {
            let _ = free.push_back(i as u32);
        }
        Self {
            capacity: cap,
            slots: vec![PuntSlot::default(); cap].into_boxed_slice(),
            free,
            disco: IndexRing::new(cap),
            bulk: IndexRing::new(cap),
        }
    }

    #[inline]
    fn total_len(&self) -> usize {
        self.disco.len() + self.bulk.len()
    }

    #[inline]
    fn write_slot(
        &mut self,
        idx: u32,
        src_ip: IpAddr,
        src_port: u16,
        dst_ip: IpAddr,
        dst_port: u16,
        class: TailscaleDatagramClass,
        payload: &[u8],
    ) {
        let copy_len = payload.len().min(MAX_PUNT_PAYLOAD_BYTES);
        let slot = &mut self.slots[idx as usize];
        slot.src_ip = src_ip;
        slot.src_port = src_port;
        slot.dst_ip = dst_ip;
        slot.dst_port = dst_port;
        slot.class = class;
        slot.payload_len = copy_len as u16;
        slot.payload[..copy_len].copy_from_slice(&payload[..copy_len]);
    }
}

#[repr(align(64))]
pub(crate) struct AlignedRxCounters {
    pub(crate) wg_fastpath_rx_packets: AtomicU64,
    pub(crate) wg_fastpath_rx_bytes: AtomicU64,
    pub(crate) wg_fastpath_drops: AtomicU64,
}

impl AlignedRxCounters {
    pub(super) const fn new() -> Self {
        Self {
            wg_fastpath_rx_packets: AtomicU64::new(0),
            wg_fastpath_rx_bytes: AtomicU64::new(0),
            wg_fastpath_drops: AtomicU64::new(0),
        }
    }
}

#[repr(align(64))]
pub(crate) struct AlignedTxCounters {
    pub(crate) wg_fastpath_tx_packets: AtomicU64,
    pub(crate) wg_fastpath_tx_bytes: AtomicU64,
}

impl AlignedTxCounters {
    pub(super) const fn new() -> Self {
        Self {
            wg_fastpath_tx_packets: AtomicU64::new(0),
            wg_fastpath_tx_bytes: AtomicU64::new(0),
        }
    }
}

#[repr(align(64))]
pub(crate) struct AlignedStandbyCounters {
    pub(crate) ha_standby_drops: AtomicU64,
}

impl AlignedStandbyCounters {
    pub(super) const fn new() -> Self {
        Self {
            ha_standby_drops: AtomicU64::new(0),
        }
    }
}

#[repr(align(64))]
pub(crate) struct AlignedPuntCounters {
    pub(crate) disco_admitted: AtomicU64,
    pub(crate) disco_evictions: AtomicU64,
    pub(crate) stun_punted: AtomicU64,
    pub(crate) handshake_punted: AtomicU64,
    pub(crate) derp_shed: AtomicU64,
    pub(crate) queue_drops: AtomicU64,
}

impl AlignedPuntCounters {
    pub(super) const fn new() -> Self {
        Self {
            disco_admitted: AtomicU64::new(0),
            disco_evictions: AtomicU64::new(0),
            stun_punted: AtomicU64::new(0),
            handshake_punted: AtomicU64::new(0),
            derp_shed: AtomicU64::new(0),
            queue_drops: AtomicU64::new(0),
        }
    }
}

/// Bounded O(1) two-tier fixed-slot punt queue with DISCO priority
/// admission/eviction and DERP/bulk shedding.
pub(super) struct DiscoPriorityPuntQueue {
    inner: Mutex<TwoTierPuntInner>,
    capacity: AtomicUsize,
    depth: AtomicU32,
    derp_bulk_shed: AtomicBool,
    pub(super) counters: AlignedPuntCounters,
}

impl DiscoPriorityPuntQueue {
    pub(super) fn new(capacity: usize, derp_bulk_shed: bool) -> Self {
        let inner = TwoTierPuntInner::new(capacity);
        let cap = inner.capacity;
        Self {
            inner: Mutex::new(inner),
            capacity: AtomicUsize::new(cap),
            depth: AtomicU32::new(0),
            derp_bulk_shed: AtomicBool::new(derp_bulk_shed),
            counters: AlignedPuntCounters::new(),
        }
    }

    pub(super) fn reconfigure(&self, capacity: usize, derp_bulk_shed: bool) {
        let cap = capacity.clamp(16, MAX_PUNT_QUEUE_CAPACITY);
        self.derp_bulk_shed.store(derp_bulk_shed, Ordering::Relaxed);
        if self.capacity.load(Ordering::Acquire) == cap {
            return;
        }
        // Allocate replacement slab outside the queue mutex so RX punt workers
        // are never stalled behind heap allocation.
        let mut next = TwoTierPuntInner::new(cap);
        let old = {
            let mut q = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if q.capacity == cap {
                self.capacity.store(cap, Ordering::Release);
                return;
            }
            let mut dropped: u64 = 0;

            while let Some(old_idx) = q.disco.pop_front() {
                if let Some(new_idx) = next.free.pop_front() {
                    next.slots[new_idx as usize] = q.slots[old_idx as usize].clone();
                    let _ = next.disco.push_back(new_idx);
                } else {
                    dropped += 1;
                }
            }
            while let Some(old_idx) = q.bulk.pop_front() {
                if let Some(new_idx) = next.free.pop_front() {
                    next.slots[new_idx as usize] = q.slots[old_idx as usize].clone();
                    let _ = next.bulk.push_back(new_idx);
                } else {
                    dropped += 1;
                }
            }
            if dropped > 0 {
                self.counters
                    .queue_drops
                    .fetch_add(dropped, Ordering::Relaxed);
            }
            self.depth.store(next.total_len() as u32, Ordering::Relaxed);
            self.capacity.store(cap, Ordering::Release);
            std::mem::replace(&mut *q, next)
        };
        drop(old);
    }

    pub(super) fn clear(&self) {
        let cap = self.capacity.load(Ordering::Acquire);
        let fresh = TwoTierPuntInner::new(cap);
        let old = {
            let mut q = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            self.depth.store(0, Ordering::Relaxed);
            std::mem::replace(&mut *q, fresh)
        };
        drop(old);
    }

    /// Admit a punted frame in O(1) with zero heap allocations.
    pub(super) fn enqueue_slice(
        &self,
        src_ip: IpAddr,
        src_port: u16,
        dst_ip: IpAddr,
        dst_port: u16,
        class: TailscaleDatagramClass,
        payload: &[u8],
    ) -> Result<TailscaleDatagramClass, bool> {
        let mut q = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let cap = q.capacity.max(1);
        let total = q.total_len();

        if class.is_bulk_sheddable()
            && self.derp_bulk_shed.load(Ordering::Relaxed)
            && total * 4 >= cap * 3
        {
            self.counters.derp_shed.fetch_add(1, Ordering::Relaxed);
            return Err(true);
        }

        let slot_idx = if let Some(idx) = q.free.pop_front() {
            idx
        } else if class == TailscaleDatagramClass::Disco {
            if let Some(victim_idx) = q.bulk.pop_front() {
                self.counters
                    .disco_evictions
                    .fetch_add(1, Ordering::Relaxed);
                victim_idx
            } else {
                self.counters.queue_drops.fetch_add(1, Ordering::Relaxed);
                return Err(false);
            }
        } else {
            self.counters.queue_drops.fetch_add(1, Ordering::Relaxed);
            return Err(false);
        };

        q.write_slot(slot_idx, src_ip, src_port, dst_ip, dst_port, class, payload);
        if class == TailscaleDatagramClass::Disco {
            let _ = q.disco.push_back(slot_idx);
            self.counters.disco_admitted.fetch_add(1, Ordering::Relaxed);
        } else {
            let _ = q.bulk.push_back(slot_idx);
            match class {
                TailscaleDatagramClass::Stun => {
                    self.counters.stun_punted.fetch_add(1, Ordering::Relaxed);
                }
                TailscaleDatagramClass::WgHandshake => {
                    self.counters
                        .handshake_punted
                        .fetch_add(1, Ordering::Relaxed);
                }
                _ => {}
            }
        }
        self.depth.store(q.total_len() as u32, Ordering::Relaxed);
        Ok(class)
    }

    pub(super) fn drain(&self, interface: &str, max: usize) -> Vec<TailscalePuntPacketWire> {
        let limit = if max == 0 { 256 } else { max.min(4096) };
        let mut q = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let count = q.total_len().min(limit);
        let mut out = Vec::with_capacity(count);

        while out.len() < limit {
            let idx = match q.disco.pop_front().or_else(|| q.bulk.pop_front()) {
                Some(i) => i,
                None => break,
            };
            {
                let e = &q.slots[idx as usize];
                let plen = (e.payload_len as usize).min(MAX_PUNT_PAYLOAD_BYTES);
                out.push(TailscalePuntPacketWire {
                    interface: interface.to_string(),
                    src_ip: e.src_ip.to_string(),
                    src_port: e.src_port,
                    dst_ip: e.dst_ip.to_string(),
                    dst_port: e.dst_port,
                    kind: e.class.as_wire_str().to_string(),
                    payload_hex: encode_hex(&e.payload[..plen]),
                });
            }
            let _ = q.free.push_back(idx);
        }
        self.depth.store(q.total_len() as u32, Ordering::Relaxed);
        out
    }

    #[inline]
    pub(super) fn depth(&self) -> u32 {
        self.depth.load(Ordering::Relaxed)
    }

    /// Enqueue a `"DERP" || peer_pubkey[32] || wg_payload` egress relay fallback
    /// frame for a peer that has a DERP region but no direct UDP endpoint (#19619).
    pub(super) fn enqueue_derp_egress_fallback(
        &self,
        peer_pubkey: &[u8; 32],
        wg_payload: &[u8],
    ) -> Result<TailscaleDatagramClass, bool> {
        let total_len = DERP_FRAME_MAGIC.len() + 32 + wg_payload.len();
        if total_len > MAX_PUNT_PAYLOAD_BYTES {
            return Err(false);
        }
        let mut buf = [0u8; MAX_PUNT_PAYLOAD_BYTES];
        buf[..4].copy_from_slice(&DERP_FRAME_MAGIC);
        buf[4..36].copy_from_slice(peer_pubkey);
        buf[36..total_len].copy_from_slice(wg_payload);
        self.enqueue_slice(
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            0,
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            0,
            TailscaleDatagramClass::DerpEgress,
            &buf[..total_len],
        )
    }
}

/// Write outer Ethernet(+optional 802.1Q VLAN) + IPv4/IPv6 + UDP headers around
/// an already-written WG payload at `out[outer_eth_len + outer_ip_len + 8..]`.
#[expect(
    clippy::too_many_arguments,
    reason = "outer L2/L3/L4 wire header fields"
)]
pub(super) fn write_outer_l2_l3_udp_headers(
    out: &mut [u8],
    dst_mac: [u8; 6],
    src_mac: [u8; 6],
    vlan_id: u16,
    src_ip: IpAddr,
    dst_ip: IpAddr,
    src_port: u16,
    dst_port: u16,
    outer_tos: u8,
    no_transport_checksum: bool,
    wg_payload_len: usize,
) -> Option<usize> {
    let outer_eth_len: usize = if vlan_id > 0 { 18 } else { 14 };
    let udp_len = 8usize.checked_add(wg_payload_len)?;
    let udp_len_u16 = u16::try_from(udp_len).ok()?;

    match (src_ip, dst_ip) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => {
            let outer_ip_start: usize = outer_eth_len;
            let udp_start: usize = outer_ip_start + 20;
            let frame_len = udp_start.checked_add(udp_len)?;
            let total_len_u16 = u16::try_from(20usize.checked_add(udp_len)?).ok()?;
            write_eth_header_slice(
                out.get_mut(..outer_eth_len)?,
                dst_mac,
                src_mac,
                vlan_id,
                0x0800,
            )?;
            write_ipv4_tunnel_header(
                out.get_mut(outer_ip_start..udp_start)?,
                src,
                dst,
                PROTO_UDP,
                outer_tos,
                DEFAULT_OUTER_TTL,
                total_len_u16,
                false,
            )?;
            write_udp_header_inline(
                out.get_mut(udp_start..udp_start + 8)?,
                src_port,
                dst_port,
                udp_len_u16,
                0,
            );
            if !no_transport_checksum {
                let csum = udp_v4_checksum(src, dst, &out[udp_start..frame_len]);
                out[udp_start + 6..udp_start + 8].copy_from_slice(&csum.to_be_bytes());
            }
            Some(frame_len)
        }
        (IpAddr::V6(src), IpAddr::V6(dst)) => {
            let outer_ip_start: usize = outer_eth_len;
            let udp_start: usize = outer_ip_start + 40;
            let frame_len = udp_start.checked_add(udp_len)?;
            write_eth_header_slice(
                out.get_mut(..outer_eth_len)?,
                dst_mac,
                src_mac,
                vlan_id,
                0x86dd,
            )?;
            write_ipv6_header(
                out.get_mut(outer_ip_start..udp_start)?,
                src,
                dst,
                PROTO_UDP,
                outer_tos,
                0,
                DEFAULT_OUTER_TTL,
                udp_len_u16,
            )?;
            write_udp_header_inline(
                out.get_mut(udp_start..udp_start + 8)?,
                src_port,
                dst_port,
                udp_len_u16,
                0,
            );
            // RFC 8200 §8.1: UDP over IPv6 MUST carry a non-zero checksum
            // (0x0000 canonicalizes to 0xFFFF); NEVER honor `no_transport_checksum` on IPv6.
            let raw = checksum16_ipv6(src, dst, PROTO_UDP, &out[udp_start..frame_len]);
            let csum = if raw == 0 { 0xffff } else { raw };
            out[udp_start + 6..udp_start + 8].copy_from_slice(&csum.to_be_bytes());
            Some(frame_len)
        }
        _ => None,
    }
}

#[inline]
fn write_udp_header_inline(buf: &mut [u8], src_port: u16, dst_port: u16, len: u16, csum: u16) {
    buf[0..2].copy_from_slice(&src_port.to_be_bytes());
    buf[2..4].copy_from_slice(&dst_port.to_be_bytes());
    buf[4..6].copy_from_slice(&len.to_be_bytes());
    buf[6..8].copy_from_slice(&csum.to_be_bytes());
}

fn udp_v4_checksum(src: Ipv4Addr, dst: Ipv4Addr, udp_segment: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let s = src.octets();
    let d = dst.octets();
    sum += u16::from_be_bytes([s[0], s[1]]) as u32;
    sum += u16::from_be_bytes([s[2], s[3]]) as u32;
    sum += u16::from_be_bytes([d[0], d[1]]) as u32;
    sum += u16::from_be_bytes([d[2], d[3]]) as u32;
    sum += PROTO_UDP as u32;
    sum += udp_segment.len() as u32;

    let mut i = 0;
    while i + 1 < udp_segment.len() {
        sum += u16::from_be_bytes([udp_segment[i], udp_segment[i + 1]]) as u32;
        i += 2;
    }
    if i < udp_segment.len() {
        sum += (udp_segment[i] as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    let res = !(sum as u16);
    if res == 0 { 0xffff } else { res }
}

pub(crate) fn decode_hex_32(hex: &str) -> Result<[u8; 32], String> {
    let trimmed = hex.trim();
    if trimmed.len() != 64 {
        return Err(format!("expected 64 hex chars, got {}", trimmed.len()));
    }
    let bytes = trimmed.as_bytes();
    let mut out = [0u8; 32];
    for i in 0..32 {
        let hi = hex_nibble(bytes[i * 2]).ok_or_else(|| "invalid hex char".to_string())?;
        let lo = hex_nibble(bytes[i * 2 + 1]).ok_or_else(|| "invalid hex char".to_string())?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

/// Decode 64 hex characters directly into a `Zeroizing<[u8; 32]>` without
/// ever copying secret key material by value on the stack.
pub(crate) fn decode_hex_32_zeroizing(hex: &str) -> Result<Zeroizing<[u8; 32]>, String> {
    let trimmed = hex.trim();
    if trimmed.len() != 64 {
        return Err(format!("expected 64 hex chars, got {}", trimmed.len()));
    }
    let bytes = trimmed.as_bytes();
    let mut out = Zeroizing::new([0u8; 32]);
    for i in 0..32 {
        let hi = hex_nibble(bytes[i * 2]).ok_or_else(|| "invalid hex char".to_string())?;
        let lo = hex_nibble(bytes[i * 2 + 1]).ok_or_else(|| "invalid hex char".to_string())?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

pub(crate) fn decode_hex_bytes(hex: &str, max_bytes: usize) -> Result<Vec<u8>, String> {
    let trimmed = hex.trim();
    if trimmed.len() % 2 != 0 {
        return Err("odd hex length".to_string());
    }
    let byte_len = trimmed.len() / 2;
    if byte_len > max_bytes {
        return Err(format!("payload {} exceeds cap {}", byte_len, max_bytes));
    }
    let bytes = trimmed.as_bytes();
    let mut out = Vec::with_capacity(byte_len);
    for i in 0..byte_len {
        let hi = hex_nibble(bytes[i * 2]).ok_or_else(|| "invalid hex char".to_string())?;
        let lo = hex_nibble(bytes[i * 2 + 1]).ok_or_else(|| "invalid hex char".to_string())?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

#[inline]
fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub(crate) fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}
