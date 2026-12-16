//! #14645/#15102: bounded reassembly of outer-fragmented tunnel datagrams.
//!
//! A tunnel endpoint is the IP host for its outer datagram, so it must
//! reassemble that datagram before decap (RFC 1122 section 3.3.2). Before
//! #14645 the GRE head reached `try_native_gre_decap_from_frame`, which
//! correctly refused a truncated inner, while tails were steered elsewhere
//! and never reassembled anywhere. #15102 is the WireGuard sibling: the
//! first fragment was claimed and failed AEAD as a truncated record, and
//! non-first fragments went to the kernel.
//!
//! This is a deliberately small, per-worker pool. It accepts only fragments
//! the caller has already identified as tunnel traffic (GRE head protocol
//! GRE / tail wire protocol GRE, or WG head UDP to a steered listener /
//! tail whose first fragment was admitted), keyed by the outer reassembly
//! identity. The upper-layer protocol is carried in the key and in the
//! completed meta, so a GRE datagram and a WG datagram that share an outer
//! identity can never splice. Bounds: at most 64 incomplete datagrams, at
//! most 64 KiB reassembled per datagram, 32 fragments per datagram, and a
//! 10-second incomplete lifetime. Every refusal is fail-closed and counted
//! in [`GRE_OUTER_FRAG_DROPS`]; a completed datagram is returned exactly
//! once as a synthetic unfragmented frame for the ordinary decap path.
//!
//! #16028/#19529: state CREATION is head-only, protocol-isolated, and
//! per-source sub-quota'd. `OfferAdmission::Head` (GRE: caller proved the
//! outer tuple names a configured endpoint via the full `match_tunnel_endpoint`
//! — transport domain, GRE key, resolved transport egress, ingress
//! host-inbound — or WG: caller proved listener/zone/ownership + canonical
//! `WG_TYPE_DATA` + live `receiver_index`) is the only mode that may create an
//! entry; a tail consults the pool and buffers only against a head-created
//! entry, so a tail flood creates no state. Each tunnel protocol (`PROTO_GRE`,
//! `PROTO_UDP`) may hold at most [`MAX_GRE_FRAG_DATAGRAMS_PER_PROTO`] entries
//! (half the shared pool), guaranteeing neither protocol can starve the other
//! even under multi-source floods. Within a protocol's reservation, any single
//! outer source (IPv4 /32 or IPv6 /64 prefix) may hold at most
//! [`MAX_GRE_FRAG_DATAGRAMS_PER_SRC`] entries (half the protocol slice), so
//! one peer or flooding IPv6 /64 cannot starve another peer; entries
//! contributed by another protocol or source are never evicted.

use super::frame::IPV6_GENERIC_EXT_HEADERS;
use super::types::UserspaceDpMeta;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};

pub(super) const MAX_GRE_FRAG_DATAGRAMS: usize = 64;
pub(super) const MAX_GRE_FRAG_BYTES: usize = 64 * 1024;
pub(super) const MAX_GRE_FRAGS_PER_DATAGRAM: usize = 32;
pub(super) const GRE_FRAG_TIMEOUT_NS: u64 = 10_000_000_000;
/// #19529: per-protocol cap within the shared 64-entry pool.
/// Neither GRE (`PROTO_GRE`) nor WireGuard (`PROTO_UDP`) may hold more than
/// half the shared pool, so even a multi-source flood in one protocol can
/// never exhaust the other protocol's reassembly reservation.
pub(super) const MAX_GRE_FRAG_DATAGRAMS_PER_PROTO: usize = MAX_GRE_FRAG_DATAGRAMS / 2;
/// #16028/#19529: per-outer-source sub-quota (half of a protocol's slice;
/// aggregated by /64 prefix for IPv6). One source (or IPv6 /64) may hold at
/// most half of its protocol's reservation, so a second peer in the same
/// protocol always has room available. No eviction: an over-quota head is a
/// counted drop, never a reason to evict another source's or protocol's entry.
pub(super) const MAX_GRE_FRAG_DATAGRAMS_PER_SRC: usize = MAX_GRE_FRAG_DATAGRAMS_PER_PROTO / 2;

const _: () = {
    assert!(MAX_GRE_FRAG_DATAGRAMS_PER_PROTO * 2 <= MAX_GRE_FRAG_DATAGRAMS);
    assert!(MAX_GRE_FRAG_DATAGRAMS_PER_SRC * 2 <= MAX_GRE_FRAG_DATAGRAMS_PER_PROTO);
    assert!(MAX_GRE_FRAG_DATAGRAMS_PER_SRC > 0);
};

/// #16028: whether an offered fragment may CREATE a new pool entry.
/// `Head` = caller-admitted head (offset 0, endpoint/listener gates
/// already passed); `Tail` = consult-only — may buffer against a
/// head-created entry, may never create one.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum OfferAdmission {
    Head,
    Tail,
}

/// #14645/#15102: outer-fragmented tunnel datagrams dropped by the bounded
/// reassembly pool (overlap, oversize, capacity, timeout, or malformed).
/// Surfaced as `xpf_userspace_gre_outer_frag_drops_total`.
pub(in crate::afxdp) static GRE_OUTER_FRAG_DROPS: AtomicU64 = AtomicU64::new(0);

#[cfg(test)]
pub(in crate::afxdp) fn gre_outer_frag_counter_test_lock() -> std::sync::MutexGuard<'static, ()> {
    use std::sync::Mutex;
    static LOCK: Mutex<()> = Mutex::new(());
    LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

fn counted_drop() {
    GRE_OUTER_FRAG_DROPS.fetch_add(1, Ordering::Relaxed);
}

/// #19529: count an outer-fragment drop rejected by caller-side head admission
/// (e.g. an unauthenticated or unknown-session WG data head) before touching
/// the reassembly pool.
#[inline]
pub(super) fn note_outer_frag_drop() {
    counted_drop();
}

/// #19529: source-quota equivalence. IPv4 matches by exact /32; IPv6
/// aggregates by /64 prefix so one host/subnet rotating interface identifiers
/// cannot evade `MAX_GRE_FRAG_DATAGRAMS_PER_SRC`. Reassembly identity
/// (`FragKey`) still uses the full 16-byte address so distinct peers in a /64
/// never splice.
#[inline]
fn same_quota_source(a: &FragKey, b: &FragKey) -> bool {
    if a.family != b.family {
        return false;
    }
    match a.family as i32 {
        libc::AF_INET => a.src[..4] == b.src[..4],
        libc::AF_INET6 => a.src[..8] == b.src[..8],
        _ => a.src == b.src,
    }
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct FragKey {
    family: u8,
    src: [u8; 16],
    dst: [u8; 16],
    ident: u32,
    ingress_ifindex: u32,
    vlan: u16,
    vlan_present: u8,
    // #19727: include stacked QinQ inner C-TAG VID in the reassembly key so
    // fragments arriving on distinct inner VLANs / VRFs sharing an outer S-VID
    // can never splice into each other's reassembly entry.
    inner_vlan: u16,
    upper_protocol: u8,
    // The reassembly pool is per worker and survives forwarding-view
    // adoption. Never splice fragments whose metadata belongs to different
    // config/FIB views into one tunnel datagram.
    config_generation: u64,
    fib_generation: u32,
}

struct FragEntry {
    first_seen_ns: u64,
    last_seen_ns: u64,
    l2: Vec<u8>,
    first_meta: Option<UserspaceDpMeta>,
    head_header: Option<Vec<u8>>,
    ranges: Vec<(usize, usize)>,
    buf: Vec<u8>,
    total: Option<usize>,
    frag_count: usize,
    upper_protocol: u8,
    v6_ext_len: usize,
    /// Bitmask (`1 << ecn`) of 2-bit ECN values seen across all admitted
    /// constituent fragments (RFC 3168 §5.3 / Linux `ip_frag_ecn_table`, #20313).
    ecn_mask: u8,
}
impl FragEntry {
    fn new(now_ns: u64) -> Self {
        Self {
            first_seen_ns: now_ns,
            last_seen_ns: now_ns,
            l2: Vec::new(),
            first_meta: None,
            head_header: None,
            ranges: Vec::new(),
            buf: Vec::new(),
            total: None,
            frag_count: 0,
            upper_protocol: 0,
            v6_ext_len: 0,
            ecn_mask: 0,
        }
    }
}

const IPFRAG_ECN_NOT_ECT: u8 = 1 << 0;
const IPFRAG_ECN_ECT_1: u8 = 1 << 1;
const IPFRAG_ECN_ECT_0: u8 = 1 << 2;
const IPFRAG_ECN_CE: u8 = 1 << 3;

/// RFC 3168 §5.3 / Linux `ip_frag_ecn_table` fragment ECN combiner (#20313).
/// Returns `None` when any fragment carries CE (`0b11`) while another carries
/// Not-ECT (`0b00`), signalling a mandatory reassembly drop; otherwise returns
/// the combined 2-bit ECN value preserving any CE mark from non-head fragments.
#[inline]
fn combine_frag_ecn(ecn_mask: u8) -> Option<u8> {
    if ecn_mask == 0 {
        return Some(0);
    }
    if (ecn_mask & IPFRAG_ECN_CE) != 0 {
        if (ecn_mask & IPFRAG_ECN_NOT_ECT) != 0 {
            return None;
        }
        return Some(0x03);
    }
    if (ecn_mask & IPFRAG_ECN_NOT_ECT) != 0 {
        return Some(0x00);
    }
    if (ecn_mask & IPFRAG_ECN_ECT_1) != 0 {
        return Some(0x01);
    }
    if (ecn_mask & IPFRAG_ECN_ECT_0) != 0 {
        return Some(0x02);
    }
    Some(0)
}

/// Per-worker bounded pool. One worker owns one pool; no locking is needed
/// beyond the worker's single-threaded poll loop.
#[derive(Default)]
pub(super) struct GreReassembler {
    entries: HashMap<FragKey, FragEntry>,
}

struct FragInfo {
    key: FragKey,
    offset: usize,
    more: bool,
    payload_start: usize,
    payload_end: usize,
    upper_protocol: u8,
    ecn: u8,
}

fn parse_fragment(frame: &[u8], meta: UserspaceDpMeta) -> Option<FragInfo> {
    parse_fragment_with_protocol(frame, meta, None)
}

fn parse_fragment_with_protocol(
    frame: &[u8],
    meta: UserspaceDpMeta,
    expected_upper: Option<u8>,
) -> Option<FragInfo> {
    let l3 = meta.l3_offset as usize;
    match meta.addr_family as i32 {
        libc::AF_INET => {
            let ip = frame.get(l3..l3.checked_add(20)?)?;
            let ihl = ((ip[0] & 0x0f) as usize).checked_mul(4)?;
            if ihl < 20 || frame.get(l3..l3.checked_add(ihl)?).is_none() {
                return None;
            }
            let total_len = u16::from_be_bytes([ip[2], ip[3]]) as usize;
            if total_len < ihl || l3.checked_add(total_len)? > frame.len() {
                return None;
            }
            let field = u16::from_be_bytes([ip[6], ip[7]]);
            let offset = ((field & 0x1fff) as usize).checked_mul(8)?;
            let more = field & 0x2000 != 0;
            if offset == 0 && !more {
                return None;
            }
            let upper_protocol = ip[9];
            if expected_upper.is_some_and(|want| want != upper_protocol) {
                return None;
            }
            let inner_vlan = crate::afxdp::frame::qinq::parse_ethernet_tags(frame)
                .map_or(0, |t| t.inner_vlan_id);
            Some(FragInfo {
                key: FragKey {
                    family: meta.addr_family,
                    src: meta.flow_src_addr,
                    dst: meta.flow_dst_addr,
                    ident: u16::from_be_bytes([ip[4], ip[5]]) as u32,
                    ingress_ifindex: meta.ingress_ifindex,
                    vlan: meta.ingress_vlan_id,
                    vlan_present: meta.ingress_vlan_present,
                    inner_vlan,
                    upper_protocol,
                    config_generation: meta.config_generation,
                    fib_generation: meta.fib_generation,
                },
                offset,
                more,
                payload_start: l3.checked_add(ihl)?,
                payload_end: l3.checked_add(total_len)?,
                upper_protocol,
                ecn: ip[1] & 0x03,
            })
        }
        libc::AF_INET6 => {
            // Walk the extension chain to the Fragment header (44). The
            // payload of a non-first fragment starts after that header; the
            // upper-layer identity is the Fragment header's Next Header unless
            // an Authentication Header (51) preceded it (#19528).
            let mut next = *frame.get(l3.checked_add(6)?)?;
            let mut off = l3.checked_add(40)?;
            let mut ah_seen = false;
            for _ in 0..8 {
                match next {
                    44 => {
                        let frag = frame.get(off..off.checked_add(8)?)?;
                        let word = u16::from_be_bytes([frag[2], frag[3]]);
                        // RFC 8200: offset field is bits 3..15, in 8-octet units; M is bit 0.
                        let frag_offset = ((word & 0xfff8) as usize >> 3).checked_mul(8)?;
                        let more = word & 1 != 0;
                        if frag_offset == 0 && !more {
                            return None;
                        }
                        let payload_len =
                            u16::from_be_bytes([*frame.get(l3 + 4)?, *frame.get(l3 + 5)?]) as usize;
                        let datagram_end = l3.checked_add(40)?.checked_add(payload_len)?;
                        if datagram_end > frame.len() {
                            return None;
                        }
                        // #19528: AH before Fragment keeps AH identity,
                        // mirroring `fragment_protocol_from_frame` so
                        // `IPv6 -> AH -> Fragment(next=UDP|GRE)` is never
                        // admitted into tunnel reassembly.
                        let upper_protocol = if ah_seen {
                            crate::ip_proto::PROTO_AH
                        } else {
                            frag[0]
                        };
                        if expected_upper.is_some_and(|want| want != upper_protocol) {
                            return None;
                        }
                        let inner_vlan = crate::afxdp::frame::qinq::parse_ethernet_tags(frame)
                            .map_or(0, |t| t.inner_vlan_id);
                        return Some(FragInfo {
                            key: FragKey {
                                family: meta.addr_family,
                                src: meta.flow_src_addr,
                                dst: meta.flow_dst_addr,
                                ident: u32::from_be_bytes([frag[4], frag[5], frag[6], frag[7]]),
                                ingress_ifindex: meta.ingress_ifindex,
                                vlan: meta.ingress_vlan_id,
                                vlan_present: meta.ingress_vlan_present,
                                inner_vlan,
                                upper_protocol,
                                config_generation: meta.config_generation,
                                fib_generation: meta.fib_generation,
                            },
                            offset: frag_offset,
                            more,
                            payload_start: off.checked_add(8)?,
                            payload_end: datagram_end,
                            upper_protocol,
                            ecn: (*frame.get(l3 + 1)? >> 4) & 0x03,
                        });
                    }
                    n if IPV6_GENERIC_EXT_HEADERS.contains(&n) => {
                        let hdr = frame.get(off..off.checked_add(2)?)?;
                        next = hdr[0];
                        off =
                            off.checked_add(((hdr[1] as usize).checked_add(1)?).checked_mul(8)?)?;
                    }
                    51 => {
                        ah_seen = true;
                        let hdr = frame.get(off..off.checked_add(2)?)?;
                        next = hdr[0];
                        off =
                            off.checked_add(((hdr[1] as usize).checked_add(2)?).checked_mul(4)?)?;
                    }
                    _ => return None,
                }
            }
            None
        }
        _ => None,
    }
}

/// True when `frame`/`meta` describe one fragment of a larger datagram.
pub(super) fn frame_is_fragment(frame: &[u8], meta: UserspaceDpMeta) -> bool {
    parse_fragment(frame, meta).is_some()
}

/// True when the fragment is the head (offset zero). Heads keep the GRE
/// protocol; tails carry the shim's 255 sentinel in production meta.
pub(super) fn frame_is_first_fragment(frame: &[u8], meta: UserspaceDpMeta) -> bool {
    parse_fragment(frame, meta).is_some_and(|f| f.offset == 0)
}

/// #15102: like `frame_is_fragment`, but only for the given upper protocol.
pub(super) fn frame_is_fragment_for_protocol(
    frame: &[u8],
    meta: UserspaceDpMeta,
    upper_protocol: u8,
) -> bool {
    parse_fragment_with_protocol(frame, meta, Some(upper_protocol)).is_some()
}

/// #15102: the upper-layer protocol of a fragment, recovered from the wire
/// (IPv4 Protocol byte / IPv6 Fragment Next Header), or `None`.
pub(super) fn fragment_upper_protocol(frame: &[u8], meta: UserspaceDpMeta) -> Option<u8> {
    parse_fragment(frame, meta).map(|f| f.upper_protocol)
}

impl GreReassembler {
    /// #15102: does the pool already hold the head (offset 0) of the
    /// datagram this tail belongs to, under `upper_protocol`? Tails are
    /// admitted to the WG pool only on a buffered head, so a stray tail
    /// can never create state.
    pub(super) fn has_admitted_head(
        &self,
        frame: &[u8],
        meta: UserspaceDpMeta,
        upper_protocol: u8,
    ) -> bool {
        let Some(info) = parse_fragment_with_protocol(frame, meta, Some(upper_protocol)) else {
            return false;
        };
        if info.offset == 0 {
            return false;
        }
        self.entries
            .get(&info.key)
            .is_some_and(|e| e.first_meta.is_some())
    }

    /// Number of incomplete datagrams currently buffered (test/diagnostic).
    pub(super) fn buffered_len(&self) -> usize {
        self.entries.len()
    }
}

fn ranges_cover(ranges: &[(usize, usize)], total: usize) -> bool {
    let mut covered = 0usize;
    let mut sorted: Vec<(usize, usize)> = ranges.to_vec();
    sorted.sort_unstable();
    for (start, end) in sorted {
        if start > covered {
            return false;
        }
        covered = covered.max(end);
        if covered >= total {
            return true;
        }
    }
    covered >= total
}

fn build_complete(entry: &FragEntry, total: usize) -> Option<(Vec<u8>, UserspaceDpMeta)> {
    let Some(combined_ecn) = combine_frag_ecn(entry.ecn_mask) else {
        counted_drop();
        return None;
    };
    match entry.first_meta?.addr_family as i32 {
        libc::AF_INET => build_complete_v4(entry, total, combined_ecn),
        libc::AF_INET6 => build_complete_v6(entry, total, combined_ecn),
        _ => None,
    }
}

fn build_complete_v4(
    entry: &FragEntry,
    total_payload: usize,
    combined_ecn: u8,
) -> Option<(Vec<u8>, UserspaceDpMeta)> {
    let mut meta = entry.first_meta?;
    let head = entry.head_header.as_ref()?;
    let ihl = head.len();
    let total_len = ihl.checked_add(total_payload)?;
    if total_len > u16::MAX as usize {
        return None;
    }
    let mut frame = Vec::with_capacity(entry.l2.len() + total_len);
    frame.extend_from_slice(&entry.l2);
    frame.extend_from_slice(head);
    frame.extend_from_slice(entry.buf.get(..total_payload)?);
    let l3 = entry.l2.len();
    // #20313: stamp RFC 3168 §5.3 combined ECN into TOS before header checksum.
    frame[l3 + 1] = (frame[l3 + 1] & 0xfc) | (combined_ecn & 0x03);
    frame[l3 + 2..l3 + 4].copy_from_slice(&(total_len as u16).to_be_bytes());
    // Clear MF and fragment offset, keep DF/reserved as authored.
    let field = u16::from_be_bytes([frame[l3 + 6], frame[l3 + 7]]) & 0xc000;
    frame[l3 + 6..l3 + 8].copy_from_slice(&field.to_be_bytes());
    frame[l3 + 10] = 0;
    frame[l3 + 11] = 0;
    let sum = super::frame::checksum16(&frame[l3..l3 + ihl]);
    frame[l3 + 10..l3 + 12].copy_from_slice(&sum.to_be_bytes());
    meta.protocol = entry.upper_protocol;
    meta.pkt_len = frame.len() as u16;
    meta.l4_offset = (l3 + ihl) as u16;
    meta.payload_offset = match entry.upper_protocol {
        crate::ip_proto::PROTO_GRE => meta.l4_offset.checked_add(4)?,
        crate::ip_proto::PROTO_UDP => meta.l4_offset.checked_add(8)?,
        _ => meta.l4_offset,
    };
    if entry.upper_protocol == crate::ip_proto::PROTO_UDP {
        // Ports come from the head fragment's UDP header, preserved in buf.
        let udp = entry.buf.get(..8)?;
        meta.flow_src_port = u16::from_be_bytes([udp[0], udp[1]]);
        meta.flow_dst_port = u16::from_be_bytes([udp[2], udp[3]]);
    } else {
        meta.flow_src_port = 0;
        meta.flow_dst_port = 0;
    }
    meta.tcp_flags = 0;
    Some((frame, meta))
}

fn build_complete_v6(
    entry: &FragEntry,
    total_payload: usize,
    combined_ecn: u8,
) -> Option<(Vec<u8>, UserspaceDpMeta)> {
    let mut meta = entry.first_meta?;
    let head = entry.head_header.as_ref()?;
    // head = fixed 40-byte header + any pre-Fragment extension headers,
    // with the Fragment header removed by construction (see offer()).
    let payload_len = head.len().checked_sub(40)?.checked_add(total_payload)?;
    if payload_len > u16::MAX as usize {
        return None;
    }
    let mut frame = Vec::with_capacity(entry.l2.len() + head.len() + total_payload);
    frame.extend_from_slice(&entry.l2);
    frame.extend_from_slice(head);
    frame.extend_from_slice(entry.buf.get(..total_payload)?);
    let l3 = entry.l2.len();
    // #20313: stamp RFC 3168 §5.3 combined ECN into Traffic Class low 2 bits.
    frame[l3 + 1] = (frame[l3 + 1] & 0xcf) | ((combined_ecn & 0x03) << 4);
    frame[l3 + 4..l3 + 6].copy_from_slice(&(payload_len as u16).to_be_bytes());
    meta.protocol = entry.upper_protocol;
    meta.pkt_len = frame.len() as u16;
    // Upper layer starts where the Fragment header's Next Header pointed:
    // after the retained pre-Fragment headers.
    meta.l4_offset = (l3 + head.len()) as u16;
    meta.payload_offset = match entry.upper_protocol {
        crate::ip_proto::PROTO_GRE => meta.l4_offset.checked_add(4)?,
        crate::ip_proto::PROTO_UDP => meta.l4_offset.checked_add(8)?,
        _ => meta.l4_offset,
    };
    if entry.upper_protocol == crate::ip_proto::PROTO_UDP {
        let udp = entry.buf.get(..8)?;
        meta.flow_src_port = u16::from_be_bytes([udp[0], udp[1]]);
        meta.flow_dst_port = u16::from_be_bytes([udp[2], udp[3]]);
    } else {
        meta.flow_src_port = 0;
        meta.flow_dst_port = 0;
    }
    meta.tcp_flags = 0;
    Some((frame, meta))
}

impl GreReassembler {
    pub(super) fn new() -> Self {
        Self::default()
    }

    fn expire(&mut self, now_ns: u64) {
        let before = self.entries.len();
        self.entries
            .retain(|_, e| now_ns.saturating_sub(e.first_seen_ns) <= GRE_FRAG_TIMEOUT_NS);
        let expired = before - self.entries.len();
        for _ in 0..expired {
            counted_drop();
        }
    }

    /// Offer one fragment. Returns the completed unfragmented frame+meta
    /// exactly once when the final gap fills; otherwise `None` (buffered
    /// or counted-drop). The caller owns disposition of the returned frame.
    /// #16028: `admission` gates state CREATION (see [`OfferAdmission`]);
    /// a `Tail` offer against an existing entry still buffers/completes.
    /// #19529: test-only — production callers must pass an explicit expected
    /// upper protocol via [`Self::offer_for_protocol`].
    #[cfg(test)]
    pub(super) fn offer(
        &mut self,
        frame: &[u8],
        meta: UserspaceDpMeta,
        now_ns: u64,
        admission: OfferAdmission,
    ) -> Option<(Vec<u8>, UserspaceDpMeta)> {
        self.offer_inner(frame, meta, now_ns, None, admission)
    }

    /// #15102: offer with an explicit upper-layer protocol the caller has
    /// already authenticated from the head (UDP for WireGuard). Fragments
    /// whose wire protocol disagrees are counted drops, never spliced.
    pub(super) fn offer_for_protocol(
        &mut self,
        frame: &[u8],
        meta: UserspaceDpMeta,
        now_ns: u64,
        upper_protocol: u8,
        admission: OfferAdmission,
    ) -> Option<(Vec<u8>, UserspaceDpMeta)> {
        self.offer_inner(frame, meta, now_ns, Some(upper_protocol), admission)
    }

    fn offer_inner(
        &mut self,
        frame: &[u8],
        meta: UserspaceDpMeta,
        now_ns: u64,
        expected_upper: Option<u8>,
        admission: OfferAdmission,
    ) -> Option<(Vec<u8>, UserspaceDpMeta)> {
        self.expire(now_ns);
        let Some(info) = parse_fragment_with_protocol(frame, meta, expected_upper) else {
            counted_drop();
            return None;
        };
        // #19529: structurally enforce the two-protocol pool invariant so
        // `2 * MAX_GRE_FRAG_DATAGRAMS_PER_PROTO <= MAX_GRE_FRAG_DATAGRAMS`
        // cannot be bypassed by any caller passing an untyped fragment with a
        // third upper_protocol (e.g. IPv6 Fragment(Next=60) -> DestOpts).
        if !matches!(
            info.key.upper_protocol,
            crate::ip_proto::PROTO_GRE | crate::ip_proto::PROTO_UDP
        ) {
            counted_drop();
            return None;
        }
        // #16028: admission must agree with the fragment's own offset.
        // A Head offer of a tail, or a Tail offer of a head, is a
        // caller bug / spoof shape — count and refuse, never create.
        match admission {
            OfferAdmission::Head if info.offset != 0 => {
                counted_drop();
                return None;
            }
            OfferAdmission::Tail if info.offset == 0 => {
                counted_drop();
                return None;
            }
            _ => {}
        }
        let payload = frame.get(info.payload_start..info.payload_end)?;
        // Non-final fragments must carry a multiple of 8 payload bytes
        // (RFC 791 / RFC 8200); the final fragment establishes the total.
        if info.more && payload.len() % 8 != 0 {
            counted_drop();
            return None;
        }
        let end = match info.offset.checked_add(payload.len()) {
            Some(e) if e <= MAX_GRE_FRAG_BYTES => e,
            _ => {
                counted_drop();
                return None;
            }
        };
        let is_new = !self.entries.contains_key(&info.key);
        if is_new {
            // #16028: tails consult only — no head-created entry, no state.
            // Fold (3): the drop is COUNTED (pre-fold it returned
            // silently, so a tail flood was invisible in
            // GRE_OUTER_FRAG_DROPS while the stage consumed the packet).
            if admission == OfferAdmission::Tail {
                counted_drop();
                return None;
            }
            if self.entries.len() >= MAX_GRE_FRAG_DATAGRAMS {
                counted_drop();
                return None;
            }
            // #16028/#19529: enforce per-protocol reservation and per-source
            // sub-quota (scoped within the protocol's reservation) in a single
            // allocation-free pass over the <=64-entry map. Neither one
            // protocol (across arbitrary sources) nor one source (IPv4 /32 or
            // IPv6 /64 within a protocol) may starve another protocol or peer;
            // over-quota heads are counted drops and never evict existing
            // entries.
            let mut proto_entries = 0usize;
            let mut src_entries = 0usize;
            for k in self.entries.keys() {
                if k.upper_protocol == info.key.upper_protocol {
                    proto_entries += 1;
                    if same_quota_source(k, &info.key) {
                        src_entries += 1;
                    }
                }
            }
            if proto_entries >= MAX_GRE_FRAG_DATAGRAMS_PER_PROTO
                || src_entries >= MAX_GRE_FRAG_DATAGRAMS_PER_SRC
            {
                counted_drop();
                return None;
            }
        }
        let key = info.key.clone();
        let entry = self
            .entries
            .entry(key.clone())
            .or_insert_with(|| FragEntry::new(now_ns));
        entry.last_seen_ns = now_ns;
        entry.frag_count += 1;
        if entry.frag_count > MAX_GRE_FRAGS_PER_DATAGRAM {
            self.entries.remove(&key);
            counted_drop();
            return None;
        }
        if !info.more {
            match entry.total {
                Some(t) if t != end => {
                    self.entries.remove(&key);
                    counted_drop();
                    return None;
                }
                _ => entry.total = Some(end),
            }
        }
        if let Some(t) = entry.total {
            if end > t {
                self.entries.remove(&key);
                counted_drop();
                return None;
            }
        }
        // Overlap (including exact retransmission) is refused: reassembling
        // ambiguous bytes could promote attacker-spliced GRE/inner content.
        if entry
            .ranges
            .iter()
            .any(|&(s, e)| info.offset < e && s < end)
        {
            self.entries.remove(&key);
            counted_drop();
            return None;
        }
        if info.offset == 0 {
            let l3 = meta.l3_offset as usize;
            entry.upper_protocol = info.upper_protocol;
            entry.l2 = frame.get(..l3)?.to_vec();
            entry.first_meta = Some(meta);
            match meta.addr_family as i32 {
                libc::AF_INET => {
                    entry.head_header = Some(frame.get(l3..info.payload_start)?.to_vec());
                }
                libc::AF_INET6 => {
                    let frag_off = info.payload_start.checked_sub(8)?;
                    entry.v6_ext_len = frag_off.checked_sub(l3 + 40)?;
                    let mut head = frame.get(l3..frag_off)?.to_vec();
                    patch_v6_next_header_to_protocol(&mut head, info.upper_protocol);
                    entry.head_header = Some(head);
                }
                _ => return None,
            }
        } else if entry.upper_protocol == 0 {
            entry.upper_protocol = info.upper_protocol;
        }
        entry.ecn_mask |= 1u8 << (info.ecn & 0x03);
        if entry.buf.len() < end {
            entry.buf.resize(end, 0);
        }
        entry.buf[info.offset..end].copy_from_slice(payload);
        entry.ranges.push((info.offset, end));
        let total = entry.total?;
        if !ranges_cover(&entry.ranges, total) {
            return None;
        }
        let entry = self.entries.remove(&key)?;
        build_complete(&entry, total)
    }
}

fn patch_v6_next_header_to_protocol(head: &mut [u8], protocol: u8) {
    // Walk retained headers; set the last header's next-header byte (the
    // one that named Fragment, 44) to the reassembled upper protocol.
    // Fixed header byte 6 is the first candidate; each retained
    // generic/AH header's byte 0 follows.
    if head.len() < 40 {
        return;
    }
    let mut next = head[6];
    let mut off = 40usize;
    let mut last_next_pos = 6usize;
    loop {
        match next {
            44 => {
                head[last_next_pos] = protocol;
                return;
            }
            n if IPV6_GENERIC_EXT_HEADERS.contains(&n) => {
                let Some(hdr) = head.get(off..off + 2) else {
                    return;
                };
                last_next_pos = off;
                next = hdr[0];
                let Some(adv) = ((hdr[1] as usize) + 1).checked_mul(8) else {
                    return;
                };
                let Some(n) = off.checked_add(adv) else {
                    return;
                };
                off = n;
            }
            51 => {
                let Some(hdr) = head.get(off..off + 2) else {
                    return;
                };
                last_next_pos = off;
                next = hdr[0];
                let Some(adv) = ((hdr[1] as usize) + 2).checked_mul(4) else {
                    return;
                };
                let Some(n) = off.checked_add(adv) else {
                    return;
                };
                off = n;
            }
            _ => return,
        }
    }
}

#[cfg(test)]
mod ecn_tests_20313 {
    use super::*;

    fn make_v4_frag(
        ident: u16,
        tos: u8,
        proto: u8,
        offset_bytes: usize,
        more: bool,
        payload: &[u8],
    ) -> (Vec<u8>, UserspaceDpMeta) {
        let total_len = (20 + payload.len()) as u16;
        let mut pkt = vec![0u8; 14 + 20 + payload.len()];
        pkt[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        let l3 = 14;
        pkt[l3] = 0x45;
        pkt[l3 + 1] = tos;
        pkt[l3 + 2..l3 + 4].copy_from_slice(&total_len.to_be_bytes());
        pkt[l3 + 4..l3 + 6].copy_from_slice(&ident.to_be_bytes());
        let frag_word = ((offset_bytes / 8) as u16) | if more { 0x2000 } else { 0 };
        pkt[l3 + 6..l3 + 8].copy_from_slice(&frag_word.to_be_bytes());
        pkt[l3 + 8] = 64;
        pkt[l3 + 9] = proto;
        pkt[l3 + 12..l3 + 16].copy_from_slice(&[198, 51, 100, 1]);
        pkt[l3 + 16..l3 + 20].copy_from_slice(&[198, 51, 100, 2]);
        let sum = crate::afxdp::frame::checksum16(&pkt[l3..l3 + 20]);
        pkt[l3 + 10..l3 + 12].copy_from_slice(&sum.to_be_bytes());
        pkt[l3 + 20..].copy_from_slice(payload);

        let mut meta = UserspaceDpMeta::default();
        meta.addr_family = libc::AF_INET as u8;
        meta.l3_offset = 14;
        meta.pkt_len = pkt.len() as u16;
        meta.flow_src_addr[..4].copy_from_slice(&[198, 51, 100, 1]);
        meta.flow_dst_addr[..4].copy_from_slice(&[198, 51, 100, 2]);
        meta.ingress_ifindex = 7;
        (pkt, meta)
    }

    fn make_v6_frag(
        ident: u32,
        tc: u8,
        flow_label: u32,
        proto: u8,
        offset_bytes: usize,
        more: bool,
        payload: &[u8],
    ) -> (Vec<u8>, UserspaceDpMeta) {
        let payload_len = (8 + payload.len()) as u16;
        let mut pkt = vec![0u8; 14 + 40 + 8 + payload.len()];
        pkt[12..14].copy_from_slice(&0x86ddu16.to_be_bytes());
        let l3 = 14;
        let vtf = (6u32 << 28) | ((tc as u32) << 20) | (flow_label & 0x000f_ffff);
        pkt[l3..l3 + 4].copy_from_slice(&vtf.to_be_bytes());
        pkt[l3 + 4..l3 + 6].copy_from_slice(&payload_len.to_be_bytes());
        pkt[l3 + 6] = 44; // Fragment header
        pkt[l3 + 7] = 64;
        let src: [u8; 16] = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let dst: [u8; 16] = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
        pkt[l3 + 8..l3 + 24].copy_from_slice(&src);
        pkt[l3 + 24..l3 + 40].copy_from_slice(&dst);
        let frag = l3 + 40;
        pkt[frag] = proto;
        pkt[frag + 1] = 0;
        let word = ((offset_bytes as u16) & 0xfff8) | if more { 1 } else { 0 };
        pkt[frag + 2..frag + 4].copy_from_slice(&word.to_be_bytes());
        pkt[frag + 4..frag + 8].copy_from_slice(&ident.to_be_bytes());
        pkt[frag + 8..].copy_from_slice(payload);

        let mut meta = UserspaceDpMeta::default();
        meta.addr_family = libc::AF_INET6 as u8;
        meta.l3_offset = 14;
        meta.pkt_len = pkt.len() as u16;
        meta.flow_src_addr = src;
        meta.flow_dst_addr = dst;
        meta.ingress_ifindex = 7;
        (pkt, meta)
    }

    #[test]
    fn reassembly_combine_frag_ecn_matrix_20313() {
        assert_eq!(combine_frag_ecn(IPFRAG_ECN_NOT_ECT), Some(0));
        assert_eq!(combine_frag_ecn(IPFRAG_ECN_ECT_1), Some(1));
        assert_eq!(combine_frag_ecn(IPFRAG_ECN_ECT_0), Some(2));
        assert_eq!(combine_frag_ecn(IPFRAG_ECN_CE), Some(3));
        assert_eq!(combine_frag_ecn(IPFRAG_ECN_ECT_0 | IPFRAG_ECN_CE), Some(3));
        assert_eq!(combine_frag_ecn(IPFRAG_ECN_ECT_1 | IPFRAG_ECN_CE), Some(3));
        assert_eq!(
            combine_frag_ecn(IPFRAG_ECN_ECT_0 | IPFRAG_ECN_ECT_1 | IPFRAG_ECN_CE),
            Some(3)
        );
        assert_eq!(combine_frag_ecn(IPFRAG_ECN_NOT_ECT | IPFRAG_ECN_ECT_0), Some(0));
        assert_eq!(combine_frag_ecn(IPFRAG_ECN_NOT_ECT | IPFRAG_ECN_ECT_1), Some(0));
        assert_eq!(combine_frag_ecn(IPFRAG_ECN_NOT_ECT | IPFRAG_ECN_CE), None);
        assert_eq!(
            combine_frag_ecn(IPFRAG_ECN_NOT_ECT | IPFRAG_ECN_ECT_0 | IPFRAG_ECN_CE),
            None
        );
        assert_eq!(
            combine_frag_ecn(IPFRAG_ECN_NOT_ECT | IPFRAG_ECN_ECT_1 | IPFRAG_ECN_CE),
            None
        );
    }

    #[test]
    fn ipv4_gre_and_wg_reassembly_preserves_tail_ce_and_recomputes_hdr_sum_20313() {
        for proto in [crate::ip_proto::PROTO_GRE, crate::ip_proto::PROTO_UDP] {
            let mut pool = GreReassembler::default();
            // Head carries DSCP 0x2e (EF) + ECT(0) (0b10 -> 0xba); tail carries CE (0b11 -> 0xbb).
            let (head, hmeta) = make_v4_frag(0x1234, 0xba, proto, 0, true, &[0x11; 16]);
            let (tail, tmeta) = make_v4_frag(0x1234, 0xbb, proto, 16, false, &[0x22; 8]);
            assert!(
                pool.offer_for_protocol(&head, hmeta, 100, proto, OfferAdmission::Head)
                    .is_none()
            );
            let (out, ometa) = pool
                .offer_for_protocol(&tail, tmeta, 101, proto, OfferAdmission::Tail)
                .expect("reassembled v4 datagram");
            assert_eq!(out[14 + 1], 0xbb, "DSCP preserved and CE promoted for proto={proto}");
            assert_eq!(
                crate::afxdp::gre::outer_ecn_bits(&out, ometa),
                Some(0x03),
                "decap outer_ecn_bits must observe CE"
            );
            // Recomputed IPv4 header sum must validate to 0.
            assert_eq!(crate::afxdp::frame::checksum16(&out[14..34]), 0);
        }
    }

    #[test]
    fn ipv6_gre_and_wg_reassembly_preserves_tail_ce_and_flow_label_20313() {
        for proto in [crate::ip_proto::PROTO_GRE, crate::ip_proto::PROTO_UDP] {
            let mut pool = GreReassembler::default();
            let flow_label = 0x5_a3c9;
            // Head: DSCP 0x2e (0xb8) | ECT(0) (0x02) = 0xba; Tail: CE (0xbb).
            let (head, hmeta) = make_v6_frag(0xdead_beef, 0xba, flow_label, proto, 0, true, &[0xaa; 16]);
            let (tail, tmeta) = make_v6_frag(0xdead_beef, 0xbb, flow_label, proto, 16, false, &[0xbb; 8]);
            assert!(
                pool.offer_for_protocol(&head, hmeta, 100, proto, OfferAdmission::Head)
                    .is_none()
            );
            let (out, ometa) = pool
                .offer_for_protocol(&tail, tmeta, 101, proto, OfferAdmission::Tail)
                .expect("reassembled v6 datagram");
            let vtf = u32::from_be_bytes([out[14], out[15], out[16], out[17]]);
            assert_eq!((vtf >> 20) & 0xff, 0xbb, "v6 TC must carry DSCP + CE");
            assert_eq!(vtf & 0x000f_ffff, flow_label, "v6 flow label must be preserved");
            assert_eq!(crate::afxdp::gre::outer_ecn_bits(&out, ometa), Some(0x03));
        }
    }

    #[test]
    fn reassembly_drops_mixed_not_ect_and_ce_v4_and_v6_20313() {
        let _guard = gre_outer_frag_counter_test_lock();
        let before = GRE_OUTER_FRAG_DROPS.load(Ordering::Relaxed);
        let mut pool = GreReassembler::default();

        // v4: head CE + tail Not-ECT -> drop
        let (h1, hm1) = make_v4_frag(0x2001, 0x03, crate::ip_proto::PROTO_GRE, 0, true, &[1; 16]);
        let (t1, tm1) = make_v4_frag(0x2001, 0x00, crate::ip_proto::PROTO_GRE, 16, false, &[2; 8]);
        assert!(pool.offer_for_protocol(&h1, hm1, 100, crate::ip_proto::PROTO_GRE, OfferAdmission::Head).is_none());
        assert!(pool.offer_for_protocol(&t1, tm1, 101, crate::ip_proto::PROTO_GRE, OfferAdmission::Tail).is_none());

        // v4: head Not-ECT + tail CE -> drop
        let (h2, hm2) = make_v4_frag(0x2002, 0x00, crate::ip_proto::PROTO_UDP, 0, true, &[1; 16]);
        let (t2, tm2) = make_v4_frag(0x2002, 0x03, crate::ip_proto::PROTO_UDP, 16, false, &[2; 8]);
        assert!(pool.offer_for_protocol(&h2, hm2, 100, crate::ip_proto::PROTO_UDP, OfferAdmission::Head).is_none());
        assert!(pool.offer_for_protocol(&t2, tm2, 101, crate::ip_proto::PROTO_UDP, OfferAdmission::Tail).is_none());

        // v6: head Not-ECT + tail CE -> drop
        let (h3, hm3) = make_v6_frag(0x3001, 0x00, 0x1234, crate::ip_proto::PROTO_GRE, 0, true, &[1; 16]);
        let (t3, tm3) = make_v6_frag(0x3001, 0x03, 0x1234, crate::ip_proto::PROTO_GRE, 16, false, &[2; 8]);
        assert!(pool.offer_for_protocol(&h3, hm3, 100, crate::ip_proto::PROTO_GRE, OfferAdmission::Head).is_none());
        assert!(pool.offer_for_protocol(&t3, tm3, 101, crate::ip_proto::PROTO_GRE, OfferAdmission::Tail).is_none());

        let after = GRE_OUTER_FRAG_DROPS.load(Ordering::Relaxed);
        assert_eq!(after - before, 3, "all three mixed Not-ECT/CE datagrams must be counted drops");
    }
}
