//! WireGuard / tunnel inner-TCP GRO coalescing (`TunnelGroBatch`).
//!
//! Coalesces contiguous same-flow inner TCP segments arriving within one poll
//! batch into GSO super-frames carrying valid `VirtioNetHdr` offload metadata.
//!
//! Ordering & correctness guarantees:
//! - Active trains are keyed STRICTLY by TCP 4-tuple `(src_ip, dst_ip, sport,
//!   dport)` (NEVER by TOS/ECN/TTL/HopLimit) so any mid-flow change in TOS/ECN,
//!   TTL, DF bit, VLAN/port metadata, or TCP options flushes the open train
//!   FIRST and never reorders packets of a flow.
//! - Framing (`l2_mode: bool`) is explicit rather than guessed from bytes
//!   12..14 (preventing false EtherType collisions on bare IPv4 `8.0.0.0/16`).
//! - Incoming IPv4 header checksum and TCP L4 checksum are verified before
//!   coalescing unless `VIRTIO_NET_HDR_F_DATA_VALID` is set, so corrupted
//!   segments are never masked by GSO checksum recomputation.

use crate::afxdp::frame::checksum::{checksum16_add_bytes, checksum16_finish};
use crate::pktio::gso::{
    ETH_TYPE_IPV4, ETH_TYPE_IPV6, GsoPlan, IPPROTO_TCP, IPV4_MIN_HDR_LEN, IPV6_HDR_LEN,
    TCP_MIN_HDR_LEN, pseudo_header_partial_csum,
};
use crate::pktio::{
    PktBuf, VIRTIO_NET_HDR_F_DATA_VALID, VIRTIO_NET_HDR_F_NEEDS_CSUM, VIRTIO_NET_HDR_GSO_TCPV4,
    VIRTIO_NET_HDR_GSO_TCPV6, VirtioNetHdr,
};

pub(crate) const TUNNEL_GRO_MAX_SEGS: usize = 44;
pub(crate) const TUNNEL_GRO_MAX_IP_LEN: usize = 65_535;

const TCP_FLAG_ACK: u8 = 0x10;
const TCP_FLAG_PSH: u8 = 0x08;
const TCP_ALL_FLAGS_MASK: u8 = 0xff;

/// WireGuard / tunnel GRO coalescing counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct TunnelGroStats {
    pub(crate) packets_in: u64,
    pub(crate) packets_out: u64,
    pub(crate) merged_segs: u64,
    pub(crate) trains_built: u64,
    pub(crate) passthrough_pkts: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FlowKey {
    V4 {
        src: [u8; 4],
        dst: [u8; 4],
        ports: [u8; 4],
    },
    V6 {
        src: [u8; 16],
        dst: [u8; 16],
        ports: [u8; 4],
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum IpMeta {
    V4 { tos: u8, ttl: u8, df: bool },
    V6 { tc_flow: [u8; 4], hop_limit: u8 },
}

#[derive(Clone, Debug)]
struct ActiveTrain {
    pkt: PktBuf,
    l2_len: usize,
    ip_hdr_len: usize,
    tcp_hdr_len: usize,
    flow: FlowKey,
    ip_meta: IpMeta,
    ack_seq: u32,
    window: u16,
    next_seq: u32,
    gso_size: usize,
    total_payload: usize,
    segs: usize,
    has_psh: bool,
}

/// Per-worker batch aggregator for decrypted tunnel inner TCP traffic.
#[derive(Debug)]
pub(crate) struct TunnelGroBatch {
    trains: Vec<ActiveTrain>,
    max_flows: usize,
    l2_mode: bool,
    stats: TunnelGroStats,
}

impl Default for TunnelGroBatch {
    fn default() -> Self {
        Self::new(8)
    }
}

impl TunnelGroBatch {
    /// Creates an Ethernet-framed GRO batch aggregator (`l2_mode = true`).
    pub(crate) fn new(max_flows: usize) -> Self {
        Self {
            trains: Vec::with_capacity(max_flows.max(1)),
            max_flows: max_flows.max(1),
            l2_mode: true,
            stats: TunnelGroStats::default(),
        }
    }

    /// Creates a bare-L3 GRO batch aggregator (`l2_mode = false`, e.g.,
    /// decrypted WireGuard inner IP packets without Ethernet headers).
    pub(crate) fn new_bare_l3(max_flows: usize) -> Self {
        Self {
            trains: Vec::with_capacity(max_flows.max(1)),
            max_flows: max_flows.max(1),
            l2_mode: false,
            stats: TunnelGroStats::default(),
        }
    }

    #[inline]
    pub(crate) fn stats(&self) -> TunnelGroStats {
        self.stats
    }

    /// Offers one frame to the GRO batch. Completed trains or ineligible packets
    /// are emitted into `out` in strict per-flow order.
    pub(crate) fn push(&mut self, mut pkt: PktBuf, out: &mut Vec<PktBuf>) {
        self.stats.packets_in += 1;
        let is_bare_l3 = !self.l2_mode || pkt.is_bare_l3;
        pkt.is_bare_l3 = is_bare_l3;
        if pkt.vnet_hdr.has_gso() {
            self.flush_matching_flow_if_any(&pkt.data, is_bare_l3, out);
            self.stats.passthrough_pkts += 1;
            self.stats.packets_out += 1;
            out.push(pkt);
            return;
        }

        let skip_csum = (pkt.vnet_hdr.flags & VIRTIO_NET_HDR_F_DATA_VALID) != 0;
        let Some(parsed) = parse_tcp_candidate(&pkt.data, is_bare_l3, skip_csum) else {
            self.flush_matching_flow_if_any(&pkt.data, is_bare_l3, out);
            self.stats.passthrough_pkts += 1;
            self.stats.packets_out += 1;
            out.push(pkt);
            return;
        };

        // Lookup strictly by TCP 4-tuple so TOS/TTL/ECN/port/VLAN changes flush
        // the open train before emitting the differing segment (zero reordering).
        if let Some(idx) = self.trains.iter().position(|t| t.flow == parsed.flow) {
            if self.trains[idx].can_merge(&parsed, &pkt) {
                let should_close = self.trains[idx].merge(&parsed, &pkt.data);
                if should_close {
                    let train = self.trains.remove(idx);
                    self.emit_train(train, out);
                }
                return;
            }
            let train = self.trains.remove(idx);
            self.emit_train(train, out);
        }

        if parsed.flags == (TCP_FLAG_ACK | TCP_FLAG_PSH) {
            self.stats.passthrough_pkts += 1;
            self.stats.packets_out += 1;
            out.push(pkt);
            return;
        }

        if self.trains.len() >= self.max_flows {
            let evicted = self.trains.remove(0);
            self.emit_train(evicted, out);
        }

        let next_seq = parsed.seq.wrapping_add(parsed.payload_len as u32);
        self.trains.push(ActiveTrain {
            pkt,
            l2_len: parsed.l2_len,
            ip_hdr_len: parsed.ip_hdr_len,
            tcp_hdr_len: parsed.tcp_hdr_len,
            flow: parsed.flow,
            ip_meta: parsed.ip_meta,
            ack_seq: parsed.ack_seq,
            window: parsed.window,
            next_seq,
            gso_size: parsed.payload_len,
            total_payload: parsed.payload_len,
            segs: 1,
            has_psh: false,
        });
    }

    /// Flushes all open trains into `out` at the end of a poll batch.
    pub(crate) fn flush_all(&mut self, out: &mut Vec<PktBuf>) {
        let drained = std::mem::take(&mut self.trains);
        for train in drained {
            self.emit_train(train, out);
        }
    }

    fn flush_matching_flow_if_any(&mut self, data: &[u8], is_bare_l3: bool, out: &mut Vec<PktBuf>) {
        let Some(flow) = extract_tcp_flow_key(data, is_bare_l3) else {
            return;
        };
        if let Some(idx) = self.trains.iter().position(|t| t.flow == flow) {
            let train = self.trains.remove(idx);
            self.emit_train(train, out);
        }
    }

    fn emit_train(&mut self, mut train: ActiveTrain, out: &mut Vec<PktBuf>) {
        if train.segs > 1 {
            finalize_super_frame(&mut train);
            self.stats.trains_built += 1;
            self.stats.merged_segs += train.segs as u64;
        } else {
            self.stats.passthrough_pkts += 1;
        }
        self.stats.packets_out += 1;
        out.push(train.pkt);
    }
}

impl ActiveTrain {
    fn can_merge(&self, cand: &ParsedTcpSeg, cand_pkt: &PktBuf) -> bool {
        if cand.ip_meta != self.ip_meta
            || cand.l2_len != self.l2_len
            || cand.ip_hdr_len != self.ip_hdr_len
            || cand.tcp_hdr_len != self.tcp_hdr_len
        {
            return false;
        }
        if cand_pkt.rx_port != self.pkt.rx_port
            || cand_pkt.tx_port != self.pkt.tx_port
            || cand_pkt.has_vlan_tci != self.pkt.has_vlan_tci
            || cand_pkt.vlan_tci != self.pkt.vlan_tci
            || cand_pkt.is_bare_l3 != self.pkt.is_bare_l3
        {
            return false;
        }
        if cand.seq != self.next_seq || cand.ack_seq != self.ack_seq || cand.window != self.window {
            return false;
        }
        if cand.payload_len > self.gso_size {
            return false;
        }
        if self.l2_len > 0 && cand_pkt.data[..self.l2_len] != self.pkt.data[..self.l2_len] {
            return false;
        }
        if self.tcp_hdr_len > TCP_MIN_HDR_LEN {
            let opt_start = self.l2_len + self.ip_hdr_len + TCP_MIN_HDR_LEN;
            let opt_end = self.l2_len + self.ip_hdr_len + self.tcp_hdr_len;
            if cand_pkt.data[opt_start..opt_end] != self.pkt.data[opt_start..opt_end] {
                return false;
            }
        }
        let next_ip_len = self.ip_hdr_len + self.tcp_hdr_len + self.total_payload + cand.payload_len;
        let max_len = match self.flow {
            FlowKey::V4 { .. } => TUNNEL_GRO_MAX_IP_LEN,
            FlowKey::V6 { .. } => IPV6_HDR_LEN + TUNNEL_GRO_MAX_IP_LEN,
        };
        next_ip_len <= max_len && self.segs < TUNNEL_GRO_MAX_SEGS
    }

    fn merge(&mut self, cand: &ParsedTcpSeg, cand_bytes: &[u8]) -> bool {
        let pay_off = cand.l2_len + cand.ip_hdr_len + cand.tcp_hdr_len;
        self.pkt
            .data
            .extend_from_slice(&cand_bytes[pay_off..pay_off + cand.payload_len]);
        self.total_payload += cand.payload_len;
        self.next_seq = self.next_seq.wrapping_add(cand.payload_len as u32);
        self.segs += 1;
        if (cand.flags & TCP_FLAG_PSH) != 0 {
            self.has_psh = true;
        }
        let max_ip_len = match self.flow {
            FlowKey::V4 { .. } => TUNNEL_GRO_MAX_IP_LEN,
            FlowKey::V6 { .. } => IPV6_HDR_LEN + TUNNEL_GRO_MAX_IP_LEN,
        };
        self.has_psh
            || cand.payload_len < self.gso_size
            || self.segs >= TUNNEL_GRO_MAX_SEGS
            || (self.ip_hdr_len + self.tcp_hdr_len + self.total_payload + self.gso_size > max_ip_len)
    }
}

fn finalize_super_frame(train: &mut ActiveTrain) {
    let l2 = train.l2_len;
    let l4_off = l2 + train.ip_hdr_len;
    let hdr_len = l4_off + train.tcp_hdr_len;
    let total_l4_len = train.tcp_hdr_len + train.total_payload;

    if train.has_psh {
        train.pkt.data[l4_off + 13] |= TCP_FLAG_PSH;
    }

    let gso_type = match train.flow {
        FlowKey::V4 { .. } => {
            let ip_total = (train.ip_hdr_len + total_l4_len) as u16;
            train.pkt.data[l2 + 2..l2 + 4].copy_from_slice(&ip_total.to_be_bytes());
            train.pkt.data[l2 + 10] = 0;
            train.pkt.data[l2 + 11] = 0;
            let ip_csum = checksum16_finish(checksum16_add_bytes(
                0,
                &train.pkt.data[l2..l2 + train.ip_hdr_len],
            ));
            train.pkt.data[l2 + 10..l2 + 12].copy_from_slice(&ip_csum.to_be_bytes());
            let pseudo = pseudo_header_partial_csum(
                &train.pkt.data[l2..],
                true,
                IPPROTO_TCP,
                total_l4_len as u16,
            );
            train.pkt.data[l4_off + 16..l4_off + 18].copy_from_slice(&pseudo.to_be_bytes());
            VIRTIO_NET_HDR_GSO_TCPV4
        }
        FlowKey::V6 { .. } => {
            let pay_len = total_l4_len as u16;
            train.pkt.data[l2 + 4..l2 + 6].copy_from_slice(&pay_len.to_be_bytes());
            let pseudo = pseudo_header_partial_csum(
                &train.pkt.data[l2..],
                false,
                IPPROTO_TCP,
                pay_len,
            );
            train.pkt.data[l4_off + 16..l4_off + 18].copy_from_slice(&pseudo.to_be_bytes());
            VIRTIO_NET_HDR_GSO_TCPV6
        }
    };

    train.pkt.vnet_hdr = VirtioNetHdr {
        flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
        gso_type,
        hdr_len: hdr_len as u16,
        gso_size: train.gso_size as u16,
        csum_start: l4_off as u16,
        csum_offset: 16,
    };
}

#[derive(Clone, Copy, Debug)]
struct ParsedTcpSeg {
    l2_len: usize,
    ip_hdr_len: usize,
    tcp_hdr_len: usize,
    flow: FlowKey,
    ip_meta: IpMeta,
    seq: u32,
    ack_seq: u32,
    window: u16,
    flags: u8,
    payload_len: usize,
}

fn resolve_l2_and_family(frame: &[u8], is_bare_l3: bool) -> Option<(usize, bool)> {
    if is_bare_l3 {
        return match frame.first().map(|b| b >> 4) {
            Some(4) => Some((0, true)),
            Some(6) => Some((0, false)),
            _ => None,
        };
    }
    let (l2_len, et) = GsoPlan::parse_l2(frame)?;
    match et {
        ETH_TYPE_IPV4 => Some((l2_len, true)),
        ETH_TYPE_IPV6 => Some((l2_len, false)),
        _ => None,
    }
}

fn verify_tcp_l4_csum(ip: &[u8], is_v4: bool, ip_hdr_len: usize) -> bool {
    let l4 = &ip[ip_hdr_len..];
    let mut sum = if is_v4 {
        checksum16_add_bytes(0, &ip[12..20])
    } else {
        checksum16_add_bytes(0, &ip[8..40])
    };
    sum = sum.wrapping_add(u32::from(IPPROTO_TCP));
    sum = sum.wrapping_add(l4.len() as u32);
    sum = checksum16_add_bytes(sum, l4);
    checksum16_finish(sum) == 0
}

fn parse_tcp_candidate(frame: &[u8], is_bare_l3: bool, skip_csum: bool) -> Option<ParsedTcpSeg> {
    let (l2_len, is_v4) = resolve_l2_and_family(frame, is_bare_l3)?;
    let ip = &frame[l2_len..];
    let (flow, ip_meta, ip_hdr_len, ip_total_len) = if is_v4 {
        if ip.len() < IPV4_MIN_HDR_LEN + TCP_MIN_HDR_LEN || ip[0] != 0x45 {
            return None;
        }
        if (ip[6] & 0x3f) != 0 || ip[7] != 0 || ip[9] != IPPROTO_TCP {
            return None;
        }
        let tot = usize::from(u16::from_be_bytes([ip[2], ip[3]]));
        if tot != ip.len() {
            return None;
        }
        if !skip_csum && checksum16_finish(checksum16_add_bytes(0, &ip[..20])) != 0 {
            return None;
        }
        let tcp = &ip[20..];
        (
            FlowKey::V4 {
                src: [ip[12], ip[13], ip[14], ip[15]],
                dst: [ip[16], ip[17], ip[18], ip[19]],
                ports: [tcp[0], tcp[1], tcp[2], tcp[3]],
            },
            IpMeta::V4 {
                tos: ip[1],
                ttl: ip[8],
                df: (ip[6] & 0x40) != 0,
            },
            IPV4_MIN_HDR_LEN,
            tot,
        )
    } else {
        if ip.len() < IPV6_HDR_LEN + TCP_MIN_HDR_LEN || (ip[0] >> 4) != 6 || ip[6] != IPPROTO_TCP {
            return None;
        }
        let pay_len = usize::from(u16::from_be_bytes([ip[4], ip[5]]));
        let tot = IPV6_HDR_LEN + pay_len;
        if tot != ip.len() {
            return None;
        }
        let mut src = [0u8; 16];
        let mut dst = [0u8; 16];
        src.copy_from_slice(&ip[8..24]);
        dst.copy_from_slice(&ip[24..40]);
        let tcp = &ip[IPV6_HDR_LEN..];
        (
            FlowKey::V6 {
                src,
                dst,
                ports: [tcp[0], tcp[1], tcp[2], tcp[3]],
            },
            IpMeta::V6 {
                tc_flow: [ip[0], ip[1], ip[2], ip[3]],
                hop_limit: ip[7],
            },
            IPV6_HDR_LEN,
            tot,
        )
    };

    let tcp = &ip[ip_hdr_len..];
    let tcp_hdr_len = usize::from(tcp[12] >> 4) * 4;
    if tcp_hdr_len < TCP_MIN_HDR_LEN || ip_hdr_len + tcp_hdr_len > ip_total_len {
        return None;
    }
    if (tcp[12] & 0x01) != 0 {
        return None;
    }
    let flags = tcp[13] & TCP_ALL_FLAGS_MASK;
    if flags != TCP_FLAG_ACK && flags != (TCP_FLAG_ACK | TCP_FLAG_PSH) {
        return None;
    }
    let payload_len = ip_total_len - ip_hdr_len - tcp_hdr_len;
    if payload_len == 0 {
        return None;
    }
    if !skip_csum && !verify_tcp_l4_csum(ip, is_v4, ip_hdr_len) {
        return None;
    }

    Some(ParsedTcpSeg {
        l2_len,
        ip_hdr_len,
        tcp_hdr_len,
        flow,
        ip_meta,
        seq: u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]),
        ack_seq: u32::from_be_bytes([tcp[8], tcp[9], tcp[10], tcp[11]]),
        window: u16::from_be_bytes([tcp[14], tcp[15]]),
        flags,
        payload_len,
    })
}

fn extract_tcp_flow_key(frame: &[u8], is_bare_l3: bool) -> Option<FlowKey> {
    let (l2_len, is_v4) = resolve_l2_and_family(frame, is_bare_l3)?;
    let ip = &frame[l2_len..];
    if is_v4 {
        if ip.len() < IPV4_MIN_HDR_LEN + 4 || (ip[0] >> 4) != 4 || ip[9] != IPPROTO_TCP {
            return None;
        }
        // Reject non-first fragments (fragment offset != 0 has no L4 ports).
        if (ip[6] & 0x1f) != 0 || ip[7] != 0 {
            return None;
        }
        let ihl = usize::from(ip[0] & 0x0f) * 4;
        if ihl < IPV4_MIN_HDR_LEN || ip.len() < ihl + 4 {
            return None;
        }
        Some(FlowKey::V4 {
            src: [ip[12], ip[13], ip[14], ip[15]],
            dst: [ip[16], ip[17], ip[18], ip[19]],
            ports: [ip[ihl], ip[ihl + 1], ip[ihl + 2], ip[ihl + 3]],
        })
    } else {
        if ip.len() < IPV6_HDR_LEN + 4 || (ip[0] >> 4) != 6 || ip[6] != IPPROTO_TCP {
            return None;
        }
        let mut src = [0u8; 16];
        let mut dst = [0u8; 16];
        src.copy_from_slice(&ip[8..24]);
        dst.copy_from_slice(&ip[24..40]);
        Some(FlowKey::V6 {
            src,
            dst,
            ports: [
                ip[IPV6_HDR_LEN],
                ip[IPV6_HDR_LEN + 1],
                ip[IPV6_HDR_LEN + 2],
                ip[IPV6_HDR_LEN + 3],
            ],
        })
    }
}
