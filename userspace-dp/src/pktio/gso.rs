//! Software TCP GSO (IPv4/IPv6) and UDP USO (IPv4/IPv6) segmentation plus
//! `PACKET_VNET_HDR` descriptor validation and L2 offset tracking.
//!
//! Security boundary: `gso_type`, `gso_size`, `hdr_len`, `csum_start`, and
//! `csum_offset` arrive from untrusted guests (`vhost-user`) or kernel rings
//! (`AF_PACKET` `PACKET_VNET_HDR`). `GsoPlan::plan` validates every header
//! bound, fragment flag, forbidden TCP flag (`SYN`/`RST`), IP declared length
//! (trimming Ethernet padding), and `u16::MAX` wire-length ceiling before copy.

use crate::afxdp::frame::checksum::{checksum16_add_bytes, checksum16_finish};
use crate::pktio::{
    PktBuf, VIRTIO_NET_HDR_F_NEEDS_CSUM, VIRTIO_NET_HDR_GSO_ECN, VIRTIO_NET_HDR_GSO_TCPV4,
    VIRTIO_NET_HDR_GSO_TCPV6, VIRTIO_NET_HDR_GSO_UDP_L4, VirtioNetHdr,
};

pub(crate) const ETH_HDR_LEN: usize = 14;
pub(crate) const VLAN_TAG_LEN: usize = 4;
pub(crate) const IPV4_MIN_HDR_LEN: usize = 20;
pub(crate) const IPV6_HDR_LEN: usize = 40;
pub(crate) const TCP_MIN_HDR_LEN: usize = 20;
pub(crate) const UDP_HDR_LEN: usize = 8;

pub(crate) const ETH_TYPE_IPV4: u16 = 0x0800;
pub(crate) const ETH_TYPE_IPV6: u16 = 0x86DD;
pub(crate) const ETH_TYPE_VLAN: u16 = 0x8100;
pub(crate) const ETH_TYPE_QINQ: u16 = 0x88A8;

pub(crate) const IPPROTO_TCP: u8 = 6;
pub(crate) const IPPROTO_UDP: u8 = 17;

pub(crate) const TCP_FLAG_FIN: u8 = 0x01;
pub(crate) const TCP_FLAG_SYN: u8 = 0x02;
pub(crate) const TCP_FLAG_RST: u8 = 0x04;
pub(crate) const TCP_FLAG_PSH: u8 = 0x08;
pub(crate) const TCP_FLAG_CWR: u8 = 0x80;

/// Maximum segments a single GSO super-frame may expand into.
pub(crate) const GSO_MAX_OUT_SEGS: usize = 128;

/// Software GSO segmentation counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct GsoStats {
    pub(crate) frames_segmented: u64,
    pub(crate) segments_out: u64,
    pub(crate) drop_bad_frame: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum GsoError {
    BadHeaderBounds,
    UnsupportedGsoType(u8),
    ProtocolMismatch,
    ForbiddenFlags,
    InvalidMss,
    TooManySegments { count: usize, max: usize },
}

/// Validated segmentation recipe for a single GSO/USO super-frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct GsoPlan {
    is_v4: bool,
    is_udp: bool,
    l2_len: usize,
    ip_hdr_len: usize,
    l4_off: usize,
    hdr_len: usize,
    payload_len: usize,
    seg_payload: usize,
    count: usize,
    seq: u32,
    ip_id: u16,
}

struct ValidatedL3 {
    is_v4: bool,
    ip_hdr_len: usize,
    ip_id: u16,
    effective_frame_len: usize,
}

impl GsoPlan {
    #[inline]
    pub(crate) fn segment_count(&self) -> usize {
        self.count
    }

    #[inline]
    pub(crate) fn seg_payload(&self) -> usize {
        self.seg_payload
    }

    #[inline]
    pub(crate) fn hdr_len(&self) -> usize {
        self.hdr_len
    }

    /// Parses Ethernet + up to 2 VLAN tags (802.1Q / 802.1ad) and returns
    /// `(l2_len, inner_ethertype)`.
    #[inline]
    pub(crate) fn parse_l2(frame: &[u8]) -> Option<(usize, u16)> {
        if frame.len() < ETH_HDR_LEN {
            return None;
        }
        let mut l2 = ETH_HDR_LEN;
        let mut et = u16::from_be_bytes([frame[12], frame[13]]);
        for _ in 0..2 {
            if et != ETH_TYPE_VLAN && et != ETH_TYPE_QINQ {
                break;
            }
            if frame.len() < l2 + VLAN_TAG_LEN {
                return None;
            }
            et = u16::from_be_bytes([frame[l2 + 2], frame[l2 + 3]]);
            l2 += VLAN_TAG_LEN;
        }
        Some((l2, et))
    }

    /// Validates an Ethernet-framed super-frame and its `VirtioNetHdr`.
    #[cfg(test)]
    pub(crate) fn plan(
        vnet: VirtioNetHdr,
        frame: &[u8],
        seg_cap: usize,
    ) -> Result<Self, GsoError> {
        Self::plan_with_framing(vnet, frame, seg_cap, false)
    }

    /// Validates either an Ethernet (`is_bare_l3 == false`) or bare-IP
    /// (`is_bare_l3 == true`, e.g., decrypted WireGuard inner TCP) super-frame.
    pub(crate) fn plan_with_framing(
        vnet: VirtioNetHdr,
        frame: &[u8],
        seg_cap: usize,
        is_bare_l3: bool,
    ) -> Result<Self, GsoError> {
        let gso_type = vnet.gso_type & !VIRTIO_NET_HDR_GSO_ECN;
        let hdr_len = usize::from(vnet.hdr_len);
        let csum_start = usize::from(vnet.csum_start);
        let min_hdr = if is_bare_l3 {
            IPV4_MIN_HDR_LEN + UDP_HDR_LEN
        } else {
            ETH_HDR_LEN + IPV4_MIN_HDR_LEN + UDP_HDR_LEN
        };
        if hdr_len < min_hdr || hdr_len >= seg_cap || hdr_len > frame.len() {
            return Err(GsoError::BadHeaderBounds);
        }

        let (l2_len, ethertype) = if is_bare_l3 {
            let et = match frame[0] >> 4 {
                4 => ETH_TYPE_IPV4,
                6 => ETH_TYPE_IPV6,
                _ => return Err(GsoError::ProtocolMismatch),
            };
            (0usize, et)
        } else {
            Self::parse_l2(frame).ok_or(GsoError::BadHeaderBounds)?
        };

        if csum_start < l2_len + IPV4_MIN_HDR_LEN || csum_start >= hdr_len {
            return Err(GsoError::BadHeaderBounds);
        }

        let is_udp = validate_l4_header(gso_type, vnet, frame, csum_start, hdr_len)?;
        let l3 = validate_l3_header(gso_type, is_udp, l2_len, ethertype, csum_start, frame)?;
        if hdr_len > l3.effective_frame_len {
            return Err(GsoError::BadHeaderBounds);
        }

        let payload_len = l3.effective_frame_len - hdr_len;
        let wire_cap = max_wire_frame_cap(l3.is_v4, is_udp, l2_len, csum_start);
        let room = seg_cap.min(wire_cap).saturating_sub(hdr_len);
        let seg_payload = usize::from(vnet.gso_size).min(room);
        if seg_payload == 0 {
            return Err(GsoError::InvalidMss);
        }
        let count = if payload_len == 0 {
            1
        } else {
            payload_len.div_ceil(seg_payload)
        };
        if count > GSO_MAX_OUT_SEGS {
            return Err(GsoError::TooManySegments {
                count,
                max: GSO_MAX_OUT_SEGS,
            });
        }
        let seq = if is_udp {
            0
        } else {
            u32::from_be_bytes([
                frame[csum_start + 4],
                frame[csum_start + 5],
                frame[csum_start + 6],
                frame[csum_start + 7],
            ])
        };

        Ok(Self {
            is_v4: l3.is_v4,
            is_udp,
            l2_len,
            ip_hdr_len: l3.ip_hdr_len,
            l4_off: csum_start,
            hdr_len,
            payload_len,
            seg_payload,
            count,
            seq,
            ip_id: l3.ip_id,
        })
    }

    /// Writes segment `seg_idx` (`0 <= seg_idx < self.count`) into `out` and
    /// returns the written byte length.
    pub(crate) fn build_segment(
        &self,
        super_frame: &[u8],
        seg_idx: usize,
        out: &mut Vec<u8>,
    ) -> usize {
        debug_assert!(seg_idx < self.count);
        let off = seg_idx * self.seg_payload;
        let seg_pay = self.seg_payload.min(self.payload_len.saturating_sub(off));
        let is_first = seg_idx == 0;
        let is_last = off + seg_pay >= self.payload_len;
        let seg_len = self.hdr_len + seg_pay;

        out.clear();
        out.reserve(seg_len);
        out.extend_from_slice(&super_frame[..self.hdr_len]);
        out.extend_from_slice(&super_frame[self.hdr_len + off..self.hdr_len + off + seg_pay]);

        let l2 = self.l2_len;
        if self.is_v4 {
            let total_len = (seg_len - l2) as u16;
            out[l2 + 2..l2 + 4].copy_from_slice(&total_len.to_be_bytes());
            let ip_id = self.ip_id.wrapping_add(seg_idx as u16);
            out[l2 + 4..l2 + 6].copy_from_slice(&ip_id.to_be_bytes());
            out[l2 + 10] = 0;
            out[l2 + 11] = 0;
            let ip_csum = checksum16_finish(checksum16_add_bytes(0, &out[l2..l2 + self.ip_hdr_len]));
            out[l2 + 10..l2 + 12].copy_from_slice(&ip_csum.to_be_bytes());
        } else {
            let pay_len = (seg_len - l2 - IPV6_HDR_LEN) as u16;
            out[l2 + 4..l2 + 6].copy_from_slice(&pay_len.to_be_bytes());
        }

        let l4_len = seg_len - self.l4_off;
        if self.is_udp {
            out[self.l4_off + 4..self.l4_off + 6].copy_from_slice(&(l4_len as u16).to_be_bytes());
            out[self.l4_off + 6] = 0;
            out[self.l4_off + 7] = 0;
            let csum = l4_checksum(&out[l2..seg_len], self.is_v4, self.l4_off - l2, IPPROTO_UDP);
            out[self.l4_off + 6..self.l4_off + 8].copy_from_slice(&csum.to_be_bytes());
        } else {
            let seg_seq = self.seq.wrapping_add(off as u32);
            out[self.l4_off + 4..self.l4_off + 8].copy_from_slice(&seg_seq.to_be_bytes());
            if !is_last {
                out[self.l4_off + 13] &= !(TCP_FLAG_FIN | TCP_FLAG_PSH);
            }
            if !is_first {
                out[self.l4_off + 13] &= !TCP_FLAG_CWR;
            }
            out[self.l4_off + 16] = 0;
            out[self.l4_off + 17] = 0;
            let csum = l4_checksum(&out[l2..seg_len], self.is_v4, self.l4_off - l2, IPPROTO_TCP);
            out[self.l4_off + 16..self.l4_off + 18].copy_from_slice(&csum.to_be_bytes());
        }

        seg_len
    }
}

fn validate_l4_header(
    gso_type: u8,
    vnet: VirtioNetHdr,
    frame: &[u8],
    csum_start: usize,
    hdr_len: usize,
) -> Result<bool, GsoError> {
    let needs_csum = (vnet.flags & VIRTIO_NET_HDR_F_NEEDS_CSUM) != 0;
    match gso_type {
        VIRTIO_NET_HDR_GSO_TCPV4 | VIRTIO_NET_HDR_GSO_TCPV6 => {
            let l4_hdr_len = hdr_len - csum_start;
            if !(TCP_MIN_HDR_LEN..=60).contains(&l4_hdr_len) {
                return Err(GsoError::BadHeaderBounds);
            }
            let data_off = usize::from(frame[csum_start + 12] >> 4) * 4;
            if data_off != l4_hdr_len {
                return Err(GsoError::BadHeaderBounds);
            }
            if needs_csum && vnet.csum_offset != 16 {
                return Err(GsoError::BadHeaderBounds);
            }
            let tcp_flags = frame[csum_start + 13];
            if (tcp_flags & (TCP_FLAG_SYN | TCP_FLAG_RST)) != 0 {
                return Err(GsoError::ForbiddenFlags);
            }
            Ok(false)
        }
        VIRTIO_NET_HDR_GSO_UDP_L4 => {
            if hdr_len != csum_start + UDP_HDR_LEN {
                return Err(GsoError::BadHeaderBounds);
            }
            if needs_csum && vnet.csum_offset != 6 {
                return Err(GsoError::BadHeaderBounds);
            }
            Ok(true)
        }
        other => Err(GsoError::UnsupportedGsoType(other)),
    }
}

fn validate_l3_header(
    gso_type: u8,
    is_udp: bool,
    l2_len: usize,
    ethertype: u16,
    csum_start: usize,
    frame: &[u8],
) -> Result<ValidatedL3, GsoError> {
    let want_proto = if is_udp { IPPROTO_UDP } else { IPPROTO_TCP };
    if gso_type == VIRTIO_NET_HDR_GSO_TCPV6 || (is_udp && ethertype == ETH_TYPE_IPV6) {
        if ethertype != ETH_TYPE_IPV6
            || csum_start - l2_len != IPV6_HDR_LEN
            || (frame[l2_len] >> 4) != 6
            || frame[l2_len + 6] != want_proto
        {
            return Err(GsoError::ProtocolMismatch);
        }
        let decl_pay = usize::from(u16::from_be_bytes([frame[l2_len + 4], frame[l2_len + 5]]));
        // For GSO super-frames, IPv6 payload_len may be 0 (jumbogram/kernel GSO) or exact.
        let effective = if decl_pay > 0 {
            let decl_total = l2_len + IPV6_HDR_LEN + decl_pay;
            if decl_total > frame.len() {
                return Err(GsoError::BadHeaderBounds);
            }
            decl_total
        } else {
            frame.len()
        };
        Ok(ValidatedL3 {
            is_v4: false,
            ip_hdr_len: IPV6_HDR_LEN,
            ip_id: 0,
            effective_frame_len: effective,
        })
    } else {
        if ethertype != ETH_TYPE_IPV4
            || (frame[l2_len] >> 4) != 4
            || frame[l2_len + 9] != want_proto
        {
            return Err(GsoError::ProtocolMismatch);
        }
        let ihl = usize::from(frame[l2_len] & 0x0f) * 4;
        if !(IPV4_MIN_HDR_LEN..=60).contains(&ihl) || csum_start - l2_len != ihl {
            return Err(GsoError::BadHeaderBounds);
        }
        // Reject fragmented IPv4 super-frames (MF or non-zero fragment offset).
        if (frame[l2_len + 6] & 0x3f) != 0 || frame[l2_len + 7] != 0 {
            return Err(GsoError::ForbiddenFlags);
        }
        let decl_tot = usize::from(u16::from_be_bytes([frame[l2_len + 2], frame[l2_len + 3]]));
        // Trim Ethernet padding when IPv4 total_len is non-zero; allow 0 for >64K kernel TSO.
        let effective = if decl_tot > 0 {
            if decl_tot < ihl || l2_len + decl_tot > frame.len() {
                return Err(GsoError::BadHeaderBounds);
            }
            l2_len + decl_tot
        } else {
            frame.len()
        };
        let ip_id = u16::from_be_bytes([frame[l2_len + 4], frame[l2_len + 5]]);
        Ok(ValidatedL3 {
            is_v4: true,
            ip_hdr_len: ihl,
            ip_id,
            effective_frame_len: effective,
        })
    }
}

#[inline]
fn max_wire_frame_cap(is_v4: bool, is_udp: bool, l2_len: usize, l4_off: usize) -> usize {
    let l3_cap = if is_v4 {
        l2_len + usize::from(u16::MAX)
    } else {
        l2_len + IPV6_HDR_LEN + usize::from(u16::MAX)
    };
    if is_udp {
        l3_cap.min(l4_off + usize::from(u16::MAX))
    } else {
        l3_cap
    }
}

/// Computes a full L4 (TCP/UDP) one's-complement checksum over the IP
/// pseudo-header plus L4 bytes, leveraging the crate's SIMD checksum path.
#[inline]
pub(crate) fn l4_checksum(ip_slice: &[u8], is_v4: bool, l4_off_from_ip: usize, proto: u8) -> u16 {
    let l4 = &ip_slice[l4_off_from_ip..];
    let l4_len = l4.len() as u32;
    let mut sum = if is_v4 {
        checksum16_add_bytes(0, &ip_slice[12..20])
    } else {
        checksum16_add_bytes(0, &ip_slice[8..40])
    };
    sum = sum.wrapping_add(u32::from(proto));
    sum = sum.wrapping_add(l4_len);
    sum = checksum16_add_bytes(sum, l4);
    let folded = checksum16_finish(sum);
    if folded == 0 && proto == IPPROTO_UDP {
        0xffff
    } else {
        folded
    }
}

/// Computes the partial pseudo-header checksum (non-inverted sum) required by
/// `VIRTIO_NET_HDR_F_NEEDS_CSUM` for GSO/TSO offloaded frames.
#[cfg(test)]
#[inline]
pub(crate) fn pseudo_header_partial_csum(
    ip_slice: &[u8],
    is_v4: bool,
    proto: u8,
    l4_len: u16,
) -> u16 {
    let mut sum = if is_v4 {
        checksum16_add_bytes(0, &ip_slice[12..20])
    } else {
        checksum16_add_bytes(0, &ip_slice[8..40])
    };
    sum = sum.wrapping_add(u32::from(proto));
    sum = sum.wrapping_add(u32::from(l4_len));
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum as u16
}

/// Adjusts `csum_start` (and `hdr_len` when non-zero) in a `VirtioNetHdr`
/// whenever L2 rewriting adds or strips an 802.1Q VLAN tag — applies to BOTH
/// GSO frames and plain `VIRTIO_NET_HDR_F_NEEDS_CSUM` frames.
#[cfg(test)]
#[inline]
pub(crate) fn shift_vnet_hdr_for_l2(
    vnet: &mut VirtioNetHdr,
    old_l2_len: usize,
    new_l2_len: usize,
) -> bool {
    let needs_shift = vnet.has_gso() || (vnet.flags & VIRTIO_NET_HDR_F_NEEDS_CSUM) != 0;
    if !needs_shift || old_l2_len == new_l2_len {
        return true;
    }
    let delta = new_l2_len as isize - old_l2_len as isize;
    let new_csum = vnet.csum_start as isize + delta;
    if new_csum < 0 || new_csum > u16::MAX as isize {
        return false;
    }
    if vnet.hdr_len != 0 {
        let new_hdr = vnet.hdr_len as isize + delta;
        if new_hdr < 0 || new_hdr > u16::MAX as isize {
            return false;
        }
        vnet.hdr_len = new_hdr as u16;
    }
    vnet.csum_start = new_csum as u16;
    true
}

/// Segments a GSO/USO `PktBuf` (Ethernet or bare-L3) into MTU-sized packets in `out`.
pub(crate) fn segment_packet(
    pkt: &PktBuf,
    seg_cap: usize,
    out: &mut Vec<PktBuf>,
    stats: &mut GsoStats,
) -> Result<usize, GsoError> {
    if !pkt.vnet_hdr.has_gso() {
        out.push(pkt.clone());
        return Ok(1);
    }
    let plan = match GsoPlan::plan_with_framing(pkt.vnet_hdr, &pkt.data, seg_cap, pkt.is_bare_l3) {
        Ok(p) => p,
        Err(err) => {
            stats.drop_bad_frame += 1;
            return Err(err);
        }
    };
    for i in 0..plan.segment_count() {
        let mut seg_data = Vec::with_capacity(plan.hdr_len() + plan.seg_payload());
        plan.build_segment(&pkt.data, i, &mut seg_data);
        out.push(PktBuf {
            data: seg_data,
            vnet_hdr: VirtioNetHdr::default(),
            rx_port: pkt.rx_port,
            tx_port: pkt.tx_port,
            vlan_tci: pkt.vlan_tci,
            has_vlan_tci: pkt.has_vlan_tci,
            is_bare_l3: pkt.is_bare_l3,
        });
    }
    stats.frames_segmented += 1;
    stats.segments_out += plan.segment_count() as u64;
    Ok(plan.segment_count())
}
