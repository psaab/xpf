//! IEEE 802.1ad QinQ (stacked S-TAG + C-TAG) Ethernet parsing and header
//! serialization (#19587).
//!
//! Handles untagged (14 bytes), single-tagged 802.1Q/802.1ad (18 bytes), and
//! double-tagged QinQ (22 bytes: outer S-TAG with TPID 0x88a8 / 0x8100 / 0x9100
//! followed by inner C-TAG with TPID 0x8100).

use super::super::ethernet::ETHERTYPE_VLAN;
use crate::afxdp::types::QinqEgressTag;

pub(in crate::afxdp) const ETHERTYPE_8021Q: u16 = ETHERTYPE_VLAN;
pub(in crate::afxdp) const ETHERTYPE_8021AD: u16 = 0x88a8;
pub(in crate::afxdp) const ETHERTYPE_QINQ_LEGACY: u16 = 0x9100;

/// Parsed L2 Ethernet tag stack and resulting L3 header offset.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::afxdp) struct ParsedEthernetTags {
    /// Byte offset of the L3 header (14 untagged, 18 single-tag, 22 QinQ).
    pub(in crate::afxdp) l3_offset: usize,
    /// Outer tag TPID (0 when untagged).
    pub(in crate::afxdp) outer_tpid: u16,
    /// Outer VLAN ID (0 when untagged).
    pub(in crate::afxdp) outer_vlan_id: u16,
    /// Inner C-TAG VLAN ID (0 when untagged or single-tagged).
    pub(in crate::afxdp) inner_vlan_id: u16,
    /// EtherType immediately preceding L3 (e.g. 0x0800 IPv4, 0x86dd IPv6).
    pub(in crate::afxdp) inner_ethertype: u16,
}

#[inline]
pub(in crate::afxdp) fn is_outer_vlan_tpid(tpid: u16) -> bool {
    matches!(tpid, ETHERTYPE_8021Q | ETHERTYPE_8021AD | ETHERTYPE_QINQ_LEGACY)
}

/// Parse 0, 1, or 2 stacked VLAN tags from a raw Ethernet frame.
/// Returns `None` if the frame is truncated before the inner EtherType.
#[inline]
pub(in crate::afxdp) fn parse_ethernet_tags(frame: &[u8]) -> Option<ParsedEthernetTags> {
    if frame.len() < 14 {
        return None;
    }
    let eth_proto = u16::from_be_bytes([frame[12], frame[13]]);
    if !is_outer_vlan_tpid(eth_proto) {
        return Some(ParsedEthernetTags {
            l3_offset: 14,
            outer_tpid: 0,
            outer_vlan_id: 0,
            inner_vlan_id: 0,
            inner_ethertype: eth_proto,
        });
    }
    if frame.len() < 18 {
        return None;
    }
    let outer_vlan_id = u16::from_be_bytes([frame[14], frame[15]]) & 0x0fff;
    let next_proto = u16::from_be_bytes([frame[16], frame[17]]);
    if next_proto == ETHERTYPE_8021Q {
        if frame.len() < 22 {
            return None;
        }
        let inner_vlan_id = u16::from_be_bytes([frame[18], frame[19]]) & 0x0fff;
        let inner_ethertype = u16::from_be_bytes([frame[20], frame[21]]);
        return Some(ParsedEthernetTags {
            l3_offset: 22,
            outer_tpid: eth_proto,
            outer_vlan_id,
            inner_vlan_id,
            inner_ethertype,
        });
    }
    Some(ParsedEthernetTags {
        l3_offset: 18,
        outer_tpid: eth_proto,
        outer_vlan_id,
        inner_vlan_id: 0,
        inner_ethertype: next_proto,
    })
}

/// Write an untagged (14B), single-tagged (18B), or stacked 802.1ad QinQ (22B)
/// Ethernet header into `buf`.
#[inline]
pub(in crate::afxdp) fn write_eth_header_qinq_slice(
    buf: &mut [u8],
    dst_mac: [u8; 6],
    src_mac: [u8; 6],
    qinq: QinqEgressTag,
    ether_type: u16,
) -> Option<usize> {
    if qinq.outer_vlan_id > 0 && qinq.inner_vlan_id > 0 {
        if buf.len() < 22 {
            return None;
        }
        let outer_tpid = if qinq.outer_tpid != 0 {
            qinq.outer_tpid
        } else {
            ETHERTYPE_8021AD
        };
        buf[0..6].copy_from_slice(&dst_mac);
        buf[6..12].copy_from_slice(&src_mac);
        buf[12..14].copy_from_slice(&outer_tpid.to_be_bytes());
        buf[14..16].copy_from_slice(&(qinq.outer_vlan_id & 0x0fff).to_be_bytes());
        buf[16..18].copy_from_slice(&ETHERTYPE_8021Q.to_be_bytes());
        buf[18..20].copy_from_slice(&(qinq.inner_vlan_id & 0x0fff).to_be_bytes());
        buf[20..22].copy_from_slice(&ether_type.to_be_bytes());
        return Some(22);
    }
    if qinq.outer_vlan_id > 0 {
        if buf.len() < 18 {
            return None;
        }
        let outer_tpid = if qinq.outer_tpid != 0 {
            qinq.outer_tpid
        } else {
            ETHERTYPE_8021Q
        };
        buf[0..6].copy_from_slice(&dst_mac);
        buf[6..12].copy_from_slice(&src_mac);
        buf[12..14].copy_from_slice(&outer_tpid.to_be_bytes());
        buf[14..16].copy_from_slice(&(qinq.outer_vlan_id & 0x0fff).to_be_bytes());
        buf[16..18].copy_from_slice(&ether_type.to_be_bytes());
        return Some(18);
    }
    if buf.len() < 14 {
        return None;
    }
    buf[0..6].copy_from_slice(&dst_mac);
    buf[6..12].copy_from_slice(&src_mac);
    buf[12..14].copy_from_slice(&ether_type.to_be_bytes());
    Some(14)
}

/// Compute Ethernet header length (22B for stacked QinQ, 18B for single 802.1Q,
/// 14B for untagged) (#19587).
#[inline]
pub(in crate::afxdp) fn eth_header_len_with_qinq(vlan_id: u16, qinq: Option<QinqEgressTag>) -> usize {
    if let Some(tag) = qinq {
        if tag.outer_vlan_id > 0 && tag.inner_vlan_id > 0 {
            return 22;
        }
        if tag.outer_vlan_id > 0 {
            return 18;
        }
    }
    if vlan_id > 0 { 18 } else { 14 }
}

/// Write either a stacked QinQ Ethernet header or a standard single-tag/untagged
/// Ethernet header into `buf` (#19587).
#[inline]
pub(in crate::afxdp) fn write_eth_header_or_qinq(
    buf: &mut [u8],
    dst_mac: [u8; 6],
    src_mac: [u8; 6],
    vlan_id: u16,
    qinq: Option<QinqEgressTag>,
    ether_type: u16,
) -> Option<()> {
    if let Some(tag) = qinq {
        write_eth_header_qinq_slice(buf, dst_mac, src_mac, tag, ether_type).map(|_| ())
    } else {
        super::write_eth_header_slice(buf, dst_mac, src_mac, vlan_id, ether_type)
    }
}

/// Crate-visible L3-offset entry point for top-level `crate::nat64` (#20224),
/// sharing the single canonical stacked-tag Ethernet parser SSOT.
#[inline]
pub(crate) fn parse_ethernet_tags_l3_offset(frame: &[u8]) -> Option<usize> {
    parse_ethernet_tags(frame).map(|parsed| parsed.l3_offset)
}

/// Crate-visible QinQ-aware Ethernet header length for `crate::nat64` (#20191).
/// `qinq` carries `(outer_tpid, outer_vlan_id, inner_vlan_id)`.
#[inline]
pub(crate) fn eth_header_len_with_qinq_parts(
    vlan_id: u16,
    qinq: Option<(u16, u16, u16)>,
) -> usize {
    eth_header_len_with_qinq(
        vlan_id,
        qinq.map(|(outer_tpid, outer_vlan_id, inner_vlan_id)| QinqEgressTag {
            outer_tpid,
            outer_vlan_id,
            inner_vlan_id,
        }),
    )
}

/// Crate-visible QinQ-aware Ethernet header writer for `crate::nat64` (#20191).
#[inline]
pub(crate) fn write_eth_header_or_qinq_parts(
    buf: &mut [u8],
    dst_mac: [u8; 6],
    src_mac: [u8; 6],
    vlan_id: u16,
    qinq: Option<(u16, u16, u16)>,
    ether_type: u16,
) -> Option<()> {
    write_eth_header_or_qinq(
        buf,
        dst_mac,
        src_mac,
        vlan_id,
        qinq.map(|(outer_tpid, outer_vlan_id, inner_vlan_id)| QinqEgressTag {
            outer_tpid,
            outer_vlan_id,
            inner_vlan_id,
        }),
        ether_type,
    )
}
