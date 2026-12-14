//! Native MPLS label switching (LFIB, imposition, swap/PHP/pop, VRF disposition).
//!
//! Zero fast-path overhead when MPLS is not configured: callers gate entry behind
//! an inline `forwarding.has_mpls` boolean plus EtherType check before entering
//! any MPLS code path.

pub(crate) mod lfib;
pub(crate) mod packet;

#[cfg(test)]
mod tests;

pub(crate) use lfib::{
    MplsAction, MplsImpositionEntry, MplsLfib, MplsLfibBuilder, MplsNexthop, MplsPayloadHint,
    MplsStaticBase, MplsTtlMode, is_dynamic_mpls_source,
};
pub(crate) use packet::{
    MplsFrameClass, MplsIcmpContext, MplsImposeError, MplsIngressOutcome,
    build_mpls_ttl_exceeded_icmp, impose_mpls_labels, inspect_mpls_ethertype, process_mpls_ingress,
};

/// IEEE 802 EtherType for MPLS unicast traffic (RFC 3032).
pub(crate) const MPLS_ETHERTYPE_UNICAST: u16 = 0x8847;
/// IEEE 802 EtherType for MPLS multicast traffic (not supported; counted & dropped).
pub(crate) const MPLS_ETHERTYPE_MULTICAST: u16 = 0x8848;
/// IEEE 802.1Q VLAN EtherType.
pub(crate) const ETHERTYPE_VLAN_8021Q: u16 = 0x8100;
/// IEEE 802.1ad QinQ S-tag EtherType.
pub(crate) const ETHERTYPE_VLAN_8021AD: u16 = 0x88a8;
/// IPv4 EtherType.
pub(crate) const ETHERTYPE_IPV4: u16 = 0x0800;
/// IPv6 EtherType.
pub(crate) const ETHERTYPE_IPV6: u16 = 0x86dd;

/// Linux `AF_MPLS` address family number.
pub(crate) const AF_MPLS_FAMILY: u8 = 28;

/// RFC 3032 reserved labels.
pub(crate) const MPLS_LABEL_IPV4_EXPLICIT_NULL: u32 = 0;
pub(crate) const MPLS_LABEL_ROUTER_ALERT: u32 = 1;
pub(crate) const MPLS_LABEL_IPV6_EXPLICIT_NULL: u32 = 2;
pub(crate) const MPLS_LABEL_IMPLICIT_NULL: u32 = 3;
pub(crate) const MPLS_LABEL_FIRST_UNRESERVED: u32 = 16;
pub(crate) const MPLS_LABEL_MAX: u32 = 0x000f_ffff;

/// Maximum MPLS label stack depth permitted on ingress/imposition (DoS guard).
pub(crate) const MPLS_MAX_STACK_DEPTH: usize = 12;

/// Size in bytes of one MPLS shim header entry.
pub(crate) const MPLS_LABEL_BYTES: usize = 4;

/// Decoded 32-bit MPLS shim label stack entry (RFC 3032 / RFC 5462).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct MplsLabelWord {
    pub(crate) label: u32,
    pub(crate) tc: u8,
    pub(crate) bos: bool,
    pub(crate) ttl: u8,
}

impl MplsLabelWord {
    #[inline(always)]
    pub(crate) fn decode(bytes: [u8; 4]) -> Self {
        let raw = u32::from_be_bytes(bytes);
        Self {
            label: (raw >> 12) & MPLS_LABEL_MAX,
            tc: ((raw >> 9) & 0x07) as u8,
            bos: ((raw >> 8) & 0x01) != 0,
            ttl: (raw & 0xff) as u8,
        }
    }

    #[inline(always)]
    pub(crate) fn encode(self) -> [u8; 4] {
        let raw = ((self.label & MPLS_LABEL_MAX) << 12)
            | ((u32::from(self.tc) & 0x07) << 9)
            | (if self.bos { 1u32 << 8 } else { 0 })
            | u32::from(self.ttl);
        raw.to_be_bytes()
    }

    #[inline(always)]
    pub(crate) fn lfib_key(self) -> u32 {
        lfib_key(self.label, self.bos)
    }
}

/// 21-bit LFIB lookup key: `(label << 1) | (bos as u32)`.
#[inline(always)]
pub(crate) const fn lfib_key(label: u32, bos: bool) -> u32 {
    ((label & MPLS_LABEL_MAX) << 1) | (bos as u32)
}

/// Returns true if `label` is wire-legal as an outgoing MPLS swap label
/// (0 = IPv4 explicit-null, 2 = IPv6 explicit-null, 3 = implicit-null PHP, or 16..=0xfffff).
/// Rejects router-alert (1), reserved (4..=15), and out-of-range (> 0xfffff).
#[inline(always)]
pub(crate) const fn is_valid_out_label(label: u32) -> bool {
    label <= MPLS_LABEL_MAX
        && (label >= MPLS_LABEL_FIRST_UNRESERVED
            || label == MPLS_LABEL_IPV4_EXPLICIT_NULL
            || label == MPLS_LABEL_IPV6_EXPLICIT_NULL
            || label == MPLS_LABEL_IMPLICIT_NULL)
}

/// Returns true if `label` is wire-legal to encode on the wire in a pushed/imposition stack.
/// Rejects implicit-null (3), router-alert (1), reserved (4..=15), and out-of-range (> 0xfffff).
#[inline(always)]
pub(crate) const fn is_valid_wire_label(label: u32) -> bool {
    label <= MPLS_LABEL_MAX
        && (label >= MPLS_LABEL_FIRST_UNRESERVED
            || label == MPLS_LABEL_IPV4_EXPLICIT_NULL
            || label == MPLS_LABEL_IPV6_EXPLICIT_NULL)
}

/// Fast inline pre-check for L2 frames carrying MPLS unicast (`0x8847`) or multicast (`0x8848`).
/// Designed so non-MPLS IPv4/IPv6 traffic never enters the `#[cold]` MPLS ingress stage.
#[inline(always)]
pub(crate) fn is_mpls_frame_inline(frame: &[u8]) -> bool {
    if frame.len() < 14 {
        return false;
    }
    let et = u16::from_be_bytes([frame[12], frame[13]]);
    if et == MPLS_ETHERTYPE_UNICAST || et == MPLS_ETHERTYPE_MULTICAST {
        return true;
    }
    if (et == ETHERTYPE_VLAN_8021Q || et == ETHERTYPE_VLAN_8021AD) && frame.len() >= 18 {
        let inner = u16::from_be_bytes([frame[16], frame[17]]);
        return inner == MPLS_ETHERTYPE_UNICAST || inner == MPLS_ETHERTYPE_MULTICAST;
    }
    false
}

/// Validates that a MAC address is non-zero and unicast (multicast/broadcast bit clear).
#[inline(always)]
pub(crate) fn is_valid_unicast_mac(mac: [u8; 6]) -> bool {
    mac != [0u8; 6] && (mac[0] & 0x01) == 0
}
