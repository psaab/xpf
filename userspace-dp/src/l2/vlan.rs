//! Ethernet 802.1Q VLAN tag rewrite for bridged frames (#19575).
//!
//! Bridges never rewrite MAC addresses or L3 payloads; they only adjust
//! the outer 802.1Q VLAN tag (push, pop, or swap/re-tag) to match the
//! egress bridge member's tagging configuration while enforcing egress MTU
//! and the AF_XDP UMEM frame ceiling (`UMEM_FRAME_SIZE = 4096`).

const ETH_HDR_LEN: usize = 14;
const VLAN_TAG_LEN: usize = 4;
const TPID_8021Q: u16 = 0x8100;
const TPID_8021AD: u16 = 0x88A8;

/// Hard AF_XDP UMEM single-frame ceiling (matches `UMEM_FRAME_SIZE` in `afxdp`).
pub(crate) const L2_MAX_FRAME_BYTES: usize = 4096;

/// Configured L2 VLAN tag rewrite action on egress.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum L2VlanRewriteAction {
    /// Match the member's configured `vlan_id` automatically:
    /// - effective VID `0` (access or trunk native VLAN) -> pop outer tag if present
    /// - effective VID `> 0` -> swap outer tag VID if present, else push 802.1Q tag
    #[default]
    MatchMemberVlan,
    /// Explicitly pop outer 802.1Q/802.1ad tag if present.
    Pop,
    /// Explicitly push an outer 802.1Q tag with the given VID (1..=4094).
    Push(u16),
    /// Swap outer tag VID if present, else push an outer 802.1Q tag with VID.
    Swap(u16),
    /// Leave the frame's Ethernet/VLAN headers untouched.
    Preserve,
}

impl L2VlanRewriteAction {
    pub(crate) fn from_config(action: &str, vid: i32) -> Self {
        let clamped_vid = if (1..=4094).contains(&vid) {
            vid as u16
        } else {
            0
        };
        match action.trim().to_ascii_lowercase().as_str() {
            "pop" => Self::Pop,
            "push" if clamped_vid > 0 => Self::Push(clamped_vid),
            "swap" if clamped_vid > 0 => Self::Swap(clamped_vid),
            "preserve" | "none" => Self::Preserve,
            _ => Self::MatchMemberVlan,
        }
    }
}

/// Effective wire egress VID for a member: trunk frames matching `native_vlan_id`
/// transmit untagged (`0`), matching IEEE 802.1Q native-VLAN semantics.
#[inline]
pub(crate) fn effective_member_egress_vlan(vlan_id: u16, native_vlan_id: u16) -> u16 {
    if native_vlan_id != 0 && native_vlan_id == vlan_id {
        0
    } else {
        vlan_id
    }
}

/// Inspect the outer Ethernet header and return `(has_outer_vlan, outer_tpid, outer_tci, l3_offset)`.
#[inline]
pub(crate) fn inspect_outer_l2(frame: &[u8]) -> Option<(bool, u16, u16, usize)> {
    if frame.len() < ETH_HDR_LEN {
        return None;
    }
    let et = u16::from_be_bytes([frame[12], frame[13]]);
    if et == TPID_8021Q || et == TPID_8021AD {
        if frame.len() < ETH_HDR_LEN + VLAN_TAG_LEN {
            return None;
        }
        let tci = u16::from_be_bytes([frame[14], frame[15]]);
        Some((true, et, tci, ETH_HDR_LEN + VLAN_TAG_LEN))
    } else {
        Some((false, et, 0, ETH_HDR_LEN))
    }
}

/// Rewrite an Ethernet frame's outer VLAN tagging into `out` according to `action` and
/// `member_vlan_id`, enforcing both `egress_mtu` and `L2_MAX_FRAME_BYTES` (UMEM ceiling).
///
/// Returns `Ok(written_len)` or `Err(is_mtu_error)`.
pub(crate) fn rewrite_l2_vlan(
    frame: &[u8],
    action: L2VlanRewriteAction,
    member_vlan_id: u16,
    egress_mtu: usize,
    out: &mut Vec<u8>,
) -> Result<usize, bool> {
    let Some((has_vlan, _tpid, old_tci, l3_off)) = inspect_outer_l2(frame) else {
        return Err(false);
    };
    let payload_len = frame.len().saturating_sub(l3_off);
    if egress_mtu > 0 && payload_len > egress_mtu {
        return Err(true);
    }

    let expected_len = match action {
        L2VlanRewriteAction::Preserve => frame.len(),
        L2VlanRewriteAction::Pop => {
            if has_vlan {
                frame.len() - VLAN_TAG_LEN
            } else {
                frame.len()
            }
        }
        L2VlanRewriteAction::Push(_) => frame.len() + VLAN_TAG_LEN,
        L2VlanRewriteAction::Swap(_) => {
            if has_vlan {
                frame.len()
            } else {
                frame.len() + VLAN_TAG_LEN
            }
        }
        L2VlanRewriteAction::MatchMemberVlan => {
            if member_vlan_id == 0 {
                if has_vlan {
                    frame.len() - VLAN_TAG_LEN
                } else {
                    frame.len()
                }
            } else if has_vlan {
                frame.len()
            } else {
                frame.len() + VLAN_TAG_LEN
            }
        }
    };
    if expected_len > L2_MAX_FRAME_BYTES {
        return Err(true);
    }

    // Preserve PCP/DEI bits from existing outer tag when re-tagging.
    let pcp_dei = old_tci & 0xF000;

    out.clear();
    match action {
        L2VlanRewriteAction::Preserve => {
            out.extend_from_slice(frame);
        }
        L2VlanRewriteAction::Pop => {
            write_untagged(frame, has_vlan, out);
        }
        L2VlanRewriteAction::Push(vid) => {
            let tci = pcp_dei | (vid & 0x0FFF);
            out.reserve(expected_len);
            out.extend_from_slice(&frame[..12]);
            out.extend_from_slice(&TPID_8021Q.to_be_bytes());
            out.extend_from_slice(&tci.to_be_bytes());
            out.extend_from_slice(&frame[12..]);
        }
        L2VlanRewriteAction::Swap(vid) => {
            write_target_vlan(frame, has_vlan, pcp_dei, vid, out);
        }
        L2VlanRewriteAction::MatchMemberVlan => {
            if member_vlan_id == 0 {
                write_untagged(frame, has_vlan, out);
            } else {
                write_target_vlan(frame, has_vlan, pcp_dei, member_vlan_id, out);
            }
        }
    }
    Ok(out.len())
}

#[inline]
fn write_untagged(frame: &[u8], has_vlan: bool, out: &mut Vec<u8>) {
    if has_vlan {
        out.reserve(frame.len() - VLAN_TAG_LEN);
        out.extend_from_slice(&frame[..12]);
        out.extend_from_slice(&frame[16..]);
    } else {
        out.extend_from_slice(frame);
    }
}

#[inline]
fn write_target_vlan(
    frame: &[u8],
    has_vlan: bool,
    pcp_dei: u16,
    target_vid: u16,
    out: &mut Vec<u8>,
) {
    let tci = pcp_dei | (target_vid & 0x0FFF);
    if has_vlan {
        out.reserve(frame.len());
        out.extend_from_slice(&frame[..12]);
        out.extend_from_slice(&TPID_8021Q.to_be_bytes());
        out.extend_from_slice(&tci.to_be_bytes());
        out.extend_from_slice(&frame[16..]);
    } else {
        out.reserve(frame.len() + VLAN_TAG_LEN);
        out.extend_from_slice(&frame[..12]);
        out.extend_from_slice(&TPID_8021Q.to_be_bytes());
        out.extend_from_slice(&tci.to_be_bytes());
        out.extend_from_slice(&frame[12..]);
    }
}
