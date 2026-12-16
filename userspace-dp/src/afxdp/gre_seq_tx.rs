//! #20099: Serialized RFC 2890 GRE TX sequence stamping and single-queue routing.
//!
//! Sequence-numbered GRE tunnels previously allocated `GreSequenceState::next_tx_seq()`
//! during frame construction on every RX worker and on the local-origin TUN thread,
//! before cross-worker mailbox queueing, CoS scheduling, and multi-queue NIC TX.
//! Because xpf's strict RFC 2890 receiver (`accept_rx_seq`) drops any packet with a
//! lower sequence number than the latest observed sequence, any wire-order inversion
//! turned normal multi-producer interleaving into receiver-visible packet loss.
//!
//! To match Linux `ip_gre`'s serialization (clearing `NETIF_F_LLTX` on `oseq`
//! tunnels) without adding a mutex to the AF_XDP fast path:
//! 1. Producers build sequence-numbered GRE frames with a zero sequence placeholder
//!    (`encapsulate_native_gre_frame_deferred`), never touching `next_tx_seq()`.
//! 2. Both transit dispatch (`gre_seq_tx_owner_live`) and local-origin TUN egress
//!    (`select_live_binding_for_ifindex(..., None)`) route all sequence-numbered GRE
//!    frames for a given outer `tx_ifindex` onto the same canonical lowest-slot
//!    binding/TX queue.
//! 3. That single owner worker stamps `seq_state.next_tx_seq()` into the UMEM TX
//!    frame in place (`stamp_deferred_gre_seq_into_tx_frame`) right when staging
//!    into the XSK TX ring (after MPSC dequeue and CoS scheduling). Neither outer
//!    IPv4 header checksum nor outer IPv6 covers the GRE payload, and `gre.rs` never
//!    sets `GRE_FLAG_CHECKSUM`, so in-place stamping is checksum-invariant and
//!    zero-overhead (`Option::is_none()` fast-exit) when no sequenced GRE tunnel
//!    is configured.

use std::sync::Arc;

use super::binding_state::BindingLiveState;
use super::gre::{GRE_FLAG_CHECKSUM, GRE_FLAG_KEY, GRE_FLAG_SEQUENCE};
use super::types::{FastMap, ForwardingState, GreSequenceState, MirrorTargetMap};

/// Map from tunnel `logical_ifindex` (`TxRequest.egress_ifindex`) to its
/// RFC 2890 `GreSequenceState`.
pub(in crate::afxdp) type GreSeqByEgressIfindex = FastMap<i32, Arc<GreSequenceState>>;

/// Rebuild `forwarding.parity.gre_seq_by_egress_ifindex` from the live
/// `tunnel_endpoints` and `gre_seq_states` maps. Returns `None` when no
/// sequence-numbered GRE tunnel is configured so the TX hot path skips stamping
/// with a single `Option::is_none()` check.
pub(in crate::afxdp) fn rebuild_gre_seq_tx_index(forwarding: &mut ForwardingState) {
    if forwarding.parity.gre_seq_states.is_empty() {
        forwarding.parity.gre_seq_by_egress_ifindex = None;
        return;
    }
    let mut by_egress: GreSeqByEgressIfindex = FastMap::default();
    for (&id, seq_state) in &forwarding.parity.gre_seq_states {
        if let Some(ep) = forwarding.tunnel_endpoints.get(&id)
            && ep.logical_ifindex > 0
        {
            by_egress.insert(ep.logical_ifindex, Arc::clone(seq_state));
        }
    }
    forwarding.parity.gre_seq_by_egress_ifindex = if by_egress.is_empty() {
        None
    } else {
        Some(Arc::new(by_egress))
    };
}

/// Resolve the canonical single-queue TX owner binding for a transit request
/// targeting a sequence-numbered GRE tunnel. Returns `None` for non-GRE or
/// non-sequenced tunnels (zero fast-path cost).
#[inline]
pub(in crate::afxdp) fn gre_seq_tx_owner_live<'a>(
    forwarding: &ForwardingState,
    tunnel_endpoint_id: u16,
    target_tx_ifindex: i32,
    mirror_targets: &'a MirrorTargetMap,
) -> Option<&'a Arc<BindingLiveState>> {
    if tunnel_endpoint_id == 0 || forwarding.parity.gre_seq_states.is_empty() {
        return None;
    }
    forwarding.parity.gre_seq_state(tunnel_endpoint_id)?;
    mirror_targets.canonical_tx_live(target_tx_ifindex)
}

/// Locate the 4-byte RFC 2890 GRE sequence field inside a built outer Ethernet
/// frame (plain, 802.1Q, or 802.1ad QinQ; IPv4 or IPv6 outer).
///
/// Returns `None` for non-GRE frames, IPv4 non-first outer fragments
/// (`frag_offset != 0`, which carry no GRE header), or GRE headers without
/// `GRE_FLAG_SEQUENCE`.
#[inline]
pub(in crate::afxdp) fn gre_seq_offset_in_outer_frame(frame: &[u8]) -> Option<usize> {
    let eth = crate::afxdp::qinq::parse_ethernet_tags(frame)?;
    let eth_len = eth.l3_offset;
    let gre_start = match eth.inner_ethertype {
        0x0800 => {
            if frame.len() < eth_len + 20 || (frame[eth_len] >> 4) != 4 {
                return None;
            }
            let ihl = ((frame[eth_len] & 0x0f) as usize) * 4;
            if ihl < 20 || frame.len() < eth_len + ihl {
                return None;
            }
            if frame[eth_len + 9] != crate::ip_proto::PROTO_GRE {
                return None;
            }
            let frag_field = u16::from_be_bytes([frame[eth_len + 6], frame[eth_len + 7]]);
            if (frag_field & 0x1fff) != 0 {
                return None;
            }
            eth_len + ihl
        }
        0x86dd => {
            if frame.len() < eth_len + 40 || (frame[eth_len] >> 4) != 6 {
                return None;
            }
            if frame[eth_len + 6] != crate::ip_proto::PROTO_GRE {
                return None;
            }
            eth_len + 40
        }
        _ => return None,
    };
    if frame.len() < gre_start + 4 {
        return None;
    }
    let gre_flags = u16::from_be_bytes([frame[gre_start], frame[gre_start + 1]]);
    if (gre_flags & GRE_FLAG_SEQUENCE) == 0 || (gre_flags & GRE_FLAG_CHECKSUM) != 0 {
        return None;
    }
    let opt_off = gre_start + 4 + if (gre_flags & GRE_FLAG_KEY) != 0 { 4 } else { 0 };
    if frame.len() < opt_off + 4 {
        return None;
    }
    Some(opt_off)
}

/// Stamp the next monotonic RFC 2890 GRE sequence number in place into `frame`
/// right before XSK TX ring submission. Returns `true` when stamped.
#[inline]
pub(in crate::afxdp) fn stamp_deferred_gre_seq_into_tx_frame(
    frame: &mut [u8],
    egress_ifindex: i32,
    gre_seq_by_egress: &GreSeqByEgressIfindex,
) -> bool {
    let Some(seq_state) = gre_seq_by_egress.get(&egress_ifindex) else {
        return false;
    };
    let Some(opt_off) = gre_seq_offset_in_outer_frame(frame) else {
        return false;
    };
    let seq = seq_state.next_tx_seq();
    frame[opt_off..opt_off + 4].copy_from_slice(&seq.to_be_bytes());
    true
}

#[cfg(test)]
#[path = "gre_seq_tx_20099_tests.rs"]
mod tests;
