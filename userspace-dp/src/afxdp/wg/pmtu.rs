//! #16711: per-peer WireGuard outer path-MTU soft state learned from
//! underlay ICMP Packet-Too-Big / Fragmentation-Needed errors.
//!
//! The AF_XDP transit encap (`frame::wg::wg_encap_frame`) sizes the
//! outer datagram against the local egress link MTU (or a static route
//! `mtu`). Nothing learned the underlay path MTU beyond the first hop:
//! a router past that hop with a smaller MTU drops the unfragmentable
//! IPv6 outer (RFC 8200 §4.5 — only the source fragments) and returns
//! an ICMPv6 Packet-Too-Big to the firewall's outer source. That PTB
//! reached only the kernel route cache, which the AF_XDP path never
//! reads, so large inner packets black-holed silently and permanently.
//!
//! This module is the soft-state store the acceptance requires:
//!   - keyed by PEER PUBKEY (the peer's endpoint may roam; the pubkey
//!     is the stable identity `WgEngine::peer_for_dest` returns);
//!   - an outer PMTU (the largest outer L3 datagram the underlay now
//!     admits), capped at the local egress/route MTU when known and
//!     bounded by a usable family floor — 1280 for an IPv6 outer
//!     (RFC 8201 §4, 1200B inner budget), and `WG_OVERHEAD_V4 + 576`
//!     (636B, RFC 791 576B inner reassembly floor + 60B WG IPv4 encap
//!     overhead; #19234) for an IPv4 outer — so a large advertised MTU
//!     cannot record an impossible budget and a sub-floor IPv4 offer
//!     (e.g. 1..68) is rejected outright rather than clamped to an
//!     unusable 68B outer MTU (8B inner budget). Zero offers are
//!     rejected for both families. Only a strictly smaller,
//!     capped-and-floored offer replaces the stored one; for accepted
//!     offers, the floor still wins if the local MTU is lower;
//!   - aged: an entry is honoured for `WG_PMTU_AGE_NS` (10 min,
//!     RFC 8201 §4's suggested probe cadence) after its last accepted
//!     PTB, then expires so a path that widens again (failover onto a
//!     broader underlay) is re-probed at the full local MTU rather
//!     than pinned forever at the stale small value.
//!
//! Writers serialize with a per-peer atomic sequence word; readers use
//! an optimistic sequence check to consume the MTU and age stamp as one
//! coherent snapshot. The PMTU atomics live on `Peer` (mirroring the
//! `live_endpoint` slot's per-peer, `Arc`-survives-reconcile posture —
//! same pubkey reuses the same `Arc<Peer>`, so the learned PMTU
//! survives config commits that do not touch the peer's identity and
//! is reset exactly when the engine/peer is rebuilt).
//!
//! Validation of a PTB before it reaches [`WgEngine::note_peer_pmtu`]
//! lives in `frame::wg::consume_wg_outer_ptb`: the quote must be a live
//! WG outer (UDP, src port = the endpoint's `wg_listen_port`, dst =
//! the selected peer's configured-or-roamed endpoint). A forged quote
//! that names no live peer endpoint/port learns nothing.

/// How long a learned outer PMTU is honoured after the last accepted
/// PTB. RFC 8201 §4 suggests re-raising the probe after ~10 minutes;
/// on expiry the encap/PTB/MSS consumers fall back to the local
/// egress/route MTU and the next oversize outer draws a fresh PTB.
pub(crate) const WG_PMTU_AGE_NS: u64 = 600_000_000_000;

/// Minimum usable outer PMTU for IPv6 WireGuard transport (RFC 8201 §4
/// IPv6 link minimum; leaves `1280 - 80 = 1200` bytes of inner budget).
pub(crate) const WG_PMTU_FLOOR_V6: usize = 1280;

/// #19234: minimum usable outer PMTU for IPv4 WireGuard transport.
/// Guarantees at least the RFC 791 576-byte IPv4 minimum reassembly
/// datagram remains encapsulable (`WG_OVERHEAD_V4 (60) + 576 = 636`).
/// The former 68-byte floor left `68 - 60 = 8` bytes of inner budget,
/// blackholing every IPv4 inner packet (>= 20B) for 10 minutes.
pub(crate) const WG_PMTU_FLOOR_V4: usize = super::WG_OVERHEAD_V4 + 576;

/// Floor for a learned outer PMTU by outer family: an IPv6 outer is
/// never sized below the 1280 link minimum (RFC 8201 §4 forbids
/// reducing below it); an IPv4 outer requires at least
/// `WG_OVERHEAD_V4 + 576` (636) so >= 576B IPv4 inner datagrams remain
/// encapsulable (#19234).
#[inline]
pub(crate) fn wg_pmtu_floor(outer_v6: bool) -> usize {
    if outer_v6 {
        WG_PMTU_FLOOR_V6
    } else {
        WG_PMTU_FLOOR_V4
    }
}

/// Pack (mtu, learned_ns) decision: the effective outer PMTU for a
/// peer, or `None` when no fresh entry exists. Pure so the aging rule
/// is unit-testable without an engine. `stored_mtu == 0` is the
/// never-learned sentinel.
#[inline]
pub(crate) fn effective_pmtu(stored_mtu: u64, learned_ns: u64, now_ns: u64) -> Option<usize> {
    if stored_mtu == 0 || learned_ns == 0 {
        return None;
    }
    // A stamp in the future (clock step / test seam) counts as fresh,
    // mirroring the monotonic-stamp convention elsewhere (#1792: a
    // step must not fence live state).
    if now_ns >= learned_ns && now_ns - learned_ns > WG_PMTU_AGE_NS {
        return None;
    }
    Some(stored_mtu as usize)
}

/// Decide the stored value after an offered PTB. Returns the value to
/// store, or `None` to leave the store untouched.
///
/// Zero offers are always rejected. For IPv4 (`!outer_v6`), any offer
/// below [`WG_PMTU_FLOOR_V4`] (636) is rejected outright rather than
/// clamped (#19234). Otherwise the advertisement is capped to the local
/// egress/route MTU (when known) and floored for the outer family
/// (RFC 8201 §4 clamps sub-1280 IPv6 PTBs to 1280). Only a strictly
/// smaller value replaces a fresh stored value; an equal or larger
/// accepted offer still refreshes the aging stamp at the call site.
#[inline]
pub(crate) fn pmtu_after_offer(
    current: Option<usize>,
    offered_mtu: usize,
    outer_v6: bool,
    local_mtu: usize,
) -> Option<usize> {
    let floor = wg_pmtu_floor(outer_v6);
    if offered_mtu == 0 || (!outer_v6 && offered_mtu < floor) {
        return None;
    }
    let offered = (if local_mtu == 0 {
        offered_mtu
    } else {
        offered_mtu.min(local_mtu)
    })
    .max(floor);
    match current {
        Some(cur) if offered >= cur => None,
        _ => Some(offered),
    }
}
