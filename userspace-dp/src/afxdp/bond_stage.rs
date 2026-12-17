//! Zero-overhead AF_XDP fast-path LAG/bond & LACP RX/TX gating stage (#20932).
//!
//! When no bonds are configured (`!pktio.has_bonds()`), both RX and TX hooks
//! execute a single relaxed atomic load and return immediately — zero locks,
//! zero allocations, zero extra branches on non-LAG traffic.

use crate::afxdp::ForwardingState;
use crate::pktio::bond::bond_flow_hash_frame;
use crate::pktio::lacp::is_slow_protocol_frame;

/// Outcome of the pre-classification bond/LACP RX gate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BondRxOutcome {
    /// Normal packet: continue pipeline, optionally overriding logical ingress ifindex
    /// to the parent bond or bond VLAN subinterface.
    Pass { logical_override: Option<i32> },
    /// Frame was consumed as an LACPDU/Marker PDU or dropped because its LACP
    /// member port is not yet in `collecting` state; recycle the UMEM descriptor.
    Recycle,
}

#[cold]
#[inline(never)]
fn handle_bond_rx_slow(
    pktio: &crate::pktio::runtime::PktIoRuntime,
    phys_port: u16,
    vlan_id: u16,
    raw_frame: &[u8],
) -> BondRxOutcome {
    // Single ArcSwap::load() per packet across all RX LAG/LACP checks (#20932).
    let snap = pktio.bond_snapshot();
    // 1. Slow-protocol frames (0x8809: LACPDU / Marker) on an LACP member port
    //    are handed lock-free to the LACP engine and never forwarded/bridged.
    if is_slow_protocol_frame(raw_frame) && snap.is_lacp_member(phys_port) {
        let _ = pktio.enqueue_slow_frame_rx(phys_port, raw_frame);
        return BondRxOutcome::Recycle;
    }
    // 2. Non-slow-protocol traffic on an LACP member not in `collecting` state
    //    must be dropped fail-closed.
    if snap.is_lacp_rx_blocked(phys_port, raw_frame) {
        pktio.record_lacp_rx_blocked_drop();
        return BondRxOutcome::Recycle;
    }
    // 3. Reclassify physical member ingress onto the logical bond (or bond VLAN subif).
    let vid = if vlan_id > 0 { Some(vlan_id) } else { None };
    let logical_override = snap.classify_rx(phys_port, vid).map(i32::from);
    BondRxOutcome::Pass { logical_override }
}

/// Inline RX fast-path gate for LAG/LACP member ports.
#[inline(always)]
pub(in crate::afxdp) fn stage_bond_rx_gate(
    forwarding: &ForwardingState,
    ingress_ifindex: i32,
    ingress_vlan_id: u16,
    raw_frame: &[u8],
) -> BondRxOutcome {
    let Some(ref pktio) = forwarding.pktio else {
        return BondRxOutcome::Pass {
            logical_override: None,
        };
    };
    if !pktio.has_bonds() {
        return BondRxOutcome::Pass {
            logical_override: None,
        };
    }
    let Ok(phys_port) = u16::try_from(ingress_ifindex) else {
        return BondRxOutcome::Pass {
            logical_override: None,
        };
    };
    handle_bond_rx_slow(pktio, phys_port, ingress_vlan_id, raw_frame)
}

#[cold]
#[inline(never)]
fn resolve_bond_tx_slow(
    pktio: &crate::pktio::runtime::PktIoRuntime,
    target_ifindex: i32,
    frame: &[u8],
) -> i32 {
    let Ok(if_id) = u16::try_from(target_ifindex) else {
        return target_ifindex;
    };
    // Single ArcSwap::load() per packet across TX LAG/LACP checks (#20932).
    let snap = pktio.bond_snapshot();
    if snap.is_bond_logical_if(if_id) {
        let hash = bond_flow_hash_frame(frame);
        return match snap.select_egress_port(if_id, hash) {
            Some(port) => i32::from(port),
            None => {
                pktio.record_lacp_tx_blocked_drop();
                0
            }
        };
    }
    if snap.is_lacp_tx_blocked(if_id, frame) {
        pktio.record_lacp_tx_blocked_drop();
        return 0;
    }
    target_ifindex
}

/// Inline TX fast-path egress member selector & LACP distributing gate.
///
/// - If `target_ifindex` is a configured bond (or bond VLAN subif), hashes the
///   frame's L2/L3/L4 5-tuple onto an active/distributing member port (or returns
///   `0` to fail-closed drop if the bond has no distributing members).
/// - If `target_ifindex` directly names an LACP member that is not distributing,
///   blocks non-0x8809 frames by returning `0`.
#[inline(always)]
pub(in crate::afxdp) fn resolve_bond_tx_ifindex(
    forwarding: &ForwardingState,
    target_ifindex: i32,
    frame: &[u8],
) -> i32 {
    if target_ifindex <= 0 {
        return target_ifindex;
    }
    let Some(ref pktio) = forwarding.pktio else {
        return target_ifindex;
    };
    if !pktio.has_bonds() {
        return target_ifindex;
    }
    resolve_bond_tx_slow(pktio, target_ifindex, frame)
}

#[cfg(test)]
pub(crate) fn test_stage_bond_rx_gate(
    pktio: &std::sync::Arc<crate::pktio::runtime::PktIoRuntime>,
    ingress_ifindex: i32,
    ingress_vlan_id: u16,
    raw_frame: &[u8],
) -> BondRxOutcome {
    let mut fwd = ForwardingState::default();
    fwd.pktio = Some(pktio.clone());
    stage_bond_rx_gate(&fwd, ingress_ifindex, ingress_vlan_id, raw_frame)
}

#[cfg(test)]
pub(crate) fn test_resolve_bond_tx_ifindex(
    pktio: &std::sync::Arc<crate::pktio::runtime::PktIoRuntime>,
    target_ifindex: i32,
    frame: &[u8],
) -> i32 {
    let mut fwd = ForwardingState::default();
    fwd.pktio = Some(pktio.clone());
    resolve_bond_tx_ifindex(&fwd, target_ifindex, frame)
}
