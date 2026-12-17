//! Userspace L2 switching, BUM flooding, and IRB/BVI L2<->L3 engine (#19575).
//!
//! Uses per-worker pooled buffers (`redirect_pool::checkout_with_capacity`) to
//! eliminate per-packet heap allocations on warmed AF_XDP workers.

use super::acl::{L2AclVerdict, L2FrameFields};
use super::fib::{L2Endpoint, L2LearnOutcome, mac_is_learnable};
use super::ndp::{
    build_untagged_arp_reply_for_bvi, build_untagged_ndp_advert_for_bvi, parse_arp_request_for_ip,
    parse_ndp_solicitation,
};
use super::vlan::{effective_member_egress_vlan, rewrite_l2_vlan};
use super::{BridgeDomainRuntime, L2BviRuntime, L2MemberRuntime, L2State, SharedL2Runtime};
use crate::afxdp::cos::redirect_pool::{PooledBuffer, checkout_with_capacity, recycle};
use smallvec::SmallVec;
use std::net::IpAddr;
use std::sync::atomic::Ordering;

/// Bounded maximum member replications per BUM flood frame (DoS / UMEM exhaustion guard).
pub(crate) const MAX_BUM_FLOOD_MEMBERS: usize = 64;

const ETHERTYPE_VLAN: u16 = 0x8100;
const ETHERTYPE_VLAN_8021AD: u16 = 0x88A8;

/// Reason a bridged frame was dropped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum L2DropReason {
    Hairpin,
    SplitHorizon,
    NoMembers,
    AclDiscard,
    AclPolicer,
    HaInactive,
    VlanRewrite,
    MtuExceeded,
    Malformed,
}

/// One resolved L2 TX target (after VLAN rewrite, MTU check, HA gate, and egress ACL).
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct L2TxTarget {
    pub(crate) egress_ifindex: i32,
    pub(crate) bind_ifindex: i32,
    pub(crate) vlan_id: u16,
    pub(crate) frame_bytes: PooledBuffer,
    /// #20412: CoS queue ID mapped for this member interface (Some for routed
    /// L3-to-IRB egress, None for plain L2 switching).
    pub(crate) cos_queue_id: Option<u8>,
}

/// Neighbor hint learned from a BVI-targeted ARP Request or IPv6 NDP NS.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct L2BviNeighborHint {
    pub(crate) irb_ifindex: i32,
    pub(crate) ip: IpAddr,
    pub(crate) mac: [u8; 6],
}

/// Copy of a broadcast/multicast control frame handled by the bridge domain's BVI.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct L2BviPunt {
    pub(crate) irb_ifindex: i32,
    pub(crate) bd_id: u16,
    pub(crate) control_reply: Option<L2TxTarget>,
    pub(crate) learned_neighbor: Option<L2BviNeighborHint>,
    pub(crate) punt_to_l3: bool,
}

/// Disposition returned by [`evaluate_l2_ingress`].
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum L2IngressAction {
    /// Port is not a member of any bridge domain: continue normal L3 pipeline.
    NotBridged,
    /// Frame dropped by L2 pipeline (counter already recorded).
    Drop(L2DropReason),
    /// Frame addressed to the bridge domain's BVI MAC: enter L3 pipeline on `irb_ifindex`.
    BviTerminate {
        irb_ifindex: i32,
        bd_id: u16,
        /// Untagged Ethernet frame bytes when an outer VLAN tag was stripped for IRB L3 (#20413 pooled).
        untagged_frame: Option<PooledBuffer>,
    },
    /// Unicast ARP Request or IPv6 NDP NS addressed directly to the BVI MAC:
    /// transmit the synthesized reply back out the ingress member and learn neighbor.
    BviControlReply {
        irb_ifindex: i32,
        reply: L2TxTarget,
        learned_neighbor: Option<L2BviNeighborHint>,
    },
    /// Known unicast frame ready for direct TX out one member port.
    UnicastTx(L2TxTarget),
    /// Known unicast frame destined behind a remote VXLAN VTEP (#19576).
    UnicastVxlan {
        bd_id: u16,
        vni: u32,
        remote_vtep: IpAddr,
        inner_frame: PooledBuffer,
    },
    /// BUM frame flooded across active bridge-domain members (and remote VTEPs for head-end
    /// replication), with optional BVI punt/reply.
    FloodTx {
        targets: SmallVec<[L2TxTarget; 8]>,
        vxlan_targets: SmallVec<[(u16, u32, IpAddr); 4]>,
        bvi_punt: Option<L2BviPunt>,
    },
}

/// Disposition returned by [`evaluate_l3_to_bvi_egress`].
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum L3ToBviAction {
    /// Egress interface is not an IRB/BVI: proceed with ordinary L3 TX.
    NotBvi,
    /// Frame dropped (HA inactive, egress L2 ACL, no members, malformed).
    Drop(L2DropReason),
    /// Frame exceeded the target member's egress MTU (caller should emit ICMP PTB).
    MtuExceeded { mtu: usize },
    /// Known unicast destination MAC in bridge domain: TX out one member port.
    UnicastTx(L2TxTarget),
    /// Known unicast destination MAC behind a remote VXLAN VTEP (#19576).
    UnicastVxlan {
        bd_id: u16,
        vni: u32,
        remote_vtep: IpAddr,
    },
    /// Unknown unicast or broadcast/multicast: flood across active bridge-domain members
    /// and any remote VXLAN VTEPs (head-end replication).
    FloodTx {
        targets: SmallVec<[L2TxTarget; 8]>,
        vxlan_targets: SmallVec<[(u16, u32, IpAddr); 4]>,
    },
}

#[inline]
fn evaluate_filter_chain(
    l2_state: &L2State,
    first: Option<usize>,
    second: Option<usize>,
    fields: &L2FrameFields,
    now_ns: u64,
) -> L2AclVerdict {
    if let Some(idx) = first {
        let v = l2_state.acls.evaluate(idx, fields, now_ns);
        if v != L2AclVerdict::Accept {
            return v;
        }
    }
    if let Some(idx) = second {
        let v = l2_state.acls.evaluate(idx, fields, now_ns);
        if v != L2AclVerdict::Accept {
            return v;
        }
    }
    L2AclVerdict::Accept
}

use super::is_bvi_local_control_frame;

/// Prepare one egress frame for `member`: check link/HA, rewrite VLAN + MTU into a pooled
/// buffer (transmitting trunk native-VLAN frames untagged), and evaluate egress L2 ACL.
pub(super) fn prepare_egress_member(
    l2_state: &L2State,
    bd: &BridgeDomainRuntime,
    member: &L2MemberRuntime,
    raw_frame: &[u8],
    now_ns: u64,
    ha_active: &impl Fn(i32) -> bool,
) -> Result<L2TxTarget, (L2DropReason, usize)> {
    prepare_egress_member_inner(l2_state, bd, member, raw_frame, now_ns, ha_active, true)
}

fn prepare_egress_member_inner(
    l2_state: &L2State,
    bd: &BridgeDomainRuntime,
    member: &L2MemberRuntime,
    raw_frame: &[u8],
    now_ns: u64,
    ha_active: &impl Fn(i32) -> bool,
    apply_output_acl: bool,
) -> Result<L2TxTarget, (L2DropReason, usize)> {
    if !member.link_up {
        return Err((L2DropReason::NoMembers, 0));
    }
    if member.redundancy_group > 0 && !ha_active(member.redundancy_group) {
        return Err((L2DropReason::HaInactive, 0));
    }
    let egress_mtu = member.effective_mtu();
    let effective_vid = effective_member_egress_vlan(member.vlan_id, member.native_vlan_id);
    let mut out_buf = checkout_with_capacity(raw_frame.len() + 4);
    match rewrite_l2_vlan(
        raw_frame,
        member.egress_vlan_rewrite,
        effective_vid,
        egress_mtu,
        &mut out_buf.buf,
    ) {
        Ok(_) => {}
        Err(true) => {
            recycle(out_buf);
            return Err((L2DropReason::MtuExceeded, egress_mtu));
        }
        Err(false) => {
            recycle(out_buf);
            return Err((L2DropReason::VlanRewrite, 0));
        }
    }

    if apply_output_acl && (member.filter_output.is_some() || bd.filter_output.is_some()) {
        let Some(egress_fields) = L2FrameFields::parse(out_buf.as_slice()) else {
            recycle(out_buf);
            return Err((L2DropReason::Malformed, 0));
        };
        match evaluate_filter_chain(
            l2_state,
            member.filter_output,
            bd.filter_output,
            &egress_fields,
            now_ns,
        ) {
            L2AclVerdict::Accept => {}
            L2AclVerdict::Discard => {
                recycle(out_buf);
                return Err((L2DropReason::AclDiscard, 0));
            }
            L2AclVerdict::PolicerDiscard => {
                recycle(out_buf);
                return Err((L2DropReason::AclPolicer, 0));
            }
        }
    }

    Ok(L2TxTarget {
        egress_ifindex: member.ifindex,
        bind_ifindex: member.bind_ifindex,
        vlan_id: effective_vid,
        frame_bytes: out_buf,
        cos_queue_id: None,
    })
}

/// Strip one outer 802.1Q/802.1ad tag from `raw_frame` into a [`PooledBuffer`]
/// (zero per-packet heap allocation once warmed, #20413).
#[inline]
pub(crate) fn strip_outer_vlan_for_bvi_pooled(raw_frame: &[u8]) -> Option<PooledBuffer> {
    if raw_frame.len() < 18 {
        return None;
    }
    let et = u16::from_be_bytes([raw_frame[12], raw_frame[13]]);
    if et != ETHERTYPE_VLAN && et != ETHERTYPE_VLAN_8021AD {
        return None;
    }
    let mut untagged = checkout_with_capacity(raw_frame.len() - 4);
    untagged.buf.extend_from_slice(&raw_frame[..12]);
    untagged.buf.extend_from_slice(&raw_frame[16..]);
    Some(untagged)
}

/// Strip one outer 802.1Q/802.1ad tag from `raw_frame` if present (cold/capture callers).
pub(crate) fn strip_outer_vlan_for_bvi(raw_frame: &[u8]) -> Option<Vec<u8>> {
    if raw_frame.len() < 18 {
        return None;
    }
    let et = u16::from_be_bytes([raw_frame[12], raw_frame[13]]);
    if et != ETHERTYPE_VLAN && et != ETHERTYPE_VLAN_8021AD {
        return None;
    }
    let mut untagged = Vec::with_capacity(raw_frame.len() - 4);
    untagged.extend_from_slice(&raw_frame[..12]);
    untagged.extend_from_slice(&raw_frame[16..]);
    Some(untagged)
}

/// Try to synthesize an ARP Reply or IPv6 NDP NA for a request targeting `bvi`, validating
/// `mac_is_learnable` and routing the reply through `prepare_egress_member`.
fn try_build_bvi_control_reply(
    l2_state: &L2State,
    bd: &BridgeDomainRuntime,
    bvi: &L2BviRuntime,
    ingress_member: &L2MemberRuntime,
    raw_frame: &[u8],
    now_ns: u64,
    runtime: &SharedL2Runtime,
    ha_active: &impl Fn(i32) -> bool,
) -> Option<(L2TxTarget, Option<L2BviNeighborHint>)> {
    if let Some(req) = parse_arp_request_for_ip(raw_frame)
        && let Some(reply_mac) = bvi.arp_reply_mac_for_v4(req.target_ip)
    {
        if !mac_is_learnable(req.sender_mac) {
            return None;
        }
        let untagged = build_untagged_arp_reply_for_bvi(req, reply_mac, req.target_ip);
        match prepare_egress_member_inner(
            l2_state,
            bd,
            ingress_member,
            &untagged,
            now_ns,
            ha_active,
            false,
        ) {
            Ok(target) => {
                runtime.stats.local().bvi_arp_replied.fetch_add(1, Ordering::Relaxed);
                runtime.stats.local().bvi_punt.fetch_add(1, Ordering::Relaxed);
                let hint = Some(L2BviNeighborHint {
                    irb_ifindex: bvi.irb_ifindex,
                    ip: IpAddr::V4(req.sender_ip),
                    mac: req.sender_mac,
                });
                return Some((target, hint));
            }
            Err((reason, _)) => {
                runtime.stats.inc_drop(reason);
                return None;
            }
        }
    }

    if let Some(ns) = parse_ndp_solicitation(raw_frame)
        && let Some(reply_mac) = bvi.ndp_reply_mac_for_v6(ns.target_ip)
    {
        let untagged = build_untagged_ndp_advert_for_bvi(ns, reply_mac);
        match prepare_egress_member_inner(
            l2_state,
            bd,
            ingress_member,
            &untagged,
            now_ns,
            ha_active,
            false,
        ) {
            Ok(target) => {
                runtime.stats.local().bvi_arp_replied.fetch_add(1, Ordering::Relaxed);
                runtime.stats.local().bvi_punt.fetch_add(1, Ordering::Relaxed);
                let hint = (!ns.src_ip.is_unspecified()).then_some(L2BviNeighborHint {
                    irb_ifindex: bvi.irb_ifindex,
                    ip: IpAddr::V6(ns.src_ip),
                    mac: ns.sender_mac,
                });
                return Some((target, hint));
            }
            Err((reason, _)) => {
                runtime.stats.inc_drop(reason);
                return None;
            }
        }
    }
    None
}

/// Evaluate L2 switching for an incoming frame on `(ingress_bind_ifindex, ingress_vlan_id)`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn evaluate_l2_ingress(
    l2_state: &L2State,
    runtime: &SharedL2Runtime,
    ingress_bind_ifindex: i32,
    ingress_vlan_id: u16,
    raw_frame: &[u8],
    now_ns: u64,
    ha_active: impl Fn(i32) -> bool,
) -> L2IngressAction {
    if !l2_state.has_bridge_domains {
        return L2IngressAction::NotBridged;
    }
    let Some((bd, ingress_member)) = l2_state.lookup_ingress(ingress_bind_ifindex, ingress_vlan_id)
    else {
        return L2IngressAction::NotBridged;
    };

    if ingress_member.redundancy_group > 0 && !ha_active(ingress_member.redundancy_group) {
        runtime.stats.inc_drop(L2DropReason::HaInactive);
        return L2IngressAction::Drop(L2DropReason::HaInactive);
    }

    let Some(fields) = L2FrameFields::parse(raw_frame) else {
        runtime.stats.inc_drop(L2DropReason::Malformed);
        return L2IngressAction::Drop(L2DropReason::Malformed);
    };

    if let Some(drop_reason) = check_ingress_acl(l2_state, bd, ingress_member, &fields, now_ns) {
        runtime.stats.inc_drop(drop_reason);
        return L2IngressAction::Drop(drop_reason);
    }

    // #20028: isolate FDB and BUM flooding per VID on multi-VLAN `vlan-id-list`
    // bridge domains while keeping single-VLAN/untagged BDs unified at `vid = 0`.
    let fdb_vlan_id = if bd.is_multi_vlan() {
        ingress_member.effective_vlan_id(ingress_vlan_id)
    } else {
        0
    };
    let ingress_ep = ingress_member.to_endpoint();
    record_learn_outcome(
        runtime,
        runtime
            .fib
            .learn_vlan(bd.bd_id, fdb_vlan_id, fields.src_mac, ingress_ep, now_ns),
    );

    let is_bum_dst = (fields.dst_mac[0] & 0x01) != 0;
    if !is_bum_dst
        && let Some(action) = evaluate_l2_unicast(
            l2_state,
            runtime,
            bd,
            ingress_member,
            ingress_ep,
            fdb_vlan_id,
            fields.dst_mac,
            raw_frame,
            now_ns,
            &ha_active,
        )
    {
        return action;
    }

    evaluate_l2_bum_flood(
        l2_state,
        runtime,
        bd,
        ingress_member,
        fdb_vlan_id,
        raw_frame,
        is_bum_dst,
        now_ns,
        &ha_active,
    )
}

#[inline]
fn check_ingress_acl(
    l2_state: &L2State,
    bd: &BridgeDomainRuntime,
    member: &L2MemberRuntime,
    fields: &L2FrameFields,
    now_ns: u64,
) -> Option<L2DropReason> {
    if member.filter_input.is_none() && bd.filter_input.is_none() {
        return None;
    }
    match evaluate_filter_chain(l2_state, member.filter_input, bd.filter_input, fields, now_ns) {
        L2AclVerdict::Accept => None,
        L2AclVerdict::Discard => Some(L2DropReason::AclDiscard),
        L2AclVerdict::PolicerDiscard => Some(L2DropReason::AclPolicer),
    }
}

#[inline]
fn record_learn_outcome(runtime: &SharedL2Runtime, outcome: L2LearnOutcome) {
    match outcome {
        L2LearnOutcome::Learned => {
            runtime.stats.local().learned.fetch_add(1, Ordering::Relaxed);
        }
        L2LearnOutcome::Moved { .. } => {
            runtime.stats.local().moved.fetch_add(1, Ordering::Relaxed);
        }
        L2LearnOutcome::TableFull => {
            runtime.stats.local().learn_full.fetch_add(1, Ordering::Relaxed);
        }
        L2LearnOutcome::Refreshed
        | L2LearnOutcome::StaticProtected
        | L2LearnOutcome::InvalidSourceMac => {}
    }
}

#[allow(clippy::too_many_arguments)]
fn evaluate_l2_unicast(
    l2_state: &L2State,
    runtime: &SharedL2Runtime,
    bd: &BridgeDomainRuntime,
    ingress_member: &L2MemberRuntime,
    ingress_ep: L2Endpoint,
    fdb_vlan_id: u16,
    dst_mac: [u8; 6],
    raw_frame: &[u8],
    now_ns: u64,
    ha_active: &impl Fn(i32) -> bool,
) -> Option<L2IngressAction> {
    if let Some(bvi) = &bd.bvi
        && bvi.matches_gateway_mac(dst_mac)
    {
        return Some(handle_bvi_unicast(
            l2_state,
            runtime,
            bd,
            bvi,
            ingress_member,
            raw_frame,
            now_ns,
            ha_active,
        ));
    }

    let (dst_ep, is_static) = runtime.fib.lookup_vlan(bd.bd_id, fdb_vlan_id, dst_mac)?;
    if let L2Endpoint::Bvi { irb_ifindex } = dst_ep {
        if let Some(bvi) = &bd.bvi {
            return Some(handle_bvi_unicast(
                l2_state,
                runtime,
                bd,
                bvi,
                ingress_member,
                raw_frame,
                now_ns,
                ha_active,
            ));
        }
        runtime.stats.local().bvi_punt.fetch_add(1, Ordering::Relaxed);
        return Some(L2IngressAction::BviTerminate {
            irb_ifindex,
            bd_id: bd.bd_id,
            untagged_frame: strip_outer_vlan_for_bvi_pooled(raw_frame),
        });
    }

    if dst_ep == ingress_ep {
        runtime.stats.inc_drop(L2DropReason::Hairpin);
        return Some(L2IngressAction::Drop(L2DropReason::Hairpin));
    }

    if ingress_member.split_horizon_group != 0 {
        let dst_shg = match dst_ep {
            L2Endpoint::LocalPort {
                split_horizon_group,
                ..
            }
            | L2Endpoint::RemoteVtep {
                split_horizon_group,
                ..
            } => split_horizon_group,
            L2Endpoint::Bvi { .. } => 0,
        };
        if dst_shg == ingress_member.split_horizon_group {
            runtime.stats.inc_drop(L2DropReason::SplitHorizon);
            return Some(L2IngressAction::Drop(L2DropReason::SplitHorizon));
        }
    }

    if let L2Endpoint::RemoteVtep { vni, vtep_ip, .. } = dst_ep {
        if let Some(vx) = &bd.vxlan
            && vx.vni == vni
            && (is_static || vx.has_effective_remote_vtep(bd.bd_id, runtime, vtep_ip))
        {
            if let Err(reason) =
                check_bd_output_acl_for_vxlan(l2_state, bd, runtime, raw_frame, now_ns)
            {
                return Some(L2IngressAction::Drop(reason));
            }
            // RFC 7348 §6.1: strip local bridge-domain 802.1Q tag before VXLAN encap.
            let inner_buf = strip_local_vlan_for_vxlan_pooled(raw_frame);
            runtime.stats.local().known_unicast.fetch_add(1, Ordering::Relaxed);
            return Some(L2IngressAction::UnicastVxlan {
                bd_id: bd.bd_id,
                vni,
                remote_vtep: vtep_ip,
                inner_frame: inner_buf,
            });
        }
        return None;
    }

    let dst_member = bd.find_member_by_endpoint(dst_ep)?;
    Some(
        match prepare_egress_member(l2_state, bd, dst_member, raw_frame, now_ns, ha_active) {
            Ok(target) => {
                runtime.stats.local().known_unicast.fetch_add(1, Ordering::Relaxed);
                L2IngressAction::UnicastTx(target)
            }
            Err((reason, _)) => {
                runtime.stats.inc_drop(reason);
                L2IngressAction::Drop(reason)
            }
        },
    )
}

/// Handle a unicast frame addressed directly to the BVI MAC: answer RFC 1122 unicast
/// ARP refresh requests and unicast IPv6 NUD Neighbor Solicitations directly, and
/// terminate all other frames straight into the L3 pipeline.
#[allow(clippy::too_many_arguments)]
fn handle_bvi_unicast(
    l2_state: &L2State,
    runtime: &SharedL2Runtime,
    bd: &BridgeDomainRuntime,
    bvi: &L2BviRuntime,
    ingress_member: &L2MemberRuntime,
    raw_frame: &[u8],
    now_ns: u64,
    ha_active: &impl Fn(i32) -> bool,
) -> L2IngressAction {
    if bvi.redundancy_group > 0 && !ha_active(bvi.redundancy_group) {
        runtime.stats.inc_drop(L2DropReason::HaInactive);
        return L2IngressAction::Drop(L2DropReason::HaInactive);
    }
    if let Some((reply, learned_neighbor)) = try_build_bvi_control_reply(
        l2_state,
        bd,
        bvi,
        ingress_member,
        raw_frame,
        now_ns,
        runtime,
        ha_active,
    ) {
        return L2IngressAction::BviControlReply {
            irb_ifindex: bvi.irb_ifindex,
            reply,
            learned_neighbor,
        };
    }
    runtime.stats.local().bvi_punt.fetch_add(1, Ordering::Relaxed);
    L2IngressAction::BviTerminate {
        irb_ifindex: bvi.irb_ifindex,
        bd_id: bd.bd_id,
        untagged_frame: strip_outer_vlan_for_bvi_pooled(raw_frame),
    }
}

#[allow(clippy::too_many_arguments)]
fn evaluate_l2_bum_flood(
    l2_state: &L2State,
    runtime: &SharedL2Runtime,
    bd: &BridgeDomainRuntime,
    ingress_member: &L2MemberRuntime,
    fdb_vlan_id: u16,
    raw_frame: &[u8],
    is_bum_dst: bool,
    now_ns: u64,
    ha_active: &impl Fn(i32) -> bool,
) -> L2IngressAction {
    runtime.stats.local().flooded.fetch_add(1, Ordering::Relaxed);

    let bvi_punt = if is_bum_dst {
        build_bvi_punt_for_bum(
            l2_state,
            bd,
            ingress_member,
            raw_frame,
            now_ns,
            runtime,
            ha_active,
        )
    } else {
        None
    };

    let mut targets: SmallVec<[L2TxTarget; 8]> = SmallVec::new();
    for member in &bd.members {
        if member.ifindex == ingress_member.ifindex
            && member.bind_ifindex == ingress_member.bind_ifindex
            && member.vlan_id == ingress_member.vlan_id
            && member.remote_vtep == ingress_member.remote_vtep
        {
            continue;
        }
        if fdb_vlan_id != 0 && !member.participates_in_vlan(fdb_vlan_id) {
            continue;
        }
        if ingress_member.split_horizon_group != 0
            && member.split_horizon_group == ingress_member.split_horizon_group
        {
            runtime.stats.inc_drop(L2DropReason::SplitHorizon);
            continue;
        }
        if targets.len() >= MAX_BUM_FLOOD_MEMBERS {
            runtime.stats.local().flood_capped.fetch_add(1, Ordering::Relaxed);
            break;
        }
        match prepare_egress_member(l2_state, bd, member, raw_frame, now_ns, ha_active) {
            Ok(target) => targets.push(target),
            Err((reason, _)) => runtime.stats.inc_drop(reason),
        }
    }

    let mut vxlan_targets: SmallVec<[(u16, u32, IpAddr); 4]> = SmallVec::new();
    if ingress_member.split_horizon_group != super::vxlan::VXLAN_SPLIT_HORIZON_GROUP
        && let Some(vx) = &bd.vxlan
    {
        let vteps = vx.effective_remote_vteps(bd.bd_id, runtime);
        if !vteps.is_empty()
            && check_bd_output_acl_for_vxlan(l2_state, bd, runtime, raw_frame, now_ns).is_ok()
        {
            for &remote_vtep in vteps.iter() {
                if targets.len() + vxlan_targets.len() >= MAX_BUM_FLOOD_MEMBERS {
                    runtime.stats.local().flood_capped.fetch_add(1, Ordering::Relaxed);
                    break;
                }
                vxlan_targets.push((bd.bd_id, vx.vni, remote_vtep));
            }
        }
    }

    if targets.is_empty() && vxlan_targets.is_empty() && bvi_punt.is_none() {
        runtime.stats.inc_drop(L2DropReason::NoMembers);
        return L2IngressAction::Drop(L2DropReason::NoMembers);
    }
    let total_copies = targets.len() + vxlan_targets.len();
    if total_copies > 0 {
        runtime
            .stats
            .local()
            .flood_copies
            .fetch_add(total_copies as u64, Ordering::Relaxed);
    }
    L2IngressAction::FloodTx {
        targets,
        vxlan_targets,
        bvi_punt,
    }
}

#[allow(clippy::too_many_arguments)]
fn build_bvi_punt_for_bum(
    l2_state: &L2State,
    bd: &BridgeDomainRuntime,
    ingress_member: &L2MemberRuntime,
    raw_frame: &[u8],
    now_ns: u64,
    runtime: &SharedL2Runtime,
    ha_active: &impl Fn(i32) -> bool,
) -> Option<L2BviPunt> {
    let bvi: &L2BviRuntime = bd.bvi.as_ref()?;
    if bvi.redundancy_group > 0 && !ha_active(bvi.redundancy_group) {
        return None;
    }

    if let Some((reply, learned_neighbor)) = try_build_bvi_control_reply(
        l2_state,
        bd,
        bvi,
        ingress_member,
        raw_frame,
        now_ns,
        runtime,
        ha_active,
    ) {
        return Some(L2BviPunt {
            irb_ifindex: bvi.irb_ifindex,
            bd_id: bd.bd_id,
            control_reply: Some(reply),
            learned_neighbor,
            punt_to_l3: false,
        });
    }

    runtime.stats.local().bvi_punt.fetch_add(1, Ordering::Relaxed);
    Some(L2BviPunt {
        irb_ifindex: bvi.irb_ifindex,
        bd_id: bd.bd_id,
        control_reply: None,
        learned_neighbor: None,
        punt_to_l3: true,
    })
}

/// Bridge a transit L3-routed frame targeting `irb_ifindex` back into its
/// bridge domain (`L3 -> L2`). Transit frames ALWAYS enforce output ACLs.
pub(crate) fn evaluate_l3_to_bvi_egress(
    l2_state: &L2State,
    runtime: &SharedL2Runtime,
    irb_ifindex: i32,
    routed_frame: &[u8],
    now_ns: u64,
    ha_active: impl Fn(i32) -> bool,
) -> L3ToBviAction {
    evaluate_l3_to_bvi_egress_with_origin(
        l2_state,
        runtime,
        irb_ifindex,
        routed_frame,
        now_ns,
        ha_active,
        false,
    )
}

/// Bridge an L3 frame targeting `irb_ifindex` back into its bridge domain.
/// Only frames with trusted `locally_originated == true` that also pass strict
/// [`is_bvi_local_control_frame`] validation bypass member/BD output ACLs
/// (consistently across both known-unicast ARP/NUD probes and BUM floods, #20934).
pub(crate) fn evaluate_l3_to_bvi_egress_with_origin(
    l2_state: &L2State,
    runtime: &SharedL2Runtime,
    irb_ifindex: i32,
    routed_frame: &[u8],
    now_ns: u64,
    ha_active: impl Fn(i32) -> bool,
    locally_originated: bool,
) -> L3ToBviAction {
    if !l2_state.has_bridge_domains {
        return L3ToBviAction::NotBvi;
    }
    let Some((bd, bvi)) = l2_state.lookup_bvi(irb_ifindex) else {
        return L3ToBviAction::NotBvi;
    };
    if bvi.redundancy_group > 0 && !ha_active(bvi.redundancy_group) {
        runtime.stats.inc_drop(L2DropReason::HaInactive);
        return L3ToBviAction::Drop(L2DropReason::HaInactive);
    }
    if routed_frame.len() < 14 {
        runtime.stats.inc_drop(L2DropReason::Malformed);
        return L3ToBviAction::Drop(L2DropReason::Malformed);
    }

    let apply_output_acl = !(locally_originated && is_bvi_local_control_frame(routed_frame));

    let mut dst_mac = [0u8; 6];
    dst_mac.copy_from_slice(&routed_frame[0..6]);
    runtime.stats.local().bvi_inject.fetch_add(1, Ordering::Relaxed);

    if (dst_mac[0] & 0x01) == 0
        && let Some((dst_ep, is_static)) = if bd.is_multi_vlan() {
            runtime.fib.lookup(bd.bd_id, dst_mac).or_else(|| {
                bd.vlan_ids
                    .iter()
                    .find_map(|&vid| runtime.fib.lookup_vlan(bd.bd_id, vid, dst_mac))
            })
        } else {
            runtime.fib.lookup(bd.bd_id, dst_mac)
        }
    {
        if let L2Endpoint::RemoteVtep { vni, vtep_ip, .. } = dst_ep
            && let Some(vx) = &bd.vxlan
            && vx.vni == vni
            && (is_static || vx.has_effective_remote_vtep(bd.bd_id, runtime, vtep_ip))
        {
            if apply_output_acl
                && let Err(reason) =
                    check_bd_output_acl_for_vxlan(l2_state, bd, runtime, routed_frame, now_ns)
            {
                return L3ToBviAction::Drop(reason);
            }
            runtime.stats.local().known_unicast.fetch_add(1, Ordering::Relaxed);
            return L3ToBviAction::UnicastVxlan {
                bd_id: bd.bd_id,
                vni,
                remote_vtep: vtep_ip,
            };
        }
        if let Some(dst_member) = bd.find_member_by_endpoint(dst_ep) {
            return match prepare_egress_member_inner(
                l2_state,
                bd,
                dst_member,
                routed_frame,
                now_ns,
                &ha_active,
                apply_output_acl,
            ) {
                Ok(target) => {
                    runtime.stats.local().known_unicast.fetch_add(1, Ordering::Relaxed);
                    L3ToBviAction::UnicastTx(target)
                }
                Err((L2DropReason::MtuExceeded, mtu)) => {
                    runtime.stats.inc_drop(L2DropReason::MtuExceeded);
                    L3ToBviAction::MtuExceeded { mtu }
                }
                Err((reason, _)) => {
                    runtime.stats.inc_drop(reason);
                    L3ToBviAction::Drop(reason)
                }
            };
        }
    }

    runtime.stats.local().flooded.fetch_add(1, Ordering::Relaxed);
    let mut targets: SmallVec<[L2TxTarget; 8]> = SmallVec::new();
    let mut vxlan_targets: SmallVec<[(u16, u32, IpAddr); 4]> = SmallVec::new();
    let mut min_exceeded_mtu: Option<usize> = None;
    for member in &bd.members {
        if targets.len() >= MAX_BUM_FLOOD_MEMBERS {
            runtime.stats.local().flood_capped.fetch_add(1, Ordering::Relaxed);
            break;
        }
        match prepare_egress_member_inner(
            l2_state,
            bd,
            member,
            routed_frame,
            now_ns,
            &ha_active,
            apply_output_acl,
        ) {
            Ok(target) => targets.push(target),
            Err((L2DropReason::MtuExceeded, mtu)) => {
                runtime.stats.inc_drop(L2DropReason::MtuExceeded);
                min_exceeded_mtu = Some(min_exceeded_mtu.map_or(mtu, |prev| prev.min(mtu)));
            }
            Err((reason, _)) => runtime.stats.inc_drop(reason),
        }
    }
    if let Some(vx) = &bd.vxlan {
        let vteps = vx.effective_remote_vteps(bd.bd_id, runtime);
        if !vteps.is_empty()
            && check_bd_output_acl_for_vxlan(l2_state, bd, runtime, routed_frame, now_ns).is_ok()
        {
            for &remote_vtep in vteps.iter() {
                if targets.len() + vxlan_targets.len() >= MAX_BUM_FLOOD_MEMBERS {
                    runtime.stats.local().flood_capped.fetch_add(1, Ordering::Relaxed);
                    break;
                }
                vxlan_targets.push((bd.bd_id, vx.vni, remote_vtep));
            }
        }
    }

    if targets.is_empty() && vxlan_targets.is_empty() {
        if let Some(mtu) = min_exceeded_mtu {
            return L3ToBviAction::MtuExceeded { mtu };
        }
        runtime.stats.inc_drop(L2DropReason::NoMembers);
        return L3ToBviAction::Drop(L2DropReason::NoMembers);
    }
    runtime
        .stats
        .local()
        .flood_copies
        .fetch_add((targets.len() + vxlan_targets.len()) as u64, Ordering::Relaxed);
    L3ToBviAction::FloodTx {
        targets,
        vxlan_targets,
    }
}

/// Strip an outer 802.1Q local bridge-domain VLAN tag before VXLAN encapsulation
/// per RFC 7348 §6.1, writing directly into a [`PooledBuffer`] (zero heap alloc).
pub(crate) fn strip_local_vlan_for_vxlan_pooled(raw_frame: &[u8]) -> PooledBuffer {
    if raw_frame.len() >= 18 && u16::from_be_bytes([raw_frame[12], raw_frame[13]]) == 0x8100 {
        let vlan_id = u16::from_be_bytes([raw_frame[14], raw_frame[15]]) & 0x0fff;
        if vlan_id > 0 {
            let mut out = checkout_with_capacity(raw_frame.len() - 4);
            out.buf.clear();
            out.buf.extend_from_slice(&raw_frame[0..12]);
            out.buf.extend_from_slice(&raw_frame[16..]);
            return out;
        }
    }
    let mut out = checkout_with_capacity(raw_frame.len());
    out.buf.clear();
    out.buf.extend_from_slice(raw_frame);
    out
}

/// Evaluate bridge-domain output L2 ACL (`bd.filter_output`) before VXLAN overlay egress.
#[inline]
fn check_bd_output_acl_for_vxlan(
    l2_state: &L2State,
    bd: &BridgeDomainRuntime,
    runtime: &SharedL2Runtime,
    frame: &[u8],
    now_ns: u64,
) -> Result<(), L2DropReason> {
    let Some(filter_idx) = bd.filter_output else {
        return Ok(());
    };
    let Some(fields) = L2FrameFields::parse(frame) else {
        runtime.stats.inc_drop(L2DropReason::Malformed);
        return Err(L2DropReason::Malformed);
    };
    match l2_state.acls.evaluate(filter_idx, &fields, now_ns) {
        L2AclVerdict::Accept => Ok(()),
        L2AclVerdict::Discard => {
            runtime.stats.inc_drop(L2DropReason::AclDiscard);
            Err(L2DropReason::AclDiscard)
        }
        L2AclVerdict::PolicerDiscard => {
            runtime.stats.inc_drop(L2DropReason::AclPolicer);
            Err(L2DropReason::AclPolicer)
        }
    }
}
