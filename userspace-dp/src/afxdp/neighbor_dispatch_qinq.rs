//! QinQ-aware RX source-IP dynamic neighbor learning entry points (#19728).
//!
//! Stacked 802.1ad QinQ units use synthetic logical ifindexes excluded from
//! the two-field `(parent_ifindex, outer_vlan_id)` map. These helpers carry
//! the frame-resolved `logical_override: Option<i32>` through on-link
//! validation, per-worker dedup, and `ShardedNeighborMap` insertion so two
//! inner VLANs sharing an outer VID teach independent synthetic neighbor keys
//! without colliding on the physical parent.

use super::*;

#[inline]
pub(super) fn rx_src_ip_on_link(
    forwarding: &ForwardingState,
    meta: &UserspaceDpMeta,
    logical_override: Option<i32>,
    src_ip: IpAddr,
) -> bool {
    match logical_override {
        Some(logical_ifindex) => forwarding.src_ip_on_link_for_logical(logical_ifindex, src_ip),
        None => forwarding.src_ip_on_link_for_ingress(
            meta.ingress_ifindex as i32,
            meta.ingress_vlan_id,
            src_ip,
        ),
    }
}

#[inline]
pub(super) fn rx_learn_keys_with_logical(
    forwarding: &ForwardingState,
    ingress_ifindex: i32,
    ingress_vlan_id: u16,
    logical_override: Option<i32>,
    src_ip: IpAddr,
) -> ([(i32, IpAddr); 2], usize) {
    if let Some(logical_ifindex) = logical_override
        && logical_ifindex > 0
    {
        return ([(logical_ifindex, src_ip), (0, src_ip)], 1);
    }
    rx_learn_keys(forwarding, ingress_ifindex, ingress_vlan_id, src_ip)
}

#[expect(
    clippy::too_many_arguments,
    reason = "#19728: carries resolved QinQ logical ingress into pre-policy RX learn"
)]
pub(in crate::afxdp) fn learn_dynamic_neighbor_from_packet_with_logical(
    area: &MmapArea,
    desc: XdpDesc,
    meta: UserspaceDpMeta,
    logical_override: Option<i32>,
    src_ip: IpAddr,
    now_ns: u64,
    last_learned_neighbor: &mut LearnedNeighborDedup,
    forwarding: &ForwardingState,
    dynamic_neighbors: &Arc<ShardedNeighborMap>,
) {
    learn_dynamic_neighbor_from_frame(
        area,
        desc,
        meta,
        logical_override,
        src_ip,
        now_ns,
        last_learned_neighbor,
        forwarding,
        dynamic_neighbors,
        false,
    );
}

#[inline]
#[expect(
    clippy::too_many_arguments,
    reason = "#19728: carries resolved QinQ logical ingress into post-admission RX learn"
)]
pub(in crate::afxdp) fn learn_dynamic_neighbor_after_admission_with_logical(
    meta: UserspaceDpMeta,
    logical_override: Option<i32>,
    src_ip: IpAddr,
    src_mac: [u8; 6],
    now_ns: u64,
    last_learned_neighbor: &mut LearnedNeighborDedup,
    forwarding: &ForwardingState,
    dynamic_neighbors: &Arc<ShardedNeighborMap>,
) {
    let _ = learn_dynamic_neighbor_after_admission_ref_with_logical(
        &meta,
        logical_override,
        src_ip,
        src_mac,
        now_ns,
        last_learned_neighbor,
        forwarding,
        dynamic_neighbors,
    );
}

#[inline]
#[expect(
    clippy::too_many_arguments,
    reason = "#19728: carries resolved QinQ logical ingress into post-admission RX learn"
)]
pub(in crate::afxdp) fn learn_dynamic_neighbor_after_admission_ref_with_logical(
    meta: &UserspaceDpMeta,
    logical_override: Option<i32>,
    src_ip: IpAddr,
    src_mac: [u8; 6],
    now_ns: u64,
    last_learned_neighbor: &mut LearnedNeighborDedup,
    forwarding: &ForwardingState,
    dynamic_neighbors: &Arc<ShardedNeighborMap>,
) -> PostAdmissionNeighborLearnOutcome {
    if learned_neighbor_is_fresh(
        last_learned_neighbor,
        meta,
        logical_override,
        src_ip,
        src_mac,
        now_ns,
        forwarding,
        dynamic_neighbors,
    ) {
        return PostAdmissionNeighborLearnOutcome::Fresh;
    }
    #[cfg(test)]
    POST_ADMISSION_FULL_LEARNS_FOR_TEST.with(|count| count.set(count.get() + 1));
    if !rx_src_ip_on_link(forwarding, meta, logical_override, src_ip) {
        return PostAdmissionNeighborLearnOutcome::OffLink;
    }
    if learn_dynamic_neighbor_with_mac(
        meta,
        logical_override,
        src_ip,
        src_mac,
        last_learned_neighbor,
        forwarding,
        dynamic_neighbors,
        false,
        now_ns,
    ) {
        PostAdmissionNeighborLearnOutcome::Learned
    } else {
        PostAdmissionNeighborLearnOutcome::Skipped
    }
}
