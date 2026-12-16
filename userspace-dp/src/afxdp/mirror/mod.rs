use super::*;

mod fast_path;
mod resolver;

pub(in crate::afxdp) use fast_path::{
    commit_staged_mirror_clone, enqueue_admitted_mirror_clone_to_live, snapshot_staged_mirror_clone, stage_sampled_mirror_clone,
};
// `enqueue_mirror_clone` and `enqueue_mirror_clone_to_live` are production-live
// (#17195: their false test-only labels are gone).
// `enqueue_sampled_mirror_clone_to_live` is dead in every build, so fast_path.rs
// gates it `#[cfg(test)]`; the re-export follows that gate (#17195).

#[cfg_attr(not(test), allow(unused_imports))]
pub(in crate::afxdp) use fast_path::{enqueue_mirror_clone, enqueue_mirror_clone_to_live};
#[cfg(test)]
pub(in crate::afxdp) use fast_path::enqueue_sampled_mirror_clone_to_live;
#[cfg(test)]
pub(in crate::afxdp) use fast_path::enqueue_sampled_mirror_clone;
#[cfg(test)]
pub(crate) use fast_path::mirror_l2_view_for_test;
#[cfg(test)]
pub(in crate::afxdp) use resolver::mirror_cos_queue_id;
pub(in crate::afxdp) use resolver::{
    admit_mirror_clone_to_live, mirror_cos_queue_id_with_frame, mirror_output_filter_drops,
    record_mirror_clone_result, sample_then_admit_mirror_clone, MirrorSampleAdmission,
};
// Sibling-only helper (mirror-module-internal). A plain (private) `use` keeps
// it out of the wider `crate::afxdp` surface while still letting the fast
// path's `use super::*` resolve it across the split (children see parent-
// private items). `pub(super) use` of a `pub(super)` item would trip E0364,
// the same constraint documented in tx/mod.rs.
use resolver::mirror_target_binding_index;

pub(in crate::afxdp) const MIRROR_TX_FRAME_RESERVE: usize = TX_BATCH_SIZE;
const MIRROR_PENDING_LIMIT: usize = TX_BATCH_SIZE;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::afxdp) enum MirrorCloneResult {
    Enqueued,
    OutputFiltered,
    NoBinding,
    NoFrame,
    TxFrameReserve,
    QueueFullSameWorker,
    QueueFullCrossWorker,
}

#[inline]
#[cfg(test)]
pub(in crate::afxdp) fn select_mirror_config(
    forwarding: &ForwardingState,
    ingress_ifindex: i32,
    ingress_vlan_id: u16,
    sample_counter: &mut u64,
) -> Option<MirrorRuntimeConfig> {
    let config = resolve_mirror_config(forwarding, ingress_ifindex, ingress_vlan_id)?;
    mirror_sample_allows(config.rate, sample_counter).then_some(config)
}

#[inline]
#[cfg(test)]
pub(in crate::afxdp) fn resolve_mirror_config(
    forwarding: &ForwardingState,
    ingress_ifindex: i32,
    ingress_vlan_id: u16,
) -> Option<MirrorRuntimeConfig> {
    if forwarding.mirror_configs.is_empty() && forwarding.mirror_configs_scoped.is_empty() {
        return None;
    }
    let logical_ifindex =
        resolve_ingress_logical_ifindex(forwarding, ingress_ifindex, ingress_vlan_id)
            .filter(|ifindex| *ifindex > 0)
            .unwrap_or(ingress_ifindex);
    resolve_mirror_config_with_logical(
        forwarding,
        ingress_ifindex,
        ingress_vlan_id,
        logical_ifindex,
    )
}

/// #19696: frame-aware mirror-config lookup that resolves stacked 802.1ad QinQ
/// `(parent, outer_vid, inner_vid) -> logical_ifindex` before checking unit-scoped
/// and logical-keyed mirror configs.
#[inline]
pub(in crate::afxdp) fn resolve_mirror_config_with_frame(
    forwarding: &ForwardingState,
    ingress_ifindex: i32,
    ingress_vlan_id: u16,
    frame: &[u8],
) -> Option<MirrorRuntimeConfig> {
    if forwarding.mirror_configs.is_empty() && forwarding.mirror_configs_scoped.is_empty() {
        return None;
    }
    let logical_ifindex = resolve_ingress_logical_ifindex_with_frame(
        forwarding,
        ingress_ifindex,
        ingress_vlan_id,
        frame,
    )
    .filter(|ifindex| *ifindex > 0)
    .unwrap_or(ingress_ifindex);
    resolve_mirror_config_with_logical(
        forwarding,
        ingress_ifindex,
        ingress_vlan_id,
        logical_ifindex,
    )
}

#[inline]
pub(in crate::afxdp) fn resolve_mirror_config_with_logical(
    forwarding: &ForwardingState,
    ingress_ifindex: i32,
    ingress_vlan_id: u16,
    logical_ifindex: i32,
) -> Option<MirrorRuntimeConfig> {
    if forwarding.mirror_configs.is_empty() && forwarding.mirror_configs_scoped.is_empty() {
        return None;
    }
    let logical_ifindex = if logical_ifindex > 0 {
        logical_ifindex
    } else {
        ingress_ifindex
    };
    let unit = forwarding
        .ingress_unit_by_logical
        .get(&logical_ifindex)
        .copied();
    if let Some(unit) = unit {
        if let Some(cfg) = forwarding
            .mirror_configs_scoped
            .get(&(ingress_ifindex, ingress_vlan_id, unit))
            .or_else(|| {
                forwarding
                    .mirror_configs_scoped
                    .get(&(logical_ifindex, ingress_vlan_id, unit))
            })
        {
            return Some(*cfg);
        }
    }
    if let Some(qinq) = forwarding.parity.qinq_egress_tag(logical_ifindex) {
        // #19696: QinQ units either lack an `ingress_unit_by_logical` entry
        // (when siblings share `(parent, outer_vid)`) or arrive with in-band
        // S-TAGs (`ingress_vlan_id == 0`), while `logical_ifindex` is unique
        // per `(parent, outer_vid, inner_vid)`. Match unit-scoped mirror
        // entries keyed directly on this QinQ logical ifindex without leaking
        // across sibling C-TAG units.
        if let Some((_, cfg)) = forwarding
            .mirror_configs_scoped
            .iter()
            .find(|&(&(ifidx, vid, _unit), _)| {
                ifidx == logical_ifindex && (vid == ingress_vlan_id || vid == qinq.outer_vlan_id)
            })
        {
            return Some(*cfg);
        }
    }
    forwarding
        .mirror_configs
        .get(&logical_ifindex)
        .or_else(|| forwarding.mirror_configs.get(&ingress_ifindex))
        .copied()
}

#[inline]
pub(in crate::afxdp) fn mirror_sample_allows(rate: u32, sample_counter: &mut u64) -> bool {
    if rate <= 1 {
        return true;
    }
    let current = *sample_counter;
    *sample_counter = sample_counter.wrapping_add(1);
    let rate = u64::from(rate);
    if rate.is_power_of_two() {
        current & (rate - 1) == 0
    } else {
        current % rate == 0
    }
}

#[cfg(test)]
#[path = "mod_tests.rs"]
mod tests;
