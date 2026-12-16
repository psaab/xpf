//! #9956 F-051: the flowless counter round trip.
//!
//! Every stop between the poll chokepoint and the operator status is a manual
//! mirror — batch → flush → live → snapshot → copy → `BindingStatus` →
//! `zero_unbound_slot` — and a stop that drops a field is silent: no census
//! covers flush or `copy_live_snapshot` (#5190 covers copy/zero consistency
//! only, through the dispatcher). #17105 deleted the reconcile
//! `reset_binding_counters` zero-pass; `zero_unbound_slot` is now the sole
//! unbound-slot reset. This cell drives the real functions end to end so
//! an omitted field fails here with the stop named.

use super::*;

#[test]
fn flowless_counters_round_trip_batch_to_status_to_reset_9956() {
    let mut batch = crate::afxdp::BatchCounters::default();
    batch.touched = true;
    batch.flowless_forward_packets = 3;
    batch.flowless_forward_bytes = 300;
    let live = crate::afxdp::binding_state::BindingLiveState::new();
    batch.flush(&live);
    assert_eq!(
        live.flowless_forward_packets
            .load(std::sync::atomic::Ordering::Relaxed),
        3,
        "flush must carry flowless packets batch → live"
    );
    assert_eq!(
        live.flowless_forward_bytes
            .load(std::sync::atomic::Ordering::Relaxed),
        300,
        "flush must carry flowless bytes batch → live"
    );

    // live → snapshot → copy → BindingStatus.
    let snap = live.snapshot();
    assert_eq!(
        (snap.flowless_forward_packets, snap.flowless_forward_bytes),
        (3, 300),
        "snapshot must carry the flowless family live → snapshot"
    );
    let mut status = crate::protocol::BindingStatus::default();
    copy_live_snapshot(&mut status, snap);
    assert_eq!(
        (
            status.flowless_forward_packets,
            status.flowless_forward_bytes
        ),
        (3, 300),
        "copy must carry the flowless family snapshot → status"
    );

    // The unbound-slot reset half must clear the family. #17105:
    // `zero_unbound_slot` is the sole unbound-slot reset (the reconcile
    // `reset_binding_counters` zero-pass was deleted).
    zero_unbound_slot(&mut status);
    assert_eq!(
        (
            status.flowless_forward_packets,
            status.flowless_forward_bytes
        ),
        (0, 0),
        "zero_unbound_slot must clear the flowless family"
    );
}

#[test]
fn kernel_rx_ring_full_round_trip_to_status_15285() {
    let live = crate::afxdp::binding_state::BindingLiveState::new();
    live.publish_kernel_xdp_statistics(crate::xsk_ffi::XdpStatisticsV2 {
        rx_ring_full: 109,
        ..Default::default()
    });
    let snap = live.snapshot();
    assert_eq!(
        snap.kernel_rx_ring_full, 109,
        "snapshot must carry kernel rx_ring_full live -> snapshot (#15285)"
    );
    let mut status = crate::protocol::BindingStatus::default();
    copy_live_snapshot(&mut status, snap);
    assert_eq!(
        status.kernel_rx_ring_full, 109,
        "copy must carry kernel rx_ring_full snapshot -> status (#15285)"
    );
    let wire = serde_json::to_value(&status).expect("serialize BindingStatus");
    assert_eq!(wire["kernel_rx_ring_full"], 109);
    zero_unbound_slot(&mut status);
    assert_eq!(
        status.kernel_rx_ring_full, 0,
        "unbound slot must not retain a prior binding's ring-full count (#15285)"
    );
}

#[test]
fn fabric_trust_boundary_counters_round_trip_to_status_11061() {
    let mut batch = crate::afxdp::BatchCounters::default();
    batch.record_invalid_fabric_stamp_drop();
    batch.record_unstamped_fabric_ingress_drop();
    batch.record_ambiguous_fabric_zone_drop();
    let live = crate::afxdp::binding_state::BindingLiveState::new();
    batch.flush(&live);

    let snap = live.snapshot();
    assert_eq!(
        (
            snap.invalid_fabric_stamp_drops,
            snap.unstamped_fabric_ingress_drops,
            snap.ambiguous_fabric_zone_drops,
        ),
        (1, 1, 1),
        "snapshot must preserve all fabric trust-boundary drop classes"
    );
    let mut status = crate::protocol::BindingStatus::default();
    copy_live_snapshot(&mut status, snap);
    assert_eq!(
        (
            status.invalid_fabric_stamp_drops,
            status.unstamped_fabric_ingress_drops,
            status.ambiguous_fabric_zone_drops,
        ),
        (1, 1, 1),
        "BindingStatus must carry the per-binding fabric drop counters"
    );

    let wire = serde_json::to_value(&status).expect("serialize BindingStatus");
    assert_eq!(wire["invalid_fabric_stamp_drops"], 1);
    assert_eq!(wire["unstamped_fabric_ingress_drops"], 1);
    assert_eq!(wire["ambiguous_fabric_zone_drops"], 1);

    zero_unbound_slot(&mut status);
    assert_eq!(
        (
            status.invalid_fabric_stamp_drops,
            status.unstamped_fabric_ingress_drops,
            status.ambiguous_fabric_zone_drops,
        ),
        (0, 0, 0),
        "unbound slot clearing must reset all fabric trust-boundary counters"
    );
}
#[test]
fn nat_fence_counters_round_trip_to_status_11066() {
    let mut batch = crate::afxdp::BatchCounters::default();
    batch.record_nat_flowless_untranslated_dropped();
    batch.record_nat_flowbacked_no_route_untranslated_dropped();
    let live = crate::afxdp::binding_state::BindingLiveState::new();
    batch.flush(&live);
    assert_eq!(
        live.nat_flowless_untranslated_dropped
            .load(std::sync::atomic::Ordering::Relaxed),
        1,
        "flowless NAT-fence drop must flush batch → live"
    );
    assert_eq!(
        live.nat_flowbacked_no_route_untranslated_dropped
            .load(std::sync::atomic::Ordering::Relaxed),
        1,
        "flow-backed NoRoute NAT-fence drop must flush batch → live"
    );

    let snap = live.snapshot();
    assert_eq!(
        snap.nat_flowless_untranslated_dropped, 1,
        "snapshot must carry the flowless NAT-fence count"
    );
    assert_eq!(
        snap.nat_flowbacked_no_route_untranslated_dropped, 1,
        "snapshot must carry the flow-backed NoRoute NAT-fence count"
    );
    let mut status = crate::protocol::BindingStatus::default();
    copy_live_snapshot(&mut status, snap);
    assert_eq!(
        status.nat_flowless_untranslated_dropped, 1,
        "BindingStatus must expose the flowless NAT-fence count"
    );
    assert_eq!(
        status.nat_flowbacked_no_route_untranslated_dropped, 1,
        "BindingStatus must expose the flow-backed NoRoute NAT-fence count"
    );

    zero_unbound_slot(&mut status);
    assert_eq!(
        status.nat_flowless_untranslated_dropped, 0,
        "an unbound slot must not retain a prior binding's flowless NAT-fence count"
    );
    assert_eq!(
        status.nat_flowbacked_no_route_untranslated_dropped, 0,
        "an unbound slot must clear the flow-backed NoRoute NAT-fence count"
    );
}

#[test]
fn named_pre_l3_counters_round_trip_and_reset_10498() {
    let mut batch = crate::afxdp::BatchCounters::default();
    batch.touched = true;
    batch.cold().umem_slice_dropped = 7;
    batch.cold().unknown_vlan_dropped = 11;
    batch.cold().dst_mac_dropped = 13;
    let live = crate::afxdp::binding_state::BindingLiveState::new();
    batch.flush(&live);
    assert_eq!(
        (
            live.umem_slice_dropped
                .load(std::sync::atomic::Ordering::Relaxed),
            live.unknown_vlan_dropped
                .load(std::sync::atomic::Ordering::Relaxed),
            live.dst_mac_dropped
                .load(std::sync::atomic::Ordering::Relaxed),
        ),
        (7, 11, 13),
        "flush must carry named pre-L3 drops batch → live"
    );
    assert_eq!(
        (
            batch.umem_slice_dropped,
            batch.unknown_vlan_dropped,
            batch.dst_mac_dropped,
        ),
        (0, 0, 0),
        "flush must reset named pre-L3 batch counters"
    );
    batch.flush(&live);
    assert_eq!(
        (
            live.umem_slice_dropped
                .load(std::sync::atomic::Ordering::Relaxed),
            live.unknown_vlan_dropped
                .load(std::sync::atomic::Ordering::Relaxed),
            live.dst_mac_dropped
                .load(std::sync::atomic::Ordering::Relaxed),
        ),
        (7, 11, 13),
        "repeated flush of a reset batch must be idempotent"
    );

    let snap = live.snapshot();
    assert_eq!(
        (
            snap.umem_slice_dropped,
            snap.unknown_vlan_dropped,
            snap.dst_mac_dropped,
        ),
        (7, 11, 13),
        "snapshot must carry named pre-L3 drops live → snapshot"
    );
    let mut status = crate::protocol::BindingStatus::default();
    copy_live_snapshot(&mut status, snap);
    assert_eq!(
        (
            status.umem_slice_dropped,
            status.unknown_vlan_dropped,
            status.dst_mac_dropped,
        ),
        (7, 11, 13),
        "copy must carry named pre-L3 drops snapshot → status"
    );
    zero_unbound_slot(&mut status);
    assert_eq!(
        (
            status.umem_slice_dropped,
            status.unknown_vlan_dropped,
            status.dst_mac_dropped,
        ),
        (0, 0, 0),
        "zero_unbound_slot must clear named pre-L3 drops"
    );
}

#[test]
fn named_pre_l3_wire_keys_are_exact_10498() {
    let status = crate::protocol::BindingStatus {
        umem_slice_dropped: 1,
        unknown_vlan_dropped: 2,
        dst_mac_dropped: 3,
        ..Default::default()
    };
    let value = serde_json::to_value(status).expect("serialize BindingStatus");
    assert_eq!(value["umem_slice_dropped"], 1);
    assert_eq!(value["unknown_vlan_dropped"], 2);
    assert_eq!(value["dst_mac_dropped"], 3);
}

/// #10729 X1-09: the hugepage-backing flag and fallback total round-trip
/// live → snapshot → copy → `BindingStatus`, and the unbound-slot half
/// clears both. The fallback total is process-global (other tests may have
/// fallen back in this binary), so the test asserts self-consistency with
/// the live counter, not a fixed value.
#[test]
fn hugepage_backing_round_trips_live_to_status_to_zero_10729() {
    let live = crate::afxdp::binding_state::BindingLiveState::new();
    live.set_hugepage_backed(true);
    let snap = live.snapshot();
    assert!(snap.hugepage_backed, "snapshot must carry live → snapshot");
    assert_eq!(
        snap.umem_fallback_bytes_total,
        crate::afxdp::umem::umem_fallback_bytes_total(),
        "snapshot total must equal the live process counter"
    );
    let mut status = crate::protocol::BindingStatus::default();
    copy_live_snapshot(&mut status, snap);
    assert!(status.hugepage_backed, "copy must carry snapshot → status");
    assert_eq!(
        status.umem_fallback_bytes_total,
        crate::afxdp::umem::umem_fallback_bytes_total(),
        "copy must carry the total snapshot → status"
    );
    zero_unbound_slot(&mut status);
    assert!(
        !status.hugepage_backed && status.umem_fallback_bytes_total == 0,
        "zero_unbound_slot must clear both halves"
    );

    // The default (never-set) live state snapshots as unbacked.
    let fresh = crate::afxdp::binding_state::BindingLiveState::new();
    assert!(
        !fresh.snapshot().hugepage_backed,
        "unset live state must snapshot as unbacked"
    );

    // Wire keys are exact.
    let status = crate::protocol::BindingStatus {
        hugepage_backed: true,
        umem_fallback_bytes_total: 7,
        ..Default::default()
    };
    let value = serde_json::to_value(status).expect("serialize BindingStatus");
    assert_eq!(value["hugepage_backed"], true);
    assert_eq!(value["umem_fallback_bytes_total"], 7);
}

/// #20058: per-binding `flow_worker_map_truncated` round-trips
/// live → snapshot → copy → `BindingStatus`, clears on unbound slot,
/// and serializes under the exact Go wire key.
#[test]
fn flow_worker_map_truncated_round_trips_live_to_status_to_zero_20058() {
    let live = crate::afxdp::binding_state::BindingLiveState::new();
    assert!(
        !live.snapshot().flow_worker_map_truncated,
        "unset live state must snapshot as non-truncated"
    );
    live.publish_flow_worker_map(Vec::new(), true);
    let snap = live.snapshot();
    assert!(
        snap.flow_worker_map_truncated,
        "snapshot must carry live flow_worker_map truncation flag"
    );
    let mut status = crate::protocol::BindingStatus::default();
    copy_live_snapshot(&mut status, snap);
    assert!(
        status.flow_worker_map_truncated,
        "copy_live_snapshot must propagate flow_worker_map_truncated"
    );
    let value = serde_json::to_value(&status).expect("serialize BindingStatus");
    assert_eq!(value["flow_worker_map_truncated"], true);

    zero_unbound_slot(&mut status);
    assert!(
        !status.flow_worker_map_truncated,
        "zero_unbound_slot must clear flow_worker_map_truncated"
    );
}

#[test]
fn transit_drop_counters_round_trip_batch_to_status_to_reset_15941() {
    let mut batch = crate::afxdp::BatchCounters::default();
    batch.record_transit_output_filter_drop();
    batch.record_transit_output_filter_drop();
    batch.record_transit_source_martian_drop();
    batch.record_transit_ipsec_fence_drop();
    batch.record_transit_l2_group_drop();
    batch.record_forward_build_failure();
    batch.record_no_egress_binding_drop();
    let live = crate::afxdp::binding_state::BindingLiveState::new();
    batch.flush(&live);
    assert_eq!(
        batch.transit_output_filter_drops, 0,
        "flush must zero batch"
    );
    let snap = live.snapshot();
    assert_eq!(
        (
            snap.transit_output_filter_drops,
            snap.transit_source_martian_drops,
            snap.transit_ipsec_fence_drops,
            snap.transit_l2_group_drops,
            snap.forward_build_failures,
            snap.no_egress_binding_drops
        ),
        (2, 1, 1, 1, 1, 1),
        "#15941 snapshot must carry transit drops live -> snapshot"
    );
    let mut status = crate::protocol::BindingStatus::default();
    copy_live_snapshot(&mut status, snap);
    assert_eq!(
        (
            status.transit_output_filter_drops,
            status.transit_source_martian_drops,
            status.transit_ipsec_fence_drops,
            status.transit_l2_group_drops,
            status.forward_build_failures,
            status.no_egress_binding_drops
        ),
        (2, 1, 1, 1, 1, 1),
        "#15941 copy must carry transit drops snapshot -> status"
    );
    let wire = serde_json::to_value(&status).expect("serialize BindingStatus");
    assert_eq!(wire["transit_output_filter_drops"], 2);
    assert_eq!(wire["transit_source_martian_drops"], 1);
    assert_eq!(wire["no_egress_binding_drops"], 1);
    zero_unbound_slot(&mut status);
    assert_eq!(
        (
            status.transit_output_filter_drops,
            status.transit_source_martian_drops,
            status.transit_ipsec_fence_drops,
            status.transit_l2_group_drops,
            status.forward_build_failures,
            status.no_egress_binding_drops
        ),
        (0, 0, 0, 0, 0, 0),
        "#15941 unbound slot must clear transit drops"
    );
}
