//! Coordinator projection of live MPLS LFIB state and atomic counters into
//! `ProcessStatus.mpls`, plus live incremental `sync_mpls_routes` updates (#19810).

use super::Coordinator;
use crate::protocol::{
    ConfigSnapshot, MplsLabelCounterStatus, MplsLabelRouteSnapshot, MplsStatusSnapshot,
};

impl Coordinator {
    /// Incrementally update dynamic kernel AF_MPLS label routes in `ForwardingState.mpls`
    /// without a full config snapshot commit, preserving configured static MPLS routes
    /// (static > dynamic precedence), imposition rules, and monotonic counters (#19810).
    pub(crate) fn sync_mpls_routes(
        &mut self,
        snapshot: Option<&ConfigSnapshot>,
        dynamic_routes: &[MplsLabelRouteSnapshot],
    ) {
        let next = crate::afxdp::forwarding_build::mpls::rebuild_mpls_lfib_with_dynamic(
            snapshot,
            &self.forwarding,
            dynamic_routes,
        );
        self.forwarding.has_mpls = next.has_mpls;
        self.forwarding.mpls = next;
        self.publish_runtime_view();
    }

    /// Snapshot the published MPLS LFIB state and lock-free counters.
    /// Returns `None` when MPLS is not enabled in the active forwarding state
    /// (keeping non-MPLS `ProcessStatus` JSON unchanged via `skip_serializing_if`).
    pub(crate) fn mpls_status_snapshot(&self) -> Option<MplsStatusSnapshot> {
        let view = self.ha.runtime.load();
        let lfib = &view.forwarding().mpls;
        if !lfib.has_mpls {
            return None;
        }
        let labels = lfib
            .label_meta
            .iter()
            .map(|row| {
                let (packets, bytes) = row.counters.snapshot();
                MplsLabelCounterStatus {
                    in_label: row.in_label,
                    action: row.action_name.clone(),
                    out_labels: row.out_labels.clone(),
                    next_hops: row.next_hops.clone(),
                    payload: row.payload.clone(),
                    table: row.table.clone(),
                    table_id: row.table_id,
                    ttl_mode: row.ttl_mode.clone(),
                    source: row.source.clone(),
                    packets,
                    bytes,
                }
            })
            .collect();
        let s = &lfib.stats;
        Some(MplsStatusSnapshot {
            enabled: true,
            interfaces: lfib.enabled_interfaces.clone(),
            labels,
            switched_packets: s.switched_packets.load(),
            switched_bytes: s.switched_bytes.load(),
            imposed_packets: s.imposed_packets.load(),
            imposed_bytes: s.imposed_bytes.load(),
            disposed_v4_packets: s.disposed_v4_packets.load(),
            disposed_v6_packets: s.disposed_v6_packets.load(),
            disposed_bytes: s.disposed_bytes.load(),
            ttl_expired_drops: s.ttl_expired_drops.load(),
            unknown_label_drops: s.label_miss_drops.load(),
            malformed_drops: s.malformed_drops.load(),
            stack_depth_drops: s.stack_depth_drops.load(),
            reserved_label_drops: s.reserved_label_drops.load(),
            disabled_iface_drops: s.disabled_if_drops.load(),
            mtu_exceeded_drops: s.mtu_exceeded_drops.load(),
            unresolved_nexthop_drops: s.no_neighbor_drops.load(),
            multicast_drops: s.multicast_drops.load(),
            ha_standby_drops: s.ha_standby_drops.load(),
        })
    }
}
