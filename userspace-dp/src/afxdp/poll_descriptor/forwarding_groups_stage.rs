use super::*;
use crate::forwarding_groups::policy::ForwardingVerdict;
use crate::forwarding_groups::{FwdDecision, PacketTuple};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ForwardingGroupMissOutcome {
    Continue,
    Drop,
}

/// Evaluates intent-based forwarding groups on a transit session-miss FIB
/// resolution using the resolved `logical_ingress_ifindex` (so tagged VLAN
/// units and BVI interfaces match their own attached policies independently
/// of the raw parent AF_XDP bind, #19647).
#[inline]
#[allow(clippy::too_many_arguments)]
pub(super) fn apply_forwarding_groups_on_miss(
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    dynamic_neighbors: &Arc<ShardedNeighborMap>,
    now_secs: u64,
    logical_ingress_ifindex: i32,
    flow: &SessionKey,
    effective_resolution_target: IpAddr,
    protocol: u8,
    pkt_bytes: u64,
    resolution: &mut ForwardingResolution,
) -> ForwardingGroupMissOutcome {
    if !forwarding.forwarding_groups.is_configured() {
        return ForwardingGroupMissOutcome::Continue;
    }
    let fg_pkt = PacketTuple {
        ingress_ifindex: logical_ingress_ifindex,
        src_ip: flow.src_ip,
        dst_ip: effective_resolution_target,
        proto: protocol,
        src_port: flow.src_port,
        dst_port: flow.dst_port,
        app_id: 0,
    };
    let Some(out) = forwarding.forwarding_groups.evaluate_packet(
        &fg_pkt,
        pkt_bytes,
        FwdDecision::UNDECIDED,
        true,
    ) else {
        return ForwardingGroupMissOutcome::Continue;
    };
    match out.verdict {
        ForwardingVerdict::Drop => ForwardingGroupMissOutcome::Drop,
        ForwardingVerdict::Member {
            next_hop: Some(fg_nh),
            ..
        } => {
            *resolution = enforce_ha_resolution_snapshot(
                forwarding,
                ha_state,
                now_secs,
                lookup_forwarding_resolution_with_dynamic(forwarding, dynamic_neighbors, fg_nh)
                    .resolution,
            );
            ForwardingGroupMissOutcome::Continue
        }
        ForwardingVerdict::Member { next_hop: None, .. } | ForwardingVerdict::Fib => {
            ForwardingGroupMissOutcome::Continue
        }
    }
}
