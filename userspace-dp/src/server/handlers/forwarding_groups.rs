//! Control-socket handlers for intent-based weighted forwarding groups
//! (`forwarding_groups_install`, `forwarding_groups_elig`, `forwarding_groups_stats`)
//! (#19579).

use crate::ServerState;
use crate::forwarding_groups::elig::{EligBuilder, EligState};
use crate::protocol::{
    ControlResponse, ForwardingGroupMemberStatsWire, ForwardingGroupStatsWire,
    ForwardingGroupTermStatsWire, ForwardingGroupsEligRequest, ForwardingGroupsInstallRequest,
    ForwardingGroupsStatsResponse,
};
use ipnet::IpNet;
use std::sync::Arc;

pub(crate) fn install(
    guard: &mut ServerState,
    req: Option<&ForwardingGroupsInstallRequest>,
    response: &mut ControlResponse,
) {
    let Some(req) = req else {
        response.ok = false;
        response.error = "missing forwarding_groups_install payload".to_string();
        return;
    };

    match guard.afxdp.forwarding_groups.install_from_request(
        req,
        |name| guard.afxdp.resolve_forwarding_ifindex(name),
        |ifx| guard.afxdp.has_forwarding_egress_ifindex(ifx),
    ) {
        Ok(unresolved) => {
            if unresolved > 0 {
                eprintln!(
                    "forwarding_groups_install: {unresolved} policy attach interface(s) not yet resolved; will rebind automatically on link refresh"
                );
            }
        }
        Err(err) => {
            response.ok = false;
            response.error = err;
        }
    }
}

pub(crate) fn update_elig(
    guard: &mut ServerState,
    req: Option<&ForwardingGroupsEligRequest>,
    response: &mut ControlResponse,
) {
    let Some(req) = req else {
        response.ok = false;
        response.error = "missing forwarding_groups_elig payload".to_string();
        return;
    };
    let state = EligState::from_wire(&req.state);
    if req.entries.is_empty() {
        guard
            .afxdp
            .forwarding_groups
            .install_eligibility(req.table_id, None, state);
        return;
    }
    let mut builder = EligBuilder::with_capacity(req.entries.len());
    for entry in &req.entries {
        match entry.prefix.parse::<IpNet>() {
            Ok(net) => builder.add(net, entry.mask),
            Err(e) => {
                response.ok = false;
                response.error = format!(
                    "forwarding_groups_elig table {}: invalid prefix {:?}: {e}",
                    req.table_id, entry.prefix
                );
                return;
            }
        }
    }
    let table = Arc::new(builder.build());
    guard
        .afxdp
        .forwarding_groups
        .install_eligibility(req.table_id, Some(table), state);
}

pub(crate) fn stats(guard: &ServerState, response: &mut ControlResponse) {
    let snap = guard.afxdp.forwarding_groups.stats_snapshot();
    response.forwarding_groups_stats = Some(ForwardingGroupsStatsResponse {
        redecided: snap.redecided,
        app_resteered: snap.app_resteered,
        app_rewalks: snap.app_rewalks,
        no_member_drops: snap.no_member_drops,
        groups: snap
            .groups
            .into_iter()
            .map(|g| ForwardingGroupStatsWire {
                name: g.name,
                hits: g.hits,
                fallbacks: g.fallbacks,
                drops: g.drops,
            })
            .collect(),
        members: snap
            .members
            .into_iter()
            .map(|m| ForwardingGroupMemberStatsWire {
                id: m.id,
                pkts: m.pkts,
                bytes: m.bytes,
            })
            .collect(),
        terms: snap
            .terms
            .into_iter()
            .map(|t| ForwardingGroupTermStatsWire {
                policy: t.policy,
                term: t.term,
                hits: t.hits,
            })
            .collect(),
    });
}
