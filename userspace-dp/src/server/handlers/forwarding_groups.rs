//! Control-socket handlers for intent-based weighted forwarding groups
//! (`forwarding_groups_install`, `forwarding_groups_elig`, `forwarding_groups_stats`)
//! (#19579).

use crate::ServerState;
use crate::forwarding_groups::elig::{EligBuilder, EligState};
use crate::forwarding_groups::policy::{
    FallbackAction, GroupSpec, MemberSpec, PolicySpec, PortRange, ProgramSpec, TermSpec,
};
use crate::protocol::{
    ControlResponse, ForwardingGroupMemberStatsWire, ForwardingGroupStatsWire,
    ForwardingGroupTermStatsWire, ForwardingGroupsEligRequest, ForwardingGroupsInstallRequest,
    ForwardingGroupsStatsResponse,
};
use ipnet::IpNet;
use std::net::IpAddr;
use std::sync::Arc;

fn parse_port_range(s: &str) -> Option<PortRange> {
    let s = s.trim();
    if let Some((a, b)) = s.split_once('-') {
        let min = a.trim().parse::<u16>().ok()?;
        let max = b.trim().parse::<u16>().ok()?;
        if min <= max {
            return Some(PortRange { min, max });
        }
        return None;
    }
    let p = s.parse::<u16>().ok()?;
    Some(PortRange { min: p, max: p })
}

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

    let mut groups = Vec::with_capacity(req.groups.len());
    for g in &req.groups {
        let mut members = Vec::with_capacity(g.members.len());
        for m in &g.members {
            let next_hop = if m.next_hop.is_empty() {
                None
            } else {
                match m.next_hop.parse::<IpAddr>() {
                    Ok(ip) => Some(ip),
                    Err(e) => {
                        response.ok = false;
                        response.error = format!(
                            "forwarding group {} member {}: invalid next_hop {:?}: {e}",
                            g.name, m.name, m.next_hop
                        );
                        return;
                    }
                }
            };
            let egress_ifindex = guard
                .afxdp
                .resolve_forwarding_ifindex(&m.interface)
                .unwrap_or(0);
            // #19646: a member configured with an interface that did not
            // resolve to a usable forwarding egress (or native tunnel endpoint)
            // in the helper — or with neither interface nor next-hop — cannot
            // drive egress; mark it non-live so sibling members or group
            // fallback (FIB or Drop) run instead of blackholing traffic.
            let has_usable_egress = if !m.interface.is_empty() {
                guard.afxdp.has_forwarding_egress_ifindex(egress_ifindex)
            } else {
                next_hop.is_some()
            };
            members.push(MemberSpec {
                id: m.id,
                name: m.name.clone(),
                next_hop,
                egress_ifindex,
                weight: m.weight,
                live: m.live && has_usable_egress,
                eligible: m.eligible && has_usable_egress,
                elig_tab: m.elig_tab,
                elig_bit: m.elig_bit,
            });
        }
        groups.push(GroupSpec {
            name: g.name.clone(),
            fallback: if g.fallback_drop {
                FallbackAction::Drop
            } else {
                FallbackAction::Fib
            },
            gated: g.gated,
            members,
        });
    }

    let mut policies = Vec::with_capacity(req.policies.len());
    for p in &req.policies {
        let mut ingress_ifindexes = Vec::with_capacity(p.interfaces.len());
        for iface in &p.interfaces {
            if let Some(ifidx) = guard.afxdp.resolve_forwarding_ifindex(iface) {
                if !ingress_ifindexes.contains(&ifidx) {
                    ingress_ifindexes.push(ifidx);
                }
            }
        }
        let mut terms = Vec::with_capacity(p.terms.len());
        for t in &p.terms {
            let mut src_prefixes = Vec::with_capacity(t.src_prefixes.len());
            for s in &t.src_prefixes {
                match s.parse::<IpNet>() {
                    Ok(n) => src_prefixes.push(n),
                    Err(e) => {
                        response.ok = false;
                        response.error = format!(
                            "forwarding policy {} term {}: invalid src_prefix {:?}: {e}",
                            p.name, t.name, s
                        );
                        return;
                    }
                }
            }
            let mut dst_prefixes = Vec::with_capacity(t.dst_prefixes.len());
            for s in &t.dst_prefixes {
                match s.parse::<IpNet>() {
                    Ok(n) => dst_prefixes.push(n),
                    Err(e) => {
                        response.ok = false;
                        response.error = format!(
                            "forwarding policy {} term {}: invalid dst_prefix {:?}: {e}",
                            p.name, t.name, s
                        );
                        return;
                    }
                }
            }
            let src_ports = t
                .src_ports
                .iter()
                .filter_map(|s| parse_port_range(s))
                .collect();
            let dst_ports = t
                .dst_ports
                .iter()
                .filter_map(|s| parse_port_range(s))
                .collect();
            let group_index = if t.group_index < 0 {
                None
            } else {
                Some(t.group_index as usize)
            };
            terms.push(TermSpec {
                name: t.name.clone(),
                src_prefixes,
                dst_prefixes,
                protocols: t.protocols.clone(),
                src_ports,
                dst_ports,
                app_ids: t.app_ids.clone(),
                group_index,
            });
        }
        policies.push(PolicySpec {
            name: p.name.clone(),
            ingress_ifindexes,
            terms,
        });
    }

    guard
        .afxdp
        .forwarding_groups
        .install_program(&ProgramSpec { groups, policies });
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
