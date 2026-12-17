// #1345: per-verb handler for update_neighbors, split out of handlers.rs in #1345.

use super::super::ServerState;
use super::super::helpers::project_status;
use crate::{NeighborSnapshot, afxdp};

pub(super) fn update(
    guard: &mut ServerState,
    neighbors: Option<&Vec<NeighborSnapshot>>,
    generation: u64,
    replace: bool,
    persist_state: &mut bool,
) {
    // #5864: an authoritative replace with zero entries must CLEAR the
    // manager-neighbor table. When the Go publishable set transitions to
    // empty, the field can arrive as absent/None (older wire) or as an
    // explicit `[]` (post-#5864 wire, omitempty removed). Both mean the
    // same thing under NeighborReplace: clear. Only bail early on a
    // NON-replace update with no neighbors — that carries nothing to add
    // and must not touch the existing table.
    let neighbors: &[NeighborSnapshot] = match neighbors {
        Some(neighbors) => neighbors.as_slice(),
        None if replace => &[],
        None => return,
    };
    let mut resolved = Vec::with_capacity(neighbors.len());
    let mut permanent_keys = Vec::new();
    for neigh in neighbors {
        if neigh.ifindex <= 0 || neigh.mac.is_empty() {
            continue;
        }
        let Ok(ip) = neigh.ip.parse::<std::net::IpAddr>() else {
            continue;
        };
        let Some(mac) = afxdp::parse_mac_str(&neigh.mac) else {
            continue;
        };
        if !afxdp::neighbor_state_usable_str(&neigh.state) {
            continue;
        }
        resolved.push((neigh.ifindex, ip, afxdp::NeighborEntry { mac }));
        if neigh.state.split('|').any(|state| state == "permanent") {
            permanent_keys.push((neigh.ifindex, ip));
        }
    }
    // #6034/#10035: carry the replace-generation envelope. The helper fences
    // a stale / reordered replace (generation <= last applied) and returns
    // false without touching the table; `project_status` still runs so the
    // ACK (`ProcessStatus.manager_neighbor_generation`) reflects the current
    // applied generation. The additive outcome bit distinguishes an
    // exact-match fence from a successful apply: both have the same ACK
    // generation, but only the latter reports `neighbor_replace_applied=true`.
    let applied = guard.afxdp.apply_manager_neighbors_with_permanent(
        replace,
        generation,
        &resolved,
        &permanent_keys,
    );
    if replace {
        guard.status.neighbor_replace_applied = Some(applied);
    }
    if !applied {
        eprintln!(
            "update_neighbors: fenced stale replace generation {} (last applied {})",
            generation,
            guard.afxdp.last_applied_manager_neighbor_generation()
        );
    } else {
        // #16555: compute the fenced set BEFORE borrowing the stored
        // snapshot mutably — `fenced_neighbor_snapshots` reads the
        // coordinator's live (post-apply, fenced) forwarding table.
        let fenced_meta: Option<(Vec<NeighborSnapshot>, bool)> = if replace {
            let raw_filtered: Vec<NeighborSnapshot> = neighbors
                .iter()
                .filter(|neigh| {
                    if neigh.ifindex <= 0 {
                        return true;
                    }
                    let Ok(ip) = neigh.ip.parse::<std::net::IpAddr>() else {
                        return true;
                    };
                    !afxdp::neighbor_family_mismatch(&neigh.family, &ip)
                })
                .cloned()
                .collect();
            let flagged = raw_filtered.len() != neighbors.len();
            let prior_stored = guard
                .snapshot
                .as_ref()
                .map(|s| s.neighbors.as_slice())
                .unwrap_or(&[]);
            let fenced = guard
                .afxdp
                .fenced_neighbor_snapshots(&raw_filtered, prior_stored);
            // A raw row the coordinator dropped entirely (e.g. a
            // directed broadcast) or a diverged row carried forward from
            // `prior_stored` changes the fenced set vs raw; force the
            // digest clear below.
            let changed_vs_raw = fenced.len() != raw_filtered.len();
            Some((fenced, flagged || changed_vs_raw))
        } else {
            None
        };
        if let Some(snapshot) = guard.snapshot.as_mut() {
            if replace {
                // #12195: an accepted replace defines the stored reconcile-neighbor set.
                // Keep the snapshot (which arm/rebind rebuild from) in sync, and request
                // a state write when that set or its digest changes, like update_fabrics (#3773).
                // #3771 (M11): a family-mismatched row cannot enter this stored
                // reconcile input, even though the manager table accepts it.
                // #16555: store the FENCED set, not the raw rows — a MAC the
                // #13951 fence refused must never be persisted for rebind/arm
                // to rebuild as the static binding.
                let (fenced, has_flagged) = fenced_meta.expect("replace fenced set");
                let stored_set_changed = if snapshot.neighbors.as_slice() != fenced.as_slice() {
                    snapshot.neighbors = fenced;
                    true
                } else {
                    false
                };
                if stored_set_changed {
                    // #9520: the stored snapshot is no longer the full apply its
                    // content digest describes, so it must not vouch for a
                    // same-generation retry of that apply.
                    snapshot.content_digest.clear();
                    *persist_state = true;
                } else if has_flagged && !snapshot.content_digest.is_empty() {
                    // The applied replace changed the live manager table even though
                    // M11 excluded its rows from the stored reconcile snapshot.
                    snapshot.content_digest.clear();
                    *persist_state = true;
                }
            } else {
                // Additive updates still change enforced content even though they
                // cannot replace the stored neighbor set.
                snapshot.content_digest.clear();
            }
        }
    }
    project_status(guard);
}

/// #18621 / #20857: install peer-synced unicast neighbors for standby RETH
/// prefixes into `dynamic_neighbors` as bounded `PEER_SYNCED` hints. When
/// `rg_ttl_ms` is non-empty (cache replay), each RG's remaining freshness is
/// bounded by its positional millisecond TTL instead of granting a second 90 s
/// window. Deliberately does NOT mutate `guard.snapshot.neighbors` and does
/// NOT set `persist_state = true`.
pub(super) fn sync_standby(
    guard: &mut ServerState,
    rg_ids: &[i32],
    rg_ttl_ms: &[u64],
    neighbors: &[NeighborSnapshot],
) {
    let mut resolved = Vec::with_capacity(neighbors.len());
    for neigh in neighbors {
        if neigh.ifindex <= 0 || neigh.mac.is_empty() {
            continue;
        }
        let Ok(ip) = neigh.ip.parse::<std::net::IpAddr>() else {
            continue;
        };
        if afxdp::neighbor_family_mismatch(&neigh.family, &ip) {
            continue;
        }
        let Some(mac) = afxdp::parse_mac_str(&neigh.mac) else {
            continue;
        };
        if !neigh.state.is_empty() && !afxdp::neighbor_state_usable_str(&neigh.state) {
            continue;
        }
        resolved.push((neigh.ifindex, ip, afxdp::NeighborEntry { mac }));
    }
    let _ = guard
        .afxdp
        .apply_standby_neighbors_with_ttls(rg_ids, rg_ttl_ms, &resolved);
}

#[cfg(test)]
mod standby_18621_tests {
    use super::*;
    use crate::protocol::{
        ConfigSnapshot, HAGroupStatus, InterfaceAddressSnapshot, InterfaceSnapshot, ProcessStatus,
        ZoneSnapshot,
    };
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::Arc;

    #[test]
    fn sync_standby_handler_installs_peer_hint_without_mutating_snapshot_18621() {
        let mut snap = ConfigSnapshot::default();
        snap.zones.push(ZoneSnapshot {
            name: "trust".into(),
            id: 1,
            ..Default::default()
        });
        snap.interfaces.push(InterfaceSnapshot {
            name: "reth0.0".into(),
            zone: "trust".into(),
            egress_zone: "trust".into(),
            linux_name: "ge-7-0-1".into(),
            ifindex: 81,
            redundancy_group: 1,
            is_unit: Some(true),
            hardware_addr: "02:00:00:00:00:01".into(),
            mtu: 1500,
            addresses: vec![InterfaceAddressSnapshot {
                family: "inet".into(),
                address: "10.0.61.1/24".into(),
                scope: 0,
                primary: true,
            }],
            ..Default::default()
        });
        let mut state = ServerState {
            status: ProcessStatus::default(),
            snapshot: Some(snap.clone()),
            afxdp: afxdp::Coordinator::new(),
            state_writer: Arc::new(crate::state_writer::StateWriter::new()),
            snapshot_policy_mismatch_total: 0,
            quarantined_after_panic: false,
        };
        state
            .afxdp
            .refresh_runtime_snapshot(&snap)
            .expect("refresh_runtime_snapshot");
        state
            .afxdp
            .update_ha_state(&[HAGroupStatus {
                rg_id: 1,
                active: false,
                ..Default::default()
            }])
            .expect("seed RG1 standby");

        let incoming = vec![NeighborSnapshot {
            interface: "ge-7-0-1".into(),
            ifindex: 81,
            family: "inet".into(),
            ip: "10.0.61.102".into(),
            mac: "02:aa:bb:cc:dd:ee".into(),
            state: "reachable".into(),
            router: false,
            link_local: false,
        }];
        sync_standby(&mut state, &[1], &[], &incoming);

        // Must NOT mutate stored snapshot.neighbors.
        assert!(
            state.snapshot.as_ref().unwrap().neighbors.is_empty(),
            "sync_standby_neighbors must not mutate snapshot.neighbors"
        );
        // Must have installed into dynamic_neighbors as PEER_SYNCED.
        let key = (81, IpAddr::V4(Ipv4Addr::new(10, 0, 61, 102)));
        assert!(state.afxdp.dynamic_neighbors_ref().is_peer_synced(&key));
        assert_eq!(
            state.afxdp.dynamic_neighbors_ref().get(&key).map(|e| e.mac),
            Some([0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee])
        );

        // #20857: replay with 0ms remaining validity must prune and not reinstall as fresh.
        sync_standby(&mut state, &[1], &[0], &incoming);
        assert!(
            state.afxdp.dynamic_neighbors_ref().get(&key).is_none(),
            "#20857: replay with 0ms remaining TTL must not install expired hint"
        );
    }
}
