use crate::protocol::{FibNextHopWire, FibRouteWire};
use std::io::Write;

struct RouteSizeCounter(usize);

impl Write for RouteSizeCounter {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0 = self.0.saturating_add(bytes.len());
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn serialized_route_len(route: &FibRouteWire) -> Result<usize, String> {
    let mut counter = RouteSizeCounter(0);
    serde_json::to_writer(&mut counter, route)
        .map_err(|error| format!("serialize FIB route: {error}"))?;
    Ok(counter.0)
}

const FIB_DUMP_RESPONSE_RESERVE_BYTES: usize = 1024 * 1024;

impl super::Coordinator {
    /// Return one coherent helper-side FIB snapshot and its generation.
    ///
    /// This runs only on an operator control request, never on a packet path.
    /// Entries from separate route maps are flattened and sorted so repeated
    /// dumps are useful for comparison even though the runtime maps are hash
    /// maps. ECMP leg order is retained because it is meaningful to the
    /// dataplane's weighted selector.
    pub(crate) fn dump_fib(&self) -> Result<(u32, Vec<FibRouteWire>), String> {
        self.dump_fib_with_budget(
            crate::protocol::MAX_CONTROL_RESPONSE_BYTES - FIB_DUMP_RESPONSE_RESERVE_BYTES,
        )
    }

    fn dump_fib_with_budget(
        &self,
        route_byte_limit: usize,
    ) -> Result<(u32, Vec<FibRouteWire>), String> {
        // Keep the route tables and generation tied to the exact RuntimeView
        // published to packet workers. Retained coordinator fields are
        // candidates for the next publish and may already have moved on.
        let view = self.ha.runtime.load();
        let forwarding = view.forwarding();
        let generation = view.validation().fib_generation;
        let mut routes = Vec::new();
        let mut route_bytes = 0usize;

        macro_rules! push_route {
            ($route:expr) => {{
                let route = $route;
                let row_bytes = serialized_route_len(&route)?;
                let next_bytes = route_bytes
                    .saturating_add(row_bytes)
                    .saturating_add(usize::from(!routes.is_empty()));
                if next_bytes > route_byte_limit {
                    return Err(format!(
                        "fib_dump route rows exceed the {}-byte control response budget \
                         ({}-byte framing/status reserve)",
                        route_byte_limit, FIB_DUMP_RESPONSE_RESERVE_BYTES
                    ));
                }
                route_bytes = next_bytes;
                routes.push(route);
            }};
        }

        for (table, entries) in &forwarding.routes_v4 {
            for entry in entries {
                push_route!(FibRouteWire {
                    table: table.clone(),
                    family: "inet".to_string(),
                    destination: format!("{}/{}", entry.prefix.addr(), entry.prefix.prefix_len()),
                    kind: "route".to_string(),
                    next_hops: entry
                        .next_hops
                        .iter()
                        .map(|hop| FibNextHopWire {
                            next_hop: hop.next_hop.map(|ip| ip.to_string()).unwrap_or_default(),
                            ifindex: hop.ifindex,
                            interface: forwarding
                                .ifindex_to_name
                                .get(&hop.ifindex)
                                .cloned()
                                .unwrap_or_default(),
                            tunnel_endpoint_id: hop.tunnel_endpoint_id,
                            weight: hop.weight,
                        })
                        .collect(),
                    discard: entry.discard,
                    reject: entry.reject,
                    cluster_terminal: entry.cluster_terminal(),
                    next_table: entry.next_table.clone(),
                    rule_priority: entry.rule_priority,
                    preference: entry.preference,
                    mtu: entry.mtu,
                });
            }
        }
        for (table, entries) in &forwarding.routes_v6 {
            for entry in entries {
                push_route!(FibRouteWire {
                    table: table.clone(),
                    family: "inet6".to_string(),
                    destination: format!("{}/{}", entry.prefix.addr(), entry.prefix.prefix_len()),
                    kind: "route".to_string(),
                    next_hops: entry
                        .next_hops
                        .iter()
                        .map(|hop| FibNextHopWire {
                            next_hop: hop.next_hop.map(|ip| ip.to_string()).unwrap_or_default(),
                            ifindex: hop.ifindex,
                            interface: forwarding
                                .ifindex_to_name
                                .get(&hop.ifindex)
                                .cloned()
                                .unwrap_or_default(),
                            tunnel_endpoint_id: hop.tunnel_endpoint_id,
                            weight: hop.weight,
                        })
                        .collect(),
                    discard: entry.discard,
                    reject: entry.reject,
                    cluster_terminal: entry.cluster_terminal(),
                    next_table: entry.next_table.clone(),
                    rule_priority: entry.rule_priority,
                    preference: entry.preference,
                    mtu: entry.mtu,
                });
            }
        }

        for connected in &forwarding.connected_v4 {
            push_route!(FibRouteWire {
                table: connected.table.clone(),
                family: "inet".to_string(),
                destination: format!(
                    "{}/{}",
                    connected.prefix.addr(),
                    connected.prefix.prefix_len()
                ),
                kind: "connected".to_string(),
                next_hops: vec![FibNextHopWire {
                    ifindex: connected.ifindex,
                    interface: forwarding
                        .ifindex_to_name
                        .get(&connected.ifindex)
                        .cloned()
                        .unwrap_or_default(),
                    tunnel_endpoint_id: connected.tunnel_endpoint_id,
                    weight: 1,
                    ..Default::default()
                }],
                ..Default::default()
            });
        }
        for connected in &forwarding.connected_v6 {
            push_route!(FibRouteWire {
                table: connected.table.clone(),
                family: "inet6".to_string(),
                destination: format!(
                    "{}/{}",
                    connected.prefix.addr(),
                    connected.prefix.prefix_len()
                ),
                kind: "connected".to_string(),
                next_hops: vec![FibNextHopWire {
                    ifindex: connected.ifindex,
                    interface: forwarding
                        .ifindex_to_name
                        .get(&connected.ifindex)
                        .cloned()
                        .unwrap_or_default(),
                    tunnel_endpoint_id: connected.tunnel_endpoint_id,
                    weight: 1,
                    ..Default::default()
                }],
                ..Default::default()
            });
        }

        for (table, entries) in &forwarding.leak_rules_v4 {
            for entry in entries {
                push_route!(FibRouteWire {
                    table: table.clone(),
                    family: "inet".to_string(),
                    destination: format!("{}/{}", entry.prefix.addr(), entry.prefix.prefix_len()),
                    kind: "next-table".to_string(),
                    next_table: entry.next_table.clone(),
                    rule_priority: entry.rule_priority,
                    ..Default::default()
                });
            }
        }
        for (table, entries) in &forwarding.leak_rules_v6 {
            for entry in entries {
                push_route!(FibRouteWire {
                    table: table.clone(),
                    family: "inet6".to_string(),
                    destination: format!("{}/{}", entry.prefix.addr(), entry.prefix.prefix_len()),
                    kind: "next-table".to_string(),
                    next_table: entry.next_table.clone(),
                    rule_priority: entry.rule_priority,
                    ..Default::default()
                });
            }
        }

        routes.sort_by(|a, b| {
            a.table
                .cmp(&b.table)
                .then_with(|| a.family.cmp(&b.family))
                .then_with(|| a.destination.cmp(&b.destination))
                .then_with(|| a.kind.cmp(&b.kind))
                .then_with(|| a.rule_priority.cmp(&b.rule_priority))
                .then_with(|| a.preference.cmp(&b.preference))
                .then_with(|| a.next_table.cmp(&b.next_table))
        });
        Ok((generation, routes))
    }
}

#[cfg(test)]
mod tests {

    #[test]
    fn fib_dump_returns_installed_route_and_generation_11370() {
        let snapshot = crate::ConfigSnapshot {
            fib_generation: 9,
            routes: vec![crate::RouteSnapshot {
                table: "inet.0".to_string(),
                family: "inet".to_string(),
                destination: "203.0.113.0/24".to_string(),
                discard: true,
                preference: 17,
                mtu: 1400,
                ..Default::default()
            }],
            ..Default::default()
        };
        let mut coordinator = super::super::Coordinator::new();
        coordinator
            .refresh_runtime_snapshot_disarmed(&snapshot)
            .expect("publish the test snapshot");

        let (generation, rows) = coordinator.dump_fib().expect("dump fits");
        assert_eq!(generation, 9);
        let route = rows
            .iter()
            .find(|row| row.table == "inet.0" && row.destination == "203.0.113.0/24")
            .expect("the installed helper route must be dumped");
        assert_eq!(route.family, "inet");
        assert_eq!(route.kind, "route");
        assert!(route.discard);
        assert_eq!(route.preference, 17);
        assert_eq!(route.mtu, 1400);
    }

    #[test]
    fn fib_dump_carries_reject_distinct_from_discard_15742() {
        let snapshot = crate::ConfigSnapshot {
            fib_generation: 9,
            routes: vec![
                crate::RouteSnapshot {
                    table: "inet.0".to_string(),
                    family: "inet".to_string(),
                    destination: "0.0.0.0/0".to_string(),
                    reject: true,
                    preference: 200,
                    ..Default::default()
                },
                crate::RouteSnapshot {
                    table: "inet.0".to_string(),
                    family: "inet".to_string(),
                    destination: "10.0.0.0/8".to_string(),
                    discard: true,
                    preference: 200,
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        let mut coordinator = super::super::Coordinator::new();
        coordinator
            .refresh_runtime_snapshot_disarmed(&snapshot)
            .expect("publish the test snapshot");
        let (_, rows) = coordinator.dump_fib().expect("dump fits");
        let reject = rows
            .iter()
            .find(|row| row.destination == "0.0.0.0/0")
            .expect("reject row dumped");
        assert!(reject.reject && !reject.discard, "reject row = {reject:?}");
        let discard = rows
            .iter()
            .find(|row| row.destination == "10.0.0.0/8")
            .expect("discard row dumped");
        assert!(
            discard.discard && !discard.reject,
            "discard row = {discard:?}"
        );
    }

    #[test]
    fn fib_dump_carries_cluster_terminal_15742() {
        let snapshot = crate::ConfigSnapshot {
            fib_generation: 9,
            routes: vec![crate::RouteSnapshot {
                table: "inet.0".to_string(),
                family: "inet".to_string(),
                destination: "0.0.0.0/0".to_string(),
                discard: true,
                cluster_terminal: true,
                preference: 200,
                ..Default::default()
            }],
            ..Default::default()
        };
        let mut coordinator = super::super::Coordinator::new();
        coordinator
            .refresh_runtime_snapshot_disarmed(&snapshot)
            .expect("publish the test snapshot");
        let (_, rows) = coordinator.dump_fib().expect("dump fits");
        let row = rows
            .iter()
            .find(|row| row.destination == "0.0.0.0/0")
            .expect("cluster row dumped");
        assert!(row.discard && row.cluster_terminal, "cluster row = {row:?}");
    }
    #[test]
    fn fib_dump_reads_published_view_not_retained_fields_11767() {
        let snapshot = crate::ConfigSnapshot {
            fib_generation: 9,
            routes: vec![crate::RouteSnapshot {
                table: "inet.0".to_string(),
                family: "inet".to_string(),
                destination: "203.0.113.0/24".to_string(),
                discard: true,
                preference: 17,
                mtu: 1400,
                ..Default::default()
            }],
            ..Default::default()
        };
        let mut coordinator = super::super::Coordinator::new();
        coordinator
            .refresh_runtime_snapshot_disarmed(&snapshot)
            .expect("publish the test snapshot");
        // Diverge the retained candidate halves AFTER the publish: the dump
        // must keep reading the published RuntimeView, not these fields.
        coordinator.forwarding = Default::default();
        coordinator.validation.fib_generation = 10;

        let (generation, rows) = coordinator.dump_fib().expect("dump fits");
        assert_eq!(
            generation, 9,
            "the dump must carry the published generation, not the retained one"
        );
        assert!(
            rows.iter()
                .any(|row| row.table == "inet.0" && row.destination == "203.0.113.0/24"),
            "the dump must carry the published route, not the emptied retained tables"
        );
    }

    #[test]
    fn fib_dump_refuses_over_budget_without_returning_partial_rows_11767() {
        let snapshot = crate::ConfigSnapshot {
            routes: vec![
                crate::RouteSnapshot {
                    table: "inet.0".to_string(),
                    family: "inet".to_string(),
                    destination: "203.0.113.0/24".to_string(),
                    discard: true,
                    ..Default::default()
                },
                crate::RouteSnapshot {
                    table: "inet.0".to_string(),
                    family: "inet".to_string(),
                    destination: "198.51.100.0/24".to_string(),
                    discard: true,
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        let mut coordinator = super::super::Coordinator::new();
        coordinator
            .refresh_runtime_snapshot_disarmed(&snapshot)
            .expect("publish the test snapshot");

        let (_, rows) = coordinator.dump_fib().expect("fixture dump fits");
        assert!(rows.len() >= 2, "fixture must contain both route rows");
        let total_route_bytes = rows
            .iter()
            .map(|row| serde_json::to_vec(row).expect("serialize row").len())
            .sum::<usize>()
            + rows.len()
            - 1;
        let error = coordinator
            .dump_fib_with_budget(total_route_bytes - 1)
            .expect_err("an over-budget FIB must be refused");
        assert!(
            error.contains("fib_dump route rows exceed"),
            "the refusal must identify the FIB response budget: {error}"
        );
    }

    /// #19171 census row 20: a peer-owned connected prefix now stays in the
    /// transit FIB, so `show route fib` on the split node lists it as a
    /// connected row (before: absent). The split node's 172.16.80.0/24 on
    /// `reth0.80` (RG1, peer-owned) is dumped.
    #[test]
    fn fib_dump_lists_a_peer_owned_connected_prefix_19171() {
        let mut snapshot = crate::afxdp::test_fixtures::nat_snapshot_with_fabric();
        snapshot.fib_generation = 9;
        for iface in &mut snapshot.interfaces {
            if iface.name == "reth0.80" {
                iface.connected_rg_peer_owned = true;
            }
        }
        let mut coordinator = super::super::Coordinator::new();
        coordinator
            .refresh_runtime_snapshot_disarmed(&snapshot)
            .expect("publish the test snapshot");
        let (_, rows) = coordinator.dump_fib().expect("dump fits");
        assert!(
            rows.iter()
                .any(|row| row.table == "inet.0" && row.destination == "172.16.80.0/24"),
            "the peer-owned connected prefix is dumped: {rows:?}"
        );
    }
}
