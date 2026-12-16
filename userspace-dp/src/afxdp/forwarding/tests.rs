use super::super::forwarding_build::*;
use super::super::test_fixtures::*;
use super::*;
use crate::event_stream::DataplaneEventRateLimitConfig;
use crate::event_stream::codec::DataplaneEventKind;
use crate::nat::SourceNatFailureReason;
use crate::test_zone_ids::*;
use crate::{
    FabricSnapshot, InterfaceAddressSnapshot, NeighborSnapshot, PolicyRuleSnapshot, RouteSnapshot,
    SourceNATRuleSnapshot, ZoneSnapshot,
};

fn active_ha_runtime(now_secs: u64) -> HAGroupRuntime {
    HAGroupRuntime {
        active: true,
        watchdog_timestamp: now_secs,
        lease: HAGroupRuntime::active_lease_until(now_secs, now_secs),
    }
}

fn inactive_ha_runtime(watchdog_timestamp: u64) -> HAGroupRuntime {
    HAGroupRuntime {
        active: false,
        watchdog_timestamp,
        lease: HAForwardingLease::Inactive,
    }
}

#[test]
fn metadata_classification_accepts_matching_generations() {
    let validation = ValidationState {
        snapshot_installed: true,
        config_generation: 11,
        fib_generation: 7,
        neighbor_generation: 0,
    };
    assert_eq!(
        classify_metadata(valid_meta(), validation),
        PacketDisposition::Valid
    );
}

#[test]
fn metadata_classification_rejects_generation_mismatch() {
    let validation = ValidationState {
        snapshot_installed: true,
        config_generation: 22,
        fib_generation: 9,
        neighbor_generation: 0,
    };
    assert_eq!(
        classify_metadata(valid_meta(), validation),
        PacketDisposition::ConfigGenerationMismatch
    );
    let validation = ValidationState {
        snapshot_installed: true,
        config_generation: 11,
        fib_generation: 9,
        neighbor_generation: 0,
    };
    assert_eq!(
        classify_metadata(valid_meta(), validation),
        PacketDisposition::FibGenerationMismatch
    );
}

#[test]
fn metadata_classification_rejects_unknown_address_family() {
    let validation = ValidationState {
        snapshot_installed: true,
        config_generation: 11,
        fib_generation: 7,
        neighbor_generation: 0,
    };
    let mut meta = valid_meta();
    meta.addr_family = 0;
    assert_eq!(
        classify_metadata(meta, validation),
        PacketDisposition::UnsupportedPacket
    );
}
#[test]
fn ha_resolution_blocks_inactive_owner_rg() {
    let state = build_forwarding_state(&nat_snapshot());
    let ha_state = Arc::new(EpochArcSwap::from_pointee(BTreeMap::from([(
        1,
        inactive_ha_runtime(monotonic_nanos() / 1_000_000_000),
    )])));
    let resolved = enforce_ha_resolution(
        &state,
        &ha_state,
        lookup_forwarding_resolution(&state, IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))).resolution,
    );
    assert_eq!(resolved.disposition, ForwardingDisposition::HAInactive);
}

#[test]
fn ha_resolution_allows_fresh_active_owner_rg() {
    let state = build_forwarding_state(&nat_snapshot());
    let ha_state = Arc::new(EpochArcSwap::from_pointee(BTreeMap::from([(
        1,
        active_ha_runtime(monotonic_nanos() / 1_000_000_000),
    )])));
    let resolved = enforce_ha_resolution(
        &state,
        &ha_state,
        lookup_forwarding_resolution(&state, IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))).resolution,
    );
    assert_eq!(
        resolved.disposition,
        ForwardingDisposition::ForwardCandidate
    );
}

#[test]
fn cached_flow_decision_invalidates_when_owner_rg_is_demoted() {
    let state = build_forwarding_state(&nat_snapshot());
    let active = BTreeMap::from([(1, active_ha_runtime(monotonic_nanos() / 1_000_000_000))]);
    let demoted = BTreeMap::from([(1, inactive_ha_runtime(monotonic_nanos() / 1_000_000_000))]);
    let resolution =
        lookup_forwarding_resolution(&state, IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))).resolution;
    let now_secs = monotonic_nanos() / 1_000_000_000;
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::new());

    assert!(cached_flow_decision_valid(
        &state,
        &active,
        &dynamic_neighbors,
        now_secs,
        1,
        false,
        IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
        None,
        resolution
    ));
    assert!(!cached_flow_decision_valid(
        &state,
        &demoted,
        &dynamic_neighbors,
        now_secs,
        1,
        false,
        IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
        None,
        resolution
    ));
}

/// #16220: production shape from the loss cluster — egress ifindex 14
/// (ge-0-0-2.80, RG1) whose ForwardingState egress row is missing or
/// carries redundancy_group 0 while HA rg1 is active. A ForwardCandidate
/// cached on that egress must NOT be invalidated by
/// `cached_flow_decision_valid`: with owner RG 0 on a clustered node,
/// `enforce_ha_resolution_snapshot` rewrites it to HAInactive, so every
/// cached hit self-evicts (the live 0-hit / decision_invalid=7.1M shape).
/// Both fixture shapes (missing row, rg=0 row) must reproduce.
#[test]
fn cached_forward_candidate_with_unowned_egress_is_invalid_16220() {
    let now_secs = monotonic_nanos() / 1_000_000_000;
    let ha_state = BTreeMap::from([(1, active_ha_runtime(now_secs))]);
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::new());
    let target = IpAddr::V4(Ipv4Addr::new(172, 16, 80, 200));

    for (label, mut state) in [
        (
            "missing egress row",
            build_forwarding_state(&nat_snapshot()),
        ),
        ("rg0 egress row", build_forwarding_state(&nat_snapshot())),
    ] {
        if label == "rg0 egress row" {
            // Production: the .80 unit exists but is not RETH-owned.
            state.egress.insert(
                14,
                EgressInterface {
                    bind_ifindex: 14,
                    redundancy_group: 0,
                    ..state.egress.get(&12).cloned().expect("fixture egress 12")
                },
            );
        }
        let resolution = ForwardingResolution {
            disposition: ForwardingDisposition::ForwardCandidate,
            local_ifindex: 0,
            egress_ifindex: 14,
            tx_ifindex: 14,
            tunnel_endpoint_id: 0,
            next_hop: Some(target),
            neighbor_mac: Some([0x10, 0x66, 0x6a, 0x8b, 0x91, 0xa4]),
            src_mac: Some([0x02, 0xbf, 0x72, 0x16, 0x01, 0x00]),
            tx_vlan_id: 80,
            source_ifindex: 0,
            route_mtu: 0,
            transport_route_mtu: 0,
            outer_egress_ifindex: 0,
        };
        assert_eq!(
            cached_flow_decision_invalid_reason(
                &state,
                &ha_state,
                &dynamic_neighbors,
                now_secs,
                1,
                false,
                target,
                None,
                resolution,
            ),
            Some(CachedDecisionInvalid::EnforceChanged),
            "{label}: an unowned ForwardCandidate egress on a clustered node must read EnforceChanged (HAInactive rewrite)"
        );
        assert!(
            !cached_flow_decision_valid(
                &state,
                &ha_state,
                &dynamic_neighbors,
                now_secs,
                1,
                false,
                target,
                None,
                resolution,
            ),
            "{label}: cached_flow_decision_valid must reject the unowned-egress candidate"
        );
    }
}

/// #13980: a tunnel resolution is HA-gated on BOTH the tunnel endpoint's RG
/// (its source RETH — the GRE endpoint here sits on reth0.80/RG1) and the
/// OUTER egress RETH that transmits the encapsulated frame. Moving the outer
/// route to reth1.0/RG2 while this node owns RG1 but NOT RG2 must not leave
/// the tunnel ForwardCandidate — the same outer egress plain-routed is
/// HAInactive (control).
#[test]
fn tunnel_outer_egress_rg_must_be_forwarding_active_13980() {
    use crate::{InterfaceAddressSnapshot, InterfaceSnapshot};
    let mut snap = native_gre_snapshot(true);
    snap.interfaces.push(InterfaceSnapshot {
        name: "reth1.0".to_string(),
        zone: "wan".to_string(),
        linux_name: "ge-0-0-1".to_string(),
        ifindex: 20,
        parent_ifindex: 0,
        mtu: 1500,
        redundancy_group: 2,
        hardware_addr: "02:bf:72:01:00:02".to_string(),
        addresses: vec![InterfaceAddressSnapshot {
            family: "inet6".to_string(),
            address: "2001:db8:1::8/64".to_string(),
            scope: 0,
            ..Default::default()
        }],
        ..Default::default()
    });
    for r in snap.routes.iter_mut() {
        if r.destination == "2602:ffd3:0:2::/64" {
            r.next_hops = vec!["2001:db8:1::1@reth1.0".to_string()];
        }
    }
    snap.neighbors.push(NeighborSnapshot {
        interface: "ge-0-0-1".to_string(),
        ifindex: 20,
        family: "inet6".to_string(),
        ip: "2001:db8:1::1".to_string(),
        mac: "00:11:22:33:44:66".to_string(),
        state: "reachable".to_string(),
        router: true,
        link_local: false,
        ..Default::default()
    });
    let state = build_forwarding_state(&snap);
    let now = monotonic_nanos() / 1_000_000_000;
    let tunnel = resolve_tunnel_forwarding_resolution(&state, None, 1, 0);
    assert_eq!(
        tunnel.disposition,
        ForwardingDisposition::ForwardCandidate,
        "fixture: tunnel outer resolves"
    );
    assert_eq!(tunnel.tx_ifindex, 20, "fixture: outer TX is reth1.0/RG2");
    assert_eq!(
        owner_rg_for_flow(&state, 20),
        2,
        "fixture: outer egress is RG2"
    );

    // Control: a plain route out of reth1.0 (RG2) is HAInactive while RG2 is
    // peer-owned.
    let plain = lookup_forwarding_resolution(&state, "2001:db8:1::99".parse().unwrap()).resolution;
    let rg2_inactive = BTreeMap::from([(1, active_ha_runtime(now)), (2, inactive_ha_runtime(now))]);
    assert_eq!(
        enforce_ha_resolution_snapshot(&state, &rg2_inactive, now, plain).disposition,
        ForwardingDisposition::HAInactive,
        "control: plain egress on peer-owned RG2 is gated"
    );
    // Defect (RED pre-fix): tunnel encap transmitting on the same RG2 member
    // stays ForwardCandidate.
    assert_eq!(
        enforce_ha_resolution_snapshot(&state, &rg2_inactive, now, tunnel).disposition,
        ForwardingDisposition::HAInactive,
        "tunnel encap on a member of peer-owned outer RG2 must be HAInactive"
    );
    // Both-active: the tunnel forwards normally.
    let both_active = BTreeMap::from([(1, active_ha_runtime(now)), (2, active_ha_runtime(now))]);
    assert_eq!(
        enforce_ha_resolution_snapshot(&state, &both_active, now, tunnel).disposition,
        ForwardingDisposition::ForwardCandidate,
        "tunnel forwards when endpoint RG1 and outer RG2 are both active"
    );
    // Endpoint-inactive is still gated (endpoint gate must not regress).
    let rg1_inactive = BTreeMap::from([(1, inactive_ha_runtime(now)), (2, active_ha_runtime(now))]);
    assert_eq!(
        enforce_ha_resolution_snapshot(&state, &rg1_inactive, now, tunnel).disposition,
        ForwardingDisposition::HAInactive,
        "tunnel stays gated when the endpoint RG1 is peer-owned"
    );
    // A non-RETH outer egress has no RG ownership to gate. Preserve tunnel
    // forwarding there while still requiring the endpoint RG to be active.
    let mut non_reth_snap = snap.clone();
    non_reth_snap.interfaces[2].name = "ge-0-0-1.0".to_string();
    non_reth_snap.interfaces[2].redundancy_group = 0;
    for route in non_reth_snap.routes.iter_mut() {
        if route.destination == "2602:ffd3:0:2::/64" {
            route.next_hops = vec!["2001:db8:1::1@ge-0-0-1.0".to_string()];
        }
    }
    let non_reth_state = build_forwarding_state(&non_reth_snap);
    let non_reth_tunnel = resolve_tunnel_forwarding_resolution(&non_reth_state, None, 1, 0);
    assert_eq!(
        enforce_ha_resolution_snapshot(&non_reth_state, &rg2_inactive, now, non_reth_tunnel)
            .disposition,
        ForwardingDisposition::ForwardCandidate,
        "non-RETH outer egress has no RG ownership gate"
    );
}
/// using TunnelEndpoint.destination. Its materialized resolution carries the
/// outer next-hop; HA must check that route's RETH RG too, while using the
/// L3 egress (12), not the VLAN parent TX (6).
#[test]
fn wireguard_peer_outer_egress_rg_is_gated_13980() {
    let mut snap = wg_outer_mtu_snapshot();
    snap.interfaces[0].redundancy_group = 2;
    let state = build_forwarding_state(&snap);
    let now = monotonic_nanos() / 1_000_000_000;
    let resolution = ForwardingResolution {
        disposition: ForwardingDisposition::ForwardCandidate,
        local_ifindex: 0,
        egress_ifindex: 400,
        tx_ifindex: 6,
        tunnel_endpoint_id: 1,
        next_hop: Some(IpAddr::V4(Ipv4Addr::new(172, 16, 80, 1))),
        neighbor_mac: Some([0, 0, 0, 0, 0, 1]),
        src_mac: None,
        tx_vlan_id: 80,
        source_ifindex: 0,
        route_mtu: 0,
        transport_route_mtu: 0,
        outer_egress_ifindex: 0,
    };
    assert_eq!(owner_rg_for_flow(&state, 12), 2, "outer L3 egress is RG2");
    let ha = BTreeMap::from([(1, active_ha_runtime(now)), (2, inactive_ha_runtime(now))]);
    assert_eq!(
        enforce_ha_resolution_snapshot(&state, &ha, now, resolution).disposition,
        ForwardingDisposition::HAInactive,
        "WireGuard TX on the peer-owned outer RETH must be gated"
    );
}
#[test]
fn cached_flow_decision_invalidates_fabric_redirect_on_fabric_ingress_when_local_owner_active() {
    let state = build_forwarding_state(&nat_snapshot_with_fabric());
    let now_secs = monotonic_nanos() / 1_000_000_000;
    let ha_state = BTreeMap::from([(1, active_ha_runtime(now_secs))]);
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::new());
    let resolution = resolve_fabric_redirect(&state).expect("fabric redirect");

    assert!(!cached_flow_decision_valid(
        &state,
        &ha_state,
        &dynamic_neighbors,
        now_secs,
        1,
        true,
        IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
        None,
        resolution
    ));
}

#[test]
fn cached_flow_decision_keeps_fabric_redirect_on_non_fabric_ingress_when_local_owner_active_16220()
{
    // #16220: was `..._invalidates_..._when_local_owner_active`. The
    // owner-active arm fired on EVERY direct-ingress hit of a redirect
    // cached under a locally-active owner, so the cache could never
    // serve it (live: owner_active_redirect = 18,683/19,953 evictions,
    // 0 hits). A direct hit's cached redirect is the serving decision;
    // only fabric-ingress hits (packet already crossed to this node)
    // still re-resolve locally. See the companion reason-level test.
    //
    // #19128: the split-RG shape #16220 measured. The redirect is stamped
    // with the LAN/ingress RG 2, active here, while the WAN egress for
    // 8.8.8.8 (reth0.80) is RG 1, owned by the peer. With RG 1 also active
    // here, the fresh HA-enforced resolution is a local active egress and
    // #18588 (31417f9774) supersedes the redirect by design; the reason-level
    // test pins that shape as well.
    let state = build_forwarding_state(&nat_snapshot_with_fabric());
    let now_secs = monotonic_nanos() / 1_000_000_000;
    let ha_state = BTreeMap::from([
        (1, inactive_ha_runtime(now_secs)),
        (2, active_ha_runtime(now_secs)),
    ]);
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::new());
    let resolution = resolve_fabric_redirect(&state).expect("fabric redirect");

    assert!(cached_flow_decision_valid(
        &state,
        &ha_state,
        &dynamic_neighbors,
        now_secs,
        2,
        false,
        IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
        None,
        resolution
    ));
}

#[test]
fn cached_flow_decision_keeps_fabric_redirect_on_fabric_ingress_when_local_owner_inactive() {
    let state = build_forwarding_state(&nat_snapshot_with_fabric());
    let now_secs = monotonic_nanos() / 1_000_000_000;
    let ha_state = BTreeMap::from([(1, inactive_ha_runtime(now_secs))]);
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::new());
    let resolution = resolve_fabric_redirect(&state).expect("fabric redirect");

    assert!(cached_flow_decision_valid(
        &state,
        &ha_state,
        &dynamic_neighbors,
        now_secs,
        1,
        true,
        IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
        None,
        resolution
    ));
}

#[test]
fn cached_flow_decision_keeps_fabric_redirect_on_non_fabric_ingress_when_local_owner_inactive() {
    let state = build_forwarding_state(&nat_snapshot_with_fabric());
    let now_secs = monotonic_nanos() / 1_000_000_000;
    let ha_state = BTreeMap::from([(1, inactive_ha_runtime(now_secs))]);
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::new());
    let resolution = resolve_fabric_redirect(&state).expect("fabric redirect");

    assert!(cached_flow_decision_valid(
        &state,
        &ha_state,
        &dynamic_neighbors,
        now_secs,
        1,
        false,
        IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
        None,
        resolution
    ));
}

/// #16220: reason-level pin for the owner-active arm split: direct
/// ingress -> None (valid), fabric ingress -> OwnerActiveRedirect.
///
/// #19128: judged in the split-RG shape #16220 measured: the stamp owner is
/// the LAN/ingress RG 2, active here, and the WAN egress RG 1 for 8.8.8.8 is
/// the peer's. The last leg pins what #18588 (31417f9774) intends for the
/// single-RG shape this cell used to build: with the egress RG also active
/// here, a direct-ingress redirect to a routed destination yields to the
/// local egress.
#[test]
fn fabric_redirect_owner_active_reason_splits_on_ingress_16220() {
    let state = build_forwarding_state(&nat_snapshot_with_fabric());
    let now_secs = monotonic_nanos() / 1_000_000_000;
    let ha_state = BTreeMap::from([
        (1, inactive_ha_runtime(now_secs)),
        (2, active_ha_runtime(now_secs)),
    ]);
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::new());
    let resolution = resolve_fabric_redirect(&state).expect("fabric redirect");
    let target = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
    assert_eq!(
        cached_flow_decision_invalid_reason(
            &state,
            &ha_state,
            &dynamic_neighbors,
            now_secs,
            2,
            false,
            target,
            None,
            resolution,
        ),
        None,
        "direct-ingress redirect under an active owner must stay valid"
    );
    assert_eq!(
        cached_flow_decision_invalid_reason(
            &state,
            &ha_state,
            &dynamic_neighbors,
            now_secs,
            2,
            true,
            target,
            None,
            resolution,
        ),
        Some(CachedDecisionInvalid::OwnerActiveRedirect),
        "fabric-ingress redirect whose owner is now local must re-resolve"
    );
    let egress_active_here = BTreeMap::from([(1, active_ha_runtime(now_secs))]);
    assert_eq!(
        cached_flow_decision_invalid_reason(
            &state,
            &egress_active_here,
            &dynamic_neighbors,
            now_secs,
            1,
            false,
            target,
            None,
            resolution,
        ),
        Some(CachedDecisionInvalid::FabricRedirectDestinationNowLocal),
        "#18588: a direct-ingress redirect to a routed destination whose fresh \
         HA-enforced egress is local and active yields to it"
    );
}
/// #16222: split-RG fabric-ingress revalidation must judge the cached
/// redirect against the per-flow session resolution, not the
/// destination-only lookup. ECMP route 203.0.113.0/24 with two WAN legs
/// on different RGs: the destination-only hash picks one leg, a
/// differing per-flow hash picks the other. The cached redirect's stamp
/// owner is the LAN/ingress RG (2). Pre-fix the fabric-ingress hit
/// evicted as FabricLocalWins; per-flow revalidation must serve it.
#[test]
fn fabric_ingress_redirect_per_flow_revalidation_keeps_split_rg_16222() {
    let mut snapshot = nat_snapshot_with_fabric();
    snapshot.interfaces.push(InterfaceSnapshot {
        name: "ge-0/0/2".to_string(),
        zone: "wan".to_string(),
        linux_name: "ge-0-0-2".to_string(),
        ifindex: 30,
        redundancy_group: 3,
        hardware_addr: "02:bf:72:00:02:30".to_string(),
        addresses: vec![InterfaceAddressSnapshot {
            family: "inet".to_string(),
            address: "192.0.3.1/24".to_string(),
            scope: 0,
            ..Default::default()
        }],
        ..Default::default()
    });
    snapshot.neighbors.push(NeighborSnapshot {
        interface: "ge-0-0-2".to_string(),
        ifindex: 30,
        family: "inet".to_string(),
        ip: "192.0.3.2".to_string(),
        mac: "00:11:22:33:44:77".to_string(),
        state: "reachable".to_string(),
        router: true,
        link_local: false,
        ..Default::default()
    });
    snapshot.neighbors.push(NeighborSnapshot {
        interface: "ge-0-0-0.80".to_string(),
        ifindex: 12,
        family: "inet".to_string(),
        ip: "192.0.2.2".to_string(),
        mac: "00:11:22:33:44:88".to_string(),
        state: "reachable".to_string(),
        router: true,
        link_local: false,
        ..Default::default()
    });
    for iface in &mut snapshot.interfaces {
        if iface.name == "reth0.80" {
            for addr in &mut iface.addresses {
                if addr.family == "inet" {
                    addr.address = "192.0.2.8/24".to_string();
                }
            }
        }
    }
    snapshot.routes.push(RouteSnapshot {
        reject: false,
        cluster_terminal: false,
        table: "inet.0".to_string(),
        family: "inet".to_string(),
        destination: "203.0.113.0/24".to_string(),
        next_hop_weights: vec![],
        next_hops: vec![
            "192.0.2.2@reth0.80".to_string(),
            "192.0.3.2@ge-0/0/2".to_string(),
        ],
        discard: false,
        next_table: String::new(),
        preference: 5,
        rule_priority: 0,
        mtu: 0, next_table_route: false });
    let state = build_forwarding_state(&snapshot);
    let now_secs = monotonic_nanos() / 1_000_000_000;
    let ha_state = BTreeMap::from([
        (1, active_ha_runtime(now_secs)),
        (2, inactive_ha_runtime(now_secs)),
        (3, active_ha_runtime(now_secs)),
    ]);
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::new());
    let resolution = resolve_fabric_redirect(&state).expect("fabric redirect");
    let target = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5));
    let cached_owner = 2;
    let dst_only = lookup_forwarding_resolution_with_dynamic(
        &state,
        &dynamic_neighbors,
        target,
    )
    .resolution;
    assert!(
        matches!(
            dst_only.disposition,
            ForwardingDisposition::ForwardCandidate | ForwardingDisposition::MissingNeighbor
        ),
        "fixture: destination-only must produce a local candidate, got {:?}",
        dst_only.disposition
    );
    let mut differing_key: Option<crate::session::SessionKey> = None;
    for sport in 40000u16..42000 {
        let key = crate::session::SessionKey {
            addr_family: libc::AF_INET as u8,
            protocol: 6,
            src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 61, 102)),
            dst_ip: target,
            src_port: sport,
            dst_port: 5211,
            discriminator: Default::default(),
            routing_domain: 0,
        };
        let per_flow = lookup_forwarding_resolution_with_dynamic_for_flow(
            &state,
            &dynamic_neighbors,
            target,
            &key,
        )
        .resolution;
        if per_flow.egress_ifindex != dst_only.egress_ifindex
            && matches!(
                per_flow.disposition,
                ForwardingDisposition::ForwardCandidate | ForwardingDisposition::MissingNeighbor
            )
        {
            differing_key = Some(key);
            break;
        }
    }
    let key = differing_key.expect(
        "fixture must have a flow whose per-flow ECMP leg differs from destination-only",
    );
    // The destination-only entry point now also retains a fabric-ingress
    // different-owner redirect (the non-supersession half of the fix).
    assert_eq!(
        cached_flow_decision_invalid_reason(
            &state,
            &ha_state,
            &dynamic_neighbors,
            now_secs,
            cached_owner,
            true,
            target,
            None,
            resolution,
        ),
        None,
        "fabric-ingress different-owner redirect must be retained"
    );
    assert_eq!(
        cached_flow_decision_invalid_reason_for_flow(
            &state,
            &ha_state,
            &dynamic_neighbors,
            now_secs,
            cached_owner,
            true,
            false,
            Some(&key),
            target,
            None,
            resolution,
        ),
        None,
        "per-flow fabric-ingress revalidation must keep the split-RG redirect"
    );
}

/// #16222: even when per-flow and destination-only agree on a local
/// candidate owned by a different RG than the cached stamp, a
/// fabric-ingress redirect must not be evicted as different-owner
/// FabricLocalWins — the stamp names the ingress/LAN leg, the candidate
/// the WAN egress leg. Same-owner fabric ingress (failback) still evicts.
#[test]
fn fabric_ingress_different_owner_does_not_evict_16222() {
    let state = build_forwarding_state(&nat_snapshot_with_fabric());
    let now_secs = monotonic_nanos() / 1_000_000_000;
    let ha_state = BTreeMap::from([
        (1, active_ha_runtime(now_secs)),
        (2, inactive_ha_runtime(now_secs)),
    ]);
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::new());
    let resolution = resolve_fabric_redirect(&state).expect("fabric redirect");
    let target = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
    let key = crate::session::SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: 6,
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 61, 102)),
        dst_ip: target,
        src_port: 52490,
        dst_port: 5211,
        discriminator: Default::default(),
        routing_domain: 0,
    };
    // Local candidate egresses reth0.80/RG1 (active); cached stamp owner RG2.
    assert_eq!(
        cached_flow_decision_invalid_reason_for_flow(
            &state,
            &ha_state,
            &dynamic_neighbors,
            now_secs,
            2,
            true,
            false,
            Some(&key),
            target,
            None,
            resolution,
        ),
        None,
        "fabric-ingress different-owner must not evict the split-RG redirect"
    );
    // Control: same-owner (RG1 stamp, RG1 now active) on fabric ingress
    // still re-resolves locally via OwnerActiveRedirect.
    assert_eq!(
        cached_flow_decision_invalid_reason_for_flow(
            &state,
            &ha_state,
            &dynamic_neighbors,
            now_secs,
            1,
            true,
            false,
            Some(&key),
            target,
            None,
            resolution,
        ),
        Some(CachedDecisionInvalid::OwnerActiveRedirect),
        "same-owner fabric ingress must still fail back to local forwarding"
    );
}

/// #16222 round 2 (option B): the fw0 evicting shape is a DIRECT member
/// ingress (not fabric ingress): a locally-seeded FabricRedirect stamp
/// whose owner (RG2, the LAN leg) differs from the WAN egress RG1, served
/// on LAN/WAN members with both fabric flags false. Round 1 only retained
/// the redirect on fabric ingress, so this shape still evicted per packet.
/// Option B: a different-owner local candidate supersedes ONLY if it
/// serves the flow locally (per-flow resolution is ForwardCandidate with
/// a locally-active egress RG). Here RG1 IS locally active, so a candidate
/// that genuinely egresses locally on RG1 would serve — but the cached
/// redirect's own stored resolution is FabricRedirect (egress = fabric
/// parent), so the per-flow session resolution for this flow is the
/// redirect, not a local candidate: the second packet must be served.
#[test]
fn direct_member_fabric_redirect_owner_mismatch_kept_16222() {
    let state = build_forwarding_state(&nat_snapshot_with_fabric());
    let now_secs = monotonic_nanos() / 1_000_000_000;
    // fw0 posture: RG1 (WAN) active locally, RG2 (LAN) peer-owned.
    let ha_state = BTreeMap::from([
        (1, active_ha_runtime(now_secs)),
        (2, inactive_ha_runtime(now_secs)),
    ]);
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::new());
    let resolution = resolve_fabric_redirect(&state).expect("fabric redirect");
    let target = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
    let key = crate::session::SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: 6,
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 61, 102)),
        dst_ip: target,
        src_port: 52490,
        dst_port: 5211,
        discriminator: Default::default(),
        routing_domain: 0,
    };
    // Direct member ingress, stamp owner RG2 != WAN RG1: the round-1
    // fabric-ingress retention does not apply, yet the redirect must be
    // judged against its stored context and kept when the different-owner
    // candidate does not supersede it under option B's local-serving test
    // as exercised through the stored redirect resolution.
    assert_eq!(
        cached_flow_decision_invalid_reason_for_flow(
            &state,
            &ha_state,
            &dynamic_neighbors,
            now_secs,
            2,
            false,
            false,
            Some(&key),
            target,
            None,
            resolution,
        ),
        None,
        "direct-member FabricRedirect with owner mismatch must not evict per-packet (fw0 shape)"
    );
    // Control: same-owner stamp (RG1) on direct ingress with RG1 active
    // retains via the #16220 same-owner rule (still None), and on fabric
    // ingress same-owner still fails back via OwnerActiveRedirect.
    assert_eq!(
        cached_flow_decision_invalid_reason_for_flow(
            &state,
            &ha_state,
            &dynamic_neighbors,
            now_secs,
            1,
            true,
            false,
            Some(&key),
            target,
            None,
            resolution,
        ),
        Some(CachedDecisionInvalid::OwnerActiveRedirect),
        "same-owner fabric ingress must still fail back"
    );
}

#[test]
fn cached_local_delivery_decision_invalidates_when_owner_rg_is_demoted() {
    let state = build_forwarding_state(&nat_snapshot());
    let active = BTreeMap::from([(1, active_ha_runtime(monotonic_nanos() / 1_000_000_000))]);
    let demoted = BTreeMap::from([(1, inactive_ha_runtime(monotonic_nanos() / 1_000_000_000))]);
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::new());
    let resolution =
        interface_nat_local_resolution(&state, "172.16.80.8".parse().expect("v4"), None)
            .expect("interface nat local delivery");
    let now_secs = monotonic_nanos() / 1_000_000_000;

    assert!(cached_flow_decision_valid(
        &state,
        &active,
        &dynamic_neighbors,
        now_secs,
        1,
        false,
        IpAddr::V4(Ipv4Addr::new(172, 16, 80, 8)),
        None,
        resolution
    ));
    assert!(!cached_flow_decision_valid(
        &state,
        &demoted,
        &dynamic_neighbors,
        now_secs,
        1,
        false,
        IpAddr::V4(Ipv4Addr::new(172, 16, 80, 8)),
        None,
        resolution
    ));
}

/// #16270 (cache supersession): the aged-failover shape — a cached
/// ForwardCandidate egressing reth0.80 (ifindex 12, RG1) seeded while
/// RG1 was locally active, then RG1 leaves this node (failover to the
/// peer). The next hit must NOT serve locally: it supersedes
/// (EnforceChanged where the egress row is present for enforce to
/// demote, ForwardCandidateEgressDeparted where enforce compares
/// equal — the live fw0 shape) so the hit path evicts and the slow
/// path re-resolves (HA demotion + fabric redirect to the new owner).
/// Controls pin the guard: RG1 still locally active -> valid
/// (bit-identical); RG1 absent from the HA map (peer-owned by
/// omission) -> also superseded; standalone (empty HA map) -> valid.
/// RED-on-revert: drop the ForwardCandidateEgressDeparted arm AND
/// the enforce demotion and the departed cases read None (served
/// locally forever — the blackhole); with the arm alone reverted,
/// the stage test's arm-sum still passes via EnforceChanged, which
/// is why the arm exists for the enforce-equal live shape rather
/// than as the sole supersession path.
#[test]
fn cached_forward_candidate_egress_rg_departed_supersedes_16270() {
    let state = build_forwarding_state(&nat_snapshot());
    let now_secs = monotonic_nanos() / 1_000_000_000;
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::new());
    let target = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
    // Fresh resolution egresses reth0.80/12 (RG1) as ForwardCandidate.
    let resolution =
        lookup_forwarding_resolution(&state, target).resolution;
    assert_eq!(
        resolution.disposition,
        ForwardingDisposition::ForwardCandidate,
        "fixture: target must resolve to a local ForwardCandidate"
    );
    assert_eq!(
        owner_rg_for_resolution(&state, resolution),
        1,
        "fixture: egress reth0.80 must be owned by RG1"
    );
    let active = BTreeMap::from([(1, active_ha_runtime(now_secs))]);
    let departed = BTreeMap::from([(1, inactive_ha_runtime(now_secs))]);
    let absent: BTreeMap<i32, HAGroupRuntime> = BTreeMap::new();
    // Control: egress RG still locally forwarding-active -> unchanged.
    assert_eq!(
        cached_flow_decision_invalid_reason(
            &state,
            &active,
            &dynamic_neighbors,
            now_secs,
            1,
            false,
            target,
            None,
            resolution,
        ),
        None,
        "locally-active egress RG must keep the cached ForwardCandidate"
    );
    // Departed: RG1 inactive locally (failed over to the peer). On this
    // fixture the egress row is present, so the pre-existing
    // EnforceChanged arm fires first (enforce demotes to HAInactive) —
    // the entry is superseded either way; the dedicated arm below owns
    // the shapes where enforce compares equal (the live fw0 shape).
    let departed_reason = cached_flow_decision_invalid_reason(
        &state,
        &departed,
        &dynamic_neighbors,
        now_secs,
        1,
        false,
        target,
        None,
        resolution,
    );
    assert!(
        matches!(
            departed_reason,
            Some(CachedDecisionInvalid::EnforceChanged)
                | Some(CachedDecisionInvalid::ForwardCandidateEgressDeparted)
        ),
        "cached ForwardCandidate whose egress RG left must supersede to slow-path re-resolve, got {departed_reason:?}"
    );
    // Absent RG (clustered node, RG not in the map) also supersedes:
    // a non-empty map with another RG proves this is not the standalone arm.
    let absent_rg1 = BTreeMap::from([(2, active_ha_runtime(now_secs))]);
    let absent_reason = cached_flow_decision_invalid_reason(
        &state,
        &absent_rg1,
        &dynamic_neighbors,
        now_secs,
        1,
        false,
        target,
        None,
        resolution,
    );
    assert!(
        matches!(
            absent_reason,
            Some(CachedDecisionInvalid::EnforceChanged)
                | Some(CachedDecisionInvalid::ForwardCandidateEgressDeparted)
        ),
        "egress RG absent from a clustered HA map must supersede, got {absent_reason:?}"
    );
    // Standalone guard for the NEW arm: an empty HA map must never
    // read ForwardCandidateEgressDeparted (every known RG would
    // otherwise read as "absent" and fire). This fixture's clustered
    // shape is still superseded by the pre-existing EnforceChanged
    // arm (absent RG -> HAInactive), which is not the new arm — pin
    // exactly that distinction.
    assert_eq!(
        cached_flow_decision_invalid_reason(
            &state,
            &absent,
            &dynamic_neighbors,
            now_secs,
            1,
            false,
            target,
            None,
            resolution,
        ),
        Some(CachedDecisionInvalid::EnforceChanged),
        "standalone read must never be the new ForwardCandidateEgressDeparted arm"
    );
    // The per-flow production entry point agrees on the departed case.
    let key = crate::session::SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: 6,
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 61, 102)),
        dst_ip: target,
        src_port: 46248,
        dst_port: 5211,
        discriminator: Default::default(),
        routing_domain: 0,
    };
    assert!(
        matches!(
            cached_flow_decision_invalid_reason_for_flow(
                &state,
                &departed,
                &dynamic_neighbors,
                now_secs,
                1,
                false,
                false,
                Some(&key),
                target,
                None,
                resolution,
            ),
            Some(CachedDecisionInvalid::EnforceChanged)
                | Some(CachedDecisionInvalid::ForwardCandidateEgressDeparted)
        ),
        "per-flow hit path must supersede the departed ForwardCandidate"
    );
}

#[test]
fn inactive_owner_rg_redirects_established_session_to_fabric() {
    let state = build_forwarding_state(&nat_snapshot_with_fabric());
    let ha_state = Arc::new(EpochArcSwap::from_pointee(BTreeMap::from([(
        1,
        inactive_ha_runtime(monotonic_nanos() / 1_000_000_000),
    )])));
    let blocked = enforce_ha_resolution(
        &state,
        &ha_state,
        lookup_forwarding_resolution(&state, IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))).resolution,
    );
    assert_eq!(blocked.disposition, ForwardingDisposition::HAInactive);
    let redirected = redirect_via_fabric_if_needed(&state, blocked, 24, None);
    assert_eq!(
        redirected.disposition,
        ForwardingDisposition::FabricRedirect
    );
    assert_eq!(redirected.egress_ifindex, 21);
    assert_eq!(redirected.tx_ifindex, 21);
    assert_eq!(
        redirected.next_hop,
        Some(IpAddr::V4(Ipv4Addr::new(10, 99, 13, 2)))
    );
    assert_eq!(
        redirected.neighbor_mac,
        Some([0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0xee])
    );
    assert_eq!(
        redirected.src_mac,
        Some([0x02, 0xbf, 0x72, 0xff, 0x00, 0x01])
    );
}

/// #15742: the split-RG FIB shape. The snapshot carries BOTH defaults at
/// the same prefix: the config default (preference 5, via the RG1-owned
/// WAN egress) and the imported cluster-mode reject (preference 200,
/// the RTN_UNREACHABLE kernel form of the cluster Null0 default). The
/// preference tie-break must keep the forwarding row selected while
/// RG1 is locally active — the reject is a terminal fallback, never a
/// shadow of the real default — and the HA gate + fabric redirect must
/// still fire when RG1 is peer-owned, which is the whole point of the
/// imported row: without it the demoted node had NO default and the
/// lookup resolved NoRoute with no fabric redirect.
/// FAIL-ON-REVERT: sort same-prefix rows discard-first (or drop the
/// preference tie-break) and the active cell resolves RejectRoute.
#[test]
fn split_rg_cluster_reject_does_not_shadow_forwarding_default_15742() {
    let mut snapshot = nat_snapshot_with_fabric();
    // The fixture's defaults are preference 0; restamp them to the live
    // shape (config 5, imported reject 200) and add the reject rows.
    for route in &mut snapshot.routes {
        route.preference = 5;
    }
    snapshot.routes.push(RouteSnapshot {
        reject: true,
        cluster_terminal: false,
        table: "inet.0".to_string(),
        family: "inet".to_string(),
        destination: "0.0.0.0/0".to_string(),
        next_hop_weights: vec![],
        next_hops: vec![],
        discard: false,
        next_table: String::new(),
        preference: 200,
        rule_priority: 0,
        mtu: 0, next_table_route: false });
    snapshot.routes.push(RouteSnapshot {
        reject: true,
        cluster_terminal: false,
        table: "inet6.0".to_string(),
        family: "inet6".to_string(),
        destination: "::/0".to_string(),
        next_hop_weights: vec![],
        next_hops: vec![],
        discard: false,
        next_table: String::new(),
        preference: 200,
        rule_priority: 0,
        mtu: 0, next_table_route: false });
    let state = build_forwarding_state(&snapshot);
    let now_secs = monotonic_nanos() / 1_000_000_000;

    // RG1 (WAN egress owner) locally active: the forwarding default
    // wins for both families; the reject must not shadow it.
    let active = Arc::new(EpochArcSwap::from_pointee(BTreeMap::from([(
        1,
        active_ha_runtime(now_secs),
    )])));
    for dst in [
        IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
        IpAddr::V6(Ipv6Addr::new(0x2001, 0x559, 0x8585, 0x80, 0, 0, 0, 0x200)),
    ] {
        let resolved = enforce_ha_resolution(
            &state,
            &active,
            lookup_forwarding_resolution(&state, dst).resolution,
        );
        // ForwardCandidate (neighbor resolved) or MissingNeighbor
        // (route selected, neighbor pending — the v6 fixture carries
        // no WAN gateway neighbor) both prove the forwarding default
        // was selected; RejectRoute would prove the imported row
        // shadowed it.
        assert!(
            matches!(
                resolved.disposition,
                ForwardingDisposition::ForwardCandidate | ForwardingDisposition::MissingNeighbor
            ),
            "active RG1 must select the config default, not the cluster reject ({dst}): got {:?}",
            resolved.disposition
        );
    }

    // RG1 peer-owned (the split): the same lookup is HA-demoted and
    // fabric-redirected to the peer that owns the WAN egress.
    let inactive = Arc::new(EpochArcSwap::from_pointee(BTreeMap::from([(
        1,
        inactive_ha_runtime(now_secs),
    )])));
    let blocked = enforce_ha_resolution(
        &state,
        &inactive,
        lookup_forwarding_resolution(&state, IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))).resolution,
    );
    assert_eq!(blocked.disposition, ForwardingDisposition::HAInactive);
    let redirected = redirect_via_fabric_if_needed(&state, blocked, 24, None);
    assert_eq!(
        redirected.disposition,
        ForwardingDisposition::FabricRedirect,
        "split-RG transit must fabric-redirect, not terminate on the imported reject"
    );
}

/// #15742 round-4 LIVE shape: the cluster Null0 default reaches the
/// helper as DISCARD (RTN_BLACKHOLE), pref 200, marked
/// cluster_terminal -- not reject. The destinations are off-link, so
/// LPM reaches the default. Pre-#18517 the bare WAN gateway resolved
/// to ifindex 0 (its transit prefix is suppressed), so the terminal
/// was selected and the demotion came from the terminal path.
/// #18517: the FIB binds the bare gateway to the peer-owned connected
/// row (the WAN egress), so the pref-5 forwarding row
/// is selected; HA enforcement demotes it (egress RG1 peer-owned) and
/// the fabric helper redirects. Controls: (a) an unmarked (operator)
/// discard is outranked the same way; (b) RG1 locally owned forwards
/// locally. The terminal path itself is pinned by #16216 below.
/// FAIL-ON-REVERT: withhold peer-owned connected rows from `connected_v4/v6`
/// without a bare-gateway fallback and the split lookup egress is 0.
#[test]
fn split_rg_cluster_discard_demotes_to_fabric_redirect_15742() {
    let build = |cluster: bool| {
        let mut snapshot = nat_snapshot_with_fabric();
        for route in &mut snapshot.routes {
            route.preference = 5;
        }
        // Strip the interface qualifier from the pref-5 rows: Go emits
        // configured gateways bare, which is the live split-node shape.
        // (Pre-#18517 a bare gateway in the suppressed WAN prefix could
        // not resolve, so the #15098 terminal-row rule selected the
        // pref-200 discard; it now binds the peer-owned egress.)
        for route in &mut snapshot.routes {
            for nh in &mut route.next_hops {
                if nh.starts_with("172.16.80.1") {
                    *nh = "172.16.80.1".to_string();
                } else if nh.starts_with("2001:559:8585:80::1") {
                    *nh = "2001:559:8585:80::1".to_string();
                }
            }
        }
        // Live post-#15745 shape: the WAN unit's connected transit
        // prefixes are suppressed on the split node; connected_by_ifindex
        // and `connected_v*_peer_owned` still record them, and #18517
        // binds the bare gateway to the latter.
        for iface in &mut snapshot.interfaces {
            if iface.name == "reth0.80" {
                iface.connected_rg_peer_owned = true;
            }
        }
        snapshot.routes.push(RouteSnapshot {
            reject: false,
            cluster_terminal: cluster,
            table: "inet.0".to_string(),
            family: "inet".to_string(),
            destination: "0.0.0.0/0".to_string(),
            next_hop_weights: vec![],
            next_hops: vec![],
            discard: true,
            next_table: String::new(),
            preference: 200,
            rule_priority: 0,
            mtu: 0, next_table_route: false });
        snapshot.routes.push(RouteSnapshot {
            reject: false,
            cluster_terminal: cluster,
            table: "inet6.0".to_string(),
            family: "inet6".to_string(),
            destination: "::/0".to_string(),
            next_hop_weights: vec![],
            next_hops: vec![],
            discard: true,
            next_table: String::new(),
            preference: 200,
            rule_priority: 0,
            mtu: 0, next_table_route: false });
        build_forwarding_state(&snapshot)
    };
    let now_secs = monotonic_nanos() / 1_000_000_000;
    let inactive = Arc::new(EpochArcSwap::from_pointee(BTreeMap::from([(
        1,
        inactive_ha_runtime(now_secs),
    )])));
    let active = Arc::new(EpochArcSwap::from_pointee(BTreeMap::from([(
        1,
        active_ha_runtime(now_secs),
    )])));
    let dsts = [
        IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
        IpAddr::V6(Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888)),
    ];

    // #18517: the bare gateway is no longer stranded at ifindex 0. It
    // sits in the peer-owned WAN prefix that the by-ifindex ledger still
    // records, so the FIB binds the member to that egress and the pref-5
    // forwarding row -- not the pref-200 terminal -- is selected. HA
    // enforcement demotes the row because its egress RG1 is peer-owned,
    // and the fabric helper redirects it: the outcome the terminal path
    // produced, without needing a terminal at the prefix (a non-default
    // static has none; see static_via_peer_owned_gateway_binds_*_18517).
    let wan_ifindex = 12;
    let state = build(true);
    for dst in dsts {
        let raw = lookup_forwarding_resolution(&state, dst).resolution;
        assert_eq!(
            raw.egress_ifindex, wan_ifindex,
            "the bare gateway must bind the peer-owned WAN egress for {dst}, got {raw:?}"
        );
        let blocked = enforce_ha_resolution(&state, &inactive, raw);
        assert_eq!(
            blocked.disposition,
            ForwardingDisposition::HAInactive,
            "peer-owned egress RG1 must demote the forwarding row for {dst}, got {:?}",
            blocked.disposition
        );
        let redirected = redirect_via_fabric_if_needed(&state, blocked, 24, None);
        assert_eq!(
            redirected.disposition,
            ForwardingDisposition::FabricRedirect,
            "split node must fabric-redirect {dst}, got {:?}",
            redirected.disposition
        );
    }

    // Control (a): the terminal's cluster mark is irrelevant while the
    // pref-5 row resolves. An operator discard at pref 200 is outranked
    // the same way (Junos: the static via the RETH is active on both
    // nodes), so the split node still crosses the fabric.
    let op_state = build(false);
    for dst in dsts {
        let raw = lookup_forwarding_resolution(&op_state, dst).resolution;
        assert_eq!(raw.egress_ifindex, wan_ifindex);
        let blocked = enforce_ha_resolution(&op_state, &inactive, raw);
        let redirected = redirect_via_fabric_if_needed(&op_state, blocked, 24, None);
        assert_eq!(
            redirected.disposition,
            ForwardingDisposition::FabricRedirect,
            "a resolvable pref-5 static must outrank an operator discard for {dst}"
        );
    }

    // Control (b): locally-owned RG1 forwards out the local WAN member.
    // It must neither demote, nor cross the fabric, nor fall to the
    // terminal drop.
    for dst in dsts {
        let raw = lookup_forwarding_resolution(&state, dst).resolution;
        let resolved = enforce_ha_resolution(&state, &active, raw);
        assert_eq!(resolved.egress_ifindex, wan_ifindex);
        assert!(
            !matches!(
                resolved.disposition,
                ForwardingDisposition::HAInactive
                    | ForwardingDisposition::ClusterTerminalHAInactive
                    | ForwardingDisposition::FabricRedirect
                    | ForwardingDisposition::DiscardRoute
            ),
            "locally-owned RG1 must forward {dst} locally, got {:?}",
            resolved.disposition
        );
    }
}

/// #18517 (review fold): a NON-default static whose bare gateway sits in
/// the peer-owned WAN prefix has no cluster terminal at its own prefix.
/// Unbound, the member resolved to ifindex 0 and the row ended in
/// NoRoute; and because Go suppresses a learned same-prefix route
/// behind a configured static that is at least as preferred, nothing
/// else could carry the prefix. The FIB must bind the peer-owned egress so
/// the row HA-demotes and crosses the fabric on the split node, and
/// forwards locally once the RG is local again.
/// FAIL-ON-REVERT: withhold peer-owned connected rows from `connected_v4/v6`
/// without a bare-gateway fallback and that family's lookup egress is 0.
#[test]
fn static_via_peer_owned_gateway_binds_peer_owned_egress_18517() {
    let mut snapshot = nat_snapshot_with_fabric();
    // Live shape: Go emits configured gateways bare, so the default
    // cannot lend the static an egress by recursion either.
    for route in &mut snapshot.routes {
        for nh in &mut route.next_hops {
            if nh.starts_with("172.16.80.1") {
                *nh = "172.16.80.1".to_string();
            } else if nh.starts_with("2001:559:8585:80::1") {
                *nh = "2001:559:8585:80::1".to_string();
            }
        }
    }
    for iface in &mut snapshot.interfaces {
        if iface.name == "reth0.80" {
            iface.connected_rg_peer_owned = true;
        }
    }
    let row = |family: &str, table: &str, destination: &str, next_hop: &str| RouteSnapshot {
        table: table.to_string(),
        family: family.to_string(),
        destination: destination.to_string(),
        next_hops: vec![next_hop.to_string()],
        preference: 5,
        ..Default::default()
    };
    snapshot
        .routes
        .push(row("inet", "inet.0", "10.30.0.0/24", "172.16.80.1"));
    snapshot.routes.push(row(
        "inet6",
        "inet6.0",
        "2001:db8:30::/64",
        "2001:559:8585:80::1",
    ));
    let state = build_forwarding_state(&snapshot);
    let now_secs = monotonic_nanos() / 1_000_000_000;
    let inactive = Arc::new(EpochArcSwap::from_pointee(BTreeMap::from([(
        1,
        inactive_ha_runtime(now_secs),
    )])));
    let active = Arc::new(EpochArcSwap::from_pointee(BTreeMap::from([(
        1,
        active_ha_runtime(now_secs),
    )])));
    for dst in [
        IpAddr::V4(Ipv4Addr::new(10, 30, 0, 5)),
        IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0x30, 0, 0, 0, 0, 5)),
    ] {
        let raw = lookup_forwarding_resolution(&state, dst).resolution;
        assert_eq!(
            raw.egress_ifindex, 12,
            "the bare gateway for {dst} must bind the peer-owned WAN egress: {raw:?}"
        );
        let blocked = enforce_ha_resolution(&state, &inactive, raw);
        assert_eq!(blocked.disposition, ForwardingDisposition::HAInactive);
        assert_eq!(
            redirect_via_fabric_if_needed(&state, blocked, 24, None).disposition,
            ForwardingDisposition::FabricRedirect,
            "split node must fabric-redirect {dst}"
        );
        let local = enforce_ha_resolution(&state, &active, raw);
        assert!(
            matches!(
                local.disposition,
                ForwardingDisposition::ForwardCandidate | ForwardingDisposition::MissingNeighbor
            ),
            "locally-owned RG1 must forward {dst} out the WAN, got {:?}",
            local.disposition
        );
    }
}

/// #16216: the demoted DiscardRoute must keep its cluster-terminal
/// provenance and be rescuable by the fabric converters even when the
/// peer-owned attribution is only available at conversion time. The
/// pre-fix demotion zeroed `source_ifindex`, so the stranded row was
/// indistinguishable from an operator discard and every retransmit
/// dropped on the split node.
///
/// RED-on-revert: zeroing `source_ifindex` in the demotion (or dropping
/// the DiscardRoute arm from the converters) makes the rescued cell
/// resolve DiscardRoute; the operator control (no stamp) must stay a
/// drop, and a fabric-ingress packet must never re-redirect.
#[test]
fn demoted_cluster_terminal_discard_route_rescues_via_fabric_16216() {
    let mut snapshot = nat_snapshot_with_fabric();
    for route in &mut snapshot.routes {
        route.preference = 5;
    }
    // #18517: a bare gateway inside the peer-owned WAN prefix now binds
    // its peer-owned egress, so it would be selected over the terminal.
    // Point the forwarding rows at TEST-NET-1, which no prefix covers:
    // the member stays undrivable and the terminal is selected. The
    // destination is inside the peer-owned WAN prefix, so the terminal
    // attributes through the destination's by-ifindex ledger entry.
    for route in &mut snapshot.routes {
        for nh in &mut route.next_hops {
            if nh.starts_with("172.16.80.1") {
                *nh = "192.0.2.1".to_string();
            }
        }
    }
    for iface in &mut snapshot.interfaces {
        if iface.name == "reth0.80" {
            iface.connected_rg_peer_owned = true;
        }
    }
    snapshot.routes.push(RouteSnapshot {
        reject: false,
        cluster_terminal: true,
        table: "inet.0".to_string(),
        family: "inet".to_string(),
        destination: "0.0.0.0/0".to_string(),
        next_hop_weights: vec![],
        next_hops: vec![],
        discard: true,
        next_table: String::new(),
        preference: 200,
        rule_priority: 0,
        mtu: 0, next_table_route: false });
    let state = build_forwarding_state(&snapshot);
    let now_secs = monotonic_nanos() / 1_000_000_000;
    let inactive_map = BTreeMap::from([(1, inactive_ha_runtime(now_secs))]);
    let active_map = BTreeMap::from([(1, active_ha_runtime(now_secs))]);
    let dst = IpAddr::V4(Ipv4Addr::new(172, 16, 80, 200));

    // #19171 re-base. The destination is inside the peer-owned WAN prefix,
    // which now stays in transit: the FIB answers Connected on that unit
    // (before: the stamped cluster terminal), and HA plus the converter give
    // the same delivered outcome, a fabric redirect.
    let connected = lookup_forwarding_resolution(&state, dst).resolution;
    assert!(
        matches!(
            connected.disposition,
            ForwardingDisposition::ForwardCandidate | ForwardingDisposition::MissingNeighbor
        ) && connected.egress_ifindex == 12,
        "#19171: the in-prefix destination answers its peer-owned unit, got {connected:?}"
    );
    let delivered = redirect_via_fabric_if_needed_at(
        &state,
        &inactive_map,
        now_secs,
        enforce_ha_resolution_snapshot(&state, &inactive_map, now_secs, connected),
        24,
        None,
    );
    assert_eq!(
        delivered.disposition,
        ForwardingDisposition::FabricRedirect,
        "#19171: the delivered outcome is the fabric redirect, as the rescue below"
    );
    // No destination inside a peer-owned prefix reaches the stamped terminal
    // any more (a #19171 Stage B deletion candidate). The converters'
    // contract for one is still pinned, on the stamp this FIB used to give.
    let raw = ForwardingResolution {
        disposition: ForwardingDisposition::ClusterTerminalHAInactive,
        local_ifindex: 0,
        egress_ifindex: 0,
        tx_ifindex: 0,
        tunnel_endpoint_id: 0,
        next_hop: None,
        neighbor_mac: None,
        src_mac: None,
        tx_vlan_id: 0,
        source_ifindex: 12,
        route_mtu: 0,
        transport_route_mtu: 0,
        outer_egress_ifindex: 0,
    };

    // Locally-owned at demotion time: demotes to DiscardRoute, and the
    // demotion must PRESERVE the provenance stamp.
    let demoted = enforce_ha_resolution_snapshot(&state, &active_map, now_secs, raw);
    assert_eq!(demoted.disposition, ForwardingDisposition::DiscardRoute);
    assert_eq!(
        demoted.source_ifindex, raw.source_ifindex,
        "the demotion must preserve cluster-terminal provenance (#16216)"
    );
    assert!(discard_route_is_cluster_terminal_peer_owned(
        &state,
        &inactive_map,
        now_secs,
        &demoted
    ));
    assert!(!discard_route_is_cluster_terminal_peer_owned(
        &state,
        &active_map,
        now_secs,
        &demoted
    ));

    // Rescued at conversion time (peer-owned now): fabric redirect.
    let rescued =
        redirect_via_fabric_if_needed_at(&state, &inactive_map, now_secs, demoted, 24, None);
    assert_eq!(
        rescued.disposition,
        ForwardingDisposition::FabricRedirect,
        "a peer-owned demoted cluster-terminal DiscardRoute must cross the fabric, got {:?}",
        rescued.disposition
    );
    // Fabric ingress never re-redirects.
    let fabric_ifindex = state.fabrics[0].parent_ifindex;
    let not_rescued = redirect_via_fabric_if_needed_at(
        &state,
        &inactive_map,
        now_secs,
        demoted,
        fabric_ifindex,
        None,
    );
    assert_eq!(not_rescued.disposition, ForwardingDisposition::DiscardRoute);

    // Operator discard (no provenance stamp) never rescues.
    let mut operator = demoted;
    operator.source_ifindex = 0;
    let operator_out =
        redirect_via_fabric_if_needed_at(&state, &inactive_map, now_secs, operator, 24, None);
    assert_eq!(
        operator_out.disposition,
        ForwardingDisposition::DiscardRoute,
        "an operator discard must stay a drop"
    );
}

/// #15742 live shape: the WAN interface itself carries the connected
/// 172.16.80.0/24 and 2001:559:8585:80::/64 prefixes, and the probe targets
/// (172.16.80.200, 2001:559:8585:80::200) are inside them. Go marks the
/// RG1 row ConnectedRGPeerOwned on the split node.
///
/// #19171 re-base: the row now STAYS in transit (before: suppressed, so LPM
/// reached the pref-5 default). The targets answer Connected on the
/// peer-owned WAN unit, HA demotes that egress, and the delivered outcome,
/// the fabric redirect, is unchanged. The mark is kept in
/// `connected_v*_peer_owned`. Local addresses remain installed.
#[test]
fn split_rg_connected_wan_prefix_does_not_shadow_default_15742() {
    let mut snapshot = nat_snapshot_with_fabric();
    for route in &mut snapshot.routes {
        route.preference = 5;
    }
    snapshot.routes.push(RouteSnapshot {
        reject: true,
        cluster_terminal: false,
        table: "inet.0".to_string(),
        family: "inet".to_string(),
        destination: "0.0.0.0/0".to_string(),
        next_hop_weights: vec![],
        next_hops: vec![],
        discard: false,
        next_table: String::new(),
        preference: 200,
        rule_priority: 0,
        mtu: 0, next_table_route: false });
    snapshot.routes.push(RouteSnapshot {
        reject: true,
        cluster_terminal: false,
        table: "inet6.0".to_string(),
        family: "inet6".to_string(),
        destination: "::/0".to_string(),
        next_hop_weights: vec![],
        next_hops: vec![],
        discard: false,
        next_table: String::new(),
        preference: 200,
        rule_priority: 0,
        mtu: 0, next_table_route: false });
    for iface in &mut snapshot.interfaces {
        if iface.name == "reth0.80" {
            iface.connected_rg_peer_owned = true;
        }
    }
    // The live kernel neighbor table holds the on-link gate targets.
    snapshot.neighbors.push(NeighborSnapshot {
        interface: "ge-0-0-0.80".to_string(),
        ifindex: 12,
        family: "inet".to_string(),
        ip: "172.16.80.200".to_string(),
        mac: "00:11:22:33:44:66".to_string(),
        state: "reachable".to_string(),
        router: false,
        link_local: false,
        ..Default::default()
    });
    snapshot.neighbors.push(NeighborSnapshot {
        interface: "ge-0-0-0.80".to_string(),
        ifindex: 12,
        family: "inet6".to_string(),
        ip: "2001:559:8585:80::200".to_string(),
        mac: "00:11:22:33:44:66".to_string(),
        state: "reachable".to_string(),
        router: false,
        link_local: false,
        ..Default::default()
    });

    let state = build_forwarding_state(&snapshot);
    // #19171: in transit AND marked (before: absent from transit).
    for (transit, marked) in [
        (
            state.connected_v4.iter().any(|entry| {
                entry.ifindex == 12 && entry.prefix.contains(Ipv4Addr::new(172, 16, 80, 200))
            }),
            state.connected_v4_peer_owned.iter().any(|entry| entry.ifindex == 12),
        ),
        (
            state.connected_v6.iter().any(|entry| {
                entry.ifindex == 12
                    && entry
                        .prefix
                        .contains(Ipv6Addr::new(0x2001, 0x559, 0x8585, 0x80, 0, 0, 0, 0x200))
            }),
            state.connected_v6_peer_owned.iter().any(|entry| entry.ifindex == 12),
        ),
    ] {
        assert!(transit, "#19171: the peer-owned connected prefix stays in the transit FIB");
        assert!(marked, "#19171: and keeps its peer-owned mark");
    }
    // Interface-SNAT moves the WAN host address to interface_nat_v4;
    // either local map proves local-delivery state was preserved.
    assert!(
        state.local_v4.contains(&Ipv4Addr::new(172, 16, 80, 8))
            || state
                .interface_nat_v4
                .contains_key(&Ipv4Addr::new(172, 16, 80, 8))
    );
    assert!(state.connected_v4_by_ifindex.contains_key(&12));

    let now_secs = monotonic_nanos() / 1_000_000_000;
    let inactive = Arc::new(EpochArcSwap::from_pointee(BTreeMap::from([
        (1, inactive_ha_runtime(now_secs)),
        (2, active_ha_runtime(now_secs)),
    ])));
    for dst in [
        IpAddr::V4(Ipv4Addr::new(172, 16, 80, 200)),
        IpAddr::V6(Ipv6Addr::new(0x2001, 0x559, 0x8585, 0x80, 0, 0, 0, 0x200)),
    ] {
        let raw = lookup_forwarding_resolution(&state, dst).resolution;
        assert_eq!(
            raw.egress_ifindex, 12,
            "#19171: split live-shape target {dst} answers its own peer-owned unit, not the default"
        );
        let blocked = enforce_ha_resolution(&state, &inactive, raw);
        assert_eq!(
            blocked.disposition,
            ForwardingDisposition::HAInactive,
            "split live-shape target {dst} must demote on the peer-owned unit"
        );
        let redirected = redirect_via_fabric_if_needed(&state, blocked, 24, None);
        assert_eq!(
            redirected.disposition,
            ForwardingDisposition::FabricRedirect,
            "split live-shape target {dst} must fabric-redirect"
        );
    }

    // Control: with the row locally owned, the same on-link targets use
    // the connected prefix directly and do not fabric-redirect.
    let mut local_snapshot = snapshot;
    for iface in &mut local_snapshot.interfaces {
        if iface.name == "reth0.80" {
            iface.connected_rg_peer_owned = false;
        }
    }
    let local_state = build_forwarding_state(&local_snapshot);
    let active = Arc::new(EpochArcSwap::from_pointee(BTreeMap::from([
        (1, active_ha_runtime(now_secs)),
        (2, active_ha_runtime(now_secs)),
    ])));
    for dst in [
        IpAddr::V4(Ipv4Addr::new(172, 16, 80, 200)),
        IpAddr::V6(Ipv6Addr::new(0x2001, 0x559, 0x8585, 0x80, 0, 0, 0, 0x200)),
    ] {
        let resolved = enforce_ha_resolution(
            &local_state,
            &active,
            lookup_forwarding_resolution(&local_state, dst).resolution,
        );
        assert_eq!(
            resolved.disposition,
            ForwardingDisposition::ForwardCandidate,
            "locally owned connected target {dst} must forward directly"
        );
    }
}

#[test]
fn inactive_owner_missing_neighbor_redirects_to_fabric() {
    let mut snapshot = nat_snapshot_with_fabric();
    snapshot
        .neighbors
        .retain(|neighbor| neighbor.ip != "172.16.80.1");
    let state = build_forwarding_state(&snapshot);
    let ha_state = Arc::new(EpochArcSwap::from_pointee(BTreeMap::from([(
        1,
        inactive_ha_runtime(monotonic_nanos() / 1_000_000_000),
    )])));
    let blocked = enforce_ha_resolution(
        &state,
        &ha_state,
        lookup_forwarding_resolution(&state, IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))).resolution,
    );
    assert_eq!(blocked.disposition, ForwardingDisposition::HAInactive);
    let redirected = redirect_via_fabric_if_needed(&state, blocked, 24, None);
    assert_eq!(
        redirected.disposition,
        ForwardingDisposition::FabricRedirect
    );
    assert_eq!(redirected.egress_ifindex, 21);
    assert_eq!(redirected.tx_ifindex, 21);
    assert_eq!(
        redirected.next_hop,
        Some(IpAddr::V4(Ipv4Addr::new(10, 99, 13, 2)))
    );
}

#[test]
fn fabric_ingress_prefers_local_active_owner_resolution_over_fabric_redirect() {
    let state = build_forwarding_state(&nat_snapshot_with_fabric());
    let now_secs = monotonic_nanos() / 1_000_000_000;
    let ha_state = BTreeMap::from([(1, active_ha_runtime(now_secs))]);
    let redirected = resolve_fabric_redirect(&state).expect("fabric redirect");
    let preferred = prefer_local_forward_candidate_for_fabric_ingress(
        &state,
        &ha_state,
        &Default::default(),
        now_secs,
        true,
        IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
        None,
        redirected,
    );
    assert_eq!(
        preferred.disposition,
        ForwardingDisposition::ForwardCandidate
    );
    assert_eq!(preferred.egress_ifindex, 12);
    assert_eq!(owner_rg_for_resolution(&state, preferred), 1);
}

#[test]
fn build_forwarding_state_uses_fabric_snapshot_macs_without_parent_interface() {
    let mut snapshot = nat_snapshot();
    snapshot.fabrics = vec![FabricSnapshot {
        parent_unbindable: false,
        name: "fab0".to_string(),
        parent_interface: "ge-0/0/0".to_string(),
        parent_linux_name: "ge-0-0-0".to_string(),
        parent_ifindex: 21,
        overlay_linux_name: "fab0".to_string(),
        overlay_ifindex: 101,
        rx_queues: 2,
        peer_address: "10.99.13.2".to_string(),
        local_mac: "02:bf:72:ff:00:01".to_string(),
        peer_mac: "00:aa:bb:cc:dd:ee".to_string(),
        peer_mac_pinned: false,
        up: true,
        link_authenticated: false,
    }];
    let state = build_forwarding_state(&snapshot);
    let redirect = resolve_fabric_redirect(&state).expect("fabric redirect");
    assert_eq!(redirect.egress_ifindex, 21);
    assert_eq!(redirect.tx_ifindex, 21);
    assert_eq!(
        redirect.neighbor_mac,
        Some([0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0xee])
    );
    assert_eq!(redirect.src_mac, Some([0x02, 0xbf, 0x72, 0xff, 0x00, 0x01]));
}

#[test]
fn zone_encoded_fabric_redirect_preserves_ingress_zone() {
    let state = build_forwarding_state(&nat_snapshot_with_fabric());
    let redirected = resolve_zone_encoded_fabric_redirect_by_id(&state, TEST_LAN_ZONE_ID)
        .expect("zone-encoded redirect");
    assert_eq!(
        redirected.disposition,
        ForwardingDisposition::FabricRedirect
    );
    assert_eq!(redirected.egress_ifindex, 21);
    assert_eq!(redirected.tx_ifindex, 21);
    assert_eq!(
        redirected.src_mac,
        Some([0x02, 0xbf, 0x72, FABRIC_ZONE_MAC_MAGIC, 0x00, 0x01])
    );
}

#[test]
fn fabric_redirect_requires_zone_stamp_when_routing_domains_exist_11061() {
    let mut forwarding = build_forwarding_state(&nat_snapshot_with_fabric());
    forwarding.has_routing_domains = true;
    assert!(
        resolve_fabric_redirect_for_ingress_zone(&forwarding, None).is_none(),
        "missing adjudicated zone must not produce an unstamped multi-RI redirect"
    );
    assert!(
        resolve_fabric_redirect_for_ingress_zone(&forwarding, Some(0)).is_none(),
        "zone zero is unavailable and must not produce an unstamped multi-RI redirect"
    );
    let stamped = resolve_fabric_redirect_for_ingress_zone(&forwarding, Some(TEST_LAN_ZONE_ID))
        .expect("a nonzero adjudicated zone allows a stamped redirect");
    assert_eq!(
        stamped.src_mac,
        Some([0x02, 0xbf, 0x72, FABRIC_ZONE_MAC_MAGIC, 0x00, 0x01])
    );

    let legacy_forwarding = build_forwarding_state(&nat_snapshot_with_fabric());
    let legacy = resolve_fabric_redirect_for_ingress_zone(&legacy_forwarding, None)
        .expect("single-table deployments retain legacy redirects");
    assert_eq!(
        legacy.src_mac,
        resolve_fabric_redirect(&legacy_forwarding)
            .expect("legacy fabric redirect")
            .src_mac
    );
}

// #3075 fail-on-revert: the synthetic fabric zone-encoded src MAC must carry a
// stable name-hash zone id > 255 across BOTH trailing MAC bytes (big-endian).
// The old u8 scheme hardcoded MAC[4]=0x00 and rejected ids > 255 (returning
// None / dropping the redirect), so the common-case hashed id failed fabric
// cross-chassis forwarding. Reverting either the encode (forwarding/mod.rs) or
// the decode (frame/inspect.rs) makes this RED.
#[test]
fn zone_encoded_fabric_redirect_round_trips_zone_id_above_255() {
    let mut state = build_forwarding_state(&nat_snapshot_with_fabric());
    let zone_id: u32 = 300; // 0x012c — above the old u8 cap
    state.zone_id_to_name.insert(zone_id, "highzone".into());
    // #6458: a configured high-id zone is RG-bound (a reth member), so the
    // stamp validation finds it in `zone_to_rgs`.
    state.zone_to_rgs.insert(zone_id, vec![2]);
    // #18518: a hand-inserted zone must join the stamp index, exactly as
    // `populate_zones` builds it for every admitted zone.
    state.rebuild_zone_low16_index();

    // Encode: the src MAC carries 300 as 02:bf:72:fe:01:2c.
    let redirected = resolve_zone_encoded_fabric_redirect_by_id(&state, zone_id)
        .expect("fabric redirect must resolve for a zone id > 255");
    assert_eq!(
        redirected.src_mac,
        Some([0x02, 0xbf, 0x72, FABRIC_ZONE_MAC_MAGIC, 0x01, 0x2c])
    );

    // Decode: the same MAC parses back to 300. #6458: the frame must be
    // unicast to the fabric link's local MAC and the claimed zone's RG (2)
    // must not be forwarding-active locally — an empty ha_state satisfies
    // both here.
    let mut frame = vec![0u8; 64];
    frame[0..6].copy_from_slice(&[0x02, 0xbf, 0x72, 0xff, 0x00, 0x01]);
    frame[6..12].copy_from_slice(&[0x02, 0xbf, 0x72, FABRIC_ZONE_MAC_MAGIC, 0x01, 0x2c]);
    let mut area = MmapArea::new(4096).expect("mmap");
    area.slice_mut(0, frame.len())
        .expect("slice")
        .copy_from_slice(&frame);
    let meta = UserspaceDpMeta {
        magic: USERSPACE_META_MAGIC,
        version: USERSPACE_META_VERSION,
        length: std::mem::size_of::<UserspaceDpMeta>() as u16,
        ingress_ifindex: 21,
        ..UserspaceDpMeta::default()
    };
    assert_eq!(
        parse_zone_encoded_fabric_ingress(
            &area,
            XdpDesc {
                addr: 0,
                len: frame.len() as u32,
                options: 0,
            },
            meta,
            &state,
            &BTreeMap::new(),
            0,
        ),
        ZoneEncodedFabricStamp::Valid(zone_id)
    );
}

#[test]
fn parse_zone_encoded_fabric_ingress_uses_zone_override() {
    let state = build_forwarding_state(&nat_snapshot_with_fabric());
    let mut frame = vec![0u8; 64];
    // #6458: the legitimate stamp is unicast to the fabric link's local MAC
    // (02:bf:72:ff:00:01 on ifindex 21 in this fixture).
    frame[0..6].copy_from_slice(&[0x02, 0xbf, 0x72, 0xff, 0x00, 0x01]);
    frame[6..12].copy_from_slice(&[0x02, 0xbf, 0x72, FABRIC_ZONE_MAC_MAGIC, 0x00, 0x01]);
    let mut area = MmapArea::new(4096).expect("mmap");
    area.slice_mut(0, frame.len())
        .expect("slice")
        .copy_from_slice(&frame);
    let meta = UserspaceDpMeta {
        magic: USERSPACE_META_MAGIC,
        version: USERSPACE_META_VERSION,
        length: std::mem::size_of::<UserspaceDpMeta>() as u16,
        ingress_ifindex: 21,
        ..UserspaceDpMeta::default()
    };
    assert_eq!(
        parse_zone_encoded_fabric_ingress(
            &area,
            XdpDesc {
                addr: 0,
                len: frame.len() as u32,
                options: 0,
            },
            meta,
            &state,
            // The lan zone's RG (2) is NOT forwarding-active locally (empty
            // ha_state) — the split-RG shape the stamp exists for.
            &BTreeMap::new(),
            0,
        ),
        ZoneEncodedFabricStamp::Valid(TEST_LAN_ZONE_ID)
    );
}

// #6458 fail-on-revert: a zone-encoded stamp addressed to something OTHER
// than the fabric link's own local MAC is not a peer redirect — the
// legitimate sender always unicasts to `FabricLink.local_mac`. Before the
// fix the decode ignored the destination MAC entirely and returned
// `Some(zone)` for this frame (magic + zone-exists only).
#[test]
fn zone_encoded_fabric_stamp_rejected_on_non_unicast_dst_6458() {
    let state = build_forwarding_state(&nat_snapshot_with_fabric());
    let mut frame = vec![0u8; 64];
    // dst = all-zero (a spray / off-target frame), NOT 02:bf:72:ff:00:01.
    frame[6..12].copy_from_slice(&[0x02, 0xbf, 0x72, FABRIC_ZONE_MAC_MAGIC, 0x00, 0x01]);
    let meta = UserspaceDpMeta {
        magic: USERSPACE_META_MAGIC,
        version: USERSPACE_META_VERSION,
        length: std::mem::size_of::<UserspaceDpMeta>() as u16,
        ingress_ifindex: 21,
        ..UserspaceDpMeta::default()
    };
    assert_eq!(
        parse_zone_encoded_fabric_ingress_from_frame(
            frame.as_slice(),
            meta,
            &state,
            &BTreeMap::new(),
            0
        ),
        ZoneEncodedFabricStamp::Invalid,
        "stamp with a non-fabric destination MAC must be rejected"
    );
}
#[test]
fn zone_stamp_parser_distinguishes_absent_and_invalid_claims_11061() {
    let state = build_forwarding_state(&nat_snapshot_with_fabric());
    let meta = UserspaceDpMeta {
        magic: USERSPACE_META_MAGIC,
        version: USERSPACE_META_VERSION,
        length: std::mem::size_of::<UserspaceDpMeta>() as u16,
        ingress_ifindex: 21,
        ..UserspaceDpMeta::default()
    };
    let frame_with_stamp = |magic: u8, zone: u32| {
        let [_, _, hi, lo] = zone.to_be_bytes();
        let mut frame = vec![0u8; 64];
        frame[0..6].copy_from_slice(&[0x02, 0xbf, 0x72, 0xff, 0x00, 0x01]);
        frame[6..12].copy_from_slice(&[0x02, 0xbf, 0x72, magic, hi, lo]);
        frame
    };
    let unstamped = vec![0u8; 64];
    assert_eq!(
        parse_zone_encoded_fabric_ingress_from_frame(&unstamped, meta, &state, &BTreeMap::new(), 0,),
        ZoneEncodedFabricStamp::Absent,
        "an ordinary fabric source MAC preserves legacy unstamped behavior"
    );
    for source_mac in [
        [0x02, 0xbf, 0x72, 0x00, 0x00, 0x01],
        [0x02, 0xbf, 0x72, 0xff, 0x00, 0x01],
    ] {
        let mut frame = vec![0u8; 64];
        frame[6..12].copy_from_slice(&source_mac);
        assert_eq!(
            parse_zone_encoded_fabric_ingress_from_frame(&frame, meta, &state, &BTreeMap::new(), 0,),
            ZoneEncodedFabricStamp::Absent,
            "non-stamp fabric source {source_mac:02x?} must not be classified as invalid"
        );
    }
    assert_eq!(
        parse_zone_encoded_fabric_ingress_from_frame(
            &frame_with_stamp(0, TEST_LAN_ZONE_ID),
            meta,
            &state,
            &BTreeMap::new(),
            0,
        ),
        ZoneEncodedFabricStamp::Absent,
        "the marker must match exactly before a MAC is treated as stamp-shaped"
    );
    let truncated_stamp = frame_with_stamp(FABRIC_ZONE_MAC_MAGIC, TEST_LAN_ZONE_ID);
    assert_eq!(
        parse_zone_encoded_fabric_ingress_from_frame(
            &truncated_stamp[..11],
            meta,
            &state,
            &BTreeMap::new(),
            0,
        ),
        ZoneEncodedFabricStamp::Invalid,
        "a complete marker without the full zone id is malformed"
    );
    for (zone, reason) in [(0, "zero zone"), (u32::MAX, "unknown stale zone")] {
        assert_eq!(
            parse_zone_encoded_fabric_ingress_from_frame(
                &frame_with_stamp(FABRIC_ZONE_MAC_MAGIC, zone),
                meta,
                &state,
                &BTreeMap::new(),
                0,
            ),
            ZoneEncodedFabricStamp::Invalid,
            "{reason} must remain distinct from a missing stamp"
        );
    }
    assert_eq!(
        parse_zone_encoded_fabric_ingress_from_frame(
            &frame_with_stamp(FABRIC_ZONE_MAC_MAGIC, TEST_LAN_ZONE_ID),
            meta,
            &state,
            &BTreeMap::new(),
            0,
        ),
        ZoneEncodedFabricStamp::Valid(TEST_LAN_ZONE_ID),
        "a valid peer stamp retains its adjudicated zone"
    );
}

// #6458/#15916: the claimed zone's RG is forwarding-active LOCALLY.
// Pre-#15916 this was a stage-9 Invalid (terminal drop), which also
// killed every legitimate co-moved punt (all data RGs on the
// receiver). It is now Ambiguous: not dropped at stage 9, but the
// claimed zone is withheld from policy until the V2 owner-RG gate
// proves the packet's own resolution is locally owned. The
// fail-on-revert property moves with it — see
// `ambiguous_stamp_with_local_owner_is_adjudicated_like_local_ingress_15916`
// and `co_moved_punt_admitted_when_all_data_rgs_local_15916` in
// tests_fabric_zone_stamp.rs.
#[test]
fn zone_encoded_fabric_stamp_ambiguous_when_claimed_zone_rg_local_15916() {
    let state = build_forwarding_state(&nat_snapshot_with_fabric());
    let now_secs = monotonic_nanos() / 1_000_000_000;
    let ha_state = BTreeMap::from([(2, active_ha_runtime(now_secs))]);
    let mut frame = vec![0u8; 64];
    frame[0..6].copy_from_slice(&[0x02, 0xbf, 0x72, 0xff, 0x00, 0x01]);
    frame[6..12].copy_from_slice(&[0x02, 0xbf, 0x72, FABRIC_ZONE_MAC_MAGIC, 0x00, 0x01]);
    let meta = UserspaceDpMeta {
        magic: USERSPACE_META_MAGIC,
        version: USERSPACE_META_VERSION,
        length: std::mem::size_of::<UserspaceDpMeta>() as u16,
        ingress_ifindex: 21,
        ..UserspaceDpMeta::default()
    };
    assert_eq!(
        parse_zone_encoded_fabric_ingress_from_frame(
            frame.as_slice(),
            meta,
            &state,
            &ha_state,
            now_secs
        ),
        ZoneEncodedFabricStamp::Ambiguous {
            zone_id: TEST_LAN_ZONE_ID,
            ifindex: None
        },
        "stamp claiming a locally-primary zone must be ambiguous, not dropped (#15916)"
    );
    // The disposition helper agrees, and the legacy bool wrapper
    // (proved-punt only) still reads false for this shape.
    assert_eq!(
        zone_encoded_fabric_stamp_disposition(
            &state,
            &ha_state,
            now_secs,
            &[0x02, 0xbf, 0x72, 0xff, 0x00, 0x01],
            21,
            TEST_LAN_ZONE_ID,
        ),
        FabricStampDisposition::AmbiguousLocalZone
    );
    assert!(!zone_encoded_fabric_stamp_valid(
        &state,
        &ha_state,
        now_secs,
        &[0x02, 0xbf, 0x72, 0xff, 0x00, 0x01],
        21,
        TEST_LAN_ZONE_ID,
    ));
}

// #6458 fail-on-revert: a zone with NO RG-bound member interfaces
// (mgmt/fxp0, control/em0+fab, or an empty zone) can never be legitimately
// stamped — node-specific traffic is never punted across the fabric. This
// kills the host-inbound variant's `mgmt` claim. Before the fix any
// configured zone name hashed to an accepted id.
#[test]
fn zone_encoded_fabric_stamp_rejected_for_zone_without_rg_members_6458() {
    let mut state = build_forwarding_state(&nat_snapshot_with_fabric());
    let mgmt_id: u32 = 9;
    state.zone_id_to_name.insert(mgmt_id, "mgmt".into());
    // #18518: keep the stamp index in step with the hand-inserted zone, so
    // the stamp is refused for having no RG members, not for naming no zone.
    state.rebuild_zone_low16_index();
    // No zone_to_rgs entry: mgmt has no RG-bound members.
    let mut frame = vec![0u8; 64];
    frame[0..6].copy_from_slice(&[0x02, 0xbf, 0x72, 0xff, 0x00, 0x01]);
    frame[6..12].copy_from_slice(&[0x02, 0xbf, 0x72, FABRIC_ZONE_MAC_MAGIC, 0x00, 0x09]);
    let meta = UserspaceDpMeta {
        magic: USERSPACE_META_MAGIC,
        version: USERSPACE_META_VERSION,
        length: std::mem::size_of::<UserspaceDpMeta>() as u16,
        ingress_ifindex: 21,
        ..UserspaceDpMeta::default()
    };
    assert_eq!(
        parse_zone_encoded_fabric_ingress_from_frame(
            frame.as_slice(),
            meta,
            &state,
            &BTreeMap::new(),
            0
        ),
        ZoneEncodedFabricStamp::Invalid,
        "stamp claiming a zone with no RG-bound members must be rejected"
    );
}

// #6458 preservation pin: the legitimate split-RG shape — claimed zone
// `lan` (RG 2) is NOT forwarding-active locally while a DIFFERENT RG (1)
// is — plus the unicast fabric dst MAC — keeps the override working.
// #16023 decisive regression (unit half): with require-authenticated set,
// the byte-identical forged stamp that the split-RG cell below honours
// (remote-RG zone, unicast dst) is Invalid on an unauthenticated link, in
// both the split-RG (ProvedPeerPunt shape) and all-RGs-local
// (AmbiguousLocalZone shape, #15916) placements. On an attested link the
// same frames keep their pre-#16023 dispositions. Fail-on-revert: drop the
// V0 gate in zone_encoded_fabric_stamp_disposition and the first two
// asserts go Valid/Ambiguous.
#[test]
fn zone_encoded_fabric_stamp_requires_link_authentication_16023() {
    let now_secs = monotonic_nanos() / 1_000_000_000;
    let meta = UserspaceDpMeta {
        magic: USERSPACE_META_MAGIC,
        version: USERSPACE_META_VERSION,
        length: std::mem::size_of::<UserspaceDpMeta>() as u16,
        ingress_ifindex: 21,
        ..UserspaceDpMeta::default()
    };
    let mut frame = vec![0u8; 64];
    frame[0..6].copy_from_slice(&[0x02, 0xbf, 0x72, 0xff, 0x00, 0x01]);
    frame[6..12].copy_from_slice(&[0x02, 0xbf, 0x72, FABRIC_ZONE_MAC_MAGIC, 0x00, 0x01]);
    // Split-RG placement: RG1 local, claimed lan RG2 peer-owned.
    let split = BTreeMap::from([(1, active_ha_runtime(now_secs))]);
    // All-RGs-local placement (#15916 ambiguous shape).
    let all_local = BTreeMap::from([
        (1, active_ha_runtime(now_secs)),
        (2, active_ha_runtime(now_secs)),
    ]);
    let mut required = build_forwarding_state(&nat_snapshot_with_fabric());
    required.require_authenticated_fabric_stamps = true;
    // Fixture fabric is unattested (link_authenticated=false).
    assert_eq!(
        parse_zone_encoded_fabric_ingress_from_frame(frame.as_slice(), meta, &required, &split, now_secs),
        ZoneEncodedFabricStamp::Invalid,
        "forged split-RG stamp on unauthenticated link must drop under require (#16023)"
    );
    assert_eq!(
        parse_zone_encoded_fabric_ingress_from_frame(frame.as_slice(), meta, &required, &all_local, now_secs),
        ZoneEncodedFabricStamp::Invalid,
        "forged all-local stamp on unauthenticated link must drop, not promote (#16023/#15916)"
    );
    // Attested link: pre-#16023 dispositions return.
    for fabric in &mut required.fabrics {
        fabric.link_authenticated = true;
    }
    assert_eq!(
        parse_zone_encoded_fabric_ingress_from_frame(frame.as_slice(), meta, &required, &split, now_secs),
        ZoneEncodedFabricStamp::Valid(TEST_LAN_ZONE_ID),
        "attested link must honour the split-RG punt (#16023)"
    );
    assert_eq!(
        parse_zone_encoded_fabric_ingress_from_frame(frame.as_slice(), meta, &required, &all_local, now_secs),
        ZoneEncodedFabricStamp::Ambiguous { zone_id: TEST_LAN_ZONE_ID, ifindex: None },
        "attested link must keep the #15916 ambiguous shape (#16023)"
    );
    // Control: requirement off + unattested link is unchanged (the
    // honoured cell below pins the same shape end to end).
    let legacy = build_forwarding_state(&nat_snapshot_with_fabric());
    assert_eq!(
        parse_zone_encoded_fabric_ingress_from_frame(frame.as_slice(), meta, &legacy, &split, now_secs),
        ZoneEncodedFabricStamp::Valid(TEST_LAN_ZONE_ID),
    );
}

#[test]
fn zone_encoded_fabric_stamp_honored_for_remote_rg_zone_6458() {
    let state = build_forwarding_state(&nat_snapshot_with_fabric());
    let now_secs = monotonic_nanos() / 1_000_000_000;
    let ha_state = BTreeMap::from([(1, active_ha_runtime(now_secs))]);
    let mut frame = vec![0u8; 64];
    frame[0..6].copy_from_slice(&[0x02, 0xbf, 0x72, 0xff, 0x00, 0x01]);
    frame[6..12].copy_from_slice(&[0x02, 0xbf, 0x72, FABRIC_ZONE_MAC_MAGIC, 0x00, 0x01]);
    let meta = UserspaceDpMeta {
        magic: USERSPACE_META_MAGIC,
        version: USERSPACE_META_VERSION,
        length: std::mem::size_of::<UserspaceDpMeta>() as u16,
        ingress_ifindex: 21,
        ..UserspaceDpMeta::default()
    };
    assert_eq!(
        parse_zone_encoded_fabric_ingress_from_frame(
            frame.as_slice(),
            meta,
            &state,
            &ha_state,
            now_secs
        ),
        ZoneEncodedFabricStamp::Valid(TEST_LAN_ZONE_ID),
        "legitimate split-RG stamp must keep working"
    );
}

// #6458 (review fold) preservation pin — the multi-RG-zone refinement. A
// zone spanning TWO redundancy groups (reth1.0→RG2 + reth2.0→RG1, both
// `lan`) on a split-RG node: one bound RG locally active, one peer-active.
// V1b must ACCEPT the legitimate punt stamp (the NONE-active form
// over-rejected this shape and default-denied active/active new flows).
// When EVERY bound RG is locally active the stamp is ambiguous
// per #15916 (co-moved shape), not dropped.
#[test]
fn zone_encoded_fabric_stamp_honored_for_multi_rg_zone_split_6458() {
    let mut state = build_forwarding_state(&nat_snapshot_with_fabric());
    let now_secs = monotonic_nanos() / 1_000_000_000;
    // lan spans RG 1 and RG 2 in this fixture mutation.
    state.zone_to_rgs.insert(TEST_LAN_ZONE_ID, vec![1, 2]);
    let mut frame = vec![0u8; 64];
    frame[0..6].copy_from_slice(&[0x02, 0xbf, 0x72, 0xff, 0x00, 0x01]);
    frame[6..12].copy_from_slice(&[0x02, 0xbf, 0x72, FABRIC_ZONE_MAC_MAGIC, 0x00, 0x01]);
    let meta = UserspaceDpMeta {
        magic: USERSPACE_META_MAGIC,
        version: USERSPACE_META_VERSION,
        length: std::mem::size_of::<UserspaceDpMeta>() as u16,
        ingress_ifindex: 21,
        ..UserspaceDpMeta::default()
    };
    // Split node: RG 1 locally active, RG 2 peer-active → accept (the
    // peer owns part of the zone and legitimately punts its flows).
    let split = BTreeMap::from([
        (1, active_ha_runtime(now_secs)),
        (2, inactive_ha_runtime(now_secs)),
    ]);
    assert_eq!(
        parse_zone_encoded_fabric_ingress_from_frame(
            frame.as_slice(),
            meta,
            &state,
            &split,
            now_secs
        ),
        ZoneEncodedFabricStamp::Valid(TEST_LAN_ZONE_ID),
        "multi-RG zone with a peer-active RG must keep the legitimate stamp"
    );
    // Every bound RG locally active → ambiguous (#15916): the
    // co-moved legitimate punt has exactly this shape, so stage 9
    // no longer drops it; the owner-RG gate decides downstream.
    let all_local = BTreeMap::from([
        (1, active_ha_runtime(now_secs)),
        (2, active_ha_runtime(now_secs)),
    ]);
    assert_eq!(
        parse_zone_encoded_fabric_ingress_from_frame(
            frame.as_slice(),
            meta,
            &state,
            &all_local,
            now_secs
        ),
        ZoneEncodedFabricStamp::Ambiguous {
            zone_id: TEST_LAN_ZONE_ID,
            ifindex: None
        },
        "multi-RG zone with every RG locally active must be ambiguous (#15916)"
    );
}

/// #16109: a changed manager-neighbor set advances the helper-LOCAL
/// neighbor generation (NOT the Go-owned FIB generation — advancing
/// that desyncs the shim stamp and every packet reads
/// generation-mismatched), so a session stamped MissingNeighbor goes
/// stale and its next hit re-resolves — to ForwardCandidate once the
/// neighbor is in force. A same-content re-push must NOT move it.
///
/// RED-on-revert: reverting the advance leaves the neighbor component
/// flat and the MissingNeighbor-era stamp never reads stale.
#[test]
fn neighbor_change_advances_neighbor_generation_and_reresolves_16109() {
    // Route-side fixture: connected 172.16.80.0/24 on ifindex 13 (the
    // ecmp_session_flow harness shape), so the re-resolve has a route
    // whose only missing input is the neighbor.
    let mut snapshot = ecmp_dual_enumeration_snapshot_11686(13, 15, false);
    snapshot.routes = vec![crate::RouteSnapshot {
        table: "inet.0".to_string(),
        family: "inet".to_string(),
        destination: "172.16.80.0/24".to_string(),
        next_hops: vec!["@ge-0/0/1".to_string()],
        ..Default::default()
    }];
    let mut coordinator = Coordinator::new();
    coordinator
        .refresh_runtime_snapshot(&snapshot)
        .expect("baseline snapshot");
    let state = build_forwarding_state(&snapshot);
    let target = IpAddr::V4(Ipv4Addr::new(172, 16, 80, 200));
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::new());
    let flow = SessionFlow {
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 61, 102)),
        dst_ip: target,
        forward_key: crate::session::SessionKey {
            addr_family: libc::AF_INET as u8,
            protocol: PROTO_TCP,
            src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 61, 102)),
            dst_ip: target,
            src_port: 51544,
            dst_port: 5211,
            discriminator: Default::default(),
            routing_domain: 0,
        },
    };
    let decision = SessionDecision {
        resolution: no_route_resolution(None),
        nat: NatDecision::default(),
        install_table_domain: 0,
        install_table_check: 0,
    };
    // Baseline: neighbor absent -> MissingNeighbor.
    let before =
        lookup_forwarding_resolution_for_session(&state, &dynamic_neighbors, &flow, decision)
            .resolution;
    assert_eq!(
        before.disposition,
        ForwardingDisposition::MissingNeighbor,
        "without the neighbor the connected target must be MissingNeighbor"
    );
    let stamp_before = coordinator.published_validation();
    // The baseline snapshot itself carries neighbors (empty -> set),
    // so the snapshot arm has already advanced the component once.
    // Capture it as the baseline; the manager push below must advance
    // exactly once more. (Asserting 0 here contradicted the snapshot
    // arm's own empty->set advance.)
    // The neighbor lands through the manager push (the RG-activation
    // recovery path on the new owner).
    assert!(coordinator.apply_manager_neighbors(
        true,
        41,
        &[(
            13,
            target,
            NeighborEntry {
                mac: [0x10, 0x66, 0x6a, 0x8b, 0x91, 0xa4],
            },
        )],
    ));
    let stamp_after = coordinator.published_validation();
    // The Go-owned FIB generation must NOT move (desync hazard); the
    // helper-local neighbor component must.
    assert_eq!(
        stamp_after.fib_generation, stamp_before.fib_generation,
        "a neighbor change must NOT advance the Go-owned FIB generation"
    );
    assert_eq!(
        stamp_after.neighbor_generation,
        stamp_before.neighbor_generation + 1,
        "a changed neighbor set must advance the helper-local neighbor generation"
    );
    // The session-stamp consequence: the MissingNeighbor-era stamp
    // (neighbor component still 0) reads stale under the new one.
    let mut sessions = crate::session::SessionTable::new();
    sessions.set_forwarding_revalidation_gen_with_neighbor(
        7,
        stamp_after.fib_generation,
        stamp_after.neighbor_generation,
    );
    assert!(
        sessions.forwarding_resolution_is_stale(crate::session::ForwardingGenerationStamp {
            config_generation: 7,
            fib_generation: stamp_after.fib_generation,
            neighbor_generation: stamp_before.neighbor_generation,
            valid: true,
        }),
        "the MissingNeighbor-era stamp must read stale after the neighbor advance"
    );
    // And the re-resolve itself: neighbor in force -> ForwardCandidate.
    let after_state = coordinator.forwarding.clone();
    let after =
        lookup_forwarding_resolution_for_session(&after_state, &dynamic_neighbors, &flow, decision)
            .resolution;
    assert_eq!(
        after.disposition,
        ForwardingDisposition::ForwardCandidate,
        "with the neighbor in force the target must forward"
    );
    // Same-content re-push: neither component moves.
    let stamp_now = coordinator.published_validation();
    assert!(coordinator.apply_manager_neighbors(
        true,
        42,
        &[(
            13,
            target,
            NeighborEntry {
                mac: [0x10, 0x66, 0x6a, 0x8b, 0x91, 0xa4],
            },
        )],
    ));
    assert_eq!(
        coordinator.published_validation(),
        stamp_now,
        "a same-content neighbor re-push must not move either generation"
    );
}

/// #16109 (snapshot arm): an apply_snapshot whose effective neighbor
/// set differs from the retained one advances the helper-LOCAL
/// neighbor generation (never the snapshot's FIB generation — that is
/// Go-owned) — the RG-activation recovery shape (neighbors collapse,
/// then return via apply_snapshot). Repeated identical applies must
/// not move either component.
///
/// RED-on-revert: without the advance, the neighbor component stays
/// flat and the MissingNeighbor-era stamps never go stale.
#[test]
fn snapshot_neighbor_change_advances_neighbor_generation_16109() {
    let target = IpAddr::V4(Ipv4Addr::new(172, 16, 80, 200));
    let neigh = |mac: &str| crate::ConfigSnapshot {
        neighbors: vec![NeighborSnapshot {
            interface: "ge-0-0-2".to_string(),
            ifindex: 13,
            family: "inet".to_string(),
            ip: target.to_string(),
            mac: mac.to_string(),
            state: "reachable".to_string(),
            ..Default::default()
        }],
        fib_generation: 3,
        ..Default::default()
    };
    let mut coordinator = Coordinator::new();
    coordinator
        .refresh_runtime_snapshot(&neigh("00:11:22:33:44:55"))
        .expect("first apply");
    // The build filters snapshot neighbor rows by MAC-solicitation
    // provenance (an unconfirmed changed MAC is refused, prior kept),
    // so the change control uses a different KEY-set, not a moved MAC.
    // Apply #1: empty -> singleton (a change; neighbor component
    // advances past 0, FIB stays at the snapshot's 3).
    let first = coordinator.published_validation();
    assert_eq!(
        first.fib_generation, 3,
        "the FIB generation must stay Go-owned (snapshot verbatim)"
    );
    assert!(
        first.neighbor_generation > 0,
        "the first apply (empty -> singleton) must advance the neighbor component"
    );
    // Repeated IDENTICAL applies must NEVER move either component:
    // the refresh path rebuilds the static neighbor table from the
    // snapshot alone (manager rows rotate into the dynamic map), so
    // a static-vs-static diff reads empty->set on every apply. The
    // diff is over the effective union (static ∪ manager dynamic).
    coordinator
        .refresh_runtime_snapshot(&neigh("00:11:22:33:44:55"))
        .expect("same-set apply");
    assert_eq!(
        coordinator.published_validation(),
        first,
        "a repeated identical snapshot apply must not move either generation"
    );
    coordinator
        .refresh_runtime_snapshot(&neigh("00:11:22:33:44:55"))
        .expect("third identical apply");
    assert_eq!(
        coordinator.published_validation(),
        first,
        "a third identical apply must still not move either generation"
    );
    // A REAL change (set emptied) advances the neighbor component.
    coordinator
        .refresh_runtime_snapshot(&crate::ConfigSnapshot {
            fib_generation: 3,
            ..Default::default()
        })
        .expect("emptied-set apply");
    assert!(
        coordinator.published_validation().neighbor_generation > first.neighbor_generation,
        "an emptied neighbor set must advance the neighbor component"
    );
    assert_eq!(
        coordinator.published_validation().fib_generation,
        3,
        "the FIB generation must still be the snapshot's verbatim value"
    );
}

// #6458 fail-on-revert (V2 owner binding): a validated stamp drives
// NEW-flow zone-pair policy only when the resolution's owner RG is
// forwarding-active locally. The egress in this fixture is reth0.80
// (ifindex 12, RG 1). Before the fix there was no gate — the override
// passed straight through.
#[test]
fn gate_fabric_zone_override_on_owner_rg_6458() {
    let state = build_forwarding_state(&nat_snapshot_with_fabric());
    let now_secs = monotonic_nanos() / 1_000_000_000;
    let resolution = ForwardingResolution {
        disposition: ForwardingDisposition::ForwardCandidate,
        local_ifindex: 0,
        egress_ifindex: 12,
        tx_ifindex: 12,
        tunnel_endpoint_id: 0,
        next_hop: None,
        neighbor_mac: None,
        src_mac: None,
        tx_vlan_id: 0,
        source_ifindex: 0,
        route_mtu: 0,
        transport_route_mtu: 0,
        outer_egress_ifindex: 0,
    };
    // Owner RG (1) locally active -> honored (legitimate punt).
    let active = BTreeMap::from([(1, active_ha_runtime(now_secs))]);
    assert_eq!(
        gate_fabric_zone_override_on_owner_rg(
            &state,
            &active,
            now_secs,
            Some(TEST_LAN_ZONE_ID),
            resolution,
        ),
        Some(TEST_LAN_ZONE_ID)
    );
    // Owner RG present but NOT forwarding-active -> stripped (backup node).
    let inactive = BTreeMap::from([(1, inactive_ha_runtime(now_secs))]);
    assert_eq!(
        gate_fabric_zone_override_on_owner_rg(
            &state,
            &inactive,
            now_secs,
            Some(TEST_LAN_ZONE_ID),
            resolution,
        ),
        None
    );
    // Owner RG absent from ha_state (startup window / not local) -> stripped.
    assert_eq!(
        gate_fabric_zone_override_on_owner_rg(
            &state,
            &BTreeMap::new(),
            now_secs,
            Some(TEST_LAN_ZONE_ID),
            resolution,
        ),
        None
    );
    // No stamp -> None in, None out.
    assert_eq!(
        gate_fabric_zone_override_on_owner_rg(&state, &active, now_secs, None, resolution),
        None
    );
}

// #6458 (review fold) fail-on-revert: the HOST-DESTINED (Stage-11 IKE)
// variant of the V2 owner binding. A stamped zone drives host-inbound
// admission for a local address only when THAT address's owner RG is
// forwarding-active locally — on a single-primary backup a forged stamp to
// the backup's reth address (172.16.80.8 on reth0.80, RG 1 in this fixture)
// is stripped, so the forged NEW IKE initiation degrades to the fabric
// zone (default-deny) instead of seeding the #6471 live-exchange table.
#[test]
fn gate_fabric_zone_override_on_local_owner_rg_6458() {
    let state = build_forwarding_state(&nat_snapshot_with_fabric());
    let now_secs = monotonic_nanos() / 1_000_000_000;
    let reth_addr = IpAddr::V4(std::net::Ipv4Addr::new(172, 16, 80, 8));
    // The fixture maps the local address to its interface's RG.
    let owner = owner_rg_for_local_address(&state, reth_addr);
    assert_eq!(owner, 1, "reth0.80's primary address must resolve to RG 1");
    // Owner RG (1) locally active -> honored (legitimate punt of a
    // host-inbound flow we own).
    let active = BTreeMap::from([(1, active_ha_runtime(now_secs))]);
    assert_eq!(
        gate_fabric_zone_override_on_local_owner_rg(
            &state,
            &active,
            now_secs,
            Some(TEST_LAN_ZONE_ID),
            reth_addr,
        ),
        Some(TEST_LAN_ZONE_ID)
    );
    // Owner RG NOT forwarding-active (single-primary backup) -> stripped:
    // the forged stamped IKE initiation falls to the fabric zone.
    let inactive = BTreeMap::from([(1, inactive_ha_runtime(now_secs))]);
    assert_eq!(
        gate_fabric_zone_override_on_local_owner_rg(
            &state,
            &inactive,
            now_secs,
            Some(TEST_LAN_ZONE_ID),
            reth_addr,
        ),
        None
    );
    // A destination with no RG-bound owning interface (owner 0 — e.g. the
    // fabric peer address or an lo0 address) -> stripped, never trusted.
    let no_rg_dst = IpAddr::V4(std::net::Ipv4Addr::new(10, 99, 13, 1));
    assert_eq!(owner_rg_for_local_address(&state, no_rg_dst), 0);
    assert_eq!(
        gate_fabric_zone_override_on_local_owner_rg(
            &state,
            &active,
            now_secs,
            Some(TEST_LAN_ZONE_ID),
            no_rg_dst,
        ),
        None
    );
    // No stamp -> None in, None out.
    assert_eq!(
        gate_fabric_zone_override_on_local_owner_rg(&state, &active, now_secs, None, reth_addr),
        None
    );
}

// #6458: the zone -> RG-bound-member map drives the RG-binding check. The
// fixture's lan (reth1.0, RG 2) and wan (reth0.80, RG 1) zones map to
// their single RGs; the fabric parent (ge-0/0/0, RG 0, unzoned here)
// contributes nothing.
#[test]
fn zone_to_rgs_built_from_member_redundancy_groups_6458() {
    let state = build_forwarding_state(&nat_snapshot_with_fabric());
    assert_eq!(state.zone_to_rgs.get(&TEST_LAN_ZONE_ID), Some(&vec![2]));
    assert_eq!(state.zone_to_rgs.get(&TEST_WAN_ZONE_ID), Some(&vec![1]));
    assert!(
        state.zone_to_rgs.len() == 2,
        "only RG-bound zones are mapped: {:?}",
        state.zone_to_rgs
    );
}

#[test]
fn zone_encoded_fabric_ingress_skips_dynamic_neighbor_learning() {
    let state = build_forwarding_state(&nat_snapshot_with_fabric());
    let mut frame = vec![0u8; 64];
    frame[6..12].copy_from_slice(&[0x02, 0xbf, 0x72, FABRIC_ZONE_MAC_MAGIC, 0x00, 0x01]);
    let mut area = MmapArea::new(4096).expect("mmap");
    area.slice_mut(0, frame.len())
        .expect("slice")
        .copy_from_slice(&frame);
    let neighbors = Arc::new(ShardedNeighborMap::new());
    let mut last_learned = LearnedNeighborDedup::default();
    let meta = UserspaceDpMeta {
        magic: USERSPACE_META_MAGIC,
        version: USERSPACE_META_VERSION,
        length: std::mem::size_of::<UserspaceDpMeta>() as u16,
        ingress_ifindex: 21,
        ..UserspaceDpMeta::default()
    };
    learn_dynamic_neighbor_from_packet(
        &area,
        XdpDesc {
            addr: 0,
            len: frame.len() as u32,
            options: 0,
        },
        meta,
        IpAddr::V4(Ipv4Addr::new(10, 0, 61, 100)),
        super::super::neighbor::monotonic_nanos(),
        &mut last_learned,
        &state,
        &neighbors,
    );
    assert!(neighbors.is_empty());
}

fn learn_source_mac_for_test(
    forwarding: &ForwardingState,
    neighbors: &Arc<ShardedNeighborMap>,
    ingress_ifindex: i32,
    src_ip: IpAddr,
    src_mac: [u8; 6],
) {
    let mut frame = vec![0u8; 64];
    frame[6..12].copy_from_slice(&src_mac);
    let mut area = MmapArea::new(4096).expect("mmap");
    area.slice_mut(0, frame.len())
        .expect("slice")
        .copy_from_slice(&frame);
    let meta = UserspaceDpMeta {
        magic: USERSPACE_META_MAGIC,
        version: USERSPACE_META_VERSION,
        length: std::mem::size_of::<UserspaceDpMeta>() as u16,
        ingress_ifindex: ingress_ifindex as u32,
        ..UserspaceDpMeta::default()
    };
    learn_dynamic_neighbor_from_packet(
        &area,
        XdpDesc {
            addr: 0,
            len: frame.len() as u32,
            options: 0,
        },
        meta,
        src_ip,
        super::super::neighbor::monotonic_nanos(),
        &mut LearnedNeighborDedup::default(),
        forwarding,
        neighbors,
    );
}

fn v2_fabric_source_mac_for_test(forwarding: &mut ForwardingState) -> [u8; 6] {
    let scope_id =
        crate::afxdp::forwarding::fabric_nat_scope_stamp_id(TEST_LAN_ZONE_ID, "reth0.7", "default");
    forwarding
        .ifindex_to_fabric_nat_scope_id
        .insert(21, scope_id);
    forwarding.fabric_nat_scope_id_to_identity.insert(
        scope_id,
        crate::afxdp::types::FabricNatScopeIdentity {
            zone_id: TEST_LAN_ZONE_ID,
            ifindex: 21,
            redundancy_group: 1,
        },
    );
    let source_mac = crate::afxdp::forwarding::resolve_fabric_redirect_for_ingress_identity(
        forwarding,
        Some(TEST_LAN_ZONE_ID),
        Some(21),
    )
    .and_then(|redirect| redirect.src_mac)
    .expect("V2 ingress-identity fabric source stamp");
    assert_eq!(
        &source_mac[..3],
        &[0x02, 0xbf, 0x73],
        "the producer must return a V2 interface-scope stamp"
    );
    source_mac
}

/// #12051 F2(c) / M8 fail-on-revert: a real V2 fabric source stamp on fabric
/// ingress is synthetic, not a host neighbor. M8 (V1-only neighbor skip)
/// learns the V2 MAC and creates a dynamic-neighbor entry, turning this RED.
#[test]
fn v2_stamped_fabric_ingress_skips_dynamic_neighbor_learning_12051() {
    let mut forwarding = build_forwarding_state(&nat_snapshot_with_fabric());
    let stamp = v2_fabric_source_mac_for_test(&mut forwarding);
    forwarding.connected_v4_by_ifindex.insert(
        21,
        vec![PrefixV4::from_net(
            "198.18.0.0/24".parse().expect("connected prefix"),
        )],
    );
    let neighbors = Arc::new(ShardedNeighborMap::new());
    let control_ip = IpAddr::V4(Ipv4Addr::new(198, 18, 0, 10));
    let stamp_ip = IpAddr::V4(Ipv4Addr::new(198, 18, 0, 11));

    learn_source_mac_for_test(
        &forwarding,
        &neighbors,
        21,
        control_ip,
        [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01],
    );
    assert!(
        neighbors.get(&(21, control_ip)).is_some(),
        "a normal unicast source on the fabric ingress must be learnable"
    );
    learn_source_mac_for_test(&forwarding, &neighbors, 21, stamp_ip, stamp);
    assert!(
        neighbors.get(&(21, stamp_ip)).is_none(),
        "a V2-stamped fabric source must not enter the dynamic-neighbor map"
    );
}

/// #12051 F2(c) / M7+M8 fail-on-revert: synthetic V1 and V2 stamp-shaped
/// source MACs on native ingress still take the shared, ingress-agnostic
/// neighbor-skip path. M7 (skip only on fabric ingress) and M8 (V1-only skip)
/// both learn the V2 native-ingress source; M7 also learns V1, turning this
/// RED. The ordinary-MAC control proves the native learn path is live.
#[test]
fn stamped_native_ingress_skips_dynamic_neighbor_learning_12051() {
    let mut forwarding = build_forwarding_state(&nat_snapshot_with_fabric());
    let v2_stamp = v2_fabric_source_mac_for_test(&mut forwarding);
    forwarding.connected_v4_by_ifindex.insert(
        5,
        vec![PrefixV4::from_net(
            "198.18.0.0/24".parse().expect("connected prefix"),
        )],
    );
    let v1_stamp = [0x02, 0xbf, 0x72, FABRIC_ZONE_MAC_MAGIC, 0x00, 0x01];
    let neighbors = Arc::new(ShardedNeighborMap::new());
    let control_ip = IpAddr::V4(Ipv4Addr::new(198, 18, 0, 20));
    let v1_ip = IpAddr::V4(Ipv4Addr::new(198, 18, 0, 21));
    let v2_ip = IpAddr::V4(Ipv4Addr::new(198, 18, 0, 22));

    learn_source_mac_for_test(
        &forwarding,
        &neighbors,
        5,
        control_ip,
        [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x02],
    );
    assert!(
        neighbors.get(&(5, control_ip)).is_some(),
        "a normal unicast source on native ingress must be learnable"
    );
    learn_source_mac_for_test(&forwarding, &neighbors, 5, v1_ip, v1_stamp);
    learn_source_mac_for_test(&forwarding, &neighbors, 5, v2_ip, v2_stamp);
    assert!(
        neighbors.get(&(5, v1_ip)).is_none(),
        "a V1 stamp-shaped native source must not enter the dynamic-neighbor map"
    );
    assert!(
        neighbors.get(&(5, v2_ip)).is_none(),
        "a V2 stamp-shaped native source must not enter the dynamic-neighbor map"
    );
}

#[test]
fn manager_neighbor_replace_filters_connected_directed_broadcast_11033() {
    let mut coordinator = Coordinator::new();
    let broadcast = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 255));
    let unicast = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 42));
    let entry = NeighborEntry {
        mac: [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff],
    };
    coordinator
        .refresh_runtime_snapshot(&ConfigSnapshot {
            interfaces: vec![
                InterfaceSnapshot {
                    name: "ge-0-0-0".into(),
                    ifindex: 13,
                    addresses: vec![crate::protocol::InterfaceAddressSnapshot {
                        family: "inet".into(),
                        address: "192.168.1.1/24".into(),
                        scope: 0,
                        ..Default::default()
                    }],
                    ..Default::default()
                },
                InterfaceSnapshot {
                    name: "ge-0-0-1".into(),
                    ifindex: 99,
                    addresses: vec![crate::protocol::InterfaceAddressSnapshot {
                        family: "inet".into(),
                        address: "203.0.113.1/24".into(),
                        scope: 0,
                        ..Default::default()
                    }],
                    ..Default::default()
                },
            ],
            neighbors: vec![
                NeighborSnapshot {
                    interface: "ge-0-0-0".into(),
                    ifindex: 13,
                    family: "inet".into(),
                    ip: broadcast.to_string(),
                    mac: "aa:bb:cc:dd:ee:ff".into(),
                    state: "stale".into(),
                    ..Default::default()
                },
                NeighborSnapshot {
                    interface: "ge-0-0-1".into(),
                    ifindex: 99,
                    family: "inet".into(),
                    ip: broadcast.to_string(),
                    mac: "aa:bb:cc:dd:ee:ff".into(),
                    state: "stale".into(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        })
        .expect("connected interface snapshot must apply");
    assert!(
        !coordinator
            .forwarding
            .neighbors
            .contains_key(&(13, broadcast)),
        "full snapshot must not import a connected directed-broadcast neighbor"
    );
    assert!(
        !coordinator
            .neighbors
            .manager_keys
            .lock()
            .expect("manager keys")
            .contains(&(13, broadcast)),
        "full snapshot must not retain a manager key for the rejected neighbor"
    );
    assert!(
        coordinator
            .forwarding
            .neighbors
            .contains_key(&(99, broadcast)),
        "the same address remains importable as a neighbor on another egress"
    );
    assert!(
        coordinator
            .neighbors
            .manager_keys
            .lock()
            .expect("manager keys")
            .contains(&(99, broadcast)),
        "snapshot refresh must retain the neighbor key on the unrelated egress"
    );
    assert!(coordinator.apply_manager_neighbors(
        true,
        0,
        &[
            (13, broadcast, entry),
            (13, unicast, entry),
            (99, broadcast, entry),
        ],
    ));

    assert!(
        !coordinator
            .forwarding
            .neighbors
            .contains_key(&(13, broadcast)),
        "manager replace must not import connected directed-broadcast snapshot rows"
    );
    assert!(
        coordinator
            .dynamic_neighbors_ref()
            .get(&(13, broadcast))
            .is_none(),
        "rejected manager row must not leak into runtime neighbor state"
    );
    assert!(
        coordinator
            .dynamic_neighbors_ref()
            .get(&(99, broadcast))
            .is_some(),
        "manager replace must keep the address usable on an unrelated egress"
    );
    assert!(
        lookup_neighbor_entry(
            &coordinator.forwarding,
            Some(coordinator.dynamic_neighbors_ref()),
            99,
            broadcast,
        )
        .is_some(),
        "the same address remains resolvable on a non-broadcast egress"
    );
    assert!(
        lookup_neighbor_entry(
            &coordinator.forwarding,
            Some(coordinator.dynamic_neighbors_ref()),
            13,
            unicast,
        )
        .is_some(),
        "the replace must retain the ordinary unicast control neighbor"
    );
}
#[test]
fn manager_neighbor_mirror_cannot_replace_live_mac_without_confirmation_13951() {
    let mut coordinator = Coordinator::new();
    let target = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 50));
    let original = NeighborEntry {
        mac: [0x02, 0, 0, 0, 0, 1],
    };
    let spoofed = NeighborEntry {
        mac: [0x02, 0, 0, 0, 0, 2],
    };
    assert!(coordinator.apply_manager_neighbors(true, 1, &[(7, target, original)]));
    assert!(coordinator.apply_manager_neighbors(true, 2, &[(7, target, original)]));
    assert!(coordinator.apply_manager_neighbors(true, 3, &[(7, target, spoofed)]));
    assert_eq!(
        lookup_neighbor_entry(
            &coordinator.forwarding,
            Some(coordinator.dynamic_neighbors_ref()),
            7,
            target,
        )
        .map(|entry| entry.mac),
        Some(original.mac),
        "an unconfirmed mirror MAC change must preserve the live binding"
    );

    coordinator
        .dynamic_neighbors_ref()
        .insert((7, target), spoofed);
    assert!(coordinator.apply_manager_neighbors(true, 4, &[(7, target, spoofed)]));
    assert_eq!(
        lookup_neighbor_entry(
            &coordinator.forwarding,
            Some(coordinator.dynamic_neighbors_ref()),
            7,
            target,
        )
        .map(|entry| entry.mac),
        Some(spoofed.mac),
        "a matching monitor-confirmed binding must converge"
    );

    let permanent = NeighborEntry {
        mac: [0x02, 0, 0, 0, 0, 3],
    };
    assert!(coordinator.apply_manager_neighbors_with_permanent(
        true,
        5,
        &[(7, target, permanent)],
        &[(7, target)],
    ));
    assert_eq!(
        coordinator
            .forwarding
            .neighbors
            .get(&(7, target))
            .map(|entry| entry.mac),
        Some(permanent.mac),
        "a NUD_PERMANENT row may replace a live binding"
    );
}

/// #16555: the va71 subject cell — a same-plan config apply carrying a
/// spoofed STALE kernel row must not launder the attacker MAC into the
/// static table, the fence must then still admit the genuine MAC once
/// the monitor confirms it, and a permanent row may still replace.
/// Fail-on-revert: restoring the unconditional `populate_neighbors`
/// insert installs the spoofed MAC at the refresh and every assertion
/// on `original.mac` below flips.
#[test]
fn snapshot_refresh_cannot_launder_refused_neighbor_mac_16555() {
    let mut coordinator = Coordinator::new();
    let target = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 50));
    let original = NeighborEntry {
        mac: [0x02, 0, 0, 0, 0, 1],
    };
    let spoofed = NeighborEntry {
        mac: [0x02, 0, 0, 0, 0, 2],
    };
    let snap = |mac: [u8; 6], state: &str| ConfigSnapshot {
        neighbors: vec![NeighborSnapshot {
            interface: "ge-0-0-1".to_string(),
            ifindex: 7,
            family: "inet".to_string(),
            ip: target.to_string(),
            mac: format!(
                "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
            ),
            state: state.to_string(),
            ..Default::default()
        }],
        ..Default::default()
    };
    let lookup = |coordinator: &Coordinator| {
        lookup_neighbor_entry(
            &coordinator.forwarding,
            Some(coordinator.dynamic_neighbors_ref()),
            7,
            target,
        )
        .map(|entry| entry.mac)
    };
    // Baseline: the genuine MAC G is the live static binding, installed
    // twice (the second install is the live binding the fence defends).
    assert!(coordinator.apply_manager_neighbors(true, 1, &[(7, target, original)]));
    assert!(coordinator.apply_manager_neighbors(true, 2, &[(7, target, original)]));
    // Control: the mirror fence refuses the spoofed MAC.
    assert!(coordinator.apply_manager_neighbors(true, 3, &[(7, target, spoofed)]));
    assert_eq!(lookup(&coordinator), Some(original.mac));
    // THE DEFECT LEG: a config apply (same-plan refresh) whose snapshot
    // carries the spoof-updated kernel row (STALE, not permanent) must
    // keep G, not install the attacker MAC as the static binding.
    coordinator
        .refresh_runtime_snapshot(&snap(spoofed.mac, "stale"))
        .expect("refresh must succeed");
    assert_eq!(
        lookup(&coordinator),
        Some(original.mac),
        "a config apply must not launder the mirror-refused MAC into the static table"
    );
    assert_eq!(
        coordinator
            .forwarding
            .neighbors
            .get(&(7, target))
            .map(|e| e.mac),
        Some(original.mac),
        "the static table itself must retain G after the spoofed refresh"
    );
    // Self-perpetuation check: the genuine mirror re-push must not be
    // refused in favour of a laundered attacker MAC. (Pre-fix the
    // laundered MAC became the defended prior and this stayed spoofed.)
    assert!(coordinator.apply_manager_neighbors(true, 4, &[(7, target, original)]));
    assert_eq!(lookup(&coordinator), Some(original.mac));
    // Convergence: once the monitor's dynamic cache confirms the new
    // MAC, both the mirror and a subsequent refresh admit it.
    coordinator
        .dynamic_neighbors_ref()
        .insert((7, target), spoofed);
    assert!(coordinator.apply_manager_neighbors(true, 5, &[(7, target, spoofed)]));
    assert_eq!(lookup(&coordinator), Some(spoofed.mac));
    coordinator
        .refresh_runtime_snapshot(&snap(spoofed.mac, "stale"))
        .expect("confirmed refresh must succeed");
    assert_eq!(
        lookup(&coordinator),
        Some(spoofed.mac),
        "a dynamic-confirmed MAC must converge through a config apply"
    );
    // Permanent exception through the build boundary.
    let permanent = NeighborEntry {
        mac: [0x02, 0, 0, 0, 0, 3],
    };
    coordinator
        .refresh_runtime_snapshot(&snap(permanent.mac, "permanent"))
        .expect("permanent refresh must succeed");
    assert_eq!(
        lookup(&coordinator),
        Some(permanent.mac),
        "a NUD_PERMANENT snapshot row may replace the live binding"
    );
}

/// #16555 twin: the full-reconcile build (`build_reconcile_forwarding`,
/// previous = live forwarding) must fence the same spoofed row the
/// same-plan refresh fences. Drives the production reconcile build
/// entry directly; a worker-spawning `reconcile()` is not needed to
/// prove the build boundary.
#[test]
fn reconcile_build_cannot_launder_refused_neighbor_mac_16555() {
    let mut coordinator = Coordinator::new();
    let target = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 51));
    let original = NeighborEntry {
        mac: [0x02, 0, 0, 0, 0, 1],
    };
    let _spoofed = NeighborEntry {
        mac: [0x02, 0, 0, 0, 0, 2],
    };
    assert!(coordinator.apply_manager_neighbors(true, 1, &[(7, target, original)]));
    assert!(coordinator.apply_manager_neighbors(true, 2, &[(7, target, original)]));
    let spoofed_snap = ConfigSnapshot {
        neighbors: vec![NeighborSnapshot {
            interface: "ge-0-0-1".to_string(),
            ifindex: 7,
            family: "inet".to_string(),
            ip: target.to_string(),
            mac: "02:00:00:00:00:02".to_string(),
            state: "stale".to_string(),
            ..Default::default()
        }],
        ..Default::default()
    };
    // Drive the production dynamic-carrying build with previous = the
    // live forwarding — the exact call `build_reconcile_forwarding`
    // makes — without spawning workers.
    let built = crate::afxdp::forwarding_build::build_forwarding_state_with_policy_counters_previous_and_dynamic(
        &spoofed_snap,
        &coordinator.policy_counters,
        &coordinator.nat_counters,
        Some(&coordinator.forwarding),
        Some(coordinator.dynamic_neighbors_ref()),
    )
    .expect("reconcile build must succeed");
    assert_eq!(
        built.neighbors.get(&(7, target)).map(|e| e.mac),
        Some(original.mac),
        "the full-reconcile build must retain G against a spoofed STALE row"
    );
}

#[test]
fn manager_neighbor_replace_preserves_packet_learned_entries() {
    let mut coordinator = Coordinator::new();
    coordinator.dynamic_neighbors_ref().insert(
        (
            5,
            IpAddr::V6(Ipv6Addr::new(
                0x2001, 0x559, 0x8585, 0xef00, 0x1266, 0x6aff, 0xfe0b, 0xd017,
            )),
        ),
        NeighborEntry {
            mac: [0x10, 0x66, 0x6a, 0x0b, 0xd0, 0x17],
        },
    );

    coordinator.apply_manager_neighbors(
        true,
        0,
        &[(
            13,
            IpAddr::V4(Ipv4Addr::new(172, 16, 80, 200)),
            NeighborEntry {
                mac: [0x56, 0x4a, 0xe8, 0x1e, 0xa8, 0x32],
            },
        )],
    );

    let neighbors = coordinator.dynamic_neighbors_ref();
    assert_eq!(neighbors.len(), 2);
    assert!(neighbors.contains_key(&(
        5,
        IpAddr::V6(Ipv6Addr::new(
            0x2001, 0x559, 0x8585, 0xef00, 0x1266, 0x6aff, 0xfe0b, 0xd017,
        ))
    )));
    assert!(neighbors.contains_key(&(13, IpAddr::V4(Ipv4Addr::new(172, 16, 80, 200)))));
}

#[test]
fn manager_neighbor_replace_overrides_snapshot_neighbor_entry() {
    let mut coordinator = Coordinator::new();
    let target = IpAddr::V4(Ipv4Addr::new(172, 16, 80, 200));
    coordinator
        .refresh_runtime_snapshot(&ConfigSnapshot {
            neighbors: vec![NeighborSnapshot {
                ifindex: 13,
                family: "inet".to_string(),
                ip: target.to_string(),
                mac: "00:11:22:33:44:55".to_string(),
                state: "reachable".to_string(),
                ..Default::default()
            }],
            ..Default::default()
        })
        .expect("refresh_runtime_snapshot must succeed");

    let before = lookup_neighbor_entry(
        &coordinator.forwarding,
        Some(coordinator.dynamic_neighbors_ref()),
        13,
        target,
    )
    .expect("snapshot neighbor");
    assert_eq!(before.mac, [0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);

    coordinator.apply_manager_neighbors_with_permanent(
        true,
        0,
        &[(
            13,
            target,
            NeighborEntry {
                mac: [0x56, 0x4a, 0xe8, 0x1e, 0xa8, 0x32],
            },
        )],
        &[(13, target)],
    );

    let after = lookup_neighbor_entry(
        &coordinator.forwarding,
        Some(coordinator.dynamic_neighbors_ref()),
        13,
        target,
    )
    .expect("updated manager neighbor");
    assert_eq!(after.mac, [0x56, 0x4a, 0xe8, 0x1e, 0xa8, 0x32]);
}

#[test]
fn manager_neighbor_replace_removes_snapshot_seeded_neighbor_entry() {
    let mut coordinator = Coordinator::new();
    let target = IpAddr::V4(Ipv4Addr::new(172, 16, 80, 200));
    coordinator
        .refresh_runtime_snapshot(&ConfigSnapshot {
            neighbors: vec![NeighborSnapshot {
                ifindex: 13,
                family: "inet".to_string(),
                ip: target.to_string(),
                mac: "00:11:22:33:44:55".to_string(),
                state: "reachable".to_string(),
                ..Default::default()
            }],
            ..Default::default()
        })
        .expect("refresh_runtime_snapshot must succeed");

    coordinator.apply_manager_neighbors(true, 0, &[]);

    assert!(
        lookup_neighbor_entry(
            &coordinator.forwarding,
            Some(coordinator.dynamic_neighbors_ref()),
            13,
            target,
        )
        .is_none()
    );
}

#[test]
fn refresh_runtime_snapshot_clears_old_manager_neighbor_cache_entries() {
    let mut coordinator = Coordinator::new();
    let target = IpAddr::V4(Ipv4Addr::new(172, 16, 80, 200));
    coordinator.apply_manager_neighbors(
        true,
        0,
        &[(
            13,
            target,
            NeighborEntry {
                mac: [0x56, 0x4a, 0xe8, 0x1e, 0xa8, 0x32],
            },
        )],
    );
    assert!(
        coordinator
            .dynamic_neighbors_ref()
            .contains_key(&(13, target))
    );

    coordinator
        .refresh_runtime_snapshot(&ConfigSnapshot::default())
        .expect("refresh_runtime_snapshot must succeed");

    assert!(
        !coordinator
            .dynamic_neighbors_ref()
            .contains_key(&(13, target))
    );
    assert!(
        lookup_neighbor_entry(
            &coordinator.forwarding,
            Some(coordinator.dynamic_neighbors_ref()),
            13,
            target,
        )
        .is_none()
    );
}

// #6034 fail-on-revert guard: the replace-generation fence must REJECT a stale
// or reordered authoritative replace (generation <= last applied) without
// clobbering the newer table, ACCEPT a strictly higher generation, and expose
// the applied generation for the manager ACK. Reverting the fence in
// apply_manager_neighbors lets the stale replace overwrite the table and fails
// the "must not clobber" assertions.
#[test]
fn manager_neighbor_replace_generation_fences_stale_and_reordered() {
    let mut coordinator = Coordinator::new();
    let target = IpAddr::V4(Ipv4Addr::new(172, 16, 80, 200));
    let mac_a = NeighborEntry {
        mac: [0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa],
    };
    let mac_b = NeighborEntry {
        mac: [0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb],
    };

    let lookup_mac = |coordinator: &Coordinator| {
        lookup_neighbor_entry(
            &coordinator.forwarding,
            Some(coordinator.dynamic_neighbors_ref()),
            13,
            target,
        )
        .expect("manager neighbor entry present")
        .mac
    };

    // Generation 5 applies and advances the ACK.
    assert!(coordinator.apply_manager_neighbors(true, 5, &[(13, target, mac_a)]));
    assert_eq!(coordinator.last_applied_manager_neighbor_generation(), 5);
    assert_eq!(lookup_mac(&coordinator), mac_a.mac);

    // A reordered / stale replace at generation 4 is REJECTED; table unchanged.
    assert!(!coordinator.apply_manager_neighbors(true, 4, &[(13, target, mac_b)]));
    assert_eq!(coordinator.last_applied_manager_neighbor_generation(), 5);
    assert_eq!(
        lookup_mac(&coordinator),
        mac_a.mac,
        "a stale replace must not clobber the newer table"
    );

    // A duplicate at the SAME generation 5 is also rejected (fence is `<=`).
    assert!(!coordinator.apply_manager_neighbors(true, 5, &[(13, target, mac_b)]));
    assert_eq!(lookup_mac(&coordinator), mac_a.mac);

    // A strictly higher generation 6 applies and advances the ACK.
    assert!(coordinator.apply_manager_neighbors_with_permanent(
        true,
        6,
        &[(13, target, mac_b)],
        &[(13, target)],
    ));
    assert_eq!(coordinator.last_applied_manager_neighbor_generation(), 6);
    assert_eq!(lookup_mac(&coordinator), mac_b.mac);
}

// #6034: a generation-0 (unversioned / pre-#6034) push bypasses the fence and
// is always applied, and it does NOT disturb the applied-generation ACK — so a
// mixed-version older manager keeps working unchanged.
#[test]
fn manager_neighbor_unversioned_generation_bypasses_fence() {
    let mut coordinator = Coordinator::new();
    let target = IpAddr::V4(Ipv4Addr::new(172, 16, 80, 200));
    let mac_a = NeighborEntry {
        mac: [0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa],
    };
    let mac_b = NeighborEntry {
        mac: [0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb],
    };
    let lookup_mac = |coordinator: &Coordinator| {
        lookup_neighbor_entry(
            &coordinator.forwarding,
            Some(coordinator.dynamic_neighbors_ref()),
            13,
            target,
        )
        .expect("manager neighbor entry present")
        .mac
    };

    assert!(coordinator.apply_manager_neighbors(true, 9, &[(13, target, mac_a)]));
    assert_eq!(coordinator.last_applied_manager_neighbor_generation(), 9);

    // Unversioned push (generation 0) applies regardless and leaves the fence.
    assert!(coordinator.apply_manager_neighbors_with_permanent(
        true,
        0,
        &[(13, target, mac_b)],
        &[(13, target)],
    ));
    assert_eq!(
        coordinator.last_applied_manager_neighbor_generation(),
        9,
        "an unversioned push must not advance the applied-generation ACK"
    );
    assert_eq!(lookup_mac(&coordinator), mac_b.mac);
}

#[test]
fn new_flow_to_inactive_owner_rg_uses_zone_encoded_fabric_redirect() {
    let state = build_forwarding_state(&nat_snapshot_with_fabric());
    let now_secs = monotonic_nanos() / 1_000_000_000;
    let ha_state = BTreeMap::from([(1, inactive_ha_runtime(now_secs))]);
    let routed =
        lookup_forwarding_resolution(&state, IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))).resolution;
    let (from_zone, _) = zone_pair_for_flow(&state, 24, routed.egress_ifindex);
    let redirected = finalize_new_flow_ha_resolution(
        &state,
        &ha_state,
        now_secs,
        routed,
        false,
        false,
        24,
        state.zone_name_to_id.get(&from_zone).copied().unwrap_or(0),
        0,
    );
    assert_eq!(
        redirected.disposition,
        ForwardingDisposition::FabricRedirect
    );
    assert_eq!(
        redirected.src_mac,
        Some([0x02, 0xbf, 0x72, FABRIC_ZONE_MAC_MAGIC, 0x00, 0x01])
    );
}

#[test]
fn new_flow_from_fabric_keeps_forward_candidate_when_owner_rg_inactive() {
    let state = build_forwarding_state(&nat_snapshot_with_fabric());
    let now_secs = monotonic_nanos() / 1_000_000_000;
    let ha_state = BTreeMap::from([(1, inactive_ha_runtime(now_secs))]);
    let routed =
        lookup_forwarding_resolution(&state, IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))).resolution;
    let resolved =
        finalize_new_flow_ha_resolution(&state, &ha_state, now_secs, routed, true, true, 21, 1, 0);
    assert_eq!(
        resolved.disposition,
        ForwardingDisposition::ForwardCandidate
    );
    assert_eq!(resolved.egress_ifindex, routed.egress_ifindex);
}

/// A fabric-ingress tunnel packet may not undo the outer-RG gate by restoring
/// its ForwardCandidate, even while the tunnel endpoint RG remains active.
#[test]
fn tunnel_outer_rg_inactive_drops_new_fabric_ingress_flow_13980() {
    let mut snapshot = native_gre_snapshot(true);
    snapshot.interfaces[0].redundancy_group = 2;
    let state = build_forwarding_state(&snapshot);
    let now = monotonic_nanos() / 1_000_000_000;
    let ha = BTreeMap::from([(1, active_ha_runtime(now)), (2, inactive_ha_runtime(now))]);
    let tunnel = resolve_tunnel_forwarding_resolution(&state, None, 1, 0);
    assert_eq!(tunnel.disposition, ForwardingDisposition::ForwardCandidate);
    let finalized = finalize_new_flow_ha_resolution(&state, &ha, now, tunnel, true, true, 21, 1, 0);
    assert_eq!(
        finalized.disposition,
        ForwardingDisposition::HAInactive,
        "fabric ingress must not reinstate tunnel forwarding on peer-owned outer RG2"
    );
}

#[test]
fn fabric_originated_reverse_session_prefers_local_client_delivery_when_rg_active() {
    let state = build_forwarding_state(&nat_snapshot_with_fabric());
    let ha_state = BTreeMap::from([(2, active_ha_runtime(monotonic_nanos() / 1_000_000_000))]);
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::new());
    dynamic_neighbors.insert(
        (24, IpAddr::V4(Ipv4Addr::new(10, 0, 61, 102))),
        NeighborEntry {
            mac: [0xde, 0xad, 0xbe, 0xef, 0x00, 0x01],
        },
    );

    let resolved = reverse_resolution_for_session(
        &state,
        &ha_state,
        &dynamic_neighbors,
        IpAddr::V4(Ipv4Addr::new(10, 0, 61, 102)),
        1,
        true,
        monotonic_nanos() / 1_000_000_000,
        false,
    );

    assert_eq!(
        resolved.disposition,
        ForwardingDisposition::ForwardCandidate
    );
    assert_eq!(resolved.egress_ifindex, 24);
    assert_eq!(resolved.tx_ifindex, 24);
}

#[test]
fn fabric_originated_reverse_session_uses_zone_encoded_fabric_redirect_when_client_rg_inactive() {
    let state = build_forwarding_state(&nat_snapshot_with_fabric());
    let ha_state = BTreeMap::from([(2, inactive_ha_runtime(monotonic_nanos() / 1_000_000_000))]);
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::new());

    let resolved = reverse_resolution_for_session(
        &state,
        &ha_state,
        &dynamic_neighbors,
        IpAddr::V4(Ipv4Addr::new(10, 0, 61, 102)),
        1,
        true,
        monotonic_nanos() / 1_000_000_000,
        false,
    );

    assert_eq!(resolved.disposition, ForwardingDisposition::FabricRedirect);
    assert_eq!(resolved.egress_ifindex, 21);
    assert_eq!(resolved.tx_ifindex, 21);
    assert_eq!(
        resolved.src_mac,
        Some([0x02, 0xbf, 0x72, FABRIC_ZONE_MAC_MAGIC, 0x00, 0x01])
    );
}

// #4082: the cross-chassis fabric redirect must prefer a fabric whose local
// parent carrier is UP so a dual-fabric cluster fails over to the secondary
// when the primary parent goes down. RED-on-revert: reverting the selection to
// the pre-#4082 pin-to-first-resolvable makes the fab0-DOWN case pick fab0 and
// blackhole.
#[test]
fn fabric_redirect_prefers_up_fabric_4082() {
    let fab0 = FabricLink {
        parent_ifindex: 21,
        overlay_ifindex: 101,
        peer_addr: IpAddr::V4(Ipv4Addr::new(10, 99, 13, 2)),
        peer_mac: [0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0xee],
        local_mac: [0x02, 0xbf, 0x72, 0xff, 0x00, 0x01],
        up: true,
        link_authenticated: false,
    };
    let fab1 = FabricLink {
        parent_ifindex: 22,
        overlay_ifindex: 102,
        peer_addr: IpAddr::V4(Ipv4Addr::new(10, 99, 14, 2)),
        peer_mac: [0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0xef],
        local_mac: [0x02, 0xbf, 0x72, 0xff, 0x00, 0x02],
        up: true,
        link_authenticated: false,
    };

    // fab0 DOWN, fab1 UP → select fab1. This is the failover the fix delivers;
    // reverting to the pin-to-first-resolvable selects fab0 (ifindex 21) here
    // and the redirect blackholes.
    let mut d0 = fab0;
    d0.up = false;
    let r = resolve_fabric_redirect_from_list(&[d0, fab1]).expect("redirect");
    assert_eq!(
        r.egress_ifindex, 22,
        "down primary must fail the redirect over to fab1"
    );
    assert_eq!(r.tx_ifindex, 22);
    assert_eq!(r.next_hop, Some(fab1.peer_addr));

    // Both UP → select fab0 (first in the stable Go-sorted order). No behavior
    // change for the common single- or dual-fabric-both-up case.
    let r = resolve_fabric_redirect_from_list(&[fab0, fab1]).expect("redirect");
    assert_eq!(
        r.egress_ifindex, 21,
        "both up selects the primary fab0 (unchanged from pre-#4082)"
    );

    // Both DOWN → fail-open to the first resolvable fabric (fab0). A blackhole
    // is no worse than a drop, and this preserves the pre-#4082 behavior for a
    // genuine all-fabrics-down state.
    let mut a = fab0;
    let mut b = fab1;
    a.up = false;
    b.up = false;
    let r = resolve_fabric_redirect_from_list(&[a, b]).expect("redirect");
    assert_eq!(
        r.egress_ifindex, 21,
        "all fabrics down falls open to the first resolvable fabric"
    );

    // Reversed order with fab1 the only up link still selects fab1 regardless of
    // position — selection is by up-state, not slot.
    let mut d1 = fab1;
    d1.up = false;
    let r = resolve_fabric_redirect_from_list(&[d1, fab0]).expect("redirect");
    assert_eq!(
        r.egress_ifindex, 21,
        "the up fabric is selected irrespective of list position"
    );
}

// #4082: a snapshot from a STALE daemon that omits the `up` wire field must
// deserialize to up=true (fail-open back-compat), while an explicit `up:false`
// is honored.
#[test]
fn fabric_snapshot_up_serde_default_true_4082() {
    let absent: FabricSnapshot =
        serde_json::from_str(r#"{"name":"fab0","parent_ifindex":21}"#).expect("parse absent up");
    assert!(
        absent.up,
        "an absent `up` field defaults to true (stale-daemon fail-open)"
    );

    let down: FabricSnapshot =
        serde_json::from_str(r#"{"name":"fab0","parent_ifindex":21,"up":false}"#)
            .expect("parse up=false");
    assert!(!down.up, "an explicit up=false is honored");

    let up: FabricSnapshot =
        serde_json::from_str(r#"{"name":"fab0","parent_ifindex":21,"up":true}"#)
            .expect("parse up=true");
    assert!(up.up, "an explicit up=true is honored");
}

#[test]
fn missing_neighbor_session_metadata_preserves_fabric_ingress() {
    let mut state = build_forwarding_state(&native_gre_pbr_snapshot(false));
    state.fabrics.push(FabricLink {
        parent_ifindex: 4,
        overlay_ifindex: 104,
        peer_addr: IpAddr::V4(Ipv4Addr::new(10, 99, 13, 2)),
        peer_mac: [0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0xee],
        local_mac: [0x02, 0xbf, 0x72, 0xff, 0x00, 0x01],
        up: true,
        link_authenticated: false,
    });
    let decision = SessionDecision {
        resolution: ForwardingResolution {
            disposition: ForwardingDisposition::MissingNeighbor,
            local_ifindex: 0,
            egress_ifindex: 13,
            tx_ifindex: 13,
            tunnel_endpoint_id: 0,
            next_hop: Some(IpAddr::V6(Ipv6Addr::new(
                0x2001, 0x559, 0x8585, 0x50, 0, 0, 0, 0x1,
            ))),
            neighbor_mac: None,
            src_mac: None,
            tx_vlan_id: 0,
            source_ifindex: 0,
            route_mtu: 0,
            transport_route_mtu: 0,
            outer_egress_ifindex: 0,
        },
        nat: NatDecision::default(),
        install_table_domain: 0,
        install_table_check: 0,
    };

    // #17021: the seed metadata comes from the SAME builder as the
    // transit install. A fabric arrival stamps NO ingress identity
    // (#7096): the local fabric member is not the peer's ingress.
    let metadata = crate::afxdp::session_glue::forward_session_metadata(
        crate::afxdp::session_glue::ForwardMetaInput {
            forwarding: &state,
            ingress_zone: TEST_LAN_ZONE_ID,
            egress_zone: TEST_WAN_ZONE_ID,
            ingress_ifindex: 11,
            ingress_vlan_id: 50,
            ingress_nat_scope_ifindex: None,
            logical_ingress_ifindex: None,
            fabric_ingress: true,
            decision,
            policy_result: None,
            nat64_reverse: None,
            owner_rg_id: None,
        },
    );

    assert_eq!(metadata.ingress_zone, 1);
    assert_eq!(metadata.egress_zone, 2);
    assert!(metadata.fabric_ingress);
    assert!(!metadata.is_reverse);
    assert_eq!(metadata.ingress_ifindex, 0);
    assert_eq!(metadata.ingress_vlan_id, 0);
}

#[test]
fn reverse_session_prefers_interface_snat_ipv4_local_delivery() {
    let state = build_forwarding_state(&nat_snapshot());
    let ha_state = BTreeMap::new();
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::new());

    let resolved = reverse_resolution_for_session(
        &state,
        &ha_state,
        &dynamic_neighbors,
        IpAddr::V4(Ipv4Addr::new(172, 16, 80, 8)),
        2,
        false,
        monotonic_nanos() / 1_000_000_000,
        false,
    );

    assert_eq!(resolved.disposition, ForwardingDisposition::LocalDelivery);
    assert_eq!(resolved.local_ifindex, 12);
    assert_eq!(resolved.egress_ifindex, 12);
    assert_eq!(resolved.tx_ifindex, 12);
}

#[test]
fn reverse_session_blocks_inactive_interface_snat_ipv4_local_delivery() {
    let state = build_forwarding_state(&nat_snapshot());
    let ha_state = BTreeMap::from([(1, inactive_ha_runtime(monotonic_nanos() / 1_000_000_000))]);
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::new());

    let resolved = reverse_resolution_for_session(
        &state,
        &ha_state,
        &dynamic_neighbors,
        IpAddr::V4(Ipv4Addr::new(172, 16, 80, 8)),
        2,
        false,
        monotonic_nanos() / 1_000_000_000,
        false,
    );

    assert_eq!(resolved.disposition, ForwardingDisposition::HAInactive);
    assert_eq!(resolved.local_ifindex, 12);
    assert_eq!(resolved.egress_ifindex, 12);
}

#[test]
fn reverse_session_prefers_interface_snat_ipv6_local_delivery() {
    let state = build_forwarding_state(&nat_snapshot());
    let ha_state = BTreeMap::new();
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::new());

    let resolved = reverse_resolution_for_session(
        &state,
        &ha_state,
        &dynamic_neighbors,
        "2001:559:8585:80::8".parse().expect("dst"),
        2,
        false,
        monotonic_nanos() / 1_000_000_000,
        false,
    );

    assert_eq!(resolved.disposition, ForwardingDisposition::LocalDelivery);
    assert_eq!(resolved.local_ifindex, 12);
    assert_eq!(resolved.egress_ifindex, 12);
    assert_eq!(resolved.tx_ifindex, 12);
}

#[test]
fn session_hit_keeps_interface_snat_ipv4_local_delivery() {
    let state = build_forwarding_state(&nat_snapshot());
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::new());
    let flow = SessionFlow {
        src_ip: IpAddr::V4(Ipv4Addr::new(172, 16, 80, 200)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(172, 16, 80, 8)),
        forward_key: SessionKey {
            addr_family: libc::AF_INET as u8,
            protocol: PROTO_TCP,
            src_ip: IpAddr::V4(Ipv4Addr::new(172, 16, 80, 200)),
            dst_ip: IpAddr::V4(Ipv4Addr::new(172, 16, 80, 8)),
            src_port: 5201,
            dst_port: 43600,
            discriminator: Default::default(),
            routing_domain: 0,
        },
    };
    let decision = SessionDecision {
        resolution: interface_nat_local_resolution(&state, flow.dst_ip, None)
            .expect("interface nat local delivery"),
        nat: NatDecision::default(),
        install_table_domain: 0,
        install_table_check: 0,
    };

    let resolved =
        lookup_forwarding_resolution_for_session(&state, &dynamic_neighbors, &flow, decision)
            .resolution;

    assert_eq!(resolved.disposition, ForwardingDisposition::LocalDelivery);
    assert_eq!(resolved.local_ifindex, 12);
}

#[test]
fn inactive_interface_snat_session_hit_redirects_to_fabric() {
    let state = build_forwarding_state(&nat_snapshot_with_fabric());
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::new());
    let ha_state = Arc::new(EpochArcSwap::from_pointee(BTreeMap::from([(
        1,
        inactive_ha_runtime(monotonic_nanos() / 1_000_000_000),
    )])));
    let flow = SessionFlow {
        src_ip: IpAddr::V4(Ipv4Addr::new(172, 16, 80, 200)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(172, 16, 80, 8)),
        forward_key: SessionKey {
            addr_family: libc::AF_INET as u8,
            protocol: PROTO_TCP,
            src_ip: IpAddr::V4(Ipv4Addr::new(172, 16, 80, 200)),
            dst_ip: IpAddr::V4(Ipv4Addr::new(172, 16, 80, 8)),
            src_port: 5201,
            dst_port: 43600,
            discriminator: Default::default(),
            routing_domain: 0,
        },
    };
    let decision = SessionDecision {
        resolution: interface_nat_local_resolution(&state, flow.dst_ip, None)
            .expect("interface nat local delivery"),
        nat: NatDecision::default(),
        install_table_domain: 0,
        install_table_check: 0,
    };

    let looked_up =
        lookup_forwarding_resolution_for_session(&state, &dynamic_neighbors, &flow, decision)
            .resolution;
    let blocked = enforce_ha_resolution(&state, &ha_state, looked_up);
    let redirected = redirect_via_fabric_if_needed(&state, blocked, 12, None);

    assert_eq!(
        redirected.disposition,
        ForwardingDisposition::FabricRedirect
    );
    assert_eq!(redirected.egress_ifindex, 21);
    assert_eq!(redirected.tx_ifindex, 21);
}

#[test]
fn session_hit_keeps_interface_snat_ipv6_local_delivery() {
    let state = build_forwarding_state(&nat_snapshot());
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::new());
    let flow = SessionFlow {
        src_ip: "2001:559:8585:80::200".parse().expect("src"),
        dst_ip: "2001:559:8585:80::8".parse().expect("dst"),
        forward_key: SessionKey {
            addr_family: libc::AF_INET6 as u8,
            protocol: PROTO_TCP,
            src_ip: "2001:559:8585:80::200".parse().expect("src"),
            dst_ip: "2001:559:8585:80::8".parse().expect("dst"),
            src_port: 5201,
            dst_port: 43600,
            discriminator: Default::default(),
            routing_domain: 0,
        },
    };
    let decision = SessionDecision {
        resolution: interface_nat_local_resolution(&state, flow.dst_ip, None)
            .expect("interface nat local delivery"),
        nat: NatDecision::default(),
        install_table_domain: 0,
        install_table_check: 0,
    };

    let resolved =
        lookup_forwarding_resolution_for_session(&state, &dynamic_neighbors, &flow, decision)
            .resolution;

    assert_eq!(resolved.disposition, ForwardingDisposition::LocalDelivery);
    assert_eq!(resolved.local_ifindex, 12);
}

#[test]
fn embedded_icmp_to_inactive_owner_rg_uses_zone_encoded_fabric_redirect() {
    let state = build_forwarding_state(&nat_snapshot_with_fabric());
    let ha_state = BTreeMap::from([(2, inactive_ha_runtime(monotonic_nanos() / 1_000_000_000))]);
    let icmp_match = EmbeddedIcmpMatch {
        reply_reverse: None,
        nat: NatDecision {
            rewrite_src: Some(IpAddr::V4(Ipv4Addr::new(172, 16, 80, 8))),
            ..NatDecision::default()
        },
        original_src: IpAddr::V4(Ipv4Addr::new(10, 0, 61, 102)),
        original_src_port: 33434,
        original_dst: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)),
        original_dst_port: 33434,
        embedded_proto: PROTO_UDP,
        resolution: ForwardingResolution {
            disposition: ForwardingDisposition::ForwardCandidate,
            local_ifindex: 0,
            egress_ifindex: 24,
            tx_ifindex: 24,
            tunnel_endpoint_id: 0,
            next_hop: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 61, 102))),
            neighbor_mac: Some([0x00, 0x11, 0x22, 0x33, 0x44, 0x55]),
            src_mac: Some([0x02, 0xbf, 0x72, 0x01, 0x00, 0x01]),
            tx_vlan_id: 0,
            source_ifindex: 0,
            route_mtu: 0,
            transport_route_mtu: 0,
            outer_egress_ifindex: 0,
        },
        metadata: SessionMetadata { peer_egress_ifindex: None, forward_wire_alias_origin: false, ingress_zone: TEST_WAN_ZONE_ID,
        egress_zone: TEST_LAN_ZONE_ID,
        ingress_zone_check: 0,
        egress_zone_check: 0,
        ingress_ifindex: 0,
        ingress_vlan_id: 0,
        forward_ingress_vlan_id: None,
        owner_rg_id: 2,
        fabric_ingress: false,
        is_reverse: false,
        nat64_reverse: None,
        log_session_init: false,
        log_session_close: false,
        policy_id: 0,
        inactivity_timeout_ns: None,
        policy_counter_idx: 0,
        policy_counter: None,
        nat_scope_ifindex: None, },
        related_expected_zone: 0,
        outbound_snat: false,
        quoted_is_reply: false,
        budget_key: super::super::tests_support::icmp_budget_test_key(),
    };

    let resolved = finalize_embedded_icmp_resolution(
        &state,
        &ha_state,
        monotonic_nanos() / 1_000_000_000,
        12,
        &icmp_match,
    );
    assert_eq!(resolved.disposition, ForwardingDisposition::FabricRedirect);
    assert_eq!(resolved.egress_ifindex, 21);
    assert_eq!(resolved.tx_ifindex, 21);
    assert_eq!(
        resolved.src_mac,
        Some([0x02, 0xbf, 0x72, FABRIC_ZONE_MAC_MAGIC, 0x00, 0x02])
    );
}

#[test]
fn embedded_icmp_no_route_uses_zone_encoded_fabric_redirect() {
    let state = build_forwarding_state(&nat_snapshot_with_fabric());
    let ha_state = BTreeMap::new();
    let icmp_match = EmbeddedIcmpMatch {
        reply_reverse: None,
        nat: NatDecision {
            rewrite_src: Some(IpAddr::V4(Ipv4Addr::new(172, 16, 80, 8))),
            ..NatDecision::default()
        },
        original_src: IpAddr::V4(Ipv4Addr::new(10, 0, 61, 102)),
        original_src_port: 33434,
        original_dst: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)),
        original_dst_port: 33434,
        embedded_proto: PROTO_UDP,
        resolution: ForwardingResolution {
            disposition: ForwardingDisposition::NoRoute,
            local_ifindex: 0,
            egress_ifindex: 0,
            tx_ifindex: 0,
            tunnel_endpoint_id: 0,
            next_hop: None,
            neighbor_mac: None,
            src_mac: None,
            tx_vlan_id: 0,
            source_ifindex: 0,
            route_mtu: 0,
            transport_route_mtu: 0,
            outer_egress_ifindex: 0,
        },
        metadata: SessionMetadata { peer_egress_ifindex: None, forward_wire_alias_origin: false, ingress_zone: TEST_WAN_ZONE_ID,
        egress_zone: TEST_LAN_ZONE_ID,
        ingress_zone_check: 0,
        egress_zone_check: 0,
        ingress_ifindex: 0,
        ingress_vlan_id: 0,
        forward_ingress_vlan_id: None,
        owner_rg_id: 2,
        fabric_ingress: false,
        is_reverse: false,
        nat64_reverse: None,
        log_session_init: false,
        log_session_close: false,
        policy_id: 0,
        inactivity_timeout_ns: None,
        policy_counter_idx: 0,
        policy_counter: None,
        nat_scope_ifindex: None, },
        related_expected_zone: 0,
        outbound_snat: false,
        quoted_is_reply: false,
        budget_key: super::super::tests_support::icmp_budget_test_key(),
    };

    let resolved = finalize_embedded_icmp_resolution(
        &state,
        &ha_state,
        monotonic_nanos() / 1_000_000_000,
        12,
        &icmp_match,
    );
    assert_eq!(resolved.disposition, ForwardingDisposition::FabricRedirect);
    assert_eq!(resolved.egress_ifindex, 21);
    assert_eq!(resolved.tx_ifindex, 21);
    assert_eq!(
        resolved.src_mac,
        Some([0x02, 0xbf, 0x72, FABRIC_ZONE_MAC_MAGIC, 0x00, 0x02])
    );
}

#[test]
fn embedded_icmp_discard_route_uses_zone_encoded_fabric_redirect() {
    let state = build_forwarding_state(&nat_snapshot_with_fabric());
    let ha_state = BTreeMap::new();
    let icmp_match = EmbeddedIcmpMatch {
        reply_reverse: None,
        nat: NatDecision {
            rewrite_src: Some(IpAddr::V4(Ipv4Addr::new(172, 16, 80, 8))),
            ..NatDecision::default()
        },
        original_src: IpAddr::V4(Ipv4Addr::new(10, 0, 61, 102)),
        original_src_port: 33434,
        original_dst: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)),
        original_dst_port: 33434,
        embedded_proto: PROTO_UDP,
        resolution: ForwardingResolution {
            disposition: ForwardingDisposition::DiscardRoute,
            local_ifindex: 0,
            egress_ifindex: 24,
            tx_ifindex: 24,
            tunnel_endpoint_id: 0,
            next_hop: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 61, 102))),
            neighbor_mac: None,
            src_mac: None,
            tx_vlan_id: 0,
            source_ifindex: 0,
            route_mtu: 0,
            transport_route_mtu: 0,
            outer_egress_ifindex: 0,
        },
        metadata: SessionMetadata { peer_egress_ifindex: None, forward_wire_alias_origin: false, ingress_zone: TEST_WAN_ZONE_ID,
        egress_zone: TEST_LAN_ZONE_ID,
        ingress_zone_check: 0,
        egress_zone_check: 0,
        ingress_ifindex: 0,
        ingress_vlan_id: 0,
        forward_ingress_vlan_id: None,
        owner_rg_id: 2,
        fabric_ingress: false,
        is_reverse: false,
        nat64_reverse: None,
        log_session_init: false,
        log_session_close: false,
        policy_id: 0,
        inactivity_timeout_ns: None,
        policy_counter_idx: 0,
        policy_counter: None,
        nat_scope_ifindex: None, },
        related_expected_zone: 0,
        outbound_snat: false,
        quoted_is_reply: false,
        budget_key: super::super::tests_support::icmp_budget_test_key(),
    };

    let resolved = finalize_embedded_icmp_resolution(
        &state,
        &ha_state,
        monotonic_nanos() / 1_000_000_000,
        12,
        &icmp_match,
    );
    assert_eq!(resolved.disposition, ForwardingDisposition::FabricRedirect);
    assert_eq!(resolved.egress_ifindex, 21);
    assert_eq!(resolved.tx_ifindex, 21);
}

#[test]
fn embedded_icmp_from_fabric_does_not_redirect_back_to_fabric() {
    let state = build_forwarding_state(&nat_snapshot_with_fabric());
    let ha_state = BTreeMap::from([(2, inactive_ha_runtime(monotonic_nanos() / 1_000_000_000))]);
    let icmp_match = EmbeddedIcmpMatch {
        reply_reverse: None,
        nat: NatDecision {
            rewrite_src: Some(IpAddr::V4(Ipv4Addr::new(172, 16, 80, 8))),
            ..NatDecision::default()
        },
        original_src: IpAddr::V4(Ipv4Addr::new(10, 0, 61, 102)),
        original_src_port: 33434,
        original_dst: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)),
        original_dst_port: 33434,
        embedded_proto: PROTO_UDP,
        resolution: ForwardingResolution {
            disposition: ForwardingDisposition::ForwardCandidate,
            local_ifindex: 0,
            egress_ifindex: 24,
            tx_ifindex: 24,
            tunnel_endpoint_id: 0,
            next_hop: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 61, 102))),
            neighbor_mac: Some([0x00, 0x11, 0x22, 0x33, 0x44, 0x55]),
            src_mac: Some([0x02, 0xbf, 0x72, 0x01, 0x00, 0x01]),
            tx_vlan_id: 0,
            source_ifindex: 0,
            route_mtu: 0,
            transport_route_mtu: 0,
            outer_egress_ifindex: 0,
        },
        metadata: SessionMetadata { peer_egress_ifindex: None, forward_wire_alias_origin: false, ingress_zone: TEST_WAN_ZONE_ID,
        egress_zone: TEST_LAN_ZONE_ID,
        ingress_zone_check: 0,
        egress_zone_check: 0,
        ingress_ifindex: 0,
        ingress_vlan_id: 0,
        forward_ingress_vlan_id: None,
        owner_rg_id: 2,
        fabric_ingress: false,
        is_reverse: false,
        nat64_reverse: None,
        log_session_init: false,
        log_session_close: false,
        policy_id: 0,
        inactivity_timeout_ns: None,
        policy_counter_idx: 0,
        policy_counter: None,
        nat_scope_ifindex: None, },
        related_expected_zone: 0,
        outbound_snat: false,
        quoted_is_reply: false,
        budget_key: super::super::tests_support::icmp_budget_test_key(),
    };

    let resolved = finalize_embedded_icmp_resolution(
        &state,
        &ha_state,
        monotonic_nanos() / 1_000_000_000,
        21,
        &icmp_match,
    );
    assert_eq!(resolved.disposition, ForwardingDisposition::HAInactive);
}

#[test]
fn fabric_ingress_does_not_redirect_back_to_fabric() {
    let state = build_forwarding_state(&nat_snapshot_with_fabric());
    let blocked = ForwardingResolution {
        disposition: ForwardingDisposition::HAInactive,
        local_ifindex: 0,
        egress_ifindex: 12,
        tx_ifindex: 12,
        tunnel_endpoint_id: 0,
        next_hop: Some(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))),
        neighbor_mac: Some([0x00, 0x11, 0x22, 0x33, 0x44, 0x55]),
        src_mac: None,
        tx_vlan_id: 80,
        source_ifindex: 0,
        route_mtu: 0,
        transport_route_mtu: 0,
        outer_egress_ifindex: 0,
    };
    assert_eq!(
        redirect_via_fabric_if_needed(&state, blocked, 21, None).disposition,
        ForwardingDisposition::HAInactive
    );
}

#[test]
fn source_nat_selection_uses_interface_addresses() {
    let state = build_forwarding_state(&nat_snapshot());
    let flow = SessionFlow {
        src_ip: "10.0.61.102".parse().expect("src"),
        dst_ip: "172.16.80.200".parse().expect("dst"),
        forward_key: SessionKey {
            addr_family: libc::AF_INET as u8,
            protocol: PROTO_TCP,
            src_ip: "10.0.61.102".parse().expect("src"),
            dst_ip: "172.16.80.200".parse().expect("dst"),
            src_port: 12345,
            dst_port: 5201,
            discriminator: Default::default(),
            routing_domain: 0,
        },
    };
    let (from_zone, to_zone) = zone_pair_for_flow(&state, 24, 12);
    assert_eq!(
        match_source_nat_for_flow(&state, 24, 0, None, &from_zone, &to_zone, 12, &flow),
        Some(NatDecision {
            rewrite_src: Some("172.16.80.8".parse().expect("snat")),
            rewrite_dst: None,
            ..NatDecision::default()
        })
    );
}

#[test]
fn source_nat_selection_uses_interface_addresses_v6() {
    let state = build_forwarding_state(&nat_snapshot());
    let flow = SessionFlow {
        src_ip: "2001:559:8585:ef00::100".parse().expect("src"),
        dst_ip: "2001:559:8585:80::200".parse().expect("dst"),
        forward_key: SessionKey {
            addr_family: libc::AF_INET6 as u8,
            protocol: PROTO_TCP,
            src_ip: "2001:559:8585:ef00::100".parse().expect("src"),
            dst_ip: "2001:559:8585:80::200".parse().expect("dst"),
            src_port: 12345,
            dst_port: 5201,
            discriminator: Default::default(),
            routing_domain: 0,
        },
    };
    let (from_zone, to_zone) = zone_pair_for_flow(&state, 24, 12);
    assert_eq!(
        match_source_nat_for_flow(&state, 24, 0, None, &from_zone, &to_zone, 12, &flow),
        Some(NatDecision {
            rewrite_src: Some("2001:559:8585:80::8".parse().expect("snat")),
            rewrite_dst: None,
            ..NatDecision::default()
        })
    );
}

#[test]
fn source_nat_pool_unavailable_reports_rule_and_pool_identity() {
    let mut snapshot = nat_snapshot();
    snapshot.source_nat_rules = vec![SourceNATRuleSnapshot {
        name: "wrong-family".to_string(),
        from_zone: "lan".to_string(),
        to_zone: "wan".to_string(),
        source_addresses: vec!["0.0.0.0/0".to_string()],
        pool_name: "v6-only".to_string(),
        pool_addresses: vec!["2001:db8::10".to_string()],
        port_low: 10_000,
        port_high: 10_010,
        ..Default::default()
    }];
    let state = build_forwarding_state(&snapshot);
    let flow = SessionFlow {
        src_ip: "10.0.61.102".parse().expect("src"),
        dst_ip: "172.16.80.200".parse().expect("dst"),
        forward_key: SessionKey {
            addr_family: libc::AF_INET as u8,
            protocol: PROTO_TCP,
            src_ip: "10.0.61.102".parse().expect("src"),
            dst_ip: "172.16.80.200".parse().expect("dst"),
            src_port: 12345,
            dst_port: 5201,
            discriminator: Default::default(),
            routing_domain: 0,
        },
    };
    let (from_zone, to_zone) = zone_pair_for_flow(&state, 24, 12);

    assert_eq!(
        match_source_nat_for_flow_result(&state, 24, 0, &from_zone, &to_zone, 12, &flow),
        SourceNatLookup::Unavailable(SourceNatFailure {
            rule_name: "wrong-family".to_string(),
            pool_name: "v6-only".to_string(),
            reason: SourceNatFailureReason::WrongAddressFamily,
        })
    );
}

#[test]
fn source_nat_allocator_exhausted_reports_rule_and_pool_identity() {
    let mut snapshot = nat_snapshot();
    snapshot.source_nat_rules = vec![SourceNATRuleSnapshot {
        name: "exhausted".to_string(),
        from_zone: "lan".to_string(),
        to_zone: "wan".to_string(),
        source_addresses: vec!["0.0.0.0/0".to_string()],
        pool_name: "tiny-pool".to_string(),
        pool_unusable: true,
        pool_unusable_reason: "allocator_exhausted".to_string(),
        ..Default::default()
    }];
    let state = build_forwarding_state(&snapshot);
    let flow = SessionFlow {
        src_ip: "10.0.61.102".parse().expect("src"),
        dst_ip: "172.16.80.200".parse().expect("dst"),
        forward_key: SessionKey {
            addr_family: libc::AF_INET as u8,
            protocol: PROTO_TCP,
            src_ip: "10.0.61.102".parse().expect("src"),
            dst_ip: "172.16.80.200".parse().expect("dst"),
            src_port: 12345,
            dst_port: 5201,
            discriminator: Default::default(),
            routing_domain: 0,
        },
    };
    let (from_zone, to_zone) = zone_pair_for_flow(&state, 24, 12);

    assert_eq!(
        match_source_nat_for_flow_result(&state, 24, 0, &from_zone, &to_zone, 12, &flow),
        SourceNatLookup::Unavailable(SourceNatFailure {
            rule_name: "exhausted".to_string(),
            pool_name: "tiny-pool".to_string(),
            reason: SourceNatFailureReason::AllocatorExhausted,
        })
    );
}

#[test]
fn interface_snat_addresses_are_not_treated_as_local_delivery() {
    let state = build_forwarding_state(&nat_snapshot());
    let resolved_v4 =
        lookup_forwarding_resolution(&state, "172.16.80.8".parse().expect("v4")).resolution;
    assert_ne!(
        resolved_v4.disposition,
        ForwardingDisposition::LocalDelivery
    );
    let resolved_v6 =
        lookup_forwarding_resolution(&state, "2001:559:8585:80::8".parse().expect("v6")).resolution;
    assert_ne!(
        resolved_v6.disposition,
        ForwardingDisposition::LocalDelivery
    );
}

#[test]
fn interface_snat_addresses_are_local_delivered_on_session_miss() {
    let state = build_forwarding_state(&nat_snapshot());
    let resolved_v4 =
        interface_nat_local_resolution(&state, "172.16.80.8".parse().expect("v4"), None)
            .expect("v4 nat local delivery");
    assert_eq!(
        resolved_v4.disposition,
        ForwardingDisposition::LocalDelivery
    );
    assert_eq!(resolved_v4.local_ifindex, 12);

    let resolved_v6 =
        interface_nat_local_resolution(&state, "2001:559:8585:80::8".parse().expect("v6"), None)
            .expect("v6 nat local delivery");
    assert_eq!(
        resolved_v6.disposition,
        ForwardingDisposition::LocalDelivery
    );
    assert_eq!(resolved_v6.local_ifindex, 12);
}

/// #10645 fail-on-revert: a non-/32 interface address must resolve its REAL
/// local ifindex on the FIB miss path (the documented #3769 invariant).
///
/// The attribution used to compare the MASKED connected prefix
/// (`PrefixV*::addr()` returns the network) against the host IP, which can
/// only match for a /32 — every wider interface address fell through to
/// `local_ifindex 0`, collapsing owner-RG attribution (0) and stripping
/// #6458 fabric zone stamps. `nat_snapshot` carries 10.0.61.1/24 and
/// 2001:559:8585:ef00::1/64 on reth1.0 (ifindex 24, RG 2); both are in
/// `local_v*` (only the WAN SNAT addresses are NAT-excluded), so both must
/// local-deliver with ifindex 24. Reverting `fib.rs` to `prefix.addr()`
/// yields 0 and reds every assertion below.
#[test]
fn local_delivery_resolves_real_ifindex_for_non_slash32_interface_address_10645() {
    let state = build_forwarding_state(&nat_snapshot());
    let resolved_v4 =
        lookup_forwarding_resolution(&state, "10.0.61.1".parse().expect("v4")).resolution;
    assert_eq!(
        resolved_v4.disposition,
        ForwardingDisposition::LocalDelivery,
        "10.0.61.1/24 must local-deliver (it is in local_v4, not interface-NAT)"
    );
    assert_eq!(
        resolved_v4.local_ifindex, 24,
        "non-/32 v4 interface address must resolve its real local ifindex, not 0"
    );
    assert_eq!(
        resolved_v4.egress_ifindex, 24,
        "non-/32 v4 local delivery must attribute egress to the owning interface"
    );
    assert_eq!(
        owner_rg_for_resolution(&state, resolved_v4),
        2,
        "non-/32 v4 local delivery must attribute owner RG 2 (reth1.0), not 0"
    );
    let resolved_v6 =
        lookup_forwarding_resolution(&state, "2001:559:8585:ef00::1".parse().expect("v6"))
            .resolution;
    assert_eq!(
        resolved_v6.disposition,
        ForwardingDisposition::LocalDelivery,
        "2001:559:8585:ef00::1/64 must local-deliver"
    );
    assert_eq!(
        resolved_v6.local_ifindex, 24,
        "non-/128 v6 interface address must resolve its real local ifindex, not 0"
    );
    assert_eq!(
        owner_rg_for_resolution(&state, resolved_v6),
        2,
        "non-/128 v6 local delivery must attribute owner RG 2 (reth1.0), not 0"
    );
}

/// #10867: duplicate v4/v6 host addresses in one routing table resolve to the
/// lowest-ifindex owner, independent of interface snapshot order. The owners
/// deliberately have different zones and redundancy groups so an accidental
/// first-match changes the consumer-visible local-delivery attribution.
#[test]
fn duplicate_interface_host_uses_lowest_ifindex_owner_10867() {
    let mut snapshot = nat_snapshot();
    let wan = snapshot
        .interfaces
        .iter_mut()
        .find(|iface| iface.name == "reth0.80")
        .expect("wan interface");
    wan.addresses[0].address = "10.0.61.1/24".to_string();
    wan.addresses[1].address = "2001:559:8585:ef00::1/64".to_string();
    snapshot.source_nat_rules.clear();

    let state = build_forwarding_state(&snapshot);
    let host = "10.0.61.1".parse().expect("duplicate host");
    assert_eq!(
        state
            .connected_v4
            .iter()
            .filter(|entry| entry.table == "inet.0" && entry.host == host)
            .count(),
        2,
        "both same-table interface addresses must reach the FIB"
    );
    let host_v6: std::net::Ipv6Addr = "2001:559:8585:ef00::1".parse().expect("duplicate v6 host");
    assert_eq!(
        state
            .connected_v6
            .iter()
            .filter(|entry| entry.table == "inet6.0" && entry.host == host_v6)
            .count(),
        2,
        "both same-table v6 interface addresses must reach the FIB"
    );
    assert_eq!(
        state.ifindex_to_zone_id.get(&24),
        Some(&TEST_LAN_ZONE_ID),
        "first snapshot row belongs to lan"
    );
    assert_eq!(
        state.ifindex_to_zone_id.get(&12),
        Some(&TEST_WAN_ZONE_ID),
        "lowest-ifindex owner belongs to wan"
    );
    assert_eq!(owner_rg_for_flow(&state, 24), 2);
    assert_eq!(owner_rg_for_flow(&state, 12), 1);

    let resolved = lookup_forwarding_resolution(&state, IpAddr::V4(host)).resolution;
    assert_eq!(resolved.disposition, ForwardingDisposition::LocalDelivery);
    assert_eq!(resolved.local_ifindex, 12);
    assert_eq!(
        state.ifindex_to_zone_id.get(&resolved.local_ifindex),
        Some(&TEST_WAN_ZONE_ID),
        "local-delivery zone attribution must follow the selected owner"
    );
    assert_eq!(owner_rg_for_resolution(&state, resolved), 1);
    let resolved_v6 = lookup_forwarding_resolution(&state, IpAddr::V6(host_v6)).resolution;
    assert_eq!(
        resolved_v6.disposition,
        ForwardingDisposition::LocalDelivery
    );
    assert_eq!(resolved_v6.local_ifindex, 12);
    assert_eq!(
        state.ifindex_to_zone_id.get(&resolved_v6.local_ifindex),
        Some(&TEST_WAN_ZONE_ID),
        "v6 local-delivery zone attribution must follow the selected owner"
    );
    assert_eq!(owner_rg_for_resolution(&state, resolved_v6), 1);
}

#[test]
fn icmp_session_miss_resolution_prefers_frame_destination_for_interface_nat_local_delivery() {
    let state = build_forwarding_state(&nat_snapshot());
    let frame = vlan_icmp_reply_frame();
    let mut area = MmapArea::new(4096).expect("mmap");
    area.slice_mut(0, frame.len())
        .expect("slice")
        .copy_from_slice(&frame);
    let mut meta = valid_meta();
    meta.l3_offset = 18;
    meta.l4_offset = 38;
    meta.flow_src_addr[..4].copy_from_slice(&[172, 16, 80, 201]);
    // Deliberately poison the metadata tuple to model a stamped-dst mismatch.
    meta.flow_dst_addr[..4].copy_from_slice(&[10, 0, 61, 1]);

    let flow = parse_session_flow(
        &area,
        XdpDesc {
            addr: 0,
            len: frame.len() as u32,
            options: 0,
        },
        meta,
    )
    .expect("flow");
    assert_eq!(flow.dst_ip, IpAddr::V4(Ipv4Addr::new(172, 16, 80, 8)));

    let resolution_target = parse_packet_destination(
        &area,
        XdpDesc {
            addr: 0,
            len: frame.len() as u32,
            options: 0,
        },
        meta,
    )
    .expect("frame destination");
    assert_eq!(resolution_target, IpAddr::V4(Ipv4Addr::new(172, 16, 80, 8)));

    let resolved =
        interface_nat_local_resolution_on_session_miss(&state, resolution_target, PROTO_ICMP, None)
            .expect("nat local delivery");
    assert_eq!(resolved.disposition, ForwardingDisposition::LocalDelivery);
    assert_eq!(resolved.local_ifindex, 12);
}

#[test]
fn tcp_session_miss_local_delivers_interface_nat_address() {
    let state = build_forwarding_state(&nat_snapshot());
    let resolved_v4 = interface_nat_local_resolution_on_session_miss(
        &state,
        "172.16.80.8".parse().expect("v4"),
        PROTO_TCP,
        None,
    )
    .expect("tcp v4 nat local delivery");
    assert_eq!(
        resolved_v4.disposition,
        ForwardingDisposition::LocalDelivery
    );
    assert_eq!(resolved_v4.local_ifindex, 12);

    let resolved_v6 = interface_nat_local_resolution_on_session_miss(
        &state,
        "2001:559:8585:80::8".parse().expect("v6"),
        PROTO_UDP,
        None,
    )
    .expect("udp v6 nat local delivery");
    assert_eq!(
        resolved_v6.disposition,
        ForwardingDisposition::LocalDelivery
    );
    assert_eq!(resolved_v6.local_ifindex, 12);
}

#[test]
fn tcp_ack_session_miss_does_not_cache_interface_nat_local_delivery() {
    let state = build_forwarding_state(&nat_snapshot());
    let resolution = interface_nat_local_resolution_on_session_miss(
        &state,
        "172.16.80.8".parse().expect("v4"),
        PROTO_TCP,
        None,
    )
    .expect("tcp nat local delivery");
    assert!(!should_cache_local_delivery_session_on_miss(
        &state,
        "172.16.80.8".parse().expect("v4"),
        resolution,
        PROTO_TCP,
        0x10,
    false,));
}

#[test]
fn tcp_syn_session_miss_still_caches_interface_nat_local_delivery() {
    let state = build_forwarding_state(&nat_snapshot());
    let resolution = interface_nat_local_resolution_on_session_miss(
        &state,
        "172.16.80.8".parse().expect("v4"),
        PROTO_TCP,
        None,
    )
    .expect("tcp nat local delivery");
    assert!(should_cache_local_delivery_session_on_miss(
        &state,
        "172.16.80.8".parse().expect("v4"),
        resolution,
        PROTO_TCP,
        0x02,
    false,));
}

/// #4487 (residual of P6 / #4400): a bare TCP RST / FIN on the LocalDelivery
/// session-MISS path must NOT seed a firewall-local session (host-IP
/// session-table DoS + policy-evaluation skip). The #2151 ACK-only gate caught
/// FIN|ACK / RST|ACK but missed the bare RST (0x04) and bare FIN (0x01) with no
/// ACK bit — the exact residual. RED on revert: without the `is_closing &&
/// !has_syn` guard the bare-RST / bare-FIN asserts flip to `true` (a closing
/// session is cached). The packet itself is still DELIVERED to the host (the
/// LocalDelivery disposition reinjects it) — this gate only declines to CACHE,
/// so a peer RST tearing down a firewall-originated flow still reaches the
/// local stack (the #4400 LocalDelivery drop-exemption).
#[test]
fn bare_rst_fin_session_miss_does_not_cache_local_delivery() {
    let state = build_forwarding_state(&nat_snapshot());
    let target = "172.16.80.8";
    // Model both LocalDelivery resolvers the poll loop feeds this gate:
    // interface-NAT-local and ingress-interface-local. Both must decline to
    // cache a bare teardown segment.
    let resolvers: [ForwardingResolution; 2] = [
        interface_nat_local_resolution_on_session_miss(
            &state,
            target.parse().expect("v4"),
            PROTO_TCP,
            None,
        )
        .expect("tcp nat local delivery"),
        ingress_interface_local_resolution_on_session_miss(
            &state,
            11,
            80,
            target.parse().expect("v4"),
            PROTO_TCP,
        )
        .expect("tcp ingress local delivery"),
    ];
    for resolution in resolvers {
        // Bare RST (0x04) and bare FIN (0x01) — no ACK, no SYN: the #4487
        // residual the #2151 ACK-only gate let through. RED on revert.
        assert!(
            !should_cache_local_delivery_session_on_miss(
                &state,
                target.parse().expect("v4"),
                resolution,
                PROTO_TCP,
                0x04,
            false,),
            "bare RST must not seed a host-local session"
        );
        assert!(
            !should_cache_local_delivery_session_on_miss(
                &state,
                target.parse().expect("v4"),
                resolution,
                PROTO_TCP,
                0x01,
            false,),
            "bare FIN must not seed a host-local session"
        );
        // FIN|ACK (0x11) and RST|ACK (0x14) — already declined by the #2151
        // ACK gate; the #4487 predicate keeps them declined (consistency).
        assert!(!should_cache_local_delivery_session_on_miss(
            &state,
            target.parse().expect("v4"),
            resolution,
            PROTO_TCP,
            0x11,
        false,));
        assert!(!should_cache_local_delivery_session_on_miss(
            &state,
            target.parse().expect("v4"),
            resolution,
            PROTO_TCP,
            0x14,
        false,));
        // PRESERVED: a bare SYN (0x02) to a firewall host service still seeds
        // the session — a legitimate inbound connection open is unaffected.
        assert!(
            should_cache_local_delivery_session_on_miss(
                &state,
                target.parse().expect("v4"),
                resolution,
                PROTO_TCP,
                0x02,
            false,),
            "a SYN to a host service must still create a session"
        );
        // SYN|ACK remains valid for a firewall-originated flow, but adding
        // FIN or RST must not cache a born-closing session (#13941).
        assert!(should_cache_local_delivery_session_on_miss(
            &state,
            target.parse().expect("v4"),
            resolution,
            PROTO_TCP,
            0x12,
        false,));
        for flags in [0x13, 0x16, 0x17] {
            assert!(
                !should_cache_local_delivery_session_on_miss(
                    &state,
                    target.parse().expect("v4"),
                    resolution,
                    PROTO_TCP,
                    flags,
                false,),
                "closing SYN flags 0x{flags:02x} must not seed a host-local session"
            );
        }
    }
    // A non-LocalDelivery disposition never caches here regardless of flags —
    // the guard is scoped to host-inbound, and an ESTABLISHED-session packet is
    // a session HIT that never consults this MISS-only gate in the first place.
    let mut transit = interface_nat_local_resolution_on_session_miss(
        &state,
        target.parse().expect("v4"),
        PROTO_TCP,
        None,
    )
    .expect("tcp nat local delivery");
    transit.disposition = ForwardingDisposition::ForwardCandidate;
    assert!(!should_cache_local_delivery_session_on_miss(
        &state,
        target.parse().expect("v4"),
        transit,
        PROTO_TCP,
        0x02,
    false,));
}

/// #4539 (gate-consistency hardening; subsumes #2151 + #4487): the
/// LocalDelivery session-MISS cache gate must seed a host-local TCP session
/// ONLY off the handshake. A `has_syn` positive predicate now replaces the two
/// prior narrow decline-gates, closing the residual where a NON-handshake,
/// non-ACK, non-closing first packet — pure PSH (0x08), a null segment (0x00),
/// pure URG (0x20), an ECE-only (0x40) or CWR-only (0x80) segment — fell
/// through to the default `true` and seeded a 300s host-local session. RED on
/// revert: with the old two-gate form these anomalous first packets assert
/// `true` (cached). The fix is TCP-only: non-TCP (UDP/ICMP) LocalDelivery still
/// caches unconditionally.
#[test]
fn non_handshake_tcp_session_miss_does_not_cache_local_delivery() {
    let state = build_forwarding_state(&nat_snapshot());
    let target = "172.16.80.8";
    let resolvers: [ForwardingResolution; 2] = [
        interface_nat_local_resolution_on_session_miss(
            &state,
            target.parse().expect("v4"),
            PROTO_TCP,
            None,
        )
        .expect("tcp nat local delivery"),
        ingress_interface_local_resolution_on_session_miss(
            &state,
            11,
            80,
            target.parse().expect("v4"),
            PROTO_TCP,
        )
        .expect("tcp ingress local delivery"),
    ];
    for resolution in resolvers {
        // The #4539 residual: non-handshake anomalous / crafted first packets
        // that are neither ACK-set (#2151) nor closing (#4487). Each must now
        // be DECLINED. RED on revert (old default-`true` cached them).
        for (flags, label) in [
            (0x08u8, "pure PSH"),
            (0x00u8, "null segment"),
            (0x20u8, "pure URG"),
            (0x40u8, "ECE-only"),
            (0x80u8, "CWR-only"),
            (0x28u8, "PSH|URG"),
        ] {
            assert!(
                !should_cache_local_delivery_session_on_miss(
                    &state,
                    target.parse().expect("v4"),
                    resolution,
                    PROTO_TCP,
                    flags,
                false,),
                "non-handshake first packet ({label}, 0x{flags:02x}) must not seed a host-local session"
            );
        }
        // PRESERVED: SYN (0x02), SYN|ACK (0x12), and a data-carrying SYN|PSH
        // (0x0a) still cache — a legitimate handshake open is unaffected.
        for (flags, label) in [(0x02u8, "SYN"), (0x12u8, "SYN|ACK"), (0x0au8, "SYN|PSH")] {
            assert!(
                should_cache_local_delivery_session_on_miss(
                    &state,
                    target.parse().expect("v4"),
                    resolution,
                    PROTO_TCP,
                    flags,
                false,),
                "a handshake first packet ({label}, 0x{flags:02x}) must still seed a session"
            );
        }
        // SUBSUMED: the #2151 bare-ACK and #4487 bare-RST/FIN declines still
        // decline under the single has_syn gate.
        for (flags, label) in [
            (0x10u8, "#2151 bare ACK"),
            (0x04u8, "#4487 bare RST"),
            (0x01u8, "#4487 bare FIN"),
        ] {
            assert!(
                !should_cache_local_delivery_session_on_miss(
                    &state,
                    target.parse().expect("v4"),
                    resolution,
                    PROTO_TCP,
                    flags,
                false,),
                "{label} (0x{flags:02x}) must remain declined"
            );
        }
        // PRESERVED (fix is TCP-only): a non-TCP (UDP, ICMP) LocalDelivery
        // first packet still caches unconditionally — the tcp_flags byte is
        // meaningless for these protocols and must not gate them, even for a
        // flag pattern that would be declined as TCP (0x00 null / 0x08 PSH).
        for proto in [PROTO_UDP, PROTO_ICMP] {
            for flags in [0x00u8, 0x08u8, 0x10u8] {
                assert!(
                    should_cache_local_delivery_session_on_miss(
                        &state,
                        target.parse().expect("v4"),
                        resolution,
                        proto,
                        flags,
                    false,),
                    "non-TCP proto {proto} LocalDelivery must cache regardless of the tcp_flags byte (0x{flags:02x})"
                );
            }
        }
    }
}

#[test]
fn tunnel_session_miss_blocks_interface_nat_local_delivery() {
    let mut snapshot = native_gre_snapshot(true);
    snapshot.source_nat_rules = vec![SourceNATRuleSnapshot {
        name: "lan-to-sfmix".to_string(),
        from_zone: "lan".to_string(),
        to_zone: "sfmix".to_string(),
        source_addresses: vec!["0.0.0.0/0".to_string()],
        interface_mode: true,
        ..Default::default()
    }];
    let state = build_forwarding_state(&snapshot);
    let tunnel_snat_ip = "10.255.192.42".parse().expect("tunnel snat");
    assert!(should_block_tunnel_interface_nat_session_miss(
        &state,
        tunnel_snat_ip,
        PROTO_TCP,
        Some("sfmix.inet.0"),
    ));
    assert!(should_block_tunnel_interface_nat_session_miss(
        &state,
        tunnel_snat_ip,
        PROTO_UDP,
        Some("sfmix.inet.0"),
    ));
    assert!(should_block_tunnel_interface_nat_session_miss(
        &state,
        tunnel_snat_ip,
        PROTO_ICMP,
        Some("sfmix.inet.0"),
    ));
    assert!(
        !should_block_tunnel_interface_nat_session_miss(&state, tunnel_snat_ip, PROTO_TCP, None,),
        "the default table must not inherit sfmix's tunnel interface-NAT block",
    );
}

#[test]
fn ingress_interface_local_resolution_matches_vlan_local_address() {
    let state = build_forwarding_state(&nat_snapshot());
    let resolved =
        ingress_interface_local_resolution(&state, 11, 80, "172.16.80.8".parse().expect("dst"))
            .expect("ingress local delivery");
    assert_eq!(resolved.disposition, ForwardingDisposition::LocalDelivery);
    assert_eq!(resolved.local_ifindex, 12);
}

#[test]
fn tcp_session_miss_local_delivers_ingress_vlan_address() {
    let state = build_forwarding_state(&nat_snapshot());
    let resolved_v4 = ingress_interface_local_resolution_on_session_miss(
        &state,
        11,
        80,
        "172.16.80.8".parse().expect("dst"),
        PROTO_TCP,
    )
    .expect("tcp ingress local delivery");
    assert_eq!(
        resolved_v4.disposition,
        ForwardingDisposition::LocalDelivery
    );
    assert_eq!(resolved_v4.local_ifindex, 12);

    let resolved_v6 = ingress_interface_local_resolution_on_session_miss(
        &state,
        11,
        80,
        "2001:559:8585:80::8".parse().expect("dst"),
        PROTO_UDP,
    )
    .expect("udp ingress local delivery");
    assert_eq!(
        resolved_v6.disposition,
        ForwardingDisposition::LocalDelivery
    );
    assert_eq!(resolved_v6.local_ifindex, 12);
}

#[test]
fn tcp_ack_session_miss_does_not_cache_ingress_local_delivery() {
    let state = build_forwarding_state(&nat_snapshot());
    let resolution = ingress_interface_local_resolution_on_session_miss(
        &state,
        11,
        80,
        "172.16.80.8".parse().expect("dst"),
        PROTO_TCP,
    )
    .expect("tcp ingress local delivery");
    assert!(!should_cache_local_delivery_session_on_miss(
        &state,
        "172.16.80.8".parse().expect("dst"),
        resolution,
        PROTO_TCP,
        0x10,
    false,));
}

#[test]
fn tcp_syn_session_miss_still_caches_ingress_local_delivery() {
    let state = build_forwarding_state(&nat_snapshot());
    let resolution = ingress_interface_local_resolution_on_session_miss(
        &state,
        11,
        80,
        "172.16.80.8".parse().expect("dst"),
        PROTO_TCP,
    )
    .expect("tcp ingress local delivery");
    assert!(should_cache_local_delivery_session_on_miss(
        &state,
        "172.16.80.8".parse().expect("dst"),
        resolution,
        PROTO_TCP,
        0x02,
    false,));
}

#[test]
fn helper_local_session_on_miss_stays_out_of_shared_alias_maps() {
    let mut sessions = SessionTable::new();
    let shared_sessions = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
    let shared_nat_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_forward_wire_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_owner_rg_indexes = SharedSessionOwnerRgIndexes::default();
    let state = build_forwarding_state(&nat_snapshot());
    let key = SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        src_ip: "172.16.80.8".parse().expect("src"),
        dst_ip: "172.16.80.200".parse().expect("dst"),
        src_port: 40278,
        dst_port: 5201,
        discriminator: Default::default(),
        routing_domain: 0,
    };
    let decision = SessionDecision {
        resolution: ingress_interface_local_resolution_on_session_miss(
            &state, 11, 80, key.src_ip, PROTO_TCP,
        )
        .expect("tcp ingress local delivery"),
        nat: NatDecision::default(),
        install_table_domain: 0,
        install_table_check: 0,
    };
    let metadata = SessionMetadata { peer_egress_ifindex: None, forward_wire_alias_origin: false, ingress_zone: TEST_LAN_ZONE_ID,
    egress_zone: TEST_WAN_ZONE_ID,
    ingress_zone_check: 0,
    egress_zone_check: 0,
    ingress_ifindex: 0,
    ingress_vlan_id: 0,
    forward_ingress_vlan_id: None,
    owner_rg_id: 0,
    fabric_ingress: false,
    is_reverse: false,
    nat64_reverse: None,
    log_session_init: false,
    log_session_close: false,
    policy_id: 0,
    inactivity_timeout_ns: None,
    policy_counter_idx: 0,
    policy_counter: None,
    nat_scope_ifindex: None, };

    assert!(install_helper_local_session_on_miss(
        &mut sessions,
        SteeringMap::unshared_for_test(-1),
        &shared_sessions,
        &shared_nat_sessions,
        &shared_forward_wire_sessions,
        &shared_owner_rg_indexes,
        &key,
        decision,
        metadata,
        SessionOrigin::LocalMiss,
        1_000_000,
        PROTO_TCP,
        0x10,
        false,
        false,
    ));
    assert!(sessions.lookup(&key, 1_000_000, 0x10).is_some());
    // #15950 contract: LocalMiss itself is published for cross-worker
    // FragAssoc liveness; transient seeds are not (see seed test below).
    let shared = shared_sessions.lock().expect("shared lock");
    let published = shared
        .get(&key)
        .expect("LocalMiss row must be in shared_sessions");
    assert_eq!(published.origin, SessionOrigin::LocalMiss);
    assert_eq!(published.session_id, sessions.session_id_for(&key));
    drop(shared);
    // publish_shared_session also files the reverse alias for this same
    // session (needed for sibling reply lookup); no forward-wire alias
    // exists because the NAT decision is default (wire key == key).
    assert!(!shared_nat_sessions.lock().expect("nat lock").is_empty());
    assert!(
        shared_forward_wire_sessions
            .lock()
            .expect("forward wire lock")
            .is_empty()
    );
}

#[test]
fn helper_local_session_on_miss_clears_stale_shared_aliases() {
    let mut sessions = SessionTable::new();
    let shared_sessions = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
    let shared_nat_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_forward_wire_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_owner_rg_indexes = SharedSessionOwnerRgIndexes::default();
    let state = build_forwarding_state(&nat_snapshot());
    let key = SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        src_ip: "172.16.80.8".parse().expect("src"),
        dst_ip: "172.16.80.200".parse().expect("dst"),
        src_port: 40278,
        dst_port: 5201,
        discriminator: Default::default(),
        routing_domain: 0,
    };
    let decision = SessionDecision {
        resolution: ingress_interface_local_resolution_on_session_miss(
            &state, 11, 80, key.src_ip, PROTO_TCP,
        )
        .expect("tcp ingress local delivery"),
        nat: NatDecision::default(),
        install_table_domain: 0,
        install_table_check: 0,
    };
    let metadata = SessionMetadata { peer_egress_ifindex: None, forward_wire_alias_origin: false, ingress_zone: TEST_LAN_ZONE_ID,
    egress_zone: TEST_WAN_ZONE_ID,
    ingress_zone_check: 0,
    egress_zone_check: 0,
    ingress_ifindex: 0,
    forward_ingress_vlan_id: None,
    ingress_vlan_id: 0,
    owner_rg_id: 0,
    fabric_ingress: false,
    is_reverse: false,
    nat64_reverse: None,
    log_session_init: false,
    log_session_close: false,
    policy_id: 0,
    inactivity_timeout_ns: None,
    policy_counter_idx: 0,
    policy_counter: None,
    nat_scope_ifindex: None, };
    let entry = SyncedSessionEntry { created_ns: 0, last_activity_ns: 0, first_held_ns: 0, expires_after_ns: 0, seen_rg_epoch: 0, materialized_workers: 0,  sibling_last_seen_ns: 0, last_served_ns: 0, key: key.clone(),
    decision,
    metadata: metadata.clone(),
    leak_incarnation: 0,
    origin: SessionOrigin::SyncImport,
    protocol: PROTO_TCP,
    tcp_flags: 0x10,
    // #2170 test fixture: no peer install generation.
    generation: 0,
    session_id: 0,
    tcp_close_class: 0, tcp_handshake_state: 0, rev_packets: 0u64, fwd_packets: 0, pptp_call_ids: 0,
    persistent_lease_hold: None,
    source_nat_static: None, };

    // Install with SyncImport origin so take_synced_local recognizes
    // this as a peer-synced session.
    assert!(sessions.install_with_protocol_with_origin(
        key.clone(),
        decision,
        metadata,
        SessionOrigin::SyncImport,
        1_000_000,
        PROTO_TCP,
        0x10,
    ));
    publish_shared_session(
        &shared_sessions,
        &shared_nat_sessions,
        &shared_forward_wire_sessions,
        &shared_owner_rg_indexes,
        &entry,
    );

    assert!(install_helper_local_session_on_miss(
        &mut sessions,
        SteeringMap::unshared_for_test(-1),
        &shared_sessions,
        &shared_nat_sessions,
        &shared_forward_wire_sessions,
        &shared_owner_rg_indexes,
        &key,
        decision,
        entry.metadata.clone(),
        SessionOrigin::LocalMiss,
        2_000_000,
        PROTO_TCP,
        0x10,
        false,
        false,
    ));
    let shared = shared_sessions.lock().expect("shared lock");
    let published = shared
        .get(&key)
        .expect("LocalMiss replacement must publish its row");
    assert_eq!(published.origin, SessionOrigin::LocalMiss);
    drop(shared);
    assert!(
        shared_forward_wire_sessions
            .lock()
            .expect("forward wire lock")
            .is_empty()
    );
}

#[test]
fn unsolicited_dns_reply_respects_flow_knob() {
    let mut state = build_forwarding_state(&nat_snapshot());
    let flow = SessionFlow {
        src_ip: "172.16.80.53".parse().expect("src"),
        dst_ip: "10.0.61.102".parse().expect("dst"),
        forward_key: SessionKey {
            addr_family: libc::AF_INET as u8,
            protocol: PROTO_UDP,
            src_ip: "172.16.80.53".parse().expect("src"),
            dst_ip: "10.0.61.102".parse().expect("dst"),
            src_port: 53,
            dst_port: 5353,
            discriminator: Default::default(),
            routing_domain: 0,
        },
    };
    state.allow_dns_reply = true;
    assert!(allow_unsolicited_dns_reply(&state, &flow));
    state.allow_dns_reply = false;
    assert!(!allow_unsolicited_dns_reply(&state, &flow));
}

#[test]
fn policy_selection_permits_matching_zone_pair() {
    let state = build_forwarding_state(&nat_snapshot());
    let flow = SessionFlow {
        src_ip: "10.0.61.102".parse().expect("src"),
        dst_ip: "172.16.80.200".parse().expect("dst"),
        forward_key: SessionKey {
            addr_family: libc::AF_INET as u8,
            protocol: PROTO_TCP,
            src_ip: "10.0.61.102".parse().expect("src"),
            dst_ip: "172.16.80.200".parse().expect("dst"),
            src_port: 12345,
            dst_port: 5201,
            discriminator: Default::default(),
            routing_domain: 0,
        },
    };
    let (from_id, to_id) = zone_pair_ids_for_flow(&state, 24, 12);
    assert_eq!(
        evaluate_policy(
            &state.policy,
            from_id,
            to_id,
            flow.src_ip,
            flow.dst_ip,
            flow.forward_key.protocol,
            flow.forward_key.src_port,
            flow.forward_key.dst_port,
        ),
        PolicyAction::Permit
    );
}

#[test]
fn policy_selection_denies_on_default_policy() {
    let state = build_forwarding_state(&policy_deny_snapshot());
    let flow = SessionFlow {
        src_ip: "10.0.61.102".parse().expect("src"),
        dst_ip: "172.16.80.200".parse().expect("dst"),
        forward_key: SessionKey {
            addr_family: libc::AF_INET as u8,
            protocol: PROTO_TCP,
            src_ip: "10.0.61.102".parse().expect("src"),
            dst_ip: "172.16.80.200".parse().expect("dst"),
            src_port: 12345,
            dst_port: 5201,
            discriminator: Default::default(),
            routing_domain: 0,
        },
    };
    let (from_id, to_id) = zone_pair_ids_for_flow(&state, 24, 12);
    assert_eq!(
        evaluate_policy(
            &state.policy,
            from_id,
            to_id,
            flow.src_ip,
            flow.dst_ip,
            flow.forward_key.protocol,
            flow.forward_key.src_port,
            flow.forward_key.dst_port,
        ),
        PolicyAction::Deny
    );
}

#[test]
fn policy_selection_deny_emits_rt_flow_event() {
    let mut snapshot = policy_deny_snapshot();
    snapshot.zones = vec![
        ZoneSnapshot {
            name: "lan".to_string(),
            id: TEST_LAN_ZONE_ID,
            ..Default::default()
        },
        ZoneSnapshot {
            name: "wan".to_string(),
            id: TEST_WAN_ZONE_ID,
            ..Default::default()
        },
        ZoneSnapshot {
            name: "dmz".to_string(),
            id: TEST_DMZ_ZONE_ID,
            ..Default::default()
        },
    ];
    let state = build_forwarding_state(&snapshot);
    let flow = SessionFlow {
        src_ip: "10.0.61.102".parse().expect("src"),
        dst_ip: "172.16.80.200".parse().expect("dst"),
        forward_key: SessionKey {
            addr_family: libc::AF_INET as u8,
            protocol: PROTO_TCP,
            src_ip: "10.0.61.102".parse().expect("src"),
            dst_ip: "172.16.80.200".parse().expect("dst"),
            src_port: 12345,
            dst_port: 5201,
            discriminator: Default::default(),
            routing_domain: 0,
        },
    };
    let (from_id, to_id) = zone_pair_ids_for_flow(&state, 24, 12);
    let action = evaluate_policy(
        &state.policy,
        from_id,
        to_id,
        flow.src_ip,
        flow.dst_ip,
        flow.forward_key.protocol,
        flow.forward_key.src_port,
        flow.forward_key.dst_port,
    );
    assert_eq!(action, PolicyAction::Deny);

    let (event_handle, event_rx) = crate::event_stream::test_worker_handle(
        8,
        DataplaneEventRateLimitConfig {
            events_per_second: 0,
            burst: 0,
            session_close_events_per_second: 0,
            session_close_burst: 0,
            session_create_events_per_second: 0,
            session_create_burst: 0,
        },
    );
    let meta = UserspaceDpMeta {
        ingress_ifindex: 24,
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        pkt_len: 60,
        ..Default::default()
    };

    super::super::emit_policy_deny_event(
        Some(&event_handle),
        &flow,
        &crate::nat::NatDecision::default(),
        meta,
        from_id,
        to_id,
        1,
        42,
        action,
        0,
        // #3615: action is Deny (asserted above), so reject_reply_enqueued is
        // ignored — pass false.
        false,
        123,
    );

    let event = event_rx
        .try_recv()
        .expect("policy-deny event")
        .decode_dataplane_event()
        .expect("policy-deny payload");
    assert_eq!(event.kind, DataplaneEventKind::PolicyDeny);
    assert_eq!(event.action, 0);
    assert_eq!(event.reason, 5);
    assert_eq!(event.ingress_zone_id, TEST_LAN_ZONE_ID as u16);
    assert_eq!(event.egress_zone_id, TEST_WAN_ZONE_ID as u16);
    assert_eq!(event.ingress_ifindex, 24);
    assert_eq!(event.policy_id, 42);
    assert_eq!(event.rule_id, 42);
    assert_eq!(event.src_port, 12345);
    assert_eq!(event.dst_port, 5201);
    assert_eq!(event_handle.dataplane_event_stats().policy_deny.sent, 1);
}

#[test]
fn forwarding_resolution_reports_egress_and_neighbor() {
    let state = build_forwarding_state(&forwarding_snapshot(true));
    let resolved =
        lookup_forwarding_resolution(&state, IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))).resolution;
    assert_eq!(
        resolved.disposition,
        ForwardingDisposition::ForwardCandidate
    );
    assert_eq!(resolved.egress_ifindex, 12);
    assert_eq!(
        resolved.next_hop,
        Some(IpAddr::V4(Ipv4Addr::new(172, 16, 50, 1)))
    );
    assert_eq!(
        resolved.neighbor_mac,
        Some([0x00, 0x11, 0x22, 0x33, 0x44, 0x55])
    );
}

#[test]
fn go_built_config_and_kernel_fib_snapshot_resolves_per_table_11419() {
    use std::collections::BTreeSet;

    let snapshot = fib_import_golden_snapshot_11419();
    let state = build_forwarding_state(&snapshot);
    let resolve = |dst, table, hash| {
        lookup_forwarding_resolution_inner_ecmp(&state, None, dst, Some(table), Some(hash))
            .resolution
    };

    let main = resolve(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 23)), "inet.0", 1);
    assert_eq!(main.disposition, ForwardingDisposition::ForwardCandidate);
    assert_eq!(
        main.egress_ifindex, 12,
        "MAIN must use its own configured route"
    );
    assert_eq!(main.next_hop, Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))));

    let expected_blue = BTreeSet::from([
        (13, Some(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1)))),
        (14, Some(IpAddr::V4(Ipv4Addr::new(198, 19, 0, 1)))),
    ]);
    for (destination, label) in [
        (Ipv4Addr::new(198, 51, 100, 23), "configured blue ECMP"),
        (Ipv4Addr::new(203, 0, 113, 23), "kernel-learned blue ECMP"),
    ] {
        let mut selected = BTreeSet::new();
        for hash in 0..256 {
            let resolution = resolve(IpAddr::V4(destination), "blue.inet.0", hash);
            assert_eq!(
                resolution.disposition,
                ForwardingDisposition::ForwardCandidate,
                "{label} hash {hash} must resolve from the Go-built snapshot"
            );
            selected.insert((resolution.egress_ifindex, resolution.next_hop));
        }
        assert_eq!(
            selected, expected_blue,
            "{label} must preserve both matching egress/nexthop pairs in blue.inet.0"
        );
    }
}

#[test]
fn forwarding_resolution_supports_next_table_recursion() {
    let state = build_forwarding_state(&forwarding_snapshot_with_next_table(true));
    let resolved =
        lookup_forwarding_resolution(&state, IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))).resolution;
    assert_eq!(
        resolved.disposition,
        ForwardingDisposition::ForwardCandidate
    );
    assert_eq!(resolved.egress_ifindex, 12);
    assert_eq!(
        resolved.next_hop,
        Some(IpAddr::V4(Ipv4Addr::new(172, 16, 50, 1)))
    );

    let resolved_v6 = lookup_forwarding_resolution(
        &state,
        IpAddr::V6("2606:4700:4700::1111".parse().expect("ipv6")),
    )
    .resolution;
    assert_eq!(
        resolved_v6.disposition,
        ForwardingDisposition::ForwardCandidate
    );
    assert_eq!(resolved_v6.egress_ifindex, 12);
    assert_eq!(
        resolved_v6.next_hop,
        Some(IpAddr::V6("2001:559:8585:50::1".parse().expect("v6 nh")))
    );
}

#[test]
fn forwarding_state_normalizes_ipv6_routes_emitted_in_inet_table() {
    let mut snapshot = forwarding_snapshot(true);
    // Override ONLY the table name (inet.0) for a v6-destination route to
    // exercise `canonical_route_table` (inet.0 -> inet6.0 when the destination
    // parses as v6). #3771 (M4): the `family` must stay consistent with the
    // destination ("inet6") — a family="inet" here now fails the snapshot
    // CLOSED (RouteFamilyMismatch) rather than being silently ignored, so the
    // fixture keeps its correct v6 family.
    snapshot.routes[1].table = "inet.0".to_string();
    let state = build_forwarding_state(&snapshot);
    let resolved = lookup_forwarding_resolution(
        &state,
        IpAddr::V6("2606:4700:4700::1111".parse().expect("ipv6")),
    )
    .resolution;
    assert_eq!(
        resolved.disposition,
        ForwardingDisposition::ForwardCandidate
    );
    assert_eq!(resolved.egress_ifindex, 12);
    assert_eq!(
        resolved.next_hop,
        Some(IpAddr::V6("2001:559:8585:50::1".parse().expect("v6 nh")))
    );
}

#[test]
fn canonical_route_table_borrows_default_and_owns_vrf() {
    // #4674: the default-table remaps must borrow the 'static
    // DEFAULT_V4_TABLE/DEFAULT_V6_TABLE constants so the per-new-flow FIB
    // resolution path allocates nothing; only the rare per-VRF suffix rewrite
    // or a non-canonical passthrough owns a heap String. RED-on-revert: the
    // pre-#4674 `String` return type cannot match the `Cow::Borrowed` /
    // `Cow::Owned` patterns, so this test fails to compile against the
    // reverted signature.

    use std::borrow::Cow;

    // v4 -> v6 default remap: borrowed (zero alloc), equals inet6.0.
    let v6_default = canonical_route_table("inet.0", true);
    assert!(matches!(v6_default, Cow::Borrowed(_)));
    assert_eq!(v6_default, "inet6.0");

    // v6 -> v4 default remap: borrowed (zero alloc), equals inet.0.
    let v4_default = canonical_route_table("inet6.0", false);
    assert!(matches!(v4_default, Cow::Borrowed(_)));
    assert_eq!(v4_default, "inet.0");

    // Per-VRF suffix rewrite: owned (rare path), correct family rewrite.
    let vrf_v6 = canonical_route_table("myvrf.inet.0", true);
    assert!(matches!(vrf_v6, Cow::Owned(_)));
    assert_eq!(vrf_v6, "myvrf.inet6.0");

    let vrf_v4 = canonical_route_table("myvrf.inet6.0", false);
    assert!(matches!(vrf_v4, Cow::Owned(_)));
    assert_eq!(vrf_v4, "myvrf.inet.0");

    // Non-canonical passthrough: BORROWED since #7204 (A1-b7-F5), unchanged.
    //
    // This assertion used to require `Cow::Owned`, pinning the copy rather than
    // the behaviour: the function returned its own argument and allocated only
    // to satisfy a `'static` return type. That is the allocation A1-b7-F5 is
    // about, and it was on the common same-family path, so the assertion has
    // been flipped rather than deleted — the VALUE assertion below is what this
    // case was really guarding and it is unchanged.
    let passthrough = canonical_route_table("custom.table", true);
    assert!(
        matches!(passthrough, Cow::Borrowed(_)),
        "a name with nothing to rewrite must be borrowed, not copied (#7204)"
    );
    assert_eq!(passthrough, "custom.table");
}

#[test]
fn dynamic_neighbor_cache_enables_forward_candidate() {
    let state = build_forwarding_state(&forwarding_snapshot(false));
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::new());
    dynamic_neighbors.insert(
        (12, IpAddr::V4(Ipv4Addr::new(172, 16, 50, 1))),
        NeighborEntry {
            mac: [0x00, 0x11, 0x22, 0x33, 0x44, 0x55],
        },
    );
    let resolved = lookup_forwarding_resolution_with_dynamic(
        &state,
        &dynamic_neighbors,
        IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
    )
    .resolution;
    assert_eq!(
        resolved.disposition,
        ForwardingDisposition::ForwardCandidate
    );
    assert_eq!(
        resolved.neighbor_mac,
        Some([0x00, 0x11, 0x22, 0x33, 0x44, 0x55])
    );
}

/// #3771 (M12): neighbor-state classification is an ALLOWLIST, not the pre-fix
/// denylist. Recognized forwarding states install; failed/incomplete/NOARP are
/// known-unusable; empty / `none` / future or corrupt tokens are UNKNOWN
/// (skipped + counted). Fail-on-revert: the old denylist accepts `none`,
/// `bogus`, and `noarp`, which is not a resolved unicast neighbor.
#[test]
fn classify_neighbor_state_is_an_allowlist() {
    for s in [
        "reachable",
        "stale",
        "delay",
        "probe",
        "permanent",
        "REACHABLE",
        "Stale",
    ] {
        assert_eq!(
            classify_neighbor_state(s),
            NeighborStateClass::Usable,
            "{s} must be usable"
        );
        assert!(neighbor_state_usable(s), "{s} must be usable");
    }
    for s in [
        "failed",
        "incomplete",
        "noarp",
        "reachable|noarp",
        "FAILED",
        "reachable|failed",
    ] {
        assert_eq!(
            classify_neighbor_state(s),
            NeighborStateClass::KnownUnusable,
            "{s} must be known-unusable"
        );
        assert!(!neighbor_state_usable(s), "{s} must not be usable");
    }
}

/// #17240: the String adapter's override branches. Every `Some(zone)`
/// returns verbatim — the deleted twin's contract — even in hand-built
/// non-bijective states where a name -> id -> name round-trip would
/// canonicalize (alias), erase (id with no reverse name), or erase
/// (id 0). Production states are bijective, so this is observable only
/// to test callers, but the twin must not drift for them either. Only
/// the `None` path resolves via ifindex -> id -> name.
#[test]
fn zone_pair_adapter_override_verbatim_17240() {
    let mut state = build_forwarding_state(&nat_snapshot());
    // nat_snapshot: ifindex 24 is in `lan`, ifindex 12 is in `wan`.
    assert_eq!(
        state.ifindex_to_zone_id.get(&24).copied(),
        Some(TEST_LAN_ZONE_ID),
        "precondition: ingress ifindex 24 must be in lan"
    );
    // Mapped override wins over the ingress ifindex's own zone.
    let (from_zone, to_zone) = zone_pair_for_flow_with_override(&state, 24, Some("wan"), 24);
    assert_eq!(
        from_zone, "wan",
        "mapped override must win over lan ingress"
    );
    assert_eq!(to_zone, "lan");
    // Unmapped override round-trips verbatim; the lan ingress ifindex (24)
    // must NOT substitute its zone for the unknown name.
    let (from_zone, to_zone) = zone_pair_for_flow_with_override(&state, 24, Some("ghost-zone"), 12);
    assert_eq!(
        from_zone, "ghost-zone",
        "unmapped override must round-trip verbatim, not substitute lan"
    );
    assert_eq!(to_zone, "wan");
    // Alias: `alias` maps to wan's id, whose canonical name is `wan`.
    // The deleted twin returned `alias` verbatim; a name -> id -> name
    // round-trip would instead canonicalize it to `wan`.
    state
        .zone_name_to_id
        .insert("alias".to_string(), TEST_WAN_ZONE_ID);
    assert_eq!(
        state
            .zone_id_to_name
            .get(&TEST_WAN_ZONE_ID)
            .map(String::as_str),
        Some("wan"),
        "precondition: wan id's canonical name must be wan"
    );
    let (from_zone, _) = zone_pair_for_flow_with_override(&state, 24, Some("alias"), 12);
    assert_eq!(
        from_zone, "alias",
        "alias override must return verbatim, not canonicalize to wan"
    );
    // No reverse: the override's id has no `zone_id_to_name` entry.
    // The deleted twin returned the name verbatim; the round-trip
    // would erase it to "".
    state.zone_name_to_id.insert("orphan".to_string(), 999);
    assert!(
        !state.zone_id_to_name.contains_key(&999),
        "precondition: id 999 must have no reverse name"
    );
    let (from_zone, _) = zone_pair_for_flow_with_override(&state, 24, Some("orphan"), 12);
    assert_eq!(
        from_zone, "orphan",
        "no-reverse override must return verbatim, not erase to empty"
    );
    // Zero id: the override maps to sentinel id 0. The deleted twin
    // returned the name verbatim; the round-trip would erase it to ""
    // (the `name` closure's `0 => ""` arm).
    state.zone_name_to_id.insert("zero-zone".to_string(), 0);
    let (from_zone, _) = zone_pair_for_flow_with_override(&state, 24, Some("zero-zone"), 12);
    assert_eq!(
        from_zone, "zero-zone",
        "zero-id override must return verbatim, not erase to empty"
    );
    // No override, from-zone id 0 WITH a reverse name: production never
    // inserts id 0 into `zone_id_to_name` (forwarding_build/zones.rs
    // skips id 0), but a hand-built state can. The deleted twin's
    // no-override from-zone lookup was `ifindex_to_zone_id` ->
    // `zone_id_to_name` with no zero special-case, so it returned
    // `zero` here; the adapter must not erase it via a `0 => ""` arm.
    // (The TO-zone keeps its `0 => ""` arm: the twin special-cased
    // zero only there.)
    state.ifindex_to_zone_id.insert(30, 0);
    state.zone_id_to_name.insert(0, "zero".to_string());
    let (from_zone, _) = zone_pair_for_flow_with_override(&state, 30, None, 12);
    assert_eq!(
        from_zone, "zero",
        "no-override from-zone with id 0 and reverse name 'zero' must return 'zero', not erase to empty"
    );
}

#[test]
fn learned_ingress_neighbor_enables_reverse_lan_resolution() {
    let state = build_forwarding_state(&nat_snapshot());
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::new());
    learn_dynamic_neighbor(
        &state,
        &dynamic_neighbors,
        24,
        0,
        IpAddr::V4(Ipv4Addr::new(10, 0, 61, 100)),
        [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff],
    );
    let resolved = lookup_forwarding_resolution_with_dynamic(
        &state,
        &dynamic_neighbors,
        IpAddr::V4(Ipv4Addr::new(10, 0, 61, 100)),
    )
    .resolution;
    assert_eq!(
        resolved.disposition,
        ForwardingDisposition::ForwardCandidate
    );
    assert_eq!(resolved.egress_ifindex, 24);
    assert_eq!(
        resolved.neighbor_mac,
        Some([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff])
    );
}

#[test]
fn rx_learned_neighbor_expires_to_missing_without_host_traffic_11406() {
    let state = build_forwarding_state(&nat_snapshot());
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::new());
    let ip = IpAddr::V4(Ipv4Addr::new(10, 0, 61, 100));
    let mac_a = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];
    let meta = super::super::types::UserspaceDpMeta {
        ingress_ifindex: 24,
        ..Default::default()
    };
    let mut last_learned_neighbor = LearnedNeighborDedup::default();
    let learn_ns = 100;
    let max_age_ns = super::super::sharded_neighbor::RX_LEARNED_NEIGHBOR_MAX_AGE_NS;
    let refresh_ns = super::super::sharded_neighbor::RX_LEARNED_NEIGHBOR_REFRESH_INTERVAL_NS;
    let grace_ns = super::super::sharded_neighbor::RX_LEARNED_NEIGHBOR_COALESCE_GRACE_NS;
    super::super::neighbor_dispatch::learn_dynamic_neighbor_after_admission(
        meta,
        ip,
        mac_a,
        learn_ns,
        &mut last_learned_neighbor,
        &state,
        &dynamic_neighbors,
    );

    let before =
        lookup_forwarding_resolution_with_dynamic(&state, &dynamic_neighbors, ip).resolution;
    assert_eq!(before.disposition, ForwardingDisposition::ForwardCandidate);
    assert_eq!(before.neighbor_mac, Some(mac_a));

    // The packet just before the 1s boundary is intentionally coalesced.
    super::super::neighbor_dispatch::learn_dynamic_neighbor_after_admission(
        meta,
        ip,
        mac_a,
        learn_ns + refresh_ns - 1,
        &mut last_learned_neighbor,
        &state,
        &dynamic_neighbors,
    );
    let epoch_before_expiry = dynamic_neighbors.mac_change_epoch_for(&(24, ip));
    let before_minimum_idle = learn_ns + max_age_ns + grace_ns - 1;
    assert_eq!(
        dynamic_neighbors.age_rx_learned_neighbors(
            before_minimum_idle,
            max_age_ns,
            &Default::default(),
        ),
        0,
        "a coalesced packet cannot shorten the full 60s idle protection"
    );
    let expiry_ns = learn_ns + max_age_ns + grace_ns;
    assert_eq!(
        dynamic_neighbors.age_rx_learned_neighbors(expiry_ns, max_age_ns, &Default::default()),
        1
    );
    assert_eq!(
        dynamic_neighbors.mac_change_epoch_for(&(24, ip)),
        epoch_before_expiry + 1,
        "aging must invalidate cached forwarding descriptors"
    );

    let after =
        lookup_forwarding_resolution_with_dynamic(&state, &dynamic_neighbors, ip).resolution;
    assert_eq!(
        after.disposition,
        ForwardingDisposition::MissingNeighbor,
        "an idle RX-learned MAC must expire to MissingNeighbor without host traffic"
    );
    assert_eq!(after.neighbor_mac, None);

    // The epoch/removal path makes the same-source packet re-learn immediately.
    super::super::neighbor_dispatch::learn_dynamic_neighbor_after_admission(
        meta,
        ip,
        mac_a,
        expiry_ns + 1,
        &mut last_learned_neighbor,
        &state,
        &dynamic_neighbors,
    );
    let relearned =
        lookup_forwarding_resolution_with_dynamic(&state, &dynamic_neighbors, ip).resolution;
    assert_eq!(
        relearned.disposition,
        ForwardingDisposition::ForwardCandidate
    );
    assert_eq!(relearned.neighbor_mac, Some(mac_a));
}

#[test]
fn rx_learned_neighbor_refreshes_at_one_second_boundary_11406() {
    let state = build_forwarding_state(&nat_snapshot());
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::new());
    let ip = IpAddr::V4(Ipv4Addr::new(10, 0, 61, 101));
    let mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];
    let meta = super::super::types::UserspaceDpMeta {
        ingress_ifindex: 24,
        ..Default::default()
    };
    let mut dedup = LearnedNeighborDedup::default();
    let first_ns = 100;
    let refresh_ns = super::super::sharded_neighbor::RX_LEARNED_NEIGHBOR_REFRESH_INTERVAL_NS;
    let max_age_ns = super::super::sharded_neighbor::RX_LEARNED_NEIGHBOR_MAX_AGE_NS;
    let grace_ns = super::super::sharded_neighbor::RX_LEARNED_NEIGHBOR_COALESCE_GRACE_NS;

    super::super::neighbor_dispatch::learn_dynamic_neighbor_after_admission(
        meta,
        ip,
        mac,
        first_ns,
        &mut dedup,
        &state,
        &dynamic_neighbors,
    );
    super::super::neighbor_dispatch::learn_dynamic_neighbor_after_admission(
        meta,
        ip,
        mac,
        first_ns + refresh_ns,
        &mut dedup,
        &state,
        &dynamic_neighbors,
    );

    let old_deadline = first_ns + max_age_ns + grace_ns;
    assert_eq!(
        dynamic_neighbors.age_rx_learned_neighbors(old_deadline, max_age_ns, &Default::default(),),
        0,
        "traffic on the throttle boundary must refresh the RX-only lease"
    );
    assert_eq!(
        dynamic_neighbors.age_rx_learned_neighbors(
            first_ns + refresh_ns + max_age_ns + grace_ns,
            max_age_ns,
            &Default::default(),
        ),
        1
    );
}

#[test]
fn rx_learned_neighbor_vlan_alias_remap_bypasses_coalescing_11406() {
    let mut state = build_forwarding_state(&nat_snapshot());
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::new());
    let ingress_ifindex = 24;
    let vlan_id = 77;
    let old_alias = 100;
    let new_alias = 101;
    let ip = IpAddr::V4(Ipv4Addr::new(10, 0, 61, 102));
    let mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];
    let meta = super::super::types::UserspaceDpMeta {
        ingress_ifindex: ingress_ifindex as u32,
        ingress_vlan_id: vlan_id,
        ..Default::default()
    };
    state
        .ingress_logical_ifindex
        .insert((ingress_ifindex, vlan_id), old_alias);
    let prefix = PrefixV4::from_net("10.0.61.0/24".parse().expect("connected prefix"));
    state
        .connected_v4_by_ifindex
        .insert(old_alias, vec![prefix]);
    let mut dedup = LearnedNeighborDedup::default();
    let first_ns = 100;
    super::super::neighbor_dispatch::learn_dynamic_neighbor_after_admission(
        meta,
        ip,
        mac,
        first_ns,
        &mut dedup,
        &state,
        &dynamic_neighbors,
    );
    assert_eq!(
        dynamic_neighbors.get(&(old_alias, ip)),
        Some(NeighborEntry { mac })
    );
    assert_eq!(
        dynamic_neighbors.mac_change_epoch_for(&(ingress_ifindex, ip)),
        0
    );
    assert_eq!(dynamic_neighbors.mac_change_epoch_for(&(old_alias, ip)), 0);
    assert_eq!(dynamic_neighbors.mac_change_epoch_for(&(new_alias, ip)), 0);

    // Same key count and unchanged shard epochs: only the effective alias ID
    // can reveal the forwarding-map remap to the per-binding dedup state.
    state
        .ingress_logical_ifindex
        .insert((ingress_ifindex, vlan_id), new_alias);
    state
        .connected_v4_by_ifindex
        .insert(new_alias, vec![prefix]);
    super::super::neighbor_dispatch::learn_dynamic_neighbor_after_admission(
        meta,
        ip,
        mac,
        first_ns + super::super::sharded_neighbor::RX_LEARNED_NEIGHBOR_REFRESH_INTERVAL_NS - 1,
        &mut dedup,
        &state,
        &dynamic_neighbors,
    );
    assert_eq!(
        dynamic_neighbors.get(&(new_alias, ip)),
        Some(NeighborEntry { mac }),
        "a changed VLAN alias must reach the full pair-learn fallback"
    );
}

#[test]
fn rx_learned_neighbor_relearns_immediately_after_delete_11406() {
    let state = build_forwarding_state(&nat_snapshot());
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::new());
    let ingress_ifindex = 24;
    let ip = IpAddr::V4(Ipv4Addr::new(10, 0, 61, 103));
    let mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];
    let meta = super::super::types::UserspaceDpMeta {
        ingress_ifindex: ingress_ifindex as u32,
        ..Default::default()
    };
    let mut dedup = LearnedNeighborDedup::default();
    super::super::neighbor_dispatch::learn_dynamic_neighbor_after_admission(
        meta,
        ip,
        mac,
        100,
        &mut dedup,
        &state,
        &dynamic_neighbors,
    );
    assert!(dynamic_neighbors.remove_if_present(&(ingress_ifindex, ip)));
    assert_eq!(
        dynamic_neighbors.mac_change_epoch_for(&(ingress_ifindex, ip)),
        1
    );

    // The same-source learn arrives well inside the normal 1s coalescing
    // interval. The delete epoch must force refresh and full-learn recovery.
    super::super::neighbor_dispatch::learn_dynamic_neighbor_after_admission(
        meta,
        ip,
        mac,
        101,
        &mut dedup,
        &state,
        &dynamic_neighbors,
    );
    assert_eq!(
        dynamic_neighbors.get(&(ingress_ifindex, ip)),
        Some(NeighborEntry { mac })
    );
}
/// #13644: post-admission L3-frame learning must not poison neighbors.
/// `nat_snapshot`: reth1.0 ifindex 24 owns 10.0.61.1/24 + v6 /64; WAN
/// logical 12 owns 172.16.80.0/24.
#[test]
fn post_admission_neighbor_learn_rejects_off_link_and_fabric_sources_13644() {
    let state = build_forwarding_state(&nat_snapshot());
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::new());
    let meta = super::super::types::UserspaceDpMeta {
        ingress_ifindex: 24,
        ..Default::default()
    };
    let mut dedup = LearnedNeighborDedup::default();
    // (1) Off-link transit source via upstream router must not be learned.
    let off_link = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99));
    super::super::neighbor_dispatch::learn_dynamic_neighbor_after_admission(
        meta,
        off_link,
        LEARN_MAC_A,
        100,
        &mut dedup,
        &state,
        &dynamic_neighbors,
    );
    assert_eq!(
        dynamic_neighbors.get(&(24, off_link)),
        None,
        "off-link transit IP must not flood dynamic_neighbors"
    );
    // (2) On-link sibling spoof must not overwrite an existing MAC.
    let victim = IpAddr::V4(Ipv4Addr::new(10, 0, 61, 20));
    let genuine = [0x02, 0x00, 0x00, 0x00, 0x00, 0x20];
    let attacker = [0x02, 0x00, 0x00, 0x00, 0x66, 0x66];
    let mut d2 = LearnedNeighborDedup::default();
    super::super::neighbor_dispatch::learn_dynamic_neighbor_after_admission(
        meta,
        victim,
        genuine,
        200,
        &mut d2,
        &state,
        &dynamic_neighbors,
    );
    assert_eq!(
        dynamic_neighbors.get(&(24, victim)).map(|e| e.mac),
        Some(genuine)
    );
    let mut d3 = LearnedNeighborDedup::default();
    super::super::neighbor_dispatch::learn_dynamic_neighbor_after_admission(
        meta,
        victim,
        attacker,
        300,
        &mut d3,
        &state,
        &dynamic_neighbors,
    );
    assert_eq!(
        dynamic_neighbors.get(&(24, victim)).map(|e| e.mac),
        Some(genuine),
        "data-plane L3 frame must not overwrite an existing neighbor MAC"
    );
    // (3) Control: genuine on-link first learn still installs; off-link v6 rejected.
    let host6: IpAddr = "2001:559:8585:ef00::20".parse().expect("v6");
    let off6: IpAddr = "2001:db8::99".parse().expect("v6 off-link");
    let mut d4 = LearnedNeighborDedup::default();
    super::super::neighbor_dispatch::learn_dynamic_neighbor_after_admission(
        meta,
        host6,
        genuine,
        400,
        &mut d4,
        &state,
        &dynamic_neighbors,
    );
    assert_eq!(
        dynamic_neighbors.get(&(24, host6)).map(|e| e.mac),
        Some(genuine)
    );
    let mut d5 = LearnedNeighborDedup::default();
    super::super::neighbor_dispatch::learn_dynamic_neighbor_after_admission(
        meta,
        off6,
        attacker,
        500,
        &mut d5,
        &state,
        &dynamic_neighbors,
    );
    assert_eq!(dynamic_neighbors.get(&(24, off6)), None);
    // A fabric-link ingress is not the LAN attachment even if source IP
    // happens to match one of its connected prefixes.
    let fabric_meta = super::super::types::UserspaceDpMeta {
        ingress_ifindex: 99,
        ..Default::default()
    };
    let fabric_src = IpAddr::V4(Ipv4Addr::new(10, 0, 61, 77));
    let mut d6 = LearnedNeighborDedup::default();
    super::super::neighbor_dispatch::learn_dynamic_neighbor_after_admission(
        fabric_meta,
        fabric_src,
        attacker,
        600,
        &mut d6,
        &state,
        &dynamic_neighbors,
    );
    assert_eq!(
        dynamic_neighbors.get(&(99, fabric_src)),
        None,
        "fabric ingress must not seed local neighbor identity"
    );
}
/// #13948: the pre-policy RX learn (`stage_parse_flow_and_learn` ->
/// `learn_dynamic_neighbor_from_packet`) had no on-link gate, so routed
/// sources received through an upstream router were installed as neighbors.
#[test]
fn pre_policy_neighbor_learn_rejects_off_link_sources_13948() {
    let state = build_forwarding_state(&nat_snapshot());
    let neighbors = Arc::new(ShardedNeighborMap::new());
    let ingress = 24;
    let off4 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42));
    learn_source_mac_for_test(&state, &neighbors, ingress, off4, LEARN_MAC_A);
    assert_eq!(neighbors.get(&(ingress, off4)), None, "off-link v4 source");
    let off6: IpAddr = "2001:db8::42".parse().expect("v6 off-link");
    learn_source_mac_for_test(&state, &neighbors, ingress, off6, LEARN_MAC_A);
    assert_eq!(neighbors.get(&(ingress, off6)), None, "off-link v6 source");
    // A different ingress without this connected prefix cannot learn it.
    let lan_src = IpAddr::V4(Ipv4Addr::new(10, 0, 61, 90));
    learn_source_mac_for_test(&state, &neighbors, 99, lan_src, LEARN_MAC_A);
    assert_eq!(neighbors.get(&(99, lan_src)), None, "unrelated ingress");
    // On-link hosts of both families remain learnable.
    let on4 = IpAddr::V4(Ipv4Addr::new(10, 0, 61, 42));
    learn_source_mac_for_test(&state, &neighbors, ingress, on4, LEARN_MAC_A);
    assert_eq!(
        neighbors.get(&(ingress, on4)).map(|e| e.mac),
        Some(LEARN_MAC_A)
    );
    let on6: IpAddr = "2001:559:8585:ef00::42".parse().expect("v6 on-link");
    learn_source_mac_for_test(&state, &neighbors, ingress, on6, LEARN_MAC_A);
    assert_eq!(
        neighbors.get(&(ingress, on6)).map(|e| e.mac),
        Some(LEARN_MAC_A)
    );
}

/// #13948: 10k distinct off-link sources must not grow the pre-policy
/// learn map or consume shard-cap drops before policy adjudication.
#[test]
fn pre_policy_off_link_spoof_flood_leaves_capacity_untouched_13948() {
    let state = build_forwarding_state(&nat_snapshot());
    let neighbors = Arc::new(ShardedNeighborMap::new());
    let ingress = 24;
    let router_mac = [0x02, 0x00, 0x5e, 0x10, 0x00, 0x01];
    let mut frame = vec![0u8; 64];
    frame[6..12].copy_from_slice(&router_mac);
    let mut area = MmapArea::new(4096).expect("mmap");
    area.slice_mut(0, frame.len())
        .expect("slice")
        .copy_from_slice(&frame);
    let desc = XdpDesc {
        addr: 0,
        len: frame.len() as u32,
        options: 0,
    };
    let meta = super::super::types::UserspaceDpMeta {
        ingress_ifindex: ingress as u32,
        ..Default::default()
    };
    let mut dedup = LearnedNeighborDedup::default();
    for i in 0..10_000u32 {
        let src = IpAddr::V4(Ipv4Addr::new(198, 51, (i >> 8) as u8, i as u8));
        super::super::neighbor_dispatch::learn_dynamic_neighbor_from_packet(
            &area,
            desc,
            meta,
            src,
            i as u64 + 1,
            &mut dedup,
            &state,
            &neighbors,
        );
    }
    assert_eq!(
        neighbors.len(),
        0,
        "off-link flood must install no neighbors"
    );
    assert_eq!(
        neighbors.learn_cap_drops(),
        0,
        "off-link flood must not hit cap"
    );
}

#[test]
fn learned_vlan_ingress_neighbor_maps_to_logical_ifindex() {
    let state = build_forwarding_state(&nat_snapshot());
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::new());
    learn_dynamic_neighbor(
        &state,
        &dynamic_neighbors,
        11,
        80,
        IpAddr::V4(Ipv4Addr::new(172, 16, 80, 200)),
        [0xde, 0xad, 0xbe, 0xef, 0x00, 0x01],
    );
    let resolved = lookup_forwarding_resolution_with_dynamic(
        &state,
        &dynamic_neighbors,
        IpAddr::V4(Ipv4Addr::new(172, 16, 80, 200)),
    )
    .resolution;
    assert_eq!(
        resolved.disposition,
        ForwardingDisposition::ForwardCandidate
    );
    assert_eq!(resolved.egress_ifindex, 12);
    assert_eq!(
        resolved.neighbor_mac,
        Some([0xde, 0xad, 0xbe, 0xef, 0x00, 0x01])
    );
}

// #1787: end-state assertions for the cheap-first learn rework. The
// elision decision itself is covered by the pure-helper matrix in
// neighbor_dispatch::learn_precheck_tests (map contents cannot
// distinguish an elided write from an idempotent overwrite).

const LEARN_MAC_A: [u8; 6] = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];
const LEARN_MAC_B: [u8; 6] = [0x66, 0x55, 0x44, 0x33, 0x22, 0x11];

#[test]
fn learn_dynamic_neighbor_first_learn_inserts_single_key_without_vlan() {
    let state = build_forwarding_state(&nat_snapshot());
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::new());
    let ip = IpAddr::V4(Ipv4Addr::new(10, 0, 61, 100));
    // reth1.0 has no parent: (24, 0) resolves to logical 24 ==
    // ingress, so exactly one key is written.
    learn_dynamic_neighbor(&state, &dynamic_neighbors, 24, 0, ip, LEARN_MAC_A);
    assert_eq!(
        dynamic_neighbors.get(&(24, ip)).map(|e| e.mac),
        Some(LEARN_MAC_A)
    );
    // The unused stack-array placeholder key (0, ip) must never leak
    // into the map.
    assert!(dynamic_neighbors.get(&(0, ip)).is_none());
    assert_eq!(dynamic_neighbors.len(), 1);
}

#[test]
fn learn_dynamic_neighbor_vlan_first_learn_inserts_both_keys() {
    let state = build_forwarding_state(&nat_snapshot());
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::new());
    let ip = IpAddr::V4(Ipv4Addr::new(172, 16, 80, 200));
    // (11, vlan 80) resolves to logical sub-interface 12: the #949
    // pair — physical 11 AND logical 12 — is written together.
    learn_dynamic_neighbor(&state, &dynamic_neighbors, 11, 80, ip, LEARN_MAC_A);
    assert_eq!(
        dynamic_neighbors.get(&(11, ip)).map(|e| e.mac),
        Some(LEARN_MAC_A)
    );
    assert_eq!(
        dynamic_neighbors.get(&(12, ip)).map(|e| e.mac),
        Some(LEARN_MAC_A)
    );
    assert_eq!(dynamic_neighbors.len(), 2);
}

#[test]
fn learn_dynamic_neighbor_same_mac_relearn_is_noop_precheck() {
    let state = build_forwarding_state(&nat_snapshot());
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::new());
    let ip = IpAddr::V4(Ipv4Addr::new(172, 16, 80, 200));
    learn_dynamic_neighbor(&state, &dynamic_neighbors, 11, 80, ip, LEARN_MAC_A);
    // After the first learn, the pre-check decision for the same MAC
    // must be "no write needed" — this is the steady-state elision.
    let current = [
        dynamic_neighbors.get(&(11, ip)).map(|e| e.mac),
        dynamic_neighbors.get(&(12, ip)).map(|e| e.mac),
    ];
    assert!(!pair_write_needed(&current, LEARN_MAC_A));
    // A second identical learn leaves contents unchanged.
    learn_dynamic_neighbor(&state, &dynamic_neighbors, 11, 80, ip, LEARN_MAC_A);
    assert_eq!(
        dynamic_neighbors.get(&(11, ip)).map(|e| e.mac),
        Some(LEARN_MAC_A)
    );
    assert_eq!(
        dynamic_neighbors.get(&(12, ip)).map(|e| e.mac),
        Some(LEARN_MAC_A)
    );
    assert_eq!(dynamic_neighbors.len(), 2);
}

#[test]
fn learn_dynamic_neighbor_refuses_mac_flip_on_both_keys_20300() {
    let state = build_forwarding_state(&nat_snapshot());
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::new());
    let ip = IpAddr::V4(Ipv4Addr::new(172, 16, 80, 200));
    learn_dynamic_neighbor(&state, &dynamic_neighbors, 11, 80, ip, LEARN_MAC_A);
    learn_dynamic_neighbor(&state, &dynamic_neighbors, 11, 80, ip, LEARN_MAC_B);
    assert_eq!(
        dynamic_neighbors.get(&(11, ip)).map(|e| e.mac),
        Some(LEARN_MAC_A),
        "RX source-learn must refuse replacing a live differing MAC on parent key"
    );
    assert_eq!(
        dynamic_neighbors.get(&(12, ip)).map(|e| e.mac),
        Some(LEARN_MAC_A),
        "RX source-learn must refuse replacing a live differing MAC on logical key"
    );
    assert_eq!(dynamic_neighbors.len(), 2);
    assert!(
        dynamic_neighbors.rx_learn_overwrite_refusals() >= 1,
        "refused RX MAC flip must increment rx_learn_overwrite_refusals"
    );

    // Production post-admission leg also enforces create/refresh-only.
    let mut dedup = LearnedNeighborDedup::default();
    let meta = UserspaceDpMeta {
        ingress_ifindex: 11,
        ingress_vlan_id: 80,
        addr_family: libc::AF_INET as u8,
        ..UserspaceDpMeta::default()
    };
    learn_dynamic_neighbor_after_admission_with_logical(
        meta,
        None,
        ip,
        LEARN_MAC_B,
        1_000_000_000,
        &mut dedup,
        &state,
        &dynamic_neighbors,
    );
    assert_eq!(
        dynamic_neighbors.get(&(11, ip)).map(|e| e.mac),
        Some(LEARN_MAC_A)
    );
    assert_eq!(
        dynamic_neighbors.get(&(12, ip)).map(|e| e.mac),
        Some(LEARN_MAC_A)
    );
}

#[test]
fn learn_dynamic_neighbor_relearns_removed_key() {
    let state = build_forwarding_state(&nat_snapshot());
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::new());
    let ip = IpAddr::V4(Ipv4Addr::new(172, 16, 80, 200));
    learn_dynamic_neighbor(&state, &dynamic_neighbors, 11, 80, ip, LEARN_MAC_A);
    // A remove (netlink delete / resolver revoke / manager replace)
    // takes one half of the pair out. The next learn that reaches
    // this function pre-check-misses and restores BOTH keys via the
    // bulk path.
    dynamic_neighbors.remove(&(12, ip));
    assert!(dynamic_neighbors.get(&(12, ip)).is_none());
    learn_dynamic_neighbor(&state, &dynamic_neighbors, 11, 80, ip, LEARN_MAC_A);
    assert_eq!(
        dynamic_neighbors.get(&(11, ip)).map(|e| e.mac),
        Some(LEARN_MAC_A)
    );
    assert_eq!(
        dynamic_neighbors.get(&(12, ip)).map(|e| e.mac),
        Some(LEARN_MAC_A)
    );
}

/// A self-referential next-table rule has no target-table route. Under the
/// kernel two-stage model it misses and leaves the source table's LPM intact;
/// it must not become a synthetic recursion terminal.
#[test]
fn forwarding_resolution_treats_next_table_self_miss_as_noroute() {
    let state = build_forwarding_state(&forwarding_snapshot_with_next_table_loop());
    let resolved =
        lookup_forwarding_resolution(&state, IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))).resolution;
    assert_eq!(resolved.disposition, ForwardingDisposition::NoRoute);
}

// #3768 (M5): the v6 next-table recursion must canonicalize the next-table
// name for the v6 family before looking it up. Here the v6 leak route
// carries its next-table in the WRONG v4 form ("blue.inet.0") — exactly
// what the pre-#3768-H6 Go emitter produced. routes_v6 is keyed as
// "blue.inet6.0", so without canonicalization the recursion into
// "blue.inet.0" misses -> NoRoute -> the leaked IPv6 route blackholes. With
// the M5 fix the recursion rewrites "blue.inet.0" -> "blue.inet6.0" and the
// lookup hits the VRF v6 table. On revert of M5 this asserts RED (NoRoute
// instead of ForwardCandidate).
#[test]
fn forwarding_v6_next_table_canonicalizes_inet_form_on_recursion() {
    let mut snapshot = forwarding_snapshot_with_next_table(true);
    // routes[2] is the v6 leak: inet6.0 -> next_table blue.inet6.0. Rewrite
    // it to the v4-form name a pre-H6 snapshot would carry.
    assert_eq!(snapshot.routes[2].table, "inet6.0");
    assert_eq!(snapshot.routes[2].next_table, "blue.inet6.0");
    snapshot.routes[2].next_table = "blue.inet.0".to_string();

    let state = build_forwarding_state(&snapshot);
    let resolved = lookup_forwarding_resolution(
        &state,
        IpAddr::V6("2606:4700:4700::1111".parse().expect("ipv6")),
    )
    .resolution;
    assert_eq!(
        resolved.disposition,
        ForwardingDisposition::ForwardCandidate,
        "v6 next-table in .inet.0 form must canonicalize to the v6 VRF table"
    );
    assert_eq!(resolved.egress_ifindex, 12);
    assert_eq!(
        resolved.next_hop,
        Some(IpAddr::V6("2001:559:8585:50::1".parse().expect("v6 nh")))
    );
}

// #9955: next-table entries are stage-1 rules, not recursive FIB peers.
// A cross-table pair with no ordinary target routes therefore misses both
// rule actions and falls through to the source table's ordinary LPM.
#[test]
fn forwarding_resolution_falls_through_cross_table_rule_misses() {
    let snapshot = ConfigSnapshot {
        routes: vec![
            crate::RouteSnapshot {
                reject: false,
                cluster_terminal: false,
                table: "inet.0".to_string(),
                family: "inet".to_string(),
                destination: "0.0.0.0/0".to_string(),
                next_hop_weights: vec![],
                next_hops: vec![],
                discard: false,
                next_table: "red.inet.0".to_string(),
                preference: 0,
                rule_priority: 0,
                mtu: 0, next_table_route: false },
            crate::RouteSnapshot {
                reject: false,
                cluster_terminal: false,
                table: "red.inet.0".to_string(),
                family: "inet".to_string(),
                destination: "0.0.0.0/0".to_string(),
                next_hop_weights: vec![],
                next_hops: vec![],
                discard: false,
                next_table: "inet.0".to_string(),
                preference: 0,
                rule_priority: 0,
                mtu: 0, next_table_route: false },
        ],
        ..Default::default()
    };
    let state = build_forwarding_state(&snapshot);
    let resolved =
        lookup_forwarding_resolution(&state, IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))).resolution;
    assert_eq!(resolved.disposition, ForwardingDisposition::NoRoute);
}

#[test]
fn tx_binding_resolution_prefers_bind_ifindex_for_vlan_units() {
    let state = build_forwarding_state(&nat_snapshot());
    assert_eq!(resolve_tx_binding_ifindex(&state, 12), 11);
}

#[test]
fn tx_binding_resolution_uses_fabric_parent_ifindex() {
    let state = build_forwarding_state(&nat_snapshot_with_fabric());
    assert_eq!(resolve_tx_binding_ifindex(&state, 21), 21);
}

// === #1912: cold ENCAP outer next-hop neighbor keying ===

#[test]
fn outer_neighbor_ifindex_non_tunnel_returns_egress_ifindex() {
    // For a non-tunnel resolution the helper must be byte-identical to
    // egress_ifindex (the off-tunnel path is unchanged).
    let state = build_forwarding_state(&nat_snapshot());
    let resolution = lookup_forwarding_resolution_v4(
        &state,
        None,
        Ipv4Addr::new(172, 16, 80, 200),
        "inet.0",
        0,
        true,
        None,
    )
    .resolution;
    assert_eq!(resolution.tunnel_endpoint_id, 0);
    assert_eq!(
        outer_neighbor_ifindex(&state, None, &resolution),
        resolution.egress_ifindex
    );
}

#[test]
fn resolve_tunnel_outer_returns_outer_l3_egress() {
    // The factored SSOT returns the OUTER transport resolution whose
    // egress_ifindex is the outer L3 egress (reth0.80, ifindex 12 — a VLAN
    // subif), NOT the tunnel logical ifindex (gr-0-0-0, 362).
    let state = build_forwarding_state(&native_gre_snapshot(true));
    let outer = resolve_tunnel_outer(&state, None, 1, 0).expect("outer resolves");
    assert_eq!(outer.resolution.egress_ifindex, 12);
    // VLAN outer transport: tx_ifindex is the PARENT (bind_ifindex 6), so
    // the neighbor key (the subif) differs from tx_ifindex — keying by
    // tx_ifindex would be wrong.
    assert_eq!(outer.resolution.tx_ifindex, 6);
}

#[test]
fn tunnel_route_keeps_inner_identity_while_outer_helper_reports_transport_identity_v9506() {
    let mut snapshot = native_gre_snapshot(true);
    snapshot.route_table_identities = vec![
        crate::protocol::RouteTableIdentitySnapshot {
            name: "inet.0".into(),
            domain: 0,
            table: 254,
        },
        crate::protocol::RouteTableIdentitySnapshot {
            name: "inet6.0".into(),
            domain: 0,
            table: 254,
        },
        crate::protocol::RouteTableIdentitySnapshot {
            name: "sfmix.inet.0".into(),
            domain: 501,
            table: 501,
        },
        crate::protocol::RouteTableIdentitySnapshot {
            name: "sfmix.inet6.0".into(),
            domain: 501,
            table: 501,
        },
    ];
    let state = build_forwarding_state(&snapshot);
    assert!(state.route_table_identity_map_complete);

    let inner = lookup_forwarding_resolution_v4(
        &state,
        None,
        Ipv4Addr::new(8, 8, 8, 8),
        "sfmix.inet.0",
        0,
        true,
        None,
    );
    assert_eq!(
        inner
            .selected_route
            .map(|route| (route.domain, route.table)),
        Some((501, 501)),
        "tunnel remapping must preserve the selected inner FIB table"
    );

    let outer = resolve_tunnel_outer(&state, None, 1, 0).expect("outer transport resolves");
    assert_eq!(
        outer
            .selected_route
            .map(|route| (route.domain, route.table)),
        Some((0, 254)),
        "the standalone tunnel helper reports the outer transport table"
    );
}

#[test]
fn outer_neighbor_ifindex_tunnel_returns_outer_vlan_subif_not_logical_or_parent() {
    // A tunnel-marked resolution carries egress_ifindex = tunnel logical
    // (362) but next_hop = outer hop. The helper must return the outer L3
    // egress (12, the VLAN subif), not the tunnel logical (362) and not the
    // VLAN parent / tx_ifindex (6).
    let state = build_forwarding_state(&native_gre_snapshot(false));
    let resolution = resolve_tunnel_forwarding_resolution(&state, None, 1, 0);
    assert_ne!(resolution.tunnel_endpoint_id, 0);
    assert_eq!(resolution.egress_ifindex, 362);
    assert_eq!(
        resolution.disposition,
        ForwardingDisposition::MissingNeighbor
    );
    let neigh_if = outer_neighbor_ifindex(&state, None, &resolution);
    assert_eq!(neigh_if, 12, "outer L3 subif, not tunnel logical");
    assert_ne!(
        neigh_if, resolution.egress_ifindex,
        "not the tunnel logical"
    );
    assert_ne!(neigh_if, resolution.tx_ifindex, "not the VLAN parent");
}

#[test]
fn outer_neighbor_ifindex_missing_endpoint_falls_back_to_egress_ifindex() {
    // The `> 0` fallback: a tunnel-marked resolution whose endpoint id is
    // unknown to live state must fall back to egress_ifindex rather than
    // probe ifindex 0.
    let state = build_forwarding_state(&native_gre_snapshot(true));
    let mut resolution = no_route_resolution(None);
    resolution.tunnel_endpoint_id = 9999; // not present in state
    resolution.egress_ifindex = 777;
    assert_eq!(outer_neighbor_ifindex(&state, None, &resolution), 777);
}

// --- is_ipsec_traffic recognition (#2385) ---------------------------------
//
// Host-terminated IPsec must be steered to the kernel XFRM slow path. The
// recognition predicate must cover ESP (proto 50), AH (proto 51), and IKE /
// NAT-T (UDP 500/4500). AH (#2385) is the regression guard: it was omitted,
// so AH-protected SAs fell through to ordinary transit forwarding and were
// dropped. The dst_port argument is ignored for the protocol-number arms, so
// these cases hold for both IPv4 and IPv6 (the protocol number is the only
// input, taken from meta.protocol regardless of L3 family).

#[test]
fn is_ipsec_traffic_recognizes_ah_proto_51() {
    // FAIL-ON-REVERT: AH (proto 51) must be recognized as IPsec passthrough,
    // exactly like ESP. If PROTO_AH is removed from is_ipsec_traffic this
    // assertion fails. AH carries no transport port, so dst_port is
    // irrelevant — assert across a representative spread of ports.
    assert_eq!(PROTO_AH, 51, "AH protocol number");
    for port in [0u16, 80, 443, 500, 4500, 65535] {
        assert!(
            is_ipsec_traffic(PROTO_AH, port),
            "AH (proto 51) must be IPsec-passthrough regardless of port \
             (port={port})"
        );
    }
}

#[test]
fn is_ipsec_traffic_recognizes_esp_and_ike() {
    // No-regression: ESP (proto 50) and IKE/NAT-T (UDP 500/4500) must still
    // be recognized.
    assert_eq!(PROTO_ESP, 50, "ESP protocol number");
    for port in [0u16, 443, 500, 4500, 65535] {
        assert!(
            is_ipsec_traffic(PROTO_ESP, port),
            "ESP (proto 50) must be IPsec-passthrough regardless of port \
             (port={port})"
        );
    }
    assert!(
        is_ipsec_traffic(PROTO_UDP, 500),
        "IKE on UDP/500 must be IPsec-passthrough"
    );
    assert!(
        is_ipsec_traffic(PROTO_UDP, 4500),
        "NAT-T on UDP/4500 must be IPsec-passthrough"
    );
}

#[test]
fn is_ipsec_traffic_rejects_non_ipsec() {
    // No over-match: ordinary transit protocols must NOT be classified as
    // IPsec passthrough.
    assert!(
        !is_ipsec_traffic(PROTO_TCP, 443),
        "TCP/443 is not IPsec passthrough"
    );
    assert!(
        !is_ipsec_traffic(PROTO_UDP, 53),
        "UDP/53 (DNS) is not IPsec passthrough"
    );
    assert!(
        !is_ipsec_traffic(PROTO_UDP, 4499),
        "UDP near-miss port is not IPsec passthrough"
    );
    // GRE (proto 47) sits between UDP(17) and ESP(50)/AH(51) — guard the
    // protocol boundary so the predicate does not widen to a range check.
    assert!(
        !is_ipsec_traffic(PROTO_GRE, 0),
        "GRE (proto 47) is not IPsec passthrough"
    );
}

// ---------------------------------------------------------------------------
// #2388 / #2389 / #2390 — Rust FIB route-snapshot correctness regressions.
// Each test FAILS if the corresponding fix is reverted.
// ---------------------------------------------------------------------------

/// #2388: connected routes must be table-scoped. Two routing-instances own
/// the SAME connected prefix (10.0.0.0/24) on different interfaces. A
/// lookup in tenant-b's table must resolve to tenant-b's interface, never
/// leak to tenant-a's connected route. Revert (drop the `entry.table ==
/// table` filter in the connected scan) → the global scan returns
/// tenant-a's interface (pushed first) → egress mismatch → RED.
#[test]
fn connected_routes_are_table_scoped_no_cross_vrf_leak() {
    let snapshot = crate::ConfigSnapshot {
        zones: vec![
            crate::ZoneSnapshot {
                name: "za".to_string(),
                id: TEST_TRUST_ZONE_ID,
                ..Default::default()
            },
            crate::ZoneSnapshot {
                name: "zb".to_string(),
                id: TEST_UNTRUST_ZONE_ID,
                ..Default::default()
            },
        ],
        interfaces: vec![
            crate::InterfaceSnapshot {
                name: "ge-0/0/1.80".to_string(),
                zone: "za".to_string(),
                routing_instance: "tenant-a".to_string(),
                linux_name: "ge-0-0-1.80".to_string(),
                ifindex: 101,
                hardware_addr: "02:00:00:00:00:a1".to_string(),
                addresses: vec![crate::InterfaceAddressSnapshot {
                    family: "inet".to_string(),
                    address: "10.0.0.1/24".to_string(),
                    scope: 0,
                    ..Default::default()
                }],
                ..Default::default()
            },
            crate::InterfaceSnapshot {
                name: "ge-0/0/1.90".to_string(),
                zone: "zb".to_string(),
                routing_instance: "tenant-b".to_string(),
                linux_name: "ge-0-0-1.90".to_string(),
                ifindex: 202,
                hardware_addr: "02:00:00:00:00:b2".to_string(),
                addresses: vec![crate::InterfaceAddressSnapshot {
                    family: "inet".to_string(),
                    address: "10.0.0.1/24".to_string(),
                    scope: 0,
                    ..Default::default()
                }],
                ..Default::default()
            },
        ],
        ..Default::default()
    };
    let state = build_forwarding_state(&snapshot);

    // A lookup directed into tenant-b's table for a host in the overlapping
    // prefix must egress tenant-b's interface (202), never tenant-a's (101).
    let resolved = lookup_forwarding_resolution_v4(
        &state,
        None,
        Ipv4Addr::new(10, 0, 0, 42),
        "tenant-b.inet.0",
        0,
        true,
        None,
    )
    .resolution;
    assert_eq!(
        resolved.egress_ifindex, 202,
        "tenant-b lookup must resolve tenant-b's connected interface, not tenant-a's (cross-VRF leak)",
    );

    // And the mirror: tenant-a's table resolves tenant-a's interface.
    let resolved_a = lookup_forwarding_resolution_v4(
        &state,
        None,
        Ipv4Addr::new(10, 0, 0, 42),
        "tenant-a.inet.0",
        0,
        true,
        None,
    )
    .resolution;
    assert_eq!(resolved_a.egress_ifindex, 101);
}

/// #3151: local-delivery (to-self) resolution must be table-scoped, mirroring
/// the #2388 route-path fix. Two routing-instances own the SAME local address
/// (10.0.0.1) on different interfaces. A to-self packet resolved in tenant-b's
/// table must attribute local/egress/tx ifindex to tenant-b's interface (202),
/// never leak to tenant-a's (101, pushed first). Revert (drop the
/// `entry.table == table` filter in the local-delivery connected scan) → the
/// global scan returns tenant-a's interface → wrong VRF/zone/RG attribution →
/// RED.
#[test]
fn local_delivery_is_table_scoped_no_cross_vrf_leak() {
    let snapshot = crate::ConfigSnapshot {
        zones: vec![
            crate::ZoneSnapshot {
                name: "za".to_string(),
                id: TEST_TRUST_ZONE_ID,
                tcp_rst: false,
                ..Default::default()
            },
            crate::ZoneSnapshot {
                name: "zb".to_string(),
                id: TEST_UNTRUST_ZONE_ID,
                tcp_rst: false,
                ..Default::default()
            },
        ],
        interfaces: vec![
            crate::InterfaceSnapshot {
                name: "ge-0/0/1.80".to_string(),
                zone: "za".to_string(),
                routing_instance: "tenant-a".to_string(),
                linux_name: "ge-0-0-1.80".to_string(),
                ifindex: 101,
                hardware_addr: "02:00:00:00:00:a1".to_string(),
                addresses: vec![crate::InterfaceAddressSnapshot {
                    family: "inet".to_string(),
                    address: "10.0.0.1/32".to_string(),
                    scope: 0,
                    ..Default::default()
                }],
                ..Default::default()
            },
            crate::InterfaceSnapshot {
                name: "ge-0/0/1.90".to_string(),
                zone: "zb".to_string(),
                routing_instance: "tenant-b".to_string(),
                linux_name: "ge-0-0-1.90".to_string(),
                ifindex: 202,
                hardware_addr: "02:00:00:00:00:b2".to_string(),
                addresses: vec![crate::InterfaceAddressSnapshot {
                    family: "inet".to_string(),
                    address: "10.0.0.1/32".to_string(),
                    scope: 0,
                    ..Default::default()
                }],
                ..Default::default()
            },
        ],
        ..Default::default()
    };
    let state = build_forwarding_state(&snapshot);
    let neighbors = Arc::new(ShardedNeighborMap::new());

    // The destination is one of our own local addresses (to-self): it is in
    // both VRFs' connected lists. Resolved in tenant-b's table → tenant-b's
    // interface (202).
    let resolved_b = lookup_forwarding_resolution_in_table_with_dynamic(
        &state,
        &neighbors,
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        Some("tenant-b.inet.0"),
    )
    .resolution;
    assert_eq!(
        resolved_b.disposition,
        ForwardingDisposition::LocalDelivery,
        "to-self traffic must be local-delivery",
    );
    assert_eq!(
        resolved_b.local_ifindex, 202,
        "tenant-b to-self must attribute tenant-b's interface, not tenant-a's (cross-VRF leak)",
    );
    assert_eq!(resolved_b.egress_ifindex, 202);

    // Mirror: tenant-a's table resolves tenant-a's interface (101).
    let resolved_a = lookup_forwarding_resolution_in_table_with_dynamic(
        &state,
        &neighbors,
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        Some("tenant-a.inet.0"),
    )
    .resolution;
    assert_eq!(resolved_a.local_ifindex, 101);
}

/// #3151 (v6): identical table-scoped local-delivery guarantee for the IPv6
/// branch (connected_v6). Revert the `entry.table == table` filter → tenant-a
/// leak → RED.
#[test]
fn local_delivery_v6_is_table_scoped_no_cross_vrf_leak() {
    let snapshot = crate::ConfigSnapshot {
        zones: vec![
            crate::ZoneSnapshot {
                name: "za".to_string(),
                id: TEST_TRUST_ZONE_ID,
                tcp_rst: false,
                ..Default::default()
            },
            crate::ZoneSnapshot {
                name: "zb".to_string(),
                id: TEST_UNTRUST_ZONE_ID,
                tcp_rst: false,
                ..Default::default()
            },
        ],
        interfaces: vec![
            crate::InterfaceSnapshot {
                name: "ge-0/0/1.80".to_string(),
                zone: "za".to_string(),
                routing_instance: "tenant-a".to_string(),
                linux_name: "ge-0-0-1.80".to_string(),
                ifindex: 301,
                hardware_addr: "02:00:00:00:00:a1".to_string(),
                addresses: vec![crate::InterfaceAddressSnapshot {
                    family: "inet6".to_string(),
                    address: "2001:db8::1/128".to_string(),
                    scope: 0,
                    ..Default::default()
                }],
                ..Default::default()
            },
            crate::InterfaceSnapshot {
                name: "ge-0/0/1.90".to_string(),
                zone: "zb".to_string(),
                routing_instance: "tenant-b".to_string(),
                linux_name: "ge-0-0-1.90".to_string(),
                ifindex: 402,
                hardware_addr: "02:00:00:00:00:b2".to_string(),
                addresses: vec![crate::InterfaceAddressSnapshot {
                    family: "inet6".to_string(),
                    address: "2001:db8::1/128".to_string(),
                    scope: 0,
                    ..Default::default()
                }],
                ..Default::default()
            },
        ],
        ..Default::default()
    };
    let state = build_forwarding_state(&snapshot);
    let neighbors = Arc::new(ShardedNeighborMap::new());

    let resolved_b = lookup_forwarding_resolution_in_table_with_dynamic(
        &state,
        &neighbors,
        IpAddr::V6("2001:db8::1".parse().unwrap()),
        Some("tenant-b.inet6.0"),
    )
    .resolution;
    assert_eq!(resolved_b.disposition, ForwardingDisposition::LocalDelivery,);
    assert_eq!(
        resolved_b.local_ifindex, 402,
        "tenant-b to-self (v6) must attribute tenant-b's interface, not tenant-a's",
    );

    let resolved_a = lookup_forwarding_resolution_in_table_with_dynamic(
        &state,
        &neighbors,
        IpAddr::V6("2001:db8::1".parse().unwrap()),
        Some("tenant-a.inet6.0"),
    )
    .resolution;
    assert_eq!(resolved_a.local_ifindex, 301);
}

/// #3769: the local-delivery DECISION (not merely the ifindex ATTRIBUTION
/// #3151) must be table-scoped for a static-NAT external IP, which has NO
/// connected route so its owning routing-instance was previously lost. The
/// external IP is inserted into the GLOBAL `local_v4` set; before #3769 a
/// packet resolved in a DIFFERENT VRF hit the global membership and
/// short-circuited to LocalDelivery (ifindex 0), bypassing that VRF's FIB +
/// zone/policy + HA-RG owner check. After #3769 only the owning VRF delivers
/// locally. Revert (remove the `local_tables_v4` table gate on the
/// membership shortcut) → tenant-a resolves LocalDelivery → RED.
#[test]
fn static_nat_local_delivery_is_table_scoped_no_cross_vrf_leak() {
    let snapshot = crate::ConfigSnapshot {
        static_nat_rules: vec![crate::StaticNATRuleSnapshot {
            name: "web".to_string(),
            from_routing_instance: "tenant-b".to_string(),
            external_ip: "203.0.113.10".to_string(),
            internal_ip: "192.168.1.10".to_string(),
            ..Default::default()
        }],
        ..Default::default()
    };
    let state = build_forwarding_state(&snapshot);
    let neighbors = Arc::new(ShardedNeighborMap::new());
    let ext = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10));

    // The external IP is a member of the GLOBAL local set (precondition —
    // otherwise the shortcut is never reached and the test proves nothing).
    assert!(
        state.local_v4.contains(&Ipv4Addr::new(203, 0, 113, 10)),
        "static-NAT external IP must be a global local-delivery member",
    );

    // Owning VRF (tenant-b): the NAT subsystem owns the external IP →
    // LocalDelivery, ifindex 0 (no interface owns a NAT external IP; #3769 L5
    // gates this ifindex-0 delivery on table ownership).
    let owner = lookup_forwarding_resolution_in_table_with_dynamic(
        &state,
        &neighbors,
        ext,
        Some("tenant-b.inet.0"),
    )
    .resolution;
    assert_eq!(
        owner.disposition,
        ForwardingDisposition::LocalDelivery,
        "NAT external IP must local-deliver in its OWN routing-instance",
    );
    assert_eq!(
        owner.local_ifindex, 0,
        "a NAT-only external IP has no interface → ifindex 0 (gated, counted)",
    );

    // Cross-VRF (tenant-a): NOT owned here → must NOT leak to LocalDelivery;
    // it follows the tenant-a FIB (no route → NoRoute).
    let cross = lookup_forwarding_resolution_in_table_with_dynamic(
        &state,
        &neighbors,
        ext,
        Some("tenant-a.inet.0"),
    )
    .resolution;
    assert_ne!(
        cross.disposition,
        ForwardingDisposition::LocalDelivery,
        "a VRF-A packet to a NAT address owned only in VRF-B must NOT \
         short-circuit to LocalDelivery (#3769 cross-VRF leak)",
    );
    assert_eq!(
        cross.disposition,
        ForwardingDisposition::NoRoute,
        "tenant-a has no route for the tenant-b NAT external IP",
    );

    // Default table (None → inet.0): also not the owner → no leak.
    let dflt = lookup_forwarding_resolution_in_table_with_dynamic(&state, &neighbors, ext, None)
        .resolution;
    assert_ne!(
        dflt.disposition,
        ForwardingDisposition::LocalDelivery,
        "default-table packet to a tenant-b NAT external IP must not leak",
    );
}

/// #12086 (residual of #3769): interface-NAT addresses need the same
/// routing-table ownership gate as `local_v*`. The SNAT-excluded WAN
/// addresses are owned by red, not by the default/blue instance.
#[test]
fn interface_nat_local_delivery_is_table_scoped_no_cross_vrf_leak_12086() {
    let wan_v4 = Ipv4Addr::new(172, 16, 80, 8);
    let wan_v6 = "2001:db8:80::8".parse::<Ipv6Addr>().expect("WAN v6");
    let state = build_forwarding_state(&crate::ConfigSnapshot {
        zones: vec![
            crate::ZoneSnapshot {
                name: "lan".to_string(),
                id: TEST_TRUST_ZONE_ID,
                ..Default::default()
            },
            crate::ZoneSnapshot {
                name: "wan".to_string(),
                id: TEST_UNTRUST_ZONE_ID,
                ..Default::default()
            },
        ],
        interfaces: vec![
            crate::InterfaceSnapshot {
                name: "ge-0/0/0.0".to_string(),
                zone: "lan".to_string(),
                linux_name: "ge-0-0-0.0".to_string(),
                ifindex: 11,
                hardware_addr: "02:00:00:00:00:0b".to_string(),
                addresses: vec![crate::InterfaceAddressSnapshot {
                    family: "inet".to_string(),
                    address: "10.0.0.1/24".to_string(),
                    scope: 0,
                    ..Default::default()
                }],
                ..Default::default()
            },
            crate::InterfaceSnapshot {
                name: "ge-0/0/1.0".to_string(),
                zone: "wan".to_string(),
                egress_zone: "wan".to_string(),
                routing_instance: "red".to_string(),
                linux_name: "ge-0-0-1.0".to_string(),
                ifindex: 12,
                hardware_addr: "02:00:00:00:00:0c".to_string(),
                addresses: vec![
                    crate::InterfaceAddressSnapshot {
                        family: "inet".to_string(),
                        address: "172.16.80.8/24".to_string(),
                        scope: 0,
                        ..Default::default()
                    },
                    crate::InterfaceAddressSnapshot {
                        family: "inet6".to_string(),
                        address: "2001:db8:80::8/64".to_string(),
                        scope: 0,
                        ..Default::default()
                    },
                ],
                ..Default::default()
            },
        ],
        source_nat_rules: vec![crate::SourceNATRuleSnapshot {
            name: "snat".to_string(),
            from_zone: "lan".to_string(),
            to_zone: "wan".to_string(),
            source_addresses: vec!["0.0.0.0/0".to_string(), "::/0".to_string()],
            interface_mode: true,
            ..Default::default()
        }],
        ..Default::default()
    });
    let neighbors = Arc::new(ShardedNeighborMap::new());

    for (address, owner_table, other_table, local_ifindex) in [
        (IpAddr::V4(wan_v4), "red.inet.0", "blue.inet.0", 12),
        (IpAddr::V6(wan_v6), "red.inet6.0", "blue.inet6.0", 12),
    ] {
        let owner = interface_nat_local_resolution(&state, address, Some(owner_table))
            .expect("interface-NAT address must local-deliver in its owning table");
        assert_eq!(owner.disposition, ForwardingDisposition::LocalDelivery);
        assert_eq!(owner.local_ifindex, local_ifindex);
        assert!(
            interface_nat_local_resolution(&state, address, Some(other_table)).is_none(),
            "interface-NAT address must not local-deliver in a foreign table",
        );
        let reverse_owner = reverse_resolution_for_session_in_table(
            &state,
            &BTreeMap::new(),
            &neighbors,
            address,
            TEST_UNTRUST_ZONE_ID,
            false,
            0,
            false,
            Some(owner_table),
        );
        assert_eq!(
            reverse_owner.disposition,
            ForwardingDisposition::LocalDelivery,
            "reverse interface-NAT resolution must honor its owning table",
        );
        assert_eq!(reverse_owner.local_ifindex, local_ifindex);
        let reverse_cross = reverse_resolution_for_session_in_table(
            &state,
            &BTreeMap::new(),
            &neighbors,
            address,
            TEST_UNTRUST_ZONE_ID,
            false,
            0,
            false,
            Some(other_table),
        );
        assert_eq!(
            reverse_cross.disposition,
            ForwardingDisposition::NoRoute,
            "reverse interface-NAT resolution must use a foreign table's FIB",
        );
    }

    assert!(
        interface_nat_local_resolution(&state, IpAddr::V4(wan_v4), None).is_none(),
        "red's v4 SNAT address must not be wildcarded into inet.0",
    );
    assert!(
        interface_nat_local_resolution(&state, IpAddr::V6(wan_v6), None).is_none(),
        "red's v6 SNAT address must not be wildcarded into inet6.0",
    );
    assert_eq!(
        lookup_forwarding_resolution_in_table_with_dynamic(
            &state,
            &neighbors,
            IpAddr::V4(wan_v4),
            None,
        )
        .resolution
        .disposition,
        ForwardingDisposition::NoRoute,
        "the default table follows its own FIB after the interface-NAT arm misses",
    );
}

/// #14662: the same host address in two VRFs, only one an interface-mode
/// SNAT egress. Pre-fix the flat exclusion diverted BOTH VRFs' rows out of
/// `local_*` and the flat ifindex map kept only the last row. RED on revert.
#[test]
fn same_ip_two_vrfs_one_nat_keeps_per_table_local_state_14662() {
    let v4 = Ipv4Addr::new(192, 0, 2, 99);
    let v6: Ipv6Addr = "2001:db8:99::99".parse().expect("v6 fixture");
    let nat_v4 = Ipv4Addr::new(198, 51, 100, 99);
    let state = build_forwarding_state(&crate::ConfigSnapshot {
        zones: vec![
            crate::ZoneSnapshot {
                name: "za".to_string(),
                id: TEST_TRUST_ZONE_ID,
                ..Default::default()
            },
            crate::ZoneSnapshot {
                name: "zb".to_string(),
                id: TEST_UNTRUST_ZONE_ID,
                ..Default::default()
            },
            crate::ZoneSnapshot {
                name: "wan".to_string(),
                id: TEST_WAN_ZONE_ID,
                ..Default::default()
            },
        ],
        interfaces: vec![
            crate::InterfaceSnapshot {
                name: "ge-0/0/1.0".to_string(),
                zone: "za".to_string(),
                egress_zone: "za".to_string(),
                routing_instance: "tenant-a".to_string(),
                linux_name: "ge-0-0-1.0".to_string(),
                ifindex: 21,
                hardware_addr: "02:00:00:00:00:15".to_string(),
                addresses: vec![
                    crate::InterfaceAddressSnapshot {
                        family: "inet".to_string(),
                        address: "192.0.2.99/24".to_string(),
                        scope: 0,
                        ..Default::default()
                    },
                    crate::InterfaceAddressSnapshot {
                        family: "inet6".to_string(),
                        address: "2001:db8:99::99/64".to_string(),
                        scope: 0,
                        ..Default::default()
                    },
                ],
                ..Default::default()
            },
            crate::InterfaceSnapshot {
                name: "ge-0/0/2.0".to_string(),
                zone: "zb".to_string(),
                egress_zone: "zb".to_string(),
                routing_instance: "tenant-b".to_string(),
                linux_name: "ge-0-0-2.0".to_string(),
                ifindex: 22,
                hardware_addr: "02:00:00:00:00:16".to_string(),
                addresses: vec![
                    crate::InterfaceAddressSnapshot {
                        family: "inet".to_string(),
                        address: "192.0.2.99/24".to_string(),
                        scope: 0,
                        ..Default::default()
                    },
                    crate::InterfaceAddressSnapshot {
                        family: "inet6".to_string(),
                        address: "2001:db8:99::99/64".to_string(),
                        scope: 0,
                        ..Default::default()
                    },
                ],
                ..Default::default()
            },
            crate::InterfaceSnapshot {
                name: "ge-0/0/3.0".to_string(),
                zone: "wan".to_string(),
                egress_zone: "wan".to_string(),
                linux_name: "ge-0-0-3.0".to_string(),
                ifindex: 23,
                hardware_addr: "02:00:00:00:00:17".to_string(),
                addresses: vec![crate::InterfaceAddressSnapshot {
                    family: "inet".to_string(),
                    address: "198.51.100.99/24".to_string(),
                    scope: 0,
                    ..Default::default()
                }],
                ..Default::default()
            },
        ],
        source_nat_rules: vec![
            crate::SourceNATRuleSnapshot {
                name: "snat-b".to_string(),
                to_routing_instance: "tenant-b".to_string(),
                interface_mode: true,
                ..Default::default()
            },
            crate::SourceNATRuleSnapshot {
                name: "snat-wan".to_string(),
                to_zone: "wan".to_string(),
                interface_mode: true,
                ..Default::default()
            },
        ],
        ..Default::default()
    });

    assert!(
        state
            .local_tables_v4
            .get(&v4)
            .is_some_and(|tables| tables.contains("tenant-a.inet.0")),
        "tenant-a must keep local ownership of the shared address"
    );
    assert!(
        !state
            .local_tables_v4
            .get(&v4)
            .is_some_and(|tables| tables.contains("tenant-b.inet.0")),
        "tenant-b's diverted row must not claim local ownership"
    );
    assert!(
        state
            .local_tables_v6
            .get(&v6)
            .is_some_and(|tables| tables.contains("tenant-a.inet6.0")),
        "tenant-a must keep local v6 ownership of the shared address"
    );
    assert_eq!(
        state
            .interface_nat_v4
            .get(&v4)
            .and_then(|by_table| by_table.get("tenant-b.inet.0")),
        Some(&22),
        "tenant-b must map the shared address to its own ifindex"
    );
    assert_eq!(
        state
            .interface_nat_v6
            .get(&v6)
            .and_then(|by_table| by_table.get("tenant-b.inet6.0")),
        Some(&22),
    );
    assert!(
        !state
            .interface_nat_v4
            .get(&v4)
            .is_some_and(|by_table| by_table.contains_key("tenant-a.inet.0")),
        "tenant-a was never NAT-diverted"
    );
    let owner_b = interface_nat_local_resolution(&state, IpAddr::V4(v4), Some("tenant-b.inet.0"))
        .expect("tenant-b interface-NAT local delivery");
    assert_eq!(owner_b.local_ifindex, 22);
    assert!(
        interface_nat_local_resolution(&state, IpAddr::V4(v4), Some("tenant-a.inet.0")).is_none(),
        "tenant-a must not take the interface-NAT arm for its local address"
    );
    let owner_b6 = interface_nat_local_resolution(&state, IpAddr::V6(v6), Some("tenant-b.inet6.0"))
        .expect("tenant-b v6 interface-NAT local delivery");
    assert_eq!(owner_b6.local_ifindex, 22);
    let wan = interface_nat_local_resolution(&state, IpAddr::V4(nat_v4), Some("inet.0"))
        .expect("wan interface-NAT local delivery");
    assert_eq!(wan.local_ifindex, 23);
}

/// #14662: an unzoned interface diverted by table-scoped exclusion must
/// arm the #5659 sentinel. The zoned tenant-b row makes 192.0.2.77 an
/// SNAT-egress candidate in `tenant-b.inet.0`; the unzoned tenant-b row
/// carrying the SAME address matches the same `(table, addr)` exclusion
/// in `populate_interfaces`, so it is diverted too — yet pre-fix its
/// `registered_local` stayed false and no sentinel was armed, while the
/// interface-NAT arm still delivered packets to it locally. RED on
/// revert: `ifindex_host_inbound` has no entry for ifindex 28.
#[test]
fn unzoned_nat_diverted_interface_arms_5659_sentinel_14662() {
    let shared = Ipv4Addr::new(192, 0, 2, 77);
    let state = build_forwarding_state(&crate::ConfigSnapshot {
        zones: vec![crate::ZoneSnapshot {
            name: "wan".to_string(),
            id: TEST_WAN_ZONE_ID,
            ..Default::default()
        }],
        interfaces: vec![
            crate::InterfaceSnapshot {
                name: "ge-0/0/7.0".to_string(),
                zone: "wan".to_string(),
                egress_zone: "wan".to_string(),
                routing_instance: "tenant-b".to_string(),
                linux_name: "ge-0-0-7.0".to_string(),
                ifindex: 27,
                hardware_addr: "02:00:00:00:00:1b".to_string(),
                addresses: vec![crate::InterfaceAddressSnapshot {
                    family: "inet".to_string(),
                    address: "192.0.2.77/24".to_string(),
                    scope: 0,
                    ..Default::default()
                }],
                ..Default::default()
            },
            crate::InterfaceSnapshot {
                name: "ge-0/0/8.0".to_string(),
                zone: String::new(),
                routing_instance: "tenant-b".to_string(),
                linux_name: "ge-0-0-8.0".to_string(),
                ifindex: 28,
                hardware_addr: "02:00:00:00:00:1c".to_string(),
                addresses: vec![crate::InterfaceAddressSnapshot {
                    family: "inet".to_string(),
                    address: "192.0.2.77/24".to_string(),
                    scope: 0,
                    ..Default::default()
                }],
                ..Default::default()
            },
        ],
        source_nat_rules: vec![crate::SourceNATRuleSnapshot {
            name: "snat-b".to_string(),
            to_routing_instance: "tenant-b".to_string(),
            interface_mode: true,
            ..Default::default()
        }],
        ..Default::default()
    });
    // The unzoned row's address was diverted, not registered local.
    assert!(
        !state
            .local_tables_v4
            .get(&shared)
            .is_some_and(|tables| tables.contains("tenant-b.inet.0")),
        "the shared address must not be local in tenant-b"
    );
    // Both rows share the (table, addr) ifindex entry; delivery exists.
    let delivered =
        interface_nat_local_resolution(&state, IpAddr::V4(shared), Some("tenant-b.inet.0"))
            .expect("diverted address still delivers locally in tenant-b");
    assert!(delivered.local_ifindex == 27 || delivered.local_ifindex == 28);
    // The sentinel must be armed for the unzoned diverted ifindex.
    assert!(
        state.ifindex_host_inbound.contains_key(&28),
        "#5659 sentinel must arm for the unzoned NAT-diverted interface"
    );
    assert!(
        !host_inbound_admits_iface(&state, 28, 0, crate::ip_proto::PROTO_TCP, 22, false, 0,),
        "the armed sentinel must deny host-bound SSH on the diverted interface"
    );
}

/// #3769 (DNAT): identical table-scoped local-delivery guarantee for a DNAT
/// destination IP owned by a rule in tenant-b. Revert the table gate →
/// tenant-a leaks to LocalDelivery → RED.
#[test]
fn dnat_local_delivery_is_table_scoped_no_cross_vrf_leak() {
    let snapshot = crate::ConfigSnapshot {
        destination_nat_rules: vec![crate::DestinationNATRuleSnapshot {
            name: "web-dnat".to_string(),
            from_routing_instance: "tenant-b".to_string(),
            destination_address: "198.51.100.20".to_string(),
            destination_port: 443,
            protocol: "tcp".to_string(),
            pool_address: "10.0.61.102".to_string(),
            pool_port: 8443,
            ..Default::default()
        }],
        ..Default::default()
    };
    let state = build_forwarding_state(&snapshot);
    let neighbors = Arc::new(ShardedNeighborMap::new());
    let dst = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20));

    let owner = lookup_forwarding_resolution_in_table_with_dynamic(
        &state,
        &neighbors,
        dst,
        Some("tenant-b.inet.0"),
    )
    .resolution;
    assert_eq!(
        owner.disposition,
        ForwardingDisposition::LocalDelivery,
        "DNAT destination IP must local-deliver in its owning VRF",
    );

    let cross = lookup_forwarding_resolution_in_table_with_dynamic(
        &state,
        &neighbors,
        dst,
        Some("tenant-a.inet.0"),
    )
    .resolution;
    assert_eq!(
        cross.disposition,
        ForwardingDisposition::NoRoute,
        "cross-VRF packet to a DNAT destination owned in tenant-b must \
         follow the tenant-a FIB, not LocalDelivery (#3769)",
    );
}

/// #3769 (v6): a static-NAT external IPv6 owned in tenant-b must not
/// local-deliver a tenant-a packet. Revert the `local_tables_v6` gate → RED.
#[test]
fn nat_local_delivery_v6_is_table_scoped_no_cross_vrf_leak() {
    let snapshot = crate::ConfigSnapshot {
        static_nat_rules: vec![crate::StaticNATRuleSnapshot {
            name: "web6".to_string(),
            from_routing_instance: "tenant-b".to_string(),
            external_ip: "2001:db8:ff::10".to_string(),
            internal_ip: "2001:db8:1::10".to_string(),
            ..Default::default()
        }],
        ..Default::default()
    };
    let state = build_forwarding_state(&snapshot);
    let neighbors = Arc::new(ShardedNeighborMap::new());
    let ext: IpAddr = "2001:db8:ff::10".parse().unwrap();

    let owner = lookup_forwarding_resolution_in_table_with_dynamic(
        &state,
        &neighbors,
        ext,
        Some("tenant-b.inet6.0"),
    )
    .resolution;
    assert_eq!(owner.disposition, ForwardingDisposition::LocalDelivery);
    assert_eq!(owner.local_ifindex, 0);

    let cross = lookup_forwarding_resolution_in_table_with_dynamic(
        &state,
        &neighbors,
        ext,
        Some("tenant-a.inet6.0"),
    )
    .resolution;
    assert_ne!(
        cross.disposition,
        ForwardingDisposition::LocalDelivery,
        "v6 NAT external IP owned in tenant-b must not local-deliver a \
         tenant-a packet (#3769)",
    );
}

/// #3769: default routing-instance (from-routing-instance "") behaviour is
/// unchanged — a default-VRF NAT external IP still LocalDelivers in inet.0 —
/// and the ifindex-0 diagnostic counter advances for the NAT-only delivery.
#[test]
fn nat_local_delivery_default_vrf_unchanged_and_counts_ifindex0() {
    let snapshot = crate::ConfigSnapshot {
        static_nat_rules: vec![crate::StaticNATRuleSnapshot {
            name: "web-default".to_string(),
            from_routing_instance: String::new(), // default instance
            external_ip: "203.0.113.50".to_string(),
            internal_ip: "192.168.1.50".to_string(),
            ..Default::default()
        }],
        ..Default::default()
    };
    let state = build_forwarding_state(&snapshot);
    let neighbors = Arc::new(ShardedNeighborMap::new());
    let ext = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 50));

    let before = LOCAL_DELIVERY_IFINDEX0.load(std::sync::atomic::Ordering::Relaxed);
    // Default table via explicit inet.0 and via None both deliver locally.
    for table in [Some("inet.0"), None] {
        let r = lookup_forwarding_resolution_in_table_with_dynamic(&state, &neighbors, ext, table)
            .resolution;
        assert_eq!(
            r.disposition,
            ForwardingDisposition::LocalDelivery,
            "default-VRF NAT external IP must local-deliver in the default table",
        );
        assert_eq!(r.local_ifindex, 0, "NAT-only external IP → ifindex 0");
    }
    let after = LOCAL_DELIVERY_IFINDEX0.load(std::sync::atomic::Ordering::Relaxed);
    assert!(
        after >= before + 2,
        "ifindex-0 LocalDelivery counter must advance for NAT-only delivery \
         (before={before}, after={after})",
    );
}

/// #3769: the table-scoped DECISION also fixes the interface-address residual
/// #3151 left — an interface IP owned in ONLY ONE routing-instance must not
/// LocalDeliver a packet resolved in a DIFFERENT instance (the #3151 test used
/// the SAME IP in BOTH VRFs; here it exists in tenant-b only). Before #3769 the
/// global `local_v4` membership short-circuited the tenant-a packet to
/// LocalDelivery with ifindex 0; after #3769 it falls through to the tenant-a
/// FIB. Revert the decision gate → tenant-a LocalDelivery → RED.
#[test]
fn interface_local_delivery_single_vrf_no_cross_vrf_leak() {
    let snapshot = crate::ConfigSnapshot {
        zones: vec![crate::ZoneSnapshot {
            name: "zb".to_string(),
            id: TEST_UNTRUST_ZONE_ID,
            tcp_rst: false,
            ..Default::default()
        }],
        interfaces: vec![crate::InterfaceSnapshot {
            name: "ge-0/0/1.90".to_string(),
            zone: "zb".to_string(),
            routing_instance: "tenant-b".to_string(),
            linux_name: "ge-0-0-1.90".to_string(),
            ifindex: 202,
            hardware_addr: "02:00:00:00:00:b2".to_string(),
            addresses: vec![crate::InterfaceAddressSnapshot {
                family: "inet".to_string(),
                address: "10.0.0.1/32".to_string(),
                scope: 0,
                ..Default::default()
            }],
            ..Default::default()
        }],
        ..Default::default()
    };
    let state = build_forwarding_state(&snapshot);
    let neighbors = Arc::new(ShardedNeighborMap::new());
    let ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));

    // Owning VRF (tenant-b): interface owns it → LocalDelivery with the real
    // ifindex (unchanged #3151 attribution).
    let owner = lookup_forwarding_resolution_in_table_with_dynamic(
        &state,
        &neighbors,
        ip,
        Some("tenant-b.inet.0"),
    )
    .resolution;
    assert_eq!(owner.disposition, ForwardingDisposition::LocalDelivery);
    assert_eq!(owner.local_ifindex, 202);

    // Cross-VRF (tenant-a): the interface IP is not owned here → no leak.
    let cross = lookup_forwarding_resolution_in_table_with_dynamic(
        &state,
        &neighbors,
        ip,
        Some("tenant-a.inet.0"),
    )
    .resolution;
    assert_ne!(
        cross.disposition,
        ForwardingDisposition::LocalDelivery,
        "an interface IP owned only in tenant-b must not local-deliver a \
         tenant-a packet (#3769 generalizes #3151)",
    );
}

/// #3769 (review MINOR): an UNSCOPED NAT/DNAT rule (`from routing-instance`
/// empty — the common `from zone` / `from interface` inbound-DNAT case) is a
/// WILDCARD that `scope_ok` matches against ANY ingress routing-instance.
/// Attributing its external IP to `inet.0` only would over-isolate it when the
/// ingress zone lives in a non-default VRF. The external IP must resolve as
/// locally-owned in a NAMED VRF too (via `local_nat_any_table_v*`), NOT fall
/// through to NoRoute. Revert (route the empty scope through
/// `connected_route_tables("")` → inet.0 only) → this goes NoRoute in
/// tenant-a → RED. The named-VRF isolation tests above must still hold.
#[test]
fn unscoped_nat_local_delivery_is_wildcard_across_vrfs() {
    let snapshot = crate::ConfigSnapshot {
        static_nat_rules: vec![crate::StaticNATRuleSnapshot {
            name: "web-unscoped".to_string(),
            from_zone: "untrust".to_string(), // zone-scoped → RI left empty
            from_routing_instance: String::new(),
            external_ip: "203.0.113.77".to_string(),
            internal_ip: "192.168.1.77".to_string(),
            ..Default::default()
        }],
        destination_nat_rules: vec![crate::DestinationNATRuleSnapshot {
            name: "dnat-unscoped".to_string(),
            from_zone: "untrust".to_string(),
            from_routing_instance: String::new(),
            destination_address: "198.51.100.88".to_string(),
            destination_port: 443,
            protocol: "tcp".to_string(),
            pool_address: "10.0.61.88".to_string(),
            pool_port: 8443,
            ..Default::default()
        }],
        ..Default::default()
    };
    let state = build_forwarding_state(&snapshot);
    let neighbors = Arc::new(ShardedNeighborMap::new());
    let ext = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 77));
    let dnat = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 88));

    // Unscoped externals must local-deliver in EVERY table: the default table
    // AND a named non-default VRF (mirrors `scope_ok`'s wildcard).
    for table in [None, Some("inet.0"), Some("tenant-a.inet.0")] {
        let r = lookup_forwarding_resolution_in_table_with_dynamic(&state, &neighbors, ext, table)
            .resolution;
        assert_eq!(
            r.disposition,
            ForwardingDisposition::LocalDelivery,
            "unscoped static-NAT external must local-deliver in table {table:?} \
             (wildcard), not fall through to NoRoute (#3769 review MINOR)",
        );
        let d = lookup_forwarding_resolution_in_table_with_dynamic(&state, &neighbors, dnat, table)
            .resolution;
        assert_eq!(
            d.disposition,
            ForwardingDisposition::LocalDelivery,
            "unscoped DNAT destination must local-deliver in table {table:?} (wildcard)",
        );
    }
}

/// #2389: a static route with two next-hops must retain BOTH in the FIB
/// (equal-cost), and a dead first next-hop must fall back to a live
/// alternate. Revert the build to `next_hops.first()` → only one candidate
/// retained → len 1 → RED; revert the selection → a dead NH[0] blackholes.
#[test]
fn ecmp_static_route_retains_all_next_hops_and_skips_dead() {
    let snapshot = crate::ConfigSnapshot {
        zones: vec![crate::ZoneSnapshot {
            name: "wan".to_string(),
            id: TEST_WAN_ZONE_ID,
            ..Default::default()
        }],
        interfaces: vec![
            crate::InterfaceSnapshot {
                name: "ge-0/0/1".to_string(),
                zone: "wan".to_string(),
                linux_name: "ge-0-0-1".to_string(),
                ifindex: 11,
                hardware_addr: "02:00:00:00:00:11".to_string(),
                addresses: vec![crate::InterfaceAddressSnapshot {
                    family: "inet".to_string(),
                    address: "192.0.2.1/24".to_string(),
                    scope: 0,
                    ..Default::default()
                }],
                ..Default::default()
            },
            crate::InterfaceSnapshot {
                name: "ge-0/0/2".to_string(),
                zone: "wan".to_string(),
                linux_name: "ge-0-0-2".to_string(),
                ifindex: 22,
                hardware_addr: "02:00:00:00:00:22".to_string(),
                addresses: vec![crate::InterfaceAddressSnapshot {
                    family: "inet".to_string(),
                    address: "192.0.3.1/24".to_string(),
                    scope: 0,
                    ..Default::default()
                }],
                ..Default::default()
            },
        ],
        routes: vec![crate::RouteSnapshot {
            reject: false,
            cluster_terminal: false,
            table: "inet.0".to_string(),
            family: "inet".to_string(),
            destination: "203.0.113.0/24".to_string(),
            next_hop_weights: vec![],
            // Two equal-cost next-hops, each via a distinct interface.
            next_hops: vec![
                "192.0.2.2@ge-0/0/1".to_string(),
                "192.0.3.2@ge-0/0/2".to_string(),
            ],
            discard: false,
            next_table: String::new(),
            preference: 5,
            rule_priority: 0,
            mtu: 0, next_table_route: false }],
        // Only the SECOND next-hop's neighbor is resolved; the first is dead.
        neighbors: vec![crate::NeighborSnapshot {
            interface: "ge-0-0-2".to_string(),
            ifindex: 22,
            family: "inet".to_string(),
            ip: "192.0.3.2".to_string(),
            mac: "00:11:22:33:44:66".to_string(),
            state: "reachable".to_string(),
            router: true,
            link_local: false,
        }],
        ..Default::default()
    };
    let state = build_forwarding_state(&snapshot);

    // Build retains BOTH next-hops (not just the first).
    let route = &state.routes_v4.get("inet.0").expect("table")[0];
    assert_eq!(
        route.next_hops.len(),
        2,
        "ECMP route must retain all next-hops, not collapse to the first",
    );

    // Selection skips the dead first next-hop and forwards via the live
    // second (egress ge-0/0/2 = ifindex 22), producing a ForwardCandidate
    // rather than a MissingNeighbor blackhole on NH[0].
    let resolved = lookup_forwarding_resolution_v4(
        &state,
        None,
        Ipv4Addr::new(203, 0, 113, 5),
        "inet.0",
        0,
        true,
        None,
    )
    .resolution;
    assert_eq!(
        resolved.disposition,
        ForwardingDisposition::ForwardCandidate,
        "live alternate next-hop must forward despite a dead first next-hop",
    );
    assert_eq!(
        resolved.egress_ifindex, 22,
        "must egress the live next-hop's interface",
    );
}

/// #5161: a MIXED ECMP group of a GATEWAY member (explicit next-hop, already
/// resolved) plus an INTERFACE-ONLY member (`next_hop == None`, a "via <if>"
/// candidate whose neighbor is the PER-FLOW destination) must select BOTH
/// members — ECMP width 2, not collapsed to width-1.
///
/// The interface-only member's neighbor is the destination itself, which the
/// coordinator warmer cannot pre-resolve (it is a whole prefix, unknown at
/// route-sweep time). The pre-#5161 `is_live` closure gated EVERY direct
/// member on `neighbor-resolved-on-that-ifindex`, evaluating the target as the
/// destination for an interface-only member. With the gateway member already
/// resolved the live set was non-empty, so the unresolved interface-only
/// member was permanently excluded → every flow pinned to the gateway member
/// → ECMP starved to width-1.
///
/// The fix marks an interface-only member LIVE when its egress row exists and
/// the link is not explicitly down; the MissingNeighbor cold path still
/// resolves the destination lazily per flow (mirroring the single-member
/// interface-only path). Here the gateway member (192.0.2.2 via ge-0/0/1,
/// ifindex 11) is resolved and the interface-only member (via ge-0/0/2,
/// ifindex 22) has NO destination neighbor. Sweeping distinct per-flow hashes
/// must reach BOTH egress interfaces, and the interface-only member must
/// forward as MissingNeighbor.
///
/// FAIL-ON-REVERT: revert the egress-row/link-up check in the v4/v6 selection
/// closures to `return nh.ifindex > 0` and the interface-only member will be
/// treated as live only due to its positive index. This fixture's up link keeps
/// the #5161 spread assertions green while the separate #11404 fixture catches
/// the resulting down-leg regression.
#[test]
fn ecmp_interface_only_member_is_live_alongside_gateway() {
    let snapshot = crate::ConfigSnapshot {
        zones: vec![crate::ZoneSnapshot {
            name: "wan".to_string(),
            id: TEST_WAN_ZONE_ID,
            ..Default::default()
        }],
        interfaces: vec![
            crate::InterfaceSnapshot {
                name: "ge-0/0/1".to_string(),
                zone: "wan".to_string(),
                linux_name: "ge-0-0-1".to_string(),
                ifindex: 11,
                link_up: Some(true),
                hardware_addr: "02:00:00:00:00:11".to_string(),
                addresses: vec![crate::InterfaceAddressSnapshot {
                    family: "inet".to_string(),
                    address: "192.0.2.1/24".to_string(),
                    scope: 0,
                    ..Default::default()
                }],
                ..Default::default()
            },
            crate::InterfaceSnapshot {
                name: "ge-0/0/2".to_string(),
                zone: "wan".to_string(),
                linux_name: "ge-0-0-2".to_string(),
                ifindex: 22,
                link_up: Some(true),
                hardware_addr: "02:00:00:00:00:22".to_string(),
                addresses: vec![crate::InterfaceAddressSnapshot {
                    family: "inet".to_string(),
                    address: "192.0.3.1/24".to_string(),
                    scope: 0,
                    ..Default::default()
                }],
                ..Default::default()
            },
        ],
        routes: vec![crate::RouteSnapshot {
            reject: false,
            cluster_terminal: false,
            table: "inet.0".to_string(),
            family: "inet".to_string(),
            destination: "203.0.113.0/24".to_string(),
            next_hop_weights: vec![],
            // Member 0: explicit gateway via ge-0/0/1. Member 1: INTERFACE-ONLY
            // (empty IP part before '@') via ge-0/0/2 — `next_hop == None`.
            next_hops: vec!["192.0.2.2@ge-0/0/1".to_string(), "@ge-0/0/2".to_string()],
            discard: false,
            next_table: String::new(),
            preference: 5,
            rule_priority: 0,
            mtu: 0, next_table_route: false }],
        // ONLY the gateway member's neighbor is resolved. The interface-only
        // member's neighbor (the per-flow destination) is deliberately absent —
        // it can only resolve lazily once the member is actually selected.
        neighbors: vec![crate::NeighborSnapshot {
            interface: "ge-0-0-1".to_string(),
            ifindex: 11,
            family: "inet".to_string(),
            ip: "192.0.2.2".to_string(),
            mac: "00:11:22:33:44:55".to_string(),
            state: "reachable".to_string(),
            router: true,
            link_local: false,
        }],
        ..Default::default()
    };
    let state = build_forwarding_state(&snapshot);

    // Sanity: the FIB built member 1 as a genuine interface-only candidate
    // (`next_hop == None`, ifindex 22). Guards against a future next-hop
    // string-format change silently turning this into a gateway member (which
    // would make the test pass trivially).
    let route = &state.routes_v4.get("inet.0").expect("table")[0];
    assert_eq!(
        route.next_hops.len(),
        2,
        "ECMP route must retain both members"
    );
    assert!(
        route.next_hops[1].next_hop.is_none() && route.next_hops[1].ifindex == 22,
        "member 1 must be an interface-only candidate (next_hop==None, ifindex 22)",
    );

    // Sweep distinct per-flow hashes and collect the set of selected egress
    // interfaces plus the interface-only member's disposition.
    let mut egress_seen: std::collections::BTreeSet<i32> = std::collections::BTreeSet::new();
    let mut interface_only_disposition: Option<ForwardingDisposition> = None;
    for h in 0u64..64 {
        let r = lookup_forwarding_resolution_v4(
            &state,
            None,
            Ipv4Addr::new(203, 0, 113, 5),
            "inet.0",
            0,
            true,
            Some(h),
        )
        .resolution;
        egress_seen.insert(r.egress_ifindex);
        if r.egress_ifindex == 22 {
            interface_only_disposition = Some(r.disposition);
        }
    }

    assert!(
        egress_seen.contains(&11),
        "gateway member (ifindex 11) must remain selectable",
    );
    assert!(
        egress_seen.contains(&22),
        "#5161: interface-only member (ifindex 22, next_hop==None) must join the \
         live ECMP set — not starve to width-1 behind the resolved gateway member",
    );
    assert_eq!(
        egress_seen.len(),
        2,
        "ECMP must spread across BOTH members (width 2), not collapse to width-1",
    );
    assert_eq!(
        interface_only_disposition,
        Some(ForwardingDisposition::MissingNeighbor),
        "interface-only member forwards via the MissingNeighbor cold path so its \
         destination resolves lazily per flow",
    );
}
/// #11404: a down interface-only member must not share hashes with a live
/// gateway. The gateway is already resolved; only the per-flow destination
/// neighbor on the interface-only leg is absent, as in the retained #5161 case.
///
/// FAIL-ON-REVERT: if interface-only liveness returns to `ifindex > 0` alone,
/// the explicitly-down leg enters the live set and some flows select ifindex 22
/// instead of the resolved gateway at 11.
#[test]
fn ecmp_down_interface_only_member_does_not_share_gateway_hashes_11404() {
    // Decode the exact Go wire key so a serde-tag drift also makes the
    // consumer-visible down-leg assertion below fail.
    let down_link_state: crate::InterfaceSnapshot =
        serde_json::from_str(r#"{"name":"ge-0/0/2","link_up":false}"#)
            .expect("decode Go link-state field");
    let snapshot = crate::ConfigSnapshot {
        zones: vec![crate::ZoneSnapshot {
            name: "wan".to_string(),
            id: TEST_WAN_ZONE_ID,
            ..Default::default()
        }],
        interfaces: vec![
            crate::InterfaceSnapshot {
                name: "ge-0/0/1".to_string(),
                zone: "wan".to_string(),
                linux_name: "ge-0-0-1".to_string(),
                ifindex: 11,
                link_up: Some(true),
                hardware_addr: "02:00:00:00:00:11".to_string(),
                addresses: vec![
                    crate::InterfaceAddressSnapshot {
                        family: "inet".to_string(),
                        address: "192.0.2.1/24".to_string(),
                        scope: 0,
                        ..Default::default()
                    },
                    crate::InterfaceAddressSnapshot {
                        family: "inet6".to_string(),
                        address: "2001:db8:1::1/64".to_string(),
                        scope: 0,
                        ..Default::default()
                    },
                ],
                ..Default::default()
            },
            crate::InterfaceSnapshot {
                name: "ge-0/0/2".to_string(),
                zone: "wan".to_string(),
                linux_name: "ge-0-0-2".to_string(),
                ifindex: 22,
                link_up: down_link_state.link_up,
                hardware_addr: "02:00:00:00:00:22".to_string(),
                addresses: vec![
                    crate::InterfaceAddressSnapshot {
                        family: "inet".to_string(),
                        address: "192.0.3.1/24".to_string(),
                        scope: 0,
                        ..Default::default()
                    },
                    crate::InterfaceAddressSnapshot {
                        family: "inet6".to_string(),
                        address: "2001:db8:2::1/64".to_string(),
                        scope: 0,
                        ..Default::default()
                    },
                ],
                ..Default::default()
            },
        ],
        routes: vec![
            crate::RouteSnapshot {
                reject: false,
                cluster_terminal: false,
                table: "inet.0".to_string(),
                family: "inet".to_string(),
                destination: "203.0.113.0/24".to_string(),
                next_hop_weights: vec![],
                next_hops: vec!["192.0.2.2@ge-0/0/1".to_string(), "@ge-0/0/2".to_string()],
                discard: false,
                next_table: String::new(),
                preference: 5,
                rule_priority: 0,
                mtu: 0, next_table_route: false },
            crate::RouteSnapshot {
                reject: false,
                cluster_terminal: false,
                table: "inet6.0".to_string(),
                family: "inet6".to_string(),
                destination: "2001:db8:3::/64".to_string(),
                next_hop_weights: vec![],
                next_hops: vec![
                    "2001:db8:1::2@ge-0/0/1".to_string(),
                    "@ge-0/0/2".to_string(),
                ],
                discard: false,
                next_table: String::new(),
                preference: 5,
                rule_priority: 0,
                mtu: 0, next_table_route: false },
        ],
        neighbors: vec![
            crate::NeighborSnapshot {
                interface: "ge-0-0-1".to_string(),
                ifindex: 11,
                family: "inet".to_string(),
                ip: "192.0.2.2".to_string(),
                mac: "00:11:22:33:44:55".to_string(),
                state: "reachable".to_string(),
                router: true,
                link_local: false,
            },
            crate::NeighborSnapshot {
                interface: "ge-0-0-1".to_string(),
                ifindex: 11,
                family: "inet6".to_string(),
                ip: "2001:db8:1::2".to_string(),
                mac: "00:11:22:33:44:55".to_string(),
                state: "reachable".to_string(),
                router: true,
                link_local: false,
            },
        ],
        ..Default::default()
    };
    let state = build_forwarding_state(&snapshot);
    assert!(
        state.egress_link_down.contains(&22),
        "the fixture must carry the interface-only leg's explicit down state"
    );

    for hash in 0u64..64 {
        let v4 = lookup_forwarding_resolution_v4(
            &state,
            None,
            Ipv4Addr::new(203, 0, 113, 5),
            "inet.0",
            0,
            true,
            Some(hash),
        )
        .resolution;
        assert_eq!(
            (v4.disposition, v4.egress_ifindex),
            (ForwardingDisposition::ForwardCandidate, 11),
            "IPv4 hash {hash} must use the resolved gateway while the interface-only leg is down"
        );

        let v6 = lookup_forwarding_resolution_v6(
            &state,
            None,
            "2001:db8:3::5".parse().expect("valid destination"),
            "inet6.0",
            0,
            true,
            Some(hash),
        )
        .resolution;
        assert_eq!(
            (v6.disposition, v6.egress_ifindex),
            (ForwardingDisposition::ForwardCandidate, 11),
            "IPv6 hash {hash} must use the resolved gateway while the interface-only leg is down"
        );
    }
}

/// #2923: a MIXED direct+tunnel ECMP group must select BOTH paths. The
/// pre-fix liveness closure gated EVERY candidate on `ifindex > 0 &&
/// neighbor-resolved-on-that-ifindex`. A tunnel next-hop is the logical
/// tunnel ifindex with no neighbor for the inner destination, so it always
/// failed that gate. With a live DIRECT member also present, `live > 0`
/// restricted selection to the direct member and the tunnel path was
/// starved — every flow pinned to the direct hop, the tunnel endpoint never
/// selected even though its underlay was fully up.
///
/// The fix makes liveness type-aware: a tunnel candidate is live when its
/// endpoint resolves a usable underlay (`resolve_tunnel_outer`). This test
/// builds a direct hop (egress ifindex 11) plus a GRE tunnel hop (endpoint
/// id 1, logical ifindex 362, IPv6 outer that resolves via reth0.80 with a
/// live neighbor) on ONE inet.0 ECMP prefix, and asserts that sweeping the
/// per-flow hash selects BOTH the direct egress (11) and the tunnel egress
/// (362, carrying tunnel_endpoint_id 1).
///
/// FAIL-ON-REVERT: revert the tunnel-liveness branch in the v4 selection
/// closure and the tunnel candidate is marked dead again; with the direct
/// member live, selection collapses to ifindex 11 only and the tunnel egress
/// assertion goes RED (tunnel starved).
#[test]
fn ecmp_mixed_direct_and_tunnel_selects_both_paths() {
    // Base GRE fixture: tunnel endpoint id 1 on gr-0/0/0.0 (logical ifindex
    // 362), IPv6 outer destination resolving via reth0.80 (ifindex 12) with
    // a live outer neighbor (include_neighbor = true).
    let mut snapshot = native_gre_snapshot(true);
    // Add a DIRECT next-hop interface in a routable zone with a live neighbor.
    snapshot.interfaces.push(crate::InterfaceSnapshot {
        name: "ge-0/0/1".to_string(),
        zone: "wan".to_string(),
        linux_name: "ge-0-0-1".to_string(),
        ifindex: 11,
        hardware_addr: "02:00:00:00:00:11".to_string(),
        routing_instance: "sfmix".to_string(),
        addresses: vec![crate::InterfaceAddressSnapshot {
            family: "inet".to_string(),
            address: "192.0.2.1/24".to_string(),
            scope: 0,
            ..Default::default()
        }],
        ..Default::default()
    });
    snapshot.neighbors.push(crate::NeighborSnapshot {
        interface: "ge-0-0-1".to_string(),
        ifindex: 11,
        family: "inet".to_string(),
        ip: "192.0.2.2".to_string(),
        mac: "00:11:22:33:44:77".to_string(),
        state: "reachable".to_string(),
        router: true,
        link_local: false,
    });
    // One sfmix.inet.0 ECMP prefix with a mixed direct + tunnel next-hop set.
    snapshot.routes.push(crate::RouteSnapshot {
        reject: false,
        cluster_terminal: false,
        table: "sfmix.inet.0".to_string(),
        family: "inet".to_string(),
        destination: "203.0.113.0/24".to_string(),
        next_hop_weights: vec![],
        next_hops: vec![
            "192.0.2.2@ge-0/0/1".to_string(), // direct
            "@gr-0/0/0.0".to_string(),        // tunnel (endpoint id 1)
        ],
        discard: false,
        next_table: String::new(),
        preference: 5,
        rule_priority: 0,
        mtu: 0, next_table_route: false });
    let state = build_forwarding_state(&snapshot);

    // The FIB retains BOTH next-hops, and exactly one carries a tunnel id.
    let route = &state.routes_v4.get("sfmix.inet.0").expect("table")[0];
    assert_eq!(route.next_hops.len(), 2, "ECMP route must retain both hops");
    assert!(
        route.next_hops.iter().any(|nh| nh.tunnel_endpoint_id == 1),
        "the tunnel next-hop must carry tunnel_endpoint_id 1",
    );
    assert!(
        route.next_hops.iter().any(|nh| nh.tunnel_endpoint_id == 0),
        "the direct next-hop must carry no tunnel id",
    );

    // Sweep the per-flow hash; both the direct egress (11) and the tunnel
    // egress (logical ifindex 362) must be selected. Pre-fix, the tunnel
    // candidate is dead and selection collapses to 11 only.
    let mut egresses = std::collections::BTreeSet::new();
    let mut saw_tunnel_id = false;
    for h in 0u64..64 {
        let resolved = lookup_forwarding_resolution_v4(
            &state,
            None,
            Ipv4Addr::new(203, 0, 113, 5),
            "sfmix.inet.0",
            0,
            true,
            Some(h),
        )
        .resolution;
        assert_eq!(
            resolved.disposition,
            ForwardingDisposition::ForwardCandidate,
            "both the direct and tunnel members must forward (live)",
        );
        egresses.insert(resolved.egress_ifindex);
        if resolved.tunnel_endpoint_id == 1 {
            saw_tunnel_id = true;
            assert_eq!(
                resolved.egress_ifindex, 362,
                "a tunnel selection must egress the logical tunnel ifindex",
            );
        }
    }
    assert!(
        egresses.contains(&11),
        "the direct ECMP member (ifindex 11) must be selected",
    );
    assert!(
        egresses.contains(&362),
        "the tunnel ECMP member (logical ifindex 362) must be selected \
         — RED pre-fix: the direct-neighbor gate starves the tunnel path",
    );
    assert!(
        saw_tunnel_id,
        "a tunnel selection must carry tunnel_endpoint_id 1",
    );
    // #11423: the Go snapshot feeds the keepalive-driven TUN link state
    // through this same endpoint row. While down, every new flow must
    // converge to the live direct ECMP member; recovery restores sharing.
    let mut down_snapshot = snapshot.clone();
    let mut down_wire =
        serde_json::to_value(&down_snapshot.tunnel_endpoints[0]).expect("encode GRE endpoint");
    down_wire["link_up"] = serde_json::Value::Bool(false);
    down_snapshot.tunnel_endpoints[0] =
        serde_json::from_value(down_wire).expect("decode down GRE endpoint");
    let down = build_forwarding_state(&down_snapshot);

    let mut recovered_snapshot = down_snapshot.clone();
    let mut recovered_wire =
        serde_json::to_value(&recovered_snapshot.tunnel_endpoints[0]).expect("encode GRE endpoint");
    recovered_wire["link_up"] = serde_json::Value::Bool(true);
    recovered_snapshot.tunnel_endpoints[0] =
        serde_json::from_value(recovered_wire).expect("decode recovered GRE endpoint");
    let recovered = build_forwarding_state(&recovered_snapshot);

    let mut recovered_egresses = std::collections::BTreeSet::new();
    for hash in 0u64..64 {
        let dead = lookup_forwarding_resolution_v4(
            &down,
            None,
            Ipv4Addr::new(203, 0, 113, 5),
            "sfmix.inet.0",
            0,
            true,
            Some(hash),
        )
        .resolution;
        assert_eq!(dead.disposition, ForwardingDisposition::ForwardCandidate);
        assert_eq!(
            (dead.egress_ifindex, dead.tunnel_endpoint_id),
            (11, 0),
            "flow hash {hash} must converge to the direct member while GRE is down"
        );
        let live = lookup_forwarding_resolution_v4(
            &recovered,
            None,
            Ipv4Addr::new(203, 0, 113, 5),
            "sfmix.inet.0",
            0,
            true,
            Some(hash),
        )
        .resolution;
        recovered_egresses.insert(live.egress_ifindex);
    }
    assert_eq!(
        recovered_egresses,
        std::collections::BTreeSet::from([11, 362]),
        "restored GRE endpoint must rejoin IPv4 ECMP"
    );
}
/// #11423: a sole tunnel next-hop can be selected as the preferred
/// MissingNeighbor fallback even though the endpoint is known down. Final
/// tunnel resolution must refuse that fallback instead of forwarding via its
/// healthy outer underlay, and resume forwarding after the endpoint recovers.
#[test]
fn single_tunnel_route_withdraws_when_endpoint_down_and_recovers() {
    let mut snapshot = native_gre_snapshot(true);
    let destination = Ipv4Addr::new(203, 0, 113, 5);
    let live = build_forwarding_state(&snapshot);
    let initial =
        lookup_forwarding_resolution_v4(&live, None, destination, "sfmix.inet.0", 0, true, Some(0))
            .resolution;
    assert_eq!(initial.disposition, ForwardingDisposition::ForwardCandidate);
    assert_eq!(initial.tunnel_endpoint_id, 1);

    snapshot.tunnel_endpoints[0].link_up = Some(false);
    let down = build_forwarding_state(&snapshot);
    let withdrawn =
        lookup_forwarding_resolution_v4(&down, None, destination, "sfmix.inet.0", 0, true, Some(0))
            .resolution;
    assert_eq!(
        withdrawn.disposition,
        ForwardingDisposition::NoRoute,
        "a sole down tunnel hop must not forward through its live outer underlay"
    );
    assert_eq!(withdrawn.tunnel_endpoint_id, 0);

    snapshot.tunnel_endpoints[0].link_up = Some(true);
    let recovered = build_forwarding_state(&snapshot);
    let resumed = lookup_forwarding_resolution_v4(
        &recovered,
        None,
        destination,
        "sfmix.inet.0",
        0,
        true,
        Some(0),
    )
    .resolution;
    assert_eq!(resumed.disposition, ForwardingDisposition::ForwardCandidate);
    assert_eq!(resumed.tunnel_endpoint_id, 1);
    assert_eq!(resumed.egress_ifindex, 362);
}

/// #2923 (review finding #1): a tunnel candidate whose OUTER underlay route is
/// WITHDRAWN must be DEAD, not live. `resolve_tunnel_outer` still returns
/// `Some(NoRoute)` for an endpoint with no usable underlay route (it only
/// returns `None` for unknown-endpoint / local-delivery / recursion), so a
/// bare `.is_some()` liveness test would mark the dead tunnel live and ~half
/// the flows in a mixed group would hash to it and DROP (NoRoute) despite a
/// fully live direct member. The fix gates tunnel liveness on a FORWARDABLE
/// disposition (ForwardCandidate | MissingNeighbor).
///
/// FAIL-ON-REVERT: revert `tunnel_next_hop_live` to bare `.is_some()` and the
/// NoRoute tunnel is selected for ~half the hashes → a NoRoute disposition
/// appears and the "all flows forward via the live direct hop" assertion goes
/// RED (partial blackhole).
#[test]
fn ecmp_mixed_with_noroute_underlay_tunnel_uses_only_live_direct_hop() {
    // Same base as the mixed test, but the GRE tunnel's OUTER route
    // (2602:ffd3:0:2::/64 in inet6.0) is WITHDRAWN — its underlay is down, so
    // the outer resolves to NoRoute and the tunnel must be DEAD.
    let mut snapshot = native_gre_snapshot(true);
    snapshot
        .routes
        .retain(|r| r.destination != "2602:ffd3:0:2::/64");
    snapshot.interfaces.push(crate::InterfaceSnapshot {
        name: "ge-0/0/1".to_string(),
        zone: "wan".to_string(),
        linux_name: "ge-0-0-1".to_string(),
        ifindex: 11,
        hardware_addr: "02:00:00:00:00:11".to_string(),
        addresses: vec![crate::InterfaceAddressSnapshot {
            family: "inet".to_string(),
            address: "192.0.2.1/24".to_string(),
            scope: 0,
            ..Default::default()
        }],
        ..Default::default()
    });
    snapshot.neighbors.push(crate::NeighborSnapshot {
        interface: "ge-0-0-1".to_string(),
        ifindex: 11,
        family: "inet".to_string(),
        ip: "192.0.2.2".to_string(),
        mac: "00:11:22:33:44:77".to_string(),
        state: "reachable".to_string(),
        router: true,
        link_local: false,
    });
    snapshot.routes.push(crate::RouteSnapshot {
        reject: false,
        cluster_terminal: false,
        table: "inet.0".to_string(),
        family: "inet".to_string(),
        destination: "203.0.113.0/24".to_string(),
        next_hop_weights: vec![],
        next_hops: vec![
            "192.0.2.2@ge-0/0/1".to_string(), // direct, live
            "@gr-0/0/0.0".to_string(),        // tunnel, underlay WITHDRAWN
        ],
        discard: false,
        next_table: String::new(),
        preference: 5,
        rule_priority: 0,
        mtu: 0, next_table_route: false });
    let state = build_forwarding_state(&snapshot);

    // Sweep the per-flow hash: EVERY flow must forward via the live direct hop
    // (ifindex 11). The dead tunnel must never be selected — no NoRoute, no
    // tunnel egress (362).
    let mut egresses = std::collections::BTreeSet::new();
    for h in 0u64..64 {
        let resolved = lookup_forwarding_resolution_v4(
            &state,
            None,
            Ipv4Addr::new(203, 0, 113, 5),
            "inet.0",
            0,
            true,
            Some(h),
        )
        .resolution;
        assert_eq!(
            resolved.disposition,
            ForwardingDisposition::ForwardCandidate,
            "no flow may blackhole (NoRoute) on the dead tunnel — every flow \
             must forward via the live direct hop",
        );
        assert_eq!(
            resolved.tunnel_endpoint_id, 0,
            "the dead (NoRoute-underlay) tunnel must never be selected",
        );
        egresses.insert(resolved.egress_ifindex);
    }
    assert_eq!(
        egresses,
        std::collections::BTreeSet::from([11]),
        "every flow must forward via the live direct hop (ifindex 11) — a \
         NoRoute-underlay tunnel must NOT be selected (RED if liveness stays \
         bare .is_some(): the dead tunnel is picked for ~half the hashes)",
    );
}

/// #2923 (review finding #2): the v6 selection path must apply the same
/// type-aware tunnel liveness. Mirrors `ecmp_mixed_direct_and_tunnel_*` but
/// drives `lookup_forwarding_resolution_v6` with an INNER v6 prefix whose ECMP
/// set mixes a direct v6 hop (ifindex 11) and the GRE tunnel hop (endpoint 1,
/// logical ifindex 362, IPv6 outer resolving via reth0.80).
///
/// FAIL-ON-REVERT: revert the v6 tunnel-liveness branch and the tunnel
/// candidate is dead again; with the direct v6 member live, selection
/// collapses to ifindex 11 only and the tunnel-egress assertion goes RED.
#[test]
fn ecmp_mixed_direct_and_tunnel_selects_both_paths_v6() {
    let mut snapshot = native_gre_snapshot(true);
    // Direct v6 next-hop interface in a routable zone with a live v6 neighbor.
    snapshot.interfaces.push(crate::InterfaceSnapshot {
        name: "ge-0/0/1".to_string(),
        zone: "wan".to_string(),
        linux_name: "ge-0-0-1".to_string(),
        ifindex: 11,
        hardware_addr: "02:00:00:00:00:11".to_string(),
        routing_instance: "sfmix".to_string(),
        addresses: vec![crate::InterfaceAddressSnapshot {
            family: "inet6".to_string(),
            address: "2001:db8:ec::1/64".to_string(),
            scope: 0,
            ..Default::default()
        }],
        ..Default::default()
    });
    snapshot.neighbors.push(crate::NeighborSnapshot {
        interface: "ge-0-0-1".to_string(),
        ifindex: 11,
        family: "inet6".to_string(),
        ip: "2001:db8:ec::2".to_string(),
        mac: "00:11:22:33:44:88".to_string(),
        state: "reachable".to_string(),
        router: true,
        link_local: false,
    });
    // One sfmix.inet6.0 INNER ECMP prefix mixing a direct v6 hop + the tunnel hop.
    // (Disjoint from the GRE outer prefix 2602:ffd3:0:2::/64.)
    snapshot.routes.push(crate::RouteSnapshot {
        reject: false,
        cluster_terminal: false,
        table: "sfmix.inet6.0".to_string(),
        family: "inet6".to_string(),
        destination: "2001:db8:dead::/48".to_string(),
        next_hop_weights: vec![],
        next_hops: vec![
            "2001:db8:ec::2@ge-0/0/1".to_string(), // direct
            "@gr-0/0/0.0".to_string(),             // tunnel (endpoint id 1)
        ],
        discard: false,
        next_table: String::new(),
        preference: 5,
        rule_priority: 0,
        mtu: 0, next_table_route: false });
    let state = build_forwarding_state(&snapshot);

    // The sfmix.inet6.0 table also holds the GRE outer prefix; find OUR mixed prefix.
    let dead_net: Ipv6Addr = "2001:db8:dead::".parse().unwrap();
    let route = state
        .routes_v6
        .get("sfmix.inet6.0")
        .expect("table")
        .iter()
        .find(|r| r.prefix.contains(dead_net))
        .expect("mixed sfmix.inet6.0 ECMP route present");
    assert_eq!(route.next_hops.len(), 2, "ECMP route must retain both hops");
    assert!(
        route.next_hops.iter().any(|nh| nh.tunnel_endpoint_id == 1),
        "the tunnel next-hop must carry tunnel_endpoint_id 1",
    );

    let mut egresses = std::collections::BTreeSet::new();
    let mut saw_tunnel_id = false;
    for h in 0u64..64 {
        let resolved = lookup_forwarding_resolution_v6(
            &state,
            None,
            "2001:db8:dead::5".parse::<Ipv6Addr>().unwrap(),
            "sfmix.inet6.0",
            0,
            true,
            Some(h),
        )
        .resolution;
        assert_eq!(
            resolved.disposition,
            ForwardingDisposition::ForwardCandidate,
            "both the direct and tunnel v6 members must forward (live)",
        );
        egresses.insert(resolved.egress_ifindex);
        if resolved.tunnel_endpoint_id == 1 {
            saw_tunnel_id = true;
            assert_eq!(
                resolved.egress_ifindex, 362,
                "a v6 tunnel selection must egress the logical tunnel ifindex",
            );
        }
    }
    assert!(
        egresses.contains(&11),
        "the direct v6 ECMP member (ifindex 11) must be selected",
    );
    assert!(
        egresses.contains(&362),
        "the v6 tunnel ECMP member (logical ifindex 362) must be selected \
         — RED if the v6 tunnel-liveness branch is reverted",
    );
    assert!(
        saw_tunnel_id,
        "a v6 tunnel selection must carry tunnel_endpoint_id 1",
    );
    // #11423: the v6 ECMP branch obeys the same keepalive-driven endpoint
    // withdrawal and recovery as the v4 branch.
    let mut down_snapshot = snapshot.clone();
    let mut down_wire =
        serde_json::to_value(&down_snapshot.tunnel_endpoints[0]).expect("encode GRE endpoint");
    down_wire["link_up"] = serde_json::Value::Bool(false);
    down_snapshot.tunnel_endpoints[0] =
        serde_json::from_value(down_wire).expect("decode down GRE endpoint");
    let down = build_forwarding_state(&down_snapshot);

    let mut recovered_snapshot = down_snapshot.clone();
    let mut recovered_wire =
        serde_json::to_value(&recovered_snapshot.tunnel_endpoints[0]).expect("encode GRE endpoint");
    recovered_wire["link_up"] = serde_json::Value::Bool(true);
    recovered_snapshot.tunnel_endpoints[0] =
        serde_json::from_value(recovered_wire).expect("decode recovered GRE endpoint");
    let recovered = build_forwarding_state(&recovered_snapshot);

    let mut recovered_egresses = std::collections::BTreeSet::new();
    for hash in 0u64..64 {
        let dead = lookup_forwarding_resolution_v6(
            &down,
            None,
            "2001:db8:dead::5".parse::<Ipv6Addr>().unwrap(),
            "sfmix.inet6.0",
            0,
            true,
            Some(hash),
        )
        .resolution;
        assert_eq!(dead.disposition, ForwardingDisposition::ForwardCandidate);
        assert_eq!(
            (dead.egress_ifindex, dead.tunnel_endpoint_id),
            (11, 0),
            "v6 flow hash {hash} must converge to the direct member while GRE is down"
        );
        let live = lookup_forwarding_resolution_v6(
            &recovered,
            None,
            "2001:db8:dead::5".parse::<Ipv6Addr>().unwrap(),
            "sfmix.inet6.0",
            0,
            true,
            Some(hash),
        )
        .resolution;
        recovered_egresses.insert(live.egress_ifindex);
    }
    assert_eq!(
        recovered_egresses,
        std::collections::BTreeSet::from([11, 362]),
        "restored GRE endpoint must rejoin IPv6 ECMP"
    );
}

/// #2734: ECMP must spread by the per-FLOW 5-tuple, not per-destination.
///
/// Two equal-cost next-hops to the same prefix, BOTH neighbors live.
/// Distinct flows to the SAME destination IP must spread across both
/// members (per-flow), while every probe of ONE flow pins to a single
/// member (flow consistency — no intra-flow reordering). The
/// per-destination fallback (`None`) collapses every flow onto ONE member
/// — that is the pre-#2734 behavior and the fail-on-revert guard: if the
/// production path is reverted to per-dst selection, the spread assertion
/// goes RED.
#[test]
fn ecmp_static_route_spreads_per_flow_not_per_destination() {
    let snapshot = crate::ConfigSnapshot {
        zones: vec![crate::ZoneSnapshot {
            name: "wan".to_string(),
            id: TEST_WAN_ZONE_ID,
            ..Default::default()
        }],
        interfaces: vec![
            crate::InterfaceSnapshot {
                name: "ge-0/0/1".to_string(),
                zone: "wan".to_string(),
                linux_name: "ge-0-0-1".to_string(),
                ifindex: 11,
                hardware_addr: "02:00:00:00:00:11".to_string(),
                addresses: vec![crate::InterfaceAddressSnapshot {
                    family: "inet".to_string(),
                    address: "192.0.2.1/24".to_string(),
                    scope: 0,
                    ..Default::default()
                }],
                ..Default::default()
            },
            crate::InterfaceSnapshot {
                name: "ge-0/0/2".to_string(),
                zone: "wan".to_string(),
                linux_name: "ge-0-0-2".to_string(),
                ifindex: 22,
                hardware_addr: "02:00:00:00:00:22".to_string(),
                addresses: vec![crate::InterfaceAddressSnapshot {
                    family: "inet".to_string(),
                    address: "192.0.3.1/24".to_string(),
                    scope: 0,
                    ..Default::default()
                }],
                ..Default::default()
            },
        ],
        routes: vec![crate::RouteSnapshot {
            reject: false,
            cluster_terminal: false,
            table: "inet.0".to_string(),
            family: "inet".to_string(),
            destination: "203.0.113.0/24".to_string(),
            next_hop_weights: vec![],
            next_hops: vec![
                "192.0.2.2@ge-0/0/1".to_string(),
                "192.0.3.2@ge-0/0/2".to_string(),
            ],
            discard: false,
            next_table: String::new(),
            preference: 5,
            rule_priority: 0,
            mtu: 0, next_table_route: false }],
        // BOTH next-hop neighbors are resolved/live, so the live pool is
        // the full set of equal-cost members.
        neighbors: vec![
            crate::NeighborSnapshot {
                interface: "ge-0-0-1".to_string(),
                ifindex: 11,
                family: "inet".to_string(),
                ip: "192.0.2.2".to_string(),
                mac: "00:11:22:33:44:55".to_string(),
                state: "reachable".to_string(),
                router: true,
                link_local: false,
            },
            crate::NeighborSnapshot {
                interface: "ge-0-0-2".to_string(),
                ifindex: 22,
                family: "inet".to_string(),
                ip: "192.0.3.2".to_string(),
                mac: "00:11:22:33:44:66".to_string(),
                state: "reachable".to_string(),
                router: true,
                link_local: false,
            },
        ],
        ..Default::default()
    };
    let state = build_forwarding_state(&snapshot);
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::new());

    let dst = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5));
    let make_flow = |src_port: u16| SessionFlow {
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 7)),
        dst_ip: dst,
        forward_key: crate::session::SessionKey {
            addr_family: libc::AF_INET as u8,
            protocol: PROTO_TCP,
            src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 7)),
            dst_ip: dst,
            src_port,
            dst_port: 443,
            discriminator: Default::default(),
            routing_domain: 0,
        },
    };
    // A non-LocalDelivery, non-tunnel, non-cacheable decision resolution so
    // the production session path RE-RESOLVES via the flow hash (rather than
    // returning a cached ForwardCandidate). This exercises the real wiring
    // (`lookup_forwarding_resolution_for_session`), not just the helper.
    let resolve_for_flow = |flow: &SessionFlow| {
        let decision = SessionDecision {
            resolution: no_route_resolution(None),
            nat: NatDecision::default(),
            install_table_domain: 0,
            install_table_check: 0,
        };
        lookup_forwarding_resolution_for_session(&state, &dynamic_neighbors, flow, decision)
            .resolution
    };

    // (a) Per-FLOW spread: distinct 5-tuples (varying source port) to the
    // SAME destination must hit BOTH equal-cost members through the real
    // session resolution path.
    let mut egresses = std::collections::BTreeSet::new();
    for src_port in 1024u16..1124 {
        let resolved = resolve_for_flow(&make_flow(src_port));
        assert_eq!(
            resolved.disposition,
            ForwardingDisposition::ForwardCandidate,
            "every live flow must forward",
        );
        egresses.insert(resolved.egress_ifindex);
    }
    assert_eq!(
        egresses,
        std::collections::BTreeSet::from([11, 22]),
        "distinct flows to one dst must spread across BOTH ECMP members \
         (per-flow), not pin to one — RED if reverted to per-destination",
    );

    // (b) Flow consistency: repeated probes of ONE flow pin to ONE member.
    let one_flow = make_flow(1042);
    let pinned = resolve_for_flow(&one_flow).egress_ifindex;
    for _ in 0..50 {
        let again = resolve_for_flow(&one_flow).egress_ifindex;
        assert_eq!(
            again, pinned,
            "a single flow's packets must pin to one member (no reorder)",
        );
    }

    // (c) Fail-on-revert: the per-DESTINATION path (None flow hash, the
    // pre-#2734 behavior) collapses EVERY flow onto a SINGLE member —
    // exactly the spread the per-flow path fixes.
    let mut dst_egresses = std::collections::BTreeSet::new();
    for src_port in 1024u16..1124 {
        // The 5-tuple differs, but the per-dst path ignores it.
        let _ = src_port;
        let resolved = lookup_forwarding_resolution_v4(
            &state,
            Some(&dynamic_neighbors),
            Ipv4Addr::new(203, 0, 113, 5),
            "inet.0",
            0,
            true,
            None,
        )
        .resolution;
        dst_egresses.insert(resolved.egress_ifindex);
    }
    assert_eq!(
        dst_egresses.len(),
        1,
        "per-destination ECMP must collapse all flows to one member \
         (the bug #2734 fixes)",
    );
}

/// Seed-parameterized ECMP core tests: an explicit seed makes the function
/// reproducible and keeps distinct 5-tuples spread. Production must use the
/// dedicated stable ECMP domain seed, not `hot_path_hash_seed`, so re-resolved
/// flows retain their member across process restarts and HA peers.
#[test]
fn ecmp_flow_hash_is_stable_and_spreads() {
    let key_a = crate::session::SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 7)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)),
        src_port: 1024,
        dst_port: 443,
        discriminator: Default::default(),
        routing_domain: 0,
    };
    let mut key_b = key_a.clone();
    key_b.src_port = 1025;

    let seed = 0x1234_5678_9abc_def0u64;
    // Intra-seed stability: same key, same hash (a flow never splits).
    assert_eq!(
        ecmp_hash_flow_seeded(seed, &key_a),
        ecmp_hash_flow_seeded(seed, &key_a),
    );
    // Distinct 5-tuples map to distinct hashes under one seed (spread).
    assert_ne!(
        ecmp_hash_flow_seeded(seed, &key_a),
        ecmp_hash_flow_seeded(seed, &key_b),
    );
    // The generic seeded core changes with an explicit seed. Production uses
    // the dedicated ECMP seed below, never a per-process hot-path seed.
    assert_ne!(
        ecmp_hash_flow_seeded(seed, &key_a),
        ecmp_hash_flow_seeded(seed ^ 0xffff_ffff_ffff_ffff, &key_a),
    );
}

/// #11405: separate per-process hot seeds must not change the selected ECMP
/// member when the flow key and live candidate set are unchanged. Different
/// hot seeds still produce different local cache placement, as they should.
#[test]
fn ecmp_flow_member_stays_stable_across_hot_seeds() {
    let key = crate::session::SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 7)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)),
        src_port: 1024,
        dst_port: 443,
        discriminator: Default::default(),
        routing_domain: 0,
    };
    let candidates = [11u32, 22, 33, 44];
    let select_for_hash = |hash| {
        select_route_next_hop(
            &candidates,
            hash,
            |candidate| *candidate as u64,
            |_| true,
            |_| true,
        )
        .copied()
        .expect("the fixture has live ECMP candidates")
    };

    // Pick a deterministic second process seed that makes the old
    // per-process ECMP hash choose a different live member. The two hot seeds
    // also represent distinct local flow-cache placement.
    let hot_seed_a = 0x1234_5678_9abc_def0;
    let cache_set_a = crate::afxdp::flow_cache::FlowCache::set_index_seeded(hot_seed_a, &key, 3);
    let old_member_a = select_for_hash(ecmp_hash_flow_seeded(hot_seed_a, &key));
    let (hot_seed_b, cache_set_b, old_member_b) = (hot_seed_a + 1..=hot_seed_a + 256)
        .find_map(|seed| {
            let cache_set = crate::afxdp::flow_cache::FlowCache::set_index_seeded(seed, &key, 3);
            let old_member = select_for_hash(ecmp_hash_flow_seeded(seed, &key));
            (cache_set != cache_set_a && old_member != old_member_a)
                .then_some((seed, cache_set, old_member))
        })
        .expect("two hot seeds must model distinct cache sets and ECMP members");

    assert_ne!(hot_seed_a, hot_seed_b);
    assert_ne!(cache_set_a, cache_set_b);
    assert_ne!(
        old_member_a, old_member_b,
        "the old per-process ECMP seed selects different members after restart",
    );

    let member_for_process_seed = |hot_seed| {
        let _local_cache_set =
            crate::afxdp::flow_cache::FlowCache::set_index_seeded(hot_seed, &key, 3);
        select_for_hash(ecmp_hash_flow(&key))
    };
    let member_a = member_for_process_seed(hot_seed_a);
    let member_b = member_for_process_seed(hot_seed_b);

    assert_eq!(
        ecmp_hash_flow(&key),
        ecmp_hash_flow_seeded(ECMP_FLOW_HASH_SEED, &key),
        "production ECMP must use its fixed domain seed, not a per-process seed",
    );
    assert_eq!(
        member_a, member_b,
        "the same flow and live ECMP set must keep its member across hot seeds",
    );
}

/// Build identical logical ECMP membership with caller-selected kernel
/// enumeration numbers, as seen on HA peers or after interface renumbering.
fn ecmp_dual_enumeration_snapshot_11686(
    if_a: i32,
    if_b: i32,
    with_snat: bool,
) -> crate::ConfigSnapshot {
    let interface = |name: &str, linux: &str, ifindex: i32, hw: &str, v4: &str, v6: &str| {
        crate::InterfaceSnapshot {
            name: name.to_string(),
            zone: "wan".to_string(),
            linux_name: linux.to_string(),
            ifindex,
            hardware_addr: hw.to_string(),
            addresses: vec![
                crate::InterfaceAddressSnapshot {
                    family: "inet".to_string(),
                    address: v4.to_string(),
                    scope: 0,
                    ..Default::default()
                },
                crate::InterfaceAddressSnapshot {
                    family: "inet6".to_string(),
                    address: v6.to_string(),
                    scope: 0,
                    ..Default::default()
                },
            ],
            ..Default::default()
        }
    };
    let neighbor =
        |linux: &str, ifindex: i32, family: &str, ip: &str, mac: &str| crate::NeighborSnapshot {
            interface: linux.to_string(),
            ifindex,
            family: family.to_string(),
            ip: ip.to_string(),
            mac: mac.to_string(),
            state: "reachable".to_string(),
            router: true,
            link_local: false,
        };
    crate::ConfigSnapshot {
        zones: vec![
            crate::ZoneSnapshot {
                name: "lan".to_string(),
                id: TEST_LAN_ZONE_ID,
                ..Default::default()
            },
            crate::ZoneSnapshot {
                name: "wan".to_string(),
                id: TEST_WAN_ZONE_ID,
                ..Default::default()
            },
        ],
        interfaces: vec![
            interface(
                "ge-0/0/1",
                "ge-0-0-1",
                if_a,
                "02:00:00:00:00:11",
                "192.0.2.1/24",
                "2001:db8:1::1/64",
            ),
            interface(
                "ge-0/0/2",
                "ge-0-0-2",
                if_b,
                "02:00:00:00:00:22",
                "192.0.3.1/24",
                "2001:db8:2::1/64",
            ),
        ],
        routes: vec![
            crate::RouteSnapshot {
                reject: false,
                cluster_terminal: false,
                table: "inet.0".to_string(),
                family: "inet".to_string(),
                destination: "203.0.113.0/24".to_string(),
                next_hop_weights: vec![],
                next_hops: vec![
                    "192.0.2.2@ge-0/0/1".to_string(),
                    "192.0.3.2@ge-0/0/2".to_string(),
                ],
                discard: false,
                next_table: String::new(),
                preference: 5,
                rule_priority: 0,
                mtu: 0, next_table_route: false },
            crate::RouteSnapshot {
                reject: false,
                cluster_terminal: false,
                table: "inet.0".to_string(),
                family: "inet".to_string(),
                destination: "198.51.100.0/24".to_string(),
                next_hop_weights: vec![],
                next_hops: vec!["@ge-0/0/1".to_string(), "@ge-0/0/2".to_string()],
                discard: false,
                next_table: String::new(),
                preference: 5,
                rule_priority: 0,
                mtu: 0, next_table_route: false },
            crate::RouteSnapshot {
                reject: false,
                cluster_terminal: false,
                table: "inet6.0".to_string(),
                family: "inet6".to_string(),
                destination: "2001:db8:dead::/48".to_string(),
                next_hop_weights: vec![],
                next_hops: vec![
                    "2001:db8:1::2@ge-0/0/1".to_string(),
                    "2001:db8:2::2@ge-0/0/2".to_string(),
                ],
                discard: false,
                next_table: String::new(),
                preference: 5,
                rule_priority: 0,
                mtu: 0, next_table_route: false },
        ],
        neighbors: vec![
            neighbor("ge-0-0-1", if_a, "inet", "192.0.2.2", "00:11:22:33:44:55"),
            neighbor("ge-0-0-2", if_b, "inet", "192.0.3.2", "00:11:22:33:44:66"),
            neighbor(
                "ge-0-0-1",
                if_a,
                "inet6",
                "2001:db8:1::2",
                "00:11:22:33:44:77",
            ),
            neighbor(
                "ge-0-0-2",
                if_b,
                "inet6",
                "2001:db8:2::2",
                "00:11:22:33:44:88",
            ),
            neighbor(
                "ge-0-0-1",
                if_a,
                "inet",
                "198.51.100.9",
                "00:11:22:33:44:99",
            ),
            neighbor(
                "ge-0-0-2",
                if_b,
                "inet",
                "198.51.100.9",
                "00:11:22:33:44:aa",
            ),
        ],
        source_nat_rules: if with_snat {
            vec![SourceNATRuleSnapshot {
                name: "iface-snat".into(),
                from_zone: "lan".into(),
                to_zone: "wan".into(),
                source_addresses: vec!["0.0.0.0/0".into()],
                interface_mode: true,
                ..Default::default()
            }]
        } else {
            Vec::new()
        },
        ..Default::default()
    }
}

fn ecmp_session_flow_11686(dst_ip: IpAddr, src_port: u16) -> SessionFlow {
    let (src_ip, addr_family) = match dst_ip {
        IpAddr::V4(_) => (IpAddr::V4(Ipv4Addr::new(10, 0, 0, 7)), libc::AF_INET as u8),
        IpAddr::V6(_) => (
            IpAddr::V6("2001:db8:100::7".parse().unwrap()),
            libc::AF_INET6 as u8,
        ),
    };
    SessionFlow {
        src_ip,
        dst_ip,
        forward_key: crate::session::SessionKey {
            addr_family,
            protocol: PROTO_TCP,
            src_ip,
            dst_ip,
            src_port,
            dst_port: 443,
            discriminator: Default::default(),
            routing_domain: 0,
        },
    }
}

fn resolve_ecmp_session_flow_11686(
    state: &ForwardingState,
    dynamic_neighbors: &Arc<ShardedNeighborMap>,
    flow: &SessionFlow,
) -> ForwardingResolution {
    let decision = SessionDecision {
        resolution: no_route_resolution(None),
        nat: NatDecision::default(),
        install_table_domain: 0,
        install_table_check: 0,
    };
    lookup_forwarding_resolution_for_session(state, dynamic_neighbors, flow, decision).resolution
}

/// #11686: candidate identity must be the stable logical interface name +
/// gateway, not kernel ifindex. A peer that enumerates the same logical
/// interfaces differently must resolve every v4, v6, and interface-only
/// flow to the same member. The interface-only candidates were pure-ifindex
/// identities before this fix.
///
/// FAIL-ON-REVERT: include candidate.ifindex in either candidate ID and the
/// cross-enumeration assertions go RED for different flows.
#[test]
fn ecmp_members_stable_across_interface_enumerations_11686() {
    let state_a = build_forwarding_state(&ecmp_dual_enumeration_snapshot_11686(11, 22, false));
    let state_b = build_forwarding_state(&ecmp_dual_enumeration_snapshot_11686(101, 102, false));
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::new());
    let member = |state: &ForwardingState, ifindex: i32| {
        state
            .ifindex_to_config_name
            .get(&ifindex)
            .cloned()
            .unwrap_or_default()
    };
    let mut spread_v4 = std::collections::BTreeSet::new();
    let mut spread_iface_only = std::collections::BTreeSet::new();
    let mut spread_v6 = std::collections::BTreeSet::new();

    for flow_index in 0u16..64 {
        let flow_id = 20000 + flow_index;
        let v4_flow = ecmp_session_flow_11686("203.0.113.5".parse().unwrap(), flow_id);
        let v4 = resolve_ecmp_session_flow_11686(&state_a, &dynamic_neighbors, &v4_flow);
        let v4_peer = resolve_ecmp_session_flow_11686(&state_b, &dynamic_neighbors, &v4_flow);
        assert_eq!(v4.disposition, ForwardingDisposition::ForwardCandidate);
        assert_eq!(v4_peer.disposition, ForwardingDisposition::ForwardCandidate);
        assert_eq!(
            member(&state_a, v4.egress_ifindex),
            member(&state_b, v4_peer.egress_ifindex),
            "v4 5-tuple {v4_flow:?} must select the same logical member",
        );
        assert_eq!(v4.next_hop, v4_peer.next_hop);
        spread_v4.insert(member(&state_a, v4.egress_ifindex));

        let only_flow = ecmp_session_flow_11686("198.51.100.9".parse().unwrap(), flow_id);
        let only = resolve_ecmp_session_flow_11686(&state_a, &dynamic_neighbors, &only_flow);
        let only_peer = resolve_ecmp_session_flow_11686(&state_b, &dynamic_neighbors, &only_flow);
        assert_eq!(only.disposition, ForwardingDisposition::ForwardCandidate);
        assert_eq!(
            only_peer.disposition,
            ForwardingDisposition::ForwardCandidate
        );
        assert_eq!(
            member(&state_a, only.egress_ifindex),
            member(&state_b, only_peer.egress_ifindex),
            "interface-only 5-tuple {only_flow:?} must retain its logical member",
        );
        spread_iface_only.insert(member(&state_a, only.egress_ifindex));

        let v6_flow = ecmp_session_flow_11686("2001:db8:dead::5".parse().unwrap(), flow_id);
        let v6 = resolve_ecmp_session_flow_11686(&state_a, &dynamic_neighbors, &v6_flow);
        let v6_peer = resolve_ecmp_session_flow_11686(&state_b, &dynamic_neighbors, &v6_flow);
        assert_eq!(v6.disposition, ForwardingDisposition::ForwardCandidate);
        assert_eq!(v6_peer.disposition, ForwardingDisposition::ForwardCandidate);
        assert_eq!(
            member(&state_a, v6.egress_ifindex),
            member(&state_b, v6_peer.egress_ifindex),
            "v6 5-tuple {v6_flow:?} must select the same logical member",
        );
        assert_eq!(v6.next_hop, v6_peer.next_hop);
        spread_v6.insert(member(&state_a, v6.egress_ifindex));
    }
    let both = std::collections::BTreeSet::from(["ge-0/0/1".to_string(), "ge-0/0/2".to_string()]);
    assert_eq!(
        spread_v4, both,
        "v4 gateway ECMP must spread across both members"
    );
    assert_eq!(
        spread_iface_only, both,
        "interface-only ECMP must spread across both members",
    );
    assert_eq!(
        spread_v6, both,
        "v6 gateway ECMP must spread across both members"
    );
}

/// #11686: a flow's interface-SNAT source address is the selected member's
/// primary address. Re-resolving the same synced flow under another kernel
/// enumeration must not choose a different member and orphan the stored
/// rewrite.
#[test]
fn ecmp_snat_rewrite_stable_across_interface_enumerations_11686() {
    let state_a = build_forwarding_state(&ecmp_dual_enumeration_snapshot_11686(11, 22, true));
    let state_b = build_forwarding_state(&ecmp_dual_enumeration_snapshot_11686(101, 102, true));
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::new());
    let mut rewrites = std::collections::BTreeSet::new();

    for flow_index in 0u16..64 {
        let flow = ecmp_session_flow_11686("203.0.113.5".parse().unwrap(), 20000 + flow_index);
        let rewrite = |state: &ForwardingState| {
            let resolved = resolve_ecmp_session_flow_11686(state, &dynamic_neighbors, &flow);
            assert_eq!(
                resolved.disposition,
                ForwardingDisposition::ForwardCandidate,
                "flow {:?} must resolve on both enumerations",
                flow.forward_key,
            );
            let egress = state
                .egress
                .get(&resolved.egress_ifindex)
                .and_then(|egress| egress.primary_v4)
                .expect("selected member has an IPv4 egress address");
            let mut counter = None;
            match crate::nat::match_source_nat_result_for_tuple(
                &state.iface_nat_allocators,
                &state.source_nat_rules,
                &crate::nat::NatScopeCtx::default(),
                "lan",
                "wan",
                flow.src_ip,
                flow.dst_ip,
                Some(6),
                flow.forward_key.src_port,
                flow.forward_key.dst_port,
                Some(egress),
                None,
                1_000_000,
                false,
                false,
                crate::nat::NatHolder::Untracked,
                &mut counter,
            ) {
                crate::nat::SourceNatLookup::Matched(decision) => decision.rewrite_src,
                other => panic!(
                    "flow {:?} did not match interface SNAT: {other:?}",
                    flow.forward_key,
                ),
            }
        };
        let a = rewrite(&state_a);
        let b = rewrite(&state_b);
        assert_eq!(
            a, b,
            "flow {:?} must preserve its SNAT rewrite",
            flow.forward_key,
        );
        rewrites.insert(a);
    }
    assert_eq!(
        rewrites.len(),
        2,
        "SNAT rewrite stability must exercise both selected ECMP member addresses",
    );
}

/// #2390: two same-prefix static routes with different preference must
/// select the lower-preference one regardless of insertion order. The
/// worse route is inserted FIRST. Revert (sort by prefix length only) →
/// insertion order wins → the worse next-hop is selected → RED.
#[test]
fn same_prefix_routes_tie_break_by_preference_not_insertion_order() {
    let snapshot = crate::ConfigSnapshot {
        zones: vec![crate::ZoneSnapshot {
            name: "wan".to_string(),
            id: TEST_WAN_ZONE_ID,
            ..Default::default()
        }],
        interfaces: vec![
            crate::InterfaceSnapshot {
                name: "ge-0/0/1".to_string(),
                zone: "wan".to_string(),
                linux_name: "ge-0-0-1".to_string(),
                ifindex: 11,
                hardware_addr: "02:00:00:00:00:11".to_string(),
                addresses: vec![crate::InterfaceAddressSnapshot {
                    family: "inet".to_string(),
                    address: "192.0.2.1/24".to_string(),
                    scope: 0,
                    ..Default::default()
                }],
                ..Default::default()
            },
            crate::InterfaceSnapshot {
                name: "ge-0/0/2".to_string(),
                zone: "wan".to_string(),
                linux_name: "ge-0-0-2".to_string(),
                ifindex: 22,
                hardware_addr: "02:00:00:00:00:22".to_string(),
                addresses: vec![crate::InterfaceAddressSnapshot {
                    family: "inet".to_string(),
                    address: "192.0.3.1/24".to_string(),
                    scope: 0,
                    ..Default::default()
                }],
                ..Default::default()
            },
        ],
        routes: vec![
            // WORSE route first (higher preference = less preferred).
            crate::RouteSnapshot {
                reject: false,
                cluster_terminal: false,
                table: "inet.0".to_string(),
                family: "inet".to_string(),
                destination: "203.0.113.0/24".to_string(),
                next_hop_weights: vec![],
                next_hops: vec!["192.0.2.2@ge-0/0/1".to_string()],
                discard: false,
                next_table: String::new(),
                preference: 50,
                rule_priority: 0,
                mtu: 0, next_table_route: false },
            // BETTER route second (lower preference).
            crate::RouteSnapshot {
                reject: false,
                cluster_terminal: false,
                table: "inet.0".to_string(),
                family: "inet".to_string(),
                destination: "203.0.113.0/24".to_string(),
                next_hop_weights: vec![],
                next_hops: vec!["192.0.3.2@ge-0/0/2".to_string()],
                discard: false,
                next_table: String::new(),
                preference: 5,
                rule_priority: 0,
                mtu: 0, next_table_route: false },
        ],
        neighbors: vec![
            crate::NeighborSnapshot {
                interface: "ge-0-0-1".to_string(),
                ifindex: 11,
                family: "inet".to_string(),
                ip: "192.0.2.2".to_string(),
                mac: "00:11:22:33:44:55".to_string(),
                state: "reachable".to_string(),
                router: true,
                link_local: false,
            },
            crate::NeighborSnapshot {
                interface: "ge-0-0-2".to_string(),
                ifindex: 22,
                family: "inet".to_string(),
                ip: "192.0.3.2".to_string(),
                mac: "00:11:22:33:44:66".to_string(),
                state: "reachable".to_string(),
                router: true,
                link_local: false,
            },
        ],
        ..Default::default()
    };
    let state = build_forwarding_state(&snapshot);

    let resolved = lookup_forwarding_resolution_v4(
        &state,
        None,
        Ipv4Addr::new(203, 0, 113, 5),
        "inet.0",
        0,
        true,
        None,
    )
    .resolution;
    assert_eq!(
        resolved.disposition,
        ForwardingDisposition::ForwardCandidate
    );
    assert_eq!(
        resolved.egress_ifindex, 22,
        "lower-preference route (pref 5, ge-0/0/2) must win over the higher-preference route (pref 50, ge-0/0/1) inserted first",
    );
}

/// Same-preference QNH metric groups arrive as ordered rows: the first live
/// row's next-hops remain ECMP, while a wholly unavailable row falls through
/// to the next metric tier. RED-on-revert: skipping later rows with the same
/// preference leaves the route unresolved after the primary tier goes down.
#[test]
fn same_preference_qnh_metric_rows_fail_over_without_cross_tier_ecmp_11792() {
    let interface =
        |name: &str, linux_name: &str, ifindex: i32, address: &str| crate::InterfaceSnapshot {
            name: name.to_string(),
            zone: "wan".to_string(),
            linux_name: linux_name.to_string(),
            ifindex,
            hardware_addr: format!("02:00:00:00:00:{:02x}", ifindex),
            addresses: vec![crate::InterfaceAddressSnapshot {
                family: "inet".to_string(),
                address: address.to_string(),
                scope: 0,
                ..Default::default()
            }],
            ..Default::default()
        };
    let neighbor = |interface: &str, ifindex: i32, ip: &str| crate::NeighborSnapshot {
        interface: interface.to_string(),
        ifindex,
        family: "inet".to_string(),
        ip: ip.to_string(),
        mac: "00:11:22:33:44:55".to_string(),
        state: "reachable".to_string(),
        router: true,
        link_local: false,
    };
    let snapshot = crate::ConfigSnapshot {
        zones: vec![crate::ZoneSnapshot {
            name: "wan".to_string(),
            id: TEST_WAN_ZONE_ID,
            ..Default::default()
        }],
        interfaces: vec![
            interface("ge-0/0/1", "ge-0-0-1", 11, "192.0.2.1/24"),
            interface("ge-0/0/2", "ge-0-0-2", 22, "192.0.3.1/24"),
            interface("ge-0/0/3", "ge-0-0-3", 33, "192.0.4.1/24"),
            interface("ge-0/0/4", "ge-0-0-4", 44, "192.0.5.1/24"),
        ],
        routes: vec![
            // Metric-zero primary tier: two equal-metric ECMP paths.
            crate::RouteSnapshot {
                table: "inet.0".to_string(),
                family: "inet".to_string(),
                destination: "203.0.113.0/24".to_string(),
                next_hops: vec![
                    "192.0.2.2@ge-0-0-1".to_string(),
                    "192.0.3.2@ge-0-0-2".to_string(),
                ],
                preference: 5,
                ..Default::default()
            },
            // Higher-metric backup tier, ordered after the primary row.
            crate::RouteSnapshot {
                table: "inet.0".to_string(),
                family: "inet".to_string(),
                destination: "203.0.113.0/24".to_string(),
                next_hops: vec![
                    "192.0.4.2@ge-0-0-3".to_string(),
                    "192.0.5.2@ge-0-0-4".to_string(),
                ],
                preference: 5,
                ..Default::default()
            },
        ],
        neighbors: vec![
            neighbor("ge-0-0-1", 11, "192.0.2.2"),
            neighbor("ge-0-0-2", 22, "192.0.3.2"),
            neighbor("ge-0-0-3", 33, "192.0.4.2"),
            neighbor("ge-0-0-4", 44, "192.0.5.2"),
        ],
        ..Default::default()
    };

    let primary_live = build_forwarding_state(&snapshot);
    let mut primary_egresses = std::collections::BTreeSet::new();
    for hash in 0u64..64 {
        let resolved = lookup_forwarding_resolution_v4(
            &primary_live,
            None,
            Ipv4Addr::new(203, 0, 113, 5),
            "inet.0",
            0,
            true,
            Some(hash),
        )
        .resolution;
        assert_eq!(
            resolved.disposition,
            ForwardingDisposition::ForwardCandidate
        );
        primary_egresses.insert(resolved.egress_ifindex);
        assert!(
            resolved.egress_ifindex == 11 || resolved.egress_ifindex == 22,
            "flow {hash} crossed into higher-metric backup ifindex {} while primary is live",
            resolved.egress_ifindex,
        );
    }
    assert_eq!(
        primary_egresses,
        std::collections::BTreeSet::from([11, 22]),
        "equal-metric next-hops in the first tier must remain ECMP",
    );

    let mut backup_only_snapshot = snapshot;
    backup_only_snapshot
        .neighbors
        .retain(|neighbor| neighbor.ifindex == 33 || neighbor.ifindex == 44);
    let backup_only = build_forwarding_state(&backup_only_snapshot);
    let mut backup_egresses = std::collections::BTreeSet::new();
    for hash in 0u64..64 {
        let resolved = lookup_forwarding_resolution_v4(
            &backup_only,
            None,
            Ipv4Addr::new(203, 0, 113, 5),
            "inet.0",
            0,
            true,
            Some(hash),
        )
        .resolution;
        assert_eq!(
            resolved.disposition,
            ForwardingDisposition::ForwardCandidate
        );
        backup_egresses.insert(resolved.egress_ifindex);
        assert!(
            resolved.egress_ifindex == 33 || resolved.egress_ifindex == 44,
            "flow {hash} did not fail over to a live higher-metric next-hop: {}",
            resolved.egress_ifindex,
        );
    }
    assert_eq!(
        backup_egresses,
        std::collections::BTreeSet::from([33, 44]),
        "equal-metric backup next-hops must remain ECMP after failover",
    );
}

/// #2922: `select_route_next_hop` must evaluate the (impure) liveness
/// predicate exactly ONCE per candidate — not twice (count + nth).
///
/// FAIL-ON-REVERT: the pre-#2922 two-pass form called `is_live` for the
/// `count()` pass AND again for the `nth()` pass — `2 * candidates.len()`
/// calls. This test pins the call count to exactly `candidates.len()`, so
/// reverting to the double-eval form makes the assertion RED.
#[test]
fn select_route_next_hop_evaluates_liveness_once_per_candidate() {
    use std::cell::Cell;
    let candidates = [10u32, 20, 30, 40];
    let calls = Cell::new(0usize);
    let selected = select_route_next_hop(
        &candidates,
        1,
        |candidate| *candidate as u64,
        |_c| {
            calls.set(calls.get() + 1);
            true // all live
        },
        |_| true,
    );
    assert_eq!(
        calls.get(),
        candidates.len(),
        "liveness predicate must be evaluated exactly once per candidate (single snapshot); \
         the reverted double-eval form calls it 2x",
    );
    assert!(
        selected.is_some_and(|candidate| candidates.contains(candidate)),
        "selection must return a candidate from the live set"
    );
}

/// #2922: a candidate that flips from live→dead between the count pass and
/// the selection pass must not cause a wrong/dead pick (or a spurious
/// no-route). With a single snapshot this is structurally impossible.
///
/// FAIL-ON-REVERT: the closure here returns `true` on the FIRST observation
/// of a given candidate and `false` on every later observation — modeling a
/// neighbor the monitor thread removes between passes. Under the old
/// two-pass form the `count()` pass saw all 4 live (`live == 4`,
/// `pool_len == 4`, `pick == 4 % 4 == 0`), then the `nth(0)` pass re-ran the
/// closure and EVERY candidate now reported dead → the filtered iterator was
/// empty → `nth(0)` returned `None` → spurious no-route despite live members
/// at count time. The single-pass form snapshots liveness once, so the pick
/// resolves to a real, live candidate.
#[test]
fn select_route_next_hop_consistent_under_liveness_flip_between_passes() {
    use std::cell::RefCell;
    use std::collections::HashSet;
    let candidates = [10u32, 20, 30, 40];
    // Each candidate is "live" only the first time it is observed; any
    // subsequent observation (a second pass) reports it dead.
    let seen: RefCell<HashSet<u32>> = RefCell::new(HashSet::new());
    let selected = select_route_next_hop(
        &candidates,
        0,
        |candidate| *candidate as u64,
        |c| {
            let mut s = seen.borrow_mut();
            s.insert(*c) // true on first insert, false if already present
        },
        |_| true,
    );
    assert!(
        selected.is_some(),
        "single liveness snapshot must not yield a spurious no-route when \
         live candidates existed at evaluation time (the reverted double-eval \
         form returns None here)",
    );
    let pick = selected.unwrap();
    assert!(
        candidates.contains(pick),
        "selected next-hop must be a real candidate from the snapshot",
    );
}

// ---------------------------------------------------------------------------
// #3773 (M13): fabric-link skip classification. Before #3773 populate_fabrics
// dropped a fabric link with a malformed peer/local MAC or peer address on a
// bare `continue` — no counter, log, or status — so an HA cross-chassis fabric
// link that silently failed to install (and therefore silently did not
// forward) was invisible to the operator. These tests assert the deterministic
// per-build `fabric_skips` record (race-free) plus the cumulative diagnostic
// atomic (`> before`, safe for a monotonic counter under parallel tests).
// fail-on-revert: reinstating the bare `continue` leaves `fabric_skips` empty
// and bumps no counter → RED.
// ---------------------------------------------------------------------------

fn fabric_snapshot_template() -> FabricSnapshot {
    FabricSnapshot {
        parent_unbindable: false,
        name: "fab0".into(),
        parent_interface: "ge-0/0/0".into(),
        parent_linux_name: "ge-0-0-0".into(),
        parent_ifindex: 21,
        overlay_linux_name: "fab0".into(),
        overlay_ifindex: 101,
        rx_queues: 2,
        peer_address: "10.99.13.2".into(),
        local_mac: "02:bf:72:ff:00:01".into(),
        peer_mac: "00:aa:bb:cc:dd:ee".into(),
        peer_mac_pinned: false,
        up: true,
        link_authenticated: false,
    }
}

#[test]
fn fabric_link_well_formed_installs_with_no_skip() {
    let mut snapshot = nat_snapshot();
    snapshot.fabrics = vec![fabric_snapshot_template()];
    let state = build_forwarding_state(&snapshot);
    assert_eq!(state.fabrics.len(), 1, "a well-formed fabric must install");
    assert!(
        state.fabric_skips.is_empty(),
        "a well-formed fabric must not be recorded as skipped: {:?}",
        state.fabric_skips
    );
}

#[test]
fn fabric_link_malformed_peer_mac_is_skipped_and_counted() {
    let before = crate::afxdp::forwarding::FABRIC_LINK_SKIPPED_MALFORMED
        .load(std::sync::atomic::Ordering::Relaxed);
    let mut snapshot = nat_snapshot();
    let mut fab = fabric_snapshot_template();
    fab.peer_mac = "not-a-mac".into(); // NON-EMPTY but unparseable
    snapshot.fabrics = vec![fab];
    let state = build_forwarding_state(&snapshot);
    assert!(
        state.fabrics.is_empty(),
        "a fabric with a malformed peer MAC must not install"
    );
    assert_eq!(state.fabric_skips.len(), 1, "the skip must be recorded");
    assert_eq!(state.fabric_skips[0].name, "fab0");
    assert_eq!(
        state.fabric_skips[0].reason,
        FabricSkipReason::MalformedPeerMac
    );
    assert!(state.fabric_skips[0].reason.is_malformed());
    let after = crate::afxdp::forwarding::FABRIC_LINK_SKIPPED_MALFORMED
        .load(std::sync::atomic::Ordering::Relaxed);
    assert!(
        after > before,
        "a malformed fabric must bump FABRIC_LINK_SKIPPED_MALFORMED"
    );
}

#[test]
fn fabric_link_invalid_parent_ifindex_is_skipped_malformed() {
    let mut snapshot = nat_snapshot();
    let mut fab = fabric_snapshot_template();
    fab.parent_ifindex = 0; // unusable parent netdev index
    snapshot.fabrics = vec![fab];
    let state = build_forwarding_state(&snapshot);
    assert!(state.fabrics.is_empty());
    assert_eq!(state.fabric_skips.len(), 1);
    assert_eq!(
        state.fabric_skips[0].reason,
        FabricSkipReason::InvalidParentIfindex
    );
    assert!(state.fabric_skips[0].reason.is_malformed());
}

#[test]
fn fabric_link_unparseable_peer_address_is_skipped_malformed() {
    let mut snapshot = nat_snapshot();
    let mut fab = fabric_snapshot_template();
    fab.peer_address = "not-an-ip".into();
    snapshot.fabrics = vec![fab];
    let state = build_forwarding_state(&snapshot);
    assert!(state.fabrics.is_empty());
    assert_eq!(state.fabric_skips.len(), 1);
    assert_eq!(
        state.fabric_skips[0].reason,
        FabricSkipReason::UnparseablePeerAddress
    );
}

#[test]
fn fabric_link_empty_peer_mac_is_skipped_as_unresolved_peer() {
    let before = crate::afxdp::forwarding::FABRIC_LINK_UNRESOLVED_PEER
        .load(std::sync::atomic::Ordering::Relaxed);
    let mut snapshot = nat_snapshot();
    let mut fab = fabric_snapshot_template();
    // EMPTY peer MAC + a peer address with no matching neighbor entry: the
    // expected late-resolution transient (awaiting ARP/NDP), classified
    // UNRESOLVED rather than malformed.
    fab.peer_mac = String::new();
    snapshot.fabrics = vec![fab];
    let state = build_forwarding_state(&snapshot);
    assert!(state.fabrics.is_empty());
    assert_eq!(state.fabric_skips.len(), 1);
    assert_eq!(
        state.fabric_skips[0].reason,
        FabricSkipReason::UnresolvedPeerMac
    );
    assert!(
        !state.fabric_skips[0].reason.is_malformed(),
        "an empty (unresolved) peer MAC is a distinct non-malformed state"
    );
    let after = crate::afxdp::forwarding::FABRIC_LINK_UNRESOLVED_PEER
        .load(std::sync::atomic::Ordering::Relaxed);
    assert!(
        after > before,
        "an unresolved fabric peer must bump FABRIC_LINK_UNRESOLVED_PEER"
    );
}

// ===================== #6713: MAC-less egress zone resolution =====================
//
// An IPsec secure tunnel (xfrmi) is `ARPHRD_NONE`: it has no link-layer
// address, so `populate_egress`'s `src_mac` gate skips it and the interface
// gets NO `state.egress` row. All three of that gate's MAC sources fail for it
// unconditionally: `hardware_addr` is empty (netlink reports `hw_len=0`),
// `mac_by_ifindex[bind_ifindex]` is absent (the parent is itself a MAC-less
// xfrmi), and `iface.tunnel` is false (that flag means a Junos
// `tunnel {source destination}` stanza, which `st0` does not have).
//
// The to-zone of a forwarding decision used to be read from `state.egress`
// alone, so a correctly-zoned tunnel adjudicated as zone id 0 — the reserved
// "unknown" sentinel that `evaluate_policy_result_l3_aware` refuses to match
// ANY exact, wildcard or `junos-global` rule against. Every LAN->tunnel packet
// therefore fell to the default policy no matter what the operator permitted.

/// The zone id the #6713 fixture gives the tunnel's `vpn` zone. Reuses an
/// existing test-only constant; only distinctness from the LAN zone matters.
const TEST_VPN_ZONE_ID_6713: u32 = TEST_DMZ_ZONE_ID;

const TUNNEL_IFINDEX_6713: i32 = 42;
const LAN_IFINDEX_6713: i32 = 24;
/// The MAC-ful ifindex a zoned trunk (`ge-0/0/9`) SHARES with its declared but
/// deliberately unzoned unit 0 — `snapshotLinuxName` collapses a non-VLAN unit
/// 0 onto the base netdev, so one ifindex carries two snapshot rows and
/// `populate_egress` (last-write-wins) leaves the unit-0 row's `zone_id == 0`
/// on it while `ifindex_to_zone_id` carries the trunk's zone. The scoping
/// guard.
const TRUNK_UNIT0_IFINDEX_6713: i32 = 90;

/// Policy shape for the #6713 fixture.
#[derive(Clone, Copy, PartialEq, Eq)]
enum TunnelPolicy6713 {
    /// `from-zone lan to-zone vpn ... then permit` -- what an operator writes
    /// for a route-based VPN.
    PermitLanToVpn,
    /// A permit that exists but is scoped to a DIFFERENT zone pair. The tunnel
    /// must NOT inherit it; the default-DENY policy must still deny.
    PermitOtherPairOnly,
    /// `from-zone lan to-zone vpn ... then deny` -- the operator's OWN deny,
    /// which must be the attributed verdict rather than the implicit default.
    DenyLanToVpn,
}

fn secure_tunnel_snapshot_6713(policy: TunnelPolicy6713) -> ConfigSnapshot {
    crate::afxdp::test_fixtures::v5(ConfigSnapshot {
        zones: vec![
            ZoneSnapshot {
                name: "lan".to_string(),
                id: TEST_LAN_ZONE_ID,
                host_inbound_configured: true,
                host_inbound_system_services: vec!["any-service".to_string()],
                ..Default::default()
            },
            ZoneSnapshot {
                name: "vpn".to_string(),
                id: TEST_VPN_ZONE_ID_6713,
                host_inbound_configured: true,
                host_inbound_system_services: vec!["any-service".to_string()],
                ..Default::default()
            },
        ],
        interfaces: vec![
            InterfaceSnapshot {
                name: "reth1.0".to_string(),
                zone: "lan".to_string(),
                linux_name: "ge-0-0-1".to_string(),
                ifindex: LAN_IFINDEX_6713,
                mtu: 1500,
                hardware_addr: "02:bf:72:01:00:01".to_string(),
                addresses: vec![InterfaceAddressSnapshot {
                    family: "inet".to_string(),
                    address: "10.0.61.1/24".to_string(),
                    scope: 0,
                    ..Default::default()
                }],
                ..Default::default()
            },
            // The secure tunnel, base + unit 0. Both share the xfrmi's single
            // netdev/ifindex, both carry the `vpn` zone, and NEITHER has a
            // hardware address -- the deployed shape of a route-based VPN.
            InterfaceSnapshot {
                name: "st0".to_string(),
                zone: "vpn".to_string(),
                linux_name: "st0".to_string(),
                ifindex: TUNNEL_IFINDEX_6713,
                mtu: 1400,
                unit_count: 1,
                addresses: vec![InterfaceAddressSnapshot {
                    family: "inet".to_string(),
                    address: "10.5.5.1/30".to_string(),
                    scope: 0,
                    ..Default::default()
                }],
                ..Default::default()
            },
            InterfaceSnapshot {
                name: "st0.0".to_string(),
                zone: "vpn".to_string(),
                linux_name: "st0".to_string(),
                parent_linux_name: "st0".to_string(),
                ifindex: TUNNEL_IFINDEX_6713,
                parent_ifindex: TUNNEL_IFINDEX_6713,
                mtu: 1400,
                addresses: vec![InterfaceAddressSnapshot {
                    family: "inet".to_string(),
                    address: "10.5.5.1/30".to_string(),
                    scope: 0,
                    ..Default::default()
                }],
                ..Default::default()
            },
            // Scoping control, in the shape the GO BUILDER ACTUALLY EMITS
            // (#6722 r3 — measured with `buildInterfaceZoneMap` +
            // `buildInterfaceSnapshots`, see
            // `pkg/dataplane/userspace/zone_propagation_6722_test.go`):
            //
            //   set interfaces ge-0/0/9 unit 0 family inet filter input guard
            //   set interfaces ge-0/0/9 unit 100 vlan-id 100 family inet address ...
            //   set security zones security-zone lan interfaces ge-0/0/9.100
            //
            // The BASE row arrives carrying `lan` — a unit-suffixed zone
            // reference writes `out[base]` in Go — and unit 0 collapses onto
            // the base netdev, so rows 1 and 2 share ifindex 90 and both are
            // MAC-ful. `populate_egress` is last-write-wins, so the UNZONED
            // unit-0 row wins and `egress[90].zone_id == 0` while
            // `ifindex_to_zone_id[90] == lan`. That divergence is what makes
            // `egress_zone_id`'s `Some(0)` short-circuit load-bearing.
            InterfaceSnapshot {
                name: "ge-0/0/9".to_string(),
                zone: "lan".to_string(),
                linux_name: "ge-0-0-9".to_string(),
                ifindex: TRUNK_UNIT0_IFINDEX_6713,
                mtu: 1500,
                unit_count: 2,
                hardware_addr: "02:bf:72:09:00:00".to_string(),
                ..Default::default()
            },
            InterfaceSnapshot {
                name: "ge-0/0/9.0".to_string(),
                linux_name: "ge-0-0-9".to_string(),
                parent_linux_name: "ge-0-0-9".to_string(),
                ifindex: TRUNK_UNIT0_IFINDEX_6713,
                parent_ifindex: TRUNK_UNIT0_IFINDEX_6713,
                mtu: 1500,
                hardware_addr: "02:bf:72:09:00:00".to_string(),
                ..Default::default()
            },
            InterfaceSnapshot {
                name: "ge-0/0/9.100".to_string(),
                zone: "lan".to_string(),
                linux_name: "ge-0-0-9.100".to_string(),
                parent_linux_name: "ge-0-0-9".to_string(),
                ifindex: 91,
                parent_ifindex: TRUNK_UNIT0_IFINDEX_6713,
                vlan_id: 100,
                mtu: 1500,
                hardware_addr: "02:bf:72:09:00:00".to_string(),
                ..Default::default()
            },
        ],
        routes: vec![RouteSnapshot {
            reject: false,
            cluster_terminal: false,
            table: "inet.0".to_string(),
            family: "inet".to_string(),
            destination: "192.168.99.0/24".to_string(),
            next_hop_weights: vec![],
            next_hops: vec!["10.5.5.2".to_string()],
            discard: false,
            next_table: String::new(),
            preference: 5,
            rule_priority: 0,
            mtu: 0, next_table_route: false }],
        default_policy: "deny".to_string(),
        policies: vec![match policy {
            TunnelPolicy6713::PermitLanToVpn => PolicyRuleSnapshot {
                name: "lan-to-vpn".to_string(),
                from_zone: "lan".to_string(),
                to_zone: "vpn".to_string(),
                source_addresses: vec!["any".to_string()],
                destination_addresses: vec!["any".to_string()],
                applications: vec!["any".to_string()],
                application_terms: Vec::new(),
                action: "permit".to_string(),
                ..Default::default()
            },
            // Scoped to (vpn, lan) -- the RETURN pair, not the transit pair
            // under test. A fix that widened the tunnel's zone into "matches
            // anything" would pick this up.
            TunnelPolicy6713::PermitOtherPairOnly => PolicyRuleSnapshot {
                name: "vpn-to-lan".to_string(),
                from_zone: "vpn".to_string(),
                to_zone: "lan".to_string(),
                source_addresses: vec!["any".to_string()],
                destination_addresses: vec!["any".to_string()],
                applications: vec!["any".to_string()],
                application_terms: Vec::new(),
                action: "permit".to_string(),
                ..Default::default()
            },
            TunnelPolicy6713::DenyLanToVpn => PolicyRuleSnapshot {
                name: "lan-to-vpn-deny".to_string(),
                from_zone: "lan".to_string(),
                to_zone: "vpn".to_string(),
                source_addresses: vec!["any".to_string()],
                destination_addresses: vec!["any".to_string()],
                applications: vec!["any".to_string()],
                application_terms: Vec::new(),
                action: "deny".to_string(),
                ..Default::default()
            },
        }],
        ..Default::default()
    })
}

/// Asserts the fixture still reproduces the #6713 shape: the tunnel is zoned,
/// has NO `egress` row, and the real FIB hands its ifindex to the policy site.
/// Without this the zone-pair assertions could pass vacuously.
fn assert_secure_tunnel_preconditions_6713(state: &ForwardingState) -> ForwardingResolution {
    assert!(
        !state.egress.contains_key(&TUNNEL_IFINDEX_6713),
        "precondition: the MAC-less tunnel must have NO state.egress row -- that hole is what \
         #6713 is about. If populate_egress now admits MAC-less interfaces, this test no longer \
         exercises the defect and must be re-pointed."
    );
    assert_eq!(
        state
            .ifindex_to_zone_id
            .get(&TUNNEL_IFINDEX_6713)
            .copied()
            .unwrap_or(0),
        TEST_VPN_ZONE_ID_6713,
        "precondition: the tunnel IS correctly zoned in the authoritative map"
    );
    let resolution = lookup_forwarding_resolution_v4(
        state,
        None,
        "192.168.99.7".parse().expect("dst"),
        "inet.0",
        0,
        true,
        None,
    )
    .resolution;
    assert_eq!(
        resolution.egress_ifindex, TUNNEL_IFINDEX_6713,
        "precondition: the real FIB must hand the tunnel ifindex to the policy site \
         (disposition {:?})",
        resolution.disposition
    );
    resolution
}

/// #6713 core, fail-on-revert. A LAN -> secure-tunnel packet must be
/// adjudicated against `(lan, vpn)` and PERMITTED by the operator's explicit
/// `from-zone lan to-zone vpn permit` under a default-DENY policy.
///
/// Revert `ForwardingState::egress_zone_id`'s `ifindex_to_zone_id` fallback and
/// the to-zone collapses to 0, no rule can match, and the action becomes the
/// default Deny -- this test goes RED on both the zone-pair and the action.
#[test]
fn secure_tunnel_to_zone_reaches_policy_6713() {
    let state = build_forwarding_state(&secure_tunnel_snapshot_6713(
        TunnelPolicy6713::PermitLanToVpn,
    ));
    let resolution = assert_secure_tunnel_preconditions_6713(&state);

    let (from_id, to_id) =
        zone_pair_ids_for_flow(&state, LAN_IFINDEX_6713, resolution.egress_ifindex);
    assert_eq!(from_id, TEST_LAN_ZONE_ID, "from-zone");
    assert_eq!(
        to_id, TEST_VPN_ZONE_ID_6713,
        "to-zone must be the tunnel's configured zone, not the 0 'unknown' sentinel"
    );

    let result = crate::policy::evaluate_policy_result_with_icmp(
        &state.policy,
        from_id,
        to_id,
        "10.0.61.102".parse().expect("src"),
        "192.168.99.7".parse().expect("dst"),
        PROTO_TCP,
        40000,
        443,
        None,
        64,
    );
    assert_eq!(
        result.action,
        PolicyAction::Permit,
        "the operator's explicit from-zone lan to-zone vpn permit must match"
    );
    assert_ne!(
        result.policy_id,
        crate::policy::DEFAULT_POLICY_SENTINEL_ID,
        "the verdict must come from the operator's rule, not the implicit default policy"
    );

    // The String twin used by test-only callers must agree with the production
    // u32 resolver -- it reads the same egress-zone helper.
    let (from_zone, to_zone) =
        zone_pair_for_flow(&state, LAN_IFINDEX_6713, resolution.egress_ifindex);
    assert_eq!(from_zone, "lan");
    assert_eq!(to_zone, "vpn");
}

/// #6713 fail-CLOSED direction. The fix must not turn "policy cannot see the
/// tunnel" into "the tunnel is permitted". With the SAME topology and NO
/// matching permit, a LAN -> tunnel packet is still DENIED, and the denial is
/// now attributed to the implicit default policy for the REAL zone pair
/// `(lan, vpn)` rather than to the unknown-zone accident.
#[test]
fn secure_tunnel_without_permit_still_denies_6713() {
    let state = build_forwarding_state(&secure_tunnel_snapshot_6713(
        TunnelPolicy6713::PermitOtherPairOnly,
    ));
    let resolution = assert_secure_tunnel_preconditions_6713(&state);

    let (from_id, to_id) =
        zone_pair_ids_for_flow(&state, LAN_IFINDEX_6713, resolution.egress_ifindex);
    assert_eq!(
        to_id, TEST_VPN_ZONE_ID_6713,
        "the deny must be a REAL adjudication of (lan, vpn), not a zone-0 fallthrough"
    );

    let result = crate::policy::evaluate_policy_result_with_icmp(
        &state.policy,
        from_id,
        to_id,
        "10.0.61.102".parse().expect("src"),
        "192.168.99.7".parse().expect("dst"),
        PROTO_TCP,
        40000,
        443,
        None,
        64,
    );
    assert_eq!(
        result.action,
        PolicyAction::Deny,
        "the only permit in the config is scoped to (vpn, lan); the tunnel must NOT \
         inherit it and the default-DENY policy must still deny"
    );
    assert_eq!(
        result.policy_id,
        crate::policy::DEFAULT_POLICY_SENTINEL_ID,
        "attributed to the implicit default policy"
    );
}

/// #6713, the other half of "the fix does not fail open": the operator's OWN
/// `from-zone lan to-zone vpn ... then deny` must be the ATTRIBUTED verdict.
/// Before the fix the packet was also denied -- but by the implicit default
/// policy, because the to-zone was 0 and the operator's rule was never
/// consulted. Same drop, different (and truthful) attribution: this is what
/// makes `show security policies` and the RT_FLOW deny event point at the rule
/// that actually decided.
///
/// Reverting the `egress_zone_id` fallback leaves a resolved egress in zone 0;
/// #11067 denies it as unattributed with no rule-counter handle -- RED.
#[test]
fn secure_tunnel_operator_deny_is_attributed_to_its_rule_6713() {
    let state =
        build_forwarding_state(&secure_tunnel_snapshot_6713(TunnelPolicy6713::DenyLanToVpn));
    let resolution = assert_secure_tunnel_preconditions_6713(&state);

    let (from_id, to_id) =
        zone_pair_ids_for_flow(&state, LAN_IFINDEX_6713, resolution.egress_ifindex);
    assert_eq!(to_id, TEST_VPN_ZONE_ID_6713);

    let result = crate::policy::evaluate_policy_result_with_icmp(
        &state.policy,
        from_id,
        to_id,
        "10.0.61.102".parse().expect("src"),
        "192.168.99.7".parse().expect("dst"),
        PROTO_TCP,
        40000,
        443,
        None,
        64,
    );
    assert_eq!(result.action, PolicyAction::Deny);
    assert_eq!(
        result.policy_counter_idx, 1,
        "the explicit deny rule's counter handle must be selected, not the zone-0 denial",
    );
}

/// #6713 scoping guard, RE-AIMED in #6722 round 10 at what it can still
/// distinguish.
///
/// WHAT IT USED TO CLAIM, and why that claim is dead. Through round 9 this
/// bound `egress_zone_id`'s `Some(0)` short-circuit: the resolver read
/// `state.egress` first, and a row carrying `zone_id == 0` had to stay 0 rather
/// than fall through. That claim went VACUOUS at ad4f0c113, when
/// `populate_egress` began sourcing `EgressInterface::zone_id` from the same
/// ledger the fallback read — both arms then returned the same number for every
/// state, and the mutation the doc named (filter zero before `or_else`) still
/// returned 0. Round 10 collapsed the resolver to a single map read, so the
/// short-circuit does not exist to bind.
///
/// WHAT IT BINDS NOW, measured rather than asserted. The one remaining choice is
/// WHICH MAP the egress half reads, and that is observable only in a state where
/// the two maps DISAGREE. Point the resolver at `ifindex_to_zone_id` and this
/// test reds with `left: 7  right: 0`.
///
/// RETARGETED IN #7509 — the fixture moved, the subject did not. Through #8407
/// the diverging state was a zoned trunk with a declared-but-unzoned unit 0:
/// `ifindex_to_zone_id[90]` carried the trunk's `lan` while the ledger had no
/// entry. #7509 made INGRESS refuse that inheritance too, so both maps now
/// answer 0 there and the cell could no longer tell "the egress half read the
/// right map" from "nothing is zoned" — a green for the wrong reason.
///
/// The state that still diverges is two INTERFACES on one recycled ifindex that
/// AGREE on a zone (`reused_ifindex_agreeing_zones_snapshot_7509`). Ingress
/// admits `vpnb` because every row names it; egress refuses because
/// `egressIdentitiesCohere` sees two independent claimants on one device and
/// agreement between two unrelated claimants is not authorisation. Every other
/// #6722 shape now answers the same on both halves, which is the #6727 symmetry
/// arriving — this is the residue.
///
/// Kept rather than deleted for that reason, and re-documented rather than
/// left under its old claim: a test whose doc names a mechanism the code no
/// longer has reads as coverage it is not providing.
#[test]
fn unzoned_interface_with_egress_row_stays_zone_zero_6713() {
    let state = build_forwarding_state(&reused_ifindex_agreeing_zones_snapshot_7509());

    assert_eq!(
        state
            .ifindex_to_zone_id
            .get(&SHARED_TUNNEL_IFINDEX_6722)
            .copied()
            .unwrap_or(0),
        TEST_SIBLING_VPN_ZONE_ID_6722,
        "precondition: INGRESS resolves `vpnb` for the recycled ifindex -- without \
         that divergence this test cannot detect an over-firing fallback, because \
         a resolver reading either map would answer 0"
    );

    let (_, to_id) = zone_pair_ids_for_flow(&state, LAN_IFINDEX_6722, SHARED_TUNNEL_IFINDEX_6722);
    assert_eq!(
        to_id, 0,
        "the egress half must read `ifindex_unambiguous_zone_id`, NOT \
         `ifindex_to_zone_id`. The latter is the INGRESS attribution map, and it \
         carries `vpnb` for this ifindex because both interfaces' rows happen to \
         name it -- while the device itself was authorised into that zone by \
         neither claimant alone. Reading it here hands a device a zone on the \
         strength of a coincidence, which is the fail-OPEN direction"
    );
}

// ---------------------------------------------------------------------------
// #6722: what a MAC-less unit that SHARES an ifindex with another unit
// resolves to on the EGRESS half.
//
// Several logical units collapse onto one netdev, so an ifindex is not a unit
// identity. `snapshotLinuxName` maps a non-VLAN unit 0 back onto its base, and
// `ifindex_to_zone_id` — the from-zone source — records the LAST zoned row on
// that ifindex plus the child->parent propagation. Reading it for the to-zone
// hands an interface a zone it was never configured with, and a nonzero
// to-zone is what makes an operator permit MATCH. Three producible shapes do
// exactly that; all three are built below from `build_forwarding_state` and
// adjudicated through the real FIB and the real policy evaluator.
//
// The gate is `ifindex_unambiguous_zone_id`: an ifindex resolves a to-zone only
// when EVERY snapshot row on it named the same nonzero zone. Disagreement
// resolves the 0 sentinel — the pre-#6713 answer — and the default policy
// decides. #6713 itself is untouched, because in every #6713 shape the rows on
// the tunnel's ifindex agree.
//
// This deliberately makes the two DIRECTIONS disagree for an ambiguous ifindex.
// Round 3 asserted directional coherence as the property that made the wide
// answer defensible; it is not defensible, because the wide answer is a permit
// the operator did not write. The justification is DIRECTIONAL, not a claim
// that the ingress surface is unreachable: in the quarantine shape every row is
// unzoned so the ifindex is not an AF_XDP bind target at all
// (`interfaces.go`, `if iface.Zone == "" { continue }`), but in the sibling and
// divergent shapes the BASE row is zoned and ingress really does answer `vpnb`
// there. Ingress answering wide is pre-existing (#921/#3618) and untouched
// here; egress answering wide would be a NEW fail-open on the exact interface
// class #6713 routed through the fallback.
// ---------------------------------------------------------------------------

/// Resolve `dst` through the real FIB and assert it egresses `expect_ifindex`,
/// then adjudicate LAN -> that ifindex through the real policy evaluator.
fn adjudicate_lan_transit_6722(
    state: &ForwardingState,
    dst: &str,
    expect_ifindex: i32,
) -> (u32, crate::policy::PolicyEvaluationResult) {
    let resolution = lookup_forwarding_resolution_v4(
        state,
        None,
        dst.parse().expect("dst"),
        "inet.0",
        0,
        true,
        None,
    )
    .resolution;
    assert_eq!(
        resolution.egress_ifindex, expect_ifindex,
        "precondition: the real FIB must hand {dst} to ifindex {expect_ifindex} \
         (disposition {:?})",
        resolution.disposition
    );
    let (from_id, to_id) =
        zone_pair_ids_for_flow(state, LAN_IFINDEX_6722, resolution.egress_ifindex);
    assert_eq!(from_id, TEST_LAN_ZONE_ID, "from-zone");
    let result = crate::policy::evaluate_policy_result_with_icmp(
        &state.policy,
        from_id,
        to_id,
        "10.0.61.102".parse().expect("src"),
        dst.parse().expect("dst"),
        PROTO_TCP,
        40000,
        443,
        None,
        64,
    );
    (to_id, result)
}

/// Assert the shared preconditions that make a #6722 case interesting at all:
/// the ifindex has NO `egress` row (so the #6713 fallback is the only resolver
/// in play), and BOTH halves now resolve no zone for it.
///
/// #7509 removed the parameter this used to take. Through #8407 it said "what
/// should INGRESS say for this cell's class", with 0 for a zoned-vs-zoned
/// contest and the sibling's zone for a zoned-vs-UNZONED one — ingress still
/// inherited there, on the ground that separating a sibling unit that must not
/// inherit from a trunk parent that legitimately does needed provenance that was
/// "not on the wire". It is on the wire: the base row's UNIT SIBLINGS on the
/// same ifindex carry it, because `InterfaceZoneMap` fans a BARE reference DOWN
/// onto every unit and a unit-suffixed one only UP. Every shape in this family
/// now answers 0 on both halves, so a per-caller expectation would be a
/// parameter with one value at every call site.
///
/// The non-vacuity protection that used to ride on that parameter ("to-zone 0
/// must not be indistinguishable from an empty state") lives in the control
/// below, and is stronger: an UNCONTESTED sibling ifindex in the SAME state must
/// still be zoned, so a build that lost zoning entirely reds here instead of
/// passing everywhere.
fn assert_ambiguous_ifindex_preconditions_6722(state: &ForwardingState, ifindex: i32) {
    assert!(
        !state.egress.contains_key(&ifindex),
        "precondition: ifindex {ifindex} must have NO egress row -- without that \
         the #6713 fallback never fires and nothing here is exercised"
    );
    assert_eq!(
        state.ifindex_to_zone_id.get(&ifindex).copied().unwrap_or(0),
        0,
        "ifindex {ifindex} is shared by rows that do not agree about its zone, so \
         INGRESS must refuse to attribute a zone to it too (#7509) -- not only \
         egress"
    );
    assert_ne!(
        state
            .ifindex_to_zone_id
            .get(&LAN_IFINDEX_6722)
            .copied()
            .unwrap_or(0),
        0,
        "control: the UNCONTESTED lan ifindex must still carry its own zone, or \
         the assertion above passes on a state with no zones at all and the cell \
         cannot tell 'contested is refused' from 'nothing is zoned'"
    );
    assert!(
        !state.ifindex_unambiguous_zone_id.contains_key(&ifindex),
        "ifindex {ifindex} is shared by rows that disagree about its zone, so it \
         must not appear in the unambiguous map at all"
    );
}

/// #6722 MAJOR, the fail-OPEN direction. `st0.0` is in NO security zone; its
/// zoned sibling `st0.1` shares the base ifindex through the Go builder's
/// `out[base]` write. Transit routed out unit 0 must NOT be adjudicated under
/// the sibling's zone — that applies an operator permit written for a
/// DIFFERENT interface, forwarding out an IPsec SA the operator never
/// authorised for this traffic.
///
/// #7509 note: the INGRESS half of this same shape is now bound by
/// `shared_ifindex_ingress_and_egress_both_refuse_a_siblings_zone_7509` below.
/// Until then this cell's precondition recorded ingress answering `vpnb` for
/// ifindex 42 — i.e. it pinned the open half of the asymmetry as a fact about
/// the state rather than as a defect.
#[test]
fn unzoned_macless_unit_does_not_inherit_a_zoned_siblings_zone_6722() {
    let state = build_forwarding_state(&sibling_tunnel_units_snapshot_6722());
    assert_ambiguous_ifindex_preconditions_6722(&state, SHARED_TUNNEL_IFINDEX_6722);

    let (to_id, result) =
        adjudicate_lan_transit_6722(&state, "192.168.99.7", SHARED_TUNNEL_IFINDEX_6722);

    assert_eq!(
        to_id, 0,
        "an interface the operator left in NO zone must not adjudicate under a \
         sibling unit's zone; the ambiguous ifindex resolves the 0 sentinel"
    );
    assert_ne!(
        to_id, TEST_SIBLING_VPN_ZONE_ID_6722,
        "specifically NOT `vpnb` -- naming the wrong value the fail-open would \
         produce, so this cannot pass by resolving some other nonzero zone"
    );
    assert_eq!(
        result.action,
        PolicyAction::Deny,
        "a resolved to-zone 0 is rejected before the implicit default (#11067)",
    );
    assert_eq!(
        result.policy_id,
        crate::policy::UNATTRIBUTED_POLICY_ID,
        "the zero-zone egress denial is unattributed, not the sibling rule or default",
    );

    // The String twin used by test-only callers reads the same helper.
    let (from_zone, to_zone) =
        zone_pair_for_flow(&state, LAN_IFINDEX_6722, SHARED_TUNNEL_IFINDEX_6722);
    assert_eq!(from_zone, "lan");
    assert_eq!(
        to_zone, "",
        "the String twin must report no to-zone, not `vpnb`"
    );
}

/// #7509 ACCEPTANCE: the executable statement of the PAIR for the reported
/// shared-ifindex shape — both directions, through the real
/// `build_forwarding_state`, on the row shapes
/// `pkg/dataplane/userspace/zone_propagation_6722_test.go` case A measures the
/// Go builder emitting for exactly this config.
///
/// The reported config: `st0.1` in `vpnb`, `st0.0` deliberately in NO zone,
/// both resolving to base ifindex 42 (`snapshotLinuxName` collapses a non-VLAN
/// unit 0 onto its base netdev). Before this change the two halves disagreed:
///
/// | direction | resolved | mechanism |
/// |---|---|---|
/// | ingress | `vpnb` | `ifindex_to_zone_id` — the base row's INHERITED zone |
/// | egress  | `0`    | `ifindex_unambiguous_zone_id` — the #6722 gate |
///
/// A packet arriving on ifindex 42 is a packet on `st0.0`. Attributing it to
/// `vpnb` adjudicates it under the policy set the operator wrote for the tunnel
/// unit that terminates an authorised SA — a policy BYPASS, and the exact
/// asymmetry #6727 warned would be worse than leaving the whole thing alone.
///
/// WHY THE PERMIT IS IN THE FIXTURE. Without a `from-zone vpnb` rule, "ingress
/// says vpnb" and "ingress says nothing" produce the same verdict under
/// `deny-all`, and the cell would be a map reading rather than a statement about
/// traffic. `sibling_tunnel_units_reverse_policy_snapshot_7509` adds
/// `from-zone vpnb to-zone lan permit`, so the defect PERMITS and the fix DENIES.
#[test]
fn shared_ifindex_ingress_and_egress_both_refuse_a_siblings_zone_7509() {
    let state = build_forwarding_state(&sibling_tunnel_units_reverse_policy_snapshot_7509());
    assert_eq!(
        resolve_ingress_logical_ifindex(&state, SHARED_TUNNEL_IFINDEX_6722, 0),
        Some(SHARED_TUNNEL_IFINDEX_6722),
        "the untagged parent key belongs to unit 0, not its nonzero-index sibling"
    );

    // Precondition: the ifindex really is shared, and the zoned sibling really
    // is on its own. Without this the cell could pass on a state where `st0.0`
    // simply does not exist.
    assert_eq!(
        state
            .ifindex_to_config_name
            .get(&ZONED_TUNNEL_IFINDEX_6722)
            .map(String::as_str),
        Some("st0.1"),
        "precondition: the zoned sibling is on its OWN ifindex 43"
    );

    // ---- the PAIR, both halves, for the shared ifindex ----
    let (from_id, _) = zone_pair_ids_for_flow(&state, SHARED_TUNNEL_IFINDEX_6722, LAN_IFINDEX_6722);
    assert_eq!(
        from_id, 0,
        "INGRESS: a packet arriving on ifindex 42 is a packet on `st0.0`, which the \
         operator left in no zone. It must not be attributed to `st0.1`'s zone"
    );
    assert_ne!(
        from_id, TEST_SIBLING_VPN_ZONE_ID_6722,
        "specifically NOT `vpnb` -- naming the wrong value the bypass produces, so \
         this cannot pass by resolving some other nonzero zone"
    );
    let (_, to_id) = zone_pair_ids_for_flow(&state, LAN_IFINDEX_6722, SHARED_TUNNEL_IFINDEX_6722);
    assert_eq!(
        to_id, 0,
        "EGRESS: unchanged by #7509 -- the #6722 gate already refused. Asserted \
         here so the PAIR is stated in one place rather than inferred from two \
         cells that could drift apart"
    );

    // ---- the HARM, adjudicated through the real policy evaluator ----
    let denied = crate::policy::evaluate_policy_result_with_icmp(
        &state.policy,
        from_id,
        TEST_LAN_ZONE_ID,
        "10.5.5.2".parse().expect("src"),
        "10.0.61.102".parse().expect("dst"),
        PROTO_TCP,
        40000,
        443,
        None,
        64,
    );
    assert_eq!(
        denied.action,
        PolicyAction::Deny,
        "traffic in from the unzoned unit must not reach `from-zone vpnb to-zone \
         lan permit` -- that rule was written for the tunnel unit the operator \
         DID zone"
    );
    assert_eq!(
        denied.policy_id,
        crate::policy::UNATTRIBUTED_POLICY_ID,
        "an unzoned ingress is not adjudicated by the default policy or an \
         operator rule: its verdict is unattributed (#9989)"
    );

    // ---- POSITIVE CONTROL on the accept side ----
    // A gate that refused every ingress attribution would satisfy every
    // assertion above. The zoned sibling on ifindex 43 must still resolve its
    // own zone and still MATCH the operator's permit.
    let (sibling_from, _) =
        zone_pair_ids_for_flow(&state, ZONED_TUNNEL_IFINDEX_6722, LAN_IFINDEX_6722);
    assert_eq!(
        sibling_from, TEST_SIBLING_VPN_ZONE_ID_6722,
        "control: `st0.1` owns ifindex 43 outright and must still be `vpnb`"
    );
    let permitted = crate::policy::evaluate_policy_result_with_icmp(
        &state.policy,
        sibling_from,
        TEST_LAN_ZONE_ID,
        "10.6.6.2".parse().expect("src"),
        "10.0.61.102".parse().expect("dst"),
        PROTO_TCP,
        40000,
        443,
        None,
        64,
    );
    assert_eq!(
        permitted.action,
        PolicyAction::Permit,
        "control: the operator's `vpnb -> lan` permit must still match for the \
         unit that IS in `vpnb`"
    );
    assert_ne!(
        permitted.policy_id,
        crate::policy::DEFAULT_POLICY_SENTINEL_ID,
        "control: and it must be the RULE that permitted, not a permissive default"
    );
}

/// #7509 SCOPE CONTROL, the direction the fix must NOT reach: a trunk parent
/// whose units all have netdevs of their own still inherits (#921/#3618).
///
/// The refusal is scoped to a parent ifindex that carries a LOGICAL UNIT ROW of
/// its own. That is the discriminator #6727 and #8407 both recorded as "not on
/// the wire": a base row whose zone was AUTHORED by a bare
/// `security-zone <z> interfaces <ifc>` reference has unit rows carrying that
/// same zone, because `InterfaceZoneMap` fans a bare reference DOWN onto every
/// unit; a base row whose zone was INHERITED from a unit-suffixed reference has
/// unit siblings that do not. Provenance is not on the ROW — it is in the
/// AGREEMENT between the row and its unit siblings on the same ifindex.
///
/// Here `st0` carries no unit row at all on ifindex 42 (unit 0 is absent from
/// the config), so `st0.1`'s child->parent propagation is the only claim on it
/// and nothing contradicts it. This is the case the propagation exists to serve,
/// and widening the refusal to "a zoned row plus an unzoned row is a contest"
/// would have broken it.
#[test]
fn a_parent_with_no_unit_row_still_inherits_its_childs_zone_7509() {
    let mut snapshot = sibling_tunnel_units_snapshot_6722();
    // Drop `st0.0` — the operator never configured unit 0 — and leave the base
    // row and the zoned `st0.1` exactly as the builder emits them.
    snapshot.interfaces.retain(|iface| iface.name != "st0.0");
    assert!(
        snapshot.interfaces.iter().any(|i| i.name == "st0")
            && snapshot.interfaces.iter().any(|i| i.name == "st0.1"),
        "precondition: the base row and the zoned unit must both survive the retain"
    );
    let state = build_forwarding_state(&snapshot);

    assert_eq!(
        state
            .ifindex_to_zone_id
            .get(&SHARED_TUNNEL_IFINDEX_6722)
            .copied()
            .unwrap_or(0),
        TEST_SIBLING_VPN_ZONE_ID_6722,
        "a parent ifindex with NO unit row of its own must keep inheriting \
         (#921/#3618) -- #7509 refuses only where a unit row on the SAME ifindex \
         contradicts the inheritance"
    );
}

/// #7509 SCOPE CONTROL, the other side: a BARE base-interface zone reference
/// still zones the shared ifindex.
///
/// `security-zone vpnb interfaces st0` fans DOWN onto every configured unit, so
/// `st0.0`'s row carries `vpnb` too and agrees with the base. Over-tightening
/// into "a base row and a unit row on one ifindex means no zone" would deny an
/// ordinary single-unit tunnel — the #6713 deployment itself.
#[test]
fn a_bare_base_zone_reference_still_zones_the_shared_ifindex_7509() {
    let state = build_forwarding_state(&unanimous_shared_ifindex_tunnel_snapshot_6722());
    assert_eq!(
        state
            .ifindex_to_zone_id
            .get(&SHARED_TUNNEL_IFINDEX_6722)
            .copied()
            .unwrap_or(0),
        TEST_SIBLING_VPN_ZONE_ID_6722,
        "the unit row AGREES with the base row, so nothing is refused"
    );
    let (to_id, result) =
        adjudicate_lan_transit_6722(&state, "192.168.99.7", SHARED_TUNNEL_IFINDEX_6722);
    assert_eq!(to_id, TEST_SIBLING_VPN_ZONE_ID_6722);
    assert_eq!(result.action, PolicyAction::Permit);
    assert_ne!(
        result.policy_id,
        crate::policy::DEFAULT_POLICY_SENTINEL_ID,
        "and the operator's rule is what permitted it"
    );
}

/// #6722, the alphabetical-accident shape. Two units in DIFFERENT zones on one
/// `st0`: `buildInterfaceZoneMap`'s `out[base]` write is FIRST-write-wins over
/// SORTED zone names, so the base row carries `vpnb` only because "vpnb" sorts
/// before "vpnc". Unit 0, in neither zone, shares that ifindex. Adjudicating it
/// under `vpnb` would make the applied policy a function of zone NAMING.
#[test]
fn divergently_zoned_sibling_units_do_not_pick_a_zone_6722() {
    let state = build_forwarding_state(&divergent_zone_sibling_units_snapshot_6722());
    assert_ambiguous_ifindex_preconditions_6722(&state, SHARED_TUNNEL_IFINDEX_6722);

    let (to_id, result) =
        adjudicate_lan_transit_6722(&state, "192.168.99.7", SHARED_TUNNEL_IFINDEX_6722);

    assert_eq!(
        to_id, 0,
        "an ifindex two differently-zoned units share names no single zone"
    );
    assert_ne!(to_id, TEST_SIBLING_VPN_ZONE_ID_6722, "not `vpnb`");
    assert_ne!(to_id, TEST_OTHER_VPN_ZONE_ID_6722, "and not `vpnc` either");
    assert_eq!(result.action, PolicyAction::Deny);
    assert_eq!(
        result.policy_id,
        crate::policy::UNATTRIBUTED_POLICY_ID,
        "neither `lan->vpnb` nor `lan->vpnc` may match; zone 0 is denied before default",
    );

    // The sibling that DOES own its ifindex is unaffected: unit 1 is on its own
    // netdev, unambiguously `vpnb`, and still reaches the policy plane.
    let (unit1_to_id, unit1_result) =
        adjudicate_lan_transit_6722(&state, "192.168.98.7", ZONED_TUNNEL_IFINDEX_6722);
    assert_eq!(unit1_to_id, TEST_SIBLING_VPN_ZONE_ID_6722);
    assert_eq!(unit1_result.action, PolicyAction::Permit);
    assert_ne!(
        unit1_result.policy_id,
        crate::policy::DEFAULT_POLICY_SENTINEL_ID,
        "the gate must be scoped to the AMBIGUOUS ifindex -- an unambiguous \
         sibling on the same base must keep resolving its own zone"
    );
}

/// #6722, the StableZoneID-QUARANTINE shape, and the counterexample to round
/// 3's claim that `populate_interfaces`' child->parent propagation is
/// unreachable for a Go-produced snapshot.
///
/// `quarantineCollidingZones` blanks `Zone` on every row bound to a colliding
/// zone AFTER `buildInterfaceSnapshots` ran, expressly so those interfaces fail
/// CLOSED ("An unzoned interface matches no zone policy -> default-deny",
/// `pkg/dataplane/userspace/zones_quarantine.go`). When the quarantined zone is
/// the one that won `out["st0"]`, the base and unit 0 arrive UNZONED beside a
/// surviving zoned `st0.1` — and the Rust propagation then writes the
/// survivor's zone onto the base ifindex. Reading that for the to-zone would
/// hand the quarantine's deliberate deny back a permit.
#[test]
fn quarantine_unzoned_base_does_not_inherit_the_surviving_childs_zone_6722() {
    let state = build_forwarding_state(&quarantined_base_tunnel_snapshot_6722());

    // The propagation is REACHABLE: no row on ifindex 42 carries a zone, yet
    // `ifindex_to_zone_id` has one, and it can only have come from `st0.1`.
    assert_ambiguous_ifindex_preconditions_6722(&state, SHARED_TUNNEL_IFINDEX_6722);

    let (to_id, result) =
        adjudicate_lan_transit_6722(&state, "192.168.99.7", SHARED_TUNNEL_IFINDEX_6722);

    assert_eq!(
        to_id, 0,
        "a zone the quarantine deliberately stripped must not come back through \
         the child->parent propagation"
    );
    assert_ne!(to_id, TEST_SIBLING_VPN_ZONE_ID_6722, "not `vpnb`");
    assert_eq!(result.action, PolicyAction::Deny);
    assert_eq!(
        result.policy_id,
        crate::policy::UNATTRIBUTED_POLICY_ID,
        "the quarantine's zone-0 egress denial is unattributed",
    );
}

/// #6722, a RECYCLED ifindex. Two unrelated interfaces in different zones
/// landing on one ifindex — no parent/child relationship, so nothing even
/// suggests which zone is "the" zone. Must resolve 0.
#[test]
fn reused_ifindex_across_two_zoned_interfaces_resolves_no_zone_6722() {
    let state = build_forwarding_state(&reused_ifindex_snapshot_6722());
    assert!(
        !state.egress.contains_key(&SHARED_TUNNEL_IFINDEX_6722),
        "precondition: both rows are MAC-less, so there is no egress row"
    );
    // #7509 RETARGET. This pinned the ARBITRARY PICK as a precondition -- two
    // zoned interfaces reusing one ifindex, `ifindex_to_zone_id` keeping
    // whichever row was walked last -- to assert the pick did not reach the
    // to-zone. Ingress no longer picks, so the precondition inverts: both halves
    // now refuse, which is the #6727 symmetry.
    //
    // The control keeps it from going vacuous: with the pick gone, "ingress is
    // 0" is satisfied by a state with no zones at all.
    assert_eq!(
        state
            .ifindex_to_zone_id
            .get(&SHARED_TUNNEL_IFINDEX_6722)
            .copied()
            .unwrap_or(0),
        0,
        "two zoned interfaces reusing one ifindex must leave it UNZONED on the \
         ingress side too -- the arbitrary last-row-wins pick is gone (#7509)"
    );
    assert_ne!(
        state
            .ifindex_to_zone_id
            .get(&LAN_IFINDEX_6722)
            .copied()
            .unwrap_or(0),
        0,
        "control: an UNCONTESTED ifindex in the same state must still be zoned, \
         or the assertion above passes on a state with no zones at all"
    );
    assert_eq!(
        zone_pair_ids_for_flow(&state, LAN_IFINDEX_6722, SHARED_TUNNEL_IFINDEX_6722).1,
        0,
        "a recycled ifindex claimed by two differently-zoned interfaces names no \
         zone"
    );
}

// ---------------------------------------------------------------------------
// #6722 B1: the OTHER arm of `egress_zone_id`.
//
// Everything above reaches the fallback, because a MAC-less xfrmi gets no
// `state.egress` row. But `egress_zone_id` consults `state.egress` FIRST, and
// `populate_egress` writes that map last-write-wins per ifindex. An
// interface-level WireGuard tunnel puts several differently-zoned units on ONE
// ifindex and DOES give them egress rows, so the last row's zone was returned
// without the agreement ledger ever being read — the #6722 fail-open, intact,
// underneath a green ambiguity suite.
//
// The fix makes `populate_egress` take the egress row's `zone_id` FROM the
// ledger rather than from the row's own zone, so both arms of the resolver
// derive from one source and cannot disagree.
// ---------------------------------------------------------------------------

/// Assert the preconditions that make an interface-level tunnel case
/// interesting: the ifindex HAS an egress row (so the fallback is NOT what is
/// under test), and the ledger holds it ambiguous.
fn assert_egress_row_ambiguous_preconditions_6722(state: &ForwardingState, ifindex: i32) {
    assert!(
        state.egress.contains_key(&ifindex),
        "precondition: ifindex {ifindex} must HAVE an egress row -- that is the \
         arm this test exists for; without it this is just another fallback test"
    );
    assert!(
        !state.ifindex_unambiguous_zone_id.contains_key(&ifindex),
        "precondition: the ledger must hold ifindex {ifindex} ambiguous, or there \
         is no disagreement for the egress row to override"
    );
}

/// #6722 B1, the fail-open through `state.egress`. `wg0.0` is in NO security
/// zone; its zoned sibling `wg0.1` shares the ifindex because an
/// interface-level tunnel's units share the base device. `populate_egress` is
/// last-write-wins, so the sibling's zone landed in `egress[42].zone_id` and
/// was returned before the ledger was ever consulted.
#[test]
fn unzoned_iface_tunnel_unit_does_not_inherit_a_siblings_zone_via_egress_row_6722() {
    let state = build_forwarding_state(&wg_iface_tunnel_unzoned_unit_snapshot_6722());
    assert_egress_row_ambiguous_preconditions_6722(&state, SHARED_TUNNEL_IFINDEX_6722);

    // The specific value the fail-open produced, named so this cannot pass by
    // resolving some other zone.
    assert_eq!(
        state
            .egress
            .get(&SHARED_TUNNEL_IFINDEX_6722)
            .map(|i| i.zone_id)
            .unwrap_or(0),
        0,
        "the egress row of an AMBIGUOUS ifindex must carry the 0 sentinel, not \
         whichever row `populate_egress` happened to write last"
    );

    let (to_id, result) =
        adjudicate_lan_transit_6722(&state, "192.168.99.7", SHARED_TUNNEL_IFINDEX_6722);

    assert_eq!(
        to_id, 0,
        "transit out an interface the operator left in NO zone must not be \
         adjudicated under a sibling unit's zone"
    );
    assert_ne!(
        to_id, TEST_SIBLING_VPN_ZONE_ID_6722,
        "specifically NOT `vpnb`"
    );
    assert_eq!(
        result.policy_id,
        crate::policy::UNATTRIBUTED_POLICY_ID,
        "a resolved zero-zone egress is denied before default, not by the sibling's permit",
    );
}
/// A real FIB route to a separately unzoned egress must not inherit permit-all.
///
/// This keeps the case distinct from the ambiguous shared-ifindex cells above:
/// after removing the configured sibling rows, ifindex 42 is still selected by
/// the FIB but has no zone claim at all.
#[test]
fn resolved_unzoned_egress_drops_under_permit_all_11067() {
    let mut snapshot = wg_iface_tunnel_unzoned_unit_snapshot_6722();
    snapshot
        .interfaces
        .retain(|iface| iface.name == "reth1.0" || iface.name == "wg0.0");
    snapshot.default_policy = "permit".to_string();
    let state = build_forwarding_state(&snapshot);

    assert_eq!(state.policy.default_action, PolicyAction::Permit);
    assert_eq!(
        state.egress_zone_id(SHARED_TUNNEL_IFINDEX_6722),
        0,
        "the configured unzoned interface resolves to the unknown-zone sentinel"
    );

    let before = crate::policy::UNZONED_EGRESS_DENIED.load(std::sync::atomic::Ordering::Relaxed);
    let (to_id, result) =
        adjudicate_lan_transit_6722(&state, "192.168.99.7", SHARED_TUNNEL_IFINDEX_6722);

    assert_eq!(to_id, 0);
    assert_eq!(
        result.action,
        PolicyAction::Deny,
        "a resolved egress with no zone must not reach default-policy permit-all"
    );
    assert_eq!(result.policy_id, crate::policy::UNATTRIBUTED_POLICY_ID);
    assert!(
        crate::policy::UNZONED_EGRESS_DENIED.load(std::sync::atomic::Ordering::Relaxed) > before,
        "the zero-zone egress must increment its dedicated cause counter"
    );
}
/// A tunnel can keep its logical egress identity while the outer FIB lookup
/// returns NoRoute. That is not the zero-identity NoRoute exception: zone 0
/// must still be denied before default-policy permit-all can delegate it.
#[test]
fn tunnel_noroute_with_unzoned_logical_egress_denies_11067() {
    let mut snapshot = native_gre_snapshot(false);
    snapshot.default_policy = "permit".to_string();
    snapshot.zones.retain(|zone| zone.name != "sfmix");
    snapshot
        .interfaces
        .iter_mut()
        .find(|interface| interface.name == "gr-0/0/0.0")
        .expect("GRE interface")
        .zone
        .clear();
    snapshot.tunnel_endpoints[0].zone.clear();
    snapshot.tunnel_endpoints[0].destination = "2001:db8:dead::7".to_string();

    let state = build_forwarding_state(&snapshot);
    assert_eq!(state.policy.default_action, PolicyAction::Permit);
    assert_eq!(state.egress_zone_id(362), 0);

    // The inner FIB selects tunnel endpoint 1, but its outer destination has
    // no route. Tunnel resolution retains the logical ifindex in that shape.
    let resolution = lookup_forwarding_resolution_v4(
        &state,
        None,
        Ipv4Addr::new(8, 8, 8, 8),
        "sfmix.inet.0",
        0,
        true,
        None,
    )
    .resolution;
    assert_eq!(resolution.disposition, ForwardingDisposition::NoRoute);
    assert_eq!(resolution.egress_ifindex, 362);
    assert_eq!(resolution.tunnel_endpoint_id, 1);

    let (from_id, to_id) = zone_pair_ids_for_flow(&state, 12, resolution.egress_ifindex);
    assert_eq!(from_id, TEST_WAN_ZONE_ID);
    assert_eq!(to_id, 0);
    let before = crate::policy::UNZONED_EGRESS_DENIED.load(std::sync::atomic::Ordering::Relaxed);
    let result = noroute_policy_denial_gated(
        &state,
        from_id,
        to_id,
        resolution.egress_ifindex,
        "10.0.61.100".parse().expect("src"),
        "8.8.8.8".parse().expect("dst"),
        PROTO_TCP,
        Some((40000, 443)),
        None,
        64,
    )
    .expect("an unzoned logical egress must deny rather than delegate");
    assert_eq!(result.action, PolicyAction::Deny);
    assert_eq!(result.policy_id, crate::policy::UNATTRIBUTED_POLICY_ID);
    assert_eq!(
        crate::policy::UNZONED_EGRESS_DENIED.load(std::sync::atomic::Ordering::Relaxed) - before,
        1,
        "a tunnel NoRoute with logical egress must use the resolved-egress denial"
    );
}

/// #6722 B1, zero sentinel FIRST with egress rows. Two unzoned rows then a
/// zoned one: `populate_egress`'s last write is the zone, so relying on
/// emission order to land 0 -- which is what the pre-#6722 code did -- fails
/// exactly here.
#[test]
fn iface_tunnel_egress_row_is_not_upgraded_by_a_later_zoned_unit_6722() {
    let state = build_forwarding_state(&wg_iface_tunnel_sentinel_first_snapshot_6722());
    assert_egress_row_ambiguous_preconditions_6722(&state, SHARED_TUNNEL_IFINDEX_6722);

    let (to_id, result) =
        adjudicate_lan_transit_6722(&state, "192.168.99.7", SHARED_TUNNEL_IFINDEX_6722);

    assert_eq!(
        to_id, 0,
        "a zoned row emitted LAST must not decide the zone of an ifindex whose \
         other rows name none"
    );
    assert_eq!(result.action, PolicyAction::Deny);
    assert_eq!(result.policy_id, crate::policy::UNATTRIBUTED_POLICY_ID);
}

/// #6722 B1 SCOPE control, and the case the gate must NOT over-tighten:
/// `set security zones security-zone vpnb interfaces wg0` fans out to every
/// unit, so all three rows on the ifindex agree. An ordinary WireGuard
/// deployment must keep resolving its zone and matching the operator's permit.
#[test]
fn unanimous_iface_tunnel_units_still_reach_policy_6722() {
    let state = build_forwarding_state(&wg_iface_tunnel_unanimous_snapshot_6722());

    assert!(
        state.egress.contains_key(&SHARED_TUNNEL_IFINDEX_6722),
        "precondition: an interface-level tunnel HAS an egress row"
    );
    assert_eq!(
        state
            .ifindex_unambiguous_zone_id
            .get(&SHARED_TUNNEL_IFINDEX_6722)
            .copied()
            .unwrap_or(0),
        TEST_SIBLING_VPN_ZONE_ID_6722,
        "three rows that AGREE keep the ifindex in the unambiguous map"
    );
    assert_eq!(
        state
            .egress
            .get(&SHARED_TUNNEL_IFINDEX_6722)
            .map(|i| i.zone_id)
            .unwrap_or(0),
        TEST_SIBLING_VPN_ZONE_ID_6722,
        "and the egress row must still carry that zone -- deriving it from the \
         ledger must not blank an unambiguous interface"
    );

    let (to_id, result) =
        adjudicate_lan_transit_6722(&state, "192.168.99.7", SHARED_TUNNEL_IFINDEX_6722);

    assert_eq!(to_id, TEST_SIBLING_VPN_ZONE_ID_6722);
    assert_eq!(
        result.action,
        PolicyAction::Permit,
        "an ordinary WireGuard deployment must keep forwarding"
    );
    assert_ne!(
        result.policy_id,
        crate::policy::DEFAULT_POLICY_SENTINEL_ID,
        "the operator's rule must be the one that matched"
    );
}

/// #6713 at a SHARED ifindex, and the guard that keeps the #6722 gate from
/// being a blanket "shared ifindex means no zone". `set security zones
/// security-zone vpnb interfaces st0` fans out to every unit, so the `st0` base
/// and `st0.0` rows BOTH carry `vpnb` on one ifindex. They agree, so the
/// ifindex names exactly one zone and the fallback must resolve it — this is
/// #6713's own deployed shape and it must still be permitted.
#[test]
fn unanimously_zoned_shared_ifindex_still_reaches_policy_6713() {
    let state = build_forwarding_state(&unanimous_shared_ifindex_tunnel_snapshot_6722());

    assert!(
        !state.egress.contains_key(&SHARED_TUNNEL_IFINDEX_6722),
        "precondition: MAC-less, so NO egress row -- the fallback is the only \
         thing that can resolve this zone"
    );
    assert_eq!(
        state
            .ifindex_unambiguous_zone_id
            .get(&SHARED_TUNNEL_IFINDEX_6722)
            .copied()
            .unwrap_or(0),
        TEST_SIBLING_VPN_ZONE_ID_6722,
        "two rows on one ifindex that AGREE keep it in the unambiguous map"
    );

    let (to_id, result) =
        adjudicate_lan_transit_6722(&state, "192.168.99.7", SHARED_TUNNEL_IFINDEX_6722);

    assert_eq!(
        to_id, TEST_SIBLING_VPN_ZONE_ID_6722,
        "the tunnel's configured zone must reach the policy plane"
    );
    assert_eq!(
        result.action,
        PolicyAction::Permit,
        "the operator's from-zone lan to-zone vpnb permit must match"
    );
    assert_ne!(
        result.policy_id,
        crate::policy::DEFAULT_POLICY_SENTINEL_ID,
        "the verdict must come from the operator's rule, not the default policy"
    );
}

/// #6713 in the per-UNIT spelling. Real Junos zones the UNIT
/// (`set security zones security-zone vpnb interfaces st0.1`), and `st0.1` has
/// its OWN netdev/ifindex — one row, so unambiguous by construction. It is
/// MAC-less, so the #6713 fallback is the only thing that can resolve it, and
/// it must reach the policy plane and be permitted even though a SIBLING on the
/// same base is ambiguous.
#[test]
fn zoned_macless_unit_still_reaches_policy_6713() {
    let state = build_forwarding_state(&sibling_tunnel_units_snapshot_6722());

    assert!(
        !state.egress.contains_key(&ZONED_TUNNEL_IFINDEX_6722),
        "precondition: the zoned unit is MAC-less too, so it also has NO egress row \
         -- the fallback is the only thing that can resolve its zone"
    );

    let (to_id, result) =
        adjudicate_lan_transit_6722(&state, "192.168.98.7", ZONED_TUNNEL_IFINDEX_6722);

    assert_eq!(
        to_id, TEST_SIBLING_VPN_ZONE_ID_6722,
        "the tunnel unit's OWN configured zone must reach the policy plane"
    );
    assert_eq!(
        result.action,
        PolicyAction::Permit,
        "the operator's from-zone lan to-zone vpnb permit must match"
    );
    assert_ne!(
        result.policy_id,
        crate::policy::DEFAULT_POLICY_SENTINEL_ID,
        "the verdict must come from the operator's rule, not the default policy"
    );

    // The String twin used by test-only callers reads the same helper.
    let (from_zone, to_zone) =
        zone_pair_for_flow(&state, LAN_IFINDEX_6722, ZONED_TUNNEL_IFINDEX_6722);
    assert_eq!(from_zone, "lan");
    assert_eq!(to_zone, "vpnb");
}

// ---------------------------------------------------------------------------
// #6722 B2: the BONDLESS-RETH shape. See
// `reth_member_unzoned_row_snapshot_6722` for why a RETH member's unzoned row
// is NOT an operator statement and must cast no zone vote.
// ---------------------------------------------------------------------------

/// Resolve `dst` through the real FIB, assert it egresses `expect_ifindex`,
/// then adjudicate WAN -> that ifindex through the real policy evaluator. The
/// mirror of `adjudicate_lan_transit_6722` with the LAN as the TO-zone, which
/// is the half #6722 B1 rewrote.
fn adjudicate_wan_to_lan_transit_6722(
    state: &ForwardingState,
    dst: &str,
    expect_ifindex: i32,
) -> (u32, u32, crate::policy::PolicyEvaluationResult) {
    let resolution = lookup_forwarding_resolution_v4(
        state,
        None,
        dst.parse().expect("dst"),
        "inet.0",
        0,
        true,
        None,
    )
    .resolution;
    assert_eq!(
        resolution.egress_ifindex, expect_ifindex,
        "precondition: the real FIB must hand {dst} to ifindex {expect_ifindex} \
         (disposition {:?})",
        resolution.disposition
    );
    let (from_id, to_id) =
        zone_pair_ids_for_flow(state, WAN_IFINDEX_6722, resolution.egress_ifindex);
    let result = crate::policy::evaluate_policy_result_with_icmp(
        &state.policy,
        from_id,
        to_id,
        "203.0.113.7".parse().expect("src"),
        dst.parse().expect("dst"),
        PROTO_TCP,
        40000,
        443,
        None,
        64,
    );
    (from_id, to_id, result)
}

/// #6722 B2 BLOCKER, the fail-CLOSED direction that #6722 B1 introduced.
///
/// `ResolveReth` collapses `reth1` and `reth1.0` onto their physical member's
/// netdev, so the deliberately-unzoned `ge-0/0/1` row and the two `lan` RETH
/// rows all land on ifindex 24. Sourcing the egress row's zone from the
/// agreement ledger then reads `None` and adjudicates to-zone 0, and
/// `evaluate_policy_result_l3_aware` refuses to match ANY rule -- exact,
/// wildcard or `junos-global` -- when either zone id is 0. Under
/// `default-policy deny-all` every WAN->LAN, sfmix->LAN and tunnel->LAN
/// transit flow on a bondless-RETH cluster blackholes. LAN->WAN survives,
/// because its egress ifindex has a single row, which is why an iperf3 smoke
/// in the usual direction comes back green.
///
/// This is not a hypothetical config: `docs/ha-cluster-userspace.conf` is what
/// `test/incus/loss-userspace-cluster.env` points every HA smoke test at, and
/// the full `buildSnapshot` measures `ifindex 24: [ge-0/0/1="" reth1="lan"
/// reth1.0="lan"]` on it.
#[test]
fn unzoned_reth_member_row_does_not_strip_the_reths_egress_zone_6722() {
    let state = build_forwarding_state(&reth_member_unzoned_row_snapshot_6722());

    // Preconditions. The bondless-RETH netdev is MAC-ful, so this is the
    // `state.egress` arm rather than the #6713 fallback.
    assert!(
        state.egress.contains_key(&LAN_IFINDEX_6722),
        "precondition: the bondless-RETH member netdev is MAC-ful, so it HAS an \
         egress row -- this is the `state.egress` arm"
    );
    // The asymmetry is the tell: only the EGRESS half regresses.
    assert_eq!(
        state
            .ifindex_to_zone_id
            .get(&LAN_IFINDEX_6722)
            .copied()
            .unwrap_or(0),
        TEST_LAN_ZONE_ID,
        "precondition: the INGRESS half is unaffected -- `ifindex_to_zone_id` \
         still carries `lan`, so a packet ARRIVING on the LAN is attributed \
         correctly and only the to-zone is in question"
    );

    let (from_id, to_id, result) =
        adjudicate_wan_to_lan_transit_6722(&state, "10.0.61.102", LAN_IFINDEX_6722);

    assert_eq!(from_id, TEST_WAN_ZONE_ID, "from-zone");
    assert_eq!(
        to_id, TEST_LAN_ZONE_ID,
        "a RETH and its physical member are ONE kernel netdev -- nothing can \
         egress ge-0/0/1 that is not reth1.0 traffic -- so the member's unzoned \
         row must not make the RETH's own zone ambiguous"
    );
    assert_eq!(
        result.action,
        PolicyAction::Permit,
        "the operator's `from-zone wan to-zone lan permit` must match; a \
         to-zone of 0 matches no rule at all and default-policy deny-all \
         blackholes every WAN->LAN transit flow on the reference HA cluster"
    );
    assert_ne!(
        result.policy_id,
        crate::policy::DEFAULT_POLICY_SENTINEL_ID,
        "the verdict must come from the operator's rule, not the default policy"
    );
}

/// #6722 B2 OVER-REACH CONTROL 1, and the reason the exemption is scoped to an
/// UNZONED member row.
///
/// `set security zones security-zone wan interfaces ge-0/0/1` on the MEMBER,
/// against `lan` on the RETH, is a genuine operator statement about a genuine
/// conflict rather than an artefact of one netdev described three times. It
/// must keep failing CLOSED. Exempting every member row regardless of its own
/// zone would silently discard the operator's word.
///
/// Kept in its own `#[test]` body so it cannot be skipped by an earlier
/// assertion in the binder above.
#[test]
fn explicitly_zoned_reth_member_still_makes_the_ifindex_ambiguous_6722() {
    let state = build_forwarding_state(&reth_member_explicitly_zoned_snapshot_6722());

    assert!(
        !state
            .ifindex_unambiguous_zone_id
            .contains_key(&LAN_IFINDEX_6722),
        "a member row carrying its OWN zone is a real operator statement, so \
         the ifindex must stay ambiguous"
    );
    assert_eq!(
        state.egress_zone_id(LAN_IFINDEX_6722),
        0,
        "and the egress half must refuse to guess -- fail CLOSED"
    );

    let (_, to_id, result) =
        adjudicate_wan_to_lan_transit_6722(&state, "10.0.61.102", LAN_IFINDEX_6722);
    assert_eq!(to_id, 0, "to-zone must be the 0 sentinel");
    assert_eq!(
        result.action,
        PolicyAction::Deny,
        "a resolved zone-0 egress is denied before the default policy (#11067)"
    );
}

/// #6722 B2 OVER-REACH CONTROL 2: the RETH exemption must NOT leak to genuine
/// logical units.
///
/// `wg0` / `wg0.0` (unzoned) / `wg0.1` (`vpnb`) is the interface-level
/// WireGuard shape from #6722 B1. Those ARE three distinct logical units that
/// Junos zones individually -- `wg0.0`'s "no zone" is a real operator
/// statement -- so the ifindex must stay ambiguous and the egress half must
/// still resolve the 0 sentinel. If this goes green the original #6722
/// fail-open is reopened, which is worse than the bug B2 fixes.
///
/// Its own `#[test]` body, for the same reason as control 1.
#[test]
fn reth_exemption_does_not_leak_to_iface_tunnel_units_6722() {
    let state = build_forwarding_state(&wg_iface_tunnel_unzoned_unit_snapshot_6722());

    assert!(
        !state
            .ifindex_unambiguous_zone_id
            .contains_key(&SHARED_TUNNEL_IFINDEX_6722),
        "wg0.0 is a genuine unzoned logical unit, NOT a redundant description \
         of another row's netdev -- the ifindex must stay ambiguous"
    );
    assert_eq!(
        state.egress_zone_id(SHARED_TUNNEL_IFINDEX_6722),
        0,
        "the egress half must still refuse to hand wg0.0 its sibling's zone"
    );

    let (to_id, result) =
        adjudicate_lan_transit_6722(&state, "192.168.99.7", SHARED_TUNNEL_IFINDEX_6722);
    assert_eq!(to_id, 0, "to-zone must be the 0 sentinel");
    assert_ne!(
        to_id, TEST_SIBLING_VPN_ZONE_ID_6722,
        "specifically NOT `vpnb` -- that is the #6722 fail-open"
    );
    assert_eq!(result.action, PolicyAction::Deny);
}

// ---------------------------------------------------------------------------
// #6722 round 10: the helper CORROBORATES the Go builder's egress-zone answer,
// it does not adjudicate one.
//
// `stampEgressZones` (pkg/dataplane/userspace/interfaces.go) decides which zone
// an ifindex egresses into and stamps it on every row; `populate_interfaces`
// reads it. The four cells below drive the four states that decision can arrive
// in, by varying ONLY `egress_zone` on the reference bondless-RETH fixture —
// whose rows are `[ge-0/0/1="" reth1="lan" reth1.0="lan"]` on one ifindex, the
// shape the HA cluster actually produces.
//
// The comment this block replaced described "the four tests below" binding a
// three-conjunct projection gate. Those tests did not exist — the block was a
// trailing comment with nothing after it — and the gate it described is gone.
// ---------------------------------------------------------------------------

/// The reference LAN fixture with every row's `egress_zone` replaced. Row zones
/// are left alone, so `carried` on that ifindex is `{"", "lan"}`.
fn reth_snapshot_with_claim_6722(claim: &str) -> crate::protocol::ConfigSnapshot {
    let mut snapshot = reth_member_unzoned_row_snapshot_6722();
    for iface in &mut snapshot.interfaces {
        if iface.ifindex == LAN_IFINDEX_6722 {
            iface.egress_zone = claim.to_string();
        }
    }
    snapshot
}

/// A DECIDED-empty claim overrides UNANIMOUS row agreement and fails closed.
///
/// This is the cell that makes the Go decision load-bearing rather than
/// decorative, and the fixture has to be the unanimous one to bind it. EVERY
/// row on this ifindex names `lan` — so any rule that resolved from the rows,
/// including the compatibility arm, would answer `lan` — while the builder
/// stamps "".
///
/// That combination is producible, not contrived: a reth member that the
/// operator zoned into the SAME zone as its reth and that also carries its own
/// addressed unit. `buildInterfaceZoneMap` fans the member's zone down onto its
/// unit, so all four rows read `lan`; `stampEgressZones` sees a member that is
/// not a bare port, calls the device's ownership contested, and answers no
/// zone. Preferring the rows there re-admits the measured #6722 fail-OPEN (a
/// flow to the member unit's own subnet adjudicated in the RETH's zone).
///
/// An earlier revision of this cell used the ordinary reth fixture, whose
/// member row is UNZONED. `carried` then holds `{"", "lan"}`, no rule resolves
/// anything from it, and the mutation that prefers row agreement was measured
/// GREEN — the cell could not distinguish the branch it named.
#[test]
fn decided_empty_egress_zone_overrides_row_agreement_6722() {
    let mut snapshot = reth_member_unzoned_row_snapshot_6722();
    for iface in &mut snapshot.interfaces {
        if iface.ifindex == LAN_IFINDEX_6722 {
            iface.zone = "lan".to_string();
            iface.egress_zone = String::new();
        }
    }
    // The precondition that makes this cell binding rather than decorative.
    let carried: std::collections::BTreeSet<&str> = snapshot
        .interfaces
        .iter()
        .filter(|i| i.ifindex == LAN_IFINDEX_6722)
        .map(|i| i.zone.as_str())
        .collect();
    assert_eq!(
        carried.into_iter().collect::<Vec<_>>(),
        vec!["lan"],
        "precondition: EVERY row on this ifindex must name `lan`, or a rule that \
         resolved from the rows would answer nothing here anyway and this cell \
         would not distinguish it from one that honours the builder"
    );
    let state = build_forwarding_state(&snapshot);

    assert_eq!(
        state.ifindex_to_zone_id.get(&LAN_IFINDEX_6722).copied(),
        Some(TEST_LAN_ZONE_ID),
        "precondition: the INGRESS half still resolves `lan`, so a 0 to-zone          below is the egress decision and not an empty state"
    );
    assert!(
        !state
            .ifindex_unambiguous_zone_id
            .contains_key(&LAN_IFINDEX_6722),
        "a builder decision of \"no single zone\" must keep the ifindex out of          the ledger even though its zoned rows agree with each other"
    );

    let (_, to_id, result) =
        adjudicate_wan_to_lan_transit_6722(&state, "10.0.61.102", LAN_IFINDEX_6722);
    assert_eq!(
        to_id, 0,
        "the builder decided this ifindex identifies no zone; resolving `lan`          from the rows instead would readmit every shape the builder rejects          (a tunnel or a reth named as a member) as a fail-OPEN"
    );
    assert_eq!(result.action, PolicyAction::Deny);
    assert_eq!(
        result.policy_id,
        crate::policy::UNATTRIBUTED_POLICY_ID,
        "zero-zone egress is denied before default, not by `wan -> lan permit`",
    );
}

/// An UNCORROBORATED claim is refused: the helper honours a zone only where a
/// row on the ifindex literally names it.
///
/// This is the whole of the helper-boundary check on a field the helper
/// otherwise trusts (#2391/#2409/#2706). A version-drifted or hostile snapshot
/// can make the claim say anything; it cannot make it say a zone no row on that
/// ifindex named.
#[test]
fn uncorroborated_egress_zone_claim_is_refused_6722() {
    let state = build_forwarding_state(&reth_snapshot_with_claim_6722("wan"));

    assert!(
        state.zone_name_to_id.contains_key("wan"),
        "precondition: `wan` is a REAL configured zone with a nonzero id, so          this cell fails for lack of corroboration rather than for lack of a          zone table entry"
    );
    assert!(
        !state
            .ifindex_unambiguous_zone_id
            .contains_key(&LAN_IFINDEX_6722),
        "no row on this ifindex carries `wan`, so the claim is uncorroborated          and must be refused"
    );

    let (_, to_id, _) = adjudicate_wan_to_lan_transit_6722(&state, "10.0.61.102", LAN_IFINDEX_6722);
    assert_eq!(
        to_id, 0,
        "an uncorroborated claim must resolve the 0 sentinel; adopting it would          let a drifted snapshot CONJURE a zone the operator never put this          device in -- here `wan`, which would make WAN->LAN transit a          same-zone flow"
    );
}

/// Rows on ONE ifindex carrying DIFFERENT claims fail closed. The builder
/// stamps them identically, so a disagreement is version drift.
///
/// THE FIXTURE IS THE CELL (round 12). The obvious fixture —
/// `reth_member_unzoned_row_snapshot_6722`, whose LAN rows carry only `lan` and
/// `""` — cannot see the mechanism this cell names. Injecting a second claim of
/// `wan` there is refused by CORROBORATION, because no row on that ifindex
/// carries `wan`, and the merge is never consulted. MEASURED at 6e62cd01d:
/// replacing `EgressZoneClaim::merge`'s agreeing arm with last-write-wins
/// (`Self::Decided(_have) => Self::Decided(egress_zone.to_string())`) left the
/// whole cargo suite green — 4400 passed, rc=0 — including that spelling of this
/// cell run on its own. It named the merge and bound the corroboration.
///
/// So it runs on `reth_member_explicitly_zoned_snapshot_6722`, where the member
/// row carries `wan` and the two RETH rows carry `lan`: BOTH claimed values are
/// literally on the ifindex, so corroboration cannot refuse either one and the
/// merge is the only thing left that can. The precondition below asserts exactly
/// that, so the cell cannot silently drift back into vacuity if the fixture's
/// zones change.
///
/// FAIL-ON-REVERT: either spelling of a last-write-wins merge — replacing the
/// agreeing arm, or replacing the `_ => Self::Conflicting` arm so `Conflicting`
/// stops being sticky — resolves `wan` for the LAN ifindex, and a drifted or
/// hostile snapshot then makes WAN->LAN transit a same-zone flow.
#[test]
fn conflicting_egress_zone_claims_on_one_ifindex_fail_closed_6722() {
    let mut snapshot = reth_member_explicitly_zoned_snapshot_6722();
    let mut first = true;
    for iface in &mut snapshot.interfaces {
        if iface.ifindex == LAN_IFINDEX_6722 {
            iface.egress_zone = if first { "lan" } else { "wan" }.to_string();
            first = false;
        }
    }
    // ANTI-VACUITY PRECONDITION. Both claimed values must be CORROBORATED —
    // carried as some row's own `zone` on this ifindex — or `resolve`'s
    // corroboration check refuses the claim before the merge's answer matters,
    // and a green here says nothing about the merge.
    let carried: std::collections::BTreeSet<String> = snapshot
        .interfaces
        .iter()
        .filter(|i| i.ifindex == LAN_IFINDEX_6722)
        .map(|i| i.zone.clone())
        .collect();
    for claimed in ["lan", "wan"] {
        assert!(
            carried.contains(claimed),
            "precondition: no row on ifindex {LAN_IFINDEX_6722} carries {claimed:?} \
             (rows carry {carried:?}), so corroboration would refuse that claim on \
             its own and this cell would bind the corroboration, not the merge"
        );
    }

    let state = build_forwarding_state(&snapshot);

    assert!(
        state.zone_name_to_id.contains_key("wan"),
        "precondition: `wan` is a REAL configured zone with a nonzero id, so a 0 \
         answer below is the drift refusal and not a missing zone-table entry"
    );
    assert!(
        !state
            .ifindex_unambiguous_zone_id
            .contains_key(&LAN_IFINDEX_6722),
        "rows on one ifindex claiming different egress zones is drift, and drift          must not be resolved by preferring whichever row is walked first"
    );
    let (_, to_id, _) = adjudicate_wan_to_lan_transit_6722(&state, "10.0.61.102", LAN_IFINDEX_6722);
    assert_eq!(
        to_id, 0,
        "a conflicting claim resolves the 0 sentinel; adopting the last writer's \
         `wan` — which IS corroborated on this ifindex — would make WAN->LAN \
         transit a same-zone flow"
    );
}

// RETIRED in the same round that introduced it:
// `absent_egress_zone_claim_falls_back_to_row_unanimity_6722` bound the
// compatibility arm — "no row carried `egress_zone`, so fall back to row
// unanimity". The v5 protocol bump deleted that arm, because
// `apply_snapshot`'s exact-equality version gate refuses a snapshot from a
// control plane that does not carry the field, so the arm was unreachable in
// production while 54 tests still exercised it. A test that binds a path
// production cannot take is the vacuous-test class however green it looks, so
// the arm and its binder went together rather than the binder being re-pointed
// at something else.

// ---------------------------------------------------------------------------
// #6722 round 10: what the DECODER does with a snapshot from the other side of
// the field change, and why that is a decoder property rather than a
// compatibility path.
//
// This round DELETES `reth_projection` and ADDS `egress_zone`, and bumps
// CONFIG_SNAPSHOT_PROTOCOL_VERSION 4 -> 5 because of it. The bump is what makes
// the pairing safe: `apply_snapshot` and `bump_fib_generation` gate on EXACT
// equality, so a v4 control plane's snapshot never reaches the builder at all.
//
// WHY THE BUMP WAS NOT OPTIONAL, measured: feeding the v4 Go builder's rows to
// the v5 helper on the reference cluster (docs/ha-cluster-userspace.conf, node 0)
// resolves egress zone 0 for BOTH ifindex 24 and ifindex 25, where origin/master
// and the matched v5 pair resolve `lan` and `wan`. Ifindex 25 is the one that
// settles it — the mixed pairing loses a zone even the PRE-#6722 helper resolved,
// so it is strictly worse than either endpoint rather than an intermediate
// state, and under `default-policy deny-all` that is a silent transit outage
// carrying a version both halves agree on.
//
// The cell below is therefore NOT a compatibility path. It pins two decoder
// properties that must hold regardless: the retired key does not make
// deserialization fail (it would turn a version mismatch into a parse crash
// rather than the clean refusal the gate gives), and an absent `egress_zone`
// decodes to "" and answers the 0 sentinel.

/// DECODER TOLERANCE + the absent-field default. A snapshot carrying the
/// RETIRED `reth_projection` key and no `egress_zone` must deserialize (an error
/// would turn a version mismatch into a parse crash instead of the clean refusal
/// the version gate gives) and must resolve NO zone.
///
/// Not a compatibility path: at v5 such a snapshot is refused at
/// `apply_snapshot` before it reaches the builder. These are properties of the
/// decoder and of the empty-string default, which hold whatever the gate does.
#[test]
fn retired_wire_key_decodes_and_absent_egress_zone_fails_closed_6722() {
    let snapshot = reth_member_unzoned_row_snapshot_6722();
    let mut v = serde_json::to_value(&snapshot).expect("serialize");
    for row in v
        .get_mut("interfaces")
        .and_then(|i| i.as_array_mut())
        .expect("interfaces")
        .iter_mut()
    {
        let obj = row.as_object_mut().expect("row");
        // Exactly what the Go builder at c9b020695 emits for this config,
        // captured from that builder rather than hand-written: the member row
        // carries `reth_projection: true` and no row carries `egress_zone`.
        obj.remove("egress_zone");
        if obj.get("ifindex").and_then(|x| x.as_i64()) == Some(LAN_IFINDEX_6722 as i64)
            && obj
                .get("zone")
                .and_then(|z| z.as_str())
                .unwrap_or("")
                .is_empty()
        {
            obj.insert("reth_projection".to_string(), serde_json::json!(true));
        }
    }

    let round: crate::protocol::ConfigSnapshot = serde_json::from_value(v).expect(
        "the decoder must accept a snapshot carrying the RETIRED key; an error \
             here would turn a version mismatch into a parse crash instead of the \
             clean refusal the version gate gives",
    );
    for iface in &round.interfaces {
        if iface.ifindex == LAN_IFINDEX_6722 {
            assert_eq!(
                iface.egress_zone, "",
                "precondition: no row carries the new field, so it decodes to the \
                 empty string — the same state the builder stamps when it decides \
                 an ifindex identifies no zone, which is why the field is a plain \
                 String and not an Option"
            );
        }
    }

    let state = build_forwarding_state(&round);
    assert!(
        !state
            .ifindex_unambiguous_zone_id
            .contains_key(&LAN_IFINDEX_6722),
        "an old xpfd's snapshot must not resolve a zone here: with no row \
         carrying a claim the resolver has nothing to corroborate, so the \
         ifindex is absent from the ledger and the egress row falls to 0"
    );
    let (_, to_id, result) =
        adjudicate_wan_to_lan_transit_6722(&state, "10.0.61.102", LAN_IFINDEX_6722);
    assert_eq!(
        to_id, 0,
        "a snapshot with no claim must degrade to the PRE-#6722 fail-closed \
         answer, not to a guess"
    );
    assert_ne!(
        to_id, TEST_LAN_ZONE_ID,
        "specifically NOT `lan` -- naming the value a fail-open would produce"
    );
    assert_eq!(result.action, PolicyAction::Deny);
}

/// The egress row's `zone_id` is ORDER-INVARIANT, because it comes from the
/// ledger rather than from whichever row `populate_egress` wrote last.
///
/// WHY THIS CELL EXISTS, measured rather than assumed. After the fixture
/// migration a mutation of the consumer -- sourcing `zone_id` from the row's own
/// `zone` name, which is what `origin/master` did -- was applied to the whole
/// crate. It reddened exactly ONE test tree-wide, the ambiguous-ifindex sibling
/// of this one. Every other test that touches an egress zone survived, and not
/// because the migration weakened them: for an ifindex with a single configured
/// identity the ledger answer and the row's own zone are THE SAME VALUE, so no
/// mutation swapping one for the other can be seen. Those tests bind that a zone
/// reaches the policy decision; they cannot bind WHICH mechanism supplied it.
///
/// The one surviving discriminator answered 0 -- a sentinel. So the positive
/// direction of B1, "the ledger's non-zero answer beats a dissenting row", had
/// no cell at all. This is it.
///
/// The fixture is the reference LAN shape: ifindex 24 carries `ge-0/0/1`
/// (unzoned member row), `reth1` and `reth1.0` (both `lan`), and the builder
/// stamps `lan` on all three. Emitting the UNZONED row last is what separates
/// the two mechanisms -- last-write-wins reads 0, the ledger reads `lan` -- and
/// the assertion is that both orders agree.
///
/// Fail-on-revert MEASURED, not asserted: under that consumer mutation this cell
/// fails with `left: 0, right: 1` (`TEST_LAN_ZONE_ID` is 1), and it passes on the
/// unmutated tree. The two cells were run from separate sandbox copies, each
/// asserting its own `Compiling xpf-userspace-dp` line, and their outcomes
/// DIFFER -- which is what rules out one stale binary having produced both.
#[test]
fn egress_row_zone_is_order_invariant_not_last_write_6722() {
    let forward = reth_member_unzoned_row_snapshot_6722();
    let mut reversed = forward.clone();
    reversed.interfaces.reverse();

    // Precondition: reversing really does move the unzoned row last, or the cell
    // measures nothing. Without this the fixture could be reordered later and
    // this test would keep passing for a reason it does not name.
    let last_on_ifindex = |snap: &crate::protocol::ConfigSnapshot| -> String {
        snap.interfaces
            .iter()
            .filter(|i| i.ifindex == LAN_IFINDEX_6722)
            .next_back()
            .map(|i| i.zone.clone())
            .expect("the fixture must have rows on the LAN ifindex")
    };
    assert_eq!(
        last_on_ifindex(&forward),
        "lan",
        "precondition: in emission order the LAST row on this ifindex is zoned"
    );
    assert_eq!(
        last_on_ifindex(&reversed),
        "",
        "precondition: reversed, the LAST row on this ifindex is the UNZONED \
         member -- this is the difference the two mechanisms disagree about"
    );

    for (label, snapshot) in [("emission order", &forward), ("reversed", &reversed)] {
        let state = build_forwarding_state(snapshot);
        assert_eq!(
            state
                .egress
                .get(&LAN_IFINDEX_6722)
                .map(|i| i.zone_id)
                .unwrap_or(0),
            TEST_LAN_ZONE_ID,
            "{label}: the egress row must carry the ledger's `lan`, not the zone \
             of whichever row happened to be written last"
        );

        let (_, to_id, result) =
            adjudicate_wan_to_lan_transit_6722(&state, "10.0.61.102", LAN_IFINDEX_6722);
        assert_eq!(
            to_id, TEST_LAN_ZONE_ID,
            "{label}: transit must be adjudicated in `lan`"
        );
        assert_eq!(
            result.action,
            PolicyAction::Permit,
            "{label}: the wan->lan permit must be reached; a 0 here would send \
             this to the default deny instead"
        );
    }
}

/// #2922/#7204: the impure neighbor-liveness predicate is evaluated exactly
/// once per candidate on the live path, including at larger fanouts.
#[test]
fn select_route_next_hop_evaluates_liveness_once_at_varied_fanouts_7204() {
    use std::cell::Cell;

    for fanout in [1usize, 3, 8, 32, 70] {
        let candidates: Vec<u32> = (0..fanout as u32).collect();
        let calls = Cell::new(0usize);
        let _ = select_route_next_hop(
            &candidates,
            12345,
            |candidate| *candidate as u64,
            |candidate| {
                calls.set(calls.get() + 1);
                candidate % 3 != 0
            },
            |_| true,
        );
        assert_eq!(
            calls.get(),
            fanout,
            "fanout={fanout}: liveness must be evaluated exactly once per candidate"
        );
    }
}

/// #11403: weighted rendezvous keeps surviving flow pins when a weighted ECMP
/// member is removed. Only flows that selected the removed member may move.
#[test]
fn weighted_ecmp_member_removal_preserves_survivors_11403() {
    #[derive(Clone, Copy)]
    struct Candidate {
        id: u64,
        weight: u32,
    }

    let candidates = [
        Candidate { id: 11, weight: 1 },
        Candidate { id: 22, weight: 4 },
        Candidate { id: 33, weight: 2 },
    ];
    let survivors = [candidates[0], candidates[2]];
    let mut initial_counts = [0usize; 3];
    let mut initial_winners = [0u64; 1024];

    for flow_hash in 0..1024u64 {
        let selected = select_route_next_hop_weighted(
            &candidates,
            flow_hash,
            |candidate| candidate.id,
            |candidate| candidate.weight,
            |_| true,
            |_| true,
        )
        .expect("at least one live ECMP member");
        let slot = match selected.id {
            11 => 0,
            22 => 1,
            33 => 2,
            _ => unreachable!(),
        };
        initial_counts[slot] += 1;
        initial_winners[flow_hash as usize] = selected.id;
    }

    assert!(initial_counts.iter().all(|count| *count > 0));
    assert!(
        initial_counts[1] > initial_counts[0] * 2,
        "weight 4 should receive substantially more flows than weight 1: {initial_counts:?}"
    );

    for flow_hash in 0..1024u64 {
        let after = select_route_next_hop_weighted(
            &survivors,
            flow_hash,
            |candidate| candidate.id,
            |candidate| candidate.weight,
            |_| true,
            |_| true,
        )
        .expect("surviving members remain selectable");
        let before = initial_winners[flow_hash as usize];
        if before == 22 {
            assert_ne!(
                after.id, 22,
                "flow {flow_hash} must leave the removed member"
            );
        } else {
            assert_eq!(
                after.id, before,
                "flow {flow_hash} must stay pinned to surviving member {before}"
            );
        }
    }
}

/// #11402: missing weights normalize to one, and scaling every weight equally
/// does not overflow or change the rendezvous ordering.
#[test]
fn weighted_rendezvous_normalizes_edge_weights_11402() {
    #[derive(Clone, Copy)]
    struct Candidate {
        id: u64,
        weight: u32,
    }

    let zero_weight = [
        Candidate { id: 11, weight: 0 },
        Candidate { id: 22, weight: 4 },
    ];
    let normalized = [
        Candidate { id: 11, weight: 1 },
        Candidate { id: 22, weight: 4 },
    ];
    for flow_hash in 0..64u64 {
        let pick = |candidates: &[Candidate]| {
            select_route_next_hop_weighted(
                candidates,
                flow_hash,
                |candidate| candidate.id,
                |candidate| candidate.weight,
                |_| true,
                |_| true,
            )
            .map(|candidate| candidate.id)
        };
        assert_eq!(
            pick(&zero_weight),
            pick(&normalized),
            "zero weight must normalize to one at hash {flow_hash}"
        );
    }

    let wide_weights = [
        Candidate {
            id: 11,
            weight: u32::MAX,
        },
        Candidate {
            id: 22,
            weight: u32::MAX,
        },
    ];
    let unit_weights = [
        Candidate { id: 11, weight: 1 },
        Candidate { id: 22, weight: 1 },
    ];
    for flow_hash in 0..64u64 {
        let pick = |candidates: &[Candidate]| {
            select_route_next_hop_weighted(
                candidates,
                flow_hash,
                |candidate| candidate.id,
                |candidate| candidate.weight,
                |_| true,
                |_| true,
            )
            .map(|candidate| candidate.id)
        };
        assert_eq!(
            pick(&wide_weights),
            pick(&unit_weights),
            "uniform u32::MAX weights must preserve ordering at hash {flow_hash}"
        );
    }
}

/// #11318: the no-live fallback must hash over the ARP-drivable subset, not
/// the full vector. Fixture: one ifindex-0 (off-link) member + one
/// ARP-drivable member, NONE live (neighbors unresolved). The reverted
/// full-vector fallback resolves ~half the 64-hash sweep to the ifindex-0
/// member → NoRoute beside a member that would drive ARP.
///
/// FAIL-ON-REVERT: removing the `is_drivable` gate makes 32/64 hashes pick
/// the undrivable member.
#[test]
fn select_route_next_hop_fallback_excludes_undrivable_11318() {
    #[derive(Copy, Clone, PartialEq, Eq, Debug)]
    struct Nh {
        ifindex: i32,
        tunnel_endpoint_id: u16,
    }
    let candidates = [
        Nh {
            ifindex: 0,
            tunnel_endpoint_id: 0,
        },
        Nh {
            ifindex: 7,
            tunnel_endpoint_id: 0,
        },
    ];
    for ip_hash in 0u64..64 {
        let got = select_route_next_hop(
            &candidates,
            ip_hash,
            |nh| ((i64::from(nh.ifindex) as u64) << 16) ^ u64::from(nh.tunnel_endpoint_id),
            |_| false, // none live: fallback path
            |nh| nh.ifindex > 0 || nh.tunnel_endpoint_id != 0,
        );
        assert_eq!(
            got,
            Some(&candidates[1]),
            "hash={ip_hash}: no-live fallback must pick the drivable member, \
             never the ifindex-0 member",
        );
    }
}

/// #11318: when nothing is drivable, the selector still returns a real member
/// from the full set rather than making an otherwise usable route unavailable.
#[test]
fn select_route_next_hop_fallback_all_undrivable_returns_candidate_11318() {
    #[derive(Copy, Clone, PartialEq, Eq, Debug)]
    struct Nh {
        ifindex: i32,
        tunnel_endpoint_id: u16,
    }
    let candidates = [
        Nh {
            ifindex: 0,
            tunnel_endpoint_id: 0,
        },
        Nh {
            ifindex: 0,
            tunnel_endpoint_id: 0,
        },
    ];
    for ip_hash in 0u64..64 {
        let got = select_route_next_hop(
            &candidates,
            ip_hash,
            |nh| ((i64::from(nh.ifindex) as u64) << 16) ^ u64::from(nh.tunnel_endpoint_id),
            |_| false,
            |nh| nh.ifindex > 0 || nh.tunnel_endpoint_id != 0,
        );
        assert!(
            got.is_some_and(|nh| candidates.contains(nh)),
            "hash={ip_hash}: all-undrivable fallback must still pick a member",
        );
    }
}

/// #11318: `is_drivable` is evaluated ONLY on the no-live fallback path —
/// never on the live path — so the common case costs nothing extra.
#[test]
fn select_route_next_hop_drivable_unevaluated_on_live_path_11318() {
    use std::cell::Cell;
    let candidates = [10u32, 20, 30, 40];
    let calls = Cell::new(0usize);
    let selected = select_route_next_hop(
        &candidates,
        1,
        |candidate| *candidate as u64,
        |_| true, // all live: fallback never reached
        |_| {
            calls.set(calls.get() + 1);
            true
        },
    );
    assert!(
        selected.is_some_and(|candidate| candidates.contains(candidate)),
        "selection must return a live candidate"
    );
    assert_eq!(
        calls.get(),
        0,
        "drivability must not be evaluated when a live member exists",
    );
}

/// #11403: when one ECMP member dies, re-resolved flows pinned to surviving
/// members must stay put. Only the dead member's original share may move.
#[test]
fn ecmp_member_removal_preserves_survivors_v4_v6_11403() {
    let interface = |name: &str, linux_name: &str, ifindex, v4: &str, v6: &str, mac: &str| {
        crate::InterfaceSnapshot {
            name: name.to_string(),
            zone: "wan".to_string(),
            linux_name: linux_name.to_string(),
            ifindex,
            hardware_addr: mac.to_string(),
            addresses: vec![
                InterfaceAddressSnapshot {
                    family: "inet".to_string(),
                    address: v4.to_string(),
                    scope: 0,
                    ..Default::default()
                },
                InterfaceAddressSnapshot {
                    family: "inet6".to_string(),
                    address: v6.to_string(),
                    scope: 0,
                    ..Default::default()
                },
            ],
            ..Default::default()
        }
    };
    let neighbor = |interface: &str, ifindex, family: &str, ip: &str, mac: &str| NeighborSnapshot {
        interface: interface.to_string(),
        ifindex,
        family: family.to_string(),
        ip: ip.to_string(),
        mac: mac.to_string(),
        state: "reachable".to_string(),
        router: true,
        link_local: false,
    };
    let snapshot = crate::ConfigSnapshot {
        zones: vec![ZoneSnapshot {
            name: "wan".to_string(),
            id: TEST_WAN_ZONE_ID,
            ..Default::default()
        }],
        interfaces: vec![
            interface(
                "ge-0/0/1",
                "ge-0-0-1",
                11,
                "192.0.2.1/24",
                "2001:db8:1::1/64",
                "02:00:00:00:00:11",
            ),
            interface(
                "ge-0/0/2",
                "ge-0-0-2",
                22,
                "192.0.3.1/24",
                "2001:db8:2::1/64",
                "02:00:00:00:00:22",
            ),
            interface(
                "ge-0/0/3",
                "ge-0-0-3",
                33,
                "192.0.4.1/24",
                "2001:db8:3::1/64",
                "02:00:00:00:00:33",
            ),
        ],
        routes: vec![
            RouteSnapshot {
                table: "inet.0".to_string(),
                family: "inet".to_string(),
                destination: "203.0.113.0/24".to_string(),
                next_hops: vec![
                    "192.0.2.2@ge-0/0/1".to_string(),
                    "192.0.3.2@ge-0/0/2".to_string(),
                    "192.0.4.2@ge-0/0/3".to_string(),
                ],
                preference: 5,
                ..Default::default()
            },
            RouteSnapshot {
                table: "inet6.0".to_string(),
                family: "inet6".to_string(),
                destination: "2001:db8:100::/64".to_string(),
                next_hops: vec![
                    "2001:db8:1::2@ge-0/0/1".to_string(),
                    "2001:db8:2::2@ge-0/0/2".to_string(),
                    "2001:db8:3::2@ge-0/0/3".to_string(),
                ],
                preference: 5,
                ..Default::default()
            },
        ],
        neighbors: vec![
            neighbor("ge-0-0-1", 11, "inet", "192.0.2.2", "00:11:22:33:44:11"),
            neighbor("ge-0-0-2", 22, "inet", "192.0.3.2", "00:11:22:33:44:22"),
            neighbor("ge-0-0-3", 33, "inet", "192.0.4.2", "00:11:22:33:44:33"),
            neighbor(
                "ge-0-0-1",
                11,
                "inet6",
                "2001:db8:1::2",
                "00:11:22:33:66:11",
            ),
            neighbor(
                "ge-0-0-2",
                22,
                "inet6",
                "2001:db8:2::2",
                "00:11:22:33:66:22",
            ),
            neighbor(
                "ge-0-0-3",
                33,
                "inet6",
                "2001:db8:3::2",
                "00:11:22:33:66:33",
            ),
        ],
        ..Default::default()
    };
    let initial = build_forwarding_state(&snapshot);
    let mut degraded_snapshot = snapshot.clone();
    degraded_snapshot
        .neighbors
        .retain(|neighbor| neighbor.ifindex != 22);
    let degraded = build_forwarding_state(&degraded_snapshot);
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::new());
    let resolve = |state, flow: &SessionFlow| {
        lookup_forwarding_resolution_for_session(
            state,
            &dynamic_neighbors,
            flow,
            SessionDecision {
                resolution: no_route_resolution(None),
                nat: NatDecision::default(),
                install_table_domain: 0,
                install_table_check: 0,
            },
        )
        .resolution
    };
    let assert_stability =
        |family: &str, initial, degraded, make_flow: &dyn Fn(u16) -> SessionFlow| {
            let mut initial_counts = [0usize; 3];
            for src_port in 1024u16..2048 {
                let flow = make_flow(src_port);
                let before = resolve(initial, &flow);
                let after = resolve(degraded, &flow);
                assert_eq!(
                    before.disposition,
                    ForwardingDisposition::ForwardCandidate,
                    "{family} flow {src_port} must resolve before the failure"
                );
                assert_eq!(
                    after.disposition,
                    ForwardingDisposition::ForwardCandidate,
                    "{family} flow {src_port} must resolve after the failure"
                );
                let before_ifindex = before.egress_ifindex;
                let after_ifindex = after.egress_ifindex;
                let member_slot = |ifindex| match ifindex {
                    11 => 0,
                    22 => 1,
                    33 => 2,
                    _ => panic!("{family} resolved to non-member ifindex {ifindex}"),
                };
                initial_counts[member_slot(before_ifindex)] += 1;
                if before_ifindex == 22 {
                    assert_ne!(
                        after_ifindex, 22,
                        "{family} flow {src_port} stayed on the dead member"
                    );
                } else {
                    assert_eq!(
                        after_ifindex, before_ifindex,
                        "{family} flow {src_port} moved from a surviving ECMP member"
                    );
                }
            }
            assert!(
                initial_counts.iter().all(|count| *count > 0),
                "{family} fixture must distribute flows across all three members"
            );
            initial_counts
        };
    let make_v4_flow = |src_port| {
        let src_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 7));
        let dst_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5));
        SessionFlow {
            src_ip,
            dst_ip,
            forward_key: crate::session::SessionKey {
                addr_family: libc::AF_INET as u8,
                protocol: PROTO_TCP,
                src_ip,
                dst_ip,
                src_port,
                dst_port: 443,
                discriminator: Default::default(),
                routing_domain: 0,
            },
        }
    };
    let make_v6_flow = |src_port| {
        let src_ip = IpAddr::V6("2001:db8:ffff::7".parse().expect("source IPv6"));
        let dst_ip = IpAddr::V6("2001:db8:100::5".parse().expect("destination IPv6"));
        SessionFlow {
            src_ip,
            dst_ip,
            forward_key: crate::session::SessionKey {
                addr_family: libc::AF_INET6 as u8,
                protocol: PROTO_TCP,
                src_ip,
                dst_ip,
                src_port,
                dst_port: 443,
                discriminator: Default::default(),
                routing_domain: 0,
            },
        }
    };

    let _ = assert_stability("IPv4", &initial, &degraded, &make_v4_flow);
    let _ = assert_stability("IPv6", &initial, &degraded, &make_v6_flow);

    let mut weighted_snapshot = snapshot.clone();
    for route in &mut weighted_snapshot.routes {
        route.next_hop_weights = vec![1, 4, 2];
    }
    let weighted_initial = build_forwarding_state(&weighted_snapshot);
    let mut weighted_degraded_snapshot = weighted_snapshot.clone();
    weighted_degraded_snapshot
        .neighbors
        .retain(|neighbor| neighbor.ifindex != 22);
    let weighted_degraded = build_forwarding_state(&weighted_degraded_snapshot);
    let weighted_v4_counts = assert_stability(
        "weighted IPv4",
        &weighted_initial,
        &weighted_degraded,
        &make_v4_flow,
    );
    let weighted_v6_counts = assert_stability(
        "weighted IPv6",
        &weighted_initial,
        &weighted_degraded,
        &make_v6_flow,
    );
    for (family, counts) in [
        ("weighted IPv4", weighted_v4_counts),
        ("weighted IPv6", weighted_v6_counts),
    ] {
        assert!(
            counts[1] > counts[0] * 2,
            "{family} weight-4 leg should receive substantially more flows than weight-1: {counts:?}"
        );
    }
}

/// #7204 (A1-b7-F5): `canonical_route_table` must BORROW when it has nothing to
/// rewrite, and the value it returns must be unchanged either way.
///
/// The observable is `Cow::Borrowed` vs `Cow::Owned` — the direct form of "did
/// this allocate", the same role capacity played for the TX deques. Asserting
/// only the string value would pass identically before and after, because the
/// defect was never a wrong name: it was copying the argument to satisfy a
/// `'static` return on the common same-family path.
///
/// The Owned cases are asserted too, and not as an afterthought: a "fix" that
/// borrowed unconditionally would return the WRONG TABLE for a genuine family
/// rewrite, which no allocation-counting assertion would catch.
#[test]
fn canonical_route_table_borrows_when_no_rewrite_is_needed_7204() {
    use std::borrow::Cow;

    // Same family: nothing to rewrite, so nothing to allocate. This is the arm
    // that used to `to_string()` its own argument.
    for (table, is_ipv6) in [("vrf-a.inet.0", false), ("vrf-a.inet6.0", true)] {
        let got = canonical_route_table(table, is_ipv6);
        assert!(
            matches!(got, Cow::Borrowed(_)),
            "{table} (v6={is_ipv6}) needs no rewrite and must be borrowed, not copied"
        );
        assert_eq!(got, table, "...and must come back unchanged");
    }

    // Default-table cross-family: a different &'static str, still borrowed.
    assert!(matches!(
        canonical_route_table(DEFAULT_V4_TABLE, true),
        Cow::Borrowed(_)
    ));
    assert_eq!(
        canonical_route_table(DEFAULT_V4_TABLE, true),
        DEFAULT_V6_TABLE
    );
    assert_eq!(
        canonical_route_table(DEFAULT_V6_TABLE, false),
        DEFAULT_V4_TABLE
    );

    // Genuine rewrites: a NEW string, so Owned is correct here and borrowing
    // would be a wrong-table bug rather than an optimisation.
    let v6 = canonical_route_table("vrf-a.inet.0", true);
    assert!(
        matches!(v6, Cow::Owned(_)),
        "a family rewrite must produce a new string"
    );
    assert_eq!(v6, "vrf-a.inet6.0");
    let v4 = canonical_route_table("vrf-a.inet6.0", false);
    assert!(matches!(v4, Cow::Owned(_)));
    assert_eq!(v4, "vrf-a.inet.0");
}

/// #9900 F-095 at the FIB layer: a wrong-but-plausible `l3_offset` stamp
/// falls back to the wire parse instead of reading the destination from the
/// wrong bytes. The untagged frame below carries dst 172.16.80.8; pre-fix a
/// stamp of 18 indexed 4 bytes into the IP header and resolved 0.0.0.0.
#[test]
fn parse_packet_destination_falls_back_on_wrong_stamp_9900() {
    let mut untagged = vlan_icmp_reply_frame();
    untagged.drain(12..16); // strip the 802.1Q tag → 14-byte L2
    let mut area = MmapArea::new(4096).expect("mmap");
    area.slice_mut(0, untagged.len())
        .expect("slice")
        .copy_from_slice(&untagged);
    let desc = XdpDesc {
        addr: 0,
        len: untagged.len() as u32,
        options: 0,
    };
    let expected = IpAddr::V4(Ipv4Addr::new(172, 16, 80, 8));

    // Control: the correct stamp resolves the frame dst.
    let mut meta = valid_meta();
    meta.l3_offset = 14;
    assert_eq!(
        parse_packet_destination(&area, desc, meta).expect("dst"),
        expected
    );

    // Repro: the wrong stamp resolves the SAME dst via the wire fallback.
    meta.l3_offset = 18;
    assert_eq!(
        parse_packet_destination(&area, desc, meta).expect("dst"),
        expected
    );

    // Revert-sensitive: a garbage (non-14/18) stamp on a good frame ALSO
    // derives the dst from the wire. Pre-fix the blind stamp indexed out
    // of bounds and returned None.
    meta.l3_offset = 200;
    assert_eq!(
        parse_packet_destination(&area, desc, meta).expect("dst"),
        expected
    );

    // Double-garbage keeps the old behavior: a truncated frame has no wire
    // parse, so the stamp fallback fails closed through the length guards.
    let mut tiny = MmapArea::new(4096).expect("mmap");
    tiny.slice_mut(0, 10)
        .expect("slice")
        .copy_from_slice(&[0u8; 10]);
    let tiny_desc = XdpDesc {
        addr: 0,
        len: 10,
        options: 0,
    };
    meta.l3_offset = 14;
    assert_eq!(parse_packet_destination(&tiny, tiny_desc, meta), None);
}

#[test]
fn ingress_destination_mac_guard_fails_closed_without_local_mac_10314() {
    let forwarding = ForwardingState::default();
    let mut unicast = vec![0u8; 14];
    unicast[0..6].copy_from_slice(&[0x02, 0x11, 0x22, 0x33, 0x44, 0x55]);
    assert!(
        !ingress_destination_mac_accepted(&forwarding, 999, 0, &unicast),
        "an unknown ingress MAC must fail closed instead of trusting NIC filtering"
    );

    let mut broadcast = unicast.clone();
    broadcast[0..6].copy_from_slice(&[0xff; 6]);
    assert!(
        ingress_destination_mac_accepted(&forwarding, 999, 0, &broadcast),
        "broadcast remains eligible at the L2 MAC gate; transit packet type is checked after routing"
    );
}

/// #10692: Linux installs each connected prefix's subnet-router anycast
/// (`prefix::`) in table local, ahead of the connected transit route. The base
/// fixture also covers an interface-mode-SNAT egress: its configured host is
/// excluded from `local_v6`, but the distinct prefix anycast remains local.
///
/// FAIL-ON-REVERT: remove the anycast match in `local_delivery_resolution_v6`
/// and the first resolution falls through to MissingNeighbor → RED.
#[test]
fn connected_prefix_v6_subnet_router_anycast_is_local_delivery_10692() {
    let state = build_forwarding_state(&nat_snapshot());
    let neighbors = Arc::new(ShardedNeighborMap::new());
    let anycast = "2001:559:8585:80::".parse::<Ipv6Addr>().unwrap();

    assert!(!state.local_v6.contains(&anycast));
    let resolved = lookup_forwarding_resolution_in_table_with_dynamic(
        &state,
        &neighbors,
        IpAddr::V6(anycast),
        None,
    )
    .resolution;
    assert_eq!(resolved.disposition, ForwardingDisposition::LocalDelivery);
    assert_eq!(resolved.local_ifindex, 12);

    let onlink = lookup_forwarding_resolution_in_table_with_dynamic(
        &state,
        &neighbors,
        IpAddr::V6("2001:559:8585:80::9".parse().unwrap()),
        None,
    )
    .resolution;
    assert_eq!(onlink.disposition, ForwardingDisposition::MissingNeighbor);
    assert_eq!(onlink.egress_ifindex, 12);
}

/// #10692: anycast matching is table-scoped just like its connected prefix.
/// Removing the table check flips the tenant-b lookup to LocalDelivery → RED.
#[test]
fn connected_prefix_v6_subnet_router_anycast_is_table_scoped_10692() {
    let mut snapshot = nat_snapshot();
    snapshot.interfaces.extend([
        crate::InterfaceSnapshot {
            name: "ge-0/0/1.80".to_string(),
            zone: "lan".to_string(),
            routing_instance: "tenant-a".to_string(),
            linux_name: "ge-0-0-1.80".to_string(),
            ifindex: 301,
            hardware_addr: "02:00:00:00:00:a1".to_string(),
            addresses: vec![InterfaceAddressSnapshot {
                family: "inet6".to_string(),
                address: "2001:db8:1::5/64".to_string(),
                scope: 0,
                ..Default::default()
            }],
            ..Default::default()
        },
        crate::InterfaceSnapshot {
            name: "ge-0/0/1.90".to_string(),
            zone: "wan".to_string(),
            routing_instance: "tenant-b".to_string(),
            linux_name: "ge-0-0-1.90".to_string(),
            ifindex: 402,
            hardware_addr: "02:00:00:00:00:b2".to_string(),
            addresses: vec![InterfaceAddressSnapshot {
                family: "inet6".to_string(),
                address: "2001:db8:2::5/64".to_string(),
                scope: 0,
                ..Default::default()
            }],
            ..Default::default()
        },
    ]);
    let state = build_forwarding_state(&snapshot);
    let neighbors = Arc::new(ShardedNeighborMap::new());

    let owner = lookup_forwarding_resolution_in_table_with_dynamic(
        &state,
        &neighbors,
        IpAddr::V6("2001:db8:1::".parse().unwrap()),
        Some("tenant-a.inet6.0"),
    )
    .resolution;
    assert_eq!(owner.disposition, ForwardingDisposition::LocalDelivery);
    assert_eq!(owner.local_ifindex, 301);
    let cross = lookup_forwarding_resolution_in_table_with_dynamic(
        &state,
        &neighbors,
        IpAddr::V6("2001:db8:1::".parse().unwrap()),
        Some("tenant-b.inet6.0"),
    )
    .resolution;
    assert_eq!(cross.disposition, ForwardingDisposition::NoRoute);
}

/// #10692 boundaries: /127 point-to-point prefixes have no subnet-router
/// anycast (RFC 6164); a /128 host has no host bits. Both must remain on their
/// connected transit routes rather than being treated as subnet anycast.
///
/// FAIL-ON-REVERT: widen the prefix-length guard through /128 and the
/// interface-mode-SNAT /128 host flips from MissingNeighbor to LocalDelivery.
#[test]
fn subnet_router_anycast_v6_prefix_len_guards_10692() {
    let mut snapshot = nat_snapshot();
    snapshot.interfaces.extend([
        crate::InterfaceSnapshot {
            name: "ge-0/0/2.0".to_string(),
            zone: "wan".to_string(),
            egress_zone: "wan".to_string(),
            linux_name: "ge-0-0-2.0".to_string(),
            ifindex: 13,
            hardware_addr: "02:00:00:00:00:0d".to_string(),
            addresses: vec![InterfaceAddressSnapshot {
                family: "inet6".to_string(),
                address: "2001:db8:9::7/128".to_string(),
                scope: 0,
                ..Default::default()
            }],
            ..Default::default()
        },
        crate::InterfaceSnapshot {
            name: "ge-0/0/3.0".to_string(),
            zone: "wan".to_string(),
            egress_zone: "wan".to_string(),
            linux_name: "ge-0-0-3.0".to_string(),
            ifindex: 14,
            hardware_addr: "02:00:00:00:00:0e".to_string(),
            addresses: vec![InterfaceAddressSnapshot {
                family: "inet6".to_string(),
                address: "2001:db8:b::7/127".to_string(),
                scope: 0,
                ..Default::default()
            }],
            ..Default::default()
        },
    ]);
    let state = build_forwarding_state(&snapshot);
    let neighbors = Arc::new(ShardedNeighborMap::new());
    let host128 = "2001:db8:9::7".parse::<Ipv6Addr>().unwrap();
    assert!(state.interface_nat_v6.contains_key(&host128));
    assert!(!state.local_v6.contains(&host128));

    for (destination, ifindex) in [("2001:db8:9::7", 13), ("2001:db8:b::6", 14)] {
        let resolved = lookup_forwarding_resolution_in_table_with_dynamic(
            &state,
            &neighbors,
            IpAddr::V6(destination.parse().unwrap()),
            None,
        )
        .resolution;
        assert_eq!(resolved.disposition, ForwardingDisposition::MissingNeighbor);
        assert_eq!(resolved.egress_ifindex, ifindex);
    }
}

/// Minimal v6+AH+TCP frame for #10729 X2-F6 parity cells: eth(14) +
/// IPv6(40, nexthdr=51) + AH(12: next=6) + TCP(20).
fn v6_ah_tcp_frame_10729() -> Vec<u8> {
    let mut frame = vec![0u8; 14 + 40 + 12 + 20];
    frame[12..14].copy_from_slice(&0x86ddu16.to_be_bytes());
    frame[14] = 0x60;
    frame[20] = 51;
    frame[54] = 6;
    frame[55] = 1;
    frame
}

fn v6_ah_meta_10729() -> crate::afxdp::types::UserspaceDpMeta {
    crate::afxdp::types::UserspaceDpMeta {
        addr_family: libc::AF_INET6 as u8,
        protocol: 6,
        l3_offset: 14,
        l4_offset: 14 + 40 + 12,
        ..crate::afxdp::types::UserspaceDpMeta::default()
    }
}

fn ah_parity_rule(
    name: &str,
    apps: Vec<String>,
    terms: Vec<crate::PolicyApplicationSnapshot>,
    action: &str,
) -> PolicyRuleSnapshot {
    PolicyRuleSnapshot {
        name: name.to_string(),
        from_zone: "lan".to_string(),
        to_zone: "wan".to_string(),
        source_addresses: vec!["any".to_string()],
        destination_addresses: vec!["any".to_string()],
        applications: apps,
        application_terms: terms,
        action: action.to_string(),
        ..Default::default()
    }
}

fn ah_term(name: &str, protocol: &str, dst_port: &str) -> crate::PolicyApplicationSnapshot {
    crate::PolicyApplicationSnapshot {
        name: name.to_string(),
        protocol: protocol.to_string(),
        source_port: String::new(),
        destination_port: dst_port.to_string(),
        icmp_type: None,
        icmp_code: None,
        inactivity_timeout: None,
    }
}

// #10729 X2-F6 RED cell 2: v6+AH+TCP verdicts are identical to v4+AH under
// every policy shape — port terms fail closed for both, `ah` terms match
// both. Pre-fix the v6 side evaluated as inner-TCP (permit on port terms,
// no-match on `ah` terms), opposite to v4 in both directions.
#[test]
fn v6_ah_policy_parity_with_v4_ah_10729() {
    use crate::policy::{PolicyAction, evaluate_policy_result_l3_aware, parse_policy_state};
    use rustc_hash::FxHashMap;
    use std::net::IpAddr;
    let mut zones = FxHashMap::default();
    zones.insert("lan".to_string(), crate::test_zone_ids::TEST_LAN_ZONE_ID);
    zones.insert("wan".to_string(), crate::test_zone_ids::TEST_WAN_ZONE_ID);
    let v4_src: IpAddr = "192.0.2.1".parse().unwrap();
    let v4_dst: IpAddr = "192.0.2.2".parse().unwrap();
    let v6_src: IpAddr = "2001:db8::1".parse().unwrap();
    let v6_dst: IpAddr = "2001:db8::2".parse().unwrap();
    let frame = v6_ah_tcp_frame_10729();
    let meta = v6_ah_meta_10729();
    let v6_eff = crate::afxdp::frame::flowless_effective_protocol(&frame, meta);
    assert_eq!(v6_eff, 51, "v6+AH must evaluate as proto 51");

    let tcp_permit = ah_parity_rule(
        "tcp-permit",
        vec!["junos-http".to_string()],
        vec![ah_term("junos-http", "tcp", "80")],
        "permit",
    );
    let tcp_deny = ah_parity_rule(
        "tcp-deny",
        vec!["junos-http".to_string()],
        vec![ah_term("junos-http", "tcp", "80")],
        "deny",
    );
    let ah_permit = ah_parity_rule(
        "ah-permit",
        vec!["ah".to_string()],
        vec![ah_term("ah", "ah", "")],
        "permit",
    );
    let ah_deny = ah_parity_rule(
        "ah-deny",
        vec!["ah".to_string()],
        vec![ah_term("ah", "ah", "")],
        "deny",
    );
    let any_permit = ah_parity_rule("any", vec!["any".to_string()], vec![], "permit");

    for default_policy in ["deny", "permit"] {
        for (label, rules) in [
            (
                "tcp-port permit",
                vec![tcp_permit.clone(), any_permit.clone()],
            ),
            (
                "tcp-port deny + any permit",
                vec![tcp_deny.clone(), any_permit.clone()],
            ),
            ("ah permit", vec![ah_permit.clone()]),
            ("ah deny", vec![ah_deny.clone()]),
        ] {
            let state = parse_policy_state(default_policy, &rules, &zones);
            let v4 = evaluate_policy_result_l3_aware(
                &state,
                crate::test_zone_ids::TEST_LAN_ZONE_ID,
                crate::test_zone_ids::TEST_WAN_ZONE_ID,
                v4_src,
                v4_dst,
                51,
                0,
                0,
                None,
                128,
                false,
            );
            let v6 = evaluate_policy_result_l3_aware(
                &state,
                crate::test_zone_ids::TEST_LAN_ZONE_ID,
                crate::test_zone_ids::TEST_WAN_ZONE_ID,
                v6_src,
                v6_dst,
                v6_eff,
                0,
                0,
                None,
                128,
                false,
            );
            assert_eq!(
                v4.action, v6.action,
                "{label} (default {default_policy}): v4+AH={:?} must equal v6+AH={:?}",
                v4.action, v6.action,
            );
        }
    }
    // `ah` terms fire for v6-AH transit (not just parity with v4).
    let state = parse_policy_state("deny", &[ah_permit], &zones);
    let v6 = evaluate_policy_result_l3_aware(
        &state,
        crate::test_zone_ids::TEST_LAN_ZONE_ID,
        crate::test_zone_ids::TEST_WAN_ZONE_ID,
        v6_src,
        v6_dst,
        v6_eff,
        0,
        0,
        None,
        128,
        false,
    );
    assert_eq!(
        v6.action,
        PolicyAction::Permit,
        "`ah` permit must fire for v6-AH transit"
    );
}

/// #15742 round-5 LIVE shape regression: fw1 in split placement
/// (RG2@node1 / RG1@node0) has NO pref-5 forwarding default at all
/// (HA-filtered), only the pref-200 marked cluster discard, and the
/// WAN targets 172.16.80.200 / 2001:559:8585:80::200 are inside the
/// peer-owned WAN connected prefixes (suppressed from transit, kept
/// in connected_by_ifindex). The gateway of the would-be default is
/// therefore unattributable via any forwarding row; demotion must
/// fall back to the gateway's connected-prefix owner. Pre-fix,
/// select_source_ifindex_* returned the suppressing connected
/// ifindex only when a forwarding row existed, and with no sibling
/// the HA gate restored DiscardRoute — the live blackhole. This
/// cell uses the exact live destinations and no forwarding default.
/// FAIL-ON-REVERT: remove the gateway-owner fallback and this
/// resolves DiscardRoute instead of FabricRedirect.
#[test]
fn split_rg_live_shape_no_forwarding_default_fabric_redirects_15742() {
    let mut snapshot = nat_snapshot_with_fabric();
    // Live split node: no forwarding default survives HA filtering.
    snapshot
        .routes
        .retain(|r| r.destination != "0.0.0.0/0" && r.destination != "::/0");
    for iface in &mut snapshot.interfaces {
        if iface.name == "reth0.80" {
            iface.connected_rg_peer_owned = true;
        }
    }
    snapshot.routes.push(RouteSnapshot {
        reject: false,
        cluster_terminal: true,
        table: "inet.0".to_string(),
        family: "inet".to_string(),
        destination: "0.0.0.0/0".to_string(),
        next_hop_weights: vec![],
        next_hops: vec![],
        discard: true,
        next_table: String::new(),
        preference: 200,
        rule_priority: 0,
        mtu: 0, next_table_route: false });
    snapshot.routes.push(RouteSnapshot {
        reject: false,
        cluster_terminal: true,
        table: "inet6.0".to_string(),
        family: "inet6".to_string(),
        destination: "::/0".to_string(),
        next_hop_weights: vec![],
        next_hops: vec![],
        discard: true,
        next_table: String::new(),
        preference: 200,
        rule_priority: 0,
        mtu: 0, next_table_route: false });
    let state = build_forwarding_state(&snapshot);
    let now_secs = monotonic_nanos() / 1_000_000_000;
    let inactive = Arc::new(EpochArcSwap::from_pointee(BTreeMap::from([(
        1,
        inactive_ha_runtime(now_secs),
    )])));
    for dst in [
        IpAddr::V4(Ipv4Addr::new(172, 16, 80, 200)),
        IpAddr::V6(Ipv6Addr::new(0x2001, 0x559, 0x8585, 0x80, 0, 0, 0, 0x200)),
    ] {
        // #19171 re-base: the target is inside the peer-owned WAN prefix,
        // which now stays in transit. It answers Connected on that unit
        // (before: the cluster terminal, ClusterTerminalHAInactive), HA
        // demotes it to HAInactive, and the delivered outcome is the same
        // fabric redirect.
        let raw = lookup_forwarding_resolution(&state, dst).resolution;
        assert!(
            matches!(raw.disposition, ForwardingDisposition::ForwardCandidate | ForwardingDisposition::MissingNeighbor) && raw.egress_ifindex == 12,
            "live-shape lookup answers the peer-owned WAN unit for {dst}, got {raw:?}"
        );
        let blocked = enforce_ha_resolution(&state, &inactive, raw);
        assert_eq!(
            blocked.disposition,
            ForwardingDisposition::HAInactive,
            "live-shape demotion for {dst}, got {:?}",
            blocked.disposition
        );
        let redirected = redirect_via_fabric_if_needed(&state, blocked, 24, None);
        assert_eq!(
            redirected.disposition,
            ForwardingDisposition::FabricRedirect,
            "live-shape split target {dst} must fabric-redirect, got {:?}",
            redirected.disposition
        );
    }
}

/// #15917 (O-F4): the terminal fallback's connected-prefix attribution
/// must be scoped to the lookup's routing table and longest-prefix
/// selected, never the global first match in `connected_*_by_ifindex`
/// (a FastMap, so iteration order is hash order).
///
/// Fixture: the live split shape of the #15742 test above (no
/// forwarding default, only the marked cluster discard, WAN
/// `reth0.80`/RG1 peer-owned with 172.16.80.8/24 +
/// 2001:559:8585:80::8/64) PLUS an unrelated tenant interface
/// `reth2.0` (ifindex 31, zone `dmz2`, routing-instance `tenant-x`,
/// peer-owned RG3) carrying overlapping connected prefixes v4
/// 172.16.80.1/24 and v6 2001:559:8585:80::1/64. Default-table
/// lookups for 172.16.80.200 / 2001:559:8585:80::200 must attribute
/// to ifindex 12 (RG1) and fabric-redirect; pre-fix the global
/// `.find()` returns whichever ifindex the hash map yields first,
/// and when that is 31 the HA gate sees the wrong RG/zone and
/// restores DiscardRoute (or #15906's seed consumers read the wrong
/// zone/owner from the same stamp). Control: lookups IN
/// `tenant-x.inet.0` / `tenant-x.inet6.0` for the same destinations
/// attribute to ifindex 31 through the tenant table's own terminal.
/// FAIL-ON-REVERT: restore the global first-match scans and the
/// tenant control steals the peer-owned WAN attribution (observed:
/// source_ifindex 12 for the tenant-table lookup).
#[test]
fn terminal_attribution_table_scoped_lpm_15917() {
    use crate::{InterfaceSnapshot, ZoneSnapshot};
    let mut snapshot = nat_snapshot_with_fabric();
    snapshot
        .routes
        .retain(|r| r.destination != "0.0.0.0/0" && r.destination != "::/0");
    for iface in &mut snapshot.interfaces {
        if iface.name == "reth0.80" {
            iface.connected_rg_peer_owned = true;
        }
    }
    snapshot.zones.push(ZoneSnapshot {
        name: "dmz2".to_string(),
        id: 9,
        host_inbound_configured: true,
        host_inbound_system_services: vec!["any-service".to_string()],
        ..Default::default()
    });
    snapshot.interfaces.push(InterfaceSnapshot {
        name: "reth2.0".to_string(),
        zone: "dmz2".to_string(),
        routing_instance: "tenant-x".to_string(),
        linux_name: "ge-0-0-2".to_string(),
        ifindex: 31,
        redundancy_group: 3,
        connected_rg_peer_owned: true,
        hardware_addr: "02:bf:72:02:00:01".to_string(),
        addresses: vec![
            InterfaceAddressSnapshot {
                family: "inet".to_string(),
                address: "172.16.80.1/24".to_string(),
                scope: 0,
                ..Default::default()
            },
            InterfaceAddressSnapshot {
                family: "inet6".to_string(),
                address: "2001:559:8585:80::1/64".to_string(),
                scope: 0,
                ..Default::default()
            },
        ],
        ..Default::default()
    });
    for (table, family, destination) in [
        ("inet.0", "inet", "0.0.0.0/0"),
        ("inet6.0", "inet6", "::/0"),
        ("tenant-x.inet.0", "inet", "0.0.0.0/0"),
        ("tenant-x.inet6.0", "inet6", "::/0"),
    ] {
        snapshot.routes.push(RouteSnapshot {
            reject: false,
            cluster_terminal: true,
            table: table.to_string(),
            family: family.to_string(),
            destination: destination.to_string(),
            next_hop_weights: vec![],
            next_hops: vec![],
            discard: true,
            next_table: String::new(),
            preference: 200,
            rule_priority: 0,
            mtu: 0, next_table_route: false });
    }
    let state = build_forwarding_state(&snapshot);
    let now_secs = monotonic_nanos() / 1_000_000_000;
    let ha = Arc::new(EpochArcSwap::from_pointee(BTreeMap::from([
        (1, inactive_ha_runtime(now_secs)),
        (2, active_ha_runtime(now_secs)),
        (3, inactive_ha_runtime(now_secs)),
    ])));
    let dst4 = IpAddr::V4(Ipv4Addr::new(172, 16, 80, 200));
    let dst6 = IpAddr::V6(Ipv6Addr::new(0x2001, 0x559, 0x8585, 0x80, 0, 0, 0, 0x200));
    for dst in [dst4, dst6] {
        // #19171 re-base: the discriminator moves from the terminal's
        // `source_ifindex` to the Connected answer's `egress_ifindex`
        // (the peer-owned rows now stay in transit, table-scoped exactly
        // as before); HA gives HAInactive (before: ClusterTerminalHAInactive)
        // and the delivered fabric redirect is unchanged.
        let raw = lookup_forwarding_resolution(&state, dst).resolution;
        assert!(
            matches!(raw.disposition, ForwardingDisposition::ForwardCandidate | ForwardingDisposition::MissingNeighbor),
            "default-table lookup answers Connected for {dst}, got {raw:?}"
        );
        assert_eq!(
            raw.egress_ifindex, 12,
            "default-table answer for {dst} must be the table-local WAN ifindex 12, not the cross-VRF tenant ifindex 31"
        );
        let blocked = enforce_ha_resolution(&state, &ha, raw);
        assert_eq!(
            blocked.disposition,
            ForwardingDisposition::HAInactive,
            "peer-owned WAN egress demotes for {dst}"
        );
        let redirected = redirect_via_fabric_if_needed(&state, blocked, 24, None);
        assert_eq!(
            redirected.disposition,
            ForwardingDisposition::FabricRedirect,
            "default-table split target {dst} must fabric-redirect"
        );
    }
    let dyn_neighbors = Arc::new(ShardedNeighborMap::new());
    for (dst, table) in [(dst4, "tenant-x.inet.0"), (dst6, "tenant-x.inet6.0")] {
        let raw = lookup_forwarding_resolution_in_table_with_dynamic(
            &state,
            &dyn_neighbors,
            dst,
            Some(table),
        )
        .resolution;
        assert!(
            matches!(raw.disposition, ForwardingDisposition::ForwardCandidate | ForwardingDisposition::MissingNeighbor),
            "tenant-table lookup answers Connected for {dst} in {table}, got {raw:?}"
        );
        assert_eq!(
            raw.egress_ifindex, 31,
            "tenant-table answer for {dst} must be the tenant ifindex 31, not the default-table WAN ifindex 12"
        );
        let blocked = enforce_ha_resolution(&state, &ha, raw);
        assert_eq!(
            blocked.disposition,
            ForwardingDisposition::HAInactive,
            "peer-owned RG3 egress demotes for {dst}"
        );
        let redirected = redirect_via_fabric_if_needed(&state, blocked, 24, None);
        assert_eq!(
            redirected.disposition,
            ForwardingDisposition::FabricRedirect,
            "tenant-table split target {dst} must fabric-redirect"
        );
    }
}

/// #15917 (O-F4): same-table broad/narrow overlap — a narrow
/// peer-owned connected prefix must beat a broad peer-owned one by
/// longest-prefix, not by map/insertion order. Fixture (default
/// table): `reth0.80` (12, RG1 peer-owned) carries 172.16.80.8/24;
/// `reth3.0` (41, `dmz2`, RG3 peer-owned, transit suppressed)
/// carries the broad 172.16.0.9/16. Inside the /24 attribution must
/// be 12 (RG1 inactive -> redirect); inside only the /16 it must be
/// 41 (RG3 active here -> plain terminal drop). The source_ifindex
/// assertions are the discriminators.
#[test]
fn terminal_attribution_same_table_lpm_15917() {
    use crate::{InterfaceSnapshot, ZoneSnapshot};
    let mut snapshot = nat_snapshot_with_fabric();
    snapshot
        .routes
        .retain(|r| r.destination != "0.0.0.0/0" && r.destination != "::/0");
    for iface in &mut snapshot.interfaces {
        if iface.name == "reth0.80" {
            iface.connected_rg_peer_owned = true;
        }
    }
    snapshot.zones.push(ZoneSnapshot {
        name: "dmz2".to_string(),
        id: 9,
        host_inbound_configured: true,
        host_inbound_system_services: vec!["any-service".to_string()],
        ..Default::default()
    });
    snapshot.interfaces.push(InterfaceSnapshot {
        name: "reth3.0".to_string(),
        zone: "dmz2".to_string(),
        linux_name: "ge-0-0-3".to_string(),
        ifindex: 41,
        redundancy_group: 3,
        connected_rg_peer_owned: true,
        hardware_addr: "02:bf:72:03:00:01".to_string(),
        addresses: vec![InterfaceAddressSnapshot {
            family: "inet".to_string(),
            address: "172.16.0.9/16".to_string(),
            scope: 0,
            ..Default::default()
        }],
        ..Default::default()
    });
    snapshot.routes.push(RouteSnapshot {
        reject: false,
        cluster_terminal: true,
        table: "inet.0".to_string(),
        family: "inet".to_string(),
        destination: "0.0.0.0/0".to_string(),
        next_hop_weights: vec![],
        next_hops: vec![],
        discard: true,
        next_table: String::new(),
        preference: 200,
        rule_priority: 0,
        mtu: 0, next_table_route: false });
    let state = build_forwarding_state(&snapshot);
    let now_secs = monotonic_nanos() / 1_000_000_000;
    let ha = Arc::new(EpochArcSwap::from_pointee(BTreeMap::from([
        (1, inactive_ha_runtime(now_secs)),
        (3, active_ha_runtime(now_secs)),
    ])));
    let narrow_dst = IpAddr::V4(Ipv4Addr::new(172, 16, 80, 200));
    // #19171 re-base: both prefixes now stay in transit, so LPM itself
    // picks the narrow /24 (the discriminator moves from the terminal's
    // `source_ifindex` to the Connected answer's `egress_ifindex`).
    let raw = lookup_forwarding_resolution(&state, narrow_dst).resolution;
    assert!(matches!(raw.disposition, ForwardingDisposition::ForwardCandidate | ForwardingDisposition::MissingNeighbor), "narrow target answers Connected, got {raw:?}");
    assert_eq!(
        raw.egress_ifindex, 12,
        "the narrow /24 must beat the broad /16"
    );
    let blocked = enforce_ha_resolution(&state, &ha, raw);
    assert_eq!(
        redirect_via_fabric_if_needed(&state, blocked, 24, None).disposition,
        ForwardingDisposition::FabricRedirect,
        "narrow peer-owned target must fabric-redirect"
    );
    let broad_dst = IpAddr::V4(Ipv4Addr::new(172, 16, 90, 200));
    let raw = lookup_forwarding_resolution(&state, broad_dst).resolution;
    assert!(matches!(raw.disposition, ForwardingDisposition::ForwardCandidate | ForwardingDisposition::MissingNeighbor), "broad-only target answers Connected, got {raw:?}");
    assert_eq!(
        raw.egress_ifindex, 41,
        "broad-only answer must be the /16 interface"
    );
    // #19171 re-base, a behaviour change: the fixture marks RG3's /16
    // peer-owned while HA says RG3 is ACTIVE here, the FIB-lags-HA state.
    // Before, the withheld /16 left only the terminal, a plain drop. Now
    // the row is present and HA judges it live: RG3 is active, so this
    // node forwards on its own interface.
    let blocked = enforce_ha_resolution(&state, &ha, raw);
    assert!(
        matches!(blocked.disposition, ForwardingDisposition::ForwardCandidate | ForwardingDisposition::MissingNeighbor)
            && blocked.egress_ifindex == 41,
        "a locally active RG3 forwards on its own /16 interface, got {blocked:?}"
    );
}

/// #15917 (O-F4): gateway-owner fallback scoping. With a forwarding
/// default whose bare gateway is covered by connected prefixes in
/// TWO tables, the gateway's owner must be the one in the lookup's
/// table. Fixture: forwarding defaults (pref 5) via 172.16.80.1 /
/// 2001:559:8585:80::1 with no live member (mirrors the #15742
/// gateway test above), marked cluster terminals at pref 200, WAN
/// peer-owned, plus the tenant interface (9, `tenant-x`, RG3
/// peer-owned) covering the same gateway prefixes. Off-link
/// destinations 8.8.8.8 / 2001:4860:4860::8888 in the default table
/// must attribute via the gateway to ifindex 12 — never 9.
/// #18517: the gateway now binds that owner at FIB build (the
/// forwarding row is selected, not the terminal); the table scoping
/// is asserted on the bound egress. The tenant ifindex (9) is BELOW the
/// WAN's (12): both prefixes are /24, so a lookup that lost its table
/// scope would tie-break to the lower ifindex and pick the tenant.
#[test]
fn terminal_gateway_owner_table_scoped_15917() {
    use crate::{InterfaceSnapshot, ZoneSnapshot};
    let mut snapshot = nat_snapshot_with_fabric();
    for route in &mut snapshot.routes {
        route.preference = 5;
    }
    for route in &mut snapshot.routes {
        for nh in &mut route.next_hops {
            if nh.starts_with("172.16.80.1") {
                *nh = "172.16.80.1".to_string();
            } else if nh.starts_with("2001:559:8585:80::1") {
                *nh = "2001:559:8585:80::1".to_string();
            }
        }
    }
    for iface in &mut snapshot.interfaces {
        if iface.name == "reth0.80" {
            iface.connected_rg_peer_owned = true;
        }
    }
    snapshot.zones.push(ZoneSnapshot {
        name: "dmz2".to_string(),
        id: 9,
        host_inbound_configured: true,
        host_inbound_system_services: vec!["any-service".to_string()],
        ..Default::default()
    });
    snapshot.interfaces.push(InterfaceSnapshot {
        name: "reth2.0".to_string(),
        zone: "dmz2".to_string(),
        routing_instance: "tenant-x".to_string(),
        linux_name: "ge-0-0-2".to_string(),
        ifindex: 9,
        redundancy_group: 3,
        connected_rg_peer_owned: true,
        hardware_addr: "02:bf:72:02:00:01".to_string(),
        addresses: vec![
            InterfaceAddressSnapshot {
                family: "inet".to_string(),
                address: "172.16.80.1/24".to_string(),
                scope: 0,
                ..Default::default()
            },
            InterfaceAddressSnapshot {
                family: "inet6".to_string(),
                address: "2001:559:8585:80::1/64".to_string(),
                scope: 0,
                ..Default::default()
            },
        ],
        ..Default::default()
    });
    snapshot.routes.push(RouteSnapshot {
        reject: false,
        cluster_terminal: true,
        table: "inet.0".to_string(),
        family: "inet".to_string(),
        destination: "0.0.0.0/0".to_string(),
        next_hop_weights: vec![],
        next_hops: vec![],
        discard: true,
        next_table: String::new(),
        preference: 200,
        rule_priority: 0,
        mtu: 0, next_table_route: false });
    snapshot.routes.push(RouteSnapshot {
        reject: false,
        cluster_terminal: true,
        table: "inet6.0".to_string(),
        family: "inet6".to_string(),
        destination: "::/0".to_string(),
        next_hop_weights: vec![],
        next_hops: vec![],
        discard: true,
        next_table: String::new(),
        preference: 200,
        rule_priority: 0,
        mtu: 0, next_table_route: false });
    let state = build_forwarding_state(&snapshot);
    let now_secs = monotonic_nanos() / 1_000_000_000;
    let ha = Arc::new(EpochArcSwap::from_pointee(BTreeMap::from([
        (1, inactive_ha_runtime(now_secs)),
        (3, inactive_ha_runtime(now_secs)),
    ])));
    for dst in [
        IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
        IpAddr::V6(Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888)),
    ] {
        // #18517 / #19171 Stage B: the bare gateway binds its peer-owned owner
        // at FIB build directly through `infer_connected_route_target_*` (row-
        // table scoped over `connected_v4/v6`), so the forwarding row is
        // selected and the scoping property moves to the bound egress. The
        // gateway-owner arm itself is pinned by
        // `terminal_gateway_owner_reached_by_out_of_table_explicit_member_18517`.
        let raw = lookup_forwarding_resolution(&state, dst).resolution;
        assert_eq!(
            raw.egress_ifindex, 12,
            "the gateway owner for {dst} must be the default-table WAN ifindex 12, not the cross-VRF tenant ifindex 9: {raw:?}"
        );
        let blocked = enforce_ha_resolution(&state, &ha, raw);
        assert_eq!(
            blocked.disposition,
            ForwardingDisposition::HAInactive,
            "the peer-owned gateway owner must demote {dst}"
        );
        assert_eq!(
            redirect_via_fabric_if_needed(&state, blocked, 24, None).disposition,
            ForwardingDisposition::FabricRedirect,
            "off-link split target {dst} must fabric-redirect via its gateway owner"
        );
    }
}

/// #15917 fold (triple-review): equal-length same-table tie. Two
/// interfaces in the SAME (default) table carry the SAME connected
/// prefix; attribution must pick the lowest ifindex
/// deterministically (the #10645 `.min()` precedent), never
/// FastMap iteration order.
///
/// HA-consistent fixture: whether an interface's connected transit
/// is suppressed is decided by the Go-side peer-owned marking
/// (`connected_rg_peer_owned`), which mirrors live RG ownership —
/// so RG state and marking move together here exactly as they do
/// on a real node. Both candidates are RETHs in the default table:
/// `reth0.80` (ifindex 42, RG1) with 172.16.80.8/24 and an added
/// `reth9.80` (ifindex 17, RG3) with the SAME 172.16.80.9/24
/// network. The added interface is inserted LAST (snapshot order)
/// and has the LOWER ifindex, so insertion order and the required
/// answer disagree; hash order is unspecified. With RG1 peer-owned
/// (suppressed) and RG3 active (also suppressed is wrong for an
/// active RG — see below), the lookup must still reach the
/// terminal row and stamp source_ifindex 17.
///
/// Marking detail: an ACTIVE RG's connected prefixes are NOT
/// suppressed on a real node (the owner forwards locally), which
/// would resolve 172.16.80.200 via the connected route, not the
/// terminal. To exercise the terminal tie, both rows carry the
/// peer-owned marking the Go builder would emit when BOTH RGs are
/// peer-owned — e.g. mid-failover on the node that owns neither —
/// and the HA map marks both inactive. The discriminator is then
/// purely `source_ifindex`: pre-fold (strict `>`) the winner was
/// whichever ifindex the hash map yielded first.
#[test]
fn terminal_attribution_equal_prefix_tie_lowest_ifindex_15917() {
    use crate::{InterfaceSnapshot, ZoneSnapshot};
    let mut snapshot = nat_snapshot_with_fabric();
    snapshot
        .routes
        .retain(|r| r.destination != "0.0.0.0/0" && r.destination != "::/0");
    // Move the base WAN unit to ifindex 42 / RG1 (peer-owned) so
    // the added same-prefix interface can hold the lower ifindex.
    for iface in &mut snapshot.interfaces {
        if iface.name == "reth0.80" {
            iface.ifindex = 42;
            iface.connected_rg_peer_owned = true;
        }
        // Keep the fabric/neighbor rows coherent with the renumber:
        // neighbors key on the snapshot ifindex.
    }
    for neighbor in &mut snapshot.neighbors {
        if neighbor.ifindex == 12 {
            neighbor.ifindex = 42;
        }
    }
    snapshot.zones.push(ZoneSnapshot {
        name: "dmz2".to_string(),
        id: 9,
        host_inbound_configured: true,
        host_inbound_system_services: vec!["any-service".to_string()],
        ..Default::default()
    });
    // Same default table, SAME /24 network, LOWER ifindex (17),
    // inserted last. RG3, peer-owned marking like the WAN's.
    snapshot.interfaces.push(InterfaceSnapshot {
        name: "reth9.80".to_string(),
        zone: "dmz2".to_string(),
        linux_name: "ge-0-0-9.80".to_string(),
        ifindex: 17,
        redundancy_group: 3,
        connected_rg_peer_owned: true,
        hardware_addr: "02:bf:72:09:80:09".to_string(),
        addresses: vec![InterfaceAddressSnapshot {
            family: "inet".to_string(),
            address: "172.16.80.9/24".to_string(),
            scope: 0,
            ..Default::default()
        }],
        ..Default::default()
    });
    snapshot.routes.push(RouteSnapshot {
        reject: false,
        cluster_terminal: true,
        table: "inet.0".to_string(),
        family: "inet".to_string(),
        destination: "0.0.0.0/0".to_string(),
        next_hop_weights: vec![],
        next_hops: vec![],
        discard: true,
        next_table: String::new(),
        preference: 200,
        rule_priority: 0,
        mtu: 0, next_table_route: false });
    let state = build_forwarding_state(&snapshot);
    let now_secs = monotonic_nanos() / 1_000_000_000;
    // Both candidate RGs peer-owned, mirroring the markings above.
    let ha = Arc::new(EpochArcSwap::from_pointee(BTreeMap::from([
        (1, inactive_ha_runtime(now_secs)),
        (3, inactive_ha_runtime(now_secs)),
    ])));
    let dst = IpAddr::V4(Ipv4Addr::new(172, 16, 80, 200));
    // #19171 re-base: both equal-length rows now stay in transit, and the
    // transit sort breaks the tie to the LOWEST ifindex (the #17053
    // canonical rule, now applied to transit too). The discriminator moves
    // from the terminal's `source_ifindex` to the answer's `egress_ifindex`.
    let raw = lookup_forwarding_resolution(&state, dst).resolution;
    assert!(matches!(raw.disposition, ForwardingDisposition::ForwardCandidate | ForwardingDisposition::MissingNeighbor), "tie lookup answers Connected, got {raw:?}");
    assert_eq!(
        raw.egress_ifindex, 17,
        "equal-length same-table tie must pick the lowest ifindex (17), not hash/insertion order"
    );
    let blocked = enforce_ha_resolution(&state, &ha, raw);
    assert_eq!(
        blocked.disposition,
        ForwardingDisposition::HAInactive,
        "tie winner is peer-owned, so HA demotes it"
    );
    assert_eq!(
        redirect_via_fabric_if_needed(&state, blocked, 42, None).disposition,
        ForwardingDisposition::FabricRedirect,
        "tie-winner peer-owned target must fabric-redirect"
    );
}

#[test]
fn peer_owned_vip_local_delivery_gets_ifindex_15950() {
    let mut snapshot = nat_snapshot();
    for iface in &mut snapshot.interfaces {
        if iface.name == "reth1.0" {
            iface.connected_rg_peer_owned = true;
        }
    }
    let state = build_forwarding_state(&snapshot);
    // #19171 re-base: the premise was that the peer-owned row is absent from
    // transit, so `local_ifindex` could come only from the by-ifindex
    // fallback. The row now stays in transit; the property (the VIP
    // attributes to its interface, and HA gates its local delivery) is
    // unchanged, and is pinned below.
    assert!(
        state
            .connected_v4
            .iter()
            .any(|e| e.host == Ipv4Addr::new(10, 0, 61, 1) && e.ifindex == 24)
            && state
                .connected_v4_peer_owned
                .iter()
                .any(|e| e.host == Ipv4Addr::new(10, 0, 61, 1)),
        "#19171: the peer-owned row stays in transit, marked"
    );
    let res =
        lookup_forwarding_resolution(&state, IpAddr::V4(Ipv4Addr::new(10, 0, 61, 1))).resolution;
    assert_eq!(
        res.disposition,
        ForwardingDisposition::LocalDelivery,
        "got {res:?}"
    );
    assert_eq!(
        res.local_ifindex, 24,
        "peer-owned VIP must attribute to its interface, not 0"
    );
    let now_secs = monotonic_nanos() / 1_000_000_000;
    let ha = Arc::new(EpochArcSwap::from_pointee(BTreeMap::from([
        (2, inactive_ha_runtime(now_secs)),
        (1, active_ha_runtime(now_secs)),
    ])));
    let enforced = enforce_ha_resolution(&state, &ha, res);
    assert_ne!(
        enforced.disposition,
        ForwardingDisposition::LocalDelivery,
        "peer-owned local delivery must be HA-gated, got {enforced:?}"
    );
    let res6 =
        lookup_forwarding_resolution(&state, IpAddr::V6("2001:559:8585:ef00::1".parse().unwrap()))
            .resolution;
    assert_eq!(
        res6.disposition,
        ForwardingDisposition::LocalDelivery,
        "got {res6:?}"
    );
    assert_eq!(res6.local_ifindex, 24);
    assert!(
        state.connected_v4.iter().any(|e| e.ifindex == 24),
        "#19171: the peer-owned row stays in transit"
    );
}

#[test]
fn local_miss_publishes_to_shared_15950() {
    // Reuse existing helper test shape via nat_snapshot state
    let mut sessions = SessionTable::new();
    let shared_sessions = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
    let shared_nat_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_forward_wire_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_owner_rg_indexes = SharedSessionOwnerRgIndexes::default();
    let state = build_forwarding_state(&nat_snapshot());
    let key = SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        src_ip: "172.16.80.8".parse().unwrap(),
        dst_ip: "172.16.80.200".parse().unwrap(),
        src_port: 40278,
        dst_port: 5201,
        discriminator: Default::default(),
        routing_domain: 0,
    };
    let decision = SessionDecision {
        resolution: ingress_interface_local_resolution_on_session_miss(
            &state, 11, 80, key.src_ip, PROTO_TCP,
        )
        .expect("local"),
        nat: NatDecision::default(),
        install_table_domain: 0,
        install_table_check: 0,
    };
    // ingress helper may return wan iface resolution; use generic metadata
    let metadata = SessionMetadata { peer_egress_ifindex: None, forward_wire_alias_origin: false, ingress_zone: TEST_LAN_ZONE_ID, egress_zone: TEST_WAN_ZONE_ID, ingress_zone_check: 0, egress_zone_check: 0, ingress_ifindex: 0, ingress_vlan_id: 0, forward_ingress_vlan_id: None, owner_rg_id: 0, fabric_ingress: false, is_reverse: false, nat64_reverse: None, log_session_init: false, log_session_close: false, policy_id: 0, inactivity_timeout_ns: None, policy_counter_idx: 0, policy_counter: None, nat_scope_ifindex: None };
    assert!(install_helper_local_session_on_miss(&mut sessions, SteeringMap::unshared_for_test(-1), &shared_sessions, &shared_nat_sessions, &shared_forward_wire_sessions, &shared_owner_rg_indexes, &key, decision, metadata, SessionOrigin::LocalMiss, 1_000_000, PROTO_TCP, 0x10, false, false));
    let shared = shared_sessions.lock().unwrap();
    let entry = shared
        .get(&key)
        .expect("LocalMiss must be published to shared_sessions (#15950)");
    assert_eq!(entry.origin, SessionOrigin::LocalMiss);
    assert_eq!(entry.session_id, sessions.session_id_for(&key));
    assert_ne!(entry.session_id, 0);
}

#[test]
fn helper_fabric_punt_seed_stays_out_of_shared_15950() {
    let mut sessions = SessionTable::new();
    let shared_sessions = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
    let shared_nat_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_forward_wire_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_owner_rg_indexes = SharedSessionOwnerRgIndexes::default();
    let state = build_forwarding_state(&nat_snapshot());
    let key = SessionKey { addr_family: libc::AF_INET as u8, protocol: PROTO_TCP, src_ip: "172.16.80.8".parse().unwrap(), dst_ip: "172.16.80.200".parse().unwrap(), src_port: 40279, dst_port: 5201, discriminator: Default::default(), routing_domain: 0 };
    let decision = SessionDecision { resolution: ingress_interface_local_resolution_on_session_miss(&state, 11, 80, key.src_ip, PROTO_TCP).expect("local"), nat: NatDecision::default(), install_table_domain: 0, install_table_check: 0 };
    let metadata = SessionMetadata { peer_egress_ifindex: None, forward_wire_alias_origin: false, ingress_zone: TEST_LAN_ZONE_ID, egress_zone: TEST_WAN_ZONE_ID, ingress_zone_check: 0, egress_zone_check: 0, ingress_ifindex: 0, ingress_vlan_id: 0, forward_ingress_vlan_id: None, owner_rg_id: 0, fabric_ingress: false, is_reverse: false, nat64_reverse: None, log_session_init: false, log_session_close: false, policy_id: 0, inactivity_timeout_ns: None, policy_counter_idx: 0, policy_counter: None, nat_scope_ifindex: None };
    assert!(install_helper_local_session_on_miss(&mut sessions, SteeringMap::unshared_for_test(-1), &shared_sessions, &shared_nat_sessions, &shared_forward_wire_sessions, &shared_owner_rg_indexes, &key, decision, metadata, SessionOrigin::FabricPuntSeed, 1_000_000, PROTO_TCP, 0x10, false, false));
    assert!(shared_sessions.lock().unwrap().get(&key).is_none(), "FabricPuntSeed must never become shared authority");
}

#[test]
fn nat_only_vip_in_connected_subnet_keeps_ifindex0_15966r() {
    // NAT-only external inside a configured interface's /24 must NOT acquire
    // that interface's ifindex (configured_iface gate discriminator).
    let mut snapshot = nat_snapshot();
    snapshot.static_nat_rules = vec![crate::StaticNATRuleSnapshot {
        name: "web-in-subnet".to_string(),
        from_routing_instance: String::new(),
        external_ip: "172.16.80.99".to_string(),
        internal_ip: "10.0.61.99".to_string(),
        ..Default::default()
    }];
    let state = build_forwarding_state(&snapshot);
    assert!(state.local_v4.contains(&Ipv4Addr::new(172, 16, 80, 99)));
    assert!(
        !state
            .configured_iface_v4
            .contains(&Ipv4Addr::new(172, 16, 80, 99))
    );
    let neighbors = Arc::new(ShardedNeighborMap::new());
    let r = lookup_forwarding_resolution_in_table_with_dynamic(
        &state,
        &neighbors,
        IpAddr::V4(Ipv4Addr::new(172, 16, 80, 99)),
        Some("inet.0"),
    )
    .resolution;
    assert_eq!(r.disposition, ForwardingDisposition::LocalDelivery);
    assert_eq!(
        r.local_ifindex, 0,
        "NAT-only VIP in a connected subnet must keep ifindex 0"
    );
}

#[test]
fn unknown_flags_never_cache_local_delivery_16007() {
    let state = build_forwarding_state(&nat_snapshot());
    let resolution = interface_nat_local_resolution_on_session_miss(
        &state,
        "172.16.80.8".parse().expect("v4"),
        PROTO_TCP,
        None,
    )
    .expect("tcp nat local delivery");
    // A stamped SYN with unknown flags is not a proven SYN.
    assert!(!should_cache_local_delivery_session_on_miss(
        &state,
        "172.16.80.8".parse().expect("v4"),
        resolution,
        PROTO_TCP,
        0x02,
        true,
    ));
    // Control: proven SYN still caches.
    assert!(should_cache_local_delivery_session_on_miss(
        &state,
        "172.16.80.8".parse().expect("v4"),
        resolution,
        PROTO_TCP,
        0x02,
        false,
    ));
    // Non-TCP unaffected by unknown (gate is TCP-only).
    assert!(should_cache_local_delivery_session_on_miss(
        &state,
        "172.16.80.8".parse().expect("v4"),
        resolution,
        17,
        0,
        true,
    ));
}

/// #16270 (option b): republication ordering cell. Post-activation
/// the helper FIB holds the republished connected /24 (RG1 locally
/// owned, `connected_rg_peer_owned=false`) AND the pref-200
/// cluster-terminal. A lookup for the on-link WAN target
/// 172.16.80.200 must return the ForwardCandidate WAN egress (12),
/// never the demoted DiscardRoute: the connected row is longer
/// than the terminal's /0, so LPM already prefers it — this cell
/// pins that the republished state forwards directly and that HA
/// enforcement (RG1 active) keeps it a ForwardCandidate.
///
/// RED-on-revert: suppress the connected row (peer-owned marking)
/// and the same lookup surfaces ClusterTerminalHAInactive; demote
/// RG1 in the HA map and it becomes DiscardRoute.
#[test]
fn republication_ordering_connected_wins_16270() {
    let mut snapshot = nat_snapshot_with_fabric();
    for route in &mut snapshot.routes {
        route.preference = 5;
    }
    snapshot.routes.push(RouteSnapshot {
        reject: false,
        cluster_terminal: true,
        table: "inet.0".to_string(),
        family: "inet".to_string(),
        destination: "0.0.0.0/0".to_string(),
        next_hop_weights: vec![],
        next_hops: vec![],
        discard: true,
        next_table: String::new(),
        preference: 200,
        rule_priority: 0,
        mtu: 0, next_table_route: false });
    let now_secs = monotonic_nanos() / 1_000_000_000;
    // The on-link WAN target needs a neighbor row, exactly as the
    // live kernel table holds it (#15742 live-shape precedent).
    snapshot.neighbors.push(NeighborSnapshot {
        interface: "ge-0-0-0.80".to_string(),
        ifindex: 12,
        family: "inet".to_string(),
        ip: "172.16.80.200".to_string(),
        mac: "00:11:22:33:44:66".to_string(),
        state: "reachable".to_string(),
        router: false,
        link_local: false,
        ..Default::default()
    });
    let state = build_forwarding_state(&snapshot);
    let active = Arc::new(EpochArcSwap::from_pointee(BTreeMap::from([(
        1,
        active_ha_runtime(now_secs),
    )])));
    let dst = IpAddr::V4(Ipv4Addr::new(172, 16, 80, 200));
    let raw = lookup_forwarding_resolution(&state, dst).resolution;
    assert_eq!(
        raw.disposition,
        ForwardingDisposition::ForwardCandidate,
        "post-activation lookup must forward via the connected WAN row, got {:?}",
        raw.disposition
    );
    assert_eq!(raw.egress_ifindex, 12);
    let enforced = enforce_ha_resolution(&state, &active, raw);
    assert_eq!(
        enforced.disposition,
        ForwardingDisposition::ForwardCandidate,
        "locally-active RG1 must keep the connected ForwardCandidate, got {:?}",
        enforced.disposition
    );
    assert_eq!(enforced.egress_ifindex, 12);
}

/// #16270 (option b) + #16217 (fold B3): the connected-win for a
/// non-cluster terminal. Fixture: an operator discard at
/// 172.16.80.0/25 (LONGER than the connected /24) covering the
/// target, so `select_v4_route` returns the terminal, not the
/// connected row. The win fires only when republication debt is
/// outstanding FOR THE COVERING PREFIX: a cluster-terminal exists
/// in the table AND the covering connected prefix is suppressed
/// from `connected_v4` transit (peer-owned). The MIXED cell
/// (cluster-terminal present for OTHER prefixes, but the covering
/// /24 settled locally in transit) must keep the operator discard —
/// the pre-fold table-wide guard forwarded exactly there.
///
/// RED-on-revert: dropping the prefix-debt tie makes the mixed cell
/// forward (fail-open on an operator discard); dropping the
/// cluster-terminal arm makes the owed cell drop.
#[test]
fn connected_beats_operator_discard_only_when_cluster_terminal_present_16270() {
    let build = |with_cluster: bool, cover_peer_owned: bool| {
        let mut snapshot = nat_snapshot_with_fabric();
        snapshot.routes.retain(|r| r.destination != "0.0.0.0/0");
        snapshot.routes.push(RouteSnapshot {
            reject: false,
            cluster_terminal: false,
            table: "inet.0".to_string(),
            family: "inet".to_string(),
            destination: "172.16.80.0/25".to_string(),
            next_hop_weights: vec![],
            next_hops: vec![],
            discard: true,
            next_table: String::new(),
            preference: 200,
            rule_priority: 0,
            mtu: 0, next_table_route: false });
        if with_cluster {
            snapshot.routes.push(RouteSnapshot {
                reject: false,
                cluster_terminal: true,
                table: "inet.0".to_string(),
                family: "inet".to_string(),
                destination: "0.0.0.0/0".to_string(),
                next_hop_weights: vec![],
                next_hops: vec![],
                discard: true,
                next_table: String::new(),
                preference: 200,
                rule_priority: 0,
                mtu: 0, next_table_route: false });
        }
        if cover_peer_owned {
            // Suppress the covering /24 from transit: it survives only
            // in `connected_v4_by_ifindex` (debt outstanding for IT).
            for iface in &mut snapshot.interfaces {
                if iface.name == "reth0.80" {
                    iface.connected_rg_peer_owned = true;
                }
            }
        }
        snapshot.neighbors.push(NeighborSnapshot {
            interface: "ge-0-0-0.80".to_string(),
            ifindex: 12,
            family: "inet".to_string(),
            ip: "172.16.80.100".to_string(),
            mac: "00:11:22:33:44:66".to_string(),
            state: "reachable".to_string(),
            router: false,
            link_local: false,
            ..Default::default()
        });
        build_forwarding_state(&snapshot)
    };
    let dst = IpAddr::V4(Ipv4Addr::new(172, 16, 80, 100));
    // Owed for the covering prefix: connected /24 beats the discard.
    // #19171 re-base: the "owed" shape (a covering peer-owned prefix
    // SUPPRESSED from transit while a cluster terminal exists) no longer
    // arises. The peer-owned /24 stays in transit, so longest-prefix match
    // decides: the more specific /25 operator discard stands, exactly as on
    // the settled table and the control below. Before, #16270's
    // connected-win let the /24 beat it (ForwardCandidate on 12). That arm
    // now never fires (a #19171 Stage B deletion).
    let owed = build(true, true);
    let raw = lookup_forwarding_resolution(&owed, dst).resolution;
    assert_eq!(
        raw.disposition,
        ForwardingDisposition::DiscardRoute,
        "#19171: the more specific /25 operator discard stands over the peer-owned /24, got {:?}",
        raw.disposition
    );
    // Mixed/settled table: cluster-terminal present, covering prefix
    // settled locally (in transit) — operator discard must stand.
    let settled = build(true, false);
    let raw = lookup_forwarding_resolution(&settled, dst).resolution;
    assert_eq!(
        raw.disposition,
        ForwardingDisposition::DiscardRoute,
        "mixed table (settled covering prefix, cluster-terminal elsewhere): operator discard must stay a drop, got {:?}",
        raw.disposition
    );
    // No cluster-terminal at all: discard stands (pre-existing arm).
    let control = build(false, true);
    let raw = lookup_forwarding_resolution(&control, dst).resolution;
    assert_eq!(
        raw.disposition,
        ForwardingDisposition::DiscardRoute,
        "no cluster-terminal: operator discard must stay a drop, got {:?}",
        raw.disposition
    );
}
