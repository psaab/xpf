use super::tests_support::build_txn_tcp_syn_frame_v4;
use super::*;
use crate::afxdp::types::{GRE_HA_TAKEOVER_SEQ_HEADROOM, GreSequenceState};
use crate::nat::NatCounterStore;
use crate::{InterfaceAddressSnapshot, TunnelEndpointSnapshot};
use std::net::{IpAddr, Ipv4Addr};

fn gre_seq_snapshot(
    tunnel_id: u16,
    redundancy_group: i32,
    link_up: Option<bool>,
) -> ConfigSnapshot {
    ConfigSnapshot {
        zones: vec![
            ZoneSnapshot {
                name: "wan".to_string(),
                id: 1,
                ..Default::default()
            },
            ZoneSnapshot {
                name: "vpn".to_string(),
                id: 2,
                ..Default::default()
            },
        ],
        interfaces: vec![
            InterfaceSnapshot {
                name: "ge-0/0/0.0".to_string(),
                is_unit: Some(true),
                zone: "wan".to_string(),
                egress_zone: "wan".to_string(),
                linux_name: "ge-0-0-0".to_string(),
                ifindex: 10,
                mtu: 1500,
                redundancy_group,
                hardware_addr: "02:00:00:00:00:10".to_string(),
                addresses: vec![InterfaceAddressSnapshot {
                    family: "inet".to_string(),
                    address: "192.0.2.1/24".to_string(),
                    ..Default::default()
                }],
                ..Default::default()
            },
            InterfaceSnapshot {
                name: "gr-0/0/0.0".to_string(),
                is_unit: Some(true),
                zone: "vpn".to_string(),
                egress_zone: "vpn".to_string(),
                linux_name: "gr-0-0-0".to_string(),
                ifindex: 50,
                mtu: 1400,
                redundancy_group,
                link_up,
                tunnel: true,
                tunnel_mode: "gre".to_string(),
                addresses: vec![InterfaceAddressSnapshot {
                    family: "inet".to_string(),
                    address: "10.255.0.1/30".to_string(),
                    ..Default::default()
                }],
                ..Default::default()
            },
        ],
        tunnel_endpoints: vec![TunnelEndpointSnapshot {
            id: tunnel_id,
            interface: "gr-0/0/0.0".to_string(),
            linux_name: "gr-0-0-0".to_string(),
            ifindex: 50,
            zone: "vpn".to_string(),
            redundancy_group,
            mtu: 1400,
            mode: "gre".to_string(),
            outer_family: "inet".to_string(),
            source: "192.0.2.1".to_string(),
            destination: "192.0.2.2".to_string(),
            key: 0x1234_5678,
            ttl: 64,
            transport_table: "inet.0".to_string(),
            sequence_numbers: true,
            link_up,
            ..Default::default()
        }],
        ..Default::default()
    }
}

fn encap_one_wire_seq(state: &ForwardingState, tunnel_id: u16) -> u32 {
    let inner_frame = build_txn_tcp_syn_frame_v4(
        Ipv4Addr::new(10, 1, 1, 1),
        Ipv4Addr::new(10, 2, 2, 2),
        12345,
        80,
        crate::tcp_flags::TCP_SYN,
        [0x02, 0, 0, 0, 0, 0x50],
    );
    let inner_l3 = 14usize;
    let inner_meta = UserspaceDpMeta {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        l3_offset: inner_l3 as u16,
        l4_offset: (inner_l3 + 20) as u16,
        pkt_len: inner_frame.len() as u16,
        ..Default::default()
    };
    let decision = SessionDecision {
        resolution: ForwardingResolution {
            disposition: ForwardingDisposition::ForwardCandidate,
            local_ifindex: 0,
            egress_ifindex: 50,
            tx_ifindex: 10,
            tunnel_endpoint_id: tunnel_id,
            next_hop: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2))),
            neighbor_mac: Some([0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0xee]),
            src_mac: Some([0x02, 0x00, 0x00, 0x00, 0x00, 0x10]),
            tx_vlan_id: 0,
            source_ifindex: 0,
            route_mtu: 0,
            transport_route_mtu: 1500,
            outer_egress_ifindex: 10,
        },
        nat: NatDecision::default(),
        install_table_domain: 0,
        install_table_check: 0,
    };
    let out = crate::afxdp::gre::encapsulate_native_gre_frame(
        &inner_frame,
        inner_meta,
        &decision,
        state,
    )
    .expect("GRE encap with sequence numbers must succeed");
    let gre_start = 14 + 20;
    u32::from_be_bytes(out[gre_start + 8..gre_start + 12].try_into().unwrap())
}

/// #20100: a tunnel link-down/up flap or tunnel-ID renumber across config
/// reloads must NOT reset RFC 2890 TX sequence numbers to 0 (which causes a
/// strict Linux `ip_gre` `iseq` receiver to drop every packet until catch-up).
#[test]
fn gre_seq_survives_tunnel_link_flap_and_id_renumber_20100() {
    assert!(
        GreSequenceState::rx_offset_bytes() >= 64,
        "GreSequenceState TX and RX atomics must remain on separate 64-byte cache lines"
    );

    let remote_peer_rx = GreSequenceState::new();
    let policy_counters = PolicyCounterStore::default();
    let nat_counters = NatCounterStore::default();

    let snap_up = gre_seq_snapshot(1, 0, Some(true));
    let state0 = build_forwarding_state_with_policy_counters_previous_and_dynamic(
        &snap_up,
        &policy_counters,
        &nat_counters,
        None,
        None,
    )
    .expect("initial state");

    // Emit 128 packets on the live tunnel into the strict RFC 2890 receiver.
    for expected in 0u32..128 {
        let seq = encap_one_wire_seq(&state0, 1);
        assert_eq!(seq, expected);
        assert!(remote_peer_rx.accept_rx_seq(seq));
    }

    // Tunnel flaps link-down (egress_link_down contains logical_ifindex 50).
    let snap_down = gre_seq_snapshot(1, 0, Some(false));
    let state_down = build_forwarding_state_with_policy_counters_previous_and_dynamic(
        &snap_down,
        &policy_counters,
        &nat_counters,
        Some(&state0),
        None,
    )
    .expect("link-down state");
    assert!(
        state_down.egress_link_down.contains(&50),
        "fixture must mark logical_ifindex 50 link-down during flap"
    );

    // Tunnel comes back up AND renumbers from tunnel_id 1 -> 7.
    let snap_back_up = gre_seq_snapshot(7, 0, Some(true));
    let state_recovered = build_forwarding_state_with_policy_counters_previous_and_dynamic(
        &snap_back_up,
        &policy_counters,
        &nat_counters,
        Some(&state_down),
        None,
    )
    .expect("recovered state");

    let first_post_flap_seq = encap_one_wire_seq(&state_recovered, 7);
    assert_eq!(
        first_post_flap_seq, 128,
        "post-flap TX seq must continue monotonically instead of resetting to 0 (#20100)"
    );
    assert!(
        remote_peer_rx.accept_rx_seq(first_post_flap_seq),
        "remote Linux iseq receiver must accept first post-flap packet"
    );
    assert_eq!(remote_peer_rx.rx_out_of_order_drops(), 0);
}

/// #20100: HA RG promotion (both with synced peer sequence high-water +
/// in-flight packets and on cold unsynced failover) must advance the promoted
/// node's GRE TX sequence ahead of the remote Linux `iseq` receiver's retained
/// `i_seqno` before workers see the active RG, yielding zero post-takeover drops.
#[test]
fn gre_seq_ha_failover_advances_ahead_of_linux_iseq_receiver_20100() {
    let remote_peer_rx = GreSequenceState::new();
    let snap = gre_seq_snapshot(1, 1, Some(true));
    let ident = crate::afxdp::types::GreSeqIdentity::new(
        libc::AF_INET,
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)),
        0x1234_5678,
        "inet.0",
    );

    // Node A runs as primary for RG1 and transmits 50,000 packets.
    let mut node_a = Coordinator::new();
    let mut fwd_a = build_forwarding_state(&snap);
    node_a.gre_seq_cache.adopt_forwarding(&mut fwd_a);
    node_a.forwarding = fwd_a;
    for _ in 0..50_000u32 {
        let seq = encap_one_wire_seq(&node_a.forwarding, 1);
        assert!(remote_peer_rx.accept_rx_seq(seq));
    }
    assert_eq!(remote_peer_rx.rx_out_of_order_drops(), 0);

    // Case 1: Cold failover to Node B (no peer sync delivered before Node A died).
    let mut node_b = Coordinator::new();
    let mut fwd_b = build_forwarding_state(&snap);
    node_b.gre_seq_cache.adopt_forwarding(&mut fwd_b);
    node_b.forwarding = fwd_b;
    node_b
        .update_ha_state(&[HAGroupStatus {
            rg_id: 1,
            active: false,
            watchdog_timestamp: 100,
            ..Default::default()
        }])
        .expect("standby HA state");
    node_b
        .update_ha_state(&[HAGroupStatus {
            rg_id: 1,
            active: true,
            watchdog_timestamp: 101,
            ..Default::default()
        }])
        .expect("promote RG1 on node B");

    let first_b_seq = encap_one_wire_seq(&node_b.forwarding, 1);
    assert!(
        first_b_seq >= GRE_HA_TAKEOVER_SEQ_HEADROOM,
        "promoted node B must jump ahead by takeover headroom (got {first_b_seq})"
    );
    assert!(
        remote_peer_rx.accept_rx_seq(first_b_seq),
        "strict Linux iseq receiver must accept node B's very first post-takeover packet"
    );
    assert_eq!(remote_peer_rx.rx_out_of_order_drops(), 0);

    // Case 2: High-volume failover back to Node A with peer sync + 10,000
    // un-synced in-flight packets transmitted by Node B after the last sync.
    let seq_b_state = node_b.forwarding.parity.gre_seq_state(1).unwrap();
    seq_b_state.advance_tx_seq_at_least(5_000_000);
    let synced_from_b = node_b
        .snapshot_gre_tx_seqs()
        .into_iter()
        .find(|(id, _)| *id == ident)
        .expect("snapshot must export GRE TX seq")
        .1;
    assert_eq!(synced_from_b, 5_000_000);
    // Sync snapshot arrives on Node A before Node B sends 10,000 more packets.
    node_a.sync_gre_tx_seq(ident, synced_from_b);
    for _ in 0..10_000u32 {
        let seq = encap_one_wire_seq(&node_b.forwarding, 1);
        assert!(remote_peer_rx.accept_rx_seq(seq));
    }

    // Failback: Node A promotes RG1 active.
    node_a
        .update_ha_state(&[HAGroupStatus {
            rg_id: 1,
            active: false,
            watchdog_timestamp: 200,
            ..Default::default()
        }])
        .expect("demote node A");
    node_a
        .update_ha_state(&[HAGroupStatus {
            rg_id: 1,
            active: true,
            watchdog_timestamp: 201,
            ..Default::default()
        }])
        .expect("re-promote node A");

    let first_a_failback_seq = encap_one_wire_seq(&node_a.forwarding, 1);
    assert!(
        first_a_failback_seq >= 5_000_000 + GRE_HA_TAKEOVER_SEQ_HEADROOM,
        "failback seq must clear synced peer counter + headroom (got {first_a_failback_seq})"
    );
    assert!(
        remote_peer_rx.accept_rx_seq(first_a_failback_seq),
        "strict Linux iseq receiver must accept first failback packet despite in-flight burst"
    );
    assert_eq!(remote_peer_rx.rx_out_of_order_drops(), 0);

    // Case 3: Full teardown / rebuild preserves monotonic counter via GreSeqCache.
    let before_reconcile = node_a
        .forwarding
        .parity
        .gre_seq_state(1)
        .unwrap()
        .current_tx_seq();
    node_a.forwarding = ForwardingState::default();
    let mut rebuilt = build_forwarding_state(&snap);
    node_a.gre_seq_cache.adopt_forwarding(&mut rebuilt);
    node_a.forwarding = rebuilt;
    let post_reconcile_seq = encap_one_wire_seq(&node_a.forwarding, 1);
    assert_eq!(
        post_reconcile_seq, before_reconcile,
        "full reconcile teardown + reapply must retain GRE TX sequence via GreSeqCache (#20100)"
    );
    assert!(remote_peer_rx.accept_rx_seq(post_reconcile_seq));
    assert_eq!(remote_peer_rx.rx_out_of_order_drops(), 0);
}

/// #20100: loopback-sourced GRE (`ep.redundancy_group == 0`) transiting a RETH
/// outer underlay (`tunnel_outer_egress_rgs[id] == 1`) MUST advance TX sequence
/// on RG1 activation, and an uninitialized standby (`cur == 0`) MUST accept a
/// peer-synced TX sequence in the upper half of `u32` (`>= 0x8000_0000`) without
/// signed-modular wrap rejection.
#[test]
fn gre_loopback_over_reth_and_upper_half_u32_sync_20100() {
    let mut snap = gre_seq_snapshot(1, 0, Some(true));
    // Outer underlay interface ge-0/0/0.0 belongs to RG1 while the GRE endpoint
    // itself is loopback-sourced (redundancy_group = 0).
    snap.interfaces[0].redundancy_group = 1;
    snap.interfaces[1].redundancy_group = 0;
    snap.tunnel_endpoints[0].redundancy_group = 0;

    let mut standby = Coordinator::new();
    let mut fwd = build_forwarding_state(&snap);
    assert_eq!(
        fwd.tunnel_outer_egress_rgs.get(&1).copied(),
        Some(1),
        "loopback-sourced GRE over RETH underlay must resolve tunnel_outer_egress_rgs[1] = 1"
    );
    standby.gre_seq_cache.adopt_forwarding(&mut fwd);
    standby.forwarding = fwd;

    // Sync an upper-half u32 counter onto the cold uninitialized standby.
    let upper_half_seq = 0x9000_0000u32;
    let ident = crate::afxdp::types::GreSeqIdentity::from_endpoint(
        standby.forwarding.tunnel_endpoints.get(&1).unwrap(),
    );
    standby.sync_gre_tx_seq(ident, upper_half_seq);
    assert_eq!(
        standby
            .forwarding
            .parity
            .gre_seq_state(1)
            .unwrap()
            .current_tx_seq(),
        upper_half_seq,
        "uninitialized standby must accept upper-half u32 peer TX seq without signed-wrap rejection"
    );

    // Promote RG1 (the RETH outer underlay RG) on standby.
    standby
        .update_ha_state(&[HAGroupStatus {
            rg_id: 1,
            active: false,
            watchdog_timestamp: 300,
            ..Default::default()
        }])
        .expect("standby RG1");
    standby
        .update_ha_state(&[HAGroupStatus {
            rg_id: 1,
            active: true,
            watchdog_timestamp: 301,
            ..Default::default()
        }])
        .expect("promote RG1");

    let first_seq = encap_one_wire_seq(&standby.forwarding, 1);
    assert_eq!(
        first_seq,
        upper_half_seq.wrapping_add(GRE_HA_TAKEOVER_SEQ_HEADROOM),
        "loopback-sourced GRE over RETH RG1 must advance past upper-half synced counter + headroom"
    );
}

#[test]
fn gre_seq_identity_isolates_transport_vrfs_across_rebuilds_20719() {
    let make_dual_vrf_snap = |blue_id: u16, red_id: u16| -> ConfigSnapshot {
        let mut snap = gre_seq_snapshot(blue_id, 0, Some(true));
        snap.tunnel_endpoints[0].transport_table = "blue.inet.0".into();
        let mut red = snap.tunnel_endpoints[0].clone();
        red.id = red_id;
        red.ifindex = 702;
        red.interface = "gr-0/0/1.0".into();
        red.transport_table = "red.inet.0".into();
        snap.tunnel_endpoints.push(red);
        snap
    };

    // 1. Two numbered GRE endpoints with identical outer tuple (src, dst, key) in
    //    separate transport VRFs (`blue` vs `red`) MUST hold independent sequence states.
    let snap1 = make_dual_vrf_snap(10, 20);
    let mut fwd1 = build_forwarding_state(&snap1);
    let cache = crate::afxdp::types::GreSeqCache::new();
    cache.adopt_forwarding(&mut fwd1);

    let blue_state = fwd1.parity.gre_seq_state(10).expect("blue state");
    let red_state = fwd1.parity.gre_seq_state(20).expect("red state");
    assert!(
        !Arc::ptr_eq(blue_state, red_state),
        "#20719: GRE endpoints in different transport VRFs must not share GreSequenceState"
    );
    assert!(blue_state.accept_rx_seq(0));
    assert!(blue_state.accept_rx_seq(1));
    assert!(
        red_state.accept_rx_seq(0),
        "#20719: red VRF initial seq 0 must be accepted after blue VRF advanced"
    );
    assert!(red_state.accept_rx_seq(1));
    assert_eq!(blue_state.rx_out_of_order_drops(), 0);
    assert_eq!(red_state.rx_out_of_order_drops(), 0);
    // Duplicate on red is rejected once without affecting blue.
    assert!(!red_state.accept_rx_seq(1));
    assert_eq!(red_state.rx_out_of_order_drops(), 1);
    assert_eq!(blue_state.rx_out_of_order_drops(), 0);

    // 2. Rebuild with renumbered endpoint IDs (10->30, 20->40): each transport VRF
    //    carries over its own sequence state independently.
    let snap2 = make_dual_vrf_snap(30, 40);
    let policy_counters = crate::policy::PolicyCounterStore::default();
    let nat_counters = crate::nat::NatCounterStore::default();
    let mut fwd2 = crate::afxdp::forwarding_build::build_forwarding_state_with_policy_counters_previous_and_dynamic(
        &snap2,
        &policy_counters,
        &nat_counters,
        Some(&fwd1),
        None,
    )
    .expect("rebuild dual vrf");
    cache.adopt_forwarding(&mut fwd2);
    let blue2 = fwd2.parity.gre_seq_state(30).expect("blue2");
    let red2 = fwd2.parity.gre_seq_state(40).expect("red2");
    assert!(Arc::ptr_eq(blue_state, blue2));
    assert!(Arc::ptr_eq(red_state, red2));
    assert!(!blue2.accept_rx_seq(1), "blue must still reject already-seen seq 1");
    assert!(blue2.accept_rx_seq(2));
    assert!(red2.accept_rx_seq(2));
}

#[test]
fn gre_seq_cache_bounds_retired_identities_while_preserving_flap_continuity_20915() {
    let cache = crate::afxdp::types::GreSeqCache::new();
    let grace_ns = 10_000u64;
    let max_retired = 8usize;

    let make_ep_fwd = |key: u32| -> ForwardingState {
        let mut snap = gre_seq_snapshot(1, 0, Some(true));
        snap.tunnel_endpoints[0].key = key;
        build_forwarding_state(&snap)
    };

    // 1. Endpoint A advances TX seq to 50.
    let mut fwd_a = make_ep_fwd(0xAA01);
    cache.adopt_forwarding_at_with_policy(&mut fwd_a, 1_000, grace_ns, max_retired);
    for _ in 0..50 {
        let _ = encap_one_wire_seq(&fwd_a, 1);
    }
    assert_eq!(cache.cache_counts(), (1, 0, 0));

    // 2. Empty snapshot (all GRE tunnels removed) moves active identities into
    //    `retired` (`(0, 1, 0)`), preserving flap continuity within `grace_ns`.
    let mut empty = ForwardingState::default();
    cache.adopt_forwarding_at_with_policy(&mut empty, 2_000, grace_ns, max_retired);
    assert_eq!(
        cache.cache_counts(),
        (0, 1, 0),
        "#20915: empty snapshot must retire active identities instead of leaking them in active"
    );
    let mut fwd_a_back = make_ep_fwd(0xAA01);
    cache.adopt_forwarding_at_with_policy(&mut fwd_a_back, 3_000, grace_ns, max_retired);
    assert_eq!(cache.cache_counts(), (1, 0, 0));
    assert_eq!(
        encap_one_wire_seq(&fwd_a_back, 1),
        50,
        "#20915: flap back within grace_ns after empty reconcile must revive retired continuity"
    );

    // 3. Replace A with B (retires A at t=4000), then flap A back INSIDE grace window (t=8000).
    let mut fwd_b = make_ep_fwd(0xBB01);
    cache.adopt_forwarding_at_with_policy(&mut fwd_b, 4_000, grace_ns, max_retired);
    assert_eq!(cache.cache_counts(), (1, 1, 0));
    let mut fwd_a_flap = make_ep_fwd(0xAA01);
    cache.adopt_forwarding_at_with_policy(&mut fwd_a_flap, 8_000, grace_ns, max_retired);
    assert_eq!(
        encap_one_wire_seq(&fwd_a_flap, 1),
        51,
        "#20915: same-identity flap within grace window must revive retired continuity"
    );

    // 4. Churn 40 distinct replacements -> retired table MUST stay <= max_retired and record evictions.
    for i in 0..40u32 {
        let mut fwd_n = make_ep_fwd(0xCC00 + i);
        cache.adopt_forwarding_at_with_policy(
            &mut fwd_n,
            10_000 + u64::from(i) * 100,
            grace_ns,
            max_retired,
        );
        let (active, retired, _evicted) = cache.cache_counts();
        assert_eq!(active, 1);
        assert!(
            retired <= max_retired,
            "#20915: retired count {retired} exceeded cap {max_retired} at churn step {i}"
        );
    }
    let (active_after, retired_after, evicted_after) = cache.cache_counts();
    assert_eq!(active_after, 1);
    assert!(retired_after <= max_retired);
    assert!(
        evicted_after >= 30,
        "#20915: expected observable evictions under churn, got {evicted_after}"
    );

    // 5. Advance injected clock past grace window -> all retired entries expire.
    let mut fwd_final = make_ep_fwd(0xCC00 + 39);
    cache.adopt_forwarding_at_with_policy(&mut fwd_final, 100_000, grace_ns, max_retired);
    let (active_final, retired_final, _) = cache.cache_counts();
    assert_eq!(active_final, 1);
    assert_eq!(retired_final, 0, "retired entries past grace window must be evicted");

    // 6. Deleting ALL sequence-numbered GRE tunnels and advancing past `grace_ns`
    //    must reclaim every remaining entry with zero permanent leak (#20915 review P1).
    let mut empty_del = ForwardingState::default();
    cache.adopt_forwarding_at_with_policy(&mut empty_del, 101_000, grace_ns, max_retired);
    assert_eq!(cache.cache_counts().0, 0);
    assert_eq!(cache.cache_counts().1, 1);
    let mut empty_after_grace = ForwardingState::default();
    cache.adopt_forwarding_at_with_policy(
        &mut empty_after_grace,
        101_000 + grace_ns + 1,
        grace_ns,
        max_retired,
    );
    let (active_gone, retired_gone, evicted_gone) = cache.cache_counts();
    assert_eq!(active_gone, 0, "#20915: all deleted GRE identities must leave active");
    assert_eq!(
        retired_gone, 0,
        "#20915: all deleted GRE identities must be reclaimed after grace_ns"
    );
    assert!(evicted_gone > evicted_after);
}

/// #20724: Two coordinators driven strictly through the shipping HA export/import
/// wire contract (`export_gre_tx_seqs` -> JSON `ControlResponse`/`ControlRequest`
/// -> `import_gre_tx_seqs` -> `update_ha_state`) with zero test-only sync calls.
/// Verifies uninitialized suppression, 5,000,000 + in-flight burst first-packet
/// acceptance on a strict `iseq` receiver, and standby non-echo.
#[test]
fn gre_seq_shipping_ha_wire_5m_takeover_and_standby_non_echo_20724() {
    let remote_peer_rx = GreSequenceState::new();
    let snap = gre_seq_snapshot(1, 1, Some(true));

    // Active primary Node A.
    let mut node_a = Coordinator::new();
    let mut fwd_a = build_forwarding_state(&snap);
    node_a.gre_seq_cache.adopt_forwarding(&mut fwd_a);
    node_a.forwarding = fwd_a;
    node_a
        .update_ha_state(&[HAGroupStatus {
            rg_id: 1,
            active: true,
            watchdog_timestamp: 100,
            ..Default::default()
        }])
        .expect("activate RG1 on node A");

    // Fresh cold standby Node B (no traffic ever sent).
    let mut node_b = Coordinator::new();
    let mut fwd_b = build_forwarding_state(&snap);
    node_b.gre_seq_cache.adopt_forwarding(&mut fwd_b);
    node_b.forwarding = fwd_b;
    node_b
        .update_ha_state(&[HAGroupStatus {
            rg_id: 1,
            active: false,
            watchdog_timestamp: 100,
            ..Default::default()
        }])
        .expect("standby RG1 on node B");

    // Cold uninitialized standby must export nothing (must not fabricate tx_seq=0).
    assert!(
        node_b.export_gre_tx_seqs().is_empty(),
        "#20724: uninitialized cold standby must not export a fabricated zero watermark"
    );

    // Advance Node A to 5,000,000 and transmit packets into strict iseq receiver.
    let seq_a_state = node_a.forwarding.parity.gre_seq_state(1).unwrap();
    seq_a_state.advance_tx_seq_at_least(5_000_000);
    assert!(remote_peer_rx.accept_rx_seq(encap_one_wire_seq(&node_a.forwarding, 1)));
    assert_eq!(remote_peer_rx.rx_out_of_order_drops(), 0);

    // Export from active Node A through the shipping JSON ControlResponse/ControlRequest wire.
    let exported = node_a.export_gre_tx_seqs();
    assert_eq!(exported.len(), 1, "active primary must export its initialized GRE tunnel");
    assert_eq!(exported[0].tx_seq, 5_000_001);
    let resp_json = serde_json::to_string(&crate::protocol::ControlResponse {
        ok: true,
        gre_tx_seqs: exported,
        ..Default::default()
    })
    .expect("serialize export_gre_tx_seqs response");
    let decoded_resp: crate::protocol::ControlResponse =
        serde_json::from_str(&resp_json).expect("deserialize export_gre_tx_seqs response");
    let req_json = serde_json::to_string(&crate::protocol::ControlRequest {
        request_type: "import_gre_tx_seqs".into(),
        suppress_status: true,
        gre_tx_seqs: decoded_resp.gre_tx_seqs,
        ..Default::default()
    })
    .expect("serialize import_gre_tx_seqs request");
    let decoded_req: crate::protocol::ControlRequest =
        serde_json::from_str(&req_json).expect("deserialize import_gre_tx_seqs request");

    let imported = node_b.import_gre_tx_seqs(&decoded_req.gre_tx_seqs);
    assert_eq!(imported, 1, "standby must import peer GRE TX sequence watermark");

    // Standby must NOT echo imported watermarks back to active peer.
    assert!(
        node_b.export_gre_tx_seqs().is_empty(),
        "#20724: standby RG must never echo back peer-imported GRE TX watermarks"
    );

    // Node A transmits 10,000 additional unsynced in-flight packets before failing.
    for _ in 0..10_000u32 {
        let seq = encap_one_wire_seq(&node_a.forwarding, 1);
        assert!(remote_peer_rx.accept_rx_seq(seq));
    }

    // Failover: Node B promotes RG1 active.
    node_b
        .update_ha_state(&[HAGroupStatus {
            rg_id: 1,
            active: true,
            watchdog_timestamp: 101,
            ..Default::default()
        }])
        .expect("promote RG1 on node B");

    let first_b_seq = encap_one_wire_seq(&node_b.forwarding, 1);
    assert!(
        first_b_seq >= 5_000_001 + GRE_HA_TAKEOVER_SEQ_HEADROOM,
        "#20724: promoted standby must advance past synced 5M watermark + headroom (got {first_b_seq})"
    );
    assert!(
        remote_peer_rx.accept_rx_seq(first_b_seq),
        "#20724: strict Linux iseq receiver must accept first post-takeover packet at 5M frontier"
    );
    assert_eq!(remote_peer_rx.rx_out_of_order_drops(), 0);
}

/// #20724: Verify wrapped-zero distinction vs uninitialized state, upper-half
/// u32 import after config reconciles on cold standby, and wraparound across
/// `0xFFFF_FFFF -> 0` through the shipping export/import path.
#[test]
fn gre_seq_shipping_ha_wire_wraparound_zero_and_reconcile_20724() {
    let remote_peer_rx = GreSequenceState::new();
    let snap = gre_seq_snapshot(1, 1, Some(true));

    // Active Node A starts uninitialized -> exports nothing.
    let mut node_a = Coordinator::new();
    let mut fwd_a = build_forwarding_state(&snap);
    node_a.gre_seq_cache.adopt_forwarding(&mut fwd_a);
    node_a.forwarding = fwd_a;
    assert!(
        node_a.export_gre_tx_seqs().is_empty(),
        "#20724: uninitialized tunnel must not be exported"
    );

    // Cold standby Node B undergoes TWO config reconciles before receiving any
    // peer sync; adopt_forwarding must keep it uninitialized so an upper-half
    // u32 watermark (`0xFFFF_FF00`) is accepted unconditionally.
    let mut node_b = Coordinator::new();
    let mut fwd_b1 = build_forwarding_state(&snap);
    node_b.gre_seq_cache.adopt_forwarding(&mut fwd_b1);
    let mut fwd_b2 = build_forwarding_state(&snap);
    node_b.gre_seq_cache.adopt_forwarding(&mut fwd_b2);
    node_b.forwarding = fwd_b2;
    node_b
        .update_ha_state(&[HAGroupStatus {
            rg_id: 1,
            active: false,
            watchdog_timestamp: 200,
            ..Default::default()
        }])
        .expect("standby RG1 on node B");

    // Advance Node A near wraparound (0xFFFF_FF00) and emit 1 packet.
    let seq_a = node_a.forwarding.parity.gre_seq_state(1).unwrap();
    seq_a.advance_tx_seq_at_least(0xFFFF_FF00);
    assert!(remote_peer_rx.accept_rx_seq(encap_one_wire_seq(&node_a.forwarding, 1)));

    // Sync watermark 0xFFFF_FF01 via shipping path onto post-reconcile cold Node B.
    let exported = node_a.export_gre_tx_seqs();
    assert_eq!(exported.len(), 1);
    assert_eq!(exported[0].tx_seq, 0xFFFF_FF01);
    assert_eq!(node_b.import_gre_tx_seqs(&exported), 1);

    // Node A emits 255 packets so its counter wraps cleanly to 0 (`tx_initialized == true`).
    for _ in 0..255u32 {
        let seq = encap_one_wire_seq(&node_a.forwarding, 1);
        assert!(remote_peer_rx.accept_rx_seq(seq));
    }
    let wrapped_export = node_a.export_gre_tx_seqs();
    assert_eq!(
        wrapped_export.len(),
        1,
        "#20724: live counter wrapped to 0 must still be exported (distinct from uninitialized)"
    );
    assert_eq!(wrapped_export[0].tx_seq, 0);

    // Import wrapped-zero watermark onto Node B (which was at 0xFFFF_FF01):
    // modular delta (0 - 0xFFFF_FF01) as i32 == +255 > 0, so Node B advances to 0!
    assert_eq!(node_b.import_gre_tx_seqs(&wrapped_export), 1);
    assert_eq!(
        node_b
            .forwarding
            .parity
            .gre_seq_state(1)
            .unwrap()
            .current_tx_seq(),
        0
    );

    // Node A emits 44 more packets post-wrap (0..44) before failing.
    for _ in 0..44u32 {
        let seq = encap_one_wire_seq(&node_a.forwarding, 1);
        assert!(remote_peer_rx.accept_rx_seq(seq));
    }

    // Node B promotes RG1 and emits its first post-takeover packet.
    node_b
        .update_ha_state(&[HAGroupStatus {
            rg_id: 1,
            active: true,
            watchdog_timestamp: 201,
            ..Default::default()
        }])
        .expect("promote RG1 on node B");
    let first_b_seq = encap_one_wire_seq(&node_b.forwarding, 1);
    assert_eq!(first_b_seq, GRE_HA_TAKEOVER_SEQ_HEADROOM);
    assert!(
        remote_peer_rx.accept_rx_seq(first_b_seq),
        "#20724: strict iseq receiver must accept first post-wrap takeover packet"
    );
    assert_eq!(remote_peer_rx.rx_out_of_order_drops(), 0);
}

/// #20724 (review P1): Exceeding `2^31` active packets (`+0x8005_0000`) on a
/// promoted active node must NOT cause half-space lockout on peer sync or
/// rewind `tx_seq` on failback. Also verifies split-RG export suppression and
/// `import_gre_tx_seqs` cap accounting.
#[test]
fn gre_seq_half_space_failback_split_rg_and_cap_accuracy_20724() {
    let remote_peer_rx = GreSequenceState::new();
    let snap = gre_seq_snapshot(1, 1, Some(true));

    let mut node_a = Coordinator::new();
    let mut fwd_a = build_forwarding_state(&snap);
    node_a.gre_seq_cache.adopt_forwarding(&mut fwd_a);
    node_a.forwarding = fwd_a;
    node_a
        .update_ha_state(&[HAGroupStatus {
            rg_id: 1,
            active: true,
            watchdog_timestamp: 100,
            ..Default::default()
        }])
        .expect("activate RG1 on node A");

    let mut node_b = Coordinator::new();
    let mut fwd_b = build_forwarding_state(&snap);
    node_b.gre_seq_cache.adopt_forwarding(&mut fwd_b);
    node_b.forwarding = fwd_b;
    node_b
        .update_ha_state(&[HAGroupStatus {
            rg_id: 1,
            active: false,
            watchdog_timestamp: 100,
            ..Default::default()
        }])
        .expect("standby RG1 on node B");

    // Seed Node A at 5_000_000 (initial synced watermark) and sync to Node B.
    let seq_a = node_a.forwarding.parity.gre_seq_state(1).unwrap();
    seq_a.advance_tx_seq_at_least(5_000_000);
    assert!(remote_peer_rx.accept_rx_seq(encap_one_wire_seq(&node_a.forwarding, 1)));
    assert_eq!(node_b.import_gre_tx_seqs(&node_a.export_gre_tx_seqs()), 1);

    // Node A transmits > 2^31 packets (`+0x8005_0000` in two valid <2^31 steps)
    // as active without receiving any peer sync while active.
    let mid = 5_000_001u32.wrapping_add(0x4002_8000);
    seq_a.advance_tx_seq_at_least(mid);
    assert!(remote_peer_rx.accept_rx_seq(encap_one_wire_seq(&node_a.forwarding, 1)));
    assert_eq!(node_b.import_gre_tx_seqs(&node_a.export_gre_tx_seqs()), 1);

    let high = 5_000_001u32.wrapping_add(0x8005_0000);
    seq_a.advance_tx_seq_at_least(high);
    assert!(remote_peer_rx.accept_rx_seq(encap_one_wire_seq(&node_a.forwarding, 1)));
    let exported_high = node_a.export_gre_tx_seqs();
    assert_eq!(exported_high[0].tx_seq, high.wrapping_add(1));
    assert_eq!(node_b.import_gre_tx_seqs(&exported_high), 1);

    // Failover to Node B -> Node B advances past `high + 1 + headroom`.
    node_a
        .update_ha_state(&[HAGroupStatus {
            rg_id: 1,
            active: false,
            watchdog_timestamp: 101,
            ..Default::default()
        }])
        .expect("demote node A");
    node_b
        .update_ha_state(&[HAGroupStatus {
            rg_id: 1,
            active: true,
            watchdog_timestamp: 101,
            ..Default::default()
        }])
        .expect("promote node B");
    let first_b = encap_one_wire_seq(&node_b.forwarding, 1);
    assert!(remote_peer_rx.accept_rx_seq(first_b));
    assert_eq!(remote_peer_rx.rx_out_of_order_drops(), 0);

    // Node B syncs its new post-failover frontier back to Node A, then Node A fails back.
    // Previously stale `synced_peer_tx_seq` (5_000_000) would reject the peer watermark
    // and rewind Node A back to 5_000_000 + headroom.
    let exported_from_b = node_b.export_gre_tx_seqs();
    assert_eq!(node_a.import_gre_tx_seqs(&exported_from_b), 1);
    node_b
        .update_ha_state(&[HAGroupStatus {
            rg_id: 1,
            active: false,
            watchdog_timestamp: 102,
            ..Default::default()
        }])
        .expect("demote node B");
    node_a
        .update_ha_state(&[HAGroupStatus {
            rg_id: 1,
            active: true,
            watchdog_timestamp: 102,
            ..Default::default()
        }])
        .expect("failback promote node A");
    let first_a_failback = encap_one_wire_seq(&node_a.forwarding, 1);
    assert!(
        (first_a_failback.wrapping_sub(first_b) as i32) >= GRE_HA_TAKEOVER_SEQ_HEADROOM as i32,
        "#20724: failback after >2^31 packets must advance past peer frontier without rewind (got {first_a_failback:#x} vs {first_b:#x})"
    );
    assert!(
        remote_peer_rx.accept_rx_seq(first_a_failback),
        "#20724: strict iseq receiver must accept first failback packet after >2^31 active packets"
    );
    assert_eq!(remote_peer_rx.rx_out_of_order_drops(), 0);

    // Split-RG export suppression: endpoint in active RG1 transiting inactive outer RG2
    // must NOT export watermarks.
    let mut split_snap = gre_seq_snapshot(1, 1, Some(true));
    split_snap.interfaces[0].redundancy_group = 2; // outer underlay RG2
    split_snap.interfaces[1].redundancy_group = 1; // GRE endpoint RG1
    split_snap.tunnel_endpoints[0].redundancy_group = 1;
    let mut split_coord = Coordinator::new();
    let mut split_fwd = build_forwarding_state(&split_snap);
    split_coord.gre_seq_cache.adopt_forwarding(&mut split_fwd);
    split_coord.forwarding = split_fwd;
    let _ = encap_one_wire_seq(&split_coord.forwarding, 1);
    split_coord
        .update_ha_state(&[
            HAGroupStatus {
                rg_id: 1,
                active: true,
                watchdog_timestamp: 200,
                ..Default::default()
            },
            HAGroupStatus {
                rg_id: 2,
                active: false,
                watchdog_timestamp: 200,
                ..Default::default()
            },
        ])
        .expect("split RG1 active / RG2 inactive");
    assert!(
        split_coord.export_gre_tx_seqs().is_empty(),
        "#20724: split-RG tunnel with inactive outer RG2 must not export"
    );
    split_coord
        .update_ha_state(&[
            HAGroupStatus {
                rg_id: 1,
                active: true,
                watchdog_timestamp: 201,
                ..Default::default()
            },
            HAGroupStatus {
                rg_id: 2,
                active: true,
                watchdog_timestamp: 201,
                ..Default::default()
            },
        ])
        .expect("both RG1 and RG2 active");
    assert_eq!(
        split_coord.export_gre_tx_seqs().len(),
        1,
        "#20724: tunnel must export once both ep RG1 and outer RG2 are active"
    );

    // Cap accuracy: importing unknown identities beyond GRE_SEQ_ACTIVE_PEER_CAP
    // must report exact stored count, not count dropped overflows.
    let cap_coord = Coordinator::new();
    let mut batch1 = Vec::with_capacity(crate::afxdp::types::GRE_SEQ_ACTIVE_PEER_CAP);
    for i in 0..crate::afxdp::types::GRE_SEQ_ACTIVE_PEER_CAP {
        batch1.push(crate::protocol::GreTxSeqWire {
            outer_family: "inet".into(),
            source: "192.0.2.1".into(),
            destination: "192.0.2.2".into(),
            key: i as u32,
            transport_table: String::new(),
            tx_seq: 42,
        });
    }
    assert_eq!(
        cap_coord.import_gre_tx_seqs(&batch1),
        crate::afxdp::types::GRE_SEQ_ACTIVE_PEER_CAP
    );
    let overflow = vec![crate::protocol::GreTxSeqWire {
        outer_family: "inet".into(),
        source: "192.0.2.1".into(),
        destination: "192.0.2.2".into(),
        key: 0xDEAD_BEEF,
        transport_table: String::new(),
        tx_seq: 99,
    }];
    assert_eq!(
        cap_coord.import_gre_tx_seqs(&overflow),
        0,
        "#20724: dropped overflow identity beyond GRE_SEQ_ACTIVE_PEER_CAP must not increment imported count"
    );
}
