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
    let ident = crate::afxdp::types::GreSeqIdentity {
        outer_family: libc::AF_INET,
        source: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
        destination: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)),
        key: 0x1234_5678,
    };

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
