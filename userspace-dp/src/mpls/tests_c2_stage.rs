//! Campaign 2 regression tests for `afxdp::mpls_stage` (#19973, #20029, #20424, #20430).

use super::*;
use crate::mpls::{MplsAction, MplsDropReason, MplsLfibBuilder, MplsNexthop, MplsTtlMode};
use smallvec::smallvec;

#[test]
fn mpls_ttl_exceeded_v6_selects_global_or_lo0_never_ll_offlink_20424() {
    let make_v6_mpls_frame = |src_v6: Ipv6Addr| -> Vec<u8> {
        let mut f = vec![0u8; 14 + 4 + 40 + 8];
        f[0..6].copy_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
        f[6..12].copy_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x02]);
        f[12..14].copy_from_slice(&0x8847u16.to_be_bytes());
        f[14..18].copy_from_slice(&((100u32 << 12) | (1 << 8) | 1).to_be_bytes());
        let ip = &mut f[18..];
        ip[0] = 0x60;
        ip[4..6].copy_from_slice(&8u16.to_be_bytes());
        ip[6] = 17;
        ip[7] = 64;
        ip[8..24].copy_from_slice(&src_v6.octets());
        ip[24..40].copy_from_slice(&"2001:db8:2::2".parse::<Ipv6Addr>().unwrap().octets());
        f
    };
    let offlink_src: Ipv6Addr = "2001:db8:99::1".parse().unwrap();
    let onlink_src: Ipv6Addr = "fe80::99".parse().unwrap();
    let ll_self: Ipv6Addr = "fe80::1".parse().unwrap();
    let global_self: Ipv6Addr = "2001:db8:1::1".parse().unwrap();
    let lo0_self: Ipv6Addr = "2001:db8:ff::1".parse().unwrap();

    let base_fwd = |connected: Vec<ConnectedRouteV6>, add_lo0_name: bool| -> ForwardingState {
        let mut fwd = ForwardingState::default();
        fwd.egress.insert(
            10,
            EgressInterface {
                src_mac: [0x02, 0x00, 0x00, 0x00, 0x00, 0x01],
                ..Default::default()
            },
        );
        if add_lo0_name {
            fwd.ifindex_to_config_name.insert(1, "lo0.0".to_string());
        }
        fwd.connected_v6 = connected;
        fwd
    };

    // 1. Dual-addressed ingress with fe80 listed BEFORE global: must pick global.
    let fwd_dual = base_fwd(
        vec![
            ConnectedRouteV6 {
                table: "inet6.0".into(),
                ifindex: 10,
                host: ll_self,
                prefix: ipnet::Ipv6Net::new(ll_self, 64).unwrap(),
                tunnel_endpoint_id: 0,
            },
            ConnectedRouteV6 {
                table: "inet6.0".into(),
                ifindex: 10,
                host: global_self,
                prefix: ipnet::Ipv6Net::new(global_self, 64).unwrap(),
                tunnel_endpoint_id: 0,
            },
        ],
        false,
    );
    let mut tx = crate::afxdp::worker::WorkerTxPipeline::default();
    let f_off = make_v6_mpls_frame(offlink_src);
    maybe_emit_mpls_ttl_exceeded(&f_off, 14, 18, 10, &fwd_dual, &mut tx);
    let req = tx.pending_tx_local.pop_front().expect("emits ICMPv6 TE");
    assert_eq!(&req.bytes[14 + 8..14 + 24], &global_self.octets());

    // 2. LL-only core link with lo0 global: must pick lo0 global, not fe80.
    let fwd_lo0 = base_fwd(
        vec![
            ConnectedRouteV6 {
                table: "inet6.0".into(),
                ifindex: 10,
                host: ll_self,
                prefix: ipnet::Ipv6Net::new(ll_self, 64).unwrap(),
                tunnel_endpoint_id: 0,
            },
            ConnectedRouteV6 {
                table: "inet6.0".into(),
                ifindex: 1,
                host: lo0_self,
                prefix: ipnet::Ipv6Net::new(lo0_self, 128).unwrap(),
                tunnel_endpoint_id: 0,
            },
        ],
        true,
    );
    maybe_emit_mpls_ttl_exceeded(&f_off, 14, 18, 10, &fwd_lo0, &mut tx);
    let req = tx.pending_tx_local.pop_front().expect("emits via lo0");
    assert_eq!(&req.bytes[14 + 8..14 + 24], &lo0_self.octets());

    // 3. LL-only link with NO global address: off-link declined, on-link allowed.
    let fwd_ll_only = base_fwd(
        vec![ConnectedRouteV6 {
            table: "inet6.0".into(),
            ifindex: 10,
            host: ll_self,
            prefix: ipnet::Ipv6Net::new(ll_self, 64).unwrap(),
            tunnel_endpoint_id: 0,
        }],
        false,
    );
    maybe_emit_mpls_ttl_exceeded(&f_off, 14, 18, 10, &fwd_ll_only, &mut tx);
    assert!(tx.pending_tx_local.is_empty(), "must not emit LL-sourced TE off-link");
    assert_eq!(fwd_ll_only.mpls.stats.ttl_exceeded_icmp_tx.get(), 0);

    let f_on = make_v6_mpls_frame(onlink_src);
    maybe_emit_mpls_ttl_exceeded(&f_on, 14, 18, 10, &fwd_ll_only, &mut tx);
    let req = tx.pending_tx_local.pop_front().expect("on-link LL origin allowed");
    assert_eq!(&req.bytes[14 + 8..14 + 24], &ll_self.octets());
}

#[test]
fn mpls_ttl_exceeded_suppressed_and_unbuildable_spend_no_token_20430() {
    let mut fwd = ForwardingState::default();
    fwd.egress.insert(
        10,
        EgressInterface {
            src_mac: [0x02, 0x00, 0x00, 0x00, 0x00, 0x01],
            ..Default::default()
        },
    );
    fwd.connected_v4.push(ConnectedRouteV4 {
        table: "inet.0".into(),
        ifindex: 10,
        host: Ipv4Addr::new(10, 0, 1, 1),
        prefix: ipnet::Ipv4Net::new(Ipv4Addr::new(10, 0, 1, 0), 24).unwrap(),
        tunnel_endpoint_id: 0,
    });
    let mk_v4 = |src: [u8; 4], dst: [u8; 4]| {
        let mut f = vec![0u8; 14 + 4 + 28];
        f[0..6].copy_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
        f[6..12].copy_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x02]);
        f[12..14].copy_from_slice(&0x8847u16.to_be_bytes());
        f[14..18].copy_from_slice(&((100u32 << 12) | (1 << 8) | 1).to_be_bytes());
        f[18] = 0x45;
        f[20..22].copy_from_slice(&28u16.to_be_bytes());
        f[26] = 64;
        f[27] = 17;
        f[30..34].copy_from_slice(&src);
        f[34..38].copy_from_slice(&dst);
        f
    };
    let mut tx = crate::afxdp::worker::WorkerTxPipeline::default();
    for _ in 0..256 {
        maybe_emit_mpls_ttl_exceeded(&mk_v4([192, 0, 2, 10], [10, 0, 1, 255]), 14, 18, 10, &fwd, &mut tx);
        maybe_emit_mpls_ttl_exceeded(&mk_v4([192, 0, 2, 10], [224, 0, 0, 1]), 14, 18, 10, &fwd, &mut tx);
    }
    assert!(tx.pending_tx_local.is_empty());
    maybe_emit_mpls_ttl_exceeded(&mk_v4([192, 0, 2, 10], [198, 51, 100, 5]), 14, 18, 10, &fwd, &mut tx);
    assert_eq!(tx.pending_tx_local.len(), 1, "suppressed packets must not exhaust rate-limit tokens");
}

#[test]
fn mpls_swap_unresolved_nexthop_triggers_budgeted_probe_and_forwards_after_learning_19973() {
    let nh_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 2, 2));
    let mut fwd = ForwardingState::default();
    fwd.ifindex_to_name.insert(20, "ge-0/0/2.0".to_string());
    let mut b = MplsLfibBuilder::new();
    b.add_enabled_interface(10, "ge-0/0/1.0".into());
    b.insert_route(
        100,
        MplsAction::Swap {
            paths: smallvec![MplsNexthop {
                egress_ifindex: 20,
                tx_ifindex: 20,
                vlan_id: 0,
                src_mac: [0x02, 0xaa, 0x00, 0x00, 0x00, 0x01],
                dst_mac: [0u8; 6],
                next_hop_ip: Some(nh_ip),
                mtu: 1500,
                redundancy_group: 0,
                weight: 1,
                out_labels: smallvec![200],
                is_php: false,
            }],
            ttl_mode: MplsTtlMode::Uniform,
            exp_override: None,
            total_weight: 1,
        },
        vec![200],
        vec!["10.0.2.2".into()],
        vec!["ge-0/0/2.0".into()],
        String::new(),
        crate::mpls::MplsRouteSource::Static,
    )
    .unwrap();
    fwd.mpls = Arc::new(b.build());
    fwd.has_mpls = true;

    let mut frame = vec![0u8; 14 + 4 + 28];
    frame[0..6].copy_from_slice(&[0x02, 0xaa, 0x00, 0x00, 0x00, 0x01]);
    frame[6..12].copy_from_slice(&[0x02, 0xbb, 0x00, 0x00, 0x00, 0x02]);
    frame[12..14].copy_from_slice(&0x8847u16.to_be_bytes());
    frame[14..18].copy_from_slice(&((100u32 << 12) | (1 << 8) | 64).to_be_bytes());
    frame[18] = 0x45;
    frame[20..22].copy_from_slice(&28u16.to_be_bytes());
    frame[26] = 64;

    let dyn_neigh = Arc::new(ShardedNeighborMap::default());
    let mut probed_keys = Vec::new();
    let t0 = 10_000_000_000u64;

    // 1. Cold miss triggers ONE budgeted probe for (20, 10.0.2.2).
    let (out1, probed1) = stage_mpls_no_neighbor_probe_for_test(
        &frame,
        10,
        &fwd,
        &dyn_neigh,
        t0,
        |k| probed_keys.push(k),
    );
    assert!(matches!(out1, MplsIngressOutcome::Drop(MplsDropReason::NoNeighbor)));
    assert!(probed1);
    assert_eq!(probed_keys, vec![(20, nh_ip)]);

    // 2. Immediate repeat within 500ms throttle window does NOT re-probe.
    let (out2, probed2) = stage_mpls_no_neighbor_probe_for_test(
        &frame,
        10,
        &fwd,
        &dyn_neigh,
        t0 + 100_000_000,
        |k| probed_keys.push(k),
    );
    assert!(matches!(out2, MplsIngressOutcome::Drop(MplsDropReason::NoNeighbor)));
    assert!(!probed2, "repeat miss inside throttle window must not re-probe");
    assert_eq!(probed_keys.len(), 1);

    // 3. Link-down egress must NOT probe.
    let mut fwd_down = ForwardingState::default();
    fwd_down.ifindex_to_name.insert(20, "ge-0/0/2.0".to_string());
    fwd_down.egress_link_down.insert(20);
    fwd_down.mpls = Arc::clone(&fwd.mpls);
    fwd_down.has_mpls = true;
    let (_, probed_down) = stage_mpls_no_neighbor_probe_for_test(
        &frame,
        10,
        &fwd_down,
        &dyn_neigh,
        t0 + 1_000_000_000,
        |k| probed_keys.push(k),
    );
    assert!(!probed_down, "link-down MPLS egress must not probe");

    // 4. After neighbor reply populates dynamic_neighbors, label 100 forwards cleanly!
    dyn_neigh.insert(
        (20, nh_ip),
        NeighborEntry {
            mac: [0x02, 0xcc, 0x00, 0x00, 0x00, 0x22],
        },
    );
    let (out3, probed3) = stage_mpls_no_neighbor_probe_for_test(
        &frame,
        10,
        &fwd,
        &dyn_neigh,
        t0 + 1_500_000_000,
        |k| probed_keys.push(k),
    );
    assert!(!probed3);
    assert!(
        matches!(out3, MplsIngressOutcome::Transmit { egress_ifindex: 20, .. }),
        "learned neighbor must immediately restore MPLS swap forwarding: {out3:?}"
    );
}
