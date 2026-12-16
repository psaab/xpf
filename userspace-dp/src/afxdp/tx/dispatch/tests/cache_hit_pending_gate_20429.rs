use super::*;
use crate::afxdp::{LoopbackPeerEndpoint, QinqEgressTag};
use crate::mpls::lfib::{MplsImpositionEntry, MplsLfibBuilder, MplsTtlMode};
use smallvec::smallvec;
use std::net::{IpAddr, Ipv4Addr};

#[test]
fn shared_cache_hit_pending_gate_enforces_all_encap_guards_20429() {
    let pkt = build_ipv4_test_packet(64);
    let dst_ip = IpAddr::V4(Ipv4Addr::new(pkt[30], pkt[31], pkt[32], pkt[33]));
    let meta = ForwardPacketMeta {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        l3_offset: 14,
        l4_offset: 34,
        pkt_len: pkt.len() as u16,
        ..ForwardPacketMeta::default()
    };
    let decision = test_forwarding_decision_to_bound_ifindex(22);

    // Baseline: plain in-MTU egress stays inline on both the live hints gate
    // and the standalone predicate.
    let plain = test_forwarding_with_egress_mtu(1500);
    assert!(!flow_cache_hit_requires_pending_forward_with_hints(
        &pkt,
        meta,
        &decision,
        &plain,
        1500,
        Some(64),
        Some((dst_ip, 0)),
    ));
    assert!(!flow_cache_hit_requires_pending_forward(
        &pkt, meta, &decision, &plain,
    ));

    // 1. QinQ egress tag forces pending forward even with in-MTU parsed_l3_ip_len.
    let mut qinq = test_forwarding_with_egress_mtu(1500);
    qinq.parity.qinq_egress.insert(
        decision.resolution.egress_ifindex,
        QinqEgressTag {
            outer_tpid: 0x88a8,
            outer_vlan_id: 100,
            inner_vlan_id: 200,
        },
    );
    assert!(flow_cache_hit_requires_pending_forward_with_hints(
        &pkt,
        meta,
        &decision,
        &qinq,
        1500,
        Some(64),
        Some((dst_ip, 0)),
    ));
    assert!(flow_cache_hit_requires_pending_forward(
        &pkt, meta, &decision, &qinq,
    ));

    // 2. lt-* loopback peer forces pending forward even with in-MTU parsed_l3_ip_len.
    let mut lt = test_forwarding_with_egress_mtu(1500);
    lt.parity.loopback_peers.insert(
        decision.resolution.egress_ifindex,
        LoopbackPeerEndpoint {
            peer_ifindex: 81,
            local_mac: [0x02, 0, 0, 0, 0, 1],
            peer_mac: [0x02, 0, 0, 0, 0, 2],
            admin_disabled: false,
            peer_admin_disabled: false,
            mtu: 1500,
            redundancy_group: 0,
            peer_redundancy_group: 0,
        },
    );
    assert!(flow_cache_hit_requires_pending_forward_with_hints(
        &pkt,
        meta,
        &decision,
        &lt,
        1500,
        Some(64),
        Some((dst_ip, 0)),
    ));
    assert!(flow_cache_hit_requires_pending_forward(
        &pkt, meta, &decision, &lt,
    ));

    // 3. MPLS imposition forces pending forward through the shared helper on
    //    BOTH the live hints gate and flow_cache_hit_requires_pending_forward.
    let mut mpls = test_forwarding_with_egress_mtu(1500);
    let dst_v4 = match dst_ip {
        IpAddr::V4(v4) => v4,
        IpAddr::V6(_) => unreachable!(),
    };
    mpls.routes_v4.insert(
        "inet.0".to_string(),
        vec![RouteEntryV4 {
            prefix: PrefixV4::from_net(ipnet::Ipv4Net::new(dst_v4, 32).expect("valid /32")),
            next_hops: vec![RouteNextHopV4 {
                next_hop: None,
                ifindex: decision.resolution.egress_ifindex,
                logical_interface_id: decision.resolution.egress_ifindex as u64,
                tunnel_endpoint_id: 0,
                link_down: false,
                weight: 1,
            }],
            discard: false,
            reject: false,
            flags: 0,
            next_table: String::new(),
            preference: 5,
            mtu: 0,
            rule_priority: 0,
        }],
    );
    let mut builder = MplsLfibBuilder::default();
    builder.add_imposition_v4(
        0,
        dst_v4,
        32,
        None,
        decision.resolution.egress_ifindex,
        MplsImpositionEntry {
            out_labels: smallvec![100_001],
            ttl_mode: MplsTtlMode::Uniform,
            exp_override: None,
        },
    );
    mpls.mpls = Arc::new(builder.build());
    mpls.has_mpls = true;
    assert!(flow_cache_hit_requires_pending_forward_with_hints(
        &pkt,
        meta,
        &decision,
        &mpls,
        1500,
        Some(64),
        Some((dst_ip, 0)),
    ));
    assert!(flow_cache_hit_requires_pending_forward(
        &pkt, meta, &decision, &mpls,
    ));

    // 4. Tailscale claim forces pending forward even with in-MTU parsed_l3_ip_len.
    let mut ts = test_forwarding_with_egress_mtu(1500);
    ts.tailscale
        .apply_claim(&crate::protocol::TailscaleClaimRequest {
            interface: "ts0".into(),
            listen_port: 41641,
            logical_ifindex: decision.resolution.egress_ifindex,
            ha_active: true,
            tailscale_local_privkey_hex: "a1".repeat(32).into(),
            ..Default::default()
        })
        .expect("tailscale claim");
    ts.ifindex_to_name
        .insert(decision.resolution.egress_ifindex, "ts0".into());
    assert!(flow_cache_hit_requires_pending_forward_with_hints(
        &pkt,
        meta,
        &decision,
        &ts,
        1500,
        Some(64),
        Some((dst_ip, 0)),
    ));
    assert!(flow_cache_hit_requires_pending_forward(
        &pkt, meta, &decision, &ts,
    ));
}
