use super::acl::{L2AclAction, L2AclFilter, L2AclState, L2AclTerm, L2AclVerdict, L2FrameFields, L2MacMatch};
use super::fib::{L2Endpoint, L2LearnOutcome, ShardedL2Fib};
use super::vlan::{L2VlanRewriteAction, rewrite_l2_vlan};
use super::*;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

fn make_eth_frame(
    dst: [u8; 6],
    src: [u8; 6],
    vlan: Option<(u16, u8)>,
    inner_vlan: Option<(u16, u8)>,
    ether_type: u16,
    payload: &[u8],
) -> Vec<u8> {
    let mut f = Vec::with_capacity(64 + payload.len());
    f.extend_from_slice(&dst);
    f.extend_from_slice(&src);
    if let Some((vid, pcp)) = vlan {
        f.extend_from_slice(&0x8100u16.to_be_bytes());
        let tci = ((u16::from(pcp) & 0x7) << 13) | (vid & 0x0FFF);
        f.extend_from_slice(&tci.to_be_bytes());
    }
    if let Some((ivid, ipcp)) = inner_vlan {
        f.extend_from_slice(&0x8100u16.to_be_bytes());
        let tci = ((u16::from(ipcp) & 0x7) << 13) | (ivid & 0x0FFF);
        f.extend_from_slice(&tci.to_be_bytes());
    }
    f.extend_from_slice(&ether_type.to_be_bytes());
    f.extend_from_slice(payload);
    f
}

fn make_arp_request(
    src_mac: [u8; 6],
    src_ip: Ipv4Addr,
    target_ip: Ipv4Addr,
    vlan: Option<u16>,
) -> Vec<u8> {
    let mut arp = Vec::with_capacity(28);
    arp.extend_from_slice(&1u16.to_be_bytes()); // Ethernet
    arp.extend_from_slice(&0x0800u16.to_be_bytes()); // IPv4
    arp.push(6);
    arp.push(4);
    arp.extend_from_slice(&1u16.to_be_bytes()); // Request
    arp.extend_from_slice(&src_mac);
    arp.extend_from_slice(&src_ip.octets());
    arp.extend_from_slice(&[0u8; 6]);
    arp.extend_from_slice(&target_ip.octets());
    make_eth_frame(
        [0xff; 6],
        src_mac,
        vlan.map(|v| (v, 0)),
        None,
        0x0806,
        &arp,
    )
}

fn sample_member(
    name: &str,
    ifindex: i32,
    bind_ifindex: i32,
    vlan_id: u16,
    rg: i32,
    shg: u16,
) -> L2MemberRuntime {
    L2MemberRuntime {
        name: name.to_string(),
        ifindex,
        bind_ifindex,
        vlan_id,
        native_vlan_id: 0,
        mtu: 1500,
        redundancy_group: rg,
        split_horizon_group: shg,
        egress_vlan_rewrite: L2VlanRewriteAction::MatchMemberVlan,
        filter_input: None,
        filter_output: None,
        link_up: true,
        remote_vtep: None,
    }
}

fn build_state_with_domain(bd: BridgeDomainRuntime, acls: L2AclState) -> L2State {
    let mut state = L2State {
        has_bridge_domains: true,
        acls,
        ..Default::default()
    };
    let bd_idx = 0u16;
    state.domain_by_name.insert(bd.name.clone(), bd_idx);
    state.domain_by_id.insert(bd.bd_id, bd_idx);
    if let Some(bvi) = &bd.bvi {
        state.bvi_by_ifindex.insert(bvi.irb_ifindex, bd_idx);
    }
    for (m_idx, m) in bd.members.iter().enumerate() {
        state.bridge_bind_ifindexes.insert(m.bind_ifindex);
        state.ingress_map.insert(
            L2IngressKey {
                bind_ifindex: m.bind_ifindex,
                vlan_id: m.vlan_id,
            },
            L2IngressBinding {
                bd_idx,
                member_idx: m_idx as u16,
            },
        );
        state
            .member_name_by_ifindex
            .insert(m.ifindex, m.name.clone());
    }
    state.domains.push(bd);
    state
}

#[test]
fn l2_fib_learn_move_static_aging_and_cap() {
    let fib = ShardedL2Fib::new();
    fib.set_domain_limits(1, 64, 10_000_000_000); // 10s aging, 64 entries cap (1/shard)

    let ep1 = L2Endpoint::LocalPort {
        ifindex: 10,
        bind_ifindex: 10,
        vlan_id: 0,
        redundancy_group: 0,
        split_horizon_group: 0,
    };
    let ep2 = L2Endpoint::LocalPort {
        ifindex: 11,
        bind_ifindex: 11,
        vlan_id: 100,
        redundancy_group: 0,
        split_horizon_group: 0,
    };
    let mac_a = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
    let mac_static = [0x02, 0x00, 0x00, 0x00, 0x00, 0x02];

    // Group/zero MACs refused.
    assert_eq!(
        fib.learn(1, [0xff; 6], ep1, 1_000),
        L2LearnOutcome::InvalidSourceMac
    );
    assert_eq!(
        fib.learn(1, [0x00; 6], ep1, 1_000),
        L2LearnOutcome::InvalidSourceMac
    );

    // Initial learn + debounced refresh + station move.
    assert_eq!(fib.learn(1, mac_a, ep1, 1_000_000_000), L2LearnOutcome::Learned);
    assert_eq!(fib.lookup(1, mac_a), Some((ep1, false)));
    assert_eq!(
        fib.learn(1, mac_a, ep1, 1_200_000_000),
        L2LearnOutcome::Refreshed
    );
    assert_eq!(
        fib.learn(1, mac_a, ep2, 2_000_000_000),
        L2LearnOutcome::Moved { previous: ep1 }
    );
    assert_eq!(fib.lookup(1, mac_a), Some((ep2, false)));

    // Static MAC precedence: immune to dynamic move and aging.
    assert!(fib.insert_static(1, mac_static, ep1, 2_000_000_000));
    assert_eq!(
        fib.learn(1, mac_static, ep2, 3_000_000_000),
        L2LearnOutcome::StaticProtected
    );
    assert_eq!(fib.lookup(1, mac_static), Some((ep1, true)));

    // Aging sweeps dynamic entry after 10s, keeps static entry.
    assert_eq!(fib.sweep_aged(11_000_000_000), 0);
    assert_eq!(fib.sweep_aged(12_000_000_000), 1);
    assert_eq!(fib.lookup(1, mac_a), None);
    assert_eq!(fib.lookup(1, mac_static), Some((ep1, true)));

    // RemoteVtep (#19576 hook) stores & resolves identically.
    let vtep_mac = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee];
    let vtep_ep = L2Endpoint::RemoteVtep {
        vni: 10000,
        vtep_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
        split_horizon_group: 1,
        redundancy_group: 0,
    };
    assert_eq!(fib.learn(1, vtep_mac, vtep_ep, 20_000_000_000), L2LearnOutcome::Learned);
    assert_eq!(fib.lookup(1, vtep_mac), Some((vtep_ep, false)));
}

#[test]
fn l2_fib_backward_shift_integrity_and_dos_cap() {
    let fib = ShardedL2Fib::new();
    fib.set_domain_limits(1, 256, 300_000_000_000);
    let ep = L2Endpoint::LocalPort {
        ifindex: 10,
        bind_ifindex: 10,
        vlan_id: 0,
        redundancy_group: 0,
        split_horizon_group: 0,
    };
    let mut installed = Vec::new();
    let mut full_hits = 0usize;
    for i in 1u32..=1200 {
        let mac = [0x02, 0x11, (i >> 24) as u8, (i >> 16) as u8, (i >> 8) as u8, i as u8];
        match fib.learn(1, mac, ep, 1_000_000_000) {
            L2LearnOutcome::Learned => installed.push(mac),
            L2LearnOutcome::TableFull => full_hits += 1,
            other => panic!("unexpected learn outcome: {other:?}"),
        }
    }
    assert!(full_hits > 0, "per-BD MAC cap must reject flood beyond bound");
    assert!(installed.len() <= 256, "installed count {} exceeded cap 256", installed.len());

    // Delete every even entry and verify every odd entry stays reachable (backward-shift).
    for (idx, mac) in installed.iter().enumerate() {
        if idx % 2 == 0 {
            assert!(fib.delete(1, *mac));
        }
    }
    for (idx, mac) in installed.iter().enumerate() {
        if idx % 2 == 1 {
            assert_eq!(
                fib.lookup(1, *mac),
                Some((ep, false)),
                "backward-shift broke probe chain for entry {idx}"
            );
        } else {
            assert_eq!(fib.lookup(1, *mac), None);
        }
    }
}

#[test]
fn l2_vlan_rewrite_push_pop_swap_and_mtu() {
    let dst = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
    let src = [0x02, 0x00, 0x00, 0x00, 0x00, 0x02];
    let payload = [0x45u8; 46];
    let untagged = make_eth_frame(dst, src, None, None, 0x0800, &payload);
    let tagged100 = make_eth_frame(dst, src, Some((100, 5)), None, 0x0800, &payload);

    let mut out = Vec::new();
    // Push VLAN 200 on untagged frame.
    let n = rewrite_l2_vlan(&untagged, L2VlanRewriteAction::MatchMemberVlan, 200, 1500, &mut out)
        .expect("push ok");
    assert_eq!(n, untagged.len() + 4);
    let f = L2FrameFields::parse(&out).expect("parse");
    assert!(f.has_outer_vlan);
    assert_eq!(f.outer_vlan_id, 200);
    assert_eq!(f.ether_type, 0x0800);

    // Pop VLAN 100 on tagged frame -> untagged.
    let n = rewrite_l2_vlan(&tagged100, L2VlanRewriteAction::MatchMemberVlan, 0, 1500, &mut out)
        .expect("pop ok");
    assert_eq!(n, tagged100.len() - 4);
    let f = L2FrameFields::parse(&out).expect("parse");
    assert!(!f.has_outer_vlan);
    assert_eq!(f.ether_type, 0x0800);

    // Swap VLAN 100 -> 300 while preserving PCP 5.
    let n = rewrite_l2_vlan(&tagged100, L2VlanRewriteAction::MatchMemberVlan, 300, 1500, &mut out)
        .expect("swap ok");
    assert_eq!(n, tagged100.len());
    let f = L2FrameFields::parse(&out).expect("parse");
    assert_eq!(f.outer_vlan_id, 300);
    assert_eq!(f.outer_pcp, 5);
    assert_eq!(f.ether_type, 0x0800);

    // MTU enforcement drops oversized payload.
    let err = rewrite_l2_vlan(&untagged, L2VlanRewriteAction::MatchMemberVlan, 0, 32, &mut out)
        .expect_err("must fail MTU");
    assert!(err, "expected MTU error flag");
}

#[test]
fn l2_acl_mac_mask_ethertype_vlan_pcp_count_and_policer() {
    let policer = Arc::new(acl::L2AclPolicer::new(100, 100));
    let mut acls = L2AclState::default();
    acls.policers.push(policer);
    acls.policer_by_name.insert("p1".to_string(), 0);

    let filter = L2AclFilter {
        name: "l2-in".to_string(),
        terms: vec![
            L2AclTerm {
                name: "drop-oui".to_string(),
                src_macs: vec![L2MacMatch::parse("02:aa:bb:00:00:00/ff:ff:ff:00:00:00").unwrap()],
                dst_macs: vec![],
                ether_types: vec![],
                outer_vlans: vec![],
                inner_vlans: vec![],
                pcps: vec![],
                action: L2AclAction::Discard,
                next_term: false,
                count_name: "c-drop".to_string(),
                policer_idx: None,
                counter: Arc::new(acl::L2AclCounter::default()),
                never_match: false,
            },
            L2AclTerm {
                name: "police-arp-vlan100".to_string(),
                src_macs: vec![],
                dst_macs: vec![],
                ether_types: vec![acl::parse_ether_type("arp").unwrap()],
                outer_vlans: vec![100],
                inner_vlans: vec![200],
                pcps: vec![3],
                action: L2AclAction::Accept,
                next_term: false,
                count_name: "c-arp".to_string(),
                policer_idx: Some(0),
                counter: Arc::new(acl::L2AclCounter::default()),
                never_match: false,
            },
            L2AclTerm {
                name: "allow-ipv4".to_string(),
                src_macs: vec![],
                dst_macs: vec![],
                ether_types: vec![0x0800],
                outer_vlans: vec![],
                inner_vlans: vec![],
                pcps: vec![],
                action: L2AclAction::Accept,
                next_term: false,
                count_name: "c-v4".to_string(),
                policer_idx: None,
                counter: Arc::new(acl::L2AclCounter::default()),
                never_match: false,
            },
        ],
        implicit_discard_counter: Arc::new(acl::L2AclCounter::default()),
    };
    acls.filters.push(filter);
    acls.filter_by_name.insert("l2-in".to_string(), 0);

    // Matching masked OUI -> Discard.
    let f1 = make_eth_frame(
        [0x02, 0x00, 0x00, 0x00, 0x00, 0x99],
        [0x02, 0xaa, 0xbb, 0x12, 0x34, 0x56],
        None,
        None,
        0x0800,
        &[0u8; 46],
    );
    assert_eq!(
        acls.evaluate(0, &L2FrameFields::parse(&f1).unwrap(), 1_000_000_000),
        L2AclVerdict::Discard
    );

    // QinQ ARP with outer VLAN 100, inner VLAN 200, PCP 3 -> first conforms (68B <= 100B burst),
    // second exceeds burst at same timestamp -> PolicerDiscard.
    let f2 = make_eth_frame(
        [0xff; 6],
        [0x02, 0x11, 0x22, 0x33, 0x44, 0x55],
        Some((100, 3)),
        Some((200, 1)),
        0x0806,
        &[0u8; 46],
    );
    let parsed2 = L2FrameFields::parse(&f2).unwrap();
    assert_eq!(acls.evaluate(0, &parsed2, 1_000_000_000), L2AclVerdict::Accept);
    assert_eq!(
        acls.evaluate(0, &parsed2, 1_000_000_000),
        L2AclVerdict::PolicerDiscard
    );

    // Unmatched EtherType (IPv6) -> implicit final discard.
    let f3 = make_eth_frame(
        [0x02, 0x00, 0x00, 0x00, 0x00, 0x99],
        [0x02, 0x11, 0x22, 0x33, 0x44, 0x55],
        None,
        None,
        0x86DD,
        &[0u8; 46],
    );
    assert_eq!(
        acls.evaluate(0, &L2FrameFields::parse(&f3).unwrap(), 1_000_000_000),
        L2AclVerdict::Discard
    );

    let counters = acls.snapshot_counters();
    assert_eq!(counters[0].packets, 1);
    assert_eq!(counters[1].packets, 2);
}

#[test]
fn l2_switching_flood_hairpin_split_horizon_and_irb_bvi_roundtrip() {
    let bvi_mac = [0x02, 0xbf, 0xbd, 0x00, 0x01, 0xaa];
    let host_a = [0x02, 0x00, 0x00, 0x00, 0x00, 0x0a];
    let host_b = [0x02, 0x00, 0x00, 0x00, 0x00, 0x0b];
    let bvi_ip = Ipv4Addr::new(10, 100, 0, 1);
    let host_a_ip = Ipv4Addr::new(10, 100, 0, 10);

    let bd = BridgeDomainRuntime {
        bd_id: 1,
        name: "bd100".to_string(),
        vlan_ids: vec![100],
        mac_aging_ns: 300_000_000_000,
        mac_table_size: 4096,
        members: vec![
            sample_member("ge-0/0/0.0", 10, 10, 0, 0, 0),
            sample_member("ge-0/0/1.100", 110, 11, 100, 0, 0),
            sample_member("vxlan-1", 200, 20, 0, 0, 7),
            sample_member("vxlan-2", 201, 21, 0, 0, 7),
        ],
        bvi: Some(L2BviRuntime {
            irb_name: "irb.100".to_string(),
            irb_ifindex: 500,
            bd_id: 1,
            mac: bvi_mac,
            ipv4_addrs: vec![bvi_ip],
            ipv6_addrs: vec![Ipv6Addr::new(0x2001, 0xdb8, 0x100, 0, 0, 0, 0, 1)],
            redundancy_group: 0,
            vrrp_groups: Vec::new(),
        }),
        static_macs: vec![],
        filter_input: None,
        filter_output: None,
        vxlan: None,
    };

    let state = build_state_with_domain(bd, L2AclState::default());
    let runtime = SharedL2Runtime::new();
    runtime.reconcile_state(&state, 1_000_000_000);

    // 1. Host A -> unknown Host B floods to ge-0/0/1.100 (pushed VLAN 100), vxlan-1, vxlan-2
    //    (never hairpins back to ge-0/0/0.0).
    let f_ab = make_eth_frame(host_b, host_a, None, None, 0x0800, &[0x45u8; 46]);
    match evaluate_l2_ingress(&state, &runtime, 10, 0, &f_ab, 2_000_000_000, |_| true) {
        L2IngressAction::FloodTx { targets, bvi_punt, .. } => {
            assert!(bvi_punt.is_none(), "unknown unicast must not punt to BVI");
            assert_eq!(targets.len(), 3);
            assert!(targets.iter().all(|t| t.bind_ifindex != 10));
            let vlan_copy = targets.iter().find(|t| t.bind_ifindex == 11).unwrap();
            let parsed = L2FrameFields::parse(&vlan_copy.frame_bytes).unwrap();
            assert_eq!(parsed.outer_vlan_id, 100);
        }
        other => panic!("expected FloodTx, got {other:?}"),
    }

    // 2. Host B replies on ge-0/0/1.100 (VLAN 100) -> known unicast to Host A on ge-0/0/0.0 (popped VLAN!).
    let f_ba = make_eth_frame(host_a, host_b, Some((100, 0)), None, 0x0800, &[0x45u8; 46]);
    match evaluate_l2_ingress(&state, &runtime, 11, 100, &f_ba, 3_000_000_000, |_| true) {
        L2IngressAction::UnicastTx(target) => {
            assert_eq!(target.bind_ifindex, 10);
            assert_eq!(target.vlan_id, 0);
            let parsed = L2FrameFields::parse(&target.frame_bytes).unwrap();
            assert!(!parsed.has_outer_vlan);
        }
        other => panic!("expected UnicastTx, got {other:?}"),
    }

    // 3. Hairpin check: Host A sends frame addressed to Host A on port 10 -> Drop(Hairpin).
    let f_aa = make_eth_frame(host_a, host_a, None, None, 0x0800, &[0x45u8; 46]);
    assert_eq!(
        evaluate_l2_ingress(&state, &runtime, 10, 0, &f_aa, 3_500_000_000, |_| true),
        L2IngressAction::Drop(L2DropReason::Hairpin)
    );

    // 4. Split-horizon check: broadcast from vxlan-1 (shg=7) must NOT flood to vxlan-2 (shg=7).
    let f_vxlan_bcast = make_eth_frame([0xff; 6], [0x02, 0x99, 0, 0, 0, 1], None, None, 0x0800, &[0x45u8; 46]);
    match evaluate_l2_ingress(&state, &runtime, 20, 0, &f_vxlan_bcast, 4_000_000_000, |_| true) {
        L2IngressAction::FloodTx { targets, bvi_punt, .. } => {
            assert!(bvi_punt.is_some(), "broadcast punts to BVI");
            assert!(targets.iter().all(|t| t.bind_ifindex != 20 && t.bind_ifindex != 21));
            assert_eq!(targets.len(), 2); // only local ports 10 and 11
        }
        other => panic!("expected FloodTx, got {other:?}"),
    }

    // 5. ARP Request for BVI IP -> direct userspace ARP reply synthesized!
    let arp_req = make_arp_request(host_a, host_a_ip, bvi_ip, None);
    match evaluate_l2_ingress(&state, &runtime, 10, 0, &arp_req, 5_000_000_000, |_| true) {
        L2IngressAction::FloodTx { bvi_punt: Some(punt), .. } => {
            let reply = punt.control_reply.expect("expected direct BVI ARP reply");
            assert_eq!(reply.bind_ifindex, 10);
            assert_eq!(&reply.frame_bytes[0..6], &host_a);
            assert_eq!(&reply.frame_bytes[6..12], &bvi_mac);
            assert_eq!(u16::from_be_bytes([reply.frame_bytes[20], reply.frame_bytes[21]]), 2);
        }
        other => panic!("expected FloodTx with BVI ARP reply, got {other:?}"),
    }

    // 6. IRB L2->L3 termination: Host B on VLAN 100 sends IPv6 frame to BVI MAC -> BviTerminate with untagged frame.
    let f_to_bvi = make_eth_frame(bvi_mac, host_b, Some((100, 0)), None, 0x86DD, &[0x60u8; 40]);
    match evaluate_l2_ingress(&state, &runtime, 11, 100, &f_to_bvi, 6_000_000_000, |_| true) {
        L2IngressAction::BviTerminate {
            irb_ifindex,
            bd_id,
            untagged_frame,
        } => {
            assert_eq!(irb_ifindex, 500);
            assert_eq!(bd_id, 1);
            let untagged = untagged_frame.expect("VLAN tag stripped for IRB L3");
            assert_eq!(u16::from_be_bytes([untagged[12], untagged[13]]), 0x86DD);
        }
        other => panic!("expected BviTerminate, got {other:?}"),
    }

    // 7. IRB L3->L2 injection: routed packet targeting irb.100 (ifindex 500) with dst=host_b
    //    hits L2Fib and transmits directly out ge-0/0/1.100 with VLAN 100 pushed!
    let routed_to_b = make_eth_frame(host_b, bvi_mac, None, None, 0x86DD, &[0x60u8; 40]);
    match evaluate_l3_to_bvi_egress(&state, &runtime, 500, &routed_to_b, 7_000_000_000, |_| true) {
        L3ToBviAction::UnicastTx(target) => {
            assert_eq!(target.bind_ifindex, 11);
            assert_eq!(target.vlan_id, 100);
            let parsed = L2FrameFields::parse(&target.frame_bytes).unwrap();
            assert_eq!(parsed.outer_vlan_id, 100);
            assert_eq!(parsed.dst_mac, host_b);
            assert_eq!(parsed.src_mac, bvi_mac);
        }
        other => panic!("expected UnicastTx, got {other:?}"),
    }

    // 8. IRB L3->L2 unknown unicast floods to all active members.
    let unknown_host = [0x02, 0x00, 0x00, 0x00, 0x00, 0xfe];
    let routed_unknown = make_eth_frame(unknown_host, bvi_mac, None, None, 0x0800, &[0x45u8; 40]);
    match evaluate_l3_to_bvi_egress(&state, &runtime, 500, &routed_unknown, 8_000_000_000, |_| true) {
        L3ToBviAction::FloodTx { targets, .. } => {
            assert_eq!(targets.len(), 4);
        }
        other => panic!("expected FloodTx, got {other:?}"),
    }
}

#[test]
fn l2_ha_rg_gating_prevents_standby_learning_and_purges_on_failover() {
    let host_a = [0x02, 0x00, 0x00, 0x00, 0x00, 0x0a];
    let host_b = [0x02, 0x00, 0x00, 0x00, 0x00, 0x0b];
    let bd = BridgeDomainRuntime {
        bd_id: 1,
        name: "bd-ha".to_string(),
        vlan_ids: vec![10],
        mac_aging_ns: 300_000_000_000,
        mac_table_size: 4096,
        members: vec![
            sample_member("reth0.10", 10, 10, 10, 1, 0),
            sample_member("reth1.10", 11, 11, 10, 1, 0),
        ],
        bvi: None,
        static_macs: vec![],
        filter_input: None,
        filter_output: None,
        vxlan: None,
    };
    let state = build_state_with_domain(bd, L2AclState::default());
    let runtime = SharedL2Runtime::new();
    runtime.reconcile_state(&state, 1_000_000_000);

    let f = make_eth_frame(host_b, host_a, Some((10, 0)), None, 0x0800, &[0x45u8; 46]);
    // Inactive RG 1 -> dropped, nothing learned, nothing flooded!
    assert_eq!(
        evaluate_l2_ingress(&state, &runtime, 10, 10, &f, 2_000_000_000, |_| false),
        L2IngressAction::Drop(L2DropReason::HaInactive)
    );
    assert_eq!(runtime.fib.len(), 0);
    assert_eq!(runtime.stats.snapshot().ha_inactive_dropped, 1);

    // Active RG 1 -> learns and floods.
    match evaluate_l2_ingress(&state, &runtime, 10, 10, &f, 3_000_000_000, |rg| rg == 1) {
        L2IngressAction::FloodTx { targets, .. } => assert_eq!(targets.len(), 1),
        other => panic!("expected FloodTx on active RG, got {other:?}"),
    }
    assert_eq!(runtime.fib.len(), 1);

    // RG 1 failover / demotion -> purge_rg removes stale learned MACs immediately!
    assert_eq!(runtime.purge_rg(1), 1);
    assert_eq!(runtime.fib.len(), 0);
}

#[test]
fn l2_fib_hpc_layout_exact_per_bd_cap_and_static_isolation() {
    assert_eq!(std::mem::align_of::<fib::PaddedShard>(), 128);
    assert_eq!(std::mem::size_of::<fib::PaddedShard>() % 128, 0);
    assert!(std::mem::size_of::<fib::L2Slot>() <= 64);

    let fib = ShardedL2Fib::new();
    fib.set_domain_limits(1, 5, 300_000_000_000); // exact aggregate dynamic cap = 5
    let ep = L2Endpoint::LocalPort {
        ifindex: 10,
        bind_ifindex: 10,
        vlan_id: 0,
        redundancy_group: 0,
        split_horizon_group: 0,
    };

    // Static/BVI MACs MUST NOT consume dynamic capacity!
    let epoch = fib.next_static_epoch();
    for s in 1u8..=4 {
        assert!(fib.insert_static_with_epoch(1, [0x02, 0xaa, 0, 0, 0, s], ep, 1_000, epoch));
    }
    assert_eq!(fib.dynamic_count_for_domain(1), 0);

    // Exactly 5 dynamic MACs succeed; 6th fails with TableFull.
    for d in 1u8..=5 {
        assert_eq!(
            fib.learn(1, [0x02, 0xbb, 0, 0, 0, d], ep, 2_000),
            L2LearnOutcome::Learned
        );
    }
    assert_eq!(fib.dynamic_count_for_domain(1), 5);
    assert_eq!(
        fib.learn(1, [0x02, 0xbb, 0, 0, 0, 6], ep, 2_000),
        L2LearnOutcome::TableFull
    );

    // Atomic mark-and-sweep static reconciliation: update epoch with 2 kept + 1 new,
    // verify the 2 kept NEVER disappear and the 2 dropped are swept cleanly.
    let epoch2 = fib.next_static_epoch();
    assert!(fib.insert_static_with_epoch(1, [0x02, 0xaa, 0, 0, 0, 1], ep, 3_000, epoch2));
    assert!(fib.insert_static_with_epoch(1, [0x02, 0xaa, 0, 0, 0, 2], ep, 3_000, epoch2));
    assert!(fib.insert_static_with_epoch(1, [0x02, 0xaa, 0, 0, 0, 9], ep, 3_000, epoch2));
    assert_eq!(fib.sweep_stale_static_entries(epoch2), 2);
    assert!(fib.lookup(1, [0x02, 0xaa, 0, 0, 0, 1]).is_some());
    assert!(fib.lookup(1, [0x02, 0xaa, 0, 0, 0, 2]).is_some());
    assert!(fib.lookup(1, [0x02, 0xaa, 0, 0, 0, 9]).is_some());
    assert!(fib.lookup(1, [0x02, 0xaa, 0, 0, 0, 3]).is_none());
    assert!(fib.lookup(1, [0x02, 0xaa, 0, 0, 0, 4]).is_none());
}

#[test]
fn l2_stable_bd_id_prevents_cross_bd_fdb_leakage_on_delete() {
    let runtime = SharedL2Runtime::new();
    let mut snap1 = crate::protocol::ConfigSnapshot::default();
    snap1.bridge_domains = vec![
        crate::protocol::BridgeDomainSnapshot {
            name: "bd_a".into(),
            vlan_ids: vec![10],
            members: vec![crate::protocol::BridgeMemberSnapshot {
                name: "ge-0/0/0.0".into(),
                ifindex: 10,
                bind_ifindex: 10,
                ..Default::default()
            }],
            ..Default::default()
        },
        crate::protocol::BridgeDomainSnapshot {
            name: "bd_b".into(),
            vlan_ids: vec![20],
            members: vec![crate::protocol::BridgeMemberSnapshot {
                name: "ge-0/0/1.0".into(),
                ifindex: 11,
                bind_ifindex: 11,
                ..Default::default()
            }],
            ..Default::default()
        },
    ];
    let st1 = build::build_l2_state(&snap1, &runtime);
    runtime.reconcile_state(&st1, 1_000);
    let id_a = st1.domain_id_by_name("bd_a").unwrap();
    let id_b = st1.domain_id_by_name("bd_b").unwrap();
    assert_ne!(id_a, id_b);

    let ep_a = st1.domains[0].members[0].to_endpoint();
    let ep_b = st1.domains[1].members[0].to_endpoint();
    let mac_a = [0x02, 0x01, 0, 0, 0, 1];
    let mac_b = [0x02, 0x02, 0, 0, 0, 2];
    assert_eq!(runtime.fib.learn(id_a, mac_a, ep_a, 2_000), L2LearnOutcome::Learned);
    assert_eq!(runtime.fib.learn(id_b, mac_b, ep_b, 2_000), L2LearnOutcome::Learned);

    // Delete bd_a -> bd_b MUST retain its own stable bd_id and ONLY mac_b survives!
    let mut snap2 = snap1.clone();
    snap2.bridge_domains.remove(0);
    let st2 = build::build_l2_state(&snap2, &runtime);
    runtime.reconcile_state(&st2, 3_000);
    assert_eq!(st2.domain_id_by_name("bd_b"), Some(id_b));
    assert_eq!(runtime.fib.lookup(id_a, mac_a), None);
    assert_eq!(runtime.fib.lookup(id_b, mac_a), None);
    assert_eq!(runtime.fib.lookup(id_b, mac_b), Some((ep_b, false)));
}

#[test]
fn l2_bvi_unicast_arp_refresh_reflection_guard_ndp_ns_and_untagged_pvid() {
    let bvi_mac = [0x02, 0xbf, 0xbd, 0x00, 0x01, 0x55];
    let host_mac = [0x02, 0x00, 0x00, 0x00, 0x00, 0x42];
    let bvi_v4 = Ipv4Addr::new(10, 50, 0, 1);
    let host_v4 = Ipv4Addr::new(10, 50, 0, 42);
    let bvi_v6 = Ipv6Addr::new(0x2001, 0xdb8, 0x50, 0, 0, 0, 0, 1);
    let host_v6 = Ipv6Addr::new(0x2001, 0xdb8, 0x50, 0, 0, 0, 0, 42);

    let mut trunk_native = sample_member("ge-0/0/0.50", 50, 10, 50, 0, 0);
    trunk_native.native_vlan_id = 50; // trunk native VLAN transmits UNTAGGED!

    let bd = BridgeDomainRuntime {
        bd_id: 1,
        name: "bd50".into(),
        vlan_ids: vec![50],
        mac_aging_ns: 300_000_000_000,
        mac_table_size: 1024,
        members: vec![trunk_native],
        bvi: Some(L2BviRuntime {
            irb_name: "irb.50".into(),
            irb_ifindex: 500,
            bd_id: 1,
            mac: bvi_mac,
            ipv4_addrs: vec![bvi_v4],
            ipv6_addrs: vec![bvi_v6],
            redundancy_group: 0,
            vrrp_groups: Vec::new(),
        }),
        static_macs: vec![],
        filter_input: None,
        filter_output: None,
        vxlan: None,
    };
    let state = build_state_with_domain(bd, L2AclState::default());
    let runtime = SharedL2Runtime::new();
    runtime.reconcile_state(&state, 1_000);

    // 1. Unicast ARP Request to BVI MAC (RFC 1122 gateway refresh) -> BviControlReply, untagged (native VLAN!).
    let mut ucast_arp = make_arp_request(host_mac, host_v4, bvi_v4, Some(50));
    ucast_arp[0..6].copy_from_slice(&bvi_mac);
    match evaluate_l2_ingress(&state, &runtime, 10, 50, &ucast_arp, 2_000, |_| true) {
        L2IngressAction::BviControlReply {
            irb_ifindex: _,
            reply,
            learned_neighbor,
        } => {
            assert_eq!(reply.vlan_id, 0, "native VLAN egress must be untagged");
            let parsed = L2FrameFields::parse(reply.frame_bytes.as_slice()).unwrap();
            assert!(!parsed.has_outer_vlan);
            assert_eq!(parsed.ether_type, 0x0806);
            assert_eq!(parsed.dst_mac, host_mac);
            let hint = learned_neighbor.expect("expected neighbor hint");
            assert_eq!(hint.ip, IpAddr::V4(host_v4));
            assert_eq!(hint.mac, host_mac);
        }
        other => panic!("expected BviControlReply for unicast ARP refresh, got {other:?}"),
    }

    // 2. ARP reflection guard: multicast sender_mac inside ARP payload must NOT synthesize reply!
    let mut bad_arp = make_arp_request([0xff; 6], host_v4, bvi_v4, Some(50));
    bad_arp[6..12].copy_from_slice(&host_mac);
    match evaluate_l2_ingress(&state, &runtime, 10, 50, &bad_arp, 3_000, |_| true) {
        L2IngressAction::FloodTx { bvi_punt: Some(punt), .. } => {
            assert!(punt.control_reply.is_none(), "multicast sender_mac must not elicit ARP reply");
        }
        other => panic!("expected FloodTx without ARP reply, got {other:?}"),
    }

    // 3. IPv6 NDP Neighbor Solicitation (multicast solicited-node) -> BVI synthesizes NDP NA!
    let mut ipv6_ns = Vec::with_capacity(72);
    // IPv6 header (40B)
    ipv6_ns.extend_from_slice(&[0x60, 0, 0, 0]);
    ipv6_ns.extend_from_slice(&32u16.to_be_bytes()); // payload len = 24 + 8
    ipv6_ns.push(58); // ICMPv6
    ipv6_ns.push(255); // hop limit
    ipv6_ns.extend_from_slice(&host_v6.octets());
    ipv6_ns.extend_from_slice(
        &Ipv6Addr::new(0xff02, 0, 0, 0, 0, 1, 0xff00, 1).octets(),
    );
    // ICMPv6 NS (24B) + Source LLADDR option (8B)
    ipv6_ns.extend_from_slice(&[135, 0, 0, 0, 0, 0, 0, 0]);
    ipv6_ns.extend_from_slice(&bvi_v6.octets());
    ipv6_ns.extend_from_slice(&[1, 1]);
    ipv6_ns.extend_from_slice(&host_mac);
    let ns_frame = make_eth_frame(
        [0x33, 0x33, 0xff, 0x00, 0x00, 0x01],
        host_mac,
        Some((50, 0)),
        None,
        0x86DD,
        &ipv6_ns,
    );
    match evaluate_l2_ingress(&state, &runtime, 10, 50, &ns_frame, 4_000, |_| true) {
        L2IngressAction::FloodTx { bvi_punt: Some(punt), .. } => {
            let reply = punt.control_reply.expect("expected synthesized IPv6 NDP NA");
            assert_eq!(reply.vlan_id, 0, "native VLAN NA egress must be untagged");
            let bytes = reply.frame_bytes.as_slice();
            assert_eq!(&bytes[0..6], &host_mac);
            assert_eq!(&bytes[6..12], &bvi_mac);
            assert_eq!(bytes[54], 136, "ICMPv6 type 136 Neighbor Advertisement");
            assert_eq!(bytes[58], 0xE0, "Router|Solicited|Override flags");
            assert_eq!(&bytes[80..86], &bvi_mac, "Target LLADDR option");
            let hint = punt.learned_neighbor.expect("expected v6 neighbor hint");
            assert_eq!(hint.ip, IpAddr::V6(host_v6));
            assert_eq!(hint.mac, host_mac);
        }
        other => panic!("expected FloodTx with NDP NA reply, got {other:?}"),
    }

    // 4. UMEM_FRAME_SIZE (4096) guard in rewrite_l2_vlan.
    let huge = vec![0u8; vlan::L2_MAX_FRAME_BYTES];
    let mut out = Vec::new();
    let err = rewrite_l2_vlan(&huge, L2VlanRewriteAction::Push(100), 100, 9000, &mut out)
        .expect_err("pushing tag past 4096 UMEM ceiling must fail");
    assert!(err);
}

#[test]
fn l2_acl_fail_closed_truncated_vlan_tpid_match_policer_math_and_ha_lease() {
    // 1. Truncated 0x8100 frame rejected cleanly.
    let trunc = [0u8, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 2, 0x81, 0x00, 0x00];
    assert!(L2FrameFields::parse(&trunc).is_none());

    // 2. `from ether-type vlan` matches outer 0x8100 TPID.
    let tagged = make_eth_frame([2; 6], [4; 6], Some((100, 2)), None, 0x0800, &[0; 46]);
    let fields = L2FrameFields::parse(&tagged).unwrap();
    assert!(fields.matches_ether_type(0x8100));
    assert!(fields.matches_ether_type(0x0800));

    // 3. Unresolved filter/policer names fail CLOSED (Discard / PolicerDiscard).
    let acls = L2AclState::default();
    let missing_idx = acls.filter_index("does-not-exist").expect("non-empty name returns sentinel");
    assert_eq!(
        acls.evaluate(missing_idx, &fields, 1_000),
        L2AclVerdict::Discard
    );

    // 4. Policer: bandwidth_bps = 4 clamps to >= 1 B/s (never unlimited!) and preserves fractional ns.
    let tiny = acl::L2AclPolicer::from_bandwidth_bps(4, 64);
    assert_eq!(tiny.rate_bytes_per_sec, 1);
    assert!(tiny.allow(64, 1_000_000_000));
    assert!(!tiny.allow(64, 1_000_000_000), "tiny bps policer must NOT be unlimited");

    let frac = acl::L2AclPolicer::new(1000, 100); // 1 byte per 1 ms
    assert!(frac.allow(100, 1_000_000_000)); // drain bucket at t=1.000s
    // Advance 1.5ms -> 1 byte refilled, 0.5ms remainder preserved!
    assert!(!frac.allow(2, 1_001_500_000));
    // Advance another 0.5ms (to t=1.002s) -> 0.5ms + 0.5ms = 1ms -> 2nd byte available!
    assert!(frac.allow(2, 1_002_000_000));

    // 5. Lease-aware HA check: fails closed after lease expiry and supports RG >= 64.
    let rt = SharedL2Runtime::new();
    let mut groups = std::collections::BTreeMap::new();
    groups.insert(
        1,
        L2HaGroupLease {
            active: true,
            active_until_secs: 100,
        },
    );
    groups.insert(
        70,
        L2HaGroupLease {
            active: true,
            active_until_secs: 200,
        },
    );
    rt.set_ha_groups(groups);
    assert!(rt.is_rg_active_at(1, 100));
    assert!(!rt.is_rg_active_at(1, 101), "expired lease must fail closed");
    assert!(rt.is_rg_active_at(70, 200), "RG >= 64 must work cleanly");
    assert!(!rt.is_rg_active_at(70, 201));
}

#[path = "../../../userspace-xdp/src/early_filter.rs"]
mod shim_early_filter;

#[test]
fn xdp_shim_early_filter_bridge_domain_port_steers_bum_to_userspace() {
    let non_bd_flags = 1u8; // ADJUDICATED only
    let bd_flags = 1u8 | shim_early_filter::INGRESS_IFACE_FLAG_BRIDGE_DOMAIN;

    assert!(!shim_early_filter::bridge_domain_port_steers_to_userspace(0));
    assert!(!shim_early_filter::bridge_domain_port_steers_to_userspace(non_bd_flags));
    assert!(!shim_early_filter::bridge_domain_port_steers_to_userspace(
        shim_early_filter::INGRESS_IFACE_FLAG_BRIDGE_DOMAIN
    ));
    assert!(shim_early_filter::bridge_domain_port_steers_to_userspace(bd_flags));

    // IPv4 broadcast & multicast pass early on non-BD ports, stay on AF_XDP on BD ports.
    assert!(shim_early_filter::ipv4_early_pass_to_kernel_for_port(0xffff_ffff, non_bd_flags));
    assert!(!shim_early_filter::ipv4_early_pass_to_kernel_for_port(0xffff_ffff, bd_flags));
    assert!(shim_early_filter::ipv4_early_pass_to_kernel_for_port(0xe000_0001, non_bd_flags));
    assert!(!shim_early_filter::ipv4_early_pass_to_kernel_for_port(0xe000_0001, bd_flags));

    // IPv6 solicited-node NDP multicast passes early on non-BD ports, stays on AF_XDP on BD ports.
    let sn_mcast = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 1, 0xff00, 1).octets();
    assert!(shim_early_filter::ipv6_early_pass_to_kernel_for_port(sn_mcast, false, non_bd_flags));
    assert!(!shim_early_filter::ipv6_early_pass_to_kernel_for_port(sn_mcast, false, bd_flags));
}

#[test]
fn l2_access_port_untagged_ingress_and_egress_with_trunk_peer_19658() {
    use super::build::build_l2_state;
    use crate::protocol::{BridgeDomainSnapshot, BridgeMemberSnapshot, ConfigSnapshot};
    let mut snap = ConfigSnapshot::default();
    snap.bridge_domains.push(BridgeDomainSnapshot {
        name: "bd100".to_string(),
        vlan_ids: vec![100],
        members: vec![
            BridgeMemberSnapshot {
                name: "ge-0/0/1.100".to_string(),
                ifindex: 110,
                bind_ifindex: 10,
                vlan_id: 0, // access member preserved as untagged (#19658)
                mtu: 1500,
                ..Default::default()
            },
            BridgeMemberSnapshot {
                name: "ge-0/0/2.100".to_string(),
                ifindex: 120,
                bind_ifindex: 20,
                vlan_id: 100, // trunk control member tagged VLAN 100
                mtu: 1500,
                ..Default::default()
            },
        ],
        ..Default::default()
    });
    let runtime = SharedL2Runtime::new();
    let state = build_l2_state(&snap, &runtime);
    runtime.reconcile_state(&state, 1_000);

    let host_a = [0x02, 0xaa, 0x00, 0x00, 0x00, 0x01];
    let host_b = [0x02, 0xbb, 0x00, 0x00, 0x00, 0x02];

    // 1. Untagged frame arriving on access port ge-0/0/1.100 matches ingress and floods tagged 100 to trunk.
    let untagged_a = make_eth_frame(host_b, host_a, None, None, 0x0800, &[0u8; 46]);
    match evaluate_l2_ingress(&state, &runtime, 10, 0, &untagged_a, 2_000, |_| true) {
        L2IngressAction::FloodTx { targets, .. } => {
            assert_eq!(targets.len(), 1);
            assert_eq!(targets[0].bind_ifindex, 20);
            assert_eq!(targets[0].vlan_id, 100);
            assert_eq!(
                u16::from_be_bytes([targets[0].frame_bytes[12], targets[0].frame_bytes[13]]),
                0x8100,
                "trunk egress must carry 802.1Q tag"
            );
        }
        other => panic!("expected untagged access ingress to flood to trunk, got {other:?}"),
    }

    // 2. Tagged VLAN 100 reply arriving on trunk port unicasts untagged out the access port.
    let tagged_b = make_eth_frame(host_a, host_b, Some((100, 0)), None, 0x0800, &[0u8; 46]);
    match evaluate_l2_ingress(&state, &runtime, 20, 100, &tagged_b, 3_000, |_| true) {
        L2IngressAction::UnicastTx(target) => {
            assert_eq!(target.bind_ifindex, 10);
            assert_eq!(target.vlan_id, 0);
            assert_eq!(
                u16::from_be_bytes([target.frame_bytes[12], target.frame_bytes[13]]),
                0x0800,
                "access egress must be untagged"
            );
        }
        other => {
            panic!("expected tagged trunk reply to unicast untagged to access port, got {other:?}")
        }
    }
}

#[test]
fn l2_static_mac_replacement_in_full_shard_retries_after_sweep_19659() {
    use super::build::build_l2_state;
    use crate::protocol::{
        BridgeDomainSnapshot, BridgeMemberSnapshot, BridgeStaticMacSnapshot, ConfigSnapshot,
    };
    let runtime = SharedL2Runtime::new();
    let mut base_snap = ConfigSnapshot::default();
    base_snap.bridge_domains.push(BridgeDomainSnapshot {
        name: "bd-full".to_string(),
        vlan_ids: vec![10],
        members: vec![BridgeMemberSnapshot {
            name: "ge-0/0/1.0".to_string(),
            ifindex: 10,
            bind_ifindex: 10,
            vlan_id: 0,
            mtu: 1500,
            ..Default::default()
        }],
        ..Default::default()
    });
    let init_state = build_l2_state(&base_snap, &runtime);
    let bd_id = init_state.domains[0].bd_id;

    // Collect L2_FIB_SHARD_MAX_LOAD + 1 distinct unicast MACs that map to shard 0.
    let target_shard = 0usize;
    let need = fib::L2_FIB_SHARD_MAX_LOAD + 1;
    let mut shard_macs: Vec<[u8; 6]> = Vec::with_capacity(need);
    let mut seq: u32 = 1;
    while shard_macs.len() < need {
        let mac = [
            0x02,
            0x55,
            ((seq >> 24) & 0xff) as u8,
            ((seq >> 16) & 0xff) as u8,
            ((seq >> 8) & 0xff) as u8,
            (seq & 0xff) as u8,
        ];
        if runtime.fib.shard_index_for(bd_id, mac) == target_shard {
            shard_macs.push(mac);
        }
        seq += 1;
    }
    let fmt_mac = |m: [u8; 6]| {
        format!(
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            m[0], m[1], m[2], m[3], m[4], m[5]
        )
    };

    // Fill shard 0 to exact L2_FIB_SHARD_MAX_LOAD (384) static entries.
    let mut snap1 = base_snap.clone();
    snap1.bridge_domains[0].static_macs = shard_macs[..fib::L2_FIB_SHARD_MAX_LOAD]
        .iter()
        .map(|&m| BridgeStaticMacSnapshot {
            mac: fmt_mac(m),
            interface: "ge-0/0/1.0".to_string(),
            vlan_id: 10,
        })
        .collect();
    let state1 = build_l2_state(&snap1, &runtime);
    runtime.reconcile_state(&state1, 1_000);
    assert_eq!(runtime.fib.len(), fib::L2_FIB_SHARD_MAX_LOAD);
    assert_eq!(runtime.stats.snapshot().learn_full, 0);

    // Replace the last static MAC with a distinct same-shard MAC while shard 0 is full.
    let removed_mac = shard_macs[fib::L2_FIB_SHARD_MAX_LOAD - 1];
    let added_mac = shard_macs[fib::L2_FIB_SHARD_MAX_LOAD];
    let mut snap2 = base_snap;
    snap2.bridge_domains[0].static_macs = shard_macs[..fib::L2_FIB_SHARD_MAX_LOAD - 1]
        .iter()
        .chain(std::iter::once(&added_mac))
        .map(|&m| BridgeStaticMacSnapshot {
            mac: fmt_mac(m),
            interface: "ge-0/0/1.0".to_string(),
            vlan_id: 10,
        })
        .collect();
    let state2 = build_l2_state(&snap2, &runtime);
    runtime.reconcile_state(&state2, 2_000);

    assert!(
        runtime.fib.lookup(bd_id, removed_mac).is_none(),
        "stale replaced static MAC must be swept"
    );
    assert!(
        runtime.fib.lookup(bd_id, added_mac).is_some(),
        "replacement static MAC in full shard must be installed after sweep"
    );
    for &kept in &shard_macs[..fib::L2_FIB_SHARD_MAX_LOAD - 1] {
        assert!(
            runtime.fib.lookup(bd_id, kept).is_some(),
            "unchanged static MAC must remain installed"
        );
    }
    assert_eq!(runtime.fib.len(), fib::L2_FIB_SHARD_MAX_LOAD);
    assert_eq!(
        runtime.stats.snapshot().learn_full,
        0,
        "full-shard replacement that fits after sweep must not count learn_full"
    );

    // Also verify atomic per-shard sweep+retry evicts a dynamic entry so a high-priority
    // static MAC never loses to dynamic MACs, and counts learn_full when full of active statics.
    let dyn_mac = shard_macs[fib::L2_FIB_SHARD_MAX_LOAD - 1]; // currently absent after sweep
    let mut extra_macs: Vec<[u8; 6]> = Vec::new();
    while extra_macs.len() < 2 {
        let mac = [
            0x02,
            0x55,
            ((seq >> 24) & 0xff) as u8,
            ((seq >> 16) & 0xff) as u8,
            ((seq >> 8) & 0xff) as u8,
            (seq & 0xff) as u8,
        ];
        if runtime.fib.shard_index_for(bd_id, mac) == target_shard {
            extra_macs.push(mac);
        }
        seq += 1;
    }
    // Delete one static to make room for a dynamic learn, filling shard 0 with 383 statics + 1 dynamic.
    assert!(runtime.fib.delete(bd_id, added_mac));
    let ep_local = L2Endpoint::LocalPort {
        ifindex: 10,
        bind_ifindex: 10,
        vlan_id: 0,
        redundancy_group: 0,
        split_horizon_group: 0,
    };
    let _ = runtime.fib.learn(bd_id, dyn_mac, ep_local, 2_500);
    assert_eq!(runtime.fib.len(), fib::L2_FIB_SHARD_MAX_LOAD);

    // Reconcile 384 active statics (replacing nothing stale, shard full because of dyn_mac):
    // atomic sweep+retry evicts dyn_mac so the configured static MAC succeeds!
    let mut snap3 = snap2.clone();
    snap3.bridge_domains[0].static_macs = shard_macs[..fib::L2_FIB_SHARD_MAX_LOAD - 1]
        .iter()
        .chain(std::iter::once(&extra_macs[0]))
        .map(|&m| BridgeStaticMacSnapshot {
            mac: fmt_mac(m),
            interface: "ge-0/0/1.0".to_string(),
            vlan_id: 10,
        })
        .collect();
    let state3 = build_l2_state(&snap3, &runtime);
    runtime.reconcile_state(&state3, 3_000);
    assert!(
        runtime.fib.lookup(bd_id, extra_macs[0]).is_some(),
        "configured static MAC must evict dynamic entry in full shard"
    );
    assert_eq!(runtime.stats.snapshot().learn_full, 0);

    // Adding a 385th active static to the same full-of-statics shard must increment learn_full.
    let mut snap4 = snap3;
    snap4.bridge_domains[0]
        .static_macs
        .push(BridgeStaticMacSnapshot {
            mac: fmt_mac(extra_macs[1]),
            interface: "ge-0/0/1.0".to_string(),
            vlan_id: 10,
        });
    let state4 = build_l2_state(&snap4, &runtime);
    runtime.reconcile_state(&state4, 4_000);
    assert_eq!(
        runtime.stats.snapshot().learn_full,
        1,
        "overflowing a shard full of active statics must increment learn_full"
    );
}

#[test]
fn l2_reconcile_uses_indexed_membership_and_single_limits_publication_20785() {
    use super::build::build_l2_state;
    use crate::protocol::{BridgeDomainSnapshot, BridgeMemberSnapshot, ConfigSnapshot};

    let mut snap = ConfigSnapshot::default();
    for i in 0..256usize {
        snap.bridge_domains.push(BridgeDomainSnapshot {
            name: format!("bd-{i:03}"),
            vlan_ids: vec![(i + 1) as i32],
            mac_table_size: 8192,
            mac_aging_seconds: 300,
            members: vec![BridgeMemberSnapshot {
                name: format!("ge-0/0/1.{}", i + 1),
                ifindex: 1000 + i as i32,
                bind_ifindex: 10,
                vlan_id: (i + 1) as i32,
                mtu: 1500,
                ..Default::default()
            }],
            ..Default::default()
        });
    }

    let runtime = SharedL2Runtime::new();
    let state = build_l2_state(&snap, &runtime);
    runtime.fib.reset_reconcile_counters_for_test();
    runtime.reconcile_state(&state, 1_000);

    // Adding all 256 new domains from empty must publish AT MOST ONE replacement
    // limits map (never 256 successive clones).
    assert_eq!(
        runtime.fib.limits_map_publications_for_test(),
        1,
        "256 newly added bridge domains must publish one batched limits map (#20785)"
    );

    // Populate 4,096 dynamic FDB entries concentrated in the LAST domain plus
    // 16 entries in the first domain (which we will later remove).
    let last_bd = state.domains[255].bd_id;
    let first_bd = state.domains[0].bd_id;
    let ep = L2Endpoint::LocalPort {
        ifindex: 1255,
        bind_ifindex: 10,
        vlan_id: 256,
        redundancy_group: 0,
        split_horizon_group: 0,
    };
    let mut learned_last = 0usize;
    for k in 0..4096u32 {
        let mac = [
            0x02,
            0xaa,
            ((k >> 16) & 0xff) as u8,
            ((k >> 8) & 0xff) as u8,
            (k & 0xff) as u8,
            0x01,
        ];
        if matches!(
            runtime.fib.learn(last_bd, mac, ep, 2_000),
            fib::L2LearnOutcome::Learned
                | fib::L2LearnOutcome::Refreshed
                | fib::L2LearnOutcome::Moved { .. }
        ) {
            learned_last += 1;
        }
    }
    assert_eq!(learned_last, 4096);
    for k in 0..16u32 {
        let mac = [0x02, 0xbb, 0, 0, k as u8, 0x02];
        let _ = runtime.fib.learn(first_bd, mac, ep, 2_000);
    }
    assert_eq!(runtime.fib.len(), 4096 + 16);

    // Steady-state reconcile with all 256 domains unchanged:
    // - exactly 1 indexed membership check per occupied FDB row (4,112 total, NOT 4,112 * 256)
    // - 0 limits-map publications (in-place atomic updates only).
    runtime.fib.reset_reconcile_counters_for_test();
    runtime.reconcile_state(&state, 3_000);
    assert_eq!(
        runtime.fib.retain_membership_checks_for_test(),
        (4096 + 16) as u64,
        "retain_domains must perform exactly one indexed check per occupied FDB row"
    );
    assert_eq!(
        runtime.fib.limits_map_publications_for_test(),
        0,
        "steady-state reconcile with unchanged domains must publish 0 replacement limits maps"
    );

    // Remove the first domain and reconcile:
    // - exactly 1 indexed check per occupied row
    // - 1 limits-map publication
    // - removed domain's 16 rows pruned, surviving last_bd retains all 4,096 rows
    //   and its Arc counter stays intact (continuing to enforce mac_table_size).
    snap.bridge_domains.remove(0);
    snap.bridge_domains[254].mac_table_size = 4097;
    let state2 = build_l2_state(&snap, &runtime);
    runtime.fib.reset_reconcile_counters_for_test();
    runtime.reconcile_state(&state2, 4_000);
    assert_eq!(
        runtime.fib.retain_membership_checks_for_test(),
        (4096 + 16) as u64
    );
    assert_eq!(runtime.fib.limits_map_publications_for_test(), 1);
    assert_eq!(runtime.fib.len(), 4096);
    assert!(runtime.fib.lookup(first_bd, [0x02, 0xbb, 0, 0, 0, 0x02]).is_none());
    assert!(runtime.fib.lookup(last_bd, [0x02, 0xaa, 0, 0, 0, 0x01]).is_some());

    // Survivor counter preserved: 4097th entry succeeds, 4098th hits the 4097 cap!
    let extra1 = [0x02, 0xcc, 0, 0, 0, 1];
    let extra2 = [0x02, 0xcc, 0, 0, 0, 2];
    assert_eq!(
        runtime.fib.learn(last_bd, extra1, ep, 5_000),
        fib::L2LearnOutcome::Learned
    );
    assert_eq!(
        runtime.fib.learn(last_bd, extra2, ep, 5_000),
        fib::L2LearnOutcome::TableFull,
        "surviving domain must retain its live dynamic entry count across reconciliation"
    );
}
