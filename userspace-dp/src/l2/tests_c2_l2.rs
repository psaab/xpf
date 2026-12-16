//! Campaign 2 regression tests for `userspace-dp/src/l2` (#19990, #20028, #20413).

use super::acl::{L2AclVerdict, L2FrameFields};
use super::build::build_l2_state;
use super::*;
use crate::protocol::{
    ConfigSnapshot, L2FilterSnapshot, L2FilterTermSnapshot, PolicerSnapshot,
};

fn eth_frame(dst: [u8; 6], src: [u8; 6], vlan: Option<u16>, payload_len: usize) -> Vec<u8> {
    let mut f = Vec::with_capacity(18 + payload_len);
    f.extend_from_slice(&dst);
    f.extend_from_slice(&src);
    if let Some(vid) = vlan {
        f.extend_from_slice(&0x8100u16.to_be_bytes());
        f.extend_from_slice(&vid.to_be_bytes());
    }
    f.extend_from_slice(&0x0800u16.to_be_bytes());
    f.resize(f.len() + payload_len.max(20), 0);
    f
}

#[test]
fn l2_pps_policer_enforces_packet_rate_and_mark_only_policer_does_not_discard_19990() {
    let snap = ConfigSnapshot {
        policers: vec![
            PolicerSnapshot {
                name: "pps-discard".into(),
                bandwidth_bps: 0,
                burst_bytes: 0,
                discard_excess: true,
                then_action: String::new(),
                pps_limit: 10,
                burst_packets: 2,
            },
            PolicerSnapshot {
                name: "byte-mark-only".into(),
                bandwidth_bps: 8_000, // 1000 B/s
                burst_bytes: 100,
                discard_excess: false,
                then_action: "loss-priority high".into(),
                pps_limit: 0,
                burst_packets: 0,
            },
        ],
        l2_filters: vec![
            L2FilterSnapshot {
                name: "f-pps".into(),
                terms: vec![L2FilterTermSnapshot {
                    name: "t1".into(),
                    action: "accept".into(),
                    policer_name: "pps-discard".into(),
                    ..Default::default()
                }],
            },
            L2FilterSnapshot {
                name: "f-mark".into(),
                terms: vec![L2FilterTermSnapshot {
                    name: "t1".into(),
                    action: "accept".into(),
                    policer_name: "byte-mark-only".into(),
                    ..Default::default()
                }],
            },
        ],
        ..Default::default()
    };

    let rt = SharedL2Runtime::new();
    let state = build_l2_state(&snap, &rt);

    // 1. PPS policer (10 pps, burst 2, discard_excess=true): 2 frames pass, 3rd discards,
    //    then after 100ms (1 token refilled) 1 frame passes again — regardless of frame size.
    let f_pps = state.acls.filter_index("f-pps").unwrap();
    let jumbo = eth_frame([0xff; 6], [0x02, 1, 2, 3, 4, 5], None, 1400);
    let fields_jumbo = L2FrameFields::parse(&jumbo).unwrap();
    let t0 = 1_000_000_000u64;
    assert_eq!(state.acls.evaluate(f_pps, &fields_jumbo, t0), L2AclVerdict::Accept);
    assert_eq!(state.acls.evaluate(f_pps, &fields_jumbo, t0), L2AclVerdict::Accept);
    assert_eq!(
        state.acls.evaluate(f_pps, &fields_jumbo, t0),
        L2AclVerdict::PolicerDiscard,
        "PPS policer must not compile as unlimited and must discard excess packets"
    );
    // 100ms later at 10 pps -> 1 packet token refilled.
    assert_eq!(
        state.acls.evaluate(f_pps, &fields_jumbo, t0 + 100_000_000),
        L2AclVerdict::Accept
    );
    assert_eq!(
        state.acls.evaluate(f_pps, &fields_jumbo, t0 + 100_000_000),
        L2AclVerdict::PolicerDiscard
    );

    // 2. Mark-only byte policer (discard_excess=false, then_action="loss-priority high"):
    //    must meter excess packets WITHOUT returning PolicerDiscard.
    let f_mark = state.acls.filter_index("f-mark").unwrap();
    let small = eth_frame([0x02, 9, 9, 9, 9, 9], [0x02, 1, 2, 3, 4, 6], None, 70);
    let fields_small = L2FrameFields::parse(&small).unwrap();
    assert_eq!(state.acls.evaluate(f_mark, &fields_small, t0), L2AclVerdict::Accept);
    // Second 84-byte frame exceeds 100-byte burst, but mark-only MUST still Accept!
    assert_eq!(
        state.acls.evaluate(f_mark, &fields_small, t0),
        L2AclVerdict::Accept,
        "mark-only L2 policer must not discard excess frames"
    );
    let p_mark = &state.acls.policers[*state.acls.policer_by_name.get("byte-mark-only").unwrap()];
    assert_eq!(p_mark.conform_packets.load(Ordering::Relaxed), 1);
    assert_eq!(p_mark.exceed_packets.load(Ordering::Relaxed), 1);
}

#[test]
fn multi_vlan_bridge_domain_isolates_fdb_and_bum_flooding_per_vlan_20028() {
    use crate::protocol::{
        BridgeDomainSnapshot, BridgeMemberSnapshot, BridgeStaticMacSnapshot, BridgeVxlanSnapshot,
        InterfaceSnapshot,
    };

    let mk_member = |name: &str, ifx: i32, vid: i32, native_vid: i32| BridgeMemberSnapshot {
        name: name.into(),
        ifindex: ifx,
        bind_ifindex: ifx,
        vlan_id: vid,
        native_vlan_id: native_vid,
        mtu: 1500,
        redundancy_group: 0,
        split_horizon_group: 0,
        filter_input: String::new(),
        filter_output: String::new(),
        link_up: Some(true),
        ..Default::default()
    };

    let static_mac_100 = [0x02, 0xcc, 0x00, 0x00, 0x01, 0x00];
    let snap = ConfigSnapshot {
        interfaces: vec![InterfaceSnapshot {
            name: "irb.100".into(),
            ifindex: 501,
            hardware_addr: "02:00:5e:00:01:20".into(),
            ..Default::default()
        }],
        bridge_domains: vec![BridgeDomainSnapshot {
            name: "bd-multi".into(),
            vlan_ids: vec![100, 200],
            routing_interface: "irb.100".into(),
            members: vec![
                mk_member("ge-0/0/1.0", 11, 100, 0),
                mk_member("ge-0/0/1.0", 11, 200, 0),
                mk_member("ge-0/0/2.0", 12, 100, 0),
                mk_member("ge-0/0/2.0", 12, 200, 0),
                // Access port carrying untagged wire frames belonging to VLAN 100.
                mk_member("ge-0/0/3.0", 13, 0, 100),
            ],
            static_macs: vec![BridgeStaticMacSnapshot {
                mac: "02:cc:00:00:01:00".into(),
                interface: "ge-0/0/1.0".into(),
                vlan_id: 100,
            }],
            vxlan: Some(BridgeVxlanSnapshot {
                vni: 10100,
                local_vtep: "10.255.0.1".into(),
                dst_port: 4789,
                ..Default::default()
            }),
            ..Default::default()
        }],
        ..Default::default()
    };

    let rt = SharedL2Runtime::new();
    let state = build_l2_state(&snap, &rt);
    let t0 = 10_000_000_000u64;
    rt.reconcile_static_and_evpn_macs(&state, t0);

    // Must preserve ONE BridgeDomainRuntime under exact name `bd-multi` so CLI,
    // EVPN sync, VXLAN decap_index, IRB lookup, and bridge_domain_count stay intact.
    assert_eq!(state.domains.len(), 1);
    assert!(state.domain_id_by_name("bd-multi").is_some());
    assert!(state.lookup_bvi(501).is_some(), "IRB binding must stay intact on multi-VLAN BD");
    assert!(state.vxlan.has_vxlan, "VXLAN endpoint index must stay intact on multi-VLAN BD");

    let mac_a = [0x02, 0xaa, 0x00, 0x00, 0x01, 0x00];
    let mac_b = [0x02, 0xbb, 0x00, 0x00, 0x02, 0x00];

    // 1. Broadcast on port 11 VLAN 100 must flood ONLY to VLAN 100 members (port 12 tagged
    //    VLAN 100 + access port 13 native VLAN 100), NEVER to VLAN 200 members.
    let bum_100 = eth_frame([0xff; 6], mac_a, Some(100), 64);
    match evaluate_l2_ingress(&state, &rt, 11, 100, &bum_100, t0, |_| true) {
        L2IngressAction::FloodTx { targets, .. } => {
            assert_eq!(targets.len(), 2, "VLAN 100 BUM must reach port 12 + access port 13 only");
            let mut ifxs: Vec<i32> = targets.iter().map(|t| t.bind_ifindex).collect();
            ifxs.sort_unstable();
            assert_eq!(ifxs, vec![12, 13]);
            assert!(targets.iter().all(|t| t.vlan_id == 100 || t.vlan_id == 0));
        }
        other => panic!("expected FloodTx for VLAN 100 broadcast, got {other:?}"),
    }

    // 2. Unicast to mac_a on port 12 VLAN 200 must NOT see mac_a learned on VLAN 100.
    let uni_200 = eth_frame(mac_a, mac_b, Some(200), 64);
    match evaluate_l2_ingress(&state, &rt, 12, 200, &uni_200, t0 + 1_000, |_| true) {
        L2IngressAction::FloodTx { targets, .. } => {
            assert_eq!(targets.len(), 1, "VLAN 200 flood must reach port 11 VLAN 200 only");
            assert_eq!(targets[0].bind_ifindex, 11);
            assert_eq!(targets[0].vlan_id, 200);
        }
        other => panic!("VLAN 200 must not switch unicast using VLAN 100 FDB entry, got {other:?}"),
    }

    // 3. Unicast to mac_a on port 12 VLAN 100 switches directly to port 11 VLAN 100.
    let uni_100 = eth_frame(mac_a, mac_b, Some(100), 64);
    match evaluate_l2_ingress(&state, &rt, 12, 100, &uni_100, t0 + 2_000, |_| true) {
        L2IngressAction::UnicastTx(target) => {
            assert_eq!(target.bind_ifindex, 11);
            assert_eq!(target.vlan_id, 100);
        }
        other => panic!("expected UnicastTx within VLAN 100, got {other:?}"),
    }

    // 4. Static MAC scoped to VLAN 100 switches on VLAN 100 and does NOT leak to VLAN 200.
    let static_on_100 = eth_frame(static_mac_100, mac_b, Some(100), 64);
    assert!(matches!(
        evaluate_l2_ingress(&state, &rt, 12, 100, &static_on_100, t0 + 3_000, |_| true),
        L2IngressAction::UnicastTx(t) if t.bind_ifindex == 11 && t.vlan_id == 100
    ));
    let static_on_200 = eth_frame(static_mac_100, mac_b, Some(200), 64);
    assert!(matches!(
        evaluate_l2_ingress(&state, &rt, 12, 200, &static_on_200, t0 + 4_000, |_| true),
        L2IngressAction::FloodTx { .. }
    ));
}

#[test]
fn l2_stats_sharded_per_worker_zero_alloc_bvi_strip_and_lockfree_fib_cache_20413() {
    use crate::afxdp::cos::redirect_pool::recycle;
    use crate::protocol::{BridgeDomainSnapshot, BridgeMemberSnapshot, InterfaceSnapshot};
    use std::sync::Arc;

    // 1. Structural alignment pin for cache-line isolation of per-worker stat shards.
    assert!(std::mem::align_of::<L2StatsShard>() >= 64);
    assert_eq!(std::mem::size_of::<L2StatsShard>() % 64, 0);

    // 2. Multi-thread worker stat updates hit distinct shards and sum with zero drift.
    let stats = Arc::new(L2AtomicStats::default());
    let mut handles = Vec::new();
    for _ in 0..4 {
        let s = Arc::clone(&stats);
        handles.push(std::thread::spawn(move || {
            let shard_idx = L2AtomicStats::current_thread_shard_index();
            for _ in 0..250 {
                s.local().known_unicast.fetch_add(1, Ordering::Relaxed);
            }
            shard_idx
        }));
    }
    let mut shard_indices = Vec::new();
    for h in handles {
        shard_indices.push(h.join().unwrap());
    }
    shard_indices.sort_unstable();
    shard_indices.dedup();
    assert_eq!(
        shard_indices.len(),
        4,
        "4 distinct worker threads must map to 4 distinct 64B-aligned stat shards"
    );
    assert_eq!(stats.snapshot().known_unicast, 1000);

    // 3. Tagged IRB BVI termination reuses PooledBuffer with ZERO per-packet heap allocs.
    let bvi_mac = [0x02, 0x00, 0x5e, 0x00, 0x01, 0x10];
    let host_mac = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01];
    let snap = ConfigSnapshot {
        interfaces: vec![InterfaceSnapshot {
            name: "irb.100".into(),
            ifindex: 500,
            hardware_addr: "02:00:5e:00:01:10".into(),
            ..Default::default()
        }],
        bridge_domains: vec![BridgeDomainSnapshot {
            name: "bd100".into(),
            vlan_ids: vec![100],
            routing_interface: "irb.100".into(),
            members: vec![BridgeMemberSnapshot {
                name: "ge-0/0/1.0".into(),
                ifindex: 11,
                bind_ifindex: 11,
                vlan_id: 100,
                native_vlan_id: 0,
                mtu: 1500,
                redundancy_group: 0,
                split_horizon_group: 0,
                filter_input: String::new(),
                filter_output: String::new(),
                link_up: Some(true),
                ..Default::default()
            }],
            ..Default::default()
        }],
        ..Default::default()
    };
    let rt = SharedL2Runtime::new();
    let state = build_l2_state(&snap, &rt);
    let tagged_to_bvi = eth_frame(bvi_mac, host_mac, Some(100), 64);
    let t0 = 5_000_000_000u64;

    // Warm up pool with one tagged BVI frame and recycle it.
    let warm_ptr = match evaluate_l2_ingress(&state, &rt, 11, 100, &tagged_to_bvi, t0, |_| true) {
        L2IngressAction::BviTerminate {
            untagged_frame: Some(buf),
            ..
        } => {
            let p = buf.buf.as_ptr();
            assert_eq!(buf.len(), tagged_to_bvi.len() - 4);
            recycle(buf);
            p
        }
        other => panic!("expected BviTerminate with pooled untagged frame, got {other:?}"),
    };
    // 500 consecutive tagged frames to the IRB MAC must reuse the exact same pooled allocation.
    for i in 1..=500u64 {
        match evaluate_l2_ingress(&state, &rt, 11, 100, &tagged_to_bvi, t0 + i * 1_000, |_| true) {
            L2IngressAction::BviTerminate {
                untagged_frame: Some(buf),
                ..
            } => {
                assert_eq!(
                    buf.buf.as_ptr(),
                    warm_ptr,
                    "tagged IRB termination must reuse pooled buffer with zero heap allocation"
                );
                recycle(buf);
            }
            other => panic!("unexpected BviTerminate outcome at iter {i}: {other:?}"),
        }
    }

    // 4. Epoch-validated thread-local FDB cache avoids shard read locks in steady state
    //    and invalidates immediately on move/delete.
    let fib = ShardedL2Fib::new();
    let ep1 = L2Endpoint::LocalPort {
        ifindex: 11,
        bind_ifindex: 11,
        vlan_id: 100,
        redundancy_group: 0,
        split_horizon_group: 0,
    };
    let ep2 = L2Endpoint::LocalPort {
        ifindex: 12,
        bind_ifindex: 12,
        vlan_id: 100,
        redundancy_group: 0,
        split_horizon_group: 0,
    };
    let mac1 = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
    let mac2 = [0x02, 0x11, 0x22, 0x33, 0x44, 0x66];
    let _ = fib.learn(1, mac1, ep1, t0);
    let _ = fib.learn(1, mac2, ep2, t0);
    // Warm both entries in the thread-local L1 cache at the settled mut_epoch.
    assert_eq!(fib.lookup(1, mac1), Some((ep1, false)));
    assert_eq!(fib.lookup(1, mac2), Some((ep2, false)));

    let reads_before = fib.shard_read_locks_for_test();
    for i in 1..=500u64 {
        assert_eq!(
            fib.learn(1, mac1, ep1, t0 + i * 1_000),
            super::fib::L2LearnOutcome::Refreshed
        );
        assert_eq!(fib.lookup(1, mac2), Some((ep2, false)));
    }
    assert_eq!(
        fib.shard_read_locks_for_test(),
        reads_before,
        "steady-state known-unicast learn+lookup must hit thread-local L1 cache with zero shard RwLock RMWs"
    );

    // Station move and delete bump mut_epoch and invalidate the local cache immediately.
    assert!(matches!(
        fib.learn(1, mac2, ep1, t0 + 600_000),
        super::fib::L2LearnOutcome::Moved { .. }
    ));
    assert_eq!(fib.lookup(1, mac2), Some((ep1, false)));
    assert!(fib.delete(1, mac2));
    assert_eq!(fib.lookup(1, mac2), None);
}
