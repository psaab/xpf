//! Regression tests for #20034: DSR graceful drain preserves live connections
//! across client FIN half-close, >120s idle established TCP, hash collisions,
//! and cross-worker RSS shifts while immediately invalidating on RST and
//! routing fresh bare SYNs away from drained backends.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use super::flow_cache::{
    LB_FLOW_CACHE_IDLE_NS, LB_FLOW_CACHE_SETS, LB_FLOW_CACHE_TCP_ESTABLISHED_IDLE_NS,
    WorkerLbFlowCache,
};
use super::{
    LbBackendConfig, LbEngine, LbMode, LbProgram, LbVipConfig, MAGLEV_M, PROTO_TCP, flow_hash_v4,
};

#[test]
fn dsr_graceful_drain_preserves_fin_half_close_idle_121s_collisions_and_rss_v4_20034() {
    let vip = Ipv4Addr::new(198, 51, 100, 34);
    let be1 = Ipv4Addr::new(10, 0, 34, 1);
    let be2 = Ipv4Addr::new(10, 0, 34, 2);
    let client = Ipv4Addr::new(192, 0, 2, 34);
    let t0 = 5_000_000_000u64;

    let engine = LbEngine::new();
    engine.update_program(LbProgram {
        vips: vec![LbVipConfig {
            name: "dsr-drain-v4".into(),
            addr: IpAddr::V4(vip),
            proto: PROTO_TCP,
            port: 443,
            mode: LbMode::DsrL2,
            encap_source: None,
            snat_source: None,
            redundancy_group: 0,
            backends: vec![
                LbBackendConfig {
                    addr: IpAddr::V4(be1),
                    weight: 100,
                    target_port: 0,
                    mac: None,
                    egress_ifindex: 0,
                },
                LbBackendConfig {
                    addr: IpAddr::V4(be2),
                    weight: 100,
                    target_port: 0,
                    mac: None,
                    egress_ifindex: 0,
                },
            ],
        }],
        table_size: MAGLEV_M,
    });

    let mut fc = WorkerLbFlowCache::default();
    let table_pre = engine.load_table();
    let t_pre = table_pre.as_deref().unwrap();

    // Establish a TCP flow (SYN -> ACK) and record which backend was chosen.
    let sport = 44000u16;
    let syn = engine
        .select_forward_v4(t_pre, &mut fc, 0, client, vip, sport, 443, PROTO_TCP, 0x02, 60, t0)
        .expect("SYN");
    let chosen = syn.backend_ip;
    let active = if chosen == be1 { be2 } else { be1 };
    let ack = engine
        .select_forward_v4(
            t_pre,
            &mut fc,
            0,
            client,
            vip,
            sport,
            443,
            PROTO_TCP,
            0x10,
            60,
            t0 + 1_000_000,
        )
        .expect("ACK");
    assert_eq!(ack.backend_ip, chosen);

    // Gracefully drain `chosen` (weight = 0); `active` remains weight = 100.
    engine.update_program(LbProgram {
        vips: vec![LbVipConfig {
            name: "dsr-drain-v4".into(),
            addr: IpAddr::V4(vip),
            proto: PROTO_TCP,
            port: 443,
            mode: LbMode::DsrL2,
            encap_source: None,
            snat_source: None,
            redundancy_group: 0,
            backends: vec![
                LbBackendConfig {
                    addr: IpAddr::V4(be1),
                    weight: if be1 == chosen { 0 } else { 100 },
                    target_port: 0,
                    mac: None,
                    egress_ifindex: 0,
                },
                LbBackendConfig {
                    addr: IpAddr::V4(be2),
                    weight: if be2 == chosen { 0 } else { 100 },
                    target_port: 0,
                    mac: None,
                    egress_ifindex: 0,
                },
            ],
        }],
        table_size: MAGLEV_M,
    });
    let table_post = engine.load_table();
    let t_post = table_post.as_deref().unwrap();

    // 1. 121-second idle (>120s old cap, <7440s established TTL): must stay pinned to drained backend.
    let t_121s = t0 + 1_000_000 + LB_FLOW_CACHE_IDLE_NS + 1_000_000_000;
    let after_idle = engine
        .plan_forward_v4(t_post, &fc, 0, client, vip, sport, 443, PROTO_TCP, 0x18, t_121s)
        .expect("after 121s idle");
    assert_eq!(
        after_idle.backend_ip, chosen,
        "DSR established TCP flow idle 121s must stay pinned to drained backend"
    );
    assert!(after_idle.from_cache);

    // 2. Direct-map / cache-set collision: insert 3 other flows hashing to the EXACT same cache set.
    let target_set = (flow_hash_v4(client, vip, sport, 443, PROTO_TCP) as usize)
        & (LB_FLOW_CACHE_SETS - 1);
    let mut colliding = 0usize;
    let mut cand_port = 10000u16;
    while colliding < 3 {
        let h = flow_hash_v4(client, vip, cand_port, 443, PROTO_TCP) as usize;
        if (h & (LB_FLOW_CACHE_SETS - 1)) == target_set && cand_port != sport {
            let _ = engine.select_forward_v4(
                t_post, &mut fc, 0, client, vip, cand_port, 443, PROTO_TCP, 0x02, 60, t_121s + 1,
            );
            colliding += 1;
        }
        cand_port = cand_port.wrapping_add(1);
    }
    let after_collision = engine
        .plan_forward_v4(t_post, &fc, 0, client, vip, sport, 443, PROTO_TCP, 0x10, t_121s + 2)
        .expect("after collision");
    assert_eq!(
        after_collision.backend_ip, chosen,
        "4-way set-associative cache + shared DSR affinity must survive hash collisions"
    );
    assert!(after_collision.from_cache);

    // 3. Cross-worker RSS shift (completely cold worker cache) also stays pinned to drained backend.
    let cold_fc = WorkerLbFlowCache::default();
    let after_rss = engine
        .plan_forward_v4(t_post, &cold_fc, 0, client, vip, sport, 443, PROTO_TCP, 0x10, t_121s + 3)
        .expect("cold worker RSS");
    assert_eq!(after_rss.backend_ip, chosen);
    assert!(after_rss.from_cache);

    // 4. Client FIN|ACK (half-close) followed by client ACK MUST stay pinned to drained backend.
    let fin = engine
        .select_forward_v4(
            t_post, &mut fc, 0, client, vip, sport, 443, PROTO_TCP, 0x11, 52, t_121s + 10,
        )
        .expect("FIN-ACK");
    assert_eq!(fin.backend_ip, chosen);
    let post_fin_ack = engine
        .plan_forward_v4(t_post, &fc, 0, client, vip, sport, 443, PROTO_TCP, 0x10, t_121s + 20)
        .expect("post-FIN ACK");
    assert_eq!(
        post_fin_ack.backend_ip, chosen,
        "post-FIN ACK during DSR drain must stay pinned to drained backend"
    );
    assert!(post_fin_ack.from_cache);

    // 5. Bare SYN on the same 5-tuple MUST bypass affinity and route to active backend (honoring drain).
    let new_syn = engine
        .plan_forward_v4(t_post, &fc, 0, client, vip, sport, 443, PROTO_TCP, 0x02, t_121s + 30)
        .expect("new bare SYN");
    assert_eq!(new_syn.backend_ip, active);
    assert!(!new_syn.from_cache);

    // 6. TCP RST invalidates affinity immediately (both worker cache and shared DSR affinity).
    let rst = engine
        .select_forward_v4(
            t_post, &mut fc, 0, client, vip, sport, 443, PROTO_TCP, 0x14, 52, t_121s + 40,
        )
        .expect("RST");
    assert_eq!(rst.backend_ip, chosen);
    let after_rst = engine
        .plan_forward_v4(t_post, &fc, 0, client, vip, sport, 443, PROTO_TCP, 0x10, t_121s + 50)
        .expect("after RST");
    assert_eq!(after_rst.backend_ip, active);
    assert!(!after_rst.from_cache);
}

#[test]
fn dsr_graceful_drain_preserves_fin_and_idle_121s_v6_20034() {
    let vip6 = "2001:db8:34::1".parse::<Ipv6Addr>().unwrap();
    let be1 = "2001:db8:34:1::1".parse::<Ipv6Addr>().unwrap();
    let be2 = "2001:db8:34:1::2".parse::<Ipv6Addr>().unwrap();
    let client6 = "2001:db8:34:c::10".parse::<Ipv6Addr>().unwrap();
    let t0 = 9_000_000_000u64;

    let engine = LbEngine::new();
    engine.update_program(LbProgram {
        vips: vec![LbVipConfig {
            name: "dsr-drain-v6".into(),
            addr: IpAddr::V6(vip6),
            proto: PROTO_TCP,
            port: 443,
            mode: LbMode::DsrEncap,
            encap_source: Some(IpAddr::V6("2001:db8:34:ff::1".parse().unwrap())),
            snat_source: None,
            redundancy_group: 0,
            backends: vec![
                LbBackendConfig {
                    addr: IpAddr::V6(be1),
                    weight: 100,
                    target_port: 0,
                    mac: None,
                    egress_ifindex: 0,
                },
                LbBackendConfig {
                    addr: IpAddr::V6(be2),
                    weight: 100,
                    target_port: 0,
                    mac: None,
                    egress_ifindex: 0,
                },
            ],
        }],
        table_size: MAGLEV_M,
    });

    let mut fc = WorkerLbFlowCache::default();
    let t_pre = engine.load_table();
    let syn = engine
        .select_forward_v6(
            t_pre.as_deref().unwrap(),
            &mut fc,
            0,
            client6,
            vip6,
            45000,
            443,
            PROTO_TCP,
            0x02,
            80,
            t0,
        )
        .expect("v6 SYN");
    let chosen = syn.backend_ip;
    let active = if chosen == be1 { be2 } else { be1 };
    let _ = engine.select_forward_v6(
        t_pre.as_deref().unwrap(),
        &mut fc,
        0,
        client6,
        vip6,
        45000,
        443,
        PROTO_TCP,
        0x10,
        80,
        t0 + 1_000_000,
    );

    // Drain chosen backend.
    engine.update_program(LbProgram {
        vips: vec![LbVipConfig {
            name: "dsr-drain-v6".into(),
            addr: IpAddr::V6(vip6),
            proto: PROTO_TCP,
            port: 443,
            mode: LbMode::DsrEncap,
            encap_source: Some(IpAddr::V6("2001:db8:34:ff::1".parse().unwrap())),
            snat_source: None,
            redundancy_group: 0,
            backends: vec![
                LbBackendConfig {
                    addr: IpAddr::V6(be1),
                    weight: if be1 == chosen { 0 } else { 100 },
                    target_port: 0,
                    mac: None,
                    egress_ifindex: 0,
                },
                LbBackendConfig {
                    addr: IpAddr::V6(be2),
                    weight: if be2 == chosen { 0 } else { 100 },
                    target_port: 0,
                    mac: None,
                    egress_ifindex: 0,
                },
            ],
        }],
        table_size: MAGLEV_M,
    });
    let t_post = engine.load_table();
    let tp = t_post.as_deref().unwrap();

    // 121s idle stays pinned; FIN->ACK stays pinned; >7440s idle expires cleanly.
    let t_121s = t0 + 1_000_000 + LB_FLOW_CACHE_IDLE_NS + 1_000_000_000;
    let d_idle = engine
        .plan_forward_v6(tp, &fc, 0, client6, vip6, 45000, 443, PROTO_TCP, 0x10, t_121s)
        .expect("v6 121s idle");
    assert_eq!(d_idle.backend_ip, chosen);
    assert!(d_idle.from_cache);

    let _ = engine.select_forward_v6(
        tp, &mut fc, 0, client6, vip6, 45000, 443, PROTO_TCP, 0x11, 72, t_121s + 5,
    );
    let d_post_fin = engine
        .plan_forward_v6(tp, &fc, 0, client6, vip6, 45000, 443, PROTO_TCP, 0x10, t_121s + 10)
        .expect("v6 post-FIN ACK");
    assert_eq!(d_post_fin.backend_ip, chosen);
    assert!(d_post_fin.from_cache);

    let d_expired = engine
        .plan_forward_v6(
            tp,
            &fc,
            0,
            client6,
            vip6,
            45000,
            443,
            PROTO_TCP,
            0x10,
            t_121s + 5 + LB_FLOW_CACHE_TCP_ESTABLISHED_IDLE_NS + 1,
        )
        .expect("v6 expired");
    assert_eq!(d_expired.backend_ip, active);
    assert!(!d_expired.from_cache);
}
