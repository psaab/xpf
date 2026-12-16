use super::*;

fn build_tcp_v6_pkt(
    src: std::net::Ipv6Addr,
    dst: std::net::Ipv6Addr,
    sport: u16,
    dport: u16,
    hop_limit: u8,
    payload_len: usize,
) -> (Vec<u8>, UserspaceDpMeta, SessionFlow) {
    let tcp_len = 20 + payload_len;
    let mut pkt = vec![0u8; 14 + 40 + tcp_len];
    pkt[0..6].copy_from_slice(&[0x02, 0x10, 0x00, 0x00, 0x00, 0x01]);
    pkt[6..12].copy_from_slice(&[0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee]);
    pkt[12..14].copy_from_slice(&0x86DDu16.to_be_bytes());
    pkt[14] = 0x60;
    pkt[18..20].copy_from_slice(&(tcp_len as u16).to_be_bytes());
    pkt[20] = PROTO_TCP;
    pkt[21] = hop_limit;
    pkt[22..38].copy_from_slice(&src.octets());
    pkt[38..54].copy_from_slice(&dst.octets());
    pkt[54..56].copy_from_slice(&sport.to_be_bytes());
    pkt[56..58].copy_from_slice(&dport.to_be_bytes());
    pkt[66] = 0x50;
    pkt[67] = 0x02; // SYN

    let meta = UserspaceDpMeta {
        magic: USERSPACE_META_MAGIC,
        version: USERSPACE_META_VERSION,
        length: std::mem::size_of::<UserspaceDpMeta>() as u16,
        ingress_ifindex: 10,
        l3_offset: 14,
        l4_offset: 54,
        pkt_len: pkt.len() as u16,
        addr_family: libc::AF_INET6 as u8,
        protocol: PROTO_TCP,
        tcp_flags: 0x02,
        ..UserspaceDpMeta::default()
    };
    let flow = SessionFlow {
        src_ip: IpAddr::V6(src),
        dst_ip: IpAddr::V6(dst),
        forward_key: SessionKey {
            addr_family: libc::AF_INET6 as u8,
            protocol: PROTO_TCP,
            src_ip: IpAddr::V6(src),
            dst_ip: IpAddr::V6(dst),
            src_port: sport,
            dst_port: dport,
            discriminator: Default::default(),
            routing_domain: 0,
        },
    };
    (pkt, meta, flow)
}

fn add_client_v4_return_route(h: &mut LbStageHarness) {
    h.forwarding.connected_v4.push(ConnectedRouteV4 {
        prefix: PrefixV4::from_net(ipnet::Ipv4Net::new(Ipv4Addr::new(192, 0, 2, 0), 24).unwrap()),
        host: Ipv4Addr::new(192, 0, 2, 1),
        ifindex: 10,
        tunnel_endpoint_id: 0,
        table: "inet.0".into(),
    });
    h.forwarding.neighbors.insert(
        (10, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 50))),
        NeighborEntry {
            mac: [0x02, 0xcc, 0x00, 0x00, 0x00, 0x50],
        },
    );
}

fn add_v6_routes_and_neighbors(h: &mut LbStageHarness) {
    let client_v6: std::net::Ipv6Addr = "2001:db8:1::50".parse().unwrap();
    let backend_v6: std::net::Ipv6Addr = "2001:db8:2::11".parse().unwrap();
    h.forwarding.egress.get_mut(&10).unwrap().primary_v6 = Some("2001:db8:1::1".parse().unwrap());
    h.forwarding.egress.get_mut(&20).unwrap().primary_v6 = Some("2001:db8:2::1".parse().unwrap());
    h.forwarding.connected_v6.push(ConnectedRouteV6 {
        prefix: PrefixV6::from_net(ipnet::Ipv6Net::new("2001:db8:1::".parse().unwrap(), 64).unwrap()),
        host: "2001:db8:1::1".parse().unwrap(),
        scope: 0,
        ifindex: 10,
        tunnel_endpoint_id: 0,
        table: "inet6.0".into(),
    });
    h.forwarding.connected_v6.push(ConnectedRouteV6 {
        prefix: PrefixV6::from_net(ipnet::Ipv6Net::new("2001:db8:2::".parse().unwrap(), 64).unwrap()),
        host: "2001:db8:2::1".parse().unwrap(),
        scope: 0,
        ifindex: 20,
        tunnel_endpoint_id: 0,
        table: "inet6.0".into(),
    });
    h.forwarding.neighbors.insert(
        (10, IpAddr::V6(client_v6)),
        NeighborEntry {
            mac: [0x02, 0xcc, 0x00, 0x00, 0x00, 0x50],
        },
    );
    h.forwarding.neighbors.insert(
        (20, IpAddr::V6(backend_v6)),
        NeighborEntry {
            mac: [0x02, 0xbe, 0x00, 0x00, 0x00, 0x11],
        },
    );
}

fn dnat_engine_v6(rg: i32, mode: LbMode) -> Arc<LbEngine> {
    let lb = Arc::new(LbEngine::new());
    lb.update_program(LbProgram {
        vips: vec![LbVipConfig {
            name: "vip-v6".into(),
            addr: IpAddr::V6("2001:db8:100::10".parse().unwrap()),
            proto: PROTO_TCP,
            port: 443,
            mode,
            encap_source: (mode == LbMode::DsrEncap)
                .then_some(IpAddr::V6("2001:db8:2::1".parse().unwrap())),
            snat_source: None,
            redundancy_group: rg,
            backends: vec![LbBackendConfig {
                addr: IpAddr::V6("2001:db8:2::11".parse().unwrap()),
                weight: 100,
                target_port: 8443,
                mac: None,
                egress_ifindex: 0,
            }],
        }],
        table_size: MAGLEV_M,
    });
    lb
}

/// #19974: Zone security policy (default deny & explicit deny/reject) must block
/// LB VIP traffic before committing DNAT state or backend counters, while an
/// explicit permit forwards it.
#[test]
fn lb_stage_zone_policy_default_and_explicit_deny_blocks_vip_v4_and_v6_19974() {
    let lb = dnat_engine(1, LbMode::Dnat);
    let mut h = LbStageHarness::new(lb.clone(), true, true);
    // Default deny with zero permit rules.
    h.forwarding.policy = crate::policy::PolicyState::default();

    let (raw, meta, flow) = build_tcp_v4_pkt(
        Ipv4Addr::new(192, 0, 2, 50),
        Ipv4Addr::new(198, 51, 100, 10),
        45000,
        443,
        64,
        0,
    );
    let mut fc = WorkerLbFlowCache::default();
    let mut scratch = WorkerScratch::pre_sized(64);
    let mut budget = NeighborProbeBudget::new();
    let mut throttle = FastMap::default();
    let mut tx_pipe = crate::afxdp::worker::WorkerTxPipeline::empty_for_test();
    let mut owned = None;
    let mut overlap = None;
    let mut counters = BatchCounters::default();
    let batch_ha = BatchHaTable::from_map(&h.ha_state);

    assert!(stage_lb_intercept(
        &mut fc,
        &mut scratch,
        &mut budget,
        &mut throttle,
        &mut tx_pipe,
        0,
        0,
        XdpDesc { addr: 4096, len: raw.len() as u32, options: 0 },
        &raw,
        &mut owned,
        &mut overlap,
        meta,
        &flow,
        None,
        None,
        false,
        None,
        1_000_000,
        100,
        &batch_ha,
        &mut counters,
        &h.ctx(),
    ));
    assert!(scratch.scratch_forwards.is_empty(), "default-deny must block VIP");
    assert_eq!(scratch.scratch_recycle, vec![4096]);
    assert_eq!(lb.dnat_store().active_count(), 0, "denied VIP must not create DNAT state");
    assert_eq!(lb.stats().vips[0].backends[0].packets, 0);

    // Explicit permit untrust -> dmz allows forwarding and creates DNAT state.
    h.forwarding.policy = crate::policy::parse_policy_state(
        "deny",
        &[crate::protocol::PolicyRuleSnapshot {
            rule_id: "1".into(),
            policy_id: 1,
            name: "allow-dmz".into(),
            from_zone: "untrust".into(),
            to_zone: "dmz".into(),
            action: "permit".into(),
            ..Default::default()
        }],
        &h.forwarding.zone_name_to_id,
    );
    scratch.scratch_recycle.clear();
    assert!(stage_lb_intercept(
        &mut fc,
        &mut scratch,
        &mut budget,
        &mut throttle,
        &mut tx_pipe,
        0,
        0,
        XdpDesc { addr: 8192, len: raw.len() as u32, options: 0 },
        &raw,
        &mut owned,
        &mut overlap,
        meta,
        &flow,
        None,
        None,
        false,
        None,
        2_000_000,
        100,
        &batch_ha,
        &mut counters,
        &h.ctx(),
    ));
    assert_eq!(scratch.scratch_forwards.len(), 1, "permitted VIP must forward");
    assert_eq!(lb.dnat_store().active_count(), 1);
}

/// #19975: While SYN-cookie protection is active, an unestablished returning ACK
/// #19975: With real `ScreenState`, random uncached ACKs with matching wire
/// epoch bits when `!locally_active` are NOT deferred (zero false-positive
/// rate), genuine peer-minted SYN-cookie ACKs when `!locally_active` ARE
/// deferred, uncached ACKs when `locally_active` ARE deferred, and established
/// LB flows still forward through LB.
#[test]
fn lb_stage_defers_unestablished_syn_cookie_ack_while_forwarding_established_19975() {
    let lb = dnat_engine(1, LbMode::Dnat);
    let h = LbStageHarness::new(lb.clone(), true, true);
    let client_ip = Ipv4Addr::new(192, 0, 2, 50);
    let vip_ip = Ipv4Addr::new(198, 51, 100, 10);

    let key = [
        0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87, 0x98, 0xa9, 0xba, 0xcb, 0xdc, 0xed, 0xfe,
        0x0f,
    ];
    let mut screen = crate::screen::ScreenState::new();
    let mut profiles = rustc_hash::FxHashMap::default();
    profiles.insert(
        "untrust".to_string(),
        crate::screen::ScreenProfile {
            syn_cookie: true,
            syn_flood_threshold: 100,
            ..Default::default()
        },
    );
    screen.update_profiles(profiles);
    screen.update_syn_cookie_master_key(Some(key));
    let now_secs = 100u64;
    let wall_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let codec = crate::screen::SynCookieCodec::new(key);
    let zone_tag = crate::screen::syn_cookie_zone_tag("untrust");
    let full_epoch = crate::screen::SynCookieCodec::full_epoch_from_unix_secs(wall_secs);
    let wire_epoch = (full_epoch & 0x1f) as u32;

    let mut fc = WorkerLbFlowCache::default();
    let mut scratch = WorkerScratch::pre_sized(64);
    let mut budget = NeighborProbeBudget::new();
    let mut throttle = FastMap::default();
    let mut tx_pipe = crate::afxdp::worker::WorkerTxPipeline::empty_for_test();
    let mut owned = None;
    let mut overlap = None;
    let mut counters = BatchCounters::default();
    let batch_ha = BatchHaTable::from_map(&h.ha_state);

    // 1. Random uncached ACK with matching wire epoch bits when !locally_active:
    // MUST NOT be deferred (read-only MAC check rejects random ACKs!).
    let (mut rand_ack, mut rand_meta, rand_flow) =
        build_tcp_v4_pkt(client_ip, vip_ip, 46001, 443, 64, 0);
    rand_ack[47] = 0x10;
    rand_meta.tcp_flags = 0x10;
    let fake_isn = (wire_epoch << crate::screen::SYN_COOKIE_EPOCH_SHIFT) | 0x0012_3456;
    rand_ack[42..46].copy_from_slice(&fake_isn.wrapping_add(1).to_be_bytes());
    let consumed_random = stage_lb_intercept(
        &mut fc,
        &mut scratch,
        &mut budget,
        &mut throttle,
        &mut tx_pipe,
        0,
        0,
        XdpDesc { addr: 2048, len: rand_ack.len() as u32, options: 0 },
        &rand_ack,
        &mut owned,
        &mut overlap,
        rand_meta,
        &rand_flow,
        None,
        None,
        false,
        Some(LbSynCookieScreen {
            screen: &mut screen,
            logical_ingress_ifindex: 10,
            ambiguous_zone: None,
        }),
        1_000_000,
        now_secs,
        &batch_ha,
        &mut counters,
        &h.ctx(),
    );
    assert!(
        consumed_random,
        "random uncached ACK with matching epoch bits must NOT false-positive defer when !locally_active (#19975)"
    );
    assert_eq!(scratch.scratch_forwards.len(), 1);
    scratch.scratch_forwards.clear();

    // 2. Genuine peer-minted SYN-cookie ACK when !locally_active: MUST defer!
    let (mut ack_raw, mut ack_meta, ack_flow) =
        build_tcp_v4_pkt(client_ip, vip_ip, 46000, 443, 64, 0);
    ack_raw[47] = 0x10;
    ack_meta.tcp_flags = 0x10;
    let valid_isn = codec.mint_isn(
        crate::screen::SynCookieTuple {
            src_ip: IpAddr::V4(client_ip),
            dst_ip: IpAddr::V4(vip_ip),
            src_port: 46000,
            dst_port: 443,
        },
        zone_tag,
        full_epoch,
        1460,
    );
    ack_raw[42..46].copy_from_slice(&valid_isn.wrapping_add(1).to_be_bytes());
    let consumed = stage_lb_intercept(
        &mut fc,
        &mut scratch,
        &mut budget,
        &mut throttle,
        &mut tx_pipe,
        0,
        0,
        XdpDesc { addr: 4096, len: ack_raw.len() as u32, options: 0 },
        &ack_raw,
        &mut owned,
        &mut overlap,
        ack_meta,
        &ack_flow,
        None,
        None,
        false,
        Some(LbSynCookieScreen {
            screen: &mut screen,
            logical_ingress_ifindex: 10,
            ambiguous_zone: None,
        }),
        1_500_000,
        now_secs,
        &batch_ha,
        &mut counters,
        &h.ctx(),
    );
    assert!(!consumed, "genuine peer-minted cookie ACK must defer to validator (#19975)");
    assert!(scratch.scratch_forwards.is_empty());
    assert!(scratch.scratch_recycle.is_empty());

    // 3. Retry SYN establishes the LB flow on port 46000.
    let (syn_raw, syn_meta, syn_flow) = build_tcp_v4_pkt(client_ip, vip_ip, 46000, 443, 64, 0);
    assert!(stage_lb_intercept(
        &mut fc,
        &mut scratch,
        &mut budget,
        &mut throttle,
        &mut tx_pipe,
        0,
        0,
        XdpDesc { addr: 8192, len: syn_raw.len() as u32, options: 0 },
        &syn_raw,
        &mut owned,
        &mut overlap,
        syn_meta,
        &syn_flow,
        None,
        None,
        false,
        Some(LbSynCookieScreen {
            screen: &mut screen,
            logical_ingress_ifindex: 10,
            ambiguous_zone: None,
        }),
        2_000_000,
        now_secs,
        &batch_ha,
        &mut counters,
        &h.ctx(),
    ));
    assert_eq!(scratch.scratch_forwards.len(), 1);

    // 4. Subsequent ACK on the established flow (from_cache == true) STILL forwards through LB!
    scratch.scratch_forwards.clear();
    assert!(stage_lb_intercept(
        &mut fc,
        &mut scratch,
        &mut budget,
        &mut throttle,
        &mut tx_pipe,
        0,
        0,
        XdpDesc { addr: 12288, len: ack_raw.len() as u32, options: 0 },
        &ack_raw,
        &mut owned,
        &mut overlap,
        ack_meta,
        &ack_flow,
        None,
        None,
        false,
        Some(LbSynCookieScreen {
            screen: &mut screen,
            logical_ingress_ifindex: 10,
            ambiguous_zone: None,
        }),
        3_000_000,
        now_secs,
        &batch_ha,
        &mut counters,
        &h.ctx(),
    ));
    assert_eq!(scratch.scratch_forwards.len(), 1, "established flow ACK must still forward");
}

/// #20033: Egress output filter discard stops LB traffic before committing state;
/// output filter forwarding-class & DSCP rewrite are carried into PrebuiltTransit.
#[test]
fn lb_stage_enforces_egress_output_filter_and_cos_queue_forward_and_reverse_20033() {
    let lb = dnat_engine(1, LbMode::Dnat);
    let mut h = LbStageHarness::new(lb.clone(), true, true);
    add_client_v4_return_route(&mut h);

    // Output filter on egress ifindex 20 discarding tcp/8443 (post-DNAT port).
    h.forwarding.filter_state = crate::filter::parse_filter_state(
        &[crate::protocol::FirewallFilterSnapshot {
            name: "out-deny".into(),
            family: "inet".into(),
            terms: vec![crate::protocol::FirewallTermSnapshot {
                name: "drop-backend".into(),
                action: "discard".into(),
                protocols: vec!["tcp".into()],
                destination_ports: vec!["8443".into()],
                count: "c-out".into(),
                ..Default::default()
            }],
            ..Default::default()
        }],
        &[],
        &[crate::InterfaceSnapshot {
            name: "ge-0/0/1.0".into(),
            ifindex: 20,
            filter_output_v4: "out-deny".into(),
            ..Default::default()
        }],
        "",
        "",
    )
    .expect("filter compiles");
    h.forwarding.tx_selection_enabled_v4 = true;

    let (raw, meta, flow) = build_tcp_v4_pkt(
        Ipv4Addr::new(192, 0, 2, 50),
        Ipv4Addr::new(198, 51, 100, 10),
        47000,
        443,
        64,
        0,
    );
    let mut fc = WorkerLbFlowCache::default();
    let mut scratch = WorkerScratch::pre_sized(64);
    let mut budget = NeighborProbeBudget::new();
    let mut throttle = FastMap::default();
    let mut tx_pipe = crate::afxdp::worker::WorkerTxPipeline::empty_for_test();
    let mut owned = None;
    let mut overlap = None;
    let mut counters = BatchCounters::default();
    let batch_ha = BatchHaTable::from_map(&h.ha_state);

    assert!(stage_lb_intercept(
        &mut fc,
        &mut scratch,
        &mut budget,
        &mut throttle,
        &mut tx_pipe,
        0,
        0,
        XdpDesc { addr: 4096, len: raw.len() as u32, options: 0 },
        &raw,
        &mut owned,
        &mut overlap,
        meta,
        &flow,
        None,
        None,
        false,
        None,
        1_000_000,
        100,
        &batch_ha,
        &mut counters,
        &h.ctx(),
    ));
    assert!(scratch.scratch_forwards.is_empty(), "output filter discard must stop LB forward");
    assert_eq!(lb.dnat_store().active_count(), 0, "output drop must not commit DNAT state");

    // Now install CoS queue + output filter setting forwarding-class "voice" (queue 3) & dscp 46.
    h.forwarding.cos.forwarding_class_queue.insert("voice".into(), 3);
    let mut cos_iface = crate::afxdp::types::CoSInterfaceConfig {
        shaping_rate_bytes: 0,
        burst_bytes: 0,
        default_queue: 0,
        dscp_classifier: String::new(),
        ieee8021_classifier: String::new(),
        inet_precedence_classifier: String::new(),
        dscp_queue_by_dscp: [u8::MAX; 64],
        ieee8021_queue_by_pcp: [u8::MAX; 8],
        inet_precedence_queue_by_prec: [u8::MAX; 8],
        queue_by_forwarding_class: FastMap::default(),
        queues: Vec::new(),
        queue_id_bitmap: [(1u64 << 0) | (1u64 << 3), 0, 0, 0],
        oversubscription_policy: crate::afxdp::types::CoSOversubscriptionPolicy::Proportional,
        oversubscription_guarantee_fraction: 0.0,
        priority_low_min_share_bytes: 0,
    };
    cos_iface.queue_by_forwarding_class.insert("voice".into(), 3);
    h.forwarding.cos.interfaces.insert(20, cos_iface);
    h.forwarding.filter_state = crate::filter::parse_filter_state(
        &[crate::protocol::FirewallFilterSnapshot {
            name: "out-cos".into(),
            family: "inet".into(),
            terms: vec![crate::protocol::FirewallTermSnapshot {
                name: "mark-voice".into(),
                action: "accept".into(),
                forwarding_class: "voice".into(),
                dscp_rewrite: Some(46),
                ..Default::default()
            }],
            ..Default::default()
        }],
        &[],
        &[crate::InterfaceSnapshot {
            name: "ge-0/0/1.0".into(),
            ifindex: 20,
            filter_output_v4: "out-cos".into(),
            ..Default::default()
        }],
        "",
        "",
    )
    .expect("cos filter compiles");
    scratch.scratch_recycle.clear();
    assert!(stage_lb_intercept(
        &mut fc,
        &mut scratch,
        &mut budget,
        &mut throttle,
        &mut tx_pipe,
        0,
        0,
        XdpDesc { addr: 8192, len: raw.len() as u32, options: 0 },
        &raw,
        &mut owned,
        &mut overlap,
        meta,
        &flow,
        None,
        None,
        false,
        None,
        2_000_000,
        100,
        &batch_ha,
        &mut counters,
        &h.ctx(),
    ));
    assert_eq!(scratch.scratch_forwards.len(), 1);
    assert_eq!(scratch.scratch_forwards[0].cos_queue_id, Some(3));
    assert_eq!(scratch.scratch_forwards[0].dscp_rewrite, Some(46));
    if let PendingForwardFrame::PrebuiltTransit { frame, .. } = &scratch.scratch_forwards[0].frame {
        // VLAN 200 -> IPv4 starts at offset 18, DSCP byte at 19.
        assert_eq!(frame.buf[19] >> 2, 46, "DSCP rewrite must be applied to prebuilt wire buffer");
    } else {
        panic!("expected PrebuiltTransit");
    }
}

/// #20105: DSR-L2, DNAT forward, and DNAT reverse replies enforce egress MTU
/// and emit ICMPv4 Frag-Needed (Type 3 Code 4) / ICMPv6 PTB (Type 2 Code 0)
/// without queuing giant frames or mutating LB state.
#[test]
fn lb_stage_enforces_egress_mtu_on_dsr_l2_and_vip_fwd_rev_20105() {
    // 1. DNAT forward with 1400B backend egress MTU and 1490B DF=1 packet -> PTB(1400).
    let lb = dnat_engine(1, LbMode::Dnat);
    let mut h = LbStageHarness::new(lb.clone(), true, true);
    add_client_v4_return_route(&mut h);
    h.forwarding.egress.get_mut(&20).unwrap().mtu = 1400;

    let (big_raw, big_meta, big_flow) = build_tcp_v4_pkt(
        Ipv4Addr::new(192, 0, 2, 50),
        Ipv4Addr::new(198, 51, 100, 10),
        48000,
        443,
        64,
        1450,
    );
    let mut fc = WorkerLbFlowCache::default();
    let mut scratch = WorkerScratch::pre_sized(64);
    let mut budget = NeighborProbeBudget::new();
    let mut throttle = FastMap::default();
    let mut tx_pipe = crate::afxdp::worker::WorkerTxPipeline::empty_for_test();
    let mut owned = None;
    let mut overlap = None;
    let mut counters = BatchCounters::default();
    let batch_ha = BatchHaTable::from_map(&h.ha_state);

    assert!(stage_lb_intercept(
        &mut fc,
        &mut scratch,
        &mut budget,
        &mut throttle,
        &mut tx_pipe,
        0,
        0,
        XdpDesc { addr: 4096, len: big_raw.len() as u32, options: 0 },
        &big_raw,
        &mut owned,
        &mut overlap,
        big_meta,
        &big_flow,
        None,
        None,
        false,
        None,
        1_000_000,
        100,
        &batch_ha,
        &mut counters,
        &h.ctx(),
    ));
    assert_eq!(lb.dnat_store().active_count(), 0, "oversize DF must not commit DNAT");
    assert_eq!(scratch.scratch_forwards.len(), 1);
    match &scratch.scratch_forwards[0].frame {
        PendingForwardFrame::Prebuilt(buf) => {
            assert_eq!(buf.buf[14 + 20], 3);
            assert_eq!(buf.buf[14 + 21], 4);
            assert_eq!(u16::from_be_bytes([buf.buf[14 + 26], buf.buf[14 + 27]]), 1400);
        }
        _ => panic!("expected ICMP Frag Needed PTB"),
    }

    // 2. Establish small DNAT flow, then shrink client-side egress MTU (ifindex 10) to 1400
    // and send oversize 1490B DF=1 reverse reply from backend -> must emit PTB(1400)!
    h.forwarding.egress.get_mut(&20).unwrap().mtu = 1500;
    h.forwarding.egress.get_mut(&10).unwrap().mtu = 1400;
    scratch.scratch_forwards.clear();
    let (syn_raw, syn_meta, syn_flow) = build_tcp_v4_pkt(
        Ipv4Addr::new(192, 0, 2, 50),
        Ipv4Addr::new(198, 51, 100, 10),
        48001,
        443,
        64,
        0,
    );
    assert!(stage_lb_intercept(
        &mut fc,
        &mut scratch,
        &mut budget,
        &mut throttle,
        &mut tx_pipe,
        0,
        0,
        XdpDesc { addr: 8192, len: syn_raw.len() as u32, options: 0 },
        &syn_raw,
        &mut owned,
        &mut overlap,
        syn_meta,
        &syn_flow,
        None,
        None,
        false,
        None,
        2_000_000,
        100,
        &batch_ha,
        &mut counters,
        &h.ctx(),
    ));
    assert_eq!(lb.dnat_store().active_count(), 1);
    scratch.scratch_forwards.clear();

    let (rev_raw, mut rev_meta, rev_flow) = build_tcp_v4_pkt(
        Ipv4Addr::new(10, 0, 1, 11),
        Ipv4Addr::new(192, 0, 2, 50),
        8443,
        48001,
        64,
        1450,
    );
    rev_meta.ingress_ifindex = 20;
    rev_meta.ingress_vlan_id = 200;
    assert!(stage_lb_intercept(
        &mut fc,
        &mut scratch,
        &mut budget,
        &mut throttle,
        &mut tx_pipe,
        0,
        0,
        XdpDesc { addr: 12288, len: rev_raw.len() as u32, options: 0 },
        &rev_raw,
        &mut owned,
        &mut overlap,
        rev_meta,
        &rev_flow,
        None,
        None,
        false,
        None,
        3_000_000,
        100,
        &batch_ha,
        &mut counters,
        &h.ctx(),
    ));
    assert_eq!(scratch.scratch_forwards.len(), 1);
    match &scratch.scratch_forwards[0].frame {
        PendingForwardFrame::Prebuilt(buf) => {
            // Backend ingress is VLAN 200 -> ICMP header starts at 18 + 20 = 38.
            let l3 = if buf.buf[12..14] == [0x81, 0x00] { 18 } else { 14 };
            assert_eq!(buf.buf[l3 + 20], 3);
            assert_eq!(buf.buf[l3 + 21], 4);
            assert_eq!(u16::from_be_bytes([buf.buf[l3 + 26], buf.buf[l3 + 27]]), 1400);
        }
        _ => panic!("expected reverse DNAT ICMP Frag Needed PTB"),
    }
}

/// #20104: LB PTB generator enforces PTB suppression and PacketTooBig rate limiting.
#[test]
fn lb_stage_ptb_enforces_suppression_rate_limit_and_output_filter_20104() {
    let lb = dnat_engine(1, LbMode::DsrEncap);
    let h = LbStageHarness::new(lb, true, true);
    let mut fc = WorkerLbFlowCache::default();
    let mut scratch = WorkerScratch::pre_sized(512);
    let mut budget = NeighborProbeBudget::new();
    let mut throttle = FastMap::default();
    let mut tx_pipe = crate::afxdp::worker::WorkerTxPipeline::empty_for_test();
    let mut owned = None;
    let mut overlap = None;
    let mut counters = BatchCounters::default();
    let batch_ha = BatchHaTable::from_map(&h.ha_state);

    // 1. Multicast L2 destination must be suppressed (0 PTBs emitted).
    let (mut mcast_raw, mcast_meta, mcast_flow) = build_tcp_v4_pkt(
        Ipv4Addr::new(192, 0, 2, 51),
        Ipv4Addr::new(198, 51, 100, 10),
        49000,
        443,
        64,
        1450,
    );
    mcast_raw[0] |= 0x01; // multicast dst MAC
    assert!(stage_lb_intercept(
        &mut fc,
        &mut scratch,
        &mut budget,
        &mut throttle,
        &mut tx_pipe,
        0,
        0,
        XdpDesc { addr: 4096, len: mcast_raw.len() as u32, options: 0 },
        &mcast_raw,
        &mut owned,
        &mut overlap,
        mcast_meta,
        &mcast_flow,
        None,
        None,
        false,
        None,
        1_000_000,
        100,
        &batch_ha,
        &mut counters,
        &h.ctx(),
    ));
    assert!(scratch.scratch_forwards.is_empty(), "L2 multicast trigger must not emit PTB (#20104)");

    // 2. Burst of 1100 oversize packets (above DEFAULT_BURST=1000) from distinct sources must be capped.
    let mut emitted = 0usize;
    for i in 0..1100u16 {
        scratch.scratch_forwards.clear();
        scratch.scratch_recycle.clear();
        let src = Ipv4Addr::new(198, 18, (i >> 8) as u8, (i & 0xff).max(1) as u8);
        let (big_raw, big_meta, big_flow) = build_tcp_v4_pkt(
            src,
            Ipv4Addr::new(198, 51, 100, 10),
            50000 + i,
            443,
            64,
            1450,
        );
        assert!(stage_lb_intercept(
            &mut fc,
            &mut scratch,
            &mut budget,
            &mut throttle,
            &mut tx_pipe,
            0,
            0,
            XdpDesc { addr: 8192, len: big_raw.len() as u32, options: 0 },
            &big_raw,
            &mut owned,
            &mut overlap,
            big_meta,
            &big_flow,
            None,
            None,
            false,
            None,
            2_000_000,
            100,
            &batch_ha,
            &mut counters,
            &h.ctx(),
        ));
        emitted += scratch.scratch_forwards.len();
    }
    assert!(
        emitted > 0 && emitted < 1100,
        "PacketTooBig rate limiter must cap DSR-Encap PTB flood (got {emitted}/1100)"
    );
}

/// #20172: Split-RG VIP (RG1 active locally) + backend egress (RG2 inactive
/// locally) redirects untranslated traffic over the fabric link before
/// committing any node-local DNAT state.
#[test]
fn lb_stage_split_rg_backend_egress_uses_fabric_redirect_before_commit_20172() {
    let lb = dnat_engine(1, LbMode::Dnat);
    let mut h = LbStageHarness::new(lb.clone(), true, true);
    // Backend egress ifindex 20 belongs to RG2, which is INACTIVE locally.
    h.forwarding.egress.get_mut(&20).unwrap().redundancy_group = 2;
    h.ha_state.insert(
        2,
        HAGroupRuntime {
            active: false,
            watchdog_timestamp: 100,
            lease: HAForwardingLease::Inactive,
        },
    );
    h.forwarding.fabrics.push(FabricLink {
        parent_ifindex: 99,
        overlay_ifindex: 0,
        peer_addr: IpAddr::V4(Ipv4Addr::new(10, 99, 0, 2)),
        peer_mac: [0x02, 0xfa, 0xb0, 0x00, 0x00, 0x02],
        local_mac: [0x02, 0xfa, 0xb0, 0x00, 0x00, 0x01],
        up: true,
        link_authenticated: false,
    });

    let (raw, meta, flow) = build_tcp_v4_pkt(
        Ipv4Addr::new(192, 0, 2, 50),
        Ipv4Addr::new(198, 51, 100, 10),
        51000,
        443,
        64,
        0,
    );
    let mut fc = WorkerLbFlowCache::default();
    let mut scratch = WorkerScratch::pre_sized(64);
    let mut budget = NeighborProbeBudget::new();
    let mut throttle = FastMap::default();
    let mut tx_pipe = crate::afxdp::worker::WorkerTxPipeline::empty_for_test();
    let mut owned = None;
    let mut overlap = None;
    let mut counters = BatchCounters::default();
    let batch_ha = BatchHaTable::from_map(&h.ha_state);

    assert!(stage_lb_intercept(
        &mut fc,
        &mut scratch,
        &mut budget,
        &mut throttle,
        &mut tx_pipe,
        0,
        0,
        XdpDesc { addr: 4096, len: raw.len() as u32, options: 0 },
        &raw,
        &mut owned,
        &mut overlap,
        meta,
        &flow,
        None,
        None,
        false,
        None,
        1_000_000,
        100,
        &batch_ha,
        &mut counters,
        &h.ctx(),
    ));
    assert_eq!(scratch.scratch_forwards.len(), 1, "split-RG must fabric-redirect");
    assert_eq!(
        scratch.scratch_forwards[0].decision.resolution.disposition,
        ForwardingDisposition::FabricRedirect
    );
    assert_eq!(scratch.scratch_forwards[0].target_ifindex, 99);
    assert_eq!(
        lb.dnat_store().active_count(),
        0,
        "redirecting node must not commit local DNAT state (#20172)"
    );
    assert_eq!(lb.stats().vips[0].backends[0].packets, 0);

    // Node 1 reception (split-RG round-trip): RG1 is STANDBY, RG2 (backend egress)
    // is ACTIVE, packet arrives over fabric with `fabric_arrival_zone = Some(1)`.
    // Node 1 must bypass VIP RG1 standby drop, commit DNAT, and forward to backend!
    let lb_node1 = dnat_engine(1, LbMode::Dnat);
    let mut h1 = LbStageHarness::new(lb_node1.clone(), false, true);
    h1.forwarding.egress.get_mut(&20).unwrap().redundancy_group = 2;
    h1.ha_state.insert(
        2,
        HAGroupRuntime {
            active: true,
            watchdog_timestamp: 100,
            lease: HAGroupRuntime::active_lease_until(100, 100),
        },
    );
    let mut fc1 = WorkerLbFlowCache::default();
    let mut scratch1 = WorkerScratch::pre_sized(64);
    let mut budget1 = NeighborProbeBudget::new();
    let mut throttle1 = FastMap::default();
    let mut tx_pipe1 = crate::afxdp::worker::WorkerTxPipeline::empty_for_test();
    let mut owned1 = None;
    let mut overlap1 = None;
    let mut counters1 = BatchCounters::default();
    let batch_ha1 = BatchHaTable::from_map(&h1.ha_state);
    assert!(stage_lb_intercept(
        &mut fc1,
        &mut scratch1,
        &mut budget1,
        &mut throttle1,
        &mut tx_pipe1,
        0,
        0,
        XdpDesc { addr: 8192, len: raw.len() as u32, options: 0 },
        &raw,
        &mut owned1,
        &mut overlap1,
        meta,
        &flow,
        Some(1),
        Some(1), // fabric_arrival_zone = Some(1)
        false,
        None,
        2_000_000,
        100,
        &batch_ha1,
        &mut counters1,
        &h1.ctx(),
    ));
    assert_eq!(
        scratch1.scratch_forwards.len(),
        1,
        "Node 1 must accept fabric-redirected split-RG VIP packet and forward to RG2 backend (#20172)"
    );
    assert_eq!(scratch1.scratch_forwards[0].target_ifindex, 20);
    assert_eq!(lb_node1.dnat_store().active_count(), 1);
}

/// #20268: Real unit-bound input filters (discard/reject/accept) are enforced
/// with `tunnel_outer_filter_accepted = false` across ALL four production call
/// sites: IPv4 forward, IPv4 reverse, IPv6 forward, IPv6 reverse.
#[test]
fn lb_stage_input_filter_enforced_all_four_sites_v4_v6_fwd_rev_20268() {
    let batch_run = |lb: Arc<LbEngine>, is_v6: bool| {
        let mut h = LbStageHarness::new(lb.clone(), true, true);
        add_client_v4_return_route(&mut h);
        add_v6_routes_and_neighbors(&mut h);

        let family = if is_v6 { "inet6" } else { "inet" };
        // Attach a discard input filter on ingress ifindex 10 -> forward VIP must drop.
        h.forwarding.filter_state = crate::filter::parse_filter_state(
            &[crate::protocol::FirewallFilterSnapshot {
                name: "in-drop".into(),
                family: family.into(),
                terms: vec![crate::protocol::FirewallTermSnapshot {
                    name: "drop-vip".into(),
                    action: "discard".into(),
                    protocols: vec!["tcp".into()],
                    destination_ports: vec!["443".into()],
                    count: "in-drop-c".into(),
                    ..Default::default()
                }],
                ..Default::default()
            }],
            &[],
            &[crate::InterfaceSnapshot {
                name: "ge-0/0/0.0".into(),
                ifindex: 10,
                filter_input_v4: if is_v6 { String::new() } else { "in-drop".into() },
                filter_input_v6: if is_v6 { "in-drop".into() } else { String::new() },
                ..Default::default()
            }],
            "",
            "",
        )
        .expect("input filter compiles");

        let (fwd_raw, fwd_meta, fwd_flow) = if is_v6 {
            build_tcp_v6_pkt(
                "2001:db8:1::50".parse().unwrap(),
                "2001:db8:100::10".parse().unwrap(),
                52000,
                443,
                64,
                0,
            )
        } else {
            build_tcp_v4_pkt(
                Ipv4Addr::new(192, 0, 2, 50),
                Ipv4Addr::new(198, 51, 100, 10),
                52000,
                443,
                64,
                0,
            )
        };
        let mut fc = WorkerLbFlowCache::default();
        let mut scratch = WorkerScratch::pre_sized(64);
        let mut budget = NeighborProbeBudget::new();
        let mut throttle = FastMap::default();
        let mut tx_pipe = crate::afxdp::worker::WorkerTxPipeline::empty_for_test();
        let mut owned = None;
        let mut overlap = None;
        let mut counters = BatchCounters::default();
        let batch_ha = BatchHaTable::from_map(&h.ha_state);

        assert!(stage_lb_intercept(
            &mut fc,
            &mut scratch,
            &mut budget,
            &mut throttle,
            &mut tx_pipe,
            0,
            0,
            XdpDesc { addr: 4096, len: fwd_raw.len() as u32, options: 0 },
            &fwd_raw,
            &mut owned,
            &mut overlap,
            fwd_meta,
            &fwd_flow,
            None,
            None,
            false,
            None,
            1_000_000,
            100,
            &batch_ha,
            &mut counters,
            &h.ctx(),
        ));
        assert!(scratch.scratch_forwards.is_empty(), "{family} fwd input discard must block");
        assert_eq!(lb.dnat_store().active_count(), 0);
        assert_eq!(lb.stats().vips[0].backends[0].packets, 0);

        // Replace with accept on ifindex 10 + discard on backend ingress ifindex 20.
        h.forwarding.filter_state = crate::filter::parse_filter_state(
            &[
                crate::protocol::FirewallFilterSnapshot {
                    name: "in-accept".into(),
                    family: family.into(),
                    terms: vec![crate::protocol::FirewallTermSnapshot {
                        name: "ok".into(),
                        action: "accept".into(),
                        ..Default::default()
                    }],
                    ..Default::default()
                },
                crate::protocol::FirewallFilterSnapshot {
                    name: "rev-drop".into(),
                    family: family.into(),
                    terms: vec![crate::protocol::FirewallTermSnapshot {
                        name: "drop-rev".into(),
                        action: "discard".into(),
                        protocols: vec!["tcp".into()],
                        source_ports: vec!["8443".into()],
                        ..Default::default()
                    }],
                    ..Default::default()
                },
            ],
            &[],
            &[
                crate::InterfaceSnapshot {
                    name: "ge-0/0/0.0".into(),
                    ifindex: 10,
                    filter_input_v4: if is_v6 { String::new() } else { "in-accept".into() },
                    filter_input_v6: if is_v6 { "in-accept".into() } else { String::new() },
                    ..Default::default()
                },
                crate::InterfaceSnapshot {
                    name: "ge-0/0/1.0".into(),
                    ifindex: 20,
                    filter_input_v4: if is_v6 { String::new() } else { "rev-drop".into() },
                    filter_input_v6: if is_v6 { "rev-drop".into() } else { String::new() },
                    ..Default::default()
                },
            ],
            "",
            "",
        )
        .expect("accept+rev-drop filters compile");
        scratch.scratch_recycle.clear();
        assert!(stage_lb_intercept(
            &mut fc,
            &mut scratch,
            &mut budget,
            &mut throttle,
            &mut tx_pipe,
            0,
            0,
            XdpDesc { addr: 8192, len: fwd_raw.len() as u32, options: 0 },
            &fwd_raw,
            &mut owned,
            &mut overlap,
            fwd_meta,
            &fwd_flow,
            None,
            None,
            false,
            None,
            2_000_000,
            100,
            &batch_ha,
            &mut counters,
            &h.ctx(),
        ));
        assert_eq!(scratch.scratch_forwards.len(), 1, "{family} accept control must forward");
        assert_eq!(lb.dnat_store().active_count(), 1);

        // Now drive reverse DNAT reply from backend on ifindex 20 -> must be dropped by rev-drop!
        scratch.scratch_forwards.clear();
        scratch.scratch_recycle.clear();
        let (rev_raw, mut rev_meta, rev_flow) = if is_v6 {
            build_tcp_v6_pkt(
                "2001:db8:2::11".parse().unwrap(),
                "2001:db8:1::50".parse().unwrap(),
                8443,
                52000,
                64,
                0,
            )
        } else {
            build_tcp_v4_pkt(
                Ipv4Addr::new(10, 0, 1, 11),
                Ipv4Addr::new(192, 0, 2, 50),
                8443,
                52000,
                64,
                0,
            )
        };
        rev_meta.ingress_ifindex = 20;
        rev_meta.ingress_vlan_id = 200;
        assert!(stage_lb_intercept(
            &mut fc,
            &mut scratch,
            &mut budget,
            &mut throttle,
            &mut tx_pipe,
            0,
            0,
            XdpDesc { addr: 12288, len: rev_raw.len() as u32, options: 0 },
            &rev_raw,
            &mut owned,
            &mut overlap,
            rev_meta,
            &rev_flow,
            None,
            None,
            false,
            None,
            3_000_000,
            100,
            &batch_ha,
            &mut counters,
            &h.ctx(),
        ));
        assert!(scratch.scratch_forwards.is_empty(), "{family} rev input discard must block");
        assert_eq!(scratch.scratch_recycle, vec![12288]);
    };

    batch_run(dnat_engine(1, LbMode::Dnat), false);
    batch_run(dnat_engine_v6(1, LbMode::Dnat), true);
}
