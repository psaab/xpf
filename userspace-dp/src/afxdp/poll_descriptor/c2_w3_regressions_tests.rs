//! Campaign 2 Wave 3 regression tests for QinQ/MPLS/L2/IRB/VXLAN/Trace issues
//! (#19993, #20025, #20026, #20027, #20052, #20053, #20102, #20267, #20412).

use super::*;
use crate::afxdp::poll_descriptor::frag_assoc::frag_ingress_authority_with_qinq;
use crate::afxdp::poll_descriptor::l2_bridge::{
    L2PollOutcome, dispatch_l3_to_bvi_forward, try_handle_l2_ingress, try_learn_bvi_arp_or_ndp,
};
use crate::afxdp::poll_descriptor::vxlan_stage::try_handle_vxlan_ingress_with_filter;
use crate::afxdp::poll_stages::screen_l3_offset;
use crate::afxdp::trace::{TraceDropReason, TraceStageKind};
use crate::fragment_assoc::{FragAssoc, first_fragment_key, nonfirst_fragment_key};
use crate::screen::extract_screen_info;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

/// #19993: Screen L3 offset must use verified QinQ geometry (22 bytes) instead
/// of the 14/18 single-tag heuristic, so inner VID < 1280 IPv4 and IPv6 frames
/// parse cleanly while genuine inner header anomalies (e.g. IPv4 source-route)
/// still trigger screen extraction.
#[test]
fn screen_l3_offset_handles_qinq_ipv4_and_ipv6_19993() {
    // 802.1ad outer VID 100 + 802.1Q inner VID 200 -> 22-byte L2 header + 20B IPv4 + 20B TCP.
    let mut v4_qinq = vec![0u8; 22 + 40];
    v4_qinq[12..14].copy_from_slice(&0x88A8u16.to_be_bytes());
    v4_qinq[14..16].copy_from_slice(&100u16.to_be_bytes());
    v4_qinq[16..18].copy_from_slice(&0x8100u16.to_be_bytes());
    v4_qinq[18..20].copy_from_slice(&200u16.to_be_bytes()); // high byte 0x00 -> IHL 0 if misread at 18!
    v4_qinq[20..22].copy_from_slice(&0x0800u16.to_be_bytes());
    v4_qinq[22] = 0x45; // IPv4 IHL=5
    v4_qinq[24..26].copy_from_slice(&40u16.to_be_bytes());
    v4_qinq[30] = 64;
    v4_qinq[31] = crate::ip_proto::PROTO_TCP;
    v4_qinq[34..38].copy_from_slice(&[192, 0, 2, 10]);
    v4_qinq[38..42].copy_from_slice(&[198, 51, 100, 20]);

    let meta = UserspaceDpMeta {
        ingress_vlan_id: 100,
        ingress_vlan_present: 1,
        l3_offset: 22,
        l4_offset: 42,
        pkt_len: v4_qinq.len() as u16,
        addr_family: libc::AF_INET as u8,
        protocol: crate::ip_proto::PROTO_TCP,
        tcp_flags: 0x02,
        ..UserspaceDpMeta::default()
    };

    assert_eq!(screen_l3_offset(&v4_qinq, meta), 22);
    let info = extract_screen_info(
        &v4_qinq,
        meta.addr_family,
        meta.protocol,
        meta.tcp_flags,
        meta.pkt_len,
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20)),
        40000,
        443,
        screen_l3_offset(&v4_qinq, meta),
    )
    .expect("valid QinQ IPv4 (inner VID 200) must parse without TruncatedIpv4Header (#19993)");
    assert_eq!(info.ip_total_len, 40);

    // Malformed inner IPv4 header with IHL=4 at real offset 22 MUST still fail closed.
    v4_qinq[22] = 0x44;
    assert!(
        extract_screen_info(
            &v4_qinq,
            meta.addr_family,
            meta.protocol,
            meta.tcp_flags,
            meta.pkt_len,
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20)),
            40000,
            443,
            screen_l3_offset(&v4_qinq, meta),
        )
        .is_err()
    );
}

/// #20102: Sibling QinQ C-VLANs (100/200 vs 100/300) beneath one physical port
/// and outer S-VLAN must derive distinct `FragAuthority` keys even when both
/// units are in the same security zone, so non-first fragments never alias.
#[test]
fn frag_authority_distinguishes_sibling_qinq_cvlans_20102() {
    assert_eq!(
        std::mem::size_of::<crate::fragment_assoc::FragAuthority>(),
        16,
        "FragAuthority must remain 16 bytes (#20102)"
    );
    let mut forwarding = ForwardingState::default();
    forwarding.ifindex_to_zone_id.insert(10200, 7);
    forwarding.ifindex_to_zone_id.insert(10300, 7);
    forwarding.zone_id_to_name.insert(7, "tenant".into());

    let meta = UserspaceDpMeta {
        ingress_ifindex: 10,
        ingress_vlan_id: 100,
        ingress_vlan_present: 1,
        addr_family: libc::AF_INET as u8,
        ..UserspaceDpMeta::default()
    };
    let auth_a = frag_ingress_authority_with_qinq(&forwarding, meta, None, None, Some(10200), 200);
    let auth_b = frag_ingress_authority_with_qinq(&forwarding, meta, None, None, Some(10300), 300);
    assert_ne!(auth_a, auth_b, "sibling QinQ C-VLANs must produce distinct FragAuthority");
    assert_eq!(auth_a.ingress_ifindex, 10200);
    assert_eq!(auth_a.ingress_inner_vlan_id, 200);
    assert_eq!(auth_b.ingress_ifindex, 10300);
    assert_eq!(auth_b.ingress_inner_vlan_id, 300);

    // Build first (MF=1, off=0) and non-first (MF=0, off=8B) IPv4 fragments with same IP ID.
    let mut first_l3 = vec![0u8; 28];
    first_l3[0] = 0x45;
    first_l3[2..4].copy_from_slice(&28u16.to_be_bytes());
    first_l3[4..6].copy_from_slice(&0x1234u16.to_be_bytes());
    first_l3[6..8].copy_from_slice(&0x2000u16.to_be_bytes()); // MF=1, off=0
    first_l3[9] = crate::ip_proto::PROTO_UDP;
    first_l3[12..16].copy_from_slice(&[192, 0, 2, 10]);
    first_l3[16..20].copy_from_slice(&[198, 51, 100, 20]);

    let mut nonfirst_l3 = first_l3.clone();
    nonfirst_l3[6..8].copy_from_slice(&0x0001u16.to_be_bytes()); // MF=0, off=1 (8B)

    let assoc = FragAssoc::new();
    let k_first_a = first_fragment_key(&first_l3, libc::AF_INET, auth_a).expect("first key");
    let decision = SessionDecision {
        resolution: ForwardingResolution {
            disposition: ForwardingDisposition::ForwardCandidate,
            local_ifindex: 0,
            egress_ifindex: 20,
            tx_ifindex: 20,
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
        nat: NatDecision::default(),
        install_table_domain: 0,
        install_table_check: 0,
    };
    let _ = assoc.install(k_first_a, decision, None, 1_000_000, 1, 0);

    // Same QinQ unit A hits; sibling QinQ unit B MUST miss!
    let k_nonfirst_a = nonfirst_fragment_key(&nonfirst_l3, libc::AF_INET, auth_a).expect("key A");
    let k_nonfirst_b = nonfirst_fragment_key(&nonfirst_l3, libc::AF_INET, auth_b).expect("key B");
    assert!(
        assoc.lookup(&k_nonfirst_a, 1_000_001, 1, |_| true).is_some(),
        "same unit A must hit"
    );
    assert!(
        assoc.lookup(&k_nonfirst_b, 1_000_001, 1, |_| true).is_none(),
        "sibling unit B must miss (#20102)"
    );
}

/// #20267: `label-route N vrf default` (`Some(("inet.0", 0))`) on an interface
/// inside VRF A must override the native VRF A table with `RouteOverride::None`
/// (global `inet.0`/`inet6.0`), while explicit PBR (`pbr_matched == true`) still wins.
#[test]
fn mpls_vrf_fallback_honors_explicit_default_global_table_from_vrf_20267() {
    let forwarding = ForwardingState::default();
    let make_native_vrf_a = || crate::afxdp::forwarding::RouteOverride::Table {
        table: "vrf-a.inet.0".into(),
        domain: 5,
        check: 11,
    };

    // 1. Explicit `vrf default` (domain 0) with no PBR match -> RouteOverride::None (global table).
    let mut disp_default = Some(("inet.0".to_string(), 0u32));
    let out = crate::afxdp::mpls_stage::apply_mpls_vrf_fallback(
        make_native_vrf_a(),
        false,
        &mut disp_default,
        &forwarding,
    );
    assert!(
        matches!(out, crate::afxdp::forwarding::RouteOverride::None),
        "explicit MPLS vrf default must override native ingress VRF with RouteOverride::None (#20267)"
    );

    // 2. Explicit PBR match (`pbr_matched == true`) preserves PBR table over MPLS target.
    let mut disp_default2 = Some(("inet.0".to_string(), 0u32));
    let pbr_override = crate::afxdp::forwarding::RouteOverride::Table {
        table: "pbr-vrf.inet.0".into(),
        domain: 9,
        check: 22,
    };
    let out_pbr = crate::afxdp::mpls_stage::apply_mpls_vrf_fallback(
        pbr_override,
        true,
        &mut disp_default2,
        &forwarding,
    );
    assert!(matches!(
        out_pbr,
        crate::afxdp::forwarding::RouteOverride::Table { domain: 9, .. }
    ));

    // 3. No MPLS VRF target (`None`) preserves native ingress VRF A.
    let mut disp_none = None;
    let out_none = crate::afxdp::mpls_stage::apply_mpls_vrf_fallback(
        make_native_vrf_a(),
        false,
        &mut disp_none,
        &forwarding,
    );
    assert!(matches!(
        out_none,
        crate::afxdp::forwarding::RouteOverride::Table { domain: 5, .. }
    ));
}

/// #20025: IRB neighbor learning enforces on-link checks and solicitation/override
/// gates so unsolicited gratuitous replies and off-link senders cannot poison a
/// live dynamic IRB neighbor MAC, while a genuinely solicited reply updates it.
#[test]
fn irb_neighbor_learning_enforces_on_link_and_solicitation_gates_20025() {
    let mut forwarding = ForwardingState::default();
    let irb_ifindex = 500;
    forwarding.connected_v4_by_ifindex.insert(
        irb_ifindex,
        vec![PrefixV4::from_net(
            ipnet::Ipv4Net::new(Ipv4Addr::new(10, 0, 0, 0), 24).unwrap(),
        )],
    );

    let dyn_neigh = ShardedNeighborMap::default();
    let mac_a = [0x02, 0x00, 0x00, 0x00, 0x00, 0x0a];
    let mac_b = [0x02, 0x00, 0x00, 0x00, 0x00, 0x0b];
    let mac_offlink = [0x02, 0x00, 0x00, 0x00, 0x00, 0x0c];
    let victim_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5));
    let offlink_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 5));
    dyn_neigh.insert_if_changed((irb_ifindex, victim_ip), NeighborEntry { mac: mac_a });

    let make_arp_reply = |sender_mac: [u8; 6], sender_ip: [u8; 4], target_ip: [u8; 4]| {
        let mut f = vec![0u8; 42];
        f[0..6].copy_from_slice(&[0x02, 0xbf, 0xbd, 0x00, 0x01, 0xaa]);
        f[6..12].copy_from_slice(&sender_mac);
        f[12..14].copy_from_slice(&0x0806u16.to_be_bytes());
        f[14..16].copy_from_slice(&1u16.to_be_bytes()); // Ethernet
        f[16..18].copy_from_slice(&0x0800u16.to_be_bytes()); // IPv4
        f[18] = 6;
        f[19] = 4;
        f[20..22].copy_from_slice(&2u16.to_be_bytes()); // Reply
        f[22..28].copy_from_slice(&sender_mac);
        f[28..32].copy_from_slice(&sender_ip);
        f[32..38].copy_from_slice(&[0x02, 0xbf, 0xbd, 0x00, 0x01, 0xaa]);
        f[38..42].copy_from_slice(&target_ip);
        f
    };

    // 1. Unsolicited gratuitous ARP reply trying to overwrite 10.0.0.5 -> MAC_B MUST be refused.
    let grat = make_arp_reply(mac_b, [10, 0, 0, 5], [10, 0, 0, 5]);
    assert!(try_learn_bvi_arp_or_ndp(
        &forwarding,
        &dyn_neigh,
        irb_ifindex,
        &grat,
        1_000_000_000,
        None,
    ));
    assert_eq!(
        dyn_neigh.get(&(irb_ifindex, victim_ip)).map(|e| e.mac),
        Some(mac_a),
        "unsolicited ARP reply must not overwrite live IRB neighbor MAC (#20025)"
    );

    // 2. Off-link sender 198.51.100.5 MUST NOT be inserted into dynamic_neighbors.
    let offlink = make_arp_reply(mac_offlink, [198, 51, 100, 5], [10, 0, 0, 1]);
    assert!(try_learn_bvi_arp_or_ndp(
        &forwarding,
        &dyn_neigh,
        irb_ifindex,
        &offlink,
        1_000_000_000,
        None,
    ));
    assert!(
        dyn_neigh.get(&(irb_ifindex, offlink_ip)).is_none(),
        "off-link sender must not be learned on IRB (#20025)"
    );

    // 3. Solicited ARP reply (firewall recorded probe token) IS permitted to update MAC_A -> MAC_B.
    dyn_neigh.record_neighbor_probe((irb_ifindex, victim_ip), 1_000_000_000);
    let solicited = make_arp_reply(mac_b, [10, 0, 0, 5], [10, 0, 0, 1]);
    assert!(try_learn_bvi_arp_or_ndp(
        &forwarding,
        &dyn_neigh,
        irb_ifindex,
        &solicited,
        1_000_500_000,
        None,
    ));
    assert_eq!(
        dyn_neigh.get(&(irb_ifindex, victim_ip)).map(|e| e.mac),
        Some(mac_b),
        "genuinely solicited ARP reply must update IRB neighbor MAC"
    );
}

/// #20026: Broadcast IPv4 DHCP OFFER on a bridge domain with an IRB must flood
/// sibling members AND return `BviTerminate` (not `Consumed`) so the IRB L3
/// path hands the control packet to the kernel host stack.
#[test]
fn irb_bum_punt_to_l3_delivers_ip_control_pkts_to_bvi_l3_20026() {
    let mut snap = crate::protocol::ConfigSnapshot::default();
    snap.bridge_domains.push(crate::protocol::BridgeDomainSnapshot {
        name: "bd100".into(),
        vlan_ids: vec![100],
        routing_interface: "irb.100".into(),
        irb_ifindex: 500,
        bvi_mac: "02:bf:bd:00:01:aa".into(),
        members: vec![
            crate::protocol::BridgeMemberSnapshot {
                name: "ge-0/0/0.0".into(),
                ifindex: 10,
                bind_ifindex: 10,
                ..Default::default()
            },
            crate::protocol::BridgeMemberSnapshot {
                name: "ge-0/0/1.0".into(),
                ifindex: 11,
                bind_ifindex: 11,
                ..Default::default()
            },
        ],
        ..Default::default()
    });
    let mut forwarding = ForwardingState::default();
    forwarding.l2 = crate::l2::build::build_l2_state(&snap, &forwarding.l2_runtime);
    forwarding.l2_runtime.reconcile_static_and_evpn_macs(&forwarding.l2, 1_000);

    // Broadcast DHCP OFFER (dst MAC ff:ff:ff:ff:ff:ff, IPv4 10.100.0.2 -> 255.255.255.255 UDP 67->68).
    let mut dhcp = vec![0u8; 64];
    dhcp[0..6].copy_from_slice(&[0xff; 6]);
    dhcp[6..12].copy_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x02]);
    dhcp[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    dhcp[14] = 0x45;
    dhcp[16..18].copy_from_slice(&50u16.to_be_bytes());
    dhcp[22] = 64;
    dhcp[23] = crate::ip_proto::PROTO_UDP;
    dhcp[26..30].copy_from_slice(&[10, 100, 0, 2]);
    dhcp[30..34].copy_from_slice(&[255, 255, 255, 255]);
    dhcp[34..36].copy_from_slice(&67u16.to_be_bytes());
    dhcp[36..38].copy_from_slice(&68u16.to_be_bytes());

    let meta = UserspaceDpMeta {
        ingress_ifindex: 10,
        l3_offset: 14,
        l4_offset: 34,
        pkt_len: dhcp.len() as u16,
        addr_family: libc::AF_INET as u8,
        protocol: crate::ip_proto::PROTO_UDP,
        ..UserspaceDpMeta::default()
    };
    let ha_map = std::collections::BTreeMap::new();
    let batch_ha = super::batch_memo::BatchHaTable::from_map(&ha_map);
    let mut obs_binding = BindingWorker::new_for_mirror_test(0, 0, 10, 0);
    let obs_batch = super::observability::PollBatchObs::begin(None, &mut obs_binding, 0, 1_000);
    let dyn_neigh = Arc::new(ShardedNeighborMap::default());
    let shared_sessions = Arc::new(crate::afxdp::shared_ops::ShardedSharedSessions::new());
    let shared_nat = Arc::new(std::sync::Mutex::new(FastMap::default()));
    let shared_fwd = Arc::new(std::sync::Mutex::new(FastMap::default()));
    let shared_rg = Arc::new(SharedSessionOwnerRgIndexes::default());
    let ike = Arc::new(crate::afxdp::IkeExchangeTable::new());
    let pptp = Arc::new(crate::session::pptp_control::PptpControlInbox::default());
    let ident = BindingIdentity {
        slot: 0,
        queue_id: 0,
        worker_id: 0,
        interface: Arc::<str>::from("ge-0/0/0"),
        ifindex: 10,
    };
    let binding_lookup = WorkerBindingLookup::default();
    let mirror_targets = MirrorTargetMap::default();
    let local_tun = Arc::new(arc_swap::ArcSwap::from_pointee(std::collections::BTreeMap::new()));
    let exc = Arc::new(std::sync::Mutex::new(ExceptionEventRing::default()));
    let last_res = Arc::new(std::sync::Mutex::new(None));
    let peers = Vec::new();
    let rg_epochs = Arc::new(std::array::from_fn(|_| std::sync::atomic::AtomicU32::new(1)));
    let fresh_rgs = crate::afxdp::types::ForwardingActiveRgs::new();
    let worker_ctx = WorkerContext {
        pptp_control: &pptp,
        ident: &ident,
        binding_lookup: &binding_lookup,
        mirror_targets: &mirror_targets,
        forwarding: &forwarding,
        ha_state: &ha_map,
        forwarding_active_rgs: &fresh_rgs,
        dynamic_neighbors: &dyn_neigh,
        neighbor_resolver: None,
        shared_sessions: &shared_sessions,
        shared_nat_sessions: &shared_nat,
        shared_forward_wire_sessions: &shared_fwd,
        shared_owner_rg_indexes: &shared_rg,
        ike_exchanges: &ike,
        slow_path: None,
        event_stream: None,
        local_tunnel_deliveries: &local_tun,
        recent_exceptions: &exc,
        last_resolution: &last_res,
        peer_worker_commands: &peers,
        worker_commands_by_id: crate::afxdp::empty_worker_commands_by_id(),
        rg_epochs: &rg_epochs,
        cold_path_sample_mask: 0xff,
    };
    let mut tx_pipe = crate::afxdp::worker::WorkerTxPipeline::empty_for_test();
    let live = BindingLiveState::new();
    let mut left: Vec<BindingWorker> = Vec::new();
    let mut right: Vec<BindingWorker> = Vec::new();

    let out = try_handle_l2_ingress(
        &mut left,
        10,
        0,
        &mut tx_pipe,
        &live,
        &mut right,
        &dhcp,
        meta,
        1_000_000,
        1,
        &batch_ha,
        &obs_batch,
        &worker_ctx,
    );
    assert!(
        matches!(out, L2PollOutcome::BviTerminate { irb_ifindex: 500, .. }),
        "broadcast IPv4 DHCP OFFER with punt_to_l3 must enter IRB L3 handoff (#20026)"
    );
}

/// #20027: Underlay interface input filter discarding UDP/4789 must drop VXLAN
/// packets BEFORE decapsulation, FDB learning, bridging, or BVI termination and
/// increment the input filter counter.
#[test]
fn vxlan_decap_enforces_underlay_input_filter_before_decap_20027() {
    let mut snap = crate::protocol::ConfigSnapshot::default();
    snap.bridge_domains.push(crate::protocol::BridgeDomainSnapshot {
        name: "bd-vx".into(),
        vlan_ids: vec![100],
        routing_interface: "irb.100".into(),
        irb_ifindex: 500,
        bvi_mac: "02:bf:bd:00:01:aa".into(),
        vxlan: Some(crate::protocol::BridgeVxlanSnapshot {
            vni: 10100,
            local_vtep: "10.255.0.1".into(),
            dst_port: 4789,
            ..Default::default()
        }),
        ..Default::default()
    });
    let mut forwarding = ForwardingState::default();
    forwarding.l2 = crate::l2::build::build_l2_state(&snap, &forwarding.l2_runtime);
    forwarding.has_vxlan = forwarding.l2.vxlan.has_vxlan;
    forwarding.local_v4.insert(Ipv4Addr::new(10, 255, 0, 1));
    forwarding.configured_iface_v4.insert(Ipv4Addr::new(10, 255, 0, 1));
    forwarding
        .local_tables_v4
        .entry(Ipv4Addr::new(10, 255, 0, 1))
        .or_default()
        .insert("inet.0".into());
    forwarding.filter_state = crate::filter::parse_filter_state(
        &[crate::protocol::FirewallFilterSnapshot {
            name: "underlay-in".into(),
            family: "inet".into(),
            terms: vec![crate::protocol::FirewallTermSnapshot {
                name: "drop-vxlan".into(),
                action: "discard".into(),
                protocols: vec!["udp".into()],
                destination_ports: vec!["4789".into()],
                count: "vx-drop".into(),
                ..Default::default()
            }],
            ..Default::default()
        }],
        &[],
        &[crate::InterfaceSnapshot {
            name: "ge-0/0/0.0".into(),
            ifindex: 10,
            filter_input_v4: "underlay-in".into(),
            ..Default::default()
        }],
        "",
        "",
    )
    .expect("underlay filter compiles");

    // Build valid VXLAN packet (outer UDP/4789 -> 10.255.0.1, VNI 10100, inner eth -> BVI MAC).
    let mut inner = vec![0u8; 34];
    inner[0..6].copy_from_slice(&[0x02, 0xbf, 0xbd, 0x00, 0x01, 0xaa]);
    inner[6..12].copy_from_slice(&[0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee]);
    inner[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    inner[14] = 0x45;
    inner[16..18].copy_from_slice(&20u16.to_be_bytes());
    let udp_len = (8 + 8 + inner.len()) as u16;
    let ip_len = 20 + udp_len;
    let mut pkt = vec![0u8; 14 + ip_len as usize];
    pkt[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    pkt[14] = 0x45;
    pkt[16..18].copy_from_slice(&ip_len.to_be_bytes());
    pkt[22] = 64;
    pkt[23] = crate::ip_proto::PROTO_UDP;
    pkt[26..30].copy_from_slice(&[10, 255, 0, 2]);
    pkt[30..34].copy_from_slice(&[10, 255, 0, 1]);
    pkt[34..36].copy_from_slice(&55555u16.to_be_bytes());
    pkt[36..38].copy_from_slice(&4789u16.to_be_bytes());
    pkt[38..40].copy_from_slice(&udp_len.to_be_bytes());
    pkt[42] = 0x08; // VXLAN I-bit
    pkt[46] = ((10100u32 >> 16) & 0xff) as u8;
    pkt[47] = ((10100u32 >> 8) & 0xff) as u8;
    pkt[48] = (10100u32 & 0xff) as u8;
    pkt[50..].copy_from_slice(&inner);

    let meta = UserspaceDpMeta {
        ingress_ifindex: 10,
        l3_offset: 14,
        l4_offset: 34,
        pkt_len: pkt.len() as u16,
        addr_family: libc::AF_INET as u8,
        protocol: crate::ip_proto::PROTO_UDP,
        ..UserspaceDpMeta::default()
    };
    let ha_map = std::collections::BTreeMap::new();
    let batch_ha = super::batch_memo::BatchHaTable::from_map(&ha_map);
    let mut obs_binding = BindingWorker::new_for_mirror_test(0, 0, 10, 0);
    let obs_batch = super::observability::PollBatchObs::begin(None, &mut obs_binding, 0, 1_000);
    let dyn_neigh = Arc::new(ShardedNeighborMap::default());
    let shared_sessions = Arc::new(crate::afxdp::shared_ops::ShardedSharedSessions::new());
    let shared_nat = Arc::new(std::sync::Mutex::new(FastMap::default()));
    let shared_fwd = Arc::new(std::sync::Mutex::new(FastMap::default()));
    let shared_rg = Arc::new(SharedSessionOwnerRgIndexes::default());
    let ike = Arc::new(crate::afxdp::IkeExchangeTable::new());
    let pptp = Arc::new(crate::session::pptp_control::PptpControlInbox::default());
    let ident = BindingIdentity {
        slot: 0,
        queue_id: 0,
        worker_id: 0,
        interface: Arc::<str>::from("ge-0/0/0"),
        ifindex: 10,
    };
    let binding_lookup = WorkerBindingLookup::default();
    let mirror_targets = MirrorTargetMap::default();
    let local_tun = Arc::new(arc_swap::ArcSwap::from_pointee(std::collections::BTreeMap::new()));
    let exc = Arc::new(std::sync::Mutex::new(ExceptionEventRing::default()));
    let last_res = Arc::new(std::sync::Mutex::new(None));
    let peers = Vec::new();
    let rg_epochs = Arc::new(std::array::from_fn(|_| std::sync::atomic::AtomicU32::new(1)));
    let fresh_rgs = crate::afxdp::types::ForwardingActiveRgs::new();
    let worker_ctx = WorkerContext {
        pptp_control: &pptp,
        ident: &ident,
        binding_lookup: &binding_lookup,
        mirror_targets: &mirror_targets,
        forwarding: &forwarding,
        ha_state: &ha_map,
        forwarding_active_rgs: &fresh_rgs,
        dynamic_neighbors: &dyn_neigh,
        neighbor_resolver: None,
        shared_sessions: &shared_sessions,
        shared_nat_sessions: &shared_nat,
        shared_forward_wire_sessions: &shared_fwd,
        shared_owner_rg_indexes: &shared_rg,
        ike_exchanges: &ike,
        slow_path: None,
        event_stream: None,
        local_tunnel_deliveries: &local_tun,
        recent_exceptions: &exc,
        last_resolution: &last_res,
        peer_worker_commands: &peers,
        worker_commands_by_id: crate::afxdp::empty_worker_commands_by_id(),
        rg_epochs: &rg_epochs,
        cold_path_sample_mask: 0xff,
    };
    let mut tx_pipe = crate::afxdp::worker::WorkerTxPipeline::empty_for_test();
    let live = BindingLiveState::new();
    let mut left: Vec<BindingWorker> = Vec::new();
    let mut right: Vec<BindingWorker> = Vec::new();
    let mut counters = BatchCounters::default();

    let out = try_handle_vxlan_ingress_with_filter(
        &mut left,
        10,
        0,
        &mut tx_pipe,
        &live,
        &mut right,
        &pkt,
        meta,
        10,
        1_000_000,
        1,
        &batch_ha,
        &obs_batch,
        None,
        &mut counters,
        &worker_ctx,
    );
    assert!(
        matches!(out, L2PollOutcome::Consumed),
        "underlay UDP/4789 discard filter must consume/drop VXLAN before BviTerminate (#20027)"
    );
    assert_eq!(forwarding.l2_runtime.fib.len(), 0, "dropped VXLAN must not learn inner MAC");
    crate::filter::flush_recorded_filter_counters();
    let f = forwarding.filter_state.filters.get("inet:underlay-in").unwrap();
    assert_eq!(f.terms[0].counter.packets(), 1, "underlay filter counter must increment by 1");
}

/// #20412: Traffic routed into an IRB preserves its CoS forwarding-class queue
/// selection (even when the virtual IRB has no direct CoS config) and maps it
/// onto the bridge member's TX queue.
#[test]
fn routed_to_irb_preserves_cos_forwarding_class_queue_on_member_20412() {
    let mut snap = crate::protocol::ConfigSnapshot::default();
    snap.bridge_domains.push(crate::protocol::BridgeDomainSnapshot {
        name: "bd200".into(),
        vlan_ids: vec![200],
        routing_interface: "irb.200".into(),
        irb_ifindex: 500,
        bvi_mac: "02:bf:bd:00:02:aa".into(),
        members: vec![crate::protocol::BridgeMemberSnapshot {
            name: "ge-0/0/1.0".into(),
            ifindex: 11,
            bind_ifindex: 11,
            ..Default::default()
        }],
        ..Default::default()
    });
    let mut forwarding = ForwardingState::default();
    forwarding.l2 = crate::l2::build::build_l2_state(&snap, &forwarding.l2_runtime);
    forwarding.cos.forwarding_class_queue.insert("voice".into(), 3);
    // Attach CoS scheduler ONLY on member port 11 (NOT on virtual irb 500!).
    let mut member_cos = crate::afxdp::types::CoSInterfaceConfig {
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
    member_cos.queue_by_forwarding_class.insert("voice".into(), 3);
    forwarding.cos.interfaces.insert(11, member_cos);
    forwarding.tx_selection_enabled_v4 = true;
    forwarding.filter_state = crate::filter::parse_filter_state(
        &[crate::protocol::FirewallFilterSnapshot {
            name: "in-voice".into(),
            family: "inet".into(),
            terms: vec![crate::protocol::FirewallTermSnapshot {
                name: "mark-voice".into(),
                action: "accept".into(),
                forwarding_class: "voice".into(),
                ..Default::default()
            }],
            ..Default::default()
        }],
        &[],
        &[crate::InterfaceSnapshot {
            name: "ge-0/0/0.0".into(),
            ifindex: 10,
            filter_input_v4: "in-voice".into(),
            ..Default::default()
        }],
        "",
        "",
    )
    .expect("in-voice filter compiles");

    let key = SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: crate::ip_proto::PROTO_UDP,
        src_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(10, 200, 0, 20)),
        src_port: 5000,
        dst_port: 5060,
        discriminator: Default::default(),
        routing_domain: 0,
    };
    let meta = UserspaceDpMeta {
        ingress_ifindex: 10,
        l3_offset: 14,
        l4_offset: 34,
        pkt_len: 64,
        addr_family: libc::AF_INET as u8,
        protocol: crate::ip_proto::PROTO_UDP,
        ..UserspaceDpMeta::default()
    };
    let sel = crate::afxdp::tx::cos_classify::resolve_cos_tx_selection_at_prenat_with_logical(
        &forwarding,
        500, // IRB egress with NO CoSInterfaceConfig
        meta,
        Some(&key),
        Some(&key),
        crate::filter::TermMatchExtra::default(),
        1_000_000,
        None,
        None,
        Some(10),
    );
    assert_eq!(
        sel.queue_id,
        Some(3),
        "IRB egress without direct CoS config must preserve forwarding-class queue ID (#20412)"
    );

    // Now drive through `dispatch_l3_to_bvi_forward` onto member binding 11 and assert queue 3!
    let mut routed = vec![0u8; 64];
    routed[0..6].copy_from_slice(&[0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x20]);
    routed[6..12].copy_from_slice(&[0x02, 0xbf, 0xbd, 0x00, 0x02, 0xaa]);
    routed[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    routed[14] = 0x45;
    routed[16..18].copy_from_slice(&50u16.to_be_bytes());

    let member_binding = BindingWorker::new_for_mirror_test(1, 0, 11, 0);
    let mut ingress_binding = BindingWorker::new_for_mirror_test(0, 0, 10, 0);
    let ingress_area = crate::afxdp::UmemAreaHandle::from_umem(&ingress_binding.umem);
    let ident = BindingIdentity {
        slot: 0,
        queue_id: 0,
        worker_id: 0,
        interface: Arc::<str>::from("ge-0/0/0"),
        ifindex: 10,
    };
    let exc = Arc::new(std::sync::Mutex::new(ExceptionEventRing::default()));
    let mut req = PendingForwardRequest {
        target_ifindex: 500,
        target_binding_index: None,
        ingress_queue_id: 0,
        desc: XdpDesc { addr: 0, len: 64, options: 0 },
        frame: PendingForwardFrame::Prebuilt(
            crate::afxdp::cos::redirect_pool::PooledBuffer::from(routed),
        ),
        meta: meta.into(),
        decision: SessionDecision {
            resolution: ForwardingResolution {
                disposition: ForwardingDisposition::ForwardCandidate,
                local_ifindex: 0,
                egress_ifindex: 500,
                tx_ifindex: 500,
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
            nat: NatDecision::default(),
            install_table_domain: 0,
            install_table_check: 0,
        },
        apply_nat_on_fabric: false,
        expected_ports: None,
        flow_key: Some(key),
        nat64_reverse: None,
        overlap_admissions: None,
        cos_queue_id: sel.queue_id,
        dscp_rewrite: None,
        cos_tx_selection_resolved: true,
    };
    let mut left: Vec<BindingWorker> = Vec::new();
    let mut right: Vec<BindingWorker> = vec![member_binding];
    let sent = dispatch_l3_to_bvi_forward(
        &mut left,
        &mut ingress_binding,
        &mut right,
        &ingress_area,
        &mut req,
        0,
        1_000_000,
        &forwarding,
        &ident,
        &exc,
        None,
    );
    assert!(sent);
    assert_eq!(right[0].tx_pipeline.pending_tx_local.len(), 1);
    assert_eq!(
        right[0].tx_pipeline.pending_tx_local[0].cos_queue_id,
        Some(3),
        "member port TxRequest must receive mapped CoS queue 3 (#20412)"
    );

    // 2. VLAN subinterface member (egress_ifindex=211, bind_ifindex=11) with CoS
    // configured ONLY on physical parent 11: must rebind egress_ifindex -> 11 AND
    // carry cos_queue_id == Some(3) so CoS runtime lookup succeeds.
    // 3. Non-CoS bridge member (ifindex=12, no CoS on egress or bind): must clear
    // cos_queue_id -> None so it never blackholes in CoS runtime lookup!
    let mut snap2 = crate::protocol::ConfigSnapshot::default();
    snap2.bridge_domains.push(crate::protocol::BridgeDomainSnapshot {
        name: "bd201".into(),
        vlan_ids: vec![201],
        routing_interface: "irb.201".into(),
        irb_ifindex: 501,
        bvi_mac: "02:bf:bd:00:02:ab".into(),
        members: vec![
            crate::protocol::BridgeMemberSnapshot {
                name: "ge-0/0/1.201".into(),
                ifindex: 211,
                bind_ifindex: 11,
                vlan_id: 201,
                ..Default::default()
            },
            crate::protocol::BridgeMemberSnapshot {
                name: "ge-0/0/2.0".into(),
                ifindex: 12,
                bind_ifindex: 12,
                ..Default::default()
            },
        ],
        ..Default::default()
    });
    forwarding.l2 = crate::l2::build::build_l2_state(&snap2, &forwarding.l2_runtime);
    let mut member11 = BindingWorker::new_for_mirror_test(1, 0, 11, 0);
    let mut member12 = BindingWorker::new_for_mirror_test(2, 0, 12, 0);
    member11.tx_pipeline.pending_tx_local.clear();
    member12.tx_pipeline.pending_tx_local.clear();
    let mut right2 = vec![member11, member12];
    let mut req2 = req;
    req2.target_ifindex = 501;
    req2.decision.resolution.egress_ifindex = 501;
    req2.decision.resolution.tx_ifindex = 501;
    let sent2 = dispatch_l3_to_bvi_forward(
        &mut left,
        &mut ingress_binding,
        &mut right2,
        &ingress_area,
        &mut req2,
        0,
        1_000_000,
        &forwarding,
        &ident,
        &exc,
        None,
    );
    assert!(sent2);
    assert_eq!(right2[0].tx_pipeline.pending_tx_local.len(), 1);
    assert_eq!(
        right2[0].tx_pipeline.pending_tx_local[0].egress_ifindex, 11,
        "VLAN member with parent CoS must rebind egress_ifindex to bind_ifindex (#20412)"
    );
    assert_eq!(
        right2[0].tx_pipeline.pending_tx_local[0].cos_queue_id,
        Some(3),
        "VLAN member with parent CoS must preserve mapped queue 3 (#20412)"
    );
    assert_eq!(right2[1].tx_pipeline.pending_tx_local.len(), 1);
    assert_eq!(
        right2[1].tx_pipeline.pending_tx_local[0].cos_queue_id, None,
        "non-CoS bridge member must receive cos_queue_id == None (#20412)"
    );
}

/// #20025 + #20026: A spoofed multicast NDP Neighbor Advertisement on an IRB
/// is evaluated ONCE on the BVI path (not double-counted by stage-5
/// `stage_link_layer_classify_with_logical`) so `na_unsolicited_override_refusals`
/// increments by exactly 1.
#[test]
fn irb_ndp_na_unsolicited_override_counted_once_not_twice_20025() {
    let mut forwarding = ForwardingState::default();
    let irb_ifindex = 500;
    let target_v6: std::net::Ipv6Addr = "2001:db8:100::5".parse().unwrap();
    forwarding.connected_v6_by_ifindex.insert(
        irb_ifindex,
        vec![PrefixV6::from_net(
            ipnet::Ipv6Net::new("2001:db8:100::".parse().unwrap(), 64).unwrap(),
        )],
    );
    let dyn_neigh = ShardedNeighborMap::default();
    let mac_a = [0x02, 0x00, 0x00, 0x00, 0x00, 0x0a];
    let mac_spoof = [0x02, 0x00, 0x00, 0x00, 0x00, 0xee];
    dyn_neigh.insert_if_changed((irb_ifindex, IpAddr::V6(target_v6)), NeighborEntry { mac: mac_a });

    // Build multicast unsolicited NDP NA (ICMPv6 type 136, Override=1, Solicited=0, TLLA=mac_spoof).
    let mut na = vec![0u8; 14 + 40 + 32];
    na[0..6].copy_from_slice(&[0x33, 0x33, 0x00, 0x00, 0x00, 0x01]); // ff02::1
    na[6..12].copy_from_slice(&mac_spoof);
    na[12..14].copy_from_slice(&0x86DDu16.to_be_bytes());
    na[14] = 0x60;
    na[18..20].copy_from_slice(&32u16.to_be_bytes());
    na[20] = crate::ip_proto::PROTO_ICMPV6;
    na[21] = 255;
    let dst_v6: std::net::Ipv6Addr = "ff02::1".parse().unwrap();
    na[22..38].copy_from_slice(&target_v6.octets());
    na[38..54].copy_from_slice(&dst_v6.octets());
    na[54] = 136; // Neighbor Advertisement
    na[58] = 0x20; // Override=1, Solicited=0
    na[62..78].copy_from_slice(&target_v6.octets());
    na[78] = 2; // Option: Target Link-Layer Address
    na[79] = 1; // Length = 1 (8 bytes)
    na[80..86].copy_from_slice(&mac_spoof);
    // Compute RFC 4443 ICMPv6 checksum over IPv6 pseudo-header + ICMPv6 message.
    let mut sum = 0u32;
    let add_slice = |s: &mut u32, data: &[u8]| {
        for chunk in data.chunks_exact(2) {
            *s += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
        }
    };
    add_slice(&mut sum, &target_v6.octets());
    add_slice(&mut sum, &dst_v6.octets());
    sum += 32u32; // ICMPv6 length
    sum += u32::from(crate::ip_proto::PROTO_ICMPV6);
    add_slice(&mut sum, &na[54..]);
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    let csum = !(sum as u16);
    na[56..58].copy_from_slice(&csum.to_be_bytes());

    let before = dyn_neigh.na_unsolicited_override_refusals();
    assert!(try_learn_bvi_arp_or_ndp(
        &forwarding,
        &dyn_neigh,
        irb_ifindex,
        &na,
        1_000_000_000,
        None,
    ));
    let after = dyn_neigh.na_unsolicited_override_refusals();
    assert_eq!(
        after - before,
        1,
        "unsolicited NDP NA override refusal must increment by 1 (#20025)"
    );
    assert_eq!(
        dyn_neigh.get(&(irb_ifindex, IpAddr::V6(target_v6))).map(|e| e.mac),
        Some(mac_a),
        "live IRB IPv6 neighbor MAC must remain unpoisoned"
    );
    // Structural guard: `poll_descriptor/mod.rs` must skip stage-5 link-layer
    // classify when `bvi_ingress_ifindex.is_some()` so multicast NDP NA is not
    // evaluated a second time after BVI handoff.
    let poll_src = include_str!("mod.rs");
    assert!(
        poll_src.contains("if !is_injected\n                    && bvi_ingress_ifindex.is_none()\n                    && matches!(\n                        stage_link_layer_classify_with_logical("),
        "poll_descriptor/mod.rs must guard stage_link_layer_classify_with_logical on bvi_ingress_ifindex.is_none()"
    );
}

/// #20026: A VLAN-tagged VXLAN `punt_to_l3` broadcast IPv4 control packet
/// returns `L2PollOutcome::BviTerminate` with the outer 802.1Q tag stripped so
/// downstream BVI L3 never pairs `l3_offset == 14` with an 18-byte tagged header.
#[test]
fn vxlan_punt_to_l3_strips_outer_vlan_tag_for_bvi_20026() {
    let mut snap = crate::protocol::ConfigSnapshot::default();
    snap.bridge_domains.push(crate::protocol::BridgeDomainSnapshot {
        name: "bd-vx-tag".into(),
        vlan_ids: vec![100],
        routing_interface: "irb.100".into(),
        irb_ifindex: 500,
        bvi_mac: "02:bf:bd:00:01:aa".into(),
        vxlan: Some(crate::protocol::BridgeVxlanSnapshot {
            vni: 10200,
            local_vtep: "10.255.0.1".into(),
            dst_port: 4789,
            ..Default::default()
        }),
        ..Default::default()
    });
    let mut forwarding = ForwardingState::default();
    forwarding.l2 = crate::l2::build::build_l2_state(&snap, &forwarding.l2_runtime);
    forwarding.has_vxlan = forwarding.l2.vxlan.has_vxlan;
    forwarding.local_v4.insert(Ipv4Addr::new(10, 255, 0, 1));
    forwarding.configured_iface_v4.insert(Ipv4Addr::new(10, 255, 0, 1));
    forwarding
        .local_tables_v4
        .entry(Ipv4Addr::new(10, 255, 0, 1))
        .or_default()
        .insert("inet.0".into());

    // Inner Ethernet: 802.1Q VLAN 100 + broadcast DHCP IPv4 (dst MAC ff:ff:ff:ff:ff:ff).
    let mut inner = vec![0u8; 18 + 28];
    inner[0..6].copy_from_slice(&[0xff; 6]);
    inner[6..12].copy_from_slice(&[0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01]);
    inner[12..14].copy_from_slice(&0x8100u16.to_be_bytes());
    inner[14..16].copy_from_slice(&100u16.to_be_bytes());
    inner[16..18].copy_from_slice(&0x0800u16.to_be_bytes());
    inner[18] = 0x45;
    inner[20..22].copy_from_slice(&28u16.to_be_bytes());
    inner[27] = crate::ip_proto::PROTO_UDP;
    inner[30..34].copy_from_slice(&[10, 100, 0, 2]);
    inner[34..38].copy_from_slice(&[255, 255, 255, 255]);

    let udp_len = (8 + 8 + inner.len()) as u16;
    let ip_len = 20 + udp_len;
    let mut pkt = vec![0u8; 14 + ip_len as usize];
    pkt[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    pkt[14] = 0x45;
    pkt[16..18].copy_from_slice(&ip_len.to_be_bytes());
    pkt[22] = 64;
    pkt[23] = crate::ip_proto::PROTO_UDP;
    pkt[26..30].copy_from_slice(&[10, 255, 0, 2]);
    pkt[30..34].copy_from_slice(&[10, 255, 0, 1]);
    pkt[34..36].copy_from_slice(&55556u16.to_be_bytes());
    pkt[36..38].copy_from_slice(&4789u16.to_be_bytes());
    pkt[38..40].copy_from_slice(&udp_len.to_be_bytes());
    pkt[42] = 0x08;
    pkt[46] = ((10200u32 >> 16) & 0xff) as u8;
    pkt[47] = ((10200u32 >> 8) & 0xff) as u8;
    pkt[48] = (10200u32 & 0xff) as u8;
    pkt[50..].copy_from_slice(&inner);

    let meta = UserspaceDpMeta {
        ingress_ifindex: 10,
        l3_offset: 14,
        l4_offset: 34,
        pkt_len: pkt.len() as u16,
        addr_family: libc::AF_INET as u8,
        protocol: crate::ip_proto::PROTO_UDP,
        ..UserspaceDpMeta::default()
    };
    let ha_map = std::collections::BTreeMap::new();
    let batch_ha = super::batch_memo::BatchHaTable::from_map(&ha_map);
    let mut obs_binding = BindingWorker::new_for_mirror_test(0, 0, 10, 0);
    let obs_batch = super::observability::PollBatchObs::begin(None, &mut obs_binding, 0, 1_000);
    let dyn_neigh = Arc::new(ShardedNeighborMap::default());
    let shared_sessions = Arc::new(crate::afxdp::shared_ops::ShardedSharedSessions::new());
    let shared_nat = Arc::new(std::sync::Mutex::new(FastMap::default()));
    let shared_fwd = Arc::new(std::sync::Mutex::new(FastMap::default()));
    let shared_rg = Arc::new(SharedSessionOwnerRgIndexes::default());
    let ike = Arc::new(crate::afxdp::IkeExchangeTable::new());
    let pptp = Arc::new(crate::session::pptp_control::PptpControlInbox::default());
    let ident = BindingIdentity {
        slot: 0,
        queue_id: 0,
        worker_id: 0,
        interface: Arc::<str>::from("ge-0/0/0"),
        ifindex: 10,
    };
    let binding_lookup = WorkerBindingLookup::default();
    let mirror_targets = MirrorTargetMap::default();
    let local_tun = Arc::new(arc_swap::ArcSwap::from_pointee(std::collections::BTreeMap::new()));
    let exc = Arc::new(std::sync::Mutex::new(ExceptionEventRing::default()));
    let last_res = Arc::new(std::sync::Mutex::new(None));
    let peers = Vec::new();
    let rg_epochs = Arc::new(std::array::from_fn(|_| std::sync::atomic::AtomicU32::new(1)));
    let fresh_rgs = crate::afxdp::types::ForwardingActiveRgs::new();
    let worker_ctx = WorkerContext {
        pptp_control: &pptp,
        ident: &ident,
        binding_lookup: &binding_lookup,
        mirror_targets: &mirror_targets,
        forwarding: &forwarding,
        ha_state: &ha_map,
        forwarding_active_rgs: &fresh_rgs,
        dynamic_neighbors: &dyn_neigh,
        neighbor_resolver: None,
        shared_sessions: &shared_sessions,
        shared_nat_sessions: &shared_nat,
        shared_forward_wire_sessions: &shared_fwd,
        shared_owner_rg_indexes: &shared_rg,
        ike_exchanges: &ike,
        slow_path: None,
        event_stream: None,
        local_tunnel_deliveries: &local_tun,
        recent_exceptions: &exc,
        last_resolution: &last_res,
        peer_worker_commands: &peers,
        worker_commands_by_id: crate::afxdp::empty_worker_commands_by_id(),
        rg_epochs: &rg_epochs,
        cold_path_sample_mask: 0xff,
    };
    let mut tx_pipe = crate::afxdp::worker::WorkerTxPipeline::empty_for_test();
    let live = BindingLiveState::new();
    let mut left: Vec<BindingWorker> = Vec::new();
    let mut right: Vec<BindingWorker> = Vec::new();
    let mut counters = BatchCounters::default();

    let out = try_handle_vxlan_ingress_with_filter(
        &mut left,
        10,
        0,
        &mut tx_pipe,
        &live,
        &mut right,
        &pkt,
        meta,
        10,
        1_000_000,
        1,
        &batch_ha,
        &obs_batch,
        None,
        &mut counters,
        &worker_ctx,
    );
    match out {
        L2PollOutcome::BviTerminate {
            irb_ifindex: 500,
            untagged_frame: Some(buf),
            ..
        } => {
            assert_eq!(
                u16::from_be_bytes([buf.buf[12], buf.buf[13]]),
                0x0800,
                "tagged VXLAN punt_to_l3 frame must have outer 802.1Q tag stripped (#20026)"
            );
            assert_eq!(buf.buf[14], 0x45);
        }
        _ => panic!("expected BviTerminate with stripped IPv4 frame"),
    }
}

/// #20052 + #20053: Non-decap tagged IRB packets must NOT emit a `TunnelDecap`
/// stage, and `PollBatchObs::trace_drop` must commit exactly one trace record
/// with the exact `TraceDropReason` across all slow-path drop families without
/// creating duplicate records.
#[test]
fn trace_decap_provenance_and_slow_path_drop_reasons_20052_20053() {
    let hub = crate::afxdp::ObservabilityHub::new();
    let forwarding = ForwardingState::default();
    let _trace_id = hub.arm_trace(
        crate::afxdp::trace::TraceSessionConfig {
            max_packets: 16,
            timeout_secs: 60,
            ..Default::default()
        },
        1_000_000,
    );

    let meta = UserspaceDpMeta {
        ingress_ifindex: 500,
        l3_offset: 14,
        l4_offset: 34,
        pkt_len: 64,
        addr_family: libc::AF_INET as u8,
        protocol: crate::ip_proto::PROTO_TCP,
        ..UserspaceDpMeta::default()
    };
    let flow = SessionFlow {
        src_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20)),
        forward_key: SessionKey {
            addr_family: libc::AF_INET as u8,
            protocol: crate::ip_proto::PROTO_TCP,
            src_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
            dst_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20)),
            src_port: 40000,
            dst_port: 443,
            discriminator: Default::default(),
            routing_domain: 0,
        },
    };
    let mut obs_binding = BindingWorker::new_for_mirror_test(0, 0, 500, 0);
    let obs_batch =
        super::observability::PollBatchObs::begin(Some(&hub), &mut obs_binding, 0, 2_000_000);

    let reasons = [
        TraceDropReason::HostInboundDenied,
        TraceDropReason::InputFilterDiscard,
        TraceDropReason::PolicyDeny,
        TraceDropReason::ScreenDrop,
        TraceDropReason::NatAllocFail,
        TraceDropReason::FragmentDrop,
    ];
    for &reason in &reasons {
        // #20052: tagged IRB packet has was_decapped == false -> must NOT emit TunnelDecap.
        let mut t = obs_batch.start_trace(500, 10, 0, meta, &forwarding, None, Some(&flow), false);
        assert!(t.is_some());
        obs_batch.trace_drop(&mut t, reason);
        // Second call must be a no-op (no duplicate record!).
        obs_batch.trace_drop(&mut t, TraceDropReason::Other);
    }

    let snap = hub.trace_snapshot(3_000_000);
    assert_eq!(snap.records.len(), reasons.len(), "exactly one trace record per drop (#20053)");
    for (rec, &want_reason) in snap.records.iter().zip(reasons.iter()) {
        assert_eq!(rec.drop_reason, want_reason);
        assert!(
            !rec.stages[..rec.stage_count as usize]
                .iter()
                .any(|s| s.stage == TraceStageKind::TunnelDecap),
            "non-decap tagged IRB packet must not emit tunnel_decap stage (#20052)"
        );
    }
}
