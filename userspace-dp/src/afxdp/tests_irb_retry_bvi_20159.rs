//! #20159: a native packet buffered for an unresolved IRB neighbor must
//! bridge onto its bridge-domain member port once the neighbor resolves,
//! rather than dropping as `missing_egress_binding`.

use super::*;
use crate::afxdp::neigh_schedule::next_due_for_pending;
use crate::afxdp::neighbor_dispatch::PROBE_SCHEDULE_NS;
use crate::l2::{
    BridgeDomainRuntime, L2AclState, L2BviRuntime, L2IngressBinding, L2IngressKey,
    L2MemberRuntime, L2State, L2VlanRewriteAction, SharedL2Runtime,
};
use crate::test_zone_ids::*;

const INGRESS_IF: i32 = 11;
const IRB_IF: i32 = 200;
const MEMBER_IF: i32 = 22;
const HOST_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 88, 0, 50));
const IRB_MAC: [u8; 6] = [0x02, 0xbf, 0x72, 0x88, 0x00, 0x01];
const HOST_MAC: [u8; 6] = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x50];

fn build_v4_udp_frame(src: Ipv4Addr, dst: Ipv4Addr) -> Vec<u8> {
    let ip_len = 20 + 8 + 16;
    let mut frame = vec![0u8; 14 + ip_len];
    frame[0..6].copy_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
    frame[6..12].copy_from_slice(&[0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb]);
    frame[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    let ip = &mut frame[14..];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&(ip_len as u16).to_be_bytes());
    ip[8] = 64;
    ip[9] = PROTO_UDP;
    ip[12..16].copy_from_slice(&src.octets());
    ip[16..20].copy_from_slice(&dst.octets());
    let sum = crate::afxdp::frame::checksum16(&ip[..20]);
    ip[10..12].copy_from_slice(&sum.to_be_bytes());
    ip[20..22].copy_from_slice(&40000u16.to_be_bytes());
    ip[22..24].copy_from_slice(&53u16.to_be_bytes());
    ip[24..26].copy_from_slice(&24u16.to_be_bytes());
    frame
}

#[test]
fn retry_pending_neigh_bridges_resolved_irb_packet_to_member_port_20159() {
    let mut forwarding = ForwardingState::default();
    forwarding.egress.insert(
        IRB_IF,
        EgressInterface {
            bind_ifindex: IRB_IF,
            vlan_id: 0,
            mtu: 1500,
            src_mac: IRB_MAC,
            zone_id: TEST_LAN_ZONE_ID,
            redundancy_group: 0,
            primary_v4: Some(Ipv4Addr::new(10, 88, 0, 1)),
            primary_v6: None,
        },
    );

    let bd = BridgeDomainRuntime {
        bd_id: 10,
        name: "bd-irb-20159".to_string(),
        vlan_ids: vec![0],
        mac_aging_ns: 300_000_000_000,
        mac_table_size: 1024,
        members: vec![L2MemberRuntime {
            name: "ge-0-0-1.0".to_string(),
            ifindex: MEMBER_IF,
            bind_ifindex: MEMBER_IF,
            vlan_id: 0,
            native_vlan_id: 0,
            mtu: 1500,
            redundancy_group: 0,
            split_horizon_group: 0,
            egress_vlan_rewrite: L2VlanRewriteAction::MatchMemberVlan,
            filter_input: None,
            filter_output: None,
            link_up: true,
            remote_vtep: None,
        }],
        bvi: Some(L2BviRuntime {
            irb_name: "irb.10".to_string(),
            irb_ifindex: IRB_IF,
            bd_id: 10,
            mac: IRB_MAC,
            ipv4_addrs: vec![Ipv4Addr::new(10, 88, 0, 1)],
            ipv6_addrs: vec![],
            redundancy_group: 0,
            vrrp_groups: Vec::new(),
        }),
        static_macs: vec![],
        filter_input: None,
        filter_output: None,
        vxlan: None,
    };
    let mut l2 = L2State {
        has_bridge_domains: true,
        acls: L2AclState::default(),
        ..Default::default()
    };
    l2.domain_by_name.insert(bd.name.clone(), 0);
    l2.domain_by_id.insert(bd.bd_id, 0);
    l2.bvi_by_ifindex.insert(IRB_IF, 0);
    l2.bridge_bind_ifindexes.insert(MEMBER_IF);
    l2.ingress_map.insert(
        L2IngressKey {
            bind_ifindex: MEMBER_IF,
            vlan_id: 0,
        },
        L2IngressBinding {
            bd_idx: 0,
            member_idx: 0,
        },
    );
    l2.member_name_by_ifindex
        .insert(MEMBER_IF, "ge-0-0-1.0".to_string());
    l2.domains.push(bd);

    let l2_runtime = Arc::new(SharedL2Runtime::new());
    l2_runtime.reconcile_state(&l2, 1_000_000_000);
    forwarding.l2 = l2;
    forwarding.l2_runtime = l2_runtime;

    let src = Ipv4Addr::new(10, 1, 1, 10);
    let dst = Ipv4Addr::new(10, 88, 0, 50);
    let frame = build_v4_udp_frame(src, dst);
    let mut src_addr = [0u8; 16];
    src_addr[..4].copy_from_slice(&src.octets());
    let mut dst_addr = [0u8; 16];
    dst_addr[..4].copy_from_slice(&dst.octets());
    let meta = UserspaceDpMeta {
        ingress_ifindex: INGRESS_IF as u32,
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_UDP,
        l3_offset: 14,
        l4_offset: 34,
        pkt_len: frame.len() as u16,
        flow_src_port: 40000,
        flow_dst_port: 53,
        flow_src_addr: src_addr,
        flow_dst_addr: dst_addr,
        ..UserspaceDpMeta::default()
    };

    // Note: ONLY INGRESS_IF and MEMBER_IF have AF_XDP bindings; virtual IRB_IF does not.
    let mut bindings = vec![
        BindingWorker::new_for_mirror_test(0, 0, INGRESS_IF, 0),
        BindingWorker::new_for_mirror_test(1, 0, MEMBER_IF, 0),
    ];
    unsafe {
        bindings[0]
            .umem
            .area()
            .slice_mut_unchecked(0, frame.len())
            .expect("ingress frame")
            .copy_from_slice(&frame);
    }
    let queued_ns = 1_000_000_000u64;
    let key = (IRB_IF, HOST_IP);
    let decision = SessionDecision {
        resolution: ForwardingResolution {
            disposition: ForwardingDisposition::MissingNeighbor,
            local_ifindex: 0,
            egress_ifindex: IRB_IF,
            tx_ifindex: IRB_IF,
            tunnel_endpoint_id: 0,
            next_hop: Some(HOST_IP),
            neighbor_mac: None,
            src_mac: Some(IRB_MAC),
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
    bindings[0].pending_neigh.insert(
        key,
        PendingNeighPacket {
            addr: 0,
            desc: XdpDesc {
                addr: 0,
                len: frame.len() as u32,
                options: 0,
            },
            meta,
            fabric_ingress_zone: None,
            decision,
            flow_key: None,
            queued_ns,
            probe_attempts: 0,
            dpi_app_id: 0,
        },
    );
    bindings[0].pending_neigh_schedule.arm(
        key,
        next_due_for_pending(
            queued_ns,
            queued_ns,
            0,
            PENDING_NEIGH_TIMEOUT_NS,
            PROBE_SCHEDULE_NS,
        ),
    );
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::new());
    dynamic_neighbors.insert(key, NeighborEntry { mac: HOST_MAC });

    let binding_lookup = WorkerBindingLookup::from_bindings(&bindings);
    let mirror_targets = MirrorTargetMap::default();
    let mut shared_recycles = Vec::new();
    let area = bindings[0].umem.area() as *const MmapArea;
    let (left, rest) = bindings.split_at_mut(0);
    let (binding, right) = rest.split_first_mut().expect("ingress binding");
    let mut counters = BatchCounters::default();
    let recent_exceptions = Arc::new(Mutex::new(ExceptionEventRing::new()));
    let mut dbg = DebugPollCounters::default();

    retry_pending_neigh(
        binding,
        left,
        0,
        right,
        &binding_lookup,
        &mirror_targets,
        &forwarding,
        &dynamic_neighbors,
        None,
        queued_ns + 100,
        unsafe { &*area },
        &mut shared_recycles,
        None,
        &mut counters,
        &recent_exceptions,
        &mut dbg,
    );

    assert_eq!(
        bindings[1].tx_pipeline.pending_tx_local.len(),
        1,
        "resolved IRB packet must bridge onto member port instead of dropping as missing_egress_binding"
    );
    let emitted = &bindings[1].tx_pipeline.pending_tx_local[0].bytes;
    assert_eq!(&emitted[0..6], &HOST_MAC, "dst MAC must be resolved IRB host MAC");
    assert_eq!(&emitted[6..12], &IRB_MAC, "src MAC must be IRB BVI MAC");
    assert_eq!(
        bindings[0].tx_pipeline.pending_fill_frames.len(),
        1,
        "ingress UMEM frame must be recycled exactly once"
    );
    assert!(
        recent_exceptions.lock().unwrap().back().is_none(),
        "no missing_egress_binding exception may be recorded"
    );
}
