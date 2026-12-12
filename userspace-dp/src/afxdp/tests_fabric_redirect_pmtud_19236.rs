// #19236: PMTUD for split-RG fabric-redirected flows.
//
// In a split-RG HA cluster (ingress RG active on Node A, egress RG active on
// Node B), Node A redirects transit packets across the fabric with a synthetic
// V1/V2 source MAC stamp. Node B suppresses PTB replies for stamped fabric
// ingress (#12647) so it never reflects a synthetic fabric MAC as L2 dst, and
// drops oversized packets fail-closed. Before #19236, Node A sized redirected
// packets only against the fabric link MTU (typically 9000), creating a silent
// PMTUD blackhole for IPv4 DF=1, IPv6, route-MTU constrained, tunnel-egress
// (GRE/WireGuard, including DF=0 #10705 and TCP), and NAT64 split-RG traffic.
//
// These end-to-end tests drive `poll_binding_process_descriptor` +
// `enqueue_pending_forwards` (and the FlowCache hit fast path) to pin:
//   - IPv4 DF=1 split-RG oversize emits ICMPv4 Frag-Needed on Node A with real
//     egress MTU and sends zero frames across fabric.
//   - IPv4 DF=1 split-RG route_mtu survives HAInactive demotion into
//     FabricRedirect and advertises the route MTU.
//   - IPv4 DF=0 plain egress follows #9395 (forwarded across fabric, not PTB).
//   - IPv6 split-RG oversize emits ICMPv6 PTB on Node A with real egress MTU.
//   - ClusterTerminalHAInactive (split-RG default blackhole) carries the
//     would-be egress MTU (and sibling route_mtu) and emits PTB on Node A.
//   - GRE tunnel peer egress emits PTB with GRE inner MTU for IPv4 DF=1,
//     IPv4 DF=0 (#10705), IPv6, and oversized TCP (no plain segmentation).
//   - WireGuard tunnel peer egress emits PTB with per-peer WG inner MTU.
//   - Sub-1280 IPv4-outer GRE tunnel (#16512): <=1280B IPv6 crosses fabric for
//     peer outer-fragmentation delivery; >1280B IPv6 emits PTB(1280) on Node A.
//   - NAT64 split-RG (v6->v4): fits when translated v4 <= peer v4 MTU; emits
//     ICMPv6 PTB(peer_v4_mtu + 20) when oversized.
//   - FlowCache hit path: in-MTU packet establishes FabricPuntSeed + FlowCache,
//     oversized second packet hits FlowCache and detours to emit PTB(real MTU),
//     in-MTU third packet forwards across fabric.
//   - In-MTU control: packet at exact real egress MTU forwards across fabric.
//   - Pre-routing DNAT split-RG oversize emits PTB quoting original pre-NAT dst.
//   - #12647 Node B invariant: stamped fabric ingress still suppresses PTB.

#![allow(unused_imports)]

use super::test_fixtures::*;
use super::tests_support::*;
use super::*;
use crate::test_zone_ids::*;

const LAN_IF: i32 = 24;
const WAN_IF: i32 = 12;
const FABRIC_IF: i32 = 21;
const GRE_IF: i32 = 40;
const WG_IF: i32 = 41;
const GRE_TID: u16 = 1;
const WG_TID: u16 = 2;

const CLIENT_MAC: [u8; 6] = [0x00, 0x25, 0x90, 0x12, 0x34, 0x56];
const LAN_MAC: [u8; 6] = [0x02, 0xbf, 0x72, 0x16, 0x00, 0x01];
const WAN_MAC: [u8; 6] = [0x02, 0xbf, 0x72, 0x16, 0x00, 0x02];
const FABRIC_LOCAL_MAC: [u8; 6] = [0x02, 0xbf, 0x72, 0xfe, 0x00, 0x01];
const FABRIC_PEER_MAC: [u8; 6] = [0x02, 0xbf, 0x72, 0xfe, 0x00, 0x02];
const UPSTREAM_MAC: [u8; 6] = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];

const LAN_VIP_V4: Ipv4Addr = Ipv4Addr::new(10, 0, 61, 1);
const CLIENT_V4: Ipv4Addr = Ipv4Addr::new(10, 0, 61, 102);
const SERVER_V4: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 10);
const WAN_GW_V4: Ipv4Addr = Ipv4Addr::new(172, 16, 50, 1);
const WAN_IP_V4: Ipv4Addr = Ipv4Addr::new(172, 16, 50, 10);

fn lan_vip_v6() -> Ipv6Addr {
    "2001:559:8585:ef00::1".parse().unwrap()
}
fn client_v6() -> Ipv6Addr {
    "2001:559:8585:ef00::102".parse().unwrap()
}
fn server_v6() -> Ipv6Addr {
    "2001:db8:200::10".parse().unwrap()
}
fn wan_gw_v6() -> Ipv6Addr {
    "2001:db8:50::1".parse().unwrap()
}
fn wan_ip_v6() -> Ipv6Addr {
    "2001:db8:50::10".parse().unwrap()
}

fn ha_split(rg1_active: bool, rg2_active: bool) -> BTreeMap<i32, HAGroupRuntime> {
    let mk = |active: bool| HAGroupRuntime {
        active,
        watchdog_timestamp: 123,
        lease: if active {
            HAGroupRuntime::active_lease_until(123, 123)
        } else {
            HAGroupRuntime::default().lease
        },
        ..HAGroupRuntime::default()
    };
    let mut map = BTreeMap::new();
    map.insert(1, mk(rg1_active));
    map.insert(2, mk(rg2_active));
    map
}

fn route_v4(
    cidr: &str,
    ifindex: i32,
    tunnel_endpoint_id: u16,
    next_hop: Option<Ipv4Addr>,
    mtu: u32,
) -> RouteEntryV4 {
    RouteEntryV4 {
        prefix: crate::prefix::PrefixV4::from_net(cidr.parse().unwrap()),
        next_hops: vec![RouteNextHopV4 {
            next_hop,
            ifindex,
            logical_interface_id: ifindex as u64,
            tunnel_endpoint_id,
            link_down: false,
            weight: 1,
        }],
        discard: false,
        reject: false,
        flags: 0,
        next_table: String::new(),
        preference: 5,
        mtu,
        rule_priority: 0,
    }
}

fn route_v6(
    cidr: &str,
    ifindex: i32,
    tunnel_endpoint_id: u16,
    next_hop: Option<Ipv6Addr>,
    mtu: u32,
) -> RouteEntryV6 {
    RouteEntryV6 {
        prefix: crate::prefix::PrefixV6::from_net(cidr.parse().unwrap()),
        next_hops: vec![RouteNextHopV6 {
            next_hop,
            ifindex,
            logical_interface_id: ifindex as u64,
            tunnel_endpoint_id,
            link_down: false,
            weight: 1,
        }],
        discard: false,
        reject: false,
        flags: 0,
        next_table: String::new(),
        preference: 5,
        mtu,
        rule_priority: 0,
    }
}

fn base_split_forwarding(wan_mtu: usize, fabric_mtu: usize, route_mtu: u32) -> ForwardingState {
    let mut fwd = ForwardingState::default();
    fwd.zone_name_to_id
        .insert("lan".to_string(), TEST_LAN_ZONE_ID);
    fwd.zone_name_to_id
        .insert("wan".to_string(), TEST_WAN_ZONE_ID);
    fwd.zone_id_to_name
        .insert(TEST_LAN_ZONE_ID, "lan".to_string());
    fwd.zone_id_to_name
        .insert(TEST_WAN_ZONE_ID, "wan".to_string());
    fwd.ifindex_to_zone_id.insert(LAN_IF, TEST_LAN_ZONE_ID);
    fwd.ifindex_to_zone_id.insert(WAN_IF, TEST_WAN_ZONE_ID);
    fwd.ifindex_unambiguous_zone_id
        .insert(LAN_IF, TEST_LAN_ZONE_ID);
    fwd.ifindex_unambiguous_zone_id
        .insert(WAN_IF, TEST_WAN_ZONE_ID);
    fwd.policy.default_action = crate::policy::PolicyAction::Permit;

    fwd.egress.insert(
        LAN_IF,
        EgressInterface {
            bind_ifindex: LAN_IF,
            vlan_id: 0,
            mtu: 1500,
            src_mac: LAN_MAC,
            zone_id: TEST_LAN_ZONE_ID,
            redundancy_group: 1,
            primary_v4: Some(LAN_VIP_V4),
            primary_v6: Some(lan_vip_v6()),
        },
    );
    fwd.egress.insert(
        WAN_IF,
        EgressInterface {
            bind_ifindex: WAN_IF,
            vlan_id: 0,
            mtu: wan_mtu,
            src_mac: WAN_MAC,
            zone_id: TEST_WAN_ZONE_ID,
            redundancy_group: 2,
            primary_v4: Some(WAN_IP_V4),
            primary_v6: Some(wan_ip_v6()),
        },
    );
    fwd.egress.insert(
        FABRIC_IF,
        EgressInterface {
            bind_ifindex: FABRIC_IF,
            vlan_id: 0,
            mtu: fabric_mtu,
            src_mac: FABRIC_LOCAL_MAC,
            zone_id: 0,
            redundancy_group: 0,
            primary_v4: Some(Ipv4Addr::new(10, 99, 0, 1)),
            primary_v6: Some("fe80::1".parse().unwrap()),
        },
    );
    fwd.fabrics.push(FabricLink {
        parent_ifindex: FABRIC_IF,
        overlay_ifindex: 0,
        peer_addr: IpAddr::V4(Ipv4Addr::new(10, 99, 0, 2)),
        peer_mac: FABRIC_PEER_MAC,
        local_mac: FABRIC_LOCAL_MAC,
        up: true,
        link_authenticated: false,
    });
    fwd.neighbors.insert(
        (WAN_IF, IpAddr::V4(WAN_GW_V4)),
        NeighborEntry { mac: UPSTREAM_MAC },
    );
    fwd.neighbors.insert(
        (WAN_IF, IpAddr::V6(wan_gw_v6())),
        NeighborEntry { mac: UPSTREAM_MAC },
    );
    fwd.neighbors.insert(
        (LAN_IF, IpAddr::V4(CLIENT_V4)),
        NeighborEntry { mac: CLIENT_MAC },
    );
    fwd.neighbors.insert(
        (LAN_IF, IpAddr::V6(client_v6())),
        NeighborEntry { mac: CLIENT_MAC },
    );

    fwd.routes_v4
        .entry("inet.0".to_string())
        .or_default()
        .push(route_v4("0.0.0.0/0", WAN_IF, 0, Some(WAN_GW_V4), route_mtu));
    fwd.routes_v6
        .entry("inet6.0".to_string())
        .or_default()
        .push(route_v6("::/0", WAN_IF, 0, Some(wan_gw_v6()), route_mtu));
    fwd
}

fn build_v4_udp_frame(
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    l3_len: usize,
    df: bool,
) -> (Vec<u8>, UserspaceDpMeta) {
    assert!(l3_len >= 28);
    let mut frame = Vec::with_capacity(14 + l3_len);
    frame.extend_from_slice(&LAN_MAC);
    frame.extend_from_slice(&CLIENT_MAC);
    frame.extend_from_slice(&0x0800u16.to_be_bytes());
    let l3 = 14usize;
    frame.push(0x45);
    frame.push(0x00);
    frame.extend_from_slice(&(l3_len as u16).to_be_bytes());
    frame.extend_from_slice(&[0x00, 0x42]);
    frame.extend_from_slice(&(if df { 0x4000u16 } else { 0x0000u16 }).to_be_bytes());
    frame.extend_from_slice(&[64, PROTO_UDP, 0x00, 0x00]);
    frame.extend_from_slice(&src_ip.octets());
    frame.extend_from_slice(&dst_ip.octets());
    let csum = checksum16(&frame[l3..l3 + 20]);
    frame[l3 + 10..l3 + 12].copy_from_slice(&csum.to_be_bytes());
    let udp_len = (l3_len - 20) as u16;
    frame.extend_from_slice(&src_port.to_be_bytes());
    frame.extend_from_slice(&dst_port.to_be_bytes());
    frame.extend_from_slice(&udp_len.to_be_bytes());
    frame.extend_from_slice(&0u16.to_be_bytes());
    frame.resize(14 + l3_len, 0xAB);

    let mut meta = UserspaceDpMeta {
        magic: USERSPACE_META_MAGIC,
        version: USERSPACE_META_VERSION,
        length: std::mem::size_of::<UserspaceDpMeta>() as u16,
        ingress_ifindex: LAN_IF as u32,
        l3_offset: 14,
        l4_offset: 34,
        payload_offset: 42,
        pkt_len: frame.len() as u16,
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_UDP,
        config_generation: 7,
        fib_generation: 9,
        flow_src_port: src_port,
        flow_dst_port: dst_port,
        ..UserspaceDpMeta::default()
    };
    meta.flow_src_addr[..4].copy_from_slice(&src_ip.octets());
    meta.flow_dst_addr[..4].copy_from_slice(&dst_ip.octets());
    (frame, meta)
}

fn build_v4_tcp_frame(
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    l3_len: usize,
    df: bool,
) -> (Vec<u8>, UserspaceDpMeta) {
    assert!(l3_len >= 40);
    let mut frame = Vec::with_capacity(14 + l3_len);
    frame.extend_from_slice(&LAN_MAC);
    frame.extend_from_slice(&CLIENT_MAC);
    frame.extend_from_slice(&0x0800u16.to_be_bytes());
    let l3 = 14usize;
    frame.push(0x45);
    frame.push(0x00);
    frame.extend_from_slice(&(l3_len as u16).to_be_bytes());
    frame.extend_from_slice(&[0x00, 0x43]);
    frame.extend_from_slice(&(if df { 0x4000u16 } else { 0x0000u16 }).to_be_bytes());
    frame.extend_from_slice(&[64, PROTO_TCP, 0x00, 0x00]);
    frame.extend_from_slice(&src_ip.octets());
    frame.extend_from_slice(&dst_ip.octets());
    let csum = checksum16(&frame[l3..l3 + 20]);
    frame[l3 + 10..l3 + 12].copy_from_slice(&csum.to_be_bytes());
    let l4 = frame.len();
    frame.extend_from_slice(&src_port.to_be_bytes());
    frame.extend_from_slice(&dst_port.to_be_bytes());
    frame.extend_from_slice(&1000u32.to_be_bytes()); // seq
    frame.extend_from_slice(&2000u32.to_be_bytes()); // ack
    frame.push(0x50); // data offset 20
    frame.push(0x18); // PSH|ACK
    frame.extend_from_slice(&65535u16.to_be_bytes());
    frame.extend_from_slice(&[0, 0, 0, 0]); // csum + urg
    frame.resize(14 + l3_len, 0xCD);
    let tcp_csum = checksum16_ipv4_pseudo(src_ip, dst_ip, PROTO_TCP, &frame[l4..]);
    frame[l4 + 16..l4 + 18].copy_from_slice(&tcp_csum.to_be_bytes());

    let mut meta = UserspaceDpMeta {
        magic: USERSPACE_META_MAGIC,
        version: USERSPACE_META_VERSION,
        length: std::mem::size_of::<UserspaceDpMeta>() as u16,
        ingress_ifindex: LAN_IF as u32,
        l3_offset: 14,
        l4_offset: 34,
        payload_offset: 54,
        pkt_len: frame.len() as u16,
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        tcp_flags: 0x18,
        config_generation: 7,
        fib_generation: 9,
        flow_src_port: src_port,
        flow_dst_port: dst_port,
        ..UserspaceDpMeta::default()
    };
    meta.flow_src_addr[..4].copy_from_slice(&src_ip.octets());
    meta.flow_dst_addr[..4].copy_from_slice(&dst_ip.octets());
    (frame, meta)
}

fn build_v6_udp_frame(
    src_ip: Ipv6Addr,
    dst_ip: Ipv6Addr,
    src_port: u16,
    dst_port: u16,
    l3_len: usize,
) -> (Vec<u8>, UserspaceDpMeta) {
    assert!(l3_len >= 48);
    let payload_len = (l3_len - 40) as u16;
    let mut frame = Vec::with_capacity(14 + l3_len);
    frame.extend_from_slice(&LAN_MAC);
    frame.extend_from_slice(&CLIENT_MAC);
    frame.extend_from_slice(&0x86ddu16.to_be_bytes());
    frame.extend_from_slice(&[0x60, 0x00, 0x00, 0x00]);
    frame.extend_from_slice(&payload_len.to_be_bytes());
    frame.push(PROTO_UDP);
    frame.push(64);
    frame.extend_from_slice(&src_ip.octets());
    frame.extend_from_slice(&dst_ip.octets());
    let l4 = frame.len();
    frame.extend_from_slice(&src_port.to_be_bytes());
    frame.extend_from_slice(&dst_port.to_be_bytes());
    frame.extend_from_slice(&payload_len.to_be_bytes());
    frame.extend_from_slice(&0u16.to_be_bytes());
    frame.resize(14 + l3_len, 0xEF);
    let csum = checksum16_ipv6(src_ip, dst_ip, PROTO_UDP, &frame[l4..]);
    frame[l4 + 6..l4 + 8].copy_from_slice(&csum.to_be_bytes());

    let mut meta = UserspaceDpMeta {
        magic: USERSPACE_META_MAGIC,
        version: USERSPACE_META_VERSION,
        length: std::mem::size_of::<UserspaceDpMeta>() as u16,
        ingress_ifindex: LAN_IF as u32,
        l3_offset: 14,
        l4_offset: 54,
        payload_offset: 62,
        pkt_len: frame.len() as u16,
        addr_family: libc::AF_INET6 as u8,
        protocol: PROTO_UDP,
        config_generation: 7,
        fib_generation: 9,
        flow_src_port: src_port,
        flow_dst_port: dst_port,
        ..UserspaceDpMeta::default()
    };
    meta.flow_src_addr.copy_from_slice(&src_ip.octets());
    meta.flow_dst_addr.copy_from_slice(&dst_ip.octets());
    (frame, meta)
}

fn checksum16_ipv4_pseudo(src: Ipv4Addr, dst: Ipv4Addr, proto: u8, l4: &[u8]) -> u16 {
    let mut pseudo = Vec::with_capacity(12 + l4.len());
    pseudo.extend_from_slice(&src.octets());
    pseudo.extend_from_slice(&dst.octets());
    pseudo.push(0);
    pseudo.push(proto);
    pseudo.extend_from_slice(&(l4.len() as u16).to_be_bytes());
    pseudo.extend_from_slice(l4);
    checksum16(&pseudo)
}

struct NodeARun {
    lan_tx: Vec<Vec<u8>>,
    fabric_tx_count: usize,
    inline_fabric_tx_count: usize,
    pending_forward_count: usize,
    flow_cache_hit: bool,
    exceptions: Vec<String>,
}

/// Drive a single packet end-to-end on Node A: `poll_binding_process_descriptor`
/// on the LAN binding followed by `enqueue_pending_forwards` across `[LAN, FABRIC]`.
fn run_node_a_packet(
    bindings: &mut [BindingWorker],
    sessions: &mut SessionTable,
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    neighbors: &Arc<ShardedNeighborMap>,
    frame: &[u8],
    meta: UserspaceDpMeta,
) -> NodeARun {
    let meta_len = std::mem::size_of::<UserspaceDpMeta>();
    let frame_offset = 128usize;
    let meta_offset = frame_offset - meta_len;
    let meta_bytes = unsafe {
        std::slice::from_raw_parts((&meta as *const UserspaceDpMeta).cast::<u8>(), meta_len)
    };
    unsafe {
        bindings[0]
            .umem
            .area()
            .slice_mut_unchecked(meta_offset, meta_len)
            .expect("meta slice")
            .copy_from_slice(meta_bytes);
        bindings[0]
            .umem
            .area()
            .slice_mut_unchecked(frame_offset, frame.len())
            .expect("frame slice")
            .copy_from_slice(frame);
    }
    bindings[0].xsk.rx.push_for_test(XdpDesc {
        addr: frame_offset as u64,
        len: frame.len() as u32,
        options: 0,
    });
    let lookup = WorkerBindingLookup::from_bindings(bindings);
    let mirror_targets = MirrorTargetMap::default();
    let shared_sessions = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
    let shared_nat_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_forward_wire_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_owner_rg_indexes = SharedSessionOwnerRgIndexes::default();
    let ike_exchanges = Arc::new(crate::afxdp::forwarding::IkeExchangeTable::new());
    let local_tunnel_deliveries = Arc::new(ArcSwap::from_pointee(BTreeMap::new()));
    let recent_exceptions = Arc::new(Mutex::new(ExceptionEventRing::new()));
    let last_resolution = Arc::new(Mutex::new(None));
    let peer_worker_commands = Vec::new();
    let worker_commands_by_id: BTreeMap<u32, Arc<crate::afxdp::WorkerCommandQueue>> =
        BTreeMap::new();
    let rg_epochs = std::array::from_fn(|_| AtomicU32::new(0));
    let pptp = Arc::new(crate::session::pptp_control::PptpControlInbox::default());

    let ident = bindings[0].identity();
    let ingress_live = &*bindings[0].live as *const BindingLiveState;
    let worker_ctx = WorkerContext {
        pptp_control: &pptp,
        ident: &ident,
        binding_lookup: &lookup,
        mirror_targets: &mirror_targets,
        forwarding,
        ha_state,
        forwarding_active_rgs: &*EMPTY_FWD_ACTIVE_RGS_16217,
        dynamic_neighbors: neighbors,
        neighbor_resolver: None,
        shared_sessions: &shared_sessions,
        shared_nat_sessions: &shared_nat_sessions,
        shared_forward_wire_sessions: &shared_forward_wire_sessions,
        shared_owner_rg_indexes: &shared_owner_rg_indexes,
        ike_exchanges: &ike_exchanges,
        slow_path: None,
        event_stream: None,
        local_tunnel_deliveries: &local_tunnel_deliveries,
        recent_exceptions: &recent_exceptions,
        last_resolution: &last_resolution,
        peer_worker_commands: &peer_worker_commands,
        worker_commands_by_id: crate::afxdp::empty_worker_commands_by_id(),
        rg_epochs: &rg_epochs,
        cold_path_sample_mask: 0xff,
    };
    let mut screen = ScreenState::new();
    let mut counters = BatchCounters::default();
    let mut dbg = DebugPollCounters::default();
    let mut telemetry = TelemetryContext {
        dbg: &mut dbg,
        counters: &mut counters,
    };

    let area_handle = UmemAreaHandle::from_umem(&bindings[0].umem);
    let (left, rest) = bindings.split_at_mut(0);
    let (ingress, right) = rest.split_first_mut().expect("lan binding");
    let hits_before = ingress.flow.flow_cache.hits;
    super::poll_descriptor::poll_binding_process_descriptor_with_injection(
        ingress,
        0,
        left,
        right,
        &area_handle,
        1,
        None,
        sessions,
        &mut screen,
        ValidationState {
            snapshot_installed: true,
            config_generation: 7,
            fib_generation: 9,
            neighbor_generation: 0,
        },
        123_000_000_000,
        123,
        0,
        0,
        -1,
        -1,
        &worker_ctx,
        &mut telemetry,
    );

    let flow_cache_hit = ingress.flow.flow_cache.hits > hits_before;
    let inline_fabric_tx_count = right[0].tx_pipeline.pending_tx_prepared.len();
    let mut pending = std::mem::take(&mut ingress.scratch.scratch_forwards);
    let pending_forward_count = pending.len();
    let mut post_recycles = Vec::new();
    enqueue_pending_forwards(
        left,
        0,
        ingress,
        right,
        &lookup,
        &mirror_targets,
        &mut pending,
        &mut post_recycles,
        123_000_000_000,
        forwarding,
        None,
        &ident,
        unsafe { &*ingress_live },
        None,
        &local_tunnel_deliveries,
        &recent_exceptions,
        &mut dbg,
        &mut counters,
        0,
        &worker_commands_by_id,
    );

    let lan_tx: Vec<Vec<u8>> = bindings[0]
        .tx_pipeline
        .pending_tx_local
        .drain(..)
        .map(|req| req.bytes.to_vec())
        .collect();
    let fabric_tx_count = bindings[1].tx_pipeline.pending_tx_local.len()
        + bindings[1].tx_pipeline.pending_tx_prepared.len();
    bindings[1].tx_pipeline.pending_tx_local.clear();
    bindings[1].tx_pipeline.pending_tx_prepared.clear();
    let exceptions: Vec<String> = recent_exceptions
        .lock()
        .expect("exceptions")
        .iter()
        .map(|e| e.reason().to_string())
        .collect();
    NodeARun {
        lan_tx,
        fabric_tx_count,
        inline_fabric_tx_count,
        pending_forward_count,
        flow_cache_hit,
        exceptions,
    }
}

fn node_a_bindings() -> Vec<BindingWorker> {
    let lan = BindingWorker::new_for_mirror_test(0, 0, LAN_IF, 0);
    let mut fabric = BindingWorker::new_for_mirror_test(1, 0, FABRIC_IF, 0);
    // Share one UMEM across LAN and FABRIC on the worker so FlowCache hits
    // genuinely qualify for the shared-UMEM inline zero-copy fast path (#14945)
    // and only detour when `flow_cache_hit_requires_pending_forward` fires.
    fabric.umem = lan.umem.clone();
    vec![lan, fabric]
}

fn assert_icmpv4_frag_needed(reply: &[u8], expected_mtu: u16, expected_dst_ip: Ipv4Addr) {
    assert_eq!(&reply[0..6], &CLIENT_MAC, "PTB L2 dst must be real client MAC");
    assert_eq!(&reply[6..12], &LAN_MAC, "PTB L2 src must be LAN MAC");
    assert_eq!(&reply[12..14], &0x0800u16.to_be_bytes());
    assert_eq!(reply[14 + 9], PROTO_ICMP, "outer proto must be ICMP");
    assert_eq!(
        &reply[14 + 12..14 + 16],
        &LAN_VIP_V4.octets(),
        "PTB src IP must be LAN VIP"
    );
    assert_eq!(
        &reply[14 + 16..14 + 20],
        &expected_dst_ip.octets(),
        "PTB dst IP must be real client IP"
    );
    let icmp = &reply[14 + 20..];
    assert_eq!(icmp[0], 3, "ICMPv4 Destination Unreachable");
    assert_eq!(icmp[1], 4, "ICMPv4 Fragmentation Needed and DF Set");
    let advertised = u16::from_be_bytes([icmp[6], icmp[7]]);
    assert_eq!(advertised, expected_mtu, "advertised next-hop MTU");
}

fn assert_icmpv6_ptb(reply: &[u8], expected_mtu: u32, expected_dst_ip: Ipv6Addr) {
    assert_eq!(&reply[0..6], &CLIENT_MAC, "PTB L2 dst must be real client MAC");
    assert_eq!(&reply[6..12], &LAN_MAC, "PTB L2 src must be LAN MAC");
    assert_eq!(&reply[12..14], &0x86ddu16.to_be_bytes());
    assert_eq!(reply[14 + 6], PROTO_ICMPV6, "outer next-header must be ICMPv6");
    assert_eq!(
        &reply[14 + 8..14 + 24],
        &lan_vip_v6().octets(),
        "PTB src IP must be LAN VIP"
    );
    assert_eq!(
        &reply[14 + 24..14 + 40],
        &expected_dst_ip.octets(),
        "PTB dst IP must be real client IP"
    );
    let icmp = &reply[14 + 40..];
    assert_eq!(icmp[0], 2, "ICMPv6 Packet Too Big");
    assert_eq!(icmp[1], 0, "ICMPv6 PTB code 0");
    let advertised = u32::from_be_bytes([icmp[4], icmp[5], icmp[6], icmp[7]]);
    assert_eq!(advertised, expected_mtu, "advertised IPv6 PTB MTU");
}

/// #19236 RED: IPv4 DF=1 split-RG fabric redirect exceeding real peer-owned
/// WAN egress MTU (1400 < 9000 fabric MTU) must emit ICMPv4 Frag-Needed (1400)
/// on Node A and send ZERO frames across fabric.
#[test]
fn split_rg_fabric_redirect_v4_df_oversize_emits_frag_needed_19236() {
    let _g = crate::afxdp::icmp_ratelimit::global_bucket_test_lock();
    let fwd = base_split_forwarding(1400, 9000, 0);
    let ha = ha_split(true, false);
    let neighbors = Arc::new(ShardedNeighborMap::default());
    let mut bindings = node_a_bindings();
    let mut sessions = SessionTable::new();
    let (frame, meta) = build_v4_udp_frame(CLIENT_V4, SERVER_V4, 49152, 5201, 1500, true);

    let out = run_node_a_packet(&mut bindings, &mut sessions, &fwd, &ha, &neighbors, &frame, meta);
    assert_eq!(
        out.fabric_tx_count, 0,
        "oversized DF=1 packet must NOT be transmitted across fabric"
    );
    assert_eq!(
        out.lan_tx.len(),
        1,
        "Node A must emit ICMPv4 Frag-Needed back to the LAN client"
    );
    assert_icmpv4_frag_needed(&out.lan_tx[0], 1400, CLIENT_V4);
    assert!(
        out.exceptions.iter().any(|r| r == "egress_mtu_exceeded"),
        "expected egress_mtu_exceeded exception, got {:?}",
        out.exceptions
    );
}

/// #19236 RED: an explicit route_mtu (1360) smaller than the peer-owned WAN
/// interface MTU (1500) must survive HAInactive demotion into FabricRedirect
/// and be advertised in ICMPv4 Frag-Needed on Node A.
#[test]
fn split_rg_fabric_redirect_v4_route_mtu_survives_ha_demotion_19236() {
    let _g = crate::afxdp::icmp_ratelimit::global_bucket_test_lock();
    let fwd = base_split_forwarding(1500, 9000, 1360);
    let ha = ha_split(true, false);
    let neighbors = Arc::new(ShardedNeighborMap::default());
    let mut bindings = node_a_bindings();
    let mut sessions = SessionTable::new();
    let (frame, meta) = build_v4_udp_frame(CLIENT_V4, SERVER_V4, 49153, 5201, 1450, true);

    let out = run_node_a_packet(&mut bindings, &mut sessions, &fwd, &ha, &neighbors, &frame, meta);
    assert_eq!(
        out.fabric_tx_count, 0,
        "must not forward past route_mtu across fabric"
    );
    assert_eq!(out.lan_tx.len(), 1, "must emit ICMPv4 Frag-Needed");
    assert_icmpv4_frag_needed(&out.lan_tx[0], 1360, CLIENT_V4);
}

/// #19236 control: IPv4 DF=0 plain peer-owned egress follows #9395 policy
/// (forward whole across fabric, no PTB, record egress_mtu_exceeded_forwarded_no_df).
#[test]
fn split_rg_fabric_redirect_v4_no_df_plain_forwards_across_fabric_19236() {
    let _g = crate::afxdp::icmp_ratelimit::global_bucket_test_lock();
    let fwd = base_split_forwarding(1400, 9000, 0);
    let ha = ha_split(true, false);
    let neighbors = Arc::new(ShardedNeighborMap::default());
    let mut bindings = node_a_bindings();
    let mut sessions = SessionTable::new();
    let (frame, meta) = build_v4_udp_frame(CLIENT_V4, SERVER_V4, 49154, 5201, 1500, false);

    let out = run_node_a_packet(&mut bindings, &mut sessions, &fwd, &ha, &neighbors, &frame, meta);
    assert_eq!(out.lan_tx.len(), 0, "DF=0 plain forward must not emit PTB");
    assert_eq!(
        out.fabric_tx_count, 1,
        "DF=0 plain forward must still cross fabric (#9395)"
    );
    assert!(
        out.exceptions
            .iter()
            .any(|r| r == "egress_mtu_exceeded_forwarded_no_df"),
        "expected egress_mtu_exceeded_forwarded_no_df, got {:?}",
        out.exceptions
    );
}

/// #19236 RED: IPv6 split-RG fabric redirect exceeding real peer-owned egress
/// MTU (1400 < 9000 fabric MTU) must emit ICMPv6 Packet-Too-Big (1400) on Node A.
#[test]
fn split_rg_fabric_redirect_v6_oversize_emits_ptb_19236() {
    let _g = crate::afxdp::icmp_ratelimit::global_bucket_test_lock();
    let fwd = base_split_forwarding(1400, 9000, 0);
    let ha = ha_split(true, false);
    let neighbors = Arc::new(ShardedNeighborMap::default());
    let mut bindings = node_a_bindings();
    let mut sessions = SessionTable::new();
    let (frame, meta) = build_v6_udp_frame(client_v6(), server_v6(), 49155, 5201, 1500);

    let out = run_node_a_packet(&mut bindings, &mut sessions, &fwd, &ha, &neighbors, &frame, meta);
    assert_eq!(
        out.fabric_tx_count, 0,
        "oversized IPv6 packet must not cross fabric"
    );
    assert_eq!(out.lan_tx.len(), 1, "Node A must emit ICMPv6 PTB");
    assert_icmpv6_ptb(&out.lan_tx[0], 1400, client_v6());
}

/// #19236 RED: ClusterTerminalHAInactive (split-RG default blackhole whose
/// forwarding sibling points to peer-owned WAN with MTU 1400 / route_mtu 1350)
/// must emit ICMPv4 Frag-Needed (1350) on Node A instead of crossing fabric.
#[test]
fn split_rg_cluster_terminal_oversize_emits_ptb_19236() {
    let _g = crate::afxdp::icmp_ratelimit::global_bucket_test_lock();
    let mut fwd = base_split_forwarding(1400, 9000, 1350);
    // Prepend a cluster-terminal discard default ahead of the forwarding sibling,
    // matching the live split-RG FIB shape (#15742).
    let routes = fwd.routes_v4.entry("inet.0".to_string()).or_default();
    routes.insert(
        0,
        RouteEntryV4 {
            prefix: crate::prefix::PrefixV4::from_net("0.0.0.0/0".parse().unwrap()),
            next_hops: Vec::new(),
            discard: true,
            reject: false,
            flags: ROUTE_FLAG_CLUSTER_TERMINAL,
            next_table: String::new(),
            preference: 200,
            mtu: 0,
            rule_priority: 0,
        },
    );
    let ha = ha_split(true, false);
    let neighbors = Arc::new(ShardedNeighborMap::default());
    let mut bindings = node_a_bindings();
    let mut sessions = SessionTable::new();
    let (frame, meta) = build_v4_udp_frame(CLIENT_V4, SERVER_V4, 49156, 5201, 1450, true);

    let out = run_node_a_packet(&mut bindings, &mut sessions, &fwd, &ha, &neighbors, &frame, meta);
    assert_eq!(
        out.fabric_tx_count, 0,
        "cluster-terminal oversize must not cross fabric"
    );
    assert_eq!(
        out.lan_tx.len(),
        1,
        "cluster-terminal oversize must emit PTB on Node A"
    );
    assert_icmpv4_frag_needed(&out.lan_tx[0], 1350, CLIENT_V4);
}

fn add_peer_gre_tunnel(
    fwd: &mut ForwardingState,
    outer_mtu: usize,
    gre_mtu: i32,
    outer_family: i32,
) {
    fwd.egress.get_mut(&WAN_IF).unwrap().mtu = outer_mtu;
    fwd.ifindex_to_zone_id.insert(GRE_IF, TEST_WAN_ZONE_ID);
    fwd.tunnel_interfaces.insert(GRE_IF);
    fwd.tunnel_endpoint_by_ifindex.insert(GRE_IF, GRE_TID);
    fwd.egress.insert(
        GRE_IF,
        EgressInterface {
            bind_ifindex: WAN_IF,
            vlan_id: 0,
            mtu: gre_mtu.max(0) as usize,
            src_mac: WAN_MAC,
            zone_id: TEST_WAN_ZONE_ID,
            redundancy_group: 2,
            primary_v4: Some(Ipv4Addr::new(10, 255, 0, 1)),
            primary_v6: Some("2001:db8:ff::1".parse().unwrap()),
        },
    );
    let (source, destination) = if outer_family == libc::AF_INET {
        (
            IpAddr::V4(WAN_IP_V4),
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 200)),
        )
    } else {
        (
            IpAddr::V6(wan_ip_v6()),
            IpAddr::V6("2001:db8:99::200".parse().unwrap()),
        )
    };
    fwd.tunnel_endpoints.insert(
        GRE_TID,
        TunnelEndpoint {
            id: GRE_TID,
            logical_ifindex: GRE_IF,
            mtu: gre_mtu,
            interface_label: "gr-0-0-0".to_string(),
            interface: "gr-0/0/0.0".to_string(),
            redundancy_group: 2,
            mode: "gre".to_string(),
            kind: TunnelKind::Gre,
            outer_family,
            source,
            destination,
            key: 0,
            ttl: 64,
            clear_dont_fragment_bit: false,
            transport_table: if outer_family == libc::AF_INET {
                "inet.0".to_string()
            } else {
                "inet6.0".to_string()
            },
            wg_listen_port: 0,
            wg_local_privkey: zeroize::Zeroizing::new([0u8; 32]),
            wg_peers: Vec::new(),
        },
    );
    fwd.tunnel_outer_egress_rgs.insert(GRE_TID, 2);
    fwd.routes_v4
        .entry("inet.0".to_string())
        .or_default()
        .insert(0, route_v4("198.51.100.0/25", GRE_IF, GRE_TID, None, 0));
    fwd.routes_v6
        .entry("inet6.0".to_string())
        .or_default()
        .insert(0, route_v6("2001:db8:200::/64", GRE_IF, GRE_TID, None, 0));
}

/// #19236 RED: peer-owned GRE tunnel egress (outer 1450 -> inner 1426) must
/// emit PTB(1426) on Node A for IPv4 DF=1, IPv4 DF=0 (#10705), IPv6, and
/// oversized TCP (no plain TCP segmentation for tunnel egress).
#[test]
fn split_rg_gre_tunnel_egress_emits_effective_inner_mtu_ptb_19236() {
    let _g = crate::afxdp::icmp_ratelimit::global_bucket_test_lock();
    let mut fwd = base_split_forwarding(1450, 9000, 0);
    add_peer_gre_tunnel(&mut fwd, 1450, 1500, libc::AF_INET);
    // Expected GRE inner MTU = 1450 - 20 (IPv4 outer) - 4 (GRE) = 1426.
    let expected_inner: u16 = 1426;
    let ha = ha_split(true, false);
    let neighbors = Arc::new(ShardedNeighborMap::default());

    // 1. IPv4 DF=1 UDP
    {
        let mut bindings = node_a_bindings();
        let mut sessions = SessionTable::new();
        let (frame, meta) = build_v4_udp_frame(CLIENT_V4, SERVER_V4, 49200, 5201, 1450, true);
        let out = run_node_a_packet(&mut bindings, &mut sessions, &fwd, &ha, &neighbors, &frame, meta);
        assert_eq!(out.fabric_tx_count, 0, "GRE DF=1 oversize must not cross fabric");
        assert_eq!(out.lan_tx.len(), 1);
        assert_icmpv4_frag_needed(&out.lan_tx[0], expected_inner, CLIENT_V4);
    }

    // 2. IPv4 DF=0 UDP (#10705: native tunnel converts NoDf to PTB!)
    {
        let mut bindings = node_a_bindings();
        let mut sessions = SessionTable::new();
        let (frame, meta) = build_v4_udp_frame(CLIENT_V4, SERVER_V4, 49201, 5201, 1450, false);
        let out = run_node_a_packet(&mut bindings, &mut sessions, &fwd, &ha, &neighbors, &frame, meta);
        assert_eq!(
            out.fabric_tx_count, 0,
            "GRE DF=0 oversize must not cross fabric (#10705)"
        );
        assert_eq!(out.lan_tx.len(), 1, "GRE DF=0 must emit PTB (#10705)");
        assert_icmpv4_frag_needed(&out.lan_tx[0], expected_inner, CLIENT_V4);
    }

    // 3. IPv4 DF=1 TCP (must NOT plain-TCP-segment for peer tunnel; must emit PTB)
    {
        let mut bindings = node_a_bindings();
        let mut sessions = SessionTable::new();
        let (frame, meta) = build_v4_tcp_frame(CLIENT_V4, SERVER_V4, 49202, 5201, 1450, true);
        let out = run_node_a_packet(&mut bindings, &mut sessions, &fwd, &ha, &neighbors, &frame, meta);
        assert_eq!(
            out.fabric_tx_count, 0,
            "oversized TCP to peer tunnel must NOT be plain-segmented across fabric"
        );
        assert_eq!(out.lan_tx.len(), 1, "oversized TCP to peer tunnel must emit PTB");
        assert_icmpv4_frag_needed(&out.lan_tx[0], expected_inner, CLIENT_V4);
    }

    // 4. IPv6 UDP
    {
        let mut bindings = node_a_bindings();
        let mut sessions = SessionTable::new();
        let (frame, meta) = build_v6_udp_frame(client_v6(), server_v6(), 49203, 5201, 1450);
        let out = run_node_a_packet(&mut bindings, &mut sessions, &fwd, &ha, &neighbors, &frame, meta);
        assert_eq!(out.fabric_tx_count, 0, "GRE IPv6 oversize must not cross fabric");
        assert_eq!(out.lan_tx.len(), 1);
        assert_icmpv6_ptb(&out.lan_tx[0], expected_inner as u32, client_v6());
    }

    // 5. In-MTU control (1426B fits GRE inner MTU -> crosses fabric!)
    {
        let mut bindings = node_a_bindings();
        let mut sessions = SessionTable::new();
        let (frame, meta) = build_v4_udp_frame(CLIENT_V4, SERVER_V4, 49204, 5201, 1426, true);
        let out = run_node_a_packet(&mut bindings, &mut sessions, &fwd, &ha, &neighbors, &frame, meta);
        assert_eq!(out.lan_tx.len(), 0, "in-MTU GRE packet must not emit PTB");
        assert_eq!(out.fabric_tx_count, 1, "in-MTU GRE packet must cross fabric");
    }
}

/// #19236 + #16512: sub-1280 IPv4-outer GRE tunnel on split-RG.
/// An IPv6 inner <= 1280B MUST cross fabric so Node B can outer-fragment and
/// deliver it; an IPv6 inner > 1280B MUST emit ICMPv6 PTB(1280) on Node A.
#[test]
fn split_rg_sub1280_v4_outer_gre_preserves_outer_frag_delivery_19236() {
    let _g = crate::afxdp::icmp_ratelimit::global_bucket_test_lock();
    // Outer MTU = 1280 -> GRE inner budget = 1280 - 24 = 1256 (< 1280).
    let mut fwd = base_split_forwarding(1280, 9000, 0);
    add_peer_gre_tunnel(&mut fwd, 1280, 1500, libc::AF_INET);
    let ha = ha_split(true, false);
    let neighbors = Arc::new(ShardedNeighborMap::default());

    // 1280B IPv6: must cross fabric (NOT PTB(1280)+drop!).
    {
        let mut bindings = node_a_bindings();
        let mut sessions = SessionTable::new();
        let (frame, meta) = build_v6_udp_frame(client_v6(), server_v6(), 49210, 5201, 1280);
        let out = run_node_a_packet(&mut bindings, &mut sessions, &fwd, &ha, &neighbors, &frame, meta);
        assert_eq!(
            out.lan_tx.len(),
            0,
            "1280B IPv6 over sub-1280 IPv4-outer tunnel must NOT PTB(1280) on Node A (#16512)"
        );
        assert_eq!(
            out.fabric_tx_count, 1,
            "1280B IPv6 over sub-1280 IPv4-outer tunnel must cross fabric for peer outer-frag"
        );
    }

    // 1400B IPv6 (> 1280): peer cannot outer-frag; Node A must emit PTB(1280).
    {
        let mut bindings = node_a_bindings();
        let mut sessions = SessionTable::new();
        let (frame, meta) = build_v6_udp_frame(client_v6(), server_v6(), 49211, 5201, 1400);
        let out = run_node_a_packet(&mut bindings, &mut sessions, &fwd, &ha, &neighbors, &frame, meta);
        assert_eq!(
            out.fabric_tx_count, 0,
            "1400B IPv6 (>1280) must not cross fabric"
        );
        assert_eq!(out.lan_tx.len(), 1, "1400B IPv6 (>1280) must emit PTB(1280)");
        assert_icmpv6_ptb(&out.lan_tx[0], 1280, client_v6());
    }
}

/// #19236 RED: peer-owned WireGuard tunnel egress must emit PTB with the
/// selected peer's WireGuard inner MTU (outer 1450, IPv4 outer -> wg_inner_mtu).
#[test]
fn split_rg_wg_tunnel_egress_emits_per_peer_inner_mtu_ptb_19236() {
    let _g = crate::afxdp::icmp_ratelimit::global_bucket_test_lock();
    let mut fwd = base_split_forwarding(1450, 9000, 0);
    fwd.ifindex_to_zone_id.insert(WG_IF, TEST_WAN_ZONE_ID);
    fwd.tunnel_interfaces.insert(WG_IF);
    fwd.tunnel_endpoint_by_ifindex.insert(WG_IF, WG_TID);
    fwd.egress.insert(
        WG_IF,
        EgressInterface {
            bind_ifindex: WAN_IF,
            vlan_id: 0,
            mtu: 1420,
            src_mac: WAN_MAC,
            zone_id: TEST_WAN_ZONE_ID,
            redundancy_group: 2,
            primary_v4: Some(Ipv4Addr::new(10, 254, 0, 1)),
            primary_v6: None,
        },
    );
    // Peer B (first in list) has a tighter per-peer outer route_mtu (1400 -> inner 1340);
    // Peer A (second in list) uses default WAN MTU (1450 -> inner 1390).
    // Putting Peer B first proves `inner_dst` AllowedIPs LPM selects the right peer
    // rather than falling back to the first peer in `wg_peers`.
    let peer_b_outer = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 20));
    let peer_a_outer = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10));
    let wg_peers = vec![
        WgRuntimePeer {
            pubkey: [6u8; 32],
            allowed_ips: vec!["198.51.100.128/25".parse().unwrap()],
            endpoint: Some(std::net::SocketAddr::new(peer_b_outer, 51820)),
            endpoint_host: None,
            keepalive_secs: 0,
            preshared_key: zeroize::Zeroizing::new([0u8; 32]),
        },
        WgRuntimePeer {
            pubkey: [7u8; 32],
            allowed_ips: vec!["198.51.100.0/25".parse().unwrap()],
            endpoint: Some(std::net::SocketAddr::new(peer_a_outer, 51820)),
            endpoint_host: None,
            keepalive_secs: 0,
            preshared_key: zeroize::Zeroizing::new([0u8; 32]),
        },
    ];
    let engine = crate::afxdp::wg::WgEngine::new(crate::afxdp::wg::WgEngineConfig {
        local_private_key: zeroize::Zeroizing::new([1u8; 32]),
        listen_port: 51820,
        peers: wg_peers
            .iter()
            .map(|p| crate::afxdp::wg::WgPeerConfig {
                pubkey: p.pubkey,
                endpoint: p.endpoint,
                endpoint_host: p.endpoint_host.clone(),
                persistent_keepalive: p.keepalive_secs,
                allowed_ips: p.allowed_ips.clone(),
                preshared_key: p.preshared_key.clone(),
            })
            .collect(),
    });
    fwd.has_wg_tunnels = true;
    fwd.wg_engines.insert(WG_TID, Arc::new(engine));
    fwd.tunnel_endpoints.insert(
        WG_TID,
        TunnelEndpoint {
            id: WG_TID,
            logical_ifindex: WG_IF,
            mtu: 1420,
            interface_label: "wg0".to_string(),
            interface: "wg0.0".to_string(),
            redundancy_group: 2,
            mode: "wireguard".to_string(),
            kind: TunnelKind::WireGuard,
            outer_family: libc::AF_INET,
            source: IpAddr::V4(WAN_IP_V4),
            destination: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            key: 0,
            ttl: 64,
            clear_dont_fragment_bit: false,
            transport_table: "inet.0".to_string(),
            wg_listen_port: 51820,
            wg_local_privkey: zeroize::Zeroizing::new([1u8; 32]),
            wg_peers,
        },
    );
    fwd.wireguard_peer_outer_egress_rgs
        .insert((WG_TID, peer_b_outer), 2);
    fwd.wireguard_peer_outer_egress_rgs
        .insert((WG_TID, peer_a_outer), 2);
    // Specific outer route for Peer B with route_mtu=1400; Peer A uses default WAN_IF (1450).
    fwd.routes_v4
        .entry("inet.0".to_string())
        .or_default()
        .insert(0, route_v4("203.0.113.20/32", WAN_IF, 0, Some(WAN_GW_V4), 1400));
    fwd.routes_v4
        .entry("inet.0".to_string())
        .or_default()
        .insert(0, route_v4("198.51.100.0/24", WG_IF, WG_TID, None, 0));
    let expected_wg_a_inner = crate::afxdp::wg::mss::wg_inner_mtu(libc::AF_INET, 1450) as u16;
    let expected_wg_b_inner = crate::afxdp::wg::mss::wg_inner_mtu(libc::AF_INET, 1400) as u16;
    assert_eq!(expected_wg_a_inner, 1390, "1450 - 60 WG v4 overhead");
    assert_eq!(expected_wg_b_inner, 1340, "1400 - 60 WG v4 overhead");

    let ha = ha_split(true, false);
    let neighbors = Arc::new(ShardedNeighborMap::default());
    // Peer A (198.51.100.10 -> 198.51.100.0/25): inner MTU 1390.
    {
        let mut bindings = node_a_bindings();
        let mut sessions = SessionTable::new();
        let (frame, meta) = build_v4_udp_frame(CLIENT_V4, SERVER_V4, 49220, 5201, 1420, true);
        let out = run_node_a_packet(&mut bindings, &mut sessions, &fwd, &ha, &neighbors, &frame, meta);
        assert_eq!(out.fabric_tx_count, 0, "oversized Peer A WG packet must not cross fabric");
        assert_eq!(
            out.lan_tx.len(),
            1,
            "must emit ICMPv4 Frag-Needed with Peer A WG inner MTU"
        );
        assert_icmpv4_frag_needed(&out.lan_tx[0], expected_wg_a_inner, CLIENT_V4);
    }
    // Peer B (198.51.100.138 -> 198.51.100.128/25): inner MTU 1340 (1360B exceeds 1340).
    {
        let mut bindings = node_a_bindings();
        let mut sessions = SessionTable::new();
        let (frame, meta) = build_v4_udp_frame(
            CLIENT_V4,
            Ipv4Addr::new(198, 51, 100, 138),
            49221,
            5201,
            1360,
            true,
        );
        let out = run_node_a_packet(&mut bindings, &mut sessions, &fwd, &ha, &neighbors, &frame, meta);
        assert_eq!(out.fabric_tx_count, 0, "oversized Peer B WG packet must not cross fabric");
        assert_eq!(
            out.lan_tx.len(),
            1,
            "must emit ICMPv4 Frag-Needed with Peer B WG inner MTU"
        );
        assert_icmpv4_frag_needed(&out.lan_tx[0], expected_wg_b_inner, CLIENT_V4);
    }
}

/// #19236 RED: established FlowCache hit on a split-RG flow.
/// Packet 1 (1200B) fits real WAN MTU (1400), crosses fabric, and seeds
/// FabricPuntSeed + FlowCache. Packet 2 (1500B DF=1) hits FlowCache and MUST
/// detour to emit ICMPv4 Frag-Needed(1400) instead of taking the inline fast
/// path over the 9000B fabric! Packet 3 (1400B) hits FlowCache and forwards.
#[test]
fn split_rg_flow_cache_hit_oversize_detours_and_emits_ptb_19236() {
    let _g = crate::afxdp::icmp_ratelimit::global_bucket_test_lock();
    let fwd = base_split_forwarding(1400, 9000, 0);
    let ha = ha_split(true, false);
    let neighbors = Arc::new(ShardedNeighborMap::default());
    let mut bindings = node_a_bindings();
    let mut sessions = SessionTable::new();

    // Packet 1: 1200B fits 1400 -> crosses fabric and populates session + flow cache.
    let (f1, m1) = build_v4_udp_frame(CLIENT_V4, SERVER_V4, 49300, 5201, 1200, true);
    let out1 = run_node_a_packet(&mut bindings, &mut sessions, &fwd, &ha, &neighbors, &f1, m1);
    assert!(!out1.flow_cache_hit, "packet 1 is a cold miss");
    assert_eq!(out1.lan_tx.len(), 0);
    assert_eq!(out1.fabric_tx_count, 1, "in-MTU packet 1 must cross fabric");

    // Packet 2: 1500B on SAME flow -> hits FlowCache on shared-UMEM worker ->
    // `flow_cache_hit_requires_pending_forward` MUST detour it off the inline
    // fast path to emit PTB(1400) with zero fabric TX.
    let (f2, m2) = build_v4_udp_frame(CLIENT_V4, SERVER_V4, 49300, 5201, 1500, true);
    let out2 = run_node_a_packet(&mut bindings, &mut sessions, &fwd, &ha, &neighbors, &f2, m2);
    assert!(
        out2.flow_cache_hit,
        "packet 2 must hit the populated FlowCache"
    );
    assert_eq!(
        out2.inline_fabric_tx_count, 0,
        "oversized packet 2 must NOT take the shared-UMEM inline fast path"
    );
    assert_eq!(
        out2.pending_forward_count, 1,
        "oversized packet 2 must detour into PendingForwardRequest for PMTUD"
    );
    assert_eq!(
        out2.fabric_tx_count, 0,
        "oversized packet 2 hitting FlowCache must NOT cross fabric"
    );
    assert_eq!(
        out2.lan_tx.len(),
        1,
        "oversized packet 2 hitting FlowCache must emit ICMPv4 Frag-Needed(1400)"
    );
    assert_icmpv4_frag_needed(&out2.lan_tx[0], 1400, CLIENT_V4);

    // Packet 3: 1400B (exact MTU boundary) on SAME flow -> hits FlowCache and
    // takes the shared-UMEM inline zero-copy fast path directly onto FABRIC_IF!
    let (f3, m3) = build_v4_udp_frame(CLIENT_V4, SERVER_V4, 49300, 5201, 1400, true);
    let out3 = run_node_a_packet(&mut bindings, &mut sessions, &fwd, &ha, &neighbors, &f3, m3);
    assert!(out3.flow_cache_hit, "packet 3 must hit FlowCache");
    assert_eq!(
        out3.pending_forward_count, 0,
        "at-MTU packet 3 must NOT detour off the inline fast path"
    );
    assert_eq!(
        out3.inline_fabric_tx_count, 1,
        "at-MTU packet 3 must take the shared-UMEM inline zero-copy fast path"
    );
    assert_eq!(out3.lan_tx.len(), 0, "at-MTU packet 3 must not emit PTB");
    assert_eq!(out3.fabric_tx_count, 1, "at-MTU packet 3 must cross fabric");
}

/// #19236 RED: NAT64 (v6 -> v4) split-RG sizing.
/// WAN v4 MTU = 1400 -> inner IPv6 budget is 1400 + 20 = 1420 (RFC 7915).
/// A 1420B IPv6 packet must cross fabric (fits translated 1400B v4);
/// a 1440B IPv6 packet must emit ICMPv6 PTB(1420) on Node A.
#[test]
fn split_rg_nat64_v6_to_v4_sizes_against_translated_egress_mtu_19236() {
    let _g = crate::afxdp::icmp_ratelimit::global_bucket_test_lock();
    let mut fwd = base_split_forwarding(1400, 9000, 0);
    fwd.nat64 = crate::nat64::Nat64State::from_snapshots(&[crate::NAT64RuleSnapshot {
        name: "n64".to_string(),
        pool_name: "pool64".to_string(),
        prefix: "64:ff9b::/96".to_string(),
        pool_addresses: vec!["172.16.50.100/32".to_string()],
        ..Default::default()
    }]);
    let nat64_dst: Ipv6Addr = "64:ff9b::198.51.100.10".parse().unwrap();
    let ha = ha_split(true, false);
    let neighbors = Arc::new(ShardedNeighborMap::default());

    // 1420B IPv6 -> translates to 1400B IPv4 -> FITS WAN MTU 1400 -> must cross fabric!
    {
        let mut bindings = node_a_bindings();
        let mut sessions = SessionTable::new();
        let (frame, meta) = build_v6_udp_frame(client_v6(), nat64_dst, 49400, 5201, 1420);
        let out = run_node_a_packet(&mut bindings, &mut sessions, &fwd, &ha, &neighbors, &frame, meta);
        assert_eq!(
            out.lan_tx.len(),
            0,
            "1420B IPv6 NAT64 translates to 1400B IPv4 and must NOT falsely PTB"
        );
        assert_eq!(out.fabric_tx_count, 1, "1420B IPv6 NAT64 must cross fabric");
    }

    // 1440B IPv6 -> translates to 1420B IPv4 (> 1400) -> must emit ICMPv6 PTB(1420)!
    {
        let mut bindings = node_a_bindings();
        let mut sessions = SessionTable::new();
        let (frame, meta) = build_v6_udp_frame(client_v6(), nat64_dst, 49401, 5201, 1440);
        let out = run_node_a_packet(&mut bindings, &mut sessions, &fwd, &ha, &neighbors, &frame, meta);
        assert_eq!(
            out.fabric_tx_count, 0,
            "1440B IPv6 NAT64 must not cross fabric"
        );
        assert_eq!(
            out.lan_tx.len(),
            1,
            "1440B IPv6 NAT64 must emit ICMPv6 PTB(1420)"
        );
        assert_icmpv6_ptb(&out.lan_tx[0], 1420, client_v6());
    }
}

/// #19236: pre-routing DNAT on split-RG oversize must still emit ICMPv4
/// Frag-Needed quoting the original pre-NAT destination IP back to the client.
#[test]
fn split_rg_pre_routing_dnat_oversize_quotes_original_pre_nat_packet_19236() {
    let _g = crate::afxdp::icmp_ratelimit::global_bucket_test_lock();
    let mut fwd = base_split_forwarding(1400, 9000, 0);
    let vip = Ipv4Addr::new(203, 0, 113, 55);
    let nat_counters = crate::nat::NatCounterStore::default();
    fwd.dnat_table = crate::nat::DnatTable::from_snapshots(
        &[crate::DestinationNATRuleSnapshot {
            name: "dnat-vip".to_string(),
            from_zone: "lan".to_string(),
            destination_address: vip.to_string(),
            pool_address: SERVER_V4.to_string(),
            ..Default::default()
        }],
        &nat_counters,
    );
    let ha = ha_split(true, false);
    let neighbors = Arc::new(ShardedNeighborMap::default());
    let mut bindings = node_a_bindings();
    let mut sessions = SessionTable::new();
    let (frame, meta) = build_v4_udp_frame(CLIENT_V4, vip, 49500, 5201, 1500, true);

    let out = run_node_a_packet(&mut bindings, &mut sessions, &fwd, &ha, &neighbors, &frame, meta);
    assert_eq!(
        out.fabric_tx_count, 0,
        "oversized DNAT packet must not cross fabric"
    );
    assert_eq!(out.lan_tx.len(), 1, "must emit ICMPv4 Frag-Needed");
    assert_icmpv4_frag_needed(&out.lan_tx[0], 1400, CLIENT_V4);
    // Quoted IPv4 destination inside the ICMP payload (L2 14 + outer IP 20 + ICMP 8 + quoted IP dst 16..20)
    assert_eq!(
        &out.lan_tx[0][14 + 20 + 8 + 16..14 + 20 + 8 + 20],
        &vip.octets(),
        "PTB quote must preserve original pre-DNAT destination IP"
    );
}

/// #19236 + #12647: Node B invariant MUST remain intact — an oversized packet
/// arriving on fabric ingress with a V1 or V2 synthetic fabric source MAC still
/// suppresses PTB emission (zero PTB emitted with a bogus synthetic MAC) and
/// drops fail-closed.
#[test]
fn node_b_stamped_fabric_ingress_still_suppresses_ptb_12647_invariant_19236() {
    let _g = crate::afxdp::icmp_ratelimit::global_bucket_test_lock();
    let fwd = base_split_forwarding(1400, 9000, 0);
    for stamp in [
        [
            0x02,
            0xbf,
            0x72,
            FABRIC_ZONE_MAC_MAGIC,
            0x00,
            TEST_LAN_ZONE_ID as u8,
        ],
        [0x02, 0xbf, 0x73, 0x00, 0x00, 0x2a],
    ] {
        let (mut frame, mut meta) =
            build_v4_udp_frame(CLIENT_V4, SERVER_V4, 49600, 5201, 1500, true);
        frame[6..12].copy_from_slice(&stamp);
        meta.ingress_ifindex = FABRIC_IF as u32;
        meta.meta_flags |= FABRIC_INGRESS_FLAG;

        let decision = SessionDecision {
            resolution: ForwardingResolution {
                disposition: ForwardingDisposition::ForwardCandidate,
                local_ifindex: 0,
                egress_ifindex: WAN_IF,
                tx_ifindex: WAN_IF,
                tunnel_endpoint_id: 0,
                next_hop: Some(IpAddr::V4(WAN_GW_V4)),
                neighbor_mac: Some(UPSTREAM_MAC),
                src_mac: Some(WAN_MAC),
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
        let recent_exceptions = Arc::new(Mutex::new(ExceptionEventRing::new()));
        let fabric_ident = BindingIdentity {
            slot: 0,
            queue_id: 0,
            ifindex: FABRIC_IF,
            worker_id: 0,
            interface: Arc::from("ge-0-0-0"),
        };
        let outcome = super::tx::dispatch::compute_forwarded_egress_ptb_with_dynamic(
            &frame,
            meta.into(),
            &decision,
            &fwd,
            false,
            false,
            &fabric_ident,
            &recent_exceptions,
            None,
        );
        assert!(
            outcome.mtu_signalled,
            "#12647: Node B must still fail-closed drop oversized stamped fabric packet"
        );
        assert!(
            outcome.ptb_reply.is_none(),
            "#12647: Node B must NEVER emit a PTB to synthetic fabric MAC {stamp:02x?}"
        );
    }
}

/// #19236 layout invariant: ForwardingResolution stays 64 bytes (1 cache line)
/// and SessionDecision stays 120 bytes with zero bloat.
#[test]
fn forwarding_resolution_layout_unchanged_19236() {
    assert_eq!(std::mem::size_of::<ForwardingResolution>(), 64);
    assert_eq!(std::mem::size_of::<SessionDecision>(), 120);
}

/// #19236 Fold 1: established NAT64 v4->v6 FabricRedirect translates on THIS
/// node before fabric TX, so the translated IPv6 packet must fit
/// `min_nonzero_mtu(fabric_mtu, peer_v6_mtu)` (v4 budget = min - 20).
#[test]
fn established_nat64_v4_to_v6_fabric_redirect_sizes_against_min_fabric_and_peer_mtu_19236() {
    let _g = crate::afxdp::icmp_ratelimit::global_bucket_test_lock();
    let lan_ident = BindingIdentity {
        slot: 0,
        queue_id: 0,
        ifindex: LAN_IF,
        worker_id: 0,
        interface: Arc::from("ge-0-0-1"),
    };
    for (fabric_mtu, peer_v6_mtu, expected_v4_mtu) in [(9000usize, 1400u32, 1380u16), (1400, 1500, 1380)]
    {
        let fwd = base_split_forwarding(1500, fabric_mtu, 0);
        let mut redirect = resolve_zone_encoded_fabric_redirect_by_id(&fwd, TEST_LAN_ZONE_ID)
            .expect("fabric redirect");
        redirect.apply_fabric_redirect_peer_mtu(FabricRedirectPeerMtu {
            mtu: peer_v6_mtu,
            uses_native_tunnel: false,
            sub1280_v4_outer_tunnel: false,
            is_nat64: false,
        });
        let decision = SessionDecision {
            resolution: redirect,
            nat: NatDecision {
                nat64: true,
                ..NatDecision::default()
            },
            install_table_domain: 0,
            install_table_check: 0,
        };
        let recent_exceptions = Arc::new(Mutex::new(ExceptionEventRing::new()));

        // At exact v4 budget (1380B -> 1400B translated v6): fits cleanly.
        let (f_fit, m_fit) = build_v4_udp_frame(CLIENT_V4, SERVER_V4, 51000, 5201, 1380, true);
        let fit_out = super::tx::dispatch::compute_forwarded_egress_ptb_with_dynamic(
            &f_fit,
            m_fit.into(),
            &decision,
            &fwd,
            true,
            false,
            &lan_ident,
            &recent_exceptions,
            None,
        );
        assert!(
            !fit_out.mtu_signalled && fit_out.ptb_reply.is_none(),
            "1380B v4->v6 NAT64 must fit min(fabric={fabric_mtu}, peer={peer_v6_mtu})"
        );

        // Oversized (1400B v4 DF=1 -> 1420B translated v6 > 1400): emits Frag-Needed(1380).
        let (f_big, m_big) = build_v4_udp_frame(CLIENT_V4, SERVER_V4, 51001, 5201, 1400, true);
        let big_out = super::tx::dispatch::compute_forwarded_egress_ptb_with_dynamic(
            &f_big,
            m_big.into(),
            &decision,
            &fwd,
            true,
            false,
            &lan_ident,
            &recent_exceptions,
            None,
        );
        assert!(
            big_out.mtu_signalled,
            "1400B v4->v6 NAT64 must signal PTB for min(fabric={fabric_mtu}, peer={peer_v6_mtu})"
        );
        let reply = big_out.ptb_reply.expect("ICMPv4 Frag-Needed reply");
        assert_icmpv4_frag_needed(&reply, expected_v4_mtu, CLIENT_V4);
    }
}

/// #19236 Fold 1: established NAT64 v6->v4 FabricRedirect translates to IPv4
/// on THIS node before fabric TX. A 1520B IPv6 packet translates to 1500B IPv4
/// and must NOT falsely trigger PTB against a non-jumbo 1500B fabric MTU
/// (whether peer_base is 0 or 1500), while 1540B IPv6 must emit PTB(1520).
#[test]
fn established_nat64_v6_to_v4_fabric_redirect_uses_translated_size_on_fabric_19236() {
    let _g = crate::afxdp::icmp_ratelimit::global_bucket_test_lock();
    let lan_ident = BindingIdentity {
        slot: 0,
        queue_id: 0,
        ifindex: LAN_IF,
        worker_id: 0,
        interface: Arc::from("ge-0-0-1"),
    };
    let nat64_dst: Ipv6Addr = "64:ff9b::198.51.100.10".parse().unwrap();
    for peer_v4_mtu in [0u32, 1500u32] {
        let fwd = base_split_forwarding(1500, 1500, 0);
        let mut redirect = resolve_zone_encoded_fabric_redirect_by_id(&fwd, TEST_LAN_ZONE_ID)
            .expect("fabric redirect");
        redirect.apply_fabric_redirect_peer_mtu(FabricRedirectPeerMtu {
            mtu: peer_v4_mtu,
            uses_native_tunnel: false,
            sub1280_v4_outer_tunnel: false,
            is_nat64: false,
        });
        let decision = SessionDecision {
            resolution: redirect,
            nat: NatDecision {
                nat64: true,
                ..NatDecision::default()
            },
            install_table_domain: 0,
            install_table_check: 0,
        };
        let recent_exceptions = Arc::new(Mutex::new(ExceptionEventRing::new()));

        // 1520B IPv6 -> 1500B IPv4 on fabric (MTU 1500) -> FITS!
        let (f_fit, m_fit) = build_v6_udp_frame(client_v6(), nat64_dst, 51010, 5201, 1520);
        let fit_out = super::tx::dispatch::compute_forwarded_egress_ptb_with_dynamic(
            &f_fit,
            m_fit.into(),
            &decision,
            &fwd,
            true,
            false,
            &lan_ident,
            &recent_exceptions,
            None,
        );
        assert!(
            !fit_out.mtu_signalled && fit_out.ptb_reply.is_none(),
            "established NAT64 1520B v6 translates to 1500B v4 before fabric TX (peer_mtu={peer_v4_mtu})"
        );

        // 1540B IPv6 -> 1520B IPv4 > 1500 -> must emit ICMPv6 PTB(1520)!
        let (f_big, m_big) = build_v6_udp_frame(client_v6(), nat64_dst, 51011, 5201, 1540);
        let big_out = super::tx::dispatch::compute_forwarded_egress_ptb_with_dynamic(
            &f_big,
            m_big.into(),
            &decision,
            &fwd,
            true,
            false,
            &lan_ident,
            &recent_exceptions,
            None,
        );
        assert!(
            big_out.mtu_signalled,
            "established NAT64 1540B v6 must signal PTB(1520) (peer_mtu={peer_v4_mtu})"
        );
        let reply = big_out.ptb_reply.expect("ICMPv6 PTB reply");
        assert_icmpv6_ptb(&reply, 1520, client_v6());
    }
}

/// #19236 Fold 1: direct unit matrix for `flow_cache_hit_requires_pending_forward`
/// covering peer NAT64 detour, peer-tunnel DF=0 oversize detour (#10705),
/// oversized plain detour, and in-MTU plain/tunnel inline fast path.
#[test]
fn flow_cache_hit_requires_pending_forward_fabric_redirect_matrix_19236() {
    let fwd = base_split_forwarding(1400, 9000, 0);
    let base_redirect = resolve_zone_encoded_fabric_redirect_by_id(&fwd, TEST_LAN_ZONE_ID)
        .expect("fabric redirect");

    // 1) Peer NAT64 flag always detours even for an in-MTU packet.
    let mut nat64_res = base_redirect;
    nat64_res.apply_fabric_redirect_peer_mtu(FabricRedirectPeerMtu {
        mtu: 1400,
        uses_native_tunnel: false,
        sub1280_v4_outer_tunnel: false,
        is_nat64: true,
    });
    let nat64_dec = SessionDecision {
        resolution: nat64_res,
        nat: NatDecision::default(),
        install_table_domain: 0,
        install_table_check: 0,
    };
    let (f_v6_small, m_v6_small) = build_v6_udp_frame(client_v6(), server_v6(), 51020, 5201, 1200);
    assert!(
        super::tx::dispatch::flow_cache_hit_requires_pending_forward(
            &f_v6_small,
            m_v6_small,
            &nat64_dec,
            &fwd,
        ),
        "fabric_redirect_peer_nat64 must always detour to pending forward"
    );

    // 2) Peer tunnel: DF=0 oversize (> 1376) detours for #10705 PTB; in-MTU (1376) stays inline.
    let mut tun_res = base_redirect;
    tun_res.apply_fabric_redirect_peer_mtu(FabricRedirectPeerMtu {
        mtu: 1376,
        uses_native_tunnel: true,
        sub1280_v4_outer_tunnel: false,
        is_nat64: false,
    });
    let tun_dec = SessionDecision {
        resolution: tun_res,
        nat: NatDecision::default(),
        install_table_domain: 0,
        install_table_check: 0,
    };
    let (f_nodf_over, m_nodf_over) = build_v4_udp_frame(CLIENT_V4, SERVER_V4, 51021, 5201, 1420, false);
    assert!(
        super::tx::dispatch::flow_cache_hit_requires_pending_forward(
            &f_nodf_over,
            m_nodf_over,
            &tun_dec,
            &fwd,
        ),
        "DF=0 packet exceeding peer tunnel MTU must detour for #10705 PTB"
    );
    let (f_tun_fit, m_tun_fit) = build_v4_udp_frame(CLIENT_V4, SERVER_V4, 51022, 5201, 1376, true);
    assert!(
        !super::tx::dispatch::flow_cache_hit_requires_pending_forward(
            &f_tun_fit,
            m_tun_fit,
            &tun_dec,
            &fwd,
        ),
        "in-MTU peer-tunnel FabricRedirect stays on the inline fast path"
    );

    // 3) Plain FabricRedirect (peer MTU 1400, fabric MTU 9000): 1400B stays inline, 1401B detours.
    let mut plain_res = base_redirect;
    plain_res.apply_fabric_redirect_peer_mtu(FabricRedirectPeerMtu {
        mtu: 1400,
        uses_native_tunnel: false,
        sub1280_v4_outer_tunnel: false,
        is_nat64: false,
    });
    let plain_dec = SessionDecision {
        resolution: plain_res,
        nat: NatDecision::default(),
        install_table_domain: 0,
        install_table_check: 0,
    };
    let (f_plain_fit, m_plain_fit) = build_v4_udp_frame(CLIENT_V4, SERVER_V4, 51023, 5201, 1400, true);
    let (f_plain_over, m_plain_over) = build_v4_udp_frame(CLIENT_V4, SERVER_V4, 51024, 5201, 1401, true);
    assert!(
        !super::tx::dispatch::flow_cache_hit_requires_pending_forward(
            &f_plain_fit,
            m_plain_fit,
            &plain_dec,
            &fwd,
        ),
        "at-MTU plain FabricRedirect stays on the inline fast path"
    );
    assert!(
        super::tx::dispatch::flow_cache_hit_requires_pending_forward(
            &f_plain_over,
            m_plain_over,
            &plain_dec,
            &fwd,
        ),
        "oversized plain FabricRedirect must detour to PTB"
    );
}

fn test_session_metadata(
    ingress_zone: u32,
    egress_zone: u32,
    owner_rg_id: i32,
    ingress_ifindex: u32,
) -> SessionMetadata {
    SessionMetadata {
        peer_egress_ifindex: None,
        ingress_zone,
        egress_zone,
        ingress_zone_check: 0,
        egress_zone_check: 0,
        ingress_ifindex,
        ingress_vlan_id: 0,
        forward_ingress_vlan_id: None,
        owner_rg_id,
        fabric_ingress: false,
        is_reverse: false,
        forward_wire_alias_origin: false,
        nat64_reverse: None,
        log_session_init: false,
        log_session_close: false,
        policy_id: 0,
        inactivity_timeout_ns: None,
        policy_counter_idx: 0,
        policy_counter: None,
        nat_scope_ifindex: None,
    }
}

/// #19236 Fold 1: HA failover Node B -> Node A (activation/rehome): a cached
/// FabricRedirect carrying packed peer flags in `transport_route_mtu` rehomes
/// to local `ForwardCandidate`, wiping all packed peer flags and restoring the
/// real local `route_mtu`.
#[test]
fn ha_failover_fabric_redirect_to_local_clears_peer_flags_and_restores_route_mtu_19236() {
    let fwd = base_split_forwarding(1500, 9000, 1480);
    let ha_both_active = ha_split(true, true);
    let neighbors = Arc::new(ShardedNeighborMap::default());
    let mut stored_res = resolve_zone_encoded_fabric_redirect_by_id(&fwd, TEST_LAN_ZONE_ID)
        .expect("fabric redirect");
    stored_res.apply_fabric_redirect_peer_mtu(FabricRedirectPeerMtu {
        mtu: 1340,
        uses_native_tunnel: true,
        sub1280_v4_outer_tunnel: true,
        is_nat64: true,
    });
    assert_ne!(stored_res.transport_route_mtu, 0, "packed peer flags set");
    let stored = SessionDecision {
        resolution: stored_res,
        nat: NatDecision::default(),
        install_table_domain: 0,
        install_table_check: 0,
    };
    let metadata = test_session_metadata(TEST_LAN_ZONE_ID, TEST_WAN_ZONE_ID, 2, LAN_IF as u32);
    let wire_key = SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_UDP,
        src_ip: IpAddr::V4(CLIENT_V4),
        dst_ip: IpAddr::V4(SERVER_V4),
        src_port: 51100,
        dst_port: 5201,
        discriminator: Default::default(),
        routing_domain: 0,
    };
    let looked_up = lookup_forwarding_resolution_with_dynamic(&fwd, &neighbors, IpAddr::V4(SERVER_V4))
        .resolution;

    let rehomed = super::session_glue::reresolve_stored_session(
        &fwd,
        &ha_both_active,
        &neighbors,
        123,
        &stored,
        &metadata,
        &wire_key,
        IpAddr::V4(SERVER_V4),
        looked_up,
        super::session_glue::FabricArrival::Command {
            fabric_ingress: false,
        },
    );
    assert_eq!(rehomed.disposition, ForwardingDisposition::ForwardCandidate);
    assert_eq!(rehomed.egress_ifindex, WAN_IF);
    assert_eq!(rehomed.route_mtu, 1480, "real local route_mtu must be restored");
    assert_eq!(
        rehomed.transport_route_mtu, 0,
        "packed FabricRedirect peer flags must be cleared on local rehome"
    );
    assert_eq!(
        rehomed.fabric_redirect_peer_mtu(),
        FabricRedirectPeerMtu::default()
    );
}

/// #19236 Fold 1: HA failover Node A -> Node B (demotion): an established local
/// `ForwardCandidate` demoted to `FabricRedirect` immediately stamps the peer
/// egress MTU and causes an oversized follow-up packet to emit Frag-Needed.
#[test]
fn ha_failover_local_to_fabric_redirect_stamps_peer_mtu_and_emits_ptb_19236() {
    let _g = crate::afxdp::icmp_ratelimit::global_bucket_test_lock();
    let fwd = base_split_forwarding(1400, 9000, 0);
    let ha_demoted = ha_split(true, false);
    let neighbors = Arc::new(ShardedNeighborMap::default());
    let local_res = lookup_forwarding_resolution_with_dynamic(&fwd, &neighbors, IpAddr::V4(SERVER_V4))
        .resolution;
    assert_eq!(local_res.disposition, ForwardingDisposition::ForwardCandidate);
    let stored = SessionDecision {
        resolution: local_res,
        nat: NatDecision::default(),
        install_table_domain: 0,
        install_table_check: 0,
    };
    let metadata = test_session_metadata(TEST_LAN_ZONE_ID, TEST_WAN_ZONE_ID, 2, LAN_IF as u32);
    let wire_key = SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_UDP,
        src_ip: IpAddr::V4(CLIENT_V4),
        dst_ip: IpAddr::V4(SERVER_V4),
        src_port: 51101,
        dst_port: 5201,
        discriminator: Default::default(),
        routing_domain: 0,
    };

    let demoted = super::session_glue::reresolve_stored_session(
        &fwd,
        &ha_demoted,
        &neighbors,
        123,
        &stored,
        &metadata,
        &wire_key,
        IpAddr::V4(SERVER_V4),
        local_res,
        super::session_glue::FabricArrival::Command {
            fabric_ingress: false,
        },
    );
    assert_eq!(demoted.disposition, ForwardingDisposition::FabricRedirect);
    assert_eq!(demoted.route_mtu, 1400, "peer egress MTU must be stamped on demotion");
    assert_eq!(demoted.transport_route_mtu, 0);

    let demoted_decision = SessionDecision {
        resolution: demoted,
        ..stored
    };
    let lan_ident = BindingIdentity {
        slot: 0,
        queue_id: 0,
        ifindex: LAN_IF,
        worker_id: 0,
        interface: Arc::from("ge-0-0-1"),
    };
    let recent_exceptions = Arc::new(Mutex::new(ExceptionEventRing::new()));
    let (frame, meta) = build_v4_udp_frame(CLIENT_V4, SERVER_V4, 51101, 5201, 1500, true);
    let outcome = super::tx::dispatch::compute_forwarded_egress_ptb_with_dynamic(
        &frame,
        meta.into(),
        &demoted_decision,
        &fwd,
        false,
        false,
        &lan_ident,
        &recent_exceptions,
        Some(&neighbors),
    );
    assert!(outcome.mtu_signalled, "oversized follow-up packet must trigger PTB");
    let reply = outcome.ptb_reply.expect("ICMPv4 Frag-Needed reply");
    assert_icmpv4_frag_needed(&reply, 1400, CLIENT_V4);
}

/// #19236 Fold 1: pin secondary invariants from review findings:
/// - `alias_reverse_return_resolution` does NOT stamp wrong-side `fallback` MTU.
/// - `ClusterTerminalHAInactive -> DiscardRoute` preserves sibling `route_mtu`.
/// - `restamp_embedded_fabric_redirect` fail-closed `HAInactive` wipes packed
///   `route_mtu` and `transport_route_mtu` flags.
#[test]
fn alias_reverse_return_and_embedded_restamp_and_discard_route_mtu_19236() {
    let fwd = base_split_forwarding(1400, 9000, 0);

    // 1) alias_reverse_return_resolution leaves peer_mtu == 0 (never stamps wrong-side fallback).
    let metadata = test_session_metadata(TEST_LAN_ZONE_ID, TEST_WAN_ZONE_ID, 2, LAN_IF as u32);
    let wrong_side_fallback = ForwardingResolution {
        disposition: ForwardingDisposition::LocalDelivery,
        local_ifindex: WAN_IF,
        egress_ifindex: WAN_IF,
        tx_ifindex: WAN_IF,
        tunnel_endpoint_id: 0,
        next_hop: None,
        neighbor_mac: None,
        src_mac: None,
        tx_vlan_id: 0,
        source_ifindex: 0,
        route_mtu: 1300,
        transport_route_mtu: 0,
        outer_egress_ifindex: 0,
    };
    let alias_res = super::session_glue::alias_reverse_return_resolution(
        &fwd,
        &metadata,
        false,
        wrong_side_fallback,
    );
    assert_eq!(alias_res.disposition, ForwardingDisposition::FabricRedirect);
    assert_eq!(
        alias_res.route_mtu, 0,
        "alias reverse return must not stamp wrong-side fallback MTU"
    );
    assert_eq!(alias_res.transport_route_mtu, 0);

    // 2) ClusterTerminalHAInactive -> DiscardRoute retains sibling route_mtu, clears transport_route_mtu.
    let ha_local_active = ha_split(true, true);
    let terminal = ForwardingResolution {
        disposition: ForwardingDisposition::ClusterTerminalHAInactive,
        local_ifindex: 0,
        egress_ifindex: 0,
        tx_ifindex: 0,
        tunnel_endpoint_id: 0,
        next_hop: None,
        neighbor_mac: None,
        src_mac: None,
        tx_vlan_id: 0,
        source_ifindex: WAN_IF,
        route_mtu: 1350,
        transport_route_mtu: 99,
        outer_egress_ifindex: 0,
    };
    let demoted_discard = enforce_ha_resolution_snapshot(&fwd, &ha_local_active, 123, terminal);
    assert_eq!(demoted_discard.disposition, ForwardingDisposition::DiscardRoute);
    assert_eq!(
        demoted_discard.route_mtu, 1350,
        "ClusterTerminalHAInactive -> DiscardRoute must retain sibling route_mtu for #16216 rescue"
    );
    assert_eq!(demoted_discard.transport_route_mtu, 0);

    // 3) restamp_embedded_fabric_redirect fail-closed HAInactive zeroes packed peer flags.
    let mut no_fabric_fwd = fwd.clone();
    no_fabric_fwd.fabrics.clear();
    let mut stamped = resolve_zone_encoded_fabric_redirect_by_id(&fwd, TEST_LAN_ZONE_ID)
        .expect("fabric redirect");
    stamped.apply_fabric_redirect_peer_mtu(FabricRedirectPeerMtu {
        mtu: 1376,
        uses_native_tunnel: true,
        sub1280_v4_outer_tunnel: true,
        is_nat64: true,
    });
    let (_, meta) = build_v4_udp_frame(CLIENT_V4, SERVER_V4, 51200, 5201, 100, true);
    let failed_closed = super::poll_descriptor::restamp_embedded_fabric_redirect(
        &no_fabric_fwd,
        meta,
        stamped,
        TEST_LAN_ZONE_ID,
    );
    assert_eq!(failed_closed.disposition, ForwardingDisposition::HAInactive);
    assert_eq!(failed_closed.route_mtu, 0);
    assert_eq!(
        failed_closed.transport_route_mtu, 0,
        "fail-closed HAInactive must never retain packed FabricRedirect peer flags"
    );
}
