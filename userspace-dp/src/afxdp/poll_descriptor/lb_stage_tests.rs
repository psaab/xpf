use super::*;
use crate::lb::{LbBackendConfig, LbEngine, LbProgram, LbVipConfig, MAGLEV_M, PROTO_TCP};
use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};

struct LbStageHarness {
    forwarding: ForwardingState,
    ha_state: BTreeMap<i32, HAGroupRuntime>,
    fresh_active_rgs: crate::afxdp::types::ForwardingActiveRgs,
    dynamic_neighbors: Arc<ShardedNeighborMap>,
    shared_sessions: Arc<crate::afxdp::shared_ops::ShardedSharedSessions>,
    shared_nat_sessions: Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    shared_forward_wire_sessions: Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    shared_owner_rg_indexes: Arc<SharedSessionOwnerRgIndexes>,
    ike_exchanges: Arc<crate::afxdp::IkeExchangeTable>,
    pptp_control: Arc<crate::session::pptp_control::PptpControlInbox>,
    ident: BindingIdentity,
    binding_lookup: WorkerBindingLookup,
    mirror_targets: MirrorTargetMap,
    local_tunnel_deliveries: Arc<arc_swap::ArcSwap<BTreeMap<i32, LocalTunnelDelivery>>>,
    recent_exceptions: Arc<Mutex<ExceptionEventRing>>,
    last_resolution: Arc<Mutex<Option<ResolutionEvent>>>,
    peer_worker_commands: Vec<Arc<WorkerCommandQueue>>,
    rg_epochs: Arc<[AtomicU32; MAX_RG_EPOCHS]>,
}

impl LbStageHarness {
    fn new(lb: Arc<LbEngine>, active_rg1: bool, with_neighbor: bool) -> Self {
        let mut forwarding = ForwardingState::default();
        forwarding.lb = Some(lb);
        let ingress_ifindex = 10;
        let egress_ifindex = 20;
        let ingress_mac = [0x02, 0x10, 0x00, 0x00, 0x00, 0x01];
        let egress_mac = [0x02, 0x20, 0x00, 0x00, 0x00, 0x01];
        let backend_ip = Ipv4Addr::new(10, 0, 1, 11);
        let backend_mac = [0x02, 0xbe, 0x00, 0x00, 0x00, 0x11];

        forwarding.egress.insert(
            ingress_ifindex,
            EgressInterface {
                bind_ifindex: ingress_ifindex,
                vlan_id: 0,
                mtu: 1500,
                src_mac: ingress_mac,
                zone_id: 1,
                redundancy_group: 0,
                primary_v4: Some(Ipv4Addr::new(192, 0, 2, 1)),
                primary_v6: None,
            },
        );
        forwarding.egress.insert(
            egress_ifindex,
            EgressInterface {
                bind_ifindex: egress_ifindex,
                vlan_id: 200, // cross-VLAN egress tag!
                mtu: 1500,
                src_mac: egress_mac,
                zone_id: 2,
                redundancy_group: 0,
                primary_v4: Some(Ipv4Addr::new(10, 0, 1, 1)),
                primary_v6: None,
            },
        );
        forwarding
            .ifindex_to_name
            .insert(ingress_ifindex, "ge-0/0/0".into());
        forwarding
            .ifindex_to_name
            .insert(egress_ifindex, "ge-0/0/1.200".into());
        forwarding.ifindex_to_zone_id.insert(ingress_ifindex, 1);
        forwarding.ifindex_to_zone_id.insert(egress_ifindex, 2);
        forwarding.zone_id_to_name.insert(1, "untrust".into());
        forwarding.zone_id_to_name.insert(2, "dmz".into());
        forwarding.zone_name_to_id.insert("untrust".into(), 1);
        forwarding.zone_name_to_id.insert("dmz".into(), 2);
        forwarding.policy = crate::policy::parse_policy_state(
            "deny",
            &[crate::protocol::PolicyRuleSnapshot {
                rule_id: "1".into(),
                policy_id: 1,
                name: "allow-vip".into(),
                from_zone: "untrust".into(),
                to_zone: "dmz".into(),
                action: "permit".into(),
                ..Default::default()
            }],
            &forwarding.zone_name_to_id,
        );
        forwarding.connected_v4.push(ConnectedRouteV4 {
            prefix: PrefixV4::from_net(ipnet::Ipv4Net::new(Ipv4Addr::new(10, 0, 1, 0), 24).unwrap()),
            host: Ipv4Addr::new(10, 0, 1, 1),
            ifindex: egress_ifindex,
            tunnel_endpoint_id: 0,
            table: "inet.0".into(),
        });
        if with_neighbor {
            forwarding.neighbors.insert(
                (egress_ifindex, IpAddr::V4(backend_ip)),
                NeighborEntry { mac: backend_mac },
            );
        }

        let mut ha_map = BTreeMap::new();
        ha_map.insert(
            1,
            HAGroupRuntime {
                active: active_rg1,
                watchdog_timestamp: 100,
                lease: if active_rg1 {
                    HAGroupRuntime::active_lease_until(100, 100)
                } else {
                    HAForwardingLease::Inactive
                },
            },
        );
        let mut fresh_active_rgs = crate::afxdp::types::ForwardingActiveRgs::new();
        if active_rg1 {
            fresh_active_rgs.insert(1);
        }
        let ident = BindingIdentity {
            slot: 0,
            queue_id: 0,
            worker_id: 0,
            interface: Arc::<str>::from("ge-0/0/0"),
            ifindex: ingress_ifindex,
        };
        let rg_epochs = Arc::new(std::array::from_fn(|_| AtomicU32::new(1)));
        Self {
            forwarding,
            ha_state: ha_map,
            fresh_active_rgs,
            dynamic_neighbors: Arc::new(ShardedNeighborMap::default()),
            shared_sessions: Arc::new(crate::afxdp::shared_ops::ShardedSharedSessions::new()),
            shared_nat_sessions: Arc::new(Mutex::new(FastMap::default())),
            shared_forward_wire_sessions: Arc::new(Mutex::new(FastMap::default())),
            shared_owner_rg_indexes: Arc::new(SharedSessionOwnerRgIndexes::default()),
            ike_exchanges: Arc::new(crate::afxdp::IkeExchangeTable::new()),
            pptp_control: Arc::new(crate::session::pptp_control::PptpControlInbox::default()),
            ident,
            binding_lookup: WorkerBindingLookup::default(),
            mirror_targets: MirrorTargetMap::default(),
            local_tunnel_deliveries: Arc::new(arc_swap::ArcSwap::from_pointee(BTreeMap::new())),
            recent_exceptions: Arc::new(Mutex::new(ExceptionEventRing::default())),
            last_resolution: Arc::new(Mutex::new(None)),
            peer_worker_commands: Vec::new(),
            rg_epochs,
        }
    }

    fn ctx(&self) -> WorkerContext<'_> {
        WorkerContext {
            pptp_control: &self.pptp_control,
            ident: &self.ident,
            binding_lookup: &self.binding_lookup,
            mirror_targets: &self.mirror_targets,
            forwarding: &self.forwarding,
            ha_state: &self.ha_state,
            forwarding_active_rgs: &self.fresh_active_rgs,
            dynamic_neighbors: &self.dynamic_neighbors,
            neighbor_resolver: None,
            shared_sessions: &self.shared_sessions,
            shared_nat_sessions: &self.shared_nat_sessions,
            shared_forward_wire_sessions: &self.shared_forward_wire_sessions,
            shared_owner_rg_indexes: &self.shared_owner_rg_indexes,
            ike_exchanges: &self.ike_exchanges,
            slow_path: None,
            event_stream: None,
            local_tunnel_deliveries: &self.local_tunnel_deliveries,
            recent_exceptions: &self.recent_exceptions,
            last_resolution: &self.last_resolution,
            peer_worker_commands: &self.peer_worker_commands,
            worker_commands_by_id: crate::afxdp::empty_worker_commands_by_id(),
            rg_epochs: &self.rg_epochs,
            cold_path_sample_mask: 0xff,
        }
    }
}

fn build_tcp_v4_pkt(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    sport: u16,
    dport: u16,
    ttl: u8,
    payload_len: usize,
) -> (Vec<u8>, UserspaceDpMeta, SessionFlow) {
    let total_len = (20 + 20 + payload_len) as u16;
    let mut frame = vec![0u8; 14 + total_len as usize];
    frame[0..6].copy_from_slice(&[0x02, 0x10, 0x00, 0x00, 0x00, 0x01]);
    frame[6..12].copy_from_slice(&[0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee]);
    frame[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    frame[14] = 0x45;
    frame[16..18].copy_from_slice(&total_len.to_be_bytes());
    frame[20] = 0x40; // DF
    frame[22] = ttl;
    frame[23] = PROTO_TCP;
    frame[26..30].copy_from_slice(&src.octets());
    frame[30..34].copy_from_slice(&dst.octets());
    let ip_csum = crate::lb::packet::ipv4_header_checksum(&frame[14..34]);
    frame[24..26].copy_from_slice(&ip_csum.to_be_bytes());
    frame[34..36].copy_from_slice(&sport.to_be_bytes());
    frame[36..38].copy_from_slice(&dport.to_be_bytes());
    frame[46] = 0x50;
    frame[47] = 0x02; // SYN

    let meta = UserspaceDpMeta {
        magic: USERSPACE_META_MAGIC,
        version: USERSPACE_META_VERSION,
        length: std::mem::size_of::<UserspaceDpMeta>() as u16,
        ingress_ifindex: 10,
        l3_offset: 14,
        l4_offset: 34,
        pkt_len: frame.len() as u16,
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        tcp_flags: 0x02,
        ..UserspaceDpMeta::default()
    };
    let flow = SessionFlow {
        src_ip: IpAddr::V4(src),
        dst_ip: IpAddr::V4(dst),
        forward_key: SessionKey {
            addr_family: libc::AF_INET as u8,
            protocol: PROTO_TCP,
            src_ip: IpAddr::V4(src),
            dst_ip: IpAddr::V4(dst),
            src_port: sport,
            dst_port: dport,
            discriminator: Default::default(),
            routing_domain: 0,
        },
    };
    (frame, meta, flow)
}

fn dnat_engine(rg: i32, mode: LbMode) -> Arc<LbEngine> {
    let lb = Arc::new(LbEngine::new());
    lb.update_program(LbProgram {
        vips: vec![LbVipConfig {
            name: "vip-stage".into(),
            addr: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)),
            proto: PROTO_TCP,
            port: 443,
            mode,
            encap_source: (mode == LbMode::DsrEncap)
                .then_some(IpAddr::V4(Ipv4Addr::new(10, 0, 1, 1))),
            snat_source: None,
            redundancy_group: rg,
            backends: vec![LbBackendConfig {
                addr: IpAddr::V4(Ipv4Addr::new(10, 0, 1, 11)),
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

#[test]
fn lb_stage_standby_rg_drops_cleanly_without_mutating_state() {
    let lb = dnat_engine(1, LbMode::Dnat);
    let h = LbStageHarness::new(lb.clone(), false, true);
    let (raw, meta, flow) = build_tcp_v4_pkt(
        Ipv4Addr::new(192, 0, 2, 50),
        Ipv4Addr::new(198, 51, 100, 10),
        44000,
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
    let desc = XdpDesc {
        addr: 4096,
        len: raw.len() as u32,
        options: 0,
    };

    let consumed = stage_lb_intercept(
        &mut fc,
        &mut scratch,
        &mut budget,
        &mut throttle,
        &mut tx_pipe,
        0,
        0,
        desc,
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
    );
    assert!(consumed, "standby RG VIP hit must be dropped, not fall through to local RST");
    assert!(scratch.scratch_forwards.is_empty());
    assert_eq!(scratch.scratch_recycle, vec![4096]);
    assert_eq!(lb.dnat_store().active_count(), 0, "standby must not pollute DNAT store");
    assert_eq!(lb.stats().vips[0].backends[0].packets, 0, "standby must not increment counters");
}

#[test]
fn lb_stage_missing_neighbor_drops_without_mutating_state_or_transmitting() {
    let lb = dnat_engine(1, LbMode::Dnat);
    let h = LbStageHarness::new(lb.clone(), true, false); // no neighbor MAC!
    let (raw, meta, flow) = build_tcp_v4_pkt(
        Ipv4Addr::new(192, 0, 2, 50),
        Ipv4Addr::new(198, 51, 100, 10),
        44001,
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
    let desc = XdpDesc {
        addr: 8192,
        len: raw.len() as u32,
        options: 0,
    };

    let consumed = stage_lb_intercept(
        &mut fc,
        &mut scratch,
        &mut budget,
        &mut throttle,
        &mut tx_pipe,
        0,
        0,
        desc,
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
    );
    assert!(consumed);
    assert!(scratch.scratch_forwards.is_empty(), "must never emit frame with missing neighbor MAC");
    assert_eq!(scratch.scratch_recycle, vec![8192]);
    assert_eq!(lb.dnat_store().active_count(), 0);
    assert_eq!(lb.stats().vips[0].backends[0].packets, 0);
}

#[test]
fn lb_stage_martian_source_rejected_and_cross_vlan_decap_owned_and_mtu_ptb_work() {
    let lb = dnat_engine(1, LbMode::Dnat);
    let h = LbStageHarness::new(lb.clone(), true, true);
    let mut fc = WorkerLbFlowCache::default();
    let mut scratch = WorkerScratch::pre_sized(64);
    let mut budget = NeighborProbeBudget::new();
    let mut throttle = FastMap::default();
    let mut tx_pipe = crate::afxdp::worker::WorkerTxPipeline::empty_for_test();
    let mut counters = BatchCounters::default();
    let batch_ha = BatchHaTable::from_map(&h.ha_state);

    // 1. Martian source (127.0.0.1) is never LB-intercepted.
    let (mraw, mmeta, mflow) = build_tcp_v4_pkt(
        Ipv4Addr::new(127, 0, 0, 1),
        Ipv4Addr::new(198, 51, 100, 10),
        44002,
        443,
        64,
        0,
    );
    let mut owned = None;
    let mut overlap = None;
    assert!(!stage_lb_intercept(
        &mut fc,
        &mut scratch,
        &mut budget,
        &mut throttle,
        &mut tx_pipe,
        0,
        0,
        XdpDesc { addr: 4096, len: mraw.len() as u32, options: 0 },
        &mraw,
        &mut owned,
        &mut overlap,
        mmeta,
        &mflow,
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

    // 2. Active RG + tunnel-decapped inner frame -> cross-VLAN tag 200 + PrebuiltTransitIngress::Owned!
    let (raw, meta, flow) = build_tcp_v4_pkt(
        Ipv4Addr::new(192, 0, 2, 50),
        Ipv4Addr::new(198, 51, 100, 10),
        44003,
        443,
        64,
        8,
    );
    let mut owned_inner = Some(raw.clone());
    let mut overlap = None;
    assert!(stage_lb_intercept(
        &mut fc,
        &mut scratch,
        &mut budget,
        &mut throttle,
        &mut tx_pipe,
        0,
        0,
        XdpDesc { addr: 12288, len: raw.len() as u32, options: 0 },
        &raw,
        &mut owned_inner,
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
    assert!(owned_inner.is_none(), "owned inner frame must be moved into PrebuiltTransitIngress::Owned");
    assert_eq!(scratch.scratch_forwards.len(), 1);
    match &scratch.scratch_forwards[0].frame {
        PendingForwardFrame::PrebuiltTransit { frame, ingress_source, .. } => {
            assert!(matches!(ingress_source, PrebuiltTransitIngress::Owned(_)));
            // Egress interface 20 has VLAN 200 -> 802.1Q tag MUST be inserted!
            assert_eq!(&frame.buf[12..16], &[0x81, 0x00, 0x00, 200]);
            assert_eq!(&frame.buf[16..18], &[0x08, 0x00]);
            // Backend MAC + egress src MAC written:
            assert_eq!(&frame.buf[0..6], &[0x02, 0xbe, 0x00, 0x00, 0x00, 0x11]);
            assert_eq!(&frame.buf[6..12], &[0x02, 0x20, 0x00, 0x00, 0x00, 0x01]);
        }
        _ => panic!("expected PrebuiltTransit"),
    }

    // 3. DSR-Encap MTU exceeded emits ICMPv4 Fragmentation Needed (Type 3 Code 4)!
    let lb_encap = dnat_engine(1, LbMode::DsrEncap);
    let h_encap = LbStageHarness::new(lb_encap, true, true);
    let (big_raw, big_meta, big_flow) = build_tcp_v4_pkt(
        Ipv4Addr::new(192, 0, 2, 50),
        Ipv4Addr::new(198, 51, 100, 10),
        44004,
        443,
        64,
        1450, // 20 + 20 + 1450 = 1490 inner -> +20 outer = 1510 > 1500 MTU!
    );
    scratch.scratch_forwards.clear();
    scratch.scratch_recycle.clear();
    let mut owned = None;
    let mut overlap = None;
    let batch_ha2 = BatchHaTable::from_map(&h_encap.ha_state);
    assert!(stage_lb_intercept(
        &mut fc,
        &mut scratch,
        &mut budget,
        &mut throttle,
        &mut tx_pipe,
        0,
        0,
        XdpDesc { addr: 16384, len: big_raw.len() as u32, options: 0 },
        &big_raw,
        &mut owned,
        &mut overlap,
        big_meta,
        &big_flow,
        None,
        None,
        false,
        None,
        3_000_000,
        100,
        &batch_ha2,
        &mut counters,
        &h_encap.ctx(),
    ));
    assert_eq!(scratch.scratch_forwards.len(), 1, "MTU exceeded must emit ICMP Frag Needed");
    match &scratch.scratch_forwards[0].frame {
        PendingForwardFrame::Prebuilt(buf) => {
            assert_eq!(buf.buf[14 + 9], 1, "ICMPv4 protocol");
            assert_eq!(buf.buf[14 + 20], 3, "ICMP Destination Unreachable");
            assert_eq!(buf.buf[14 + 21], 4, "ICMP Fragmentation Needed");
            let reported_mtu = u16::from_be_bytes([buf.buf[14 + 26], buf.buf[14 + 27]]);
            assert_eq!(reported_mtu, 1480, "next-hop MTU = 1500 - 20 outer IPv4");
        }
        _ => panic!("expected Prebuilt ICMP PTB"),
    }
}

#[path = "lb_stage_regressions_tests.rs"]
mod regressions;
