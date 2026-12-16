//! #20227: WireGuard transit to a peer reached over a non-default underlay must
//! forward when the endpoint/source RG and peer-underlay RG are active on this
//! node, even when the transport table's unrelated default-route RG is active on
//! the peer node.

use super::test_fixtures::{nat_snapshot_with_fabric, v5, wg_outer_mtu_snapshot};
use super::tests_split_rg_failback_18531::rg;
use super::tests_support::*;
use super::*;
use crate::{InterfaceAddressSnapshot, InterfaceSnapshot, NeighborSnapshot};

const CLIENT: Ipv4Addr = Ipv4Addr::new(10, 0, 61, 102);
const INNER_DST: Ipv4Addr = Ipv4Addr::new(10, 123, 0, 9);
const PEER_ENDPOINT: Ipv4Addr = Ipv4Addr::new(10, 66, 0, 50);
const LAN_UNIT: i32 = 24;
const PEER_UNIT: i32 = 26;
const FABRIC_PARENT: i32 = 21;
const WG_LOGICAL: i32 = 400;
const SYN: u8 = crate::tcp_flags::TCP_SYN;
const ACK: u8 = crate::tcp_flags::TCP_ACK;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Arrival {
    Direct,
    FabricLink,
}

fn address(cidr: &str) -> InterfaceAddressSnapshot {
    InterfaceAddressSnapshot {
        family: "inet".into(),
        address: cidr.into(),
        ..Default::default()
    }
}

/// Build the split-RG topology:
/// - Default route `0.0.0.0/0` via `172.16.80.1` on WAN1 (`reth0.80`, RG1).
/// - Peer underlay `10.66.0.0/24` on `reth3.0` (`PEER_UNIT`, RG3).
/// - WireGuard endpoint/source owned by `endpoint_rg` (3 for the decisive cell,
///   1 for the source-fencing negative control).
fn forwarding_with_endpoint_rg(endpoint_rg: i32) -> ForwardingState {
    let mut snapshot = nat_snapshot_with_fabric();
    snapshot.default_policy = "permit".into();
    snapshot.interfaces.push(InterfaceSnapshot {
        name: "wg0.0".into(),
        zone: "wan".into(),
        linux_name: "wg0".into(),
        ifindex: WG_LOGICAL,
        mtu: 1420,
        redundancy_group: endpoint_rg,
        tunnel: true,
        addresses: vec![address("10.123.0.1/24")],
        ..Default::default()
    });
    snapshot.interfaces.push(InterfaceSnapshot {
        name: "reth3.0".into(),
        zone: "lan".into(),
        linux_name: "ge-0-0-3".into(),
        ifindex: PEER_UNIT,
        mtu: 1500,
        redundancy_group: 3,
        connected_rg_peer_owned: true,
        hardware_addr: "02:bf:72:03:00:01".into(),
        addresses: vec![address("10.66.0.1/24")],
        ..Default::default()
    });
    snapshot.neighbors.push(NeighborSnapshot {
        interface: "ge-0-0-3".into(),
        ifindex: PEER_UNIT,
        family: "inet".into(),
        ip: PEER_ENDPOINT.to_string(),
        mac: "02:00:20:22:70:50".into(),
        state: "reachable".into(),
        router: false,
        link_local: false,
        ..Default::default()
    });
    let mut endpoint = wg_outer_mtu_snapshot().tunnel_endpoints.remove(0);
    endpoint.zone = "wan".into();
    endpoint.redundancy_group = endpoint_rg;
    if endpoint_rg == 3 {
        endpoint.source = "10.66.0.1".into();
    }
    endpoint.wg_peers[0].wg_endpoint = format!("{PEER_ENDPOINT}:51820");
    snapshot.tunnel_endpoints = vec![endpoint];
    build_forwarding_state(&v5(snapshot))
}

fn ha(rg1_active: bool, rg3_active: bool) -> BTreeMap<i32, HAGroupRuntime> {
    let now_secs = monotonic_nanos() / 1_000_000_000;
    BTreeMap::from([
        (1, rg(rg1_active, now_secs)),
        (2, rg(true, now_secs)),
        (3, rg(rg3_active, now_secs)),
    ])
}

fn binding_for(arrival: Arrival) -> BindingWorker {
    let (ingress, name) = match arrival {
        Arrival::Direct => (LAN_UNIT, "reth1.0"),
        Arrival::FabricLink => (FABRIC_PARENT, "ge-0-0-0"),
    };
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, ingress, 0);
    binding.interface = Arc::<str>::from(name);
    binding
}

fn send(
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    binding: &mut BindingWorker,
    sessions: &mut SessionTable,
    arrival: Arrival,
    tcp_flags: u8,
) -> Vec<(ForwardingDisposition, i32)> {
    let dst_mac = match arrival {
        Arrival::Direct => TEST_LAN_MAC,
        Arrival::FabricLink => [0x02, 0xbf, 0x72, 0xff, 0x00, 0x01],
    };
    let mut frame = build_txn_tcp_syn_frame_v4(CLIENT, INNER_DST, 40000, 5201, tcp_flags, dst_mac);
    if arrival == Arrival::FabricLink {
        let [_, _, hi, lo] = forwarding.zone_name_to_id["lan"].to_be_bytes();
        frame[6..12].copy_from_slice(&[0x02, 0xbf, 0x72, FABRIC_ZONE_MAC_MAGIC, hi, lo]);
    }
    let ingress = match arrival {
        Arrival::Direct => LAN_UNIT,
        Arrival::FabricLink => FABRIC_PARENT,
    };
    let mut meta = txn_meta_v4(ingress as u32, tcp_flags, frame.len() as u16);
    meta.flow_src_addr[..4].copy_from_slice(&CLIENT.octets());
    meta.flow_dst_addr[..4].copy_from_slice(&INNER_DST.octets());
    meta.flow_src_port = 40000;
    meta.flow_dst_port = 5201;
    binding.scratch.scratch_forwards.clear();
    let (_batch, _dbg, _exceptions) = txn_run_descriptor_capturing_exceptions(
        binding, sessions, forwarding, ha_state, &frame, meta,
    );
    binding
        .scratch
        .scratch_forwards
        .iter()
        .map(|forward| {
            (
                forward.decision.resolution.disposition,
                forward.target_ifindex,
            )
        })
        .collect()
}

/// #20227 decisive fail-on-revert test:
/// Endpoint/source AND selected peer underlay are both on RG3 while the
/// transport default route is on RG1.
/// - On the node with `rg1=inactive, rg3=active`: direct AND fabric-link
///   arrivals MUST forward on `PEER_UNIT` (not blackhole as HAInactive!).
/// - On the complementary node with `rg1=active, rg3=inactive`: direct arrival
///   MUST FabricRedirect to `FABRIC_PARENT` and fabric-link arrival MUST send
///   nothing (anti-loop).
#[test]
fn wg_transit_nondefault_underlay_forwards_when_peer_rg_active_and_default_rg_inactive_20227() {
    let forwarding = forwarding_with_endpoint_rg(3);

    // Node owning RG3 (while default-route RG1 is inactive): direct SYN + ACK forward on PEER_UNIT.
    {
        let ha_rg3_owner = ha(false, true);
        let mut binding = binding_for(Arrival::Direct);
        let mut sessions = SessionTable::new();
        assert_eq!(
            send(
                &forwarding,
                &ha_rg3_owner,
                &mut binding,
                &mut sessions,
                Arrival::Direct,
                SYN,
            ),
            vec![(ForwardingDisposition::ForwardCandidate, PEER_UNIT)],
            "RG3-active / RG1-inactive owner must forward WG transit on PEER_UNIT (#20227)"
        );
        assert_eq!(
            send(
                &forwarding,
                &ha_rg3_owner,
                &mut binding,
                &mut sessions,
                Arrival::Direct,
                ACK,
            ),
            vec![(ForwardingDisposition::ForwardCandidate, PEER_UNIT)],
            "established WG transit ACK must continue forwarding on PEER_UNIT (#20227)"
        );
    }

    // Node owning RG3: fabric-link arrival also forwards on PEER_UNIT.
    {
        let ha_rg3_owner = ha(false, true);
        let mut binding = binding_for(Arrival::FabricLink);
        let mut sessions = SessionTable::new();
        assert_eq!(
            send(
                &forwarding,
                &ha_rg3_owner,
                &mut binding,
                &mut sessions,
                Arrival::FabricLink,
                SYN,
            ),
            vec![(ForwardingDisposition::ForwardCandidate, PEER_UNIT)],
            "fabric arrival on RG3 owner must forward on PEER_UNIT (#20227)"
        );
    }

    // Complementary node (`rg1=active, rg3=inactive`): direct crosses fabric, fabric drops.
    {
        let ha_rg1_owner = ha(true, false);
        let mut direct_binding = binding_for(Arrival::Direct);
        let mut direct_sessions = SessionTable::new();
        assert_eq!(
            send(
                &forwarding,
                &ha_rg1_owner,
                &mut direct_binding,
                &mut direct_sessions,
                Arrival::Direct,
                SYN,
            ),
            vec![(ForwardingDisposition::FabricRedirect, FABRIC_PARENT)],
            "RG3-inactive node must redirect direct WG transit across fabric (#20227)"
        );

        let mut fabric_binding = binding_for(Arrival::FabricLink);
        let mut fabric_sessions = SessionTable::new();
        assert!(
            send(
                &forwarding,
                &ha_rg1_owner,
                &mut fabric_binding,
                &mut fabric_sessions,
                Arrival::FabricLink,
                SYN,
            )
            .is_empty(),
            "RG3-inactive node must refuse fabric-link WG arrival (#20227)"
        );
    }
}

/// #20227 negative control: when the WireGuard endpoint/source itself is owned
/// by RG1 (`rg1=inactive, rg3=active`), source RG fencing MUST still reject the
/// packet even though the selected peer underlay is on active RG3.
#[test]
fn wg_transit_rg1_source_stays_fenced_when_rg1_inactive_even_with_active_rg3_peer_20227() {
    let forwarding = forwarding_with_endpoint_rg(1);
    let ha_rg1_inactive = ha(false, true);

    let mut direct_binding = binding_for(Arrival::Direct);
    let mut direct_sessions = SessionTable::new();
    assert_eq!(
        send(
            &forwarding,
            &ha_rg1_inactive,
            &mut direct_binding,
            &mut direct_sessions,
            Arrival::Direct,
            SYN,
        ),
        vec![(ForwardingDisposition::FabricRedirect, FABRIC_PARENT)],
        "RG1-owned WG endpoint must stay fenced when RG1 is inactive (#20227)"
    );

    let mut fabric_binding = binding_for(Arrival::FabricLink);
    let mut fabric_sessions = SessionTable::new();
    assert!(
        send(
            &forwarding,
            &ha_rg1_inactive,
            &mut fabric_binding,
            &mut fabric_sessions,
            Arrival::FabricLink,
            SYN,
        )
        .is_empty(),
        "RG1-owned WG endpoint must refuse fabric arrival when RG1 is inactive (#20227)"
    );
}

/// #20227 fail-closed guard: when ALL configured peers on a WG endpoint map to
/// inactive or unresolved (-1) outer RGs, the `None` arm in BOTH
/// `enforce_ha_resolution_snapshot` (`ha.rs`) AND `fabric_adoption_gate_for_wire`
/// (`shared_ops/lookup.rs`) MUST fail closed instead of deferring to `Some(0)`.
#[test]
fn wg_all_inactive_or_unresolved_peers_fail_closed_in_ha_and_fabric_adoption_20227() {
    let mut forwarding = forwarding_with_endpoint_rg(3);
    let now_secs = monotonic_nanos() / 1_000_000_000;

    // Case 1: Endpoint is on active RG1, ONLY configured peer is on inactive RG3.
    // `lookup_forwarding_resolution` yields `next_hop` = transport default gateway
    // (not in `wireguard_peer_outer_egress_rgs`), hitting the `None` arm in ha.rs.
    let mut fwd_all_inactive = forwarding_with_endpoint_rg(1);
    let base_res = crate::afxdp::forwarding::lookup_forwarding_resolution(
        &fwd_all_inactive,
        IpAddr::V4(INNER_DST),
    )
    .resolution;
    assert_eq!(base_res.disposition, ForwardingDisposition::ForwardCandidate);
    let ha_rg1_only = ha(true, false);
    let res_inactive = crate::afxdp::forwarding::enforce_ha_resolution_snapshot(
        &fwd_all_inactive,
        &ha_rg1_only,
        now_secs,
        base_res,
    );
    assert_eq!(
        res_inactive.disposition,
        ForwardingDisposition::HAInactive,
        "when all indexed WG peers use inactive outer RGs, enforce_ha_resolution_snapshot must fail closed"
    );

    // Case 2: All indexed peers carry unresolved (-1) outer RG.
    for rg_val in fwd_all_inactive.wireguard_peer_outer_egress_rgs.values_mut() {
        *rg_val = -1;
    }
    let res_unresolved = crate::afxdp::forwarding::enforce_ha_resolution_snapshot(
        &fwd_all_inactive,
        &ha_rg1_only,
        now_secs,
        base_res,
    );
    assert_eq!(
        res_unresolved.disposition,
        ForwardingDisposition::HAInactive,
        "when all indexed WG peers have unresolved (-1) outer RG, enforce_ha_resolution_snapshot must fail closed"
    );

    // Case 3: fabric_adoption_gate_for_wire mirrors ha.rs:
    //  - adopts when endpoint is RG3 active AND a configured peer uses active RG3
    //    (even though transport default gateway is on inactive RG1);
    //  - declines when all configured peers have unresolved (-1) RGs.
    let ha_rg3_active = ha(false, true);
    let mut direct_binding = binding_for(Arrival::Direct);
    let mut sessions = SessionTable::new();
    let syn_out = send(
        &forwarding,
        &ha_rg3_active,
        &mut direct_binding,
        &mut sessions,
        Arrival::Direct,
        SYN,
    );
    assert_eq!(
        syn_out,
        vec![(ForwardingDisposition::ForwardCandidate, PEER_UNIT)]
    );
    let key = SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        src_ip: IpAddr::V4(CLIENT),
        dst_ip: IpAddr::V4(INNER_DST),
        src_port: 40000,
        dst_port: 5201,
        routing_domain: 0,
        discriminator: Default::default(),
    };
    // Promote the installed forward session into an Established local-serving
    // entry so `adoption_candidate_for_wire` qualifies and exercises the WG
    // outer-RG arm of `fabric_adoption_gate_for_wire`.
    let mut seed: Option<(SessionDecision, SessionMetadata)> = None;
    sessions.iter_with_origin(|k, d, m, _| {
        if *k == key && !m.is_reverse {
            seed = Some((d, m.clone()));
        }
    });
    let (seed_decision, seed_meta) = seed.expect("forward WG session must be installed");
    let now_ns = monotonic_nanos();
    let mut est_sessions = SessionTable::new();
    assert!(est_sessions.install_with_protocol_with_origin(
        key.clone(),
        seed_decision,
        seed_meta,
        SessionOrigin::WorkerLocalImport,
        now_ns,
        PROTO_TCP,
        0x18,
    ));
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::new());
    let shared_sessions = Arc::new(ShardedSharedSessions::new());
    let shared_forward_wire_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_owner_rg_indexes = SharedSessionOwnerRgIndexes::default();
    assert!(
        crate::afxdp::shared_ops::fabric_adoption_established_for_wire(
            &est_sessions,
            &shared_sessions,
            &shared_forward_wire_sessions,
            &shared_owner_rg_indexes,
            &key,
            now_ns,
        ),
        "premise: Established local-serving WG session must qualify for adoption"
    );
    let active_rgs = crate::afxdp::ForwardingActiveRgs::from([3]);
    assert!(
        crate::afxdp::shared_ops::fabric_adoption_gate_for_wire(
            &forwarding,
            &ha_rg3_active,
            &active_rgs,
            now_secs,
            &est_sessions,
            &shared_sessions,
            &shared_forward_wire_sessions,
            &shared_owner_rg_indexes,
            &key,
            now_ns,
            &dynamic_neighbors,
        ),
        "fabric_adoption_gate_for_wire must mirror ha.rs and adopt active RG3 WG peer despite inactive RG1 default route"
    );

    for rg_val in forwarding.wireguard_peer_outer_egress_rgs.values_mut() {
        *rg_val = -1;
    }
    assert!(
        !crate::afxdp::shared_ops::fabric_adoption_gate_for_wire(
            &forwarding,
            &ha_rg3_active,
            &active_rgs,
            now_secs,
            &est_sessions,
            &shared_sessions,
            &shared_forward_wire_sessions,
            &shared_owner_rg_indexes,
            &key,
            now_ns,
            &dynamic_neighbors,
        ),
        "fabric_adoption_gate_for_wire must decline when all configured WG peers have unresolved (-1) RGs"
    );
}
