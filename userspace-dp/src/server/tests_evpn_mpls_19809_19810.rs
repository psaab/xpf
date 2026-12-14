//! Control-socket handler dispatch tests for `#19809` (`export_local_fdb`)
//! and `#19810` (`sync_mpls_routes`).
//! Kept in a dedicated module whose path is free of debug-leg `FAMILY_TOKENS`.

use super::{ServerState, SocketMode, handle_stream};
use crate::afxdp::{Coordinator, monotonic_nanos};
use crate::l2::vxlan::VXLAN_DEFAULT_PORT;
use crate::protocol::{
    BridgeDomainSnapshot, BridgeMemberSnapshot, BridgeVxlanSnapshot, ConfigSnapshot,
    ControlRequest, ControlResponse, InterfaceAddressSnapshot, InterfaceSnapshot,
    MplsConfigSnapshot, MplsLabelRouteSnapshot, NeighborSnapshot, ProcessStatus, SnapshotSummary,
};
use std::io::{BufReader, Write};
use std::os::unix::net::UnixStream;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};

fn dispatch_control_verb_19809_19810(
    state: Arc<Mutex<ServerState>>,
    request: ControlRequest,
) -> ControlResponse {
    let sd = state.lock().expect("state").afxdp.session_domain().clone();
    let (mut client, server) = UnixStream::pair().expect("unix socket pair");
    let running = Arc::new(AtomicBool::new(true));
    let state_file = std::env::temp_dir()
        .join(format!(
            "xpf-evpn-mpls-handler-test-{}-{}.json",
            std::process::id(),
            monotonic_nanos()
        ))
        .to_string_lossy()
        .into_owned();
    let sf = state_file.clone();
    let handle = std::thread::spawn(move || {
        handle_stream(server, &sf, state, running, sd, SocketMode::Main)
    });
    serde_json::to_writer(&mut client, &request).expect("encode request");
    client.write_all(b"\n").expect("newline");
    let resp: ControlResponse =
        serde_json::from_reader(BufReader::new(client)).expect("decode response");
    handle
        .join()
        .expect("handler join")
        .expect("handler result");
    let _ = std::fs::remove_file(&state_file);
    resp
}

#[test]
fn handler_dispatch_export_local_fdb_and_sync_mpls_routes_19809_19810() {
    let snap = ConfigSnapshot {
        version: crate::protocol::CONFIG_SNAPSHOT_PROTOCOL_VERSION,
        generation: 1,
        summary: SnapshotSummary {
            interface_count: 1,
            ..Default::default()
        },
        interfaces: vec![InterfaceSnapshot {
            name: "ge-0/0/0.0".into(),
            linux_name: "eth0".into(),
            ifindex: 10,
            parent_ifindex: 10,
            mtu: 1500,
            hardware_addr: "02:00:00:00:00:10".into(),
            family_mpls: true,
            addresses: vec![InterfaceAddressSnapshot {
                family: "inet".into(),
                address: "10.0.0.1/24".into(),
                scope: 0,
                primary: true,
            }],
            ..Default::default()
        }],
        neighbors: vec![NeighborSnapshot {
            ifindex: 10,
            ip: "10.0.0.2".into(),
            mac: "02:00:00:00:00:20".into(),
            state: "reachable".into(),
            family: "inet".into(),
            ..Default::default()
        }],
        bridge_domains: vec![BridgeDomainSnapshot {
            name: "bd-evpn".into(),
            vlan_ids: vec![100],
            members: vec![BridgeMemberSnapshot {
                name: "ge-0/0/0.0".into(),
                ifindex: 10,
                bind_ifindex: 10,
                vlan_id: 100,
                mtu: 1500,
                link_up: Some(true),
                ..Default::default()
            }],
            vxlan: Some(BridgeVxlanSnapshot {
                vni: 10100,
                local_vtep: "10.255.0.1".into(),
                dst_port: VXLAN_DEFAULT_PORT,
                evpn_enabled: true,
                ..Default::default()
            }),
            ..Default::default()
        }],
        mpls: Some(MplsConfigSnapshot {
            enabled_interfaces: vec!["ge-0/0/0.0".into()],
            label_routes: vec![MplsLabelRouteSnapshot {
                in_label: 100,
                action: "swap".into(),
                out_labels: vec![200],
                next_hops: vec!["10.0.0.2".into()],
                egress_interfaces: vec!["ge-0/0/0.0".into()],
                source: "static".into(),
                ..Default::default()
            }],
            ..Default::default()
        }),
        ..Default::default()
    };

    let state = Arc::new(Mutex::new(ServerState {
        status: ProcessStatus::default(),
        snapshot: None,
        afxdp: Coordinator::new(),
        state_writer: Arc::new(crate::state_writer::StateWriter::new()),
        quarantined_after_panic: false,
        snapshot_policy_mismatch_total: 0,
    }));

    // 0. Install the snapshot through the real `apply_snapshot` handler and
    // materialize the disarmed forwarding state (as happens on same-plan refresh
    // or armed reconcile).
    let resp_apply = dispatch_control_verb_19809_19810(
        Arc::clone(&state),
        ControlRequest {
            request_type: "apply_snapshot".into(),
            snapshot: Some(snap.clone()),
            suppress_status: true,
            ..Default::default()
        },
    );
    assert!(resp_apply.ok, "apply_snapshot failed: {}", resp_apply.error);

    {
        let mut guard = state.lock().expect("state lock");
        guard
            .afxdp
            .refresh_runtime_snapshot_disarmed(&snap)
            .expect("refresh disarmed forwarding state");
        assert!(
            guard.afxdp.learn_local_l2_mac_for_test(
                "bd-evpn",
                [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01],
                10,
                100,
                0,
            ),
            "must learn local L2 MAC in bd-evpn"
        );
    }

    // 1. Dispatch `export_local_fdb` through server::handlers::handle_stream.
    let resp_evpn = dispatch_control_verb_19809_19810(
        Arc::clone(&state),
        ControlRequest {
            request_type: "export_local_fdb".into(),
            bridge_domain: Some("bd-evpn".into()),
            evpn_local_fdb_limit: 16,
            suppress_status: true,
            ..Default::default()
        },
    );
    assert!(resp_evpn.ok, "export_local_fdb failed: {}", resp_evpn.error);
    assert!(!resp_evpn.evpn_local_macs_truncated);
    assert_eq!(resp_evpn.evpn_local_macs.len(), 1);
    assert_eq!(resp_evpn.evpn_local_macs[0].vni, 10100);
    assert_eq!(resp_evpn.evpn_local_macs[0].mac, "02:aa:bb:cc:dd:01");

    // 2. Dispatch `sync_mpls_routes` through server::handlers::handle_stream and verify status projection.
    let resp_mpls = dispatch_control_verb_19809_19810(
        Arc::clone(&state),
        ControlRequest {
            request_type: "sync_mpls_routes".into(),
            mpls_routes: vec![MplsLabelRouteSnapshot {
                in_label: 777,
                action: "swap".into(),
                out_labels: vec![778],
                next_hops: vec!["10.0.0.2".into()],
                egress_interfaces: vec!["ge-0/0/0.0".into()],
                source: "ldp".into(),
                ..Default::default()
            }],
            ..Default::default()
        },
    );
    assert!(resp_mpls.ok, "sync_mpls_routes failed: {}", resp_mpls.error);
    let mpls_status = resp_mpls
        .status
        .expect("status projected")
        .mpls
        .expect("mpls status present");
    assert_eq!(mpls_status.labels.len(), 2);
    assert_eq!(mpls_status.labels[0].in_label, 100);
    assert_eq!(mpls_status.labels[1].in_label, 777);
    assert_eq!(mpls_status.labels[1].source, "ldp");
}
