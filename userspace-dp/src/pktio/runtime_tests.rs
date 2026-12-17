use super::*;
use crate::pktio::{VIRTIO_NET_HDR_F_NEEDS_CSUM, VIRTIO_NET_HDR_GSO_TCPV4, VirtioNetHdr};
use crate::protocol::{
    ControlRequest, ControlResponse, PktIoBondWire, PktIoInjectL2Request, PktIoPortWire,
    PktIoSyncRequest, ProcessStatus,
};
use crate::server::{ServerState, SocketMode, handle_stream};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

fn build_bare_l3_tcp_v4(
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    ip_id: u16,
    seq: u32,
    payload: &[u8],
) -> Vec<u8> {
    let total_len = (20 + 20 + payload.len()) as u16;
    let mut buf = vec![0u8; total_len as usize];
    buf[0] = 0x45;
    buf[2..4].copy_from_slice(&total_len.to_be_bytes());
    buf[4..6].copy_from_slice(&ip_id.to_be_bytes());
    buf[6..8].copy_from_slice(&0x4000u16.to_be_bytes()); // DF
    buf[8] = 64; // TTL
    buf[9] = 6; // TCP
    buf[12..16].copy_from_slice(&src_ip);
    buf[16..20].copy_from_slice(&dst_ip);
    let mut sum = 0u32;
    for chunk in buf[..20].chunks_exact(2) {
        sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    let ip_csum = !(sum as u16);
    buf[10..12].copy_from_slice(&ip_csum.to_be_bytes());

    buf[20..22].copy_from_slice(&40000u16.to_be_bytes());
    buf[22..24].copy_from_slice(&443u16.to_be_bytes());
    buf[24..28].copy_from_slice(&seq.to_be_bytes());
    buf[28..32].copy_from_slice(&1u32.to_be_bytes());
    buf[32] = 0x50; // data offset = 5 (20 bytes)
    buf[33] = 0x10; // ACK
    buf[34..36].copy_from_slice(&65535u16.to_be_bytes());
    buf[40..].copy_from_slice(payload);

    let tcp_csum = crate::pktio::gso::l4_checksum(&buf, true, 20, 6);
    buf[36..38].copy_from_slice(&tcp_csum.to_be_bytes());
    buf
}

fn build_eth_tcp_v4(src_ip: [u8; 4], dst_ip: [u8; 4], payload: &[u8]) -> Vec<u8> {
    let l3 = build_bare_l3_tcp_v4(src_ip, dst_ip, 100, 1000, payload);
    let mut eth = Vec::with_capacity(14 + l3.len());
    eth.extend_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x02]);
    eth.extend_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
    eth.extend_from_slice(&0x0800u16.to_be_bytes());
    eth.extend_from_slice(&l3);
    eth
}

#[test]
fn pktio_runtime_cache_line_layout_invariant() {
    assert_eq!(std::mem::align_of::<PktIoHotConfig>(), 64);
    assert_eq!(std::mem::align_of::<PktIoCounters>(), 64);
    let rt = PktIoRuntime::new();
    let cfg_ptr = (&rt.hot as *const PktIoHotConfig) as usize;
    let cnt_ptr = (&rt.counters as *const PktIoCounters) as usize;
    assert_eq!(cfg_ptr % 64, 0, "PktIoHotConfig must be 64-byte aligned");
    assert_eq!(cnt_ptr % 64, 0, "PktIoCounters must be 64-byte aligned");
    assert!(
        cfg_ptr.abs_diff(cnt_ptr) >= 64,
        "read-mostly config and write-heavy counters must not share a cache line"
    );
}

#[test]
fn pktio_runtime_default_fastpath_gate_inactive() {
    let rt = PktIoRuntime::new();
    assert!(!rt.has_active_hooks());
    assert!(!rt.gso_enabled());
    assert!(!rt.tunnel_gro_enabled());
    assert!(!rt.has_bonds());
    assert_eq!(
        rt.select_bond_egress_v4(100, [10, 0, 0, 1], [10, 0, 0, 2], 6, 1234, 80),
        None
    );
}

#[test]
fn pktio_runtime_rejects_unwired_memif_vhost_bonds_and_tunnel_gro_20037_20271() {
    let rt = PktIoRuntime::new();

    // Production apply_config must reject unwired memif (#20037).
    let memif_err = rt
        .apply_config(
            vec![RuntimePortConfig {
                name: "memif0".into(),
                driver: PktIoBackendKind::Memif,
                port_id: 1,
                ifindex: 10,
                socket_path: "/tmp/nonexistent-memif0.sock".into(),
                vnet_hdr: false,
                gso_enabled: false,
                mtu: 1500,
            }],
            vec![],
            false,
            false,
            64,
        )
        .unwrap_err();
    assert!(
        memif_err.contains("memif"),
        "expected memif refusal, got: {memif_err}"
    );

    // Production apply_config must reject unwired vhost_user (#20271).
    let vhost_err = rt
        .apply_config(
            vec![RuntimePortConfig {
                name: "vhost0".into(),
                driver: PktIoBackendKind::VhostUser,
                port_id: 2,
                ifindex: 11,
                socket_path: "/tmp/nonexistent-vhost0.sock".into(),
                vnet_hdr: true,
                gso_enabled: false,
                mtu: 1500,
            }],
            vec![],
            false,
            false,
            64,
        )
        .unwrap_err();
    assert!(
        vhost_err.contains("vhost_user"),
        "expected vhost_user refusal, got: {vhost_err}"
    );

    // Production apply_config now accepts wired bonds (#20932) while rejecting
    // memberless bonds and unwired tunnel_gro (#20264/#20271).
    let empty_bond_err = rt
        .apply_config(
            vec![],
            vec![RuntimeBondConfig {
                bond_if_id: 100,
                name: "ae0".into(),
                members: vec![],
                ..Default::default()
            }],
            false,
            false,
            64,
        )
        .unwrap_err();
    assert!(
        empty_bond_err.contains("no members"),
        "expected empty bond refusal, got: {empty_bond_err}"
    );

    // Production apply_config must reject unwired tunnel_gro (#20264/#20271).
    let gro_err = rt
        .apply_config(vec![], vec![], false, true, 64)
        .unwrap_err();
    assert!(
        gro_err.contains("tunnel_gro"),
        "expected tunnel_gro refusal, got: {gro_err}"
    );

    let st = rt.status_snapshot();
    assert!(!st.tunnel_gro_enabled);
    assert!(st.bonds.is_empty());
    assert!(st.compiled_drivers.contains(&"af_packet".to_string()));
    assert!(!st.compiled_drivers.contains(&"memif".to_string()));
    assert!(!st.compiled_drivers.contains(&"vhost_user".to_string()));
}

#[test]
fn pktio_runtime_reconciles_ports_independently_on_vanished_interface_20041() {
    let rt = PktIoRuntime::new();

    // Even when an af_packet port references a vanished interface, a sibling
    // valid port in the same sync MUST still be published (never blocked by
    // the vanished port).
    let err = rt
        .apply_config(
            vec![
                RuntimePortConfig {
                    name: "xpf-vanished-999".into(),
                    driver: PktIoBackendKind::AfPacket,
                    port_id: 10,
                    ifindex: 0,
                    socket_path: String::new(),
                    vnet_hdr: true,
                    gso_enabled: false,
                    mtu: 1500,
                },
                RuntimePortConfig {
                    name: "loop0".into(),
                    driver: PktIoBackendKind::InMemory,
                    port_id: 3,
                    ifindex: 12,
                    socket_path: String::new(),
                    vnet_hdr: true,
                    gso_enabled: true,
                    mtu: 1500,
                },
            ],
            vec![],
            true,
            false,
            64,
        )
        .unwrap_err();
    assert!(
        err.contains("xpf-vanished-999"),
        "per-port error must name vanished interface, got: {err}"
    );

    let st = rt.status_snapshot();
    assert_eq!(st.active_ports.len(), 1);
    assert_eq!(st.active_ports[0].name, "loop0");

    // Loopback TX + RX through in-memory PktIo port 3 works and preserves counters.
    let pkt = PktBuf::from_slice(&[0xaa; 64]);
    assert_eq!(rt.tx_port_batch(3, &[pkt]).expect("tx"), 1);
    let mut rx_buf = vec![PktBuf::default(); 4];
    assert_eq!(rt.rx_port_batch(3, &mut rx_buf).expect("rx"), 1);
    assert_eq!(rx_buf[0].data.len(), 64);

    // Re-applying with vanished port removed succeeds cleanly and keeps loop0's TX counter.
    rt.apply_config(
        vec![RuntimePortConfig {
            name: "loop0".into(),
            driver: PktIoBackendKind::InMemory,
            port_id: 3,
            ifindex: 12,
            socket_path: String::new(),
            vnet_hdr: true,
            gso_enabled: true,
            mtu: 1500,
        }],
        vec![],
        true,
        false,
        64,
    )
    .expect("clean sync after removing vanished port");
    let st2 = rt.status_snapshot();
    assert_eq!(st2.active_ports.len(), 1);
    assert_eq!(st2.active_ports[0].tx_packets, 1);
}

#[test]
fn pktio_runtime_inmemory_and_bond_component_dispatch() {
    let rt = PktIoRuntime::new();
    rt.apply_config_with_unwired_for_test(
        vec![
            RuntimePortConfig {
                name: "loop1".into(),
                driver: PktIoBackendKind::InMemory,
                port_id: 1,
                ifindex: 10,
                socket_path: String::new(),
                vnet_hdr: false,
                gso_enabled: false,
                mtu: 1500,
            },
            RuntimePortConfig {
                name: "loop3".into(),
                driver: PktIoBackendKind::InMemory,
                port_id: 3,
                ifindex: 12,
                socket_path: String::new(),
                vnet_hdr: true,
                gso_enabled: true,
                mtu: 1500,
            },
        ],
        vec![RuntimeBondConfig {
            bond_if_id: 100,
            name: "ae0".into(),
            members: vec![1, 3],
            active_members: Some(vec![1, 3]),
            ..Default::default()
        }],
        true,
        true,
        64,
    )
    .expect("apply_config_with_unwired_for_test");

    assert!(rt.has_active_hooks());
    assert!(rt.has_bonds());
    let chosen = rt
        .select_bond_egress_v4(100, [10, 0, 0, 1], [10, 0, 0, 2], 6, 40000, 443)
        .expect("bond egress selected");
    assert!(chosen == 1 || chosen == 3);

    // Carrier down on member 1 forces all traffic onto member 3.
    rt.set_bond_member_carrier(1, false);
    assert_eq!(
        rt.select_bond_egress_v4(100, [10, 0, 0, 1], [10, 0, 0, 2], 6, 40000, 443),
        Some(3)
    );

    // Explicit empty active_members must mark all members DOWN (returns None).
    rt.apply_config_with_unwired_for_test(
        vec![RuntimePortConfig {
            name: "loop3".into(),
            driver: PktIoBackendKind::InMemory,
            port_id: 3,
            ifindex: 12,
            socket_path: String::new(),
            vnet_hdr: true,
            gso_enabled: true,
            mtu: 1500,
        }],
        vec![RuntimeBondConfig {
            bond_if_id: 100,
            name: "ae0".into(),
            members: vec![1, 3],
            active_members: Some(vec![]),
            ..Default::default()
        }],
        true,
        true,
        64,
    )
    .expect("re-apply_config_with_unwired_for_test");

    assert_eq!(
        rt.select_bond_egress_v4(100, [10, 0, 0, 1], [10, 0, 0, 2], 6, 40000, 443),
        None,
        "Some([]) active_members must mark all bond members down"
    );
}

#[test]
fn pktio_runtime_gso_tx_segmentation_and_hdr_options() {
    let rt = PktIoRuntime::new();
    rt.apply_config(
        vec![RuntimePortConfig {
            name: "loop0".into(),
            driver: PktIoBackendKind::InMemory,
            port_id: 7,
            ifindex: 0,
            socket_path: String::new(),
            vnet_hdr: true,
            gso_enabled: true,
            mtu: 1500,
        }],
        vec![],
        true,
        false,
        64,
    )
    .expect("apply_config");

    let payload = vec![0x5au8; 3000];
    let eth = build_eth_tcp_v4([10, 1, 0, 1], [10, 1, 0, 2], &payload);
    let super_pkt = PktBuf::with_vnet_hdr(
        &eth,
        VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            gso_type: VIRTIO_NET_HDR_GSO_TCPV4,
            hdr_len: 14 + 20 + 20,
            gso_size: 1000,
            csum_start: 14 + 20,
            csum_offset: 16,
        },
    );
    let sent = rt.tx_port_batch(7, &[super_pkt]).expect("gso tx");
    assert_eq!(sent, 3);

    let st = rt.status_snapshot();
    assert!(st.gso_enabled);
    assert_eq!(st.gso_packets_in, 1);
    assert_eq!(st.gso_segments_out, 3);
    assert_eq!(st.gso_errors, 0);

    // Verify derive_tcp_gso_vnet_hdr honors real IPv4 IHL (24 bytes with options)
    // and TCP data offset (32 bytes with options), never hardcoding 20+20.
    let mut opts_pkt = vec![0u8; 14 + 24 + 32 + 2000];
    opts_pkt[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    opts_pkt[14] = 0x46; // IPv4, IHL = 6 words (24 bytes)
    opts_pkt[14 + 9] = 6; // TCP
    opts_pkt[14 + 24 + 12] = 0x80; // TCP doff = 8 words (32 bytes)
    let hdr = derive_tcp_gso_vnet_hdr(&opts_pkt, 1500).expect("derive hdr with IP/TCP opts");
    assert_eq!(hdr.gso_type, VIRTIO_NET_HDR_GSO_TCPV4);
    assert_eq!(hdr.csum_start, 14 + 24);
    assert_eq!(hdr.hdr_len, 14 + 24 + 32);
    assert_eq!(hdr.gso_size, 1500 - 24 - 32);
}

#[test]
fn pktio_runtime_tunnel_gro_per_worker_burst_coalescing() {
    let coordinator = crate::afxdp::Coordinator::new();
    coordinator
        .pktio
        .apply_config_with_unwired_for_test(vec![], vec![], false, true, 64)
        .expect("apply_config_with_unwired_for_test");

    let seg1 = PktBuf::bare_l3(&build_bare_l3_tcp_v4(
        [10, 2, 0, 1],
        [10, 2, 0, 2],
        100,
        1000,
        &[0x11; 1000],
    ));
    let seg2 = PktBuf::bare_l3(&build_bare_l3_tcp_v4(
        [10, 2, 0, 1],
        [10, 2, 0, 2],
        101,
        2000,
        &[0x22; 1000],
    ));

    let mut worker_gro = WorkerTunnelGro::new_bare_l3(64);
    let mut out = Vec::new();
    coordinator.coalesce_wg_inner_batch_with_worker(&mut worker_gro, vec![seg1, seg2], &mut out);
    assert_eq!(out.len(), 1, "two contiguous TCP segments must coalesce");

    let st = coordinator.pktio.status_snapshot();
    assert!(st.tunnel_gro_enabled);
    assert_eq!(st.tunnel_gro_packets_in, 2);
    assert_eq!(st.tunnel_gro_packets_out, 1);
    assert_eq!(st.tunnel_gro_coalesced, 2);
    assert_eq!(st.tunnel_gro_flushes, 1);
}

#[test]
fn pktio_control_socket_sync_status_and_l2_inject_round_trip() {
    let coordinator = crate::afxdp::Coordinator::new();
    let session_domain = coordinator.session_domain().clone();
    let state = Arc::new(Mutex::new(ServerState {
        status: ProcessStatus {
            pid: 19808,
            ..Default::default()
        },
        snapshot: None,
        afxdp: coordinator,
        state_writer: Arc::new(crate::state_writer::StateWriter::new()),
        snapshot_policy_mismatch_total: 0,
        quarantined_after_panic: false,
    }));
    let running = Arc::new(AtomicBool::new(true));

    let rpc = |req: ControlRequest| -> ControlResponse {
        let (mut client, server) = UnixStream::pair().expect("unix pair");
        let st = Arc::clone(&state);
        let run = Arc::clone(&running);
        let dom = session_domain.clone();
        let t = std::thread::spawn(move || {
            let _ = handle_stream(server, "", st, run, dom, SocketMode::Main);
        });
        let mut raw = serde_json::to_string(&req).expect("serialize");
        raw.push('\n');
        client.write_all(raw.as_bytes()).expect("write");
        client.flush().expect("flush");
        let mut line = String::new();
        BufReader::new(client).read_line(&mut line).expect("read");
        t.join().expect("join");
        serde_json::from_str(&line).expect("deserialize")
    };

    // Invalid driver rejected cleanly.
    let bad_driver = rpc(ControlRequest {
        request_type: "sync_pktio".to_string(),
        suppress_status: true,
        pktio_sync: Some(PktIoSyncRequest {
            ports: vec![PktIoPortWire {
                name: "bad0".into(),
                driver: "bogus_drv".into(),
                port_id: 9,
                ifindex: 0,
                socket_path: String::new(),
                vnet_hdr: false,
                gso_enabled: false,
                mtu: 1500,
            }],
            bonds: vec![],
            gso_enabled: false,
            tunnel_gro_enabled: false,
            tunnel_gro_max_flows: 64,
        }),
        ..Default::default()
    });
    assert!(!bad_driver.ok, "invalid driver must be rejected");

    // Wired 802.3ad LACP bonds now succeed over sync_pktio (#20932), while
    // unwired tunnel_gro remains rejected (#20264/#20271).
    let wired_bond = rpc(ControlRequest {
        request_type: "sync_pktio".to_string(),
        suppress_status: true,
        pktio_sync: Some(PktIoSyncRequest {
            ports: vec![],
            bonds: vec![PktIoBondWire {
                bond_if_id: 200,
                name: "ae1".into(),
                members: vec![1, 2],
                active_members: Some(vec![1, 2]),
                lacp_mode: "active".into(),
                lacp_rate: "fast".into(),
                min_links: 1,
                ..Default::default()
            }],
            gso_enabled: false,
            tunnel_gro_enabled: false,
            tunnel_gro_max_flows: 64,
        }),
        ..Default::default()
    });
    assert!(wired_bond.ok, "wired bond sync_pktio must succeed: {}", wired_bond.error);
    let bond_st = wired_bond.pktio_status.expect("pktio_status on bond sync");
    assert_eq!(bond_st.lacp_bonds.len(), 1);
    assert_eq!(bond_st.lacp_bonds[0].name, "ae1");

    let unwired_gro = rpc(ControlRequest {
        request_type: "sync_pktio".to_string(),
        suppress_status: true,
        pktio_sync: Some(PktIoSyncRequest {
            ports: vec![],
            bonds: vec![],
            gso_enabled: false,
            tunnel_gro_enabled: true,
            tunnel_gro_max_flows: 64,
        }),
        ..Default::default()
    });
    assert!(!unwired_gro.ok, "unwired tunnel_gro must be rejected");

    let sync_resp = rpc(ControlRequest {
        request_type: "sync_pktio".to_string(),
        suppress_status: true,
        pktio_sync: Some(PktIoSyncRequest {
            ports: vec![PktIoPortWire {
                name: "lcp-loop0".into(),
                driver: "in_memory".into(),
                port_id: 5,
                ifindex: 21,
                socket_path: String::new(),
                vnet_hdr: false,
                gso_enabled: false,
                mtu: 1500,
            }],
            bonds: vec![],
            gso_enabled: true,
            tunnel_gro_enabled: false,
            tunnel_gro_max_flows: 64,
        }),
        ..Default::default()
    });
    assert!(sync_resp.ok, "sync_pktio failed: {}", sync_resp.error);
    let st = sync_resp.pktio_status.expect("pktio_status in sync reply");
    assert_eq!(st.active_ports.len(), 1);
    assert_eq!(st.active_ports[0].driver, "in_memory");
    assert!(st.gso_enabled);
    assert!(!st.tunnel_gro_enabled);

    // Verbatim L2 injection via pktio_inject_l2 must deliver exact bytes to port 5.
    let arp_bytes: Vec<u8> = vec![
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, // dst MAC
        0x02, 0x00, 0x00, 0x00, 0x00, 0x05, // src MAC
        0x08, 0x06, // ARP ethertype
        0xde, 0xad, 0xbe, 0xef,
    ];
    let hex_payload: String = arp_bytes.iter().map(|b| format!("{b:02x}")).collect();
    let inj_resp = rpc(ControlRequest {
        request_type: "pktio_inject_l2".to_string(),
        suppress_status: true,
        pktio_inject_l2: Some(PktIoInjectL2Request {
            port_id: 5,
            frame_hex: hex_payload,
        }),
        ..Default::default()
    });
    assert!(inj_resp.ok, "pktio_inject_l2 failed: {}", inj_resp.error);

    // Read back verbatim bytes from in-memory port 5.
    let mut rx_buf = vec![PktBuf::default(); 2];
    let rx_n = {
        let guard = state.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .afxdp
            .pktio
            .rx_port_batch(5, &mut rx_buf)
            .expect("rx port 5")
    };
    assert_eq!(rx_n, 1);
    assert_eq!(rx_buf[0].data, arp_bytes);

    // Negative pktio_inject_l2 checks: bad hex and truncated (<14 byte) L2 payload.
    let bad_hex = rpc(ControlRequest {
        request_type: "pktio_inject_l2".to_string(),
        suppress_status: true,
        pktio_inject_l2: Some(PktIoInjectL2Request {
            port_id: 5,
            frame_hex: "zzzz".into(),
        }),
        ..Default::default()
    });
    assert!(!bad_hex.ok, "invalid hex payload must fail");

    let short_l2 = rpc(ControlRequest {
        request_type: "pktio_inject_l2".to_string(),
        suppress_status: true,
        pktio_inject_l2: Some(PktIoInjectL2Request {
            port_id: 5,
            frame_hex: "01020304".into(),
        }),
        ..Default::default()
    });
    assert!(!short_l2.ok, "short (<14B) L2 payload must fail");

    let query_resp = rpc(ControlRequest {
        request_type: "pktio_status".to_string(),
        suppress_status: true,
        ..Default::default()
    });
    assert!(query_resp.ok, "pktio_status failed: {}", query_resp.error);
    let queried = query_resp.pktio_status.expect("pktio_status");
    assert_eq!(queried.active_ports.len(), 1);
    assert_eq!(queried.active_ports[0].name, "lcp-loop0");
    assert!(queried.bonds.is_empty());

    // #20037/#20041/#20271: a rejected sync_pktio naming an unwired driver
    // (memif) or duplicate port_id MUST fail upfront WITHOUT wiping live ports.
    let bad_memif = rpc(ControlRequest {
        request_type: "sync_pktio".to_string(),
        suppress_status: true,
        pktio_sync: Some(PktIoSyncRequest {
            ports: vec![PktIoPortWire {
                name: "memif0".into(),
                driver: "memif".into(),
                port_id: 9,
                ifindex: 0,
                socket_path: "/run/xpf/memif0.sock".into(),
                vnet_hdr: false,
                gso_enabled: false,
                mtu: 1500,
            }],
            bonds: vec![],
            gso_enabled: false,
            tunnel_gro_enabled: false,
            tunnel_gro_max_flows: 64,
        }),
        ..Default::default()
    });
    assert!(!bad_memif.ok, "unwired memif sync_pktio must fail");
    let after_bad = rpc(ControlRequest {
        request_type: "pktio_status".to_string(),
        suppress_status: true,
        ..Default::default()
    })
    .pktio_status
    .expect("pktio_status after rejected memif");
    assert_eq!(
        after_bad.active_ports.len(),
        1,
        "rejected unwired-driver sync_pktio must not wipe live ports (#20037/#20041)"
    );
    assert_eq!(after_bad.active_ports[0].name, "lcp-loop0");
    assert!(after_bad.gso_enabled);

    let _ = rpc(ControlRequest {
        request_type: "sync_pktio".to_string(),
        suppress_status: true,
        pktio_sync: Some(PktIoSyncRequest::default()),
        ..Default::default()
    });
}
