//! #19812 regression tests for WireGuard live batched TX encap
//! (`encap_and_send_batch` -> `WgEngine::try_encap_batch_into`) and
//! zero-copy in-place RX decap (`dispatch_inbound` -> `WgEngine::try_decap_in_place`).

use crate::afxdp::EpochArcSwap;
use crate::afxdp::coordinator::{
    EncapOutcome, WgKernelPathIngress, WgKernelPathView, dispatch_inbound, encap_and_send_batch,
    tun_standin_pair_9521,
};
use crate::afxdp::disposition::ExceptionEventRing;
use crate::afxdp::wg_uncovered_forward::WgUncoveredIngressQueue;
use std::collections::{BTreeMap, HashSet};
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

struct LocalPathView19812 {
    local: HashSet<IpAddr>,
}

impl WgKernelPathView for LocalPathView19812 {
    fn ingress(&self, _ifindex: Option<u32>) -> WgKernelPathIngress {
        WgKernelPathIngress::Uncovered
    }

    fn destination_is_local(&self, dst: IpAddr, _logical_ifindex: i32) -> bool {
        self.local.contains(&dst)
    }
}

fn make_ipv4_inner_packet(src: [u8; 4], dst: [u8; 4], dscp: u8, payload: &[u8]) -> Vec<u8> {
    let total_len = 20 + payload.len();
    let mut pkt = vec![0u8; total_len];
    pkt[0] = 0x45;
    pkt[1] = dscp << 2;
    pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    pkt[8] = 64;
    pkt[9] = 17; // UDP
    pkt[12..16].copy_from_slice(&src);
    pkt[16..20].copy_from_slice(&dst);
    pkt[20..].copy_from_slice(payload);
    pkt
}

#[test]
fn wg_live_batch_encap_and_inplace_decap_roundtrip_19812() {
    let allowed: Vec<ipnet::IpNet> = vec!["10.98.12.0/24".parse().unwrap()];
    let (init, resp, init_pub, resp_pub) =
        crate::afxdp::wg::tests::established_pair(allowed.clone(), allowed);

    let rx_sock = UdpSocket::bind("127.0.0.1:0").expect("bind rx");
    rx_sock
        .set_read_timeout(Some(Duration::from_secs(2)))
        .expect("set read timeout");
    let rx_addr = rx_sock.local_addr().unwrap();
    let tx_sock = UdpSocket::bind("127.0.0.1:0").expect("bind tx");
    let exceptions = Arc::new(Mutex::new(ExceptionEventRing::new()));

    let p0 = make_ipv4_inner_packet([10, 98, 12, 2], [10, 98, 12, 1], 0x2e, b"batch-pkt-00");
    let p1 = make_ipv4_inner_packet(
        [10, 98, 12, 2],
        [10, 98, 12, 1],
        0x18,
        b"batch-pkt-01-longer",
    );
    let p2 = make_ipv4_inner_packet([10, 98, 12, 2], [10, 98, 12, 1], 0x00, b"batch-pkt-02");
    let p3 = make_ipv4_inner_packet([10, 98, 12, 2], [10, 98, 12, 1], 0x28, b"batch-pkt-03-end");
    let inners: [&[u8]; 4] = [&p0, &p1, &p2, &p3];

    let mut out_vecs: Vec<Vec<u8>> = (0..4).map(|_| vec![0u8; 2048]).collect();
    let mut out_slices: Vec<&mut [u8]> = out_vecs.iter_mut().map(|v| v.as_mut_slice()).collect();
    let mut outcomes = [EncapOutcome::EncapFailed; 4];

    let encap_before = init.counters().encap_packets.load(Ordering::Relaxed);
    let processed = encap_and_send_batch(
        &init,
        &tx_sock,
        false,
        None,
        &resp_pub,
        rx_addr,
        &inners,
        &mut out_slices,
        1500,
        "wg-19812",
        &exceptions,
        &mut outcomes,
    );
    assert_eq!(processed, 4);
    assert_eq!(outcomes, [EncapOutcome::Sent; 4]);
    assert_eq!(
        init.counters().encap_packets.load(Ordering::Relaxed) - encap_before,
        4,
        "batched encap must account every sent inner packet exactly once"
    );

    let mut local = HashSet::new();
    local.insert(IpAddr::V4(std::net::Ipv4Addr::new(10, 98, 12, 1)));
    let view = LocalPathView19812 { local };
    let worker_queue = Arc::new(WgUncoveredIngressQueue::new());
    let mut queue_map = BTreeMap::new();
    queue_map.insert(0u32, worker_queue.clone());
    let forward_queues = Arc::new(EpochArcSwap::from_pointee(queue_map));
    let (mut tun, _tun_peer) = tun_standin_pair_9521();
    let mut response_buf = vec![0u8; 2048];

    let mut prev_counter: Option<u64> = None;
    for (idx, _expected_inner) in inners.iter().enumerate() {
        let mut wire = vec![0u8; 2048];
        let (n, from) = rx_sock
            .recv_from(&mut wire)
            .expect("receive batched WG datagram");
        assert!(n >= crate::afxdp::wg::WG_DATA_HEADER_LEN + 16);
        assert_eq!(wire[0], crate::afxdp::wg::WG_TYPE_DATA);
        let counter = u64::from_le_bytes(wire[8..16].try_into().unwrap());
        if let Some(prev) = prev_counter {
            assert_eq!(
                counter,
                prev + 1,
                "batched TX must allocate contiguous nonces"
            );
        }
        prev_counter = Some(counter);

        let outcome = dispatch_inbound(
            &resp,
            &rx_sock,
            false,
            None,
            &mut tun,
            &mut wire[..n],
            from,
            None,
            None,
            &mut response_buf,
            "wg-19812",
            &exceptions,
            crate::afxdp::types::WgKernelTransport::Deliver,
            None,
            &view,
            Some(&forward_queues),
            1,
            412,
            true,
            11,
            13,
        );
        assert_eq!(
            outcome.peer(),
            Some(init_pub),
            "packet {idx} must authenticate via in-place decap"
        );
    }

    let mut drained = Vec::new();
    worker_queue.drain_into(&mut drained, 8);
    assert_eq!(
        drained.len(),
        4,
        "all 4 decrypted packets must reach worker queue"
    );
    for (idx, desc) in drained.iter().enumerate() {
        assert_eq!(
            desc.inner.as_slice(),
            inners[idx],
            "packet {idx} plaintext must match original inner IP packet byte-for-byte"
        );
    }
}

#[test]
fn wg_live_batch_encap_handles_mixed_mtu_drop_and_valid_19812() {
    let allowed: Vec<ipnet::IpNet> = vec!["10.98.13.0/24".parse().unwrap()];
    let (init, resp, _init_pub, resp_pub) =
        crate::afxdp::wg::tests::established_pair(allowed.clone(), allowed);

    let rx_sock = UdpSocket::bind("127.0.0.1:0").expect("bind rx");
    rx_sock
        .set_read_timeout(Some(Duration::from_secs(2)))
        .expect("set read timeout");
    let rx_addr = rx_sock.local_addr().unwrap();
    let tx_sock = UdpSocket::bind("127.0.0.1:0").expect("bind tx");
    let exceptions = Arc::new(Mutex::new(ExceptionEventRing::new()));

    let p0 = make_ipv4_inner_packet([10, 98, 13, 2], [10, 98, 13, 1], 0, b"ok-0");
    // 1480-byte IPv4 inner exceeds IPv4 WG outer budget at MTU 1500 (1440).
    let oversize = make_ipv4_inner_packet([10, 98, 13, 2], [10, 98, 13, 1], 0, &[0xAB; 1460]);
    let p2 = make_ipv4_inner_packet([10, 98, 13, 2], [10, 98, 13, 1], 0, b"ok-2");
    let p3 = make_ipv4_inner_packet([10, 98, 13, 2], [10, 98, 13, 1], 0, b"ok-3");
    let inners: [&[u8]; 4] = [&p0, &oversize, &p2, &p3];

    let mut out_vecs: Vec<Vec<u8>> = (0..4).map(|_| vec![0u8; 2048]).collect();
    let mut out_slices: Vec<&mut [u8]> = out_vecs.iter_mut().map(|v| v.as_mut_slice()).collect();
    let mut outcomes = [EncapOutcome::EncapFailed; 4];

    let mtu_drops_before = init.counters().encap_mtu_drops.load(Ordering::Relaxed);
    let processed = encap_and_send_batch(
        &init,
        &tx_sock,
        false,
        None,
        &resp_pub,
        rx_addr,
        &inners,
        &mut out_slices,
        1500,
        "wg-19812-mtu",
        &exceptions,
        &mut outcomes,
    );
    assert_eq!(processed, 4);
    assert_eq!(
        outcomes,
        [
            EncapOutcome::Sent,
            EncapOutcome::MtuDrop,
            EncapOutcome::Sent,
            EncapOutcome::Sent,
        ]
    );
    assert_eq!(
        init.counters().encap_mtu_drops.load(Ordering::Relaxed) - mtu_drops_before,
        1
    );

    // Exactly 3 valid records should be receivable and wire-compatible with try_decap.
    let expected = [&p0, &p2, &p3];
    let mut plain = vec![0u8; 2048];
    for exp in expected {
        let mut wire = vec![0u8; 2048];
        let (n, _) = rx_sock.recv_from(&mut wire).expect("receive valid record");
        let dec = resp
            .try_decap(&wire[..n], &mut plain)
            .expect("wire interop with standard try_decap");
        assert_eq!(&plain[..dec.len], exp.as_slice());
    }
}

#[test]
fn wg_live_inplace_decap_rejects_replay_bad_tag_truncated_and_keeps_keepalive_19812() {
    let allowed: Vec<ipnet::IpNet> = vec!["10.98.14.0/24".parse().unwrap()];
    let (init, resp, init_pub, resp_pub) =
        crate::afxdp::wg::tests::established_pair(allowed.clone(), allowed);

    let sock = UdpSocket::bind("127.0.0.1:0").expect("bind sock");
    let from: SocketAddr = "127.0.0.1:51820".parse().unwrap();
    let (mut tun, _tun_peer) = tun_standin_pair_9521();
    let exceptions = Arc::new(Mutex::new(ExceptionEventRing::new()));
    let mut response_buf = vec![0u8; 2048];

    let inner = make_ipv4_inner_packet([10, 98, 14, 2], [10, 98, 14, 1], 0, b"replay-check");
    let mut local = HashSet::new();
    local.insert(IpAddr::V4(std::net::Ipv4Addr::new(10, 98, 14, 1)));
    let view = LocalPathView19812 { local };
    let worker_queue = Arc::new(WgUncoveredIngressQueue::new());
    let mut queue_map = BTreeMap::new();
    queue_map.insert(0u32, worker_queue.clone());
    let forward_queues = Arc::new(EpochArcSwap::from_pointee(queue_map));

    let mut wire = vec![0u8; 2048];
    let enc = init
        .try_encap(&resp_pub, &inner, &mut wire)
        .expect("encap initial record");
    let wire_orig = wire[..enc.len].to_vec();

    // 1. First delivery authenticates and enqueues.
    let mut first = wire_orig.clone();
    let out1 = dispatch_inbound(
        &resp,
        &sock,
        false,
        None,
        &mut tun,
        &mut first,
        from,
        None,
        None,
        &mut response_buf,
        "wg-19812",
        &exceptions,
        crate::afxdp::types::WgKernelTransport::Deliver,
        None,
        &view,
        Some(&forward_queues),
        1,
        414,
        true,
        1,
        1,
    );
    assert_eq!(out1.peer(), Some(init_pub));
    assert_eq!(worker_queue.len(), 1);

    // 2. Exact replay MUST be rejected (Unauthenticated) and payload zeroized.
    let mut replay = wire_orig.clone();
    let out_replay = dispatch_inbound(
        &resp,
        &sock,
        false,
        None,
        &mut tun,
        &mut replay,
        from,
        None,
        None,
        &mut response_buf,
        "wg-19812",
        &exceptions,
        crate::afxdp::types::WgKernelTransport::Deliver,
        None,
        &view,
        Some(&forward_queues),
        1,
        414,
        true,
        1,
        1,
    );
    assert!(
        !out_replay.authenticated(),
        "replayed record must not authenticate"
    );
    assert_eq!(worker_queue.len(), 1, "replayed record must not enqueue");

    // 3. Corrupted Poly1305 tag MUST be rejected and payload zeroized in place.
    let enc2 = init
        .try_encap(&resp_pub, &inner, &mut wire)
        .expect("encap second record");
    let mut corrupted = wire[..enc2.len].to_vec();
    let last = corrupted.len() - 1;
    corrupted[last] ^= 0xFF;
    let out_bad_tag = dispatch_inbound(
        &resp,
        &sock,
        false,
        None,
        &mut tun,
        &mut corrupted,
        from,
        None,
        None,
        &mut response_buf,
        "wg-19812",
        &exceptions,
        crate::afxdp::types::WgKernelTransport::Deliver,
        None,
        &view,
        Some(&forward_queues),
        1,
        414,
        true,
        1,
        1,
    );
    assert!(
        !out_bad_tag.authenticated(),
        "corrupted tag must not authenticate"
    );
    assert!(
        corrupted[crate::afxdp::wg::WG_DATA_HEADER_LEN..]
            .iter()
            .all(|&b| b == 0),
        "failed in-place decap must zeroize payload slice"
    );

    // 4. Truncated record MUST be rejected.
    let mut truncated = wire_orig[..crate::afxdp::wg::WG_DATA_HEADER_LEN + 4].to_vec();
    let out_trunc = dispatch_inbound(
        &resp,
        &sock,
        false,
        None,
        &mut tun,
        &mut truncated,
        from,
        None,
        None,
        &mut response_buf,
        "wg-19812",
        &exceptions,
        crate::afxdp::types::WgKernelTransport::Deliver,
        None,
        &view,
        Some(&forward_queues),
        1,
        414,
        true,
        1,
        1,
    );
    assert!(
        !out_trunc.authenticated(),
        "truncated record must not authenticate"
    );

    // 5. Authenticated zero-length keepalive authenticates peer without enqueuing.
    let mut ka_wire = vec![0u8; 128];
    let ka_enc = init
        .create_keepalive(&resp_pub, &mut ka_wire)
        .expect("create keepalive");
    let out_ka = dispatch_inbound(
        &resp,
        &sock,
        false,
        None,
        &mut tun,
        &mut ka_wire[..ka_enc.len],
        from,
        None,
        None,
        &mut response_buf,
        "wg-19812",
        &exceptions,
        crate::afxdp::types::WgKernelTransport::Deliver,
        None,
        &view,
        Some(&forward_queues),
        1,
        414,
        true,
        1,
        1,
    );
    assert_eq!(
        out_ka.peer(),
        Some(init_pub),
        "keepalive must authenticate peer"
    );
    assert_eq!(
        worker_queue.len(),
        1,
        "keepalive must not enqueue to worker"
    );
}

#[test]
fn wg_batch_isolates_short_and_jumbo_slots_without_aborting_siblings_19812() {
    let allowed: Vec<ipnet::IpNet> = vec!["10.98.15.0/24".parse().unwrap()];
    let (init, resp, _init_pub, resp_pub) =
        crate::afxdp::wg::tests::established_pair(allowed.clone(), allowed);

    let rx_sock = UdpSocket::bind("127.0.0.1:0").expect("bind rx");
    rx_sock
        .set_read_timeout(Some(Duration::from_secs(2)))
        .expect("set read timeout");
    let rx_addr = rx_sock.local_addr().unwrap();
    let tx_sock = UdpSocket::bind("127.0.0.1:0").expect("bind tx");
    let exceptions = Arc::new(Mutex::new(ExceptionEventRing::new()));

    let p0 = make_ipv4_inner_packet([10, 98, 15, 2], [10, 98, 15, 1], 0, b"valid-slot-0");
    let p1 = make_ipv4_inner_packet([10, 98, 15, 2], [10, 98, 15, 1], 0, b"short-out-slot-1");
    let p2 = make_ipv4_inner_packet([10, 98, 15, 2], [10, 98, 15, 1], 0, b"valid-slot-2");
    // Larger than WG_ENGINE_MAX_INNER_MTU (9216) while outer_mtu=12000 passes wg_inner_fits_outer_mtu.
    let jumbo = make_ipv4_inner_packet(
        [10, 98, 15, 2],
        [10, 98, 15, 1],
        0,
        &[0x5A; crate::afxdp::wg::engine::WG_ENGINE_MAX_INNER_MTU + 64],
    );
    let inners: [&[u8]; 4] = [&p0, &p1, &p2, &jumbo];

    let mut out0 = vec![0u8; 2048];
    let mut out1_too_small = vec![0u8; 16];
    let mut out2 = vec![0u8; 2048];
    let mut out3 = vec![0u8; 12000];
    let mut out_slices: [&mut [u8]; 4] = [&mut out0, &mut out1_too_small, &mut out2, &mut out3];
    let mut outcomes = [EncapOutcome::EncapFailed; 4];

    let other_before = init.counters().encap_drops_other.load(Ordering::Relaxed);
    let sent_before = init.counters().encap_packets.load(Ordering::Relaxed);
    let processed = encap_and_send_batch(
        &init,
        &tx_sock,
        false,
        None,
        &resp_pub,
        rx_addr,
        &inners,
        &mut out_slices,
        12_000,
        "wg-19812-iso",
        &exceptions,
        &mut outcomes,
    );
    assert_eq!(processed, 4);
    assert_eq!(
        outcomes,
        [
            EncapOutcome::Sent,
            EncapOutcome::EncapFailed,
            EncapOutcome::Sent,
            EncapOutcome::EncapFailed,
        ],
        "short-buffer and jumbo slots must fail isolated without aborting valid siblings"
    );
    assert_eq!(
        init.counters().encap_packets.load(Ordering::Relaxed) - sent_before,
        2
    );
    assert_eq!(
        init.counters().encap_drops_other.load(Ordering::Relaxed) - other_before,
        2
    );

    let mut plain = vec![0u8; 2048];
    for exp in [&p0, &p2] {
        let mut wire = vec![0u8; 2048];
        let (n, _) = rx_sock.recv_from(&mut wire).expect("recv valid sibling");
        let dec = resp.try_decap(&wire[..n], &mut plain).expect("decap");
        assert_eq!(&plain[..dec.len], exp.as_slice());
    }
}

#[test]
fn wg_batch_charges_exact_count_on_batch_wide_errors_19812() {
    let allowed: Vec<ipnet::IpNet> = vec!["10.98.16.0/24".parse().unwrap()];
    let (init, _resp, _init_pub, resp_pub) =
        crate::afxdp::wg::tests::established_pair(allowed.clone(), allowed);

    let p0 = make_ipv4_inner_packet([10, 98, 16, 2], [10, 98, 16, 1], 0, b"a");
    let p1 = make_ipv4_inner_packet([10, 98, 16, 2], [10, 98, 16, 1], 0, b"b");
    let p2 = make_ipv4_inner_packet([10, 98, 16, 2], [10, 98, 16, 1], 0, b"c");
    let inners: [&[u8]; 3] = [&p0, &p1, &p2];
    let mut out_vecs: Vec<Vec<u8>> = (0..3).map(|_| vec![0u8; 2048]).collect();
    let mut out_slices: Vec<&mut [u8]> = out_vecs.iter_mut().map(|v| v.as_mut_slice()).collect();
    let mut outcomes = [crate::afxdp::wg::EncapOutcome {
        len: 0,
        receiver_index: 0,
        counter: 0,
        is_keepalive: false,
        inner_len: 0,
    }; 3];

    // 1. UnknownPeer must charge all 3 packets to encap_drops_other.
    let unk_before = init.counters().encap_drops_other.load(Ordering::Relaxed);
    let err =
        init.try_encap_batch_into(&[0x99u8; 32], &inners, &mut out_slices, 1440, &mut outcomes);
    assert_eq!(err, Err(crate::afxdp::wg::EncapError::UnknownPeer));
    assert_eq!(
        init.counters().encap_drops_other.load(Ordering::Relaxed) - unk_before,
        3
    );

    // 2. BufferTooSmall (short output slot) must charge all 3 packets.
    let other_before = init.counters().encap_drops_other.load(Ordering::Relaxed);
    let mut b0 = vec![0u8; 2048];
    let mut b1 = vec![0u8; 8];
    let mut b2 = vec![0u8; 2048];
    let mut short_outs: [&mut [u8]; 3] = [&mut b0, &mut b1, &mut b2];
    let err2 = init.try_encap_batch_into(&resp_pub, &inners, &mut short_outs, 1440, &mut outcomes);
    assert_eq!(err2, Err(crate::afxdp::wg::EncapError::BufferTooSmall));
    assert_eq!(
        init.counters().encap_drops_other.load(Ordering::Relaxed) - other_before,
        3
    );

    // 3. NoSession on unestablished peer must charge all 3 packets.
    let peer_pk = [0x44u8; 32];
    let cold_engine = crate::afxdp::wg::WgEngine::new(crate::afxdp::wg::WgEngineConfig {
        local_private_key: [3u8; 32].into(),
        listen_port: 0,
        peers: vec![crate::afxdp::wg::WgPeerConfig {
            pubkey: peer_pk,
            endpoint: Some("127.0.0.1:51820".parse().unwrap()),
            endpoint_host: None,
            persistent_keepalive: 0,
            allowed_ips: vec!["10.98.16.0/24".parse().unwrap()],
            preshared_key: [0u8; 32].into(),
        }],
    });
    let err3 =
        cold_engine.try_encap_batch_into(&peer_pk, &inners, &mut out_slices, 1440, &mut outcomes);
    assert_eq!(err3, Err(crate::afxdp::wg::EncapError::NoSession));
    assert_eq!(
        cold_engine
            .counters()
            .encap_drops_no_session
            .load(Ordering::Relaxed),
        3
    );
}

#[test]
fn wg_tun_burst_splits_peer_runs_and_delivers_both_peers_19812() {
    use crate::afxdp::coordinator::{WG_DEFAULT_OUTER_MTU, run_wg_control_loop};
    use std::io::Write;
    use std::sync::atomic::AtomicBool;

    let (init_priv, init_pub) = crate::afxdp::wg::tests::keypair();
    let (peer_a_priv, peer_a_pub) = crate::afxdp::wg::tests::keypair();
    let (peer_b_priv, peer_b_pub) = crate::afxdp::wg::tests::keypair();

    let rx_a = UdpSocket::bind("127.0.0.1:0").expect("bind rx_a");
    let rx_b = UdpSocket::bind("127.0.0.1:0").expect("bind rx_b");
    rx_a.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    rx_b.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let ep_a = rx_a.local_addr().unwrap();
    let ep_b = rx_b.local_addr().unwrap();

    let engine = Arc::new(crate::afxdp::wg::WgEngine::new(
        crate::afxdp::wg::WgEngineConfig {
            local_private_key: init_priv.into(),
            listen_port: 0,
            peers: vec![
                crate::afxdp::wg::WgPeerConfig {
                    pubkey: peer_a_pub,
                    endpoint: Some(ep_a),
                    endpoint_host: None,
                    persistent_keepalive: 0,
                    allowed_ips: vec!["10.99.1.0/24".parse().unwrap()],
                    preshared_key: [0u8; 32].into(),
                },
                crate::afxdp::wg::WgPeerConfig {
                    pubkey: peer_b_pub,
                    endpoint: Some(ep_b),
                    endpoint_host: None,
                    persistent_keepalive: 0,
                    allowed_ips: vec!["10.99.2.0/24".parse().unwrap()],
                    preshared_key: [0u8; 32].into(),
                },
            ],
        },
    ));
    let resp_a = crate::afxdp::wg::WgEngine::new(crate::afxdp::wg::WgEngineConfig {
        local_private_key: peer_a_priv.into(),
        listen_port: 0,
        peers: vec![crate::afxdp::wg::WgPeerConfig {
            pubkey: init_pub,
            endpoint: None,
            endpoint_host: None,
            persistent_keepalive: 0,
            allowed_ips: vec!["10.99.0.0/16".parse().unwrap()],
            preshared_key: [0u8; 32].into(),
        }],
    });
    let resp_b = crate::afxdp::wg::WgEngine::new(crate::afxdp::wg::WgEngineConfig {
        local_private_key: peer_b_priv.into(),
        listen_port: 0,
        peers: vec![crate::afxdp::wg::WgPeerConfig {
            pubkey: init_pub,
            endpoint: None,
            endpoint_host: None,
            persistent_keepalive: 0,
            allowed_ips: vec!["10.99.0.0/16".parse().unwrap()],
            preshared_key: [0u8; 32].into(),
        }],
    });

    // Complete 1-RTT Noise_IK handshakes with both Peer A and Peer B.
    let mut hs_buf = vec![0u8; 256];
    let mut rsp_buf = vec![0u8; 256];
    let mut ka_buf = vec![0u8; 256];
    for (pk, resp) in [(peer_a_pub, &resp_a), (peer_b_pub, &resp_b)] {
        let _local_idx = engine
            .create_initiation(&pk, &mut hs_buf)
            .expect("create initiation");
        let _ = resp
            .consume_initiation_create_response(
                &hs_buf[..crate::afxdp::wg::WG_MSG_INIT_LEN],
                &mut rsp_buf,
            )
            .expect("consume initiation");
        engine
            .consume_response(&rsp_buf[..crate::afxdp::wg::WG_MSG_RESPONSE_LEN])
            .expect("consume response");
        let ka = engine
            .create_keepalive(&pk, &mut ka_buf)
            .expect("create confirmation keepalive");
        let mut plain = vec![0u8; 64];
        assert!(matches!(
            resp.try_decap(&ka_buf[..ka.len], &mut plain),
            Err(crate::afxdp::wg::DecapError::Keepalive(p)) if p == init_pub
        ));
    }

    let forwarding = Arc::new(crate::afxdp::ForwardingState::default());
    let channel = crate::afxdp::types::RuntimeViewChannel::default();
    channel.publish(Arc::new(crate::afxdp::types::RuntimeView::new(
        // runtime-view-canary: test-local
        crate::afxdp::types::ValidationState::default(),
        forwarding,
    )));
    let reader = channel.reader();
    let ha_state = Arc::new(EpochArcSwap::from_pointee(BTreeMap::new()));
    let dynamic_neighbors = Arc::new(crate::afxdp::ShardedNeighborMap::new());
    let shared_sessions = Arc::new(crate::afxdp::ShardedSharedSessions::new());
    let shared_nat_sessions = Arc::new(Mutex::new(crate::afxdp::FastMap::default()));
    let shared_forward_wire_sessions = Arc::new(Mutex::new(crate::afxdp::FastMap::default()));
    let shared_owner_rg_indexes = crate::afxdp::SharedSessionOwnerRgIndexes::default();
    let tx_sock = UdpSocket::bind("127.0.0.1:0").expect("bind tx_sock");
    tx_sock.set_nonblocking(true).unwrap();
    let (tun, mut tun_writer) = tun_standin_pair_9521();
    let exceptions = Arc::new(Mutex::new(ExceptionEventRing::new()));
    let stop = Arc::new(AtomicBool::new(false));
    let (stop_t, exc_t, engine_t) = (stop.clone(), exceptions.clone(), engine.clone());

    let handle = std::thread::spawn(move || {
        run_wg_control_loop(
            "wg-burst-19812",
            &engine_t,
            &tx_sock,
            false,
            None,
            tun,
            WG_DEFAULT_OUTER_MTU,
            &std::collections::HashMap::new(),
            None,
            &exc_t,
            &stop_t,
            crate::afxdp::types::WgKernelTransport::Deliver,
            1,
            416,
            &reader,
            &ha_state,
            &dynamic_neighbors,
            &shared_sessions,
            &shared_nat_sessions,
            &shared_forward_wire_sessions,
            &shared_owner_rg_indexes,
        );
    });

    // Interleaved burst across two peers: [A0, A1, B0, A2] — exercises contiguous
    // run batching AND peer-switch run splitting in `run_wg_control_loop`.
    let a0 = make_ipv4_inner_packet([10, 99, 0, 1], [10, 99, 1, 10], 0, b"peer-a-0");
    let a1 = make_ipv4_inner_packet([10, 99, 0, 1], [10, 99, 1, 10], 0, b"peer-a-1");
    let b0 = make_ipv4_inner_packet([10, 99, 0, 1], [10, 99, 2, 20], 0, b"peer-b-0");
    let a2 = make_ipv4_inner_packet([10, 99, 0, 1], [10, 99, 1, 10], 0, b"peer-a-2");
    for pkt in [&a0, &a1, &b0, &a2] {
        tun_writer.write_all(pkt).expect("write burst pkt");
    }

    let mut plain = vec![0u8; 2048];
    let mut wire = vec![0u8; 2048];
    let mut got_a = Vec::new();
    while got_a.len() < 3 {
        let (n, _) = rx_a.recv_from(&mut wire).expect("recv peer A");
        if n == 0 || wire[0] != crate::afxdp::wg::WG_TYPE_DATA {
            continue;
        }
        let dec = resp_a
            .try_decap(&wire[..n], &mut plain)
            .expect("decap peer A");
        got_a.push(plain[..dec.len].to_vec());
    }
    let got_b = loop {
        let (nb, _) = rx_b.recv_from(&mut wire).expect("recv peer B");
        if nb == 0 || wire[0] != crate::afxdp::wg::WG_TYPE_DATA {
            continue;
        }
        let dec_b = resp_b
            .try_decap(&wire[..nb], &mut plain)
            .expect("decap peer B");
        break plain[..dec_b.len].to_vec();
    };

    stop.store(true, Ordering::Relaxed);
    handle.join().expect("join control loop");

    assert_eq!(got_a, vec![a0, a1, a2]);
    assert_eq!(got_b, b0);
}
