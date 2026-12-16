use super::*;
use crate::afxdp::poll_stages::{WgDecapStage, stage_wg_decap};
use crate::afxdp::wg::engine::EncapOutcome;
use crate::afxdp::wg::{WG_TYPE_DATA, WG_TYPE_INITIATION};
use crate::protocol::TailscalePeerWire;

/// Outcome of processing an inbound UDP datagram in direct-UDP unit tests.
#[derive(Debug, PartialEq, Eq)]
enum TailscaleRxOutcome {
    NotClaimed,
    StandbyDrop,
    DecryptedFastPath {
        peer_pubkey: [u8; 32],
        inner_offset: usize,
        inner_len: usize,
    },
    Punted(TailscaleDatagramClass),
    DerpShed,
    Dropped,
}

impl TailscaleRuntime {
    fn process_udp_rx_in_place(
        &self,
        src_ip: IpAddr,
        src_port: u16,
        dst_ip: IpAddr,
        dst_port: u16,
        payload: &mut [u8],
    ) -> TailscaleRxOutcome {
        if !self.is_claimed_fast() {
            return TailscaleRxOutcome::NotClaimed;
        }
        let claim_guard = self.claim.load();
        let Some(claim) = claim_guard.as_ref() else {
            return TailscaleRxOutcome::NotClaimed;
        };
        if dst_port != claim.listen_port {
            return TailscaleRxOutcome::NotClaimed;
        }
        match dst_ip {
            IpAddr::V4(v4) => {
                if let Some(bound) = claim.transport_addr
                    && bound != v4
                {
                    return TailscaleRxOutcome::NotClaimed;
                }
            }
            IpAddr::V6(v6) => {
                if ipv6_addr_is_v4_mapped_or_compat(v6) {
                    return TailscaleRxOutcome::NotClaimed;
                }
                if let Some(bound) = claim.transport_addr6
                    && bound != v6
                {
                    return TailscaleRxOutcome::NotClaimed;
                }
            }
        }
        if !self.is_ha_active_for(claim) {
            self.standby_counters
                .ha_standby_drops
                .fetch_add(1, Ordering::Relaxed);
            return TailscaleRxOutcome::StandbyDrop;
        }

        let class = classify_tailscale_payload(payload);
        if class == TailscaleDatagramClass::WgTransportData {
            let engine_guard = self.wg_engine.load();
            let Some(engine) = engine_guard.as_ref() else {
                self.rx_counters
                    .wg_fastpath_drops
                    .fetch_add(1, Ordering::Relaxed);
                return TailscaleRxOutcome::Dropped;
            };
            match engine.try_decap_in_place(payload) {
                Ok(outcome) => {
                    self.rx_counters
                        .wg_fastpath_rx_packets
                        .fetch_add(1, Ordering::Relaxed);
                    self.rx_counters
                        .wg_fastpath_rx_bytes
                        .fetch_add(outcome.len as u64, Ordering::Relaxed);
                    self.bump_peer_rx(&outcome.peer_pubkey);
                    return TailscaleRxOutcome::DecryptedFastPath {
                        peer_pubkey: outcome.peer_pubkey,
                        inner_offset: WG_DATA_HEADER_LEN,
                        inner_len: outcome.len,
                    };
                }
                Err(DecapError::Keepalive(pk)) => {
                    self.rx_counters
                        .wg_fastpath_rx_packets
                        .fetch_add(1, Ordering::Relaxed);
                    self.bump_peer_rx(&pk);
                    return TailscaleRxOutcome::Dropped;
                }
                Err(_) => {
                    self.rx_counters
                        .wg_fastpath_drops
                        .fetch_add(1, Ordering::Relaxed);
                    return TailscaleRxOutcome::Dropped;
                }
            }
        }

        if class == TailscaleDatagramClass::WgHandshake && is_valid_wg_handshake_frame(payload) {
            self.punt_queue
                .counters
                .handshake_punted
                .fetch_add(1, Ordering::Relaxed);
            let _ = self
                .handshake_shared
                .enqueue_inbound(SocketAddr::new(src_ip, src_port), payload);
            return TailscaleRxOutcome::Punted(TailscaleDatagramClass::WgHandshake);
        }

        match self
            .punt_queue
            .enqueue_slice(src_ip, src_port, dst_ip, dst_port, class, payload)
        {
            Ok(c) => TailscaleRxOutcome::Punted(c),
            Err(true) => TailscaleRxOutcome::DerpShed,
            Err(false) => TailscaleRxOutcome::Dropped,
        }
    }

    fn encap_tx_batch(
        &self,
        peer_pubkey: &[u8; 32],
        inner_packets: &[&[u8]],
        outs: &mut [&mut [u8]],
        inner_budget: usize,
        outcomes: &mut [EncapOutcome],
    ) -> Result<usize, EncapError> {
        let claim_guard = self.claim.load();
        let Some(claim) = claim_guard.as_ref() else {
            return Err(EncapError::NoSession);
        };
        if !self.is_ha_active_for(claim) {
            self.standby_counters
                .ha_standby_drops
                .fetch_add(inner_packets.len() as u64, Ordering::Relaxed);
            return Err(EncapError::NoSession);
        }
        let engine_guard = self.wg_engine.load();
        let Some(engine) = engine_guard.as_ref() else {
            return Err(EncapError::NoSession);
        };
        let n = engine.try_encap_batch_into(
            peer_pubkey,
            inner_packets,
            outs,
            inner_budget,
            outcomes,
        )?;
        let mut total_inner: u64 = 0;
        for out in outcomes.iter().take(n) {
            engine.note_encap_sent(peer_pubkey, *out);
            total_inner += out.inner_len as u64;
        }
        self.tx_counters
            .wg_fastpath_tx_packets
            .fetch_add(n as u64, Ordering::Relaxed);
        self.tx_counters
            .wg_fastpath_tx_bytes
            .fetch_add(total_inner, Ordering::Relaxed);
        self.bump_peer_tx(peer_pubkey, n as u64);
        Ok(n)
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "explicit outer L2/L3/L4 header parameters"
    )]
    fn build_outer_udp_frame(
        &self,
        dst_mac: [u8; 6],
        src_mac: [u8; 6],
        vlan_id: u16,
        src_ip: IpAddr,
        dst_ip: IpAddr,
        dst_port: u16,
        outer_tos: u8,
        outer_mtu: usize,
        wg_payload: &[u8],
        out: &mut [u8],
    ) -> Option<usize> {
        let claim_guard = self.claim.load();
        let claim = claim_guard.as_ref()?;
        let outer_eth_len: usize = if vlan_id > 0 { 18 } else { 14 };
        let outer_ip_len: usize = match (src_ip, dst_ip) {
            (IpAddr::V4(_), IpAddr::V4(_)) => 20,
            (IpAddr::V6(_), IpAddr::V6(_)) => 40,
            _ => return None,
        };
        let ip_total_len = outer_ip_len.checked_add(8)?.checked_add(wg_payload.len())?;
        if outer_mtu > 0 && ip_total_len > outer_mtu {
            return None;
        }
        let payload_start: usize = outer_eth_len + outer_ip_len + 8;
        let frame_len = payload_start.checked_add(wg_payload.len())?;
        if out.len() < frame_len {
            return None;
        }
        out[payload_start..frame_len].copy_from_slice(wg_payload);
        write_outer_l2_l3_udp_headers(
            out,
            dst_mac,
            src_mac,
            vlan_id,
            src_ip,
            dst_ip,
            claim.listen_port,
            dst_port,
            outer_tos,
            claim.no_transport_checksum,
            wg_payload.len(),
        )
    }

    fn drive_handshake_tick(&self, now_ns: u64) -> Vec<(SocketAddr, Vec<u8>)> {
        let claim_guard = self.claim.load();
        let Some(claim) = claim_guard.as_ref() else {
            return Vec::new();
        };
        if !self.is_ha_active_for(claim) {
            return Vec::new();
        }
        let engine_guard = self.wg_engine.load();
        let Some(engine) = engine_guard.as_ref() else {
            return Vec::new();
        };
        drive_handshake_tick_for_engine(engine, &self.handshake_shared, now_ns)
    }

    fn disable_auto_control_thread(&self) {
        self.handshake_shared.set_auto_thread(false);
        stop_tailscale_control_thread(&self.control_thread, &self.handshake_shared);
    }
}

fn sample_privkey_hex(seed: u8) -> String {
    let mut key = [seed; 32];
    key[0] |= 1;
    key[31] = (key[31] & 0x7f) | 0x40;
    encode_hex(&key)
}

fn sample_ipv4_udp_packet(src: [u8; 4], dst: [u8; 4], tos: u8, payload: &[u8]) -> Vec<u8> {
    let udp_len = (8 + payload.len()) as u16;
    let total_len = 20 + udp_len;
    let mut pkt = vec![0u8; total_len as usize];
    pkt[0] = 0x45;
    pkt[1] = tos;
    pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
    pkt[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
    pkt[8] = 64;
    pkt[9] = 17;
    pkt[12..16].copy_from_slice(&src);
    pkt[16..20].copy_from_slice(&dst);
    // IPv4 header checksum
    let mut sum: u32 = 0;
    for chunk in pkt[..20].chunks_exact(2) {
        sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    let csum = !(sum as u16);
    pkt[10..12].copy_from_slice(&csum.to_be_bytes());
    pkt[20..22].copy_from_slice(&44444u16.to_be_bytes());
    pkt[22..24].copy_from_slice(&55555u16.to_be_bytes());
    pkt[24..26].copy_from_slice(&udp_len.to_be_bytes());
    pkt[28..].copy_from_slice(payload);
    pkt
}

#[test]
fn classify_tailscale_payload_distinguishes_wire_types() {
    let mut wg_data = vec![0u8; 64];
    wg_data[0] = WG_TYPE_DATA;
    assert_eq!(
        classify_tailscale_payload(&wg_data),
        TailscaleDatagramClass::WgTransportData
    );

    let mut disco = Vec::from(DISCO_MAGIC);
    disco.extend_from_slice(&[0xaa; 32]);
    assert_eq!(
        classify_tailscale_payload(&disco),
        TailscaleDatagramClass::Disco
    );

    let mut stun = vec![0u8; 20];
    stun[0] = 0x00;
    stun[1] = 0x01;
    stun[4..8].copy_from_slice(&STUN_MAGIC_COOKIE);
    assert_eq!(
        classify_tailscale_payload(&stun),
        TailscaleDatagramClass::Stun
    );

    let init = [WG_TYPE_INITIATION, 0, 0, 0, 1, 2, 3, 4];
    assert_eq!(
        classify_tailscale_payload(&init),
        TailscaleDatagramClass::WgHandshake
    );

    let derp = b"DERP\x00\x01\x02\x03";
    assert_eq!(
        classify_tailscale_payload(derp),
        TailscaleDatagramClass::Derp
    );

    let ctrl = [0x99u8; 16];
    assert_eq!(
        classify_tailscale_payload(&ctrl),
        TailscaleDatagramClass::Control
    );
}

#[test]
fn protocol_wire_debug_redacts_tailscale_secrets() {
    let priv_hex = "a1".repeat(32);
    let send_hex = "b2".repeat(32);
    let recv_hex = "c3".repeat(32);

    let claim = TailscaleClaimRequest {
        interface: "ts0".into(),
        listen_port: 41641,
        tailscale_local_privkey_hex: priv_hex.clone().into(),
        ..Default::default()
    };
    let claim_dbg = format!("{claim:?}");
    assert!(
        !claim_dbg.contains(&priv_hex),
        "TailscaleClaimRequest Debug must redact private key: {claim_dbg}"
    );
    assert!(claim_dbg.contains("<redacted>"));

    let peer = TailscalePeerWire {
        public_key_hex: "11".repeat(32),
        tailscale_send_key_hex: send_hex.clone().into(),
        tailscale_recv_key_hex: recv_hex.clone().into(),
        ..Default::default()
    };
    let peer_dbg = format!("{peer:?}");
    assert!(!peer_dbg.contains(&send_hex));
    assert!(!peer_dbg.contains(&recv_hex));
    assert!(peer_dbg.contains("<redacted>"));
}

#[test]
fn tailscale_runtime_counters_are_cache_line_isolated() {
    assert_eq!(std::mem::align_of::<AlignedRxCounters>(), 64);
    assert_eq!(std::mem::align_of::<AlignedTxCounters>(), 64);
    assert_eq!(std::mem::align_of::<AlignedStandbyCounters>(), 64);
    assert_eq!(std::mem::align_of::<AlignedPuntCounters>(), 64);

    let rx_off = std::mem::offset_of!(TailscaleRuntime, rx_counters);
    let tx_off = std::mem::offset_of!(TailscaleRuntime, tx_counters);
    let sb_off = std::mem::offset_of!(TailscaleRuntime, standby_counters);
    assert_eq!(rx_off % 64, 0);
    assert_eq!(tx_off % 64, 0);
    assert_eq!(sb_off % 64, 0);
    assert!(tx_off.abs_diff(rx_off) >= 64);
    assert!(sb_off.abs_diff(tx_off) >= 64);
}

#[test]
fn apply_claim_fails_closed_without_key_and_preserves_engine_on_matching_key() {
    let rt = TailscaleRuntime::default();
    let err = rt
        .apply_claim(&TailscaleClaimRequest {
            interface: "ts0".into(),
            listen_port: 41641,
            ha_active: true,
            ..Default::default()
        })
        .expect_err("initial claim without private key must fail closed");
    assert!(err.contains("tailscale_local_privkey_hex"));

    let priv_hex = sample_privkey_hex(0x21);
    rt.apply_claim(&TailscaleClaimRequest {
        interface: "ts0".into(),
        listen_port: 41641,
        ha_active: true,
        tailscale_local_privkey_hex: priv_hex.clone().into(),
        ..Default::default()
    })
    .expect("initial claim with key");

    let eng_before = rt.wg_engine.load_full().expect("engine initialized");
    rt.apply_claim(&TailscaleClaimRequest {
        interface: "ts0".into(),
        listen_port: 41641,
        zone: "tailscale".into(),
        ha_active: true,
        tailscale_local_privkey_hex: priv_hex.into(),
        ..Default::default()
    })
    .expect("re-claim with same key");
    let eng_after = rt.wg_engine.load_full().expect("engine still present");
    assert!(
        Arc::ptr_eq(&eng_before, &eng_after),
        "matching private key must preserve existing WgEngine and live sessions"
    );

    // Release clears claim, engine, and peers cleanly.
    let st = rt
        .apply_claim(&TailscaleClaimRequest {
            interface: "ts0".into(),
            release: true,
            ..Default::default()
        })
        .expect("release claim");
    assert!(!st.claimed);
    assert!(!rt.is_claimed_fast());
    assert!(rt.wg_engine.load().is_none());
}

#[test]
fn responder_and_initiator_bidirectional_fastpath_and_idempotent_resync() {
    let node_a = TailscaleRuntime::default();
    let node_b = TailscaleRuntime::default();

    let key_a_to_b = [0x11u8; 32];
    let key_b_to_a = [0x22u8; 32];
    let pub_a = [0xaau8; 32];
    let pub_b = [0xbbu8; 32];

    node_a
        .apply_claim(&TailscaleClaimRequest {
            interface: "ts0".into(),
            listen_port: 41641,
            zone: "tailscale".into(),
            ha_active: true,
            no_transport_checksum: true,
            tailscale_local_privkey_hex: sample_privkey_hex(0x10).into(),
            ..Default::default()
        })
        .expect("claim A");
    node_b
        .apply_claim(&TailscaleClaimRequest {
            interface: "ts0".into(),
            listen_port: 41641,
            zone: "tailscale".into(),
            ha_active: true,
            tailscale_local_privkey_hex: sample_privkey_hex(0x20).into(),
            ..Default::default()
        })
        .expect("claim B");

    let sync_a = TailscalePeerSyncRequest {
        interface: "ts0".into(),
        peers: vec![TailscalePeerWire {
            public_key_hex: encode_hex(&pub_b),
            endpoint: "198.51.100.2:41641".into(),
            allowed_ips: vec!["100.64.0.2/32".into()],
            derp_region: 1,
            local_index: 1001,
            peer_index: 2002,
            tailscale_send_key_hex: encode_hex(&key_a_to_b).into(),
            tailscale_recv_key_hex: encode_hex(&key_b_to_a).into(),
            initiator: true,
            remove: false,
        }],
        ..Default::default()
    };
    let sync_b = TailscalePeerSyncRequest {
        interface: "ts0".into(),
        peers: vec![TailscalePeerWire {
            public_key_hex: encode_hex(&pub_a),
            endpoint: "198.51.100.1:41641".into(),
            allowed_ips: vec!["100.64.0.1/32".into()],
            derp_region: 1,
            local_index: 2002,
            peer_index: 1001,
            tailscale_send_key_hex: encode_hex(&key_b_to_a).into(),
            tailscale_recv_key_hex: encode_hex(&key_a_to_b).into(),
            initiator: false, // RESPONDER role!
            remove: false,
        }],
        ..Default::default()
    };

    node_a.sync_peers(&sync_a).expect("sync A");
    node_b.sync_peers(&sync_b).expect("sync B");

    // Idempotent re-sync must NOT trigger LocalIndexCollision.
    node_a.sync_peers(&sync_a).expect("idempotent resync A");
    node_b.sync_peers(&sync_b).expect("idempotent resync B");

    // 1. Initiator (A) -> Responder (B) TX/RX
    let pkt_ab = sample_ipv4_udp_packet([100, 64, 0, 1], [100, 64, 0, 2], 0, b"hello-from-a");
    let mut enc_ab = vec![0u8; 256];
    let mut outcomes = [EncapOutcome {
        len: 0,
        inner_len: 0,
        counter: 0,
        is_keepalive: false,
        receiver_index: 0,
    }];
    let n = node_a
        .encap_tx_batch(&pub_b, &[&pkt_ab], &mut [&mut enc_ab], 1400, &mut outcomes)
        .expect("initiator TX");
    assert_eq!(n, 1);

    let dec_ab = node_b.process_udp_rx_in_place(
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
        41641,
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2)),
        41641,
        &mut enc_ab[..outcomes[0].len],
    );
    match dec_ab {
        TailscaleRxOutcome::DecryptedFastPath {
            peer_pubkey,
            inner_offset,
            inner_len,
        } => {
            assert_eq!(peer_pubkey, pub_a);
            assert_eq!(
                &enc_ab[inner_offset..inner_offset + inner_len],
                pkt_ab.as_slice()
            );
        }
        other => panic!("expected DecryptedFastPath A->B, got {other:?}"),
    }

    // 2. Responder (B) -> Initiator (A) TX/RX (previously failed with EncapError::NoSession!)
    let pkt_ba = sample_ipv4_udp_packet([100, 64, 0, 2], [100, 64, 0, 1], 0, b"reply-from-b");
    let mut enc_ba = vec![0u8; 256];
    let mut out_ba = [EncapOutcome {
        len: 0,
        inner_len: 0,
        counter: 0,
        is_keepalive: false,
        receiver_index: 0,
    }];
    let n2 = node_b
        .encap_tx_batch(&pub_a, &[&pkt_ba], &mut [&mut enc_ba], 1400, &mut out_ba)
        .expect("responder TX must succeed immediately on confirmed raw session");
    assert_eq!(n2, 1);

    let dec_ba = node_a.process_udp_rx_in_place(
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2)),
        41641,
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
        41641,
        &mut enc_ba[..out_ba[0].len],
    );
    match dec_ba {
        TailscaleRxOutcome::DecryptedFastPath {
            peer_pubkey,
            inner_offset,
            inner_len,
        } => {
            assert_eq!(peer_pubkey, pub_b);
            assert_eq!(
                &enc_ba[inner_offset..inner_offset + inner_len],
                pkt_ba.as_slice()
            );
        }
        other => panic!("expected DecryptedFastPath B->A, got {other:?}"),
    }
}

#[test]
fn real_afxdp_stage_wg_decap_decaps_and_punts_with_filter_and_ecn() {
    let ha_map = Arc::new(EpochArcSwap::from_pointee(BTreeMap::new()));
    let ts_rx = Arc::new(TailscaleRuntime::new(Arc::clone(&ha_map), Arc::new(crate::afxdp::EpochArcSwap::from_pointee(std::collections::BTreeMap::new()))));
    let ts_tx = TailscaleRuntime::default();

    let key_tx = [0x33u8; 32];
    let key_rx = [0x44u8; 32];
    let pub_peer = [0xccu8; 32];

    ts_rx
        .apply_claim(&TailscaleClaimRequest {
            interface: "ts0".into(),
            listen_port: 41641,
            zone: "tailscale".into(),
            logical_ifindex: 77,
            ha_active: true,
            tailscale_local_privkey_hex: sample_privkey_hex(0x31).into(),
            ..Default::default()
        })
        .expect("claim rx");
    ts_rx
        .sync_peers(&TailscalePeerSyncRequest {
            interface: "ts0".into(),
            peers: vec![TailscalePeerWire {
                public_key_hex: encode_hex(&pub_peer),
                endpoint: "198.51.100.10:41641".into(),
                allowed_ips: vec!["100.64.0.10/32".into()],
                derp_region: 0,
                local_index: 3001,
                peer_index: 4001,
                tailscale_send_key_hex: encode_hex(&key_rx).into(),
                tailscale_recv_key_hex: encode_hex(&key_tx).into(),
                initiator: false,
                remove: false,
            }],
            ..Default::default()
        })
        .expect("sync rx");

    ts_tx
        .apply_claim(&TailscaleClaimRequest {
            interface: "ts0".into(),
            listen_port: 41641,
            ha_active: true,
            no_transport_checksum: false,
            tailscale_local_privkey_hex: sample_privkey_hex(0x41).into(),
            ..Default::default()
        })
        .expect("claim tx");
    ts_tx
        .sync_peers(&TailscalePeerSyncRequest {
            interface: "ts0".into(),
            peers: vec![TailscalePeerWire {
                public_key_hex: encode_hex(&pub_peer),
                endpoint: "198.51.100.20:41641".into(),
                allowed_ips: vec!["100.64.0.20/32".into()],
                derp_region: 0,
                local_index: 4001,
                peer_index: 3001,
                tailscale_send_key_hex: encode_hex(&key_tx).into(),
                tailscale_recv_key_hex: encode_hex(&key_rx).into(),
                initiator: true,
                remove: false,
            }],
            ..Default::default()
        })
        .expect("sync tx");

    let inner = sample_ipv4_udp_packet([100, 64, 0, 10], [100, 64, 0, 20], 0x02, b"afxdp-real-rx");
    let mut wg_rec = vec![0u8; 256];
    let mut out = [EncapOutcome {
        len: 0,
        inner_len: 0,
        counter: 0,
        is_keepalive: false,
        receiver_index: 0,
    }];
    ts_tx
        .encap_tx_batch(&pub_peer, &[&inner], &mut [&mut wg_rec], 1400, &mut out)
        .expect("encap");

    // Build outer L2+IPv4+UDP frame with outer ECN=CE (0x03) + trailing Ethernet slack.
    let mut raw_frame = vec![0u8; 512];
    let frame_len = ts_tx
        .build_outer_udp_frame(
            [0x00, 0x11, 0x22, 0x33, 0x44, 0x55],
            [0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb],
            0,
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)),
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20)),
            41641,
            0x03, // ECN CE on outer -> must upgrade inner ECT(0) to CE (RFC 6040)!
            1500,
            &wg_rec[..out[0].len],
            &mut raw_frame,
        )
        .expect("build outer frame");
    // Append 16 bytes of bogus trailing Ethernet slack to verify declared-length clamping!
    raw_frame.truncate(frame_len + 16);
    for b in &mut raw_frame[frame_len..] {
        *b = 0xde;
    }

    let mut fwd = ForwardingState::default();
    fwd.tailscale = Arc::clone(&ts_rx);
    fwd.zone_name_to_id.insert("tailscale".into(), 9);
    fwd.ifindex_to_zone_id.insert(77, 9);
    fwd.local_v4.insert(Ipv4Addr::new(198, 51, 100, 20));

    let meta = UserspaceDpMeta {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_UDP,
        l3_offset: 14,
        l4_offset: 34,
        payload_offset: 42,
        pkt_len: raw_frame.len() as u16,
        ingress_ifindex: 5,
        config_generation: 42,
        fib_generation: 7,
        ..UserspaceDpMeta::default()
    };

    let scratch = crate::afxdp::wg::WgWorkerScratch::new(4096);
    let mut reasm = crate::afxdp::gre_reassembly::GreReassembler::new();

    // 1. Pre-AEAD underlay input filter denial returns FilterDropped before decrypt.
    let mut deny_filter = |_: &[u8], _: UserspaceDpMeta| false;
    let denied = stage_wg_decap(
        &raw_frame,
        meta,
        &fwd,
        &scratch,
        &mut reasm,
        0,
        &mut deny_filter,
    );
    assert!(matches!(denied, WgDecapStage::FilterDropped));
    assert_eq!(ts_rx.status().wg_fastpath_rx_packets, 0);

    // 2. Permitted frame decaps into synthetic Ethernet frame bound to logical_ifindex 77,
    //    with RFC 6040 ECN upgraded to CE (0x03) and inherited generations!
    let mut allow_filter = |_: &[u8], _: UserspaceDpMeta| true;
    let res = stage_wg_decap(
        &raw_frame,
        meta,
        &fwd,
        &scratch,
        &mut reasm,
        0,
        &mut allow_filter,
    );
    match res {
        WgDecapStage::Decapped(inner_meta, synth) => {
            assert_eq!(inner_meta.ingress_ifindex, 77);
            assert_eq!(inner_meta.config_generation, 42);
            assert_eq!(inner_meta.fib_generation, 7);
            // Outer ECN=CE (0x03) + inner ECT(0) (0x02) -> inner ECN must be upgraded to CE (0x03).
            assert_eq!(synth[14 + 1] & 0x03, 0x03);
            assert_eq!(ts_rx.status().wg_fastpath_rx_packets, 1);
        }
        _ => panic!("expected WgDecapStage::Decapped"),
    }
}

#[test]
fn outer_udp_v4_and_v6_csum_and_mtu_rules() {
    let rt = TailscaleRuntime::default();
    rt.apply_claim(&TailscaleClaimRequest {
        interface: "ts0".into(),
        listen_port: 41641,
        no_transport_checksum: true,
        ha_active: true,
        tailscale_local_privkey_hex: sample_privkey_hex(0x55).into(),
        ..Default::default()
    })
    .expect("claim");

    let wg_payload = [0x04u8; 48];

    // IPv4 with no_transport_checksum = true -> UDP checksum MUST be 0.
    let mut v4_out = [0u8; 256];
    let v4_len = rt
        .build_outer_udp_frame(
            [1; 6],
            [2; 6],
            100, // 802.1Q VLAN tag (18-byte eth)
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
            41641,
            0x28, // DSCP+ECN
            1500,
            &wg_payload,
            &mut v4_out,
        )
        .expect("build v4");
    assert_eq!(v4_len, 18 + 20 + 8 + wg_payload.len());
    assert_eq!(u16::from_be_bytes([v4_out[12], v4_out[13]]), 0x8100);
    assert_eq!(v4_out[18 + 1], 0x28);
    assert_eq!(
        u16::from_be_bytes([v4_out[18 + 20 + 6], v4_out[18 + 20 + 7]]),
        0,
        "IPv4 must honor no_transport_checksum"
    );

    // IPv6 with no_transport_checksum = true -> RFC 8200 §8.1 MANDATES non-zero UDPv6 checksum!
    let mut v6_out = [0u8; 256];
    let v6_len = rt
        .build_outer_udp_frame(
            [1; 6],
            [2; 6],
            0,
            IpAddr::V6("2001:db8::1".parse().unwrap()),
            IpAddr::V6("2001:db8::2".parse().unwrap()),
            41641,
            0x2a,
            1500,
            &wg_payload,
            &mut v6_out,
        )
        .expect("build v6");
    assert_eq!(v6_len, 14 + 40 + 8 + wg_payload.len());
    let v6_udp_csum = u16::from_be_bytes([v6_out[14 + 40 + 6], v6_out[14 + 40 + 7]]);
    assert_ne!(
        v6_udp_csum, 0,
        "IPv6 UDP checksum MUST NEVER be zero even when no_transport_checksum is true"
    );

    // MTU guard rejects oversized outer datagrams.
    assert!(
        rt.build_outer_udp_frame(
            [1; 6],
            [2; 6],
            0,
            IpAddr::V6("2001:db8::1".parse().unwrap()),
            IpAddr::V6("2001:db8::2".parse().unwrap()),
            41641,
            0,
            60, // smaller than 40 + 8 + 48
            &wg_payload,
            &mut v6_out,
        )
        .is_none()
    );
}

#[test]
fn disco_priority_o1_queue_evicts_bulk_and_sheds_real_derp_control() {
    let rt = TailscaleRuntime::default();
    rt.apply_claim(&TailscaleClaimRequest {
        interface: "ts0".into(),
        listen_port: 41641,
        ha_active: true,
        derp_bulk_shed: true,
        punt_queue_capacity: 16,
        tailscale_local_privkey_hex: sample_privkey_hex(0x66).into(),
        ..Default::default()
    })
    .expect("claim");

    let src = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9));
    let dst = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));

    // Fill 12 of 16 slots (75%) with STUN packets.
    for i in 0..12u16 {
        let mut stun = vec![0u8; 20];
        stun[4..8].copy_from_slice(&STUN_MAGIC_COOKIE);
        stun[8..10].copy_from_slice(&i.to_be_bytes());
        assert_eq!(
            rt.process_udp_rx_in_place(src, 40000 + i, dst, 41641, &mut stun),
            TailscaleRxOutcome::Punted(TailscaleDatagramClass::Stun)
        );
    }

    // At >=75% saturation, real DERP and generic Control frames MUST be bulk-shed.
    let mut derp_pkt = b"DERP-bulk-frame-payload".to_vec();
    assert_eq!(
        rt.process_udp_rx_in_place(src, 50000, dst, 41641, &mut derp_pkt),
        TailscaleRxOutcome::DerpShed
    );
    let mut ctrl_pkt = vec![0x99u8; 32];
    assert_eq!(
        rt.process_udp_rx_in_place(src, 50001, dst, 41641, &mut ctrl_pkt),
        TailscaleRxOutcome::DerpShed
    );
    assert_eq!(rt.status().derp_shed, 2);

    // Fill remaining 4 slots with WG handshakes -> 16/16 full.
    for i in 0..4u16 {
        let mut hs = vec![WG_TYPE_INITIATION, 0, 0, 0, i as u8, 1, 2, 3];
        assert_eq!(
            rt.process_udp_rx_in_place(src, 41000 + i, dst, 41641, &mut hs),
            TailscaleRxOutcome::Punted(TailscaleDatagramClass::WgHandshake)
        );
    }

    // Saturate with 2 DISCO probes: MUST be admitted via O(1) bulk eviction.
    for i in 0..2u8 {
        let mut disco = Vec::from(DISCO_MAGIC);
        disco.extend_from_slice(&[i; 32]);
        assert_eq!(
            rt.process_udp_rx_in_place(src, 42000 + i as u16, dst, 41641, &mut disco),
            TailscaleRxOutcome::Punted(TailscaleDatagramClass::Disco)
        );
    }

    let st = rt.status();
    assert_eq!(st.disco_admitted, 2);
    assert_eq!(st.disco_evictions, 2);
    assert_eq!(st.punt_queue_depth, 16);

    // Drain prioritizes DISCO first!
    let drained = rt.drain_punted(2);
    assert_eq!(drained.len(), 2);
    assert_eq!(drained[0].kind, "disco");
    assert_eq!(drained[1].kind, "disco");
}

#[test]
fn ha_rg_runtime_lease_fail_closed_gates_data_and_punts() {
    let ha_map = Arc::new(EpochArcSwap::from_pointee(BTreeMap::new()));
    let rt = TailscaleRuntime::new(Arc::clone(&ha_map), Arc::new(crate::afxdp::EpochArcSwap::from_pointee(std::collections::BTreeMap::new())));
    rt.apply_claim(&TailscaleClaimRequest {
        interface: "ts0".into(),
        listen_port: 41641,
        ha_rg_id: 2,
        ha_active: true, // Ignored when ha_rg_id > 0: Coordinator.ha.rg_runtime is authoritative!
        tailscale_local_privkey_hex: sample_privkey_hex(0x77).into(),
        ..Default::default()
    })
    .expect("claim");

    let src = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));
    let dst = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));

    // RG 2 missing from ha_rg_runtime -> MUST fail closed for BOTH WG data and DISCO punts!
    assert!(!rt.status().ha_active);
    let mut wg_pkt = vec![0u8; 64];
    wg_pkt[0] = WG_TYPE_DATA;
    assert_eq!(
        rt.process_udp_rx_in_place(src, 41641, dst, 41641, &mut wg_pkt),
        TailscaleRxOutcome::StandbyDrop
    );
    let mut disco = Vec::from(DISCO_MAGIC);
    disco.extend_from_slice(&[0x55; 32]);
    assert_eq!(
        rt.process_udp_rx_in_place(src, 41641, dst, 41641, &mut disco),
        TailscaleRxOutcome::StandbyDrop
    );
    assert_eq!(rt.status().ha_standby_drops, 2);
    assert_eq!(rt.status().punt_queue_depth, 0);

    // Install active RG 2 with valid future watchdog lease -> DISCO punt now admitted.
    let now_secs = monotonic_nanos() / 1_000_000_000;
    let mut active_map = BTreeMap::new();
    active_map.insert(
        2,
        HAGroupRuntime {
            active: true,
            watchdog_timestamp: now_secs + 60,
            lease: crate::afxdp::HAForwardingLease::ActiveUntil(now_secs + 60),
        },
    );
    ha_map.store(Arc::new(active_map));
    assert!(rt.status().ha_active);
    assert_eq!(
        rt.process_udp_rx_in_place(src, 41641, dst, 41641, &mut disco),
        TailscaleRxOutcome::Punted(TailscaleDatagramClass::Disco)
    );

    // Expire RG 2 watchdog lease -> MUST immediately fail closed again!
    let mut expired_map = BTreeMap::new();
    expired_map.insert(
        2,
        HAGroupRuntime {
            active: true,
            watchdog_timestamp: 1,
            lease: crate::afxdp::HAForwardingLease::ActiveUntil(1),
        },
    );
    ha_map.store(Arc::new(expired_map));
    assert!(!rt.status().ha_active);
    assert_eq!(
        rt.process_udp_rx_in_place(src, 41641, dst, 41641, &mut disco),
        TailscaleRxOutcome::StandbyDrop
    );
}

#[test]
fn sync_peers_validates_atomically_before_mutating() {
    let rt = TailscaleRuntime::default();
    rt.apply_claim(&TailscaleClaimRequest {
        interface: "ts0".into(),
        listen_port: 41641,
        ha_active: true,
        tailscale_local_privkey_hex: sample_privkey_hex(0x88).into(),
        ..Default::default()
    })
    .expect("claim");

    // Wrong interface rejected.
    assert!(
        rt.sync_peers(&TailscalePeerSyncRequest {
            interface: "ts1".into(),
            peers: vec![],
            ..Default::default()
        })
        .is_err()
    );

    // Batch with 1 valid peer + 1 invalid peer (partial key) MUST fail atomically (0 peers stored).
    let err = rt
        .sync_peers(&TailscalePeerSyncRequest {
            interface: "ts0".into(),
            peers: vec![
                TailscalePeerWire {
                    public_key_hex: encode_hex(&[0x12u8; 32]),
                    endpoint: "198.51.100.1:41641".into(),
                    allowed_ips: vec!["100.64.0.1/32".into()],
                    ..Default::default()
                },
                TailscalePeerWire {
                    public_key_hex: encode_hex(&[0x34u8; 32]),
                    tailscale_send_key_hex: encode_hex(&[0x56u8; 32]).into(),
                    // Missing recv_key + local_index + peer_index!
                    ..Default::default()
                },
            ],
        ..Default::default() })
        .expect_err("partial keys must fail");
    assert!(err.contains("partial session key material"));
    assert_eq!(
        rt.status().peer_count,
        0,
        "failed batch must not partially mutate peer table"
    );

    // #20163: Endpoint with port 0 degrades that peer to DERP-only (empty endpoint)
    // instead of rejecting the entire batch and preserving revoked peers.
    rt.sync_peers(&TailscalePeerSyncRequest {
        interface: "ts0".into(),
        peers: vec![TailscalePeerWire {
            public_key_hex: encode_hex(&[0x12u8; 32]),
            endpoint: "198.51.100.1:0".into(),
            ..Default::default()
        }],
        ..Default::default()
    })
    .expect("port-0 endpoint must degrade to DERP-only instead of wedging peer sync");
    assert_eq!(rt.status().peers[0].endpoint, "");

    // Install peer A with local_index 7001, then attempt a batch adding peer B
    // reusing local_index 7001 + peer C (Noise-only): MUST fail BEFORE mutating WgEngine!
    let pk_a = [0x11u8; 32];
    let pk_b = [0x22u8; 32];
    let pk_c = [0x33u8; 32];
    rt.sync_peers(&TailscalePeerSyncRequest {
        interface: "ts0".into(),
        peers: vec![TailscalePeerWire {
            public_key_hex: encode_hex(&pk_a),
            endpoint: "198.51.100.1:41641".into(),
            allowed_ips: vec!["100.64.0.1/32".into()],
            local_index: 7001,
            peer_index: 8001,
            tailscale_send_key_hex: encode_hex(&[0xaa; 32]).into(),
            tailscale_recv_key_hex: encode_hex(&[0xbb; 32]).into(),
            initiator: true,
            ..Default::default()
        }],
    ..Default::default() })
    .expect("install peer A");

    let collision_err = rt
        .sync_peers(&TailscalePeerSyncRequest {
            interface: "ts0".into(),
            peers: vec![
                TailscalePeerWire {
                    public_key_hex: encode_hex(&pk_c),
                    endpoint: "198.51.100.3:41641".into(),
                    allowed_ips: vec!["100.64.0.3/32".into()],
                    ..Default::default()
                },
                TailscalePeerWire {
                    public_key_hex: encode_hex(&pk_b),
                    endpoint: "198.51.100.2:41641".into(),
                    allowed_ips: vec!["100.64.0.2/32".into()],
                    local_index: 7001, // collides with peer A!
                    peer_index: 8002,
                    tailscale_send_key_hex: encode_hex(&[0xcc; 32]).into(),
                    tailscale_recv_key_hex: encode_hex(&[0xdd; 32]).into(),
                    initiator: true,
                    ..Default::default()
                },
            ],
        ..Default::default() })
        .expect_err("foreign local_index collision must fail atomically");
    assert!(collision_err.contains("already owned by another peer"));
    assert_eq!(rt.status().peer_count, 1);
    let eng = rt.wg_engine.load_full().expect("engine present");
    assert!(
        eng.peer_for_dest(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 3)))
            .is_none(),
        "failed collision batch must not leave peer C installed in WgEngine"
    );

    // Valid Noise-only peer (empty raw keys) reconciles cleanly and preserves peer A counters.
    rt.bump_peer_rx(&pk_a);
    rt.sync_peers(&TailscalePeerSyncRequest {
        interface: "ts0".into(),
        peers: vec![
            TailscalePeerWire {
                public_key_hex: encode_hex(&pk_a),
                endpoint: "198.51.100.1:41641".into(),
                allowed_ips: vec!["100.64.0.1/32".into()],
                ..Default::default()
            },
            TailscalePeerWire {
                public_key_hex: encode_hex(&pk_c),
                endpoint: "198.51.100.3:41641".into(),
                allowed_ips: vec!["100.64.0.3/32".into()],
                ..Default::default()
            },
        ],
    ..Default::default() })
    .expect("Noise-only sync succeeds");
    let st = rt.status();
    assert_eq!(st.peer_count, 2);
    let peer_a_status = st
        .peers
        .iter()
        .find(|p| p.public_key_hex == encode_hex(&pk_a))
        .expect("peer A present");
    assert_eq!(peer_a_status.rx_packets, 1);
    assert!(
        eng.peer_for_dest(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 3)))
            .is_some(),
        "Noise-only peer C must be routed in WgEngine"
    );
}

#[test]
fn transit_udp_41641_to_non_local_dst_returns_not_wg() {
    let ts = Arc::new(TailscaleRuntime::default());
    ts.apply_claim(&TailscaleClaimRequest {
        interface: "ts0".into(),
        listen_port: 41641,
        zone: "tailscale".into(),
        logical_ifindex: 77,
        ha_active: true,
        // transport_addr intentionally omitted (wildcard local binding).
        tailscale_local_privkey_hex: sample_privkey_hex(0x91).into(),
        ..Default::default()
    })
    .expect("claim");

    let mut fwd = ForwardingState::default();
    fwd.tailscale = Arc::clone(&ts);
    fwd.local_v4.insert(Ipv4Addr::new(198, 51, 100, 20));

    // Build an Ethernet + IPv4 + UDP/41641 DISCO packet addressed to a NON-LOCAL transit IP!
    let mut disco = Vec::from(DISCO_MAGIC);
    disco.extend_from_slice(&[0x42; 32]);
    let mut raw_transit = vec![0u8; 256];
    let len = ts
        .build_outer_udp_frame(
            [0x00, 0x11, 0x22, 0x33, 0x44, 0x55],
            [0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb],
            0,
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)),
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 99)), // NOT owned by forwarding!
            41641,
            0,
            1500,
            &disco,
            &mut raw_transit,
        )
        .expect("build transit frame");
    raw_transit.truncate(len);

    let meta = UserspaceDpMeta {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_UDP,
        l3_offset: 14,
        l4_offset: 34,
        payload_offset: 42,
        pkt_len: raw_transit.len() as u16,
        ingress_ifindex: 5,
        ..UserspaceDpMeta::default()
    };
    let scratch = crate::afxdp::wg::WgWorkerScratch::new(4096);
    let mut reasm = crate::afxdp::gre_reassembly::GreReassembler::new();
    let mut allow_filter = |_: &[u8], _: UserspaceDpMeta| true;

    let stage = stage_wg_decap(
        &raw_transit,
        meta,
        &fwd,
        &scratch,
        &mut reasm,
        0,
        &mut allow_filter,
    );
    assert!(
        matches!(stage, WgDecapStage::NotWg(_)),
        "transit UDP/41641 to non-local dst_ip must return NotWg so firewall forwards it"
    );
    assert_eq!(ts.status().punt_queue_depth, 0);
    assert_eq!(ts.status().disco_admitted, 0);
}

#[test]
fn live_afxdp_egress_target_and_l3_encap_to_decap_roundtrip() {
    let ts_tx = Arc::new(TailscaleRuntime::default());
    let ts_rx = Arc::new(TailscaleRuntime::default());

    let key_ab = [0x51u8; 32];
    let key_ba = [0x62u8; 32];
    let pub_a = [0x71u8; 32];
    let pub_b = [0x82u8; 32];

    // TX side claims with logical_ifindex == 0 to verify zone-based SSOT resolution!
    ts_tx
        .apply_claim(&TailscaleClaimRequest {
            interface: "ts0".into(),
            listen_port: 41641,
            transport_addr: "198.51.100.1".into(),
            zone: "tailscale".into(),
            logical_ifindex: 0,
            ha_active: true,
            tailscale_local_privkey_hex: sample_privkey_hex(0xa1).into(),
            ..Default::default()
        })
        .expect("claim tx");
    ts_tx
        .sync_peers(&TailscalePeerSyncRequest {
            interface: "ts0".into(),
            peers: vec![TailscalePeerWire {
                public_key_hex: encode_hex(&pub_b),
                endpoint: "198.51.100.2:41641".into(),
                allowed_ips: vec!["100.64.0.2/32".into()],
                local_index: 9001,
                peer_index: 9002,
                tailscale_send_key_hex: encode_hex(&key_ab).into(),
                tailscale_recv_key_hex: encode_hex(&key_ba).into(),
                initiator: true,
                ..Default::default()
            }],
        ..Default::default() })
        .expect("sync tx");

    ts_rx
        .apply_claim(&TailscaleClaimRequest {
            interface: "ts0".into(),
            listen_port: 41641,
            transport_addr: "198.51.100.2".into(),
            zone: "tailscale".into(),
            logical_ifindex: 88,
            ha_active: true,
            tailscale_local_privkey_hex: sample_privkey_hex(0xb2).into(),
            ..Default::default()
        })
        .expect("claim rx");
    ts_rx
        .sync_peers(&TailscalePeerSyncRequest {
            interface: "ts0".into(),
            peers: vec![TailscalePeerWire {
                public_key_hex: encode_hex(&pub_a),
                endpoint: "198.51.100.1:41641".into(),
                allowed_ips: vec!["100.64.0.1/32".into()],
                local_index: 9002,
                peer_index: 9001,
                tailscale_send_key_hex: encode_hex(&key_ba).into(),
                tailscale_recv_key_hex: encode_hex(&key_ab).into(),
                initiator: false,
                ..Default::default()
            }],
        ..Default::default() })
        .expect("sync rx");

    // Populate TX ForwardingState:
    // - Logical interface 77 named "ts0" in zone "tailscale" (matches logical_ifindex == 0 by exact name)
    // - Physical underlay NIC 5 with route 198.51.100.0/24 + neighbor MAC for 198.51.100.2
    let mut fwd_tx = ForwardingState::default();
    fwd_tx.tailscale = Arc::clone(&ts_tx);
    fwd_tx.zone_name_to_id.insert("tailscale".into(), 9);
    fwd_tx.ifindex_to_zone_id.insert(77, 9);
    fwd_tx.ifindex_to_name.insert(77, "ts0".into());
    fwd_tx.egress.insert(
        5,
        crate::afxdp::EgressInterface {
            bind_ifindex: 5,
            vlan_id: 0,
            mtu: 1500,
            src_mac: [0x02, 0x00, 0x00, 0x00, 0x00, 0x01],
            zone_id: 2,
            redundancy_group: 0,
            primary_v4: Some(Ipv4Addr::new(198, 51, 100, 1)),
            primary_v6: None,
        },
    );
    fwd_tx.routes_v4.insert(
        "inet.0".into(),
        vec![crate::afxdp::types::RouteEntryV4::single(
            crate::prefix::PrefixV4::from_net("198.51.100.0/24".parse().expect("prefix")),
            5,
            0,
            None,
            false,
            String::new(),
            1,
        )],
    );
    fwd_tx.neighbors.insert(
        (5, IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2))),
        crate::afxdp::NeighborEntry {
            mac: [0x02, 0x00, 0x00, 0x00, 0x00, 0x02],
        },
    );

    // Build an inbound LAN Ethernet + IPv4 UDP packet destined to Tailscale peer 100.64.0.2.
    let inner_ip = sample_ipv4_udp_packet([100, 64, 0, 1], [100, 64, 0, 2], 0, b"tx-to-rx-e2e");
    let mut lan_in = vec![0u8; 14 + inner_ip.len()];
    lan_in[0..6].copy_from_slice(&[0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee]);
    lan_in[6..12].copy_from_slice(&[0x02, 0x11, 0x22, 0x33, 0x44, 0x55]);
    lan_in[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    lan_in[14..].copy_from_slice(&inner_ip);

    // Decision routes out logical L3 Tailscale interface 77 with NO L2 MACs (neighbor_mac: None, src_mac: None)!
    let decision = SessionDecision {
        resolution: crate::afxdp::ForwardingResolution {
            disposition: ForwardingDisposition::ForwardCandidate,
            local_ifindex: 0,
            egress_ifindex: 77,
            tx_ifindex: 0,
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
        nat: crate::afxdp::NatDecision::default(),
        install_table_domain: 0,
        install_table_check: 0,
    };
    let in_meta = ForwardPacketMeta {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_UDP,
        l3_offset: 14,
        l4_offset: 34,
        ..ForwardPacketMeta::default()
    };

    // 1. resolve_forward_target_ifindex_with_dynamic MUST resolve underlay physical NIC 5!
    let target_ifindex = crate::afxdp::forward_request::resolve_forward_target_ifindex_with_dynamic(
        &decision,
        &fwd_tx,
        &lan_in,
        libc::AF_INET as u8,
        14,
        None,
    );
    assert_eq!(target_ifindex, 5);

    // 2. flow_cache_hit_requires_pending_forward MUST be true (never inline/in-place cleartext rewrite)!
    assert!(
        crate::afxdp::tx::dispatch::flow_cache_hit_requires_pending_forward(
            &lan_in, in_meta, &decision, &fwd_tx,
        ),
        "Tailscale logical egress must force pending_forward copy/encap path"
    );

    // 3. build_forwarded_frame_from_frame_with_options MUST succeed without L2 MACs on logical egress
    //    and produce an encrypted outer Ethernet+IPv4+UDP+WG packet!
    let (outer_wire, _commit) = crate::afxdp::frame::build_forwarded_frame_from_frame_with_options(
        &lan_in,
        in_meta,
        &decision,
        &fwd_tx,
        crate::afxdp::frame::ForwardFrameBuildOptions::default(),
        None,
    )
    .expect("L3 logical Tailscale egress must encap without neighbor_mac/src_mac");
    assert_eq!(&outer_wire[0..6], &[0x02, 0x00, 0x00, 0x00, 0x00, 0x02]);
    assert_eq!(&outer_wire[6..12], &[0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
    assert_eq!(ts_tx.status().wg_fastpath_tx_packets, 1);

    // 4. Feed the encapsulated wire packet into receiving node's stage_wg_decap!
    let mut fwd_rx = ForwardingState::default();
    fwd_rx.tailscale = Arc::clone(&ts_rx);
    fwd_rx.zone_name_to_id.insert("tailscale".into(), 9);
    fwd_rx.ifindex_to_zone_id.insert(88, 9);

    let rx_meta = UserspaceDpMeta {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_UDP,
        l3_offset: 14,
        l4_offset: 34,
        payload_offset: 42,
        pkt_len: outer_wire.len() as u16,
        ingress_ifindex: 5,
        ..UserspaceDpMeta::default()
    };
    let scratch = crate::afxdp::wg::WgWorkerScratch::new(4096);
    let mut reasm = crate::afxdp::gre_reassembly::GreReassembler::new();
    let mut allow_filter = |_: &[u8], _: UserspaceDpMeta| true;
    match stage_wg_decap(
        &outer_wire,
        rx_meta,
        &fwd_rx,
        &scratch,
        &mut reasm,
        0,
        &mut allow_filter,
    ) {
        WgDecapStage::Decapped(dec_meta, synth) => {
            assert_eq!(dec_meta.ingress_ifindex, 88);
            // TTL was decremented from 64 -> 63 by inner L3 build before encap!
            assert_eq!(synth[14 + 8], 63);
            assert_eq!(&synth[14 + 28..14 + 28 + 12], b"tx-to-rx-e2e");
            assert_eq!(ts_rx.status().wg_fastpath_rx_packets, 1);
        }
        _ => panic!("expected Decapped on RX node"),
    }
}

#[test]
fn sync_peers_snapshot_replaces_and_evicts_departed_peers_19610() {
    let rt = TailscaleRuntime::default();
    rt.apply_claim(&TailscaleClaimRequest {
        interface: "ts0".into(),
        listen_port: 41641,
        ha_active: true,
        tailscale_local_privkey_hex: sample_privkey_hex(0xc1).into(),
        ..Default::default()
    })
    .expect("claim");

    let pk_a = [0x11u8; 32];
    let pk_b = [0x22u8; 32];
    let pk_c = [0x33u8; 32];

    let mk_peer = |pk: [u8; 32], oct: u8| TailscalePeerWire {
        public_key_hex: encode_hex(&pk),
        endpoint: format!("198.51.100.{oct}:41641"),
        allowed_ips: vec![format!("100.64.0.{oct}/32")],
        ..Default::default()
    };

    // 1. A + B
    rt.sync_peers(&TailscalePeerSyncRequest {
        interface: "ts0".into(),
        peers: vec![mk_peer(pk_a, 1), mk_peer(pk_b, 2)],
        ..Default::default()
    })
    .expect("sync A+B");
    rt.bump_peer_rx(&pk_a);
    rt.bump_peer_rx(&pk_b);
    rt.bump_peer_rx(&pk_b);

    // 2. B only -> A MUST be evicted from status and WgEngine; B keeps rx_packets == 2.
    let st_b = rt
        .sync_peers(&TailscalePeerSyncRequest {
            interface: "ts0".into(),
            peers: vec![mk_peer(pk_b, 2)],
            ..Default::default()
        })
        .expect("sync B");
    assert_eq!(st_b.peer_count, 1);
    assert_eq!(st_b.peers.len(), 1);
    assert_eq!(st_b.peers[0].public_key_hex, encode_hex(&pk_b));
    assert_eq!(st_b.peers[0].rx_packets, 2);
    let eng = rt.wg_engine.load_full().expect("engine");
    assert!(
        eng.peer_for_dest(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)))
            .is_none(),
        "departed peer A must be evicted from WgEngine"
    );

    // 3. Empty snapshot (HA demotion clear) -> 0 peers in status and WgEngine.
    let st_empty = rt
        .sync_peers(&TailscalePeerSyncRequest {
            interface: "ts0".into(),
            peers: vec![],
            ..Default::default()
        })
        .expect("sync empty");
    assert_eq!(st_empty.peer_count, 0);
    assert!(st_empty.peers.is_empty());
    assert!(
        eng.peer_for_dest(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 2)))
            .is_none(),
        "empty demotion snapshot must clear peer B from WgEngine"
    );

    // 4. Re-add A + C -> A starts fresh with 0 counters (no ghost state).
    let st_ac = rt
        .sync_peers(&TailscalePeerSyncRequest {
            interface: "ts0".into(),
            peers: vec![mk_peer(pk_a, 1), mk_peer(pk_c, 3)],
            ..Default::default()
        })
        .expect("sync A+C");
    assert_eq!(st_ac.peer_count, 2);
    let pa = st_ac
        .peers
        .iter()
        .find(|p| p.public_key_hex == encode_hex(&pk_a))
        .expect("A present");
    assert_eq!(pa.rx_packets, 0);

    // 5. Historical churn exceeding MAX_TAILSCALE_PEERS (4096) must never trip cap.
    for i in 0..4200u32 {
        let mut pk = [0u8; 32];
        pk[0..4].copy_from_slice(&(i + 1).to_be_bytes());
        pk[31] = 0x55;
        let st = rt
            .sync_peers(&TailscalePeerSyncRequest {
                interface: "ts0".into(),
                peers: vec![TailscalePeerWire {
                    public_key_hex: encode_hex(&pk),
                    endpoint: "198.51.100.99:41641".into(),
                    allowed_ips: vec!["100.64.9.9/32".into()],
                    ..Default::default()
                }],
            ..Default::default() })
            .expect("churn sync must not hit cumulative 4096 cap");
        assert_eq!(st.peer_count, 1);
    }
}

#[test]
fn unresolved_logical_ifindex_never_matches_unrelated_zone_member_19611() {
    let ts = Arc::new(TailscaleRuntime::default());
    ts.apply_claim(&TailscaleClaimRequest {
        interface: "ts0".into(),
        listen_port: 41641,
        zone: "tailscale".into(),
        logical_ifindex: 0, // ts0 does not yet exist in OS
        ha_active: true,
        tailscale_local_privkey_hex: sample_privkey_hex(0xd1).into(),
        ..Default::default()
    })
    .expect("claim");

    let mut fwd = ForwardingState::default();
    fwd.tailscale = Arc::clone(&ts);
    fwd.zone_name_to_id.insert("tailscale".into(), 9);
    // Two unrelated interfaces in the same zone "tailscale", NO "ts0".
    fwd.ifindex_to_zone_id.insert(11, 9);
    fwd.ifindex_to_name.insert(11, "ge-0/0/1".into());
    fwd.ifindex_to_zone_id.insert(12, 9);
    fwd.ifindex_to_name.insert(12, "ge-0/0/2".into());

    assert!(
        !ts.matches_egress_ifindex_in(&fwd, 11),
        "unrelated same-zone interface 11 must NEVER match absent ts0 claim"
    );
    assert!(
        !ts.matches_egress_ifindex_in(&fwd, 12),
        "unrelated same-zone interface 12 must NEVER match absent ts0 claim"
    );

    // Late appearance of "ts0" binds ONLY ts0 (ifindex 77), never 11 or 12.
    fwd.ifindex_to_zone_id.insert(77, 9);
    fwd.ifindex_to_name.insert(77, "ts0".into());
    assert!(!ts.matches_egress_ifindex_in(&fwd, 11));
    assert!(!ts.matches_egress_ifindex_in(&fwd, 12));
    assert!(ts.matches_egress_ifindex_in(&fwd, 77));
}

#[test]
fn drain_punt_status_summary_is_peer_count_independent_19620() {
    let rt = Arc::new(TailscaleRuntime::default());
    rt.apply_claim(&TailscaleClaimRequest {
        interface: "ts0".into(),
        listen_port: 41641,
        ha_active: true,
        tailscale_local_privkey_hex: sample_privkey_hex(0xe1).into(),
        ..Default::default()
    })
    .expect("claim");

    let build_peers = |count: u32| -> Vec<TailscalePeerWire> {
        (1..=count)
            .map(|i| {
                let mut pk = [0u8; 32];
                pk[0..4].copy_from_slice(&i.to_be_bytes());
                pk[31] = 0x77;
                let allowed_ips = (0..16u8)
                    .map(|j| format!("10.{}.{}.{}/32", (i >> 8) & 0xff, i & 0xff, j))
                    .collect();
                TailscalePeerWire {
                    public_key_hex: encode_hex(&pk),
                    endpoint: format!("198.51.100.{}:41641", (i % 250) + 1),
                    allowed_ips,
                    ..Default::default()
                }
            })
            .collect()
    };

    // 1 peer cardinality
    rt.sync_peers(&TailscalePeerSyncRequest {
        interface: "ts0".into(),
        peers: build_peers(1),
        ..Default::default()
    })
    .expect("sync 1");
    let sum_small = rt.status_summary();
    assert_eq!(sum_small.peer_count, 1);
    assert!(sum_small.peers.is_empty());
    let bytes_small = serde_json::to_vec(&sum_small)
        .expect("serialize small")
        .len();

    // 256 peer cardinality with 16 prefixes each
    rt.sync_peers(&TailscalePeerSyncRequest {
        interface: "ts0".into(),
        peers: build_peers(256),
        ..Default::default()
    })
    .expect("sync 256");
    let sum_large = rt.status_summary();
    assert_eq!(sum_large.peer_count, 256);
    assert!(
        sum_large.peers.is_empty(),
        "status_summary must not serialize per-peer rows on routine punt drain"
    );
    let bytes_large = serde_json::to_vec(&sum_large)
        .expect("serialize large")
        .len();
    assert!(
        bytes_large.abs_diff(bytes_small) <= 4,
        "status_summary serialized size must stay O(1): small={bytes_small} large={bytes_large}"
    );

    // Explicit full status() still returns all 256 sorted peer rows.
    let full = rt.status();
    assert_eq!(full.peer_count, 256);
    assert_eq!(full.peers.len(), 256);
}

#[test]
fn production_metadata_only_noise_ik_handshake_rekey_and_helper_restart_19608() {
    let build_fwd = |ts: &Arc<TailscaleRuntime>,
                     local_ip: Ipv4Addr,
                     peer_ip: Ipv4Addr,
                     logical_ifindex: i32|
     -> ForwardingState {
        let mut fwd = ForwardingState::default();
        fwd.tailscale = Arc::clone(ts);
        fwd.zone_name_to_id.insert("tailscale".into(), 9);
        fwd.ifindex_to_zone_id.insert(logical_ifindex, 9);
        fwd.ifindex_to_name.insert(logical_ifindex, "ts0".into());
        fwd.egress.insert(
            5,
            crate::afxdp::EgressInterface {
                bind_ifindex: 5,
                vlan_id: 0,
                mtu: 1500,
                src_mac: [0x02, 0x00, 0x00, 0x00, 0x00, 0x01],
                zone_id: 2,
                redundancy_group: 0,
                primary_v4: Some(local_ip),
                primary_v6: None,
            },
        );
        fwd.routes_v4.insert(
            "inet.0".into(),
            vec![crate::afxdp::types::RouteEntryV4::single(
                crate::prefix::PrefixV4::from_net("198.51.100.0/24".parse().expect("prefix")),
                5,
                0,
                None,
                false,
                String::new(),
                1,
            )],
        );
        fwd.neighbors.insert(
            (5, IpAddr::V4(peer_ip)),
            crate::afxdp::NeighborEntry {
                mac: [0x02, 0x00, 0x00, 0x00, 0x00, 0x02],
            },
        );
        fwd
    };

    let build_lan_frame = |src: [u8; 4], dst: [u8; 4], body: &[u8]| -> Vec<u8> {
        let inner = sample_ipv4_udp_packet(src, dst, 0, body);
        let mut lan = vec![0u8; 14 + inner.len()];
        lan[0..6].copy_from_slice(&[0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee]);
        lan[6..12].copy_from_slice(&[0x02, 0x11, 0x22, 0x33, 0x44, 0x55]);
        lan[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        lan[14..].copy_from_slice(&inner);
        lan
    };

    let mk_decision = |logical_ifindex: i32| SessionDecision {
        resolution: crate::afxdp::ForwardingResolution {
            disposition: ForwardingDisposition::ForwardCandidate,
            local_ifindex: 0,
            egress_ifindex: logical_ifindex,
            tx_ifindex: 0,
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
        nat: crate::afxdp::NatDecision::default(),
        install_table_domain: 0,
        install_table_check: 0,
    };

    let ip_a = Ipv4Addr::new(198, 51, 100, 1);
    let ip_b = Ipv4Addr::new(198, 51, 100, 2);
    let priv_a_hex = sample_privkey_hex(0x41);
    let priv_b_hex = sample_privkey_hex(0x52);

    let setup_node =
        |priv_hex: &str, local_ip: Ipv4Addr, logical_ifindex: i32| -> Arc<TailscaleRuntime> {
            let rt = Arc::new(TailscaleRuntime::default());
            rt.disable_auto_control_thread();
            rt.apply_claim(&TailscaleClaimRequest {
                interface: "ts0".into(),
                listen_port: 41641,
                transport_addr: local_ip.to_string(),
                zone: "tailscale".into(),
                logical_ifindex,
                ha_active: true,
                tailscale_local_privkey_hex: priv_hex.into(),
                ..Default::default()
            })
            .expect("claim");
            rt
        };

    let node_a = setup_node(&priv_a_hex, ip_a, 77);
    let node_b = setup_node(&priv_b_hex, ip_b, 88);

    let pub_a = node_a.wg_engine.load_full().unwrap().local_public_key();
    let pub_b = node_b.wg_engine.load_full().unwrap().local_public_key();

    // Production Go metadata ONLY: NO send_key, NO recv_key, NO local_index, NO peer_index!
    let sync_a_req = TailscalePeerSyncRequest {
        interface: "ts0".into(),
        peers: vec![TailscalePeerWire {
            public_key_hex: encode_hex(&pub_b),
            endpoint: format!("{ip_b}:41641"),
            allowed_ips: vec!["100.64.0.2/32".into()],
            derp_region: 900,
            ..Default::default()
        }],
    ..Default::default() };
    let sync_b_req = TailscalePeerSyncRequest {
        interface: "ts0".into(),
        peers: vec![TailscalePeerWire {
            public_key_hex: encode_hex(&pub_a),
            endpoint: format!("{ip_a}:41641"),
            allowed_ips: vec!["100.64.0.1/32".into()],
            derp_region: 900,
            ..Default::default()
        }],
    ..Default::default() };
    node_a.sync_peers(&sync_a_req).expect("sync A");
    node_b.sync_peers(&sync_b_req).expect("sync B");

    assert!(!node_a.status().peers[0].has_session);
    assert!(!node_b.status().peers[0].has_session);

    let fwd_a = build_fwd(&node_a, ip_a, ip_b, 77);
    let fwd_b = build_fwd(&node_b, ip_b, ip_a, 88);
    let in_meta = ForwardPacketMeta {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_UDP,
        l3_offset: 14,
        l4_offset: 34,
        ..ForwardPacketMeta::default()
    };

    let pump_handshake = |init: &Arc<TailscaleRuntime>,
                          resp: &Arc<TailscaleRuntime>,
                          init_ip: Ipv4Addr,
                          resp_ip: Ipv4Addr,
                          init_fwd: &ForwardingState,
                          resp_fwd: &ForwardingState,
                          now_ns: u64| {
        let scratch = crate::afxdp::wg::WgWorkerScratch::new(4096);
        let mut reasm = crate::afxdp::gre_reassembly::GreReassembler::new();
        let mut allow = |_: &[u8], _: UserspaceDpMeta| true;

        let mut feed_udp = |dst_ts: &Arc<TailscaleRuntime>,
                            src_ts: &Arc<TailscaleRuntime>,
                            src_ip: Ipv4Addr,
                            dst_ip: Ipv4Addr,
                            dst_fwd: &ForwardingState,
                            payload: &[u8]| {
            let mut wire = vec![0u8; 512];
            let len = src_ts
                .build_outer_udp_frame(
                    [0x02; 6],
                    [0x04; 6],
                    0,
                    IpAddr::V4(src_ip),
                    IpAddr::V4(dst_ip),
                    41641,
                    0,
                    1500,
                    payload,
                    &mut wire,
                )
                .expect("build outer udp");
            wire.truncate(len);
            let meta = UserspaceDpMeta {
                addr_family: libc::AF_INET as u8,
                protocol: PROTO_UDP,
                l3_offset: 14,
                l4_offset: 34,
                payload_offset: 42,
                pkt_len: wire.len() as u16,
                ingress_ifindex: 5,
                ..UserspaceDpMeta::default()
            };
            let _ = stage_wg_decap(&wire, meta, dst_fwd, &scratch, &mut reasm, 0, &mut allow);
            let _ = dst_ts;
        };

        // 1. Initiator produces Type-1 msg1
        let out1 = init.drive_handshake_tick(now_ns);
        assert_eq!(out1.len(), 1, "expected 1 Noise IK initiation");
        assert_eq!(out1[0].1.len(), crate::afxdp::wg::WG_MSG_INIT_LEN);
        feed_udp(resp, init, init_ip, resp_ip, resp_fwd, &out1[0].1);

        // 2. Responder consumes Type-1 and produces Type-2 msg2
        let out2 = resp.drive_handshake_tick(now_ns + 1_000_000);
        assert_eq!(out2.len(), 1, "expected 1 Noise IK response");
        assert_eq!(out2[0].1.len(), crate::afxdp::wg::WG_MSG_RESPONSE_LEN);
        feed_udp(init, resp, resp_ip, init_ip, init_fwd, &out2[0].1);

        // 3. Initiator consumes Type-2 and emits confirmation keepalive
        let out3 = init.drive_handshake_tick(now_ns + 2_000_000);
        assert_eq!(out3.len(), 1, "expected confirmation keepalive after msg2");
        feed_udp(resp, init, init_ip, resp_ip, resp_fwd, &out3[0].1);
    };

    // 1. First egress packet hits NoSession -> arms request_handshake!
    let lan_ab = build_lan_frame([100, 64, 0, 1], [100, 64, 0, 2], b"first-egress");
    assert!(
        node_a
            .encap_egress_frame(&lan_ab, in_meta, &mk_decision(77), &fwd_a, None)
            .is_none(),
        "first egress before handshake must return None and arm request_handshake"
    );

    let t0 = monotonic_nanos();
    pump_handshake(&node_a, &node_b, ip_a, ip_b, &fwd_a, &fwd_b, t0);
    assert!(
        node_a.status().peers[0].has_session,
        "node A must have negotiated session"
    );
    assert!(
        node_b.status().peers[0].has_session,
        "node B must have negotiated session"
    );

    // 2. Bidirectional encrypted fast-path traffic A -> B AND B -> A!
    let verify_bidir = |a: &Arc<TailscaleRuntime>,
                        b: &Arc<TailscaleRuntime>,
                        fa: &ForwardingState,
                        fb: &ForwardingState,
                        msg_ab: &[u8],
                        msg_ba: &[u8]| {
        let scratch = crate::afxdp::wg::WgWorkerScratch::new(4096);
        let mut reasm = crate::afxdp::gre_reassembly::GreReassembler::new();
        let mut allow = |_: &[u8], _: UserspaceDpMeta| true;

        let f_ab = build_lan_frame([100, 64, 0, 1], [100, 64, 0, 2], msg_ab);
        let enc_ab = a
            .encap_egress_frame(&f_ab, in_meta, &mk_decision(77), fa, None)
            .expect("encap A->B");
        let meta_ab = UserspaceDpMeta {
            addr_family: libc::AF_INET as u8,
            protocol: PROTO_UDP,
            l3_offset: 14,
            l4_offset: 34,
            payload_offset: 42,
            pkt_len: enc_ab.len() as u16,
            ingress_ifindex: 5,
            ..UserspaceDpMeta::default()
        };
        match stage_wg_decap(&enc_ab, meta_ab, fb, &scratch, &mut reasm, 0, &mut allow) {
            WgDecapStage::Decapped(_, synth) => {
                assert_eq!(&synth[14 + 28..14 + 28 + msg_ab.len()], msg_ab);
            }
            _ => panic!("expected Decapped A->B"),
        }

        let f_ba = build_lan_frame([100, 64, 0, 2], [100, 64, 0, 1], msg_ba);
        let enc_ba = b
            .encap_egress_frame(&f_ba, in_meta, &mk_decision(88), fb, None)
            .expect("encap B->A");
        let meta_ba = UserspaceDpMeta {
            addr_family: libc::AF_INET as u8,
            protocol: PROTO_UDP,
            l3_offset: 14,
            l4_offset: 34,
            payload_offset: 42,
            pkt_len: enc_ba.len() as u16,
            ingress_ifindex: 5,
            ..UserspaceDpMeta::default()
        };
        match stage_wg_decap(&enc_ba, meta_ba, fa, &scratch, &mut reasm, 0, &mut allow) {
            WgDecapStage::Decapped(_, synth) => {
                assert_eq!(&synth[14 + 28..14 + 28 + msg_ba.len()], msg_ba);
            }
            _ => panic!("expected Decapped B->A"),
        }
    };

    verify_bidir(
        &node_a,
        &node_b,
        &fwd_a,
        &fwd_b,
        b"hello-noise-ab",
        b"reply-noise-ba",
    );

    // 3. Rekey: request rekey on A, negotiate fresh session with new local_index, verify traffic!
    let idx_before = node_a
        .wg_engine
        .load_full()
        .unwrap()
        .current_session_local_index(&pub_b);
    node_a.wg_engine.load_full().unwrap().request_rekey(&pub_b);
    pump_handshake(
        &node_a,
        &node_b,
        ip_a,
        ip_b,
        &fwd_a,
        &fwd_b,
        t0 + 10_000_000_000,
    );
    let idx_after = node_a
        .wg_engine
        .load_full()
        .unwrap()
        .current_session_local_index(&pub_b);
    assert_ne!(
        idx_before, idx_after,
        "rekey must install a fresh session local_index"
    );
    verify_bidir(
        &node_a,
        &node_b,
        &fwd_a,
        &fwd_b,
        b"post-rekey-ab",
        b"post-rekey-ba",
    );

    // 4. Fresh helper restart on node A (replay ONLY claim + key-stripped peer metadata):
    // Wait > 2 whitened TAI64N ticks (~35ms) so the fresh helper's wall-clock
    // TAI64N advances past the pre-restart rekey's whitened tick (RFC anti-replay).
    std::thread::sleep(std::time::Duration::from_millis(40));
    let node_a_restarted = setup_node(&priv_a_hex, ip_a, 77);
    node_a_restarted
        .sync_peers(&sync_a_req)
        .expect("replay sync A");
    assert!(!node_a_restarted.status().peers[0].has_session);
    let fwd_a2 = build_fwd(&node_a_restarted, ip_a, ip_b, 77);

    assert!(
        node_a_restarted
            .encap_egress_frame(&lan_ab, in_meta, &mk_decision(77), &fwd_a2, None)
            .is_none()
    );
    pump_handshake(
        &node_a_restarted,
        &node_b,
        ip_a,
        ip_b,
        &fwd_a2,
        &fwd_b,
        monotonic_nanos(),
    );
    assert!(node_a_restarted.status().peers[0].has_session);
    verify_bidir(
        &node_a_restarted,
        &node_b,
        &fwd_a2,
        &fwd_b,
        b"after-restart-ab",
        b"after-restart-ba",
    );
}

#[test]
fn tailscale_control_thread_negotiates_over_real_udp_sockets_19608() {
    // Allocate two free loopback UDP ports by binding & releasing ephemeral sockets.
    let probe_a = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind probe A");
    let port_a = probe_a.local_addr().unwrap().port();
    let probe_b = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind probe B");
    let port_b = probe_b.local_addr().unwrap().port();
    drop(probe_a);
    drop(probe_b);

    let rt_a = Arc::new(TailscaleRuntime::default());
    let rt_b = Arc::new(TailscaleRuntime::default());
    rt_a.handshake_shared.set_auto_thread(true);
    rt_b.handshake_shared.set_auto_thread(true);

    rt_a.apply_claim(&TailscaleClaimRequest {
        interface: "ts0".into(),
        listen_port: port_a,
        transport_addr: "127.0.0.1".into(),
        ha_active: true,
        tailscale_local_privkey_hex: sample_privkey_hex(0x61).into(),
        ..Default::default()
    })
    .expect("claim A");
    rt_b.apply_claim(&TailscaleClaimRequest {
        interface: "ts0".into(),
        listen_port: port_b,
        transport_addr: "127.0.0.1".into(),
        ha_active: true,
        tailscale_local_privkey_hex: sample_privkey_hex(0x72).into(),
        ..Default::default()
    })
    .expect("claim B");

    let pub_a = rt_a.wg_engine.load_full().unwrap().local_public_key();
    let pub_b = rt_b.wg_engine.load_full().unwrap().local_public_key();

    rt_a.sync_peers(&TailscalePeerSyncRequest {
        interface: "ts0".into(),
        peers: vec![TailscalePeerWire {
            public_key_hex: encode_hex(&pub_b),
            endpoint: format!("127.0.0.1:{port_b}"),
            allowed_ips: vec!["100.64.0.2/32".into()],
            ..Default::default()
        }],
    ..Default::default() })
    .expect("sync A");
    rt_b.sync_peers(&TailscalePeerSyncRequest {
        interface: "ts0".into(),
        peers: vec![TailscalePeerWire {
            public_key_hex: encode_hex(&pub_a),
            endpoint: format!("127.0.0.1:{port_a}"),
            allowed_ips: vec!["100.64.0.1/32".into()],
            ..Default::default()
        }],
    ..Default::default() })
    .expect("sync B");

    // Arm handshake request on A (as NoSession on first egress does) and notify!
    rt_a.wg_engine
        .load_full()
        .unwrap()
        .request_handshake(&pub_b, monotonic_nanos());
    rt_a.handshake_shared.notify();

    // Both background control threads must complete Noise IK over real UDP sockets!
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while std::time::Instant::now() < deadline {
        if rt_a.status().peers[0].has_session && rt_b.status().peers[0].has_session {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    assert!(
        rt_a.status().peers[0].has_session,
        "node A control thread did not complete live UDP Noise IK handshake"
    );
    assert!(
        rt_b.status().peers[0].has_session,
        "node B control thread did not complete live UDP Noise IK handshake"
    );
}

#[test]
fn standby_apply_claim_does_not_spawn_control_thread_19608() {
    let probe = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind probe");
    let port = probe.local_addr().unwrap().port();
    drop(probe);

    let rt = TailscaleRuntime::default();
    rt.handshake_shared.set_auto_thread(true);

    // HA standby claim MUST NOT spawn tailscale-wg-ctrl or hold UDP sockets.
    rt.apply_claim(&TailscaleClaimRequest {
        interface: "ts0".into(),
        listen_port: port,
        transport_addr: "127.0.0.1".into(),
        ha_active: false,
        tailscale_local_privkey_hex: sample_privkey_hex(0x81).into(),
        ..Default::default()
    })
    .expect("standby claim");
    assert!(
        rt.control_thread.lock().unwrap().is_none(),
        "HA standby claim must not spawn tailscale-wg-ctrl thread"
    );

    // Promotion to active MUST spawn the control thread.
    rt.apply_claim(&TailscaleClaimRequest {
        interface: "ts0".into(),
        listen_port: port,
        transport_addr: "127.0.0.1".into(),
        ha_active: true,
        tailscale_local_privkey_hex: sample_privkey_hex(0x81).into(),
        ..Default::default()
    })
    .expect("active claim");
    assert!(
        rt.control_thread.lock().unwrap().is_some(),
        "HA active claim must spawn tailscale-wg-ctrl thread"
    );

    // Demotion back to standby MUST stop the control thread.
    rt.apply_claim(&TailscaleClaimRequest {
        interface: "ts0".into(),
        listen_port: port,
        transport_addr: "127.0.0.1".into(),
        ha_active: false,
        tailscale_local_privkey_hex: sample_privkey_hex(0x81).into(),
        ..Default::default()
    })
    .expect("demote claim");
    assert!(
        rt.control_thread.lock().unwrap().is_none(),
        "HA demotion must stop tailscale-wg-ctrl thread"
    );
}

#[test]
fn sync_peers_updates_and_clears_wg_live_endpoint_19608() {
    let rt = TailscaleRuntime::default();
    rt.apply_claim(&TailscaleClaimRequest {
        interface: "ts0".into(),
        listen_port: 41641,
        ha_active: true,
        tailscale_local_privkey_hex: sample_privkey_hex(0x82).into(),
        ..Default::default()
    })
    .expect("claim");
    let peer_pk = [0x33u8; 32];
    let peer_hex = encode_hex(&peer_pk);

    rt.sync_peers(&TailscalePeerSyncRequest {
        interface: "ts0".into(),
        peers: vec![TailscalePeerWire {
            public_key_hex: peer_hex.clone(),
            endpoint: "198.51.100.1:41641".into(),
            allowed_ips: vec!["100.64.0.2/32".into()],
            ..Default::default()
        }],
    ..Default::default() })
    .expect("initial sync");

    // Simulate handshake learning a live_endpoint override.
    let eng = rt.wg_engine.load_full().unwrap();
    eng.adopt_live_endpoint(&peer_pk, "198.51.100.1:41641".parse().unwrap());

    // 1. Go DISCO roam pushes a new endpoint: live_endpoint must NOT pin the old address.
    rt.sync_peers(&TailscalePeerSyncRequest {
        interface: "ts0".into(),
        peers: vec![TailscalePeerWire {
            public_key_hex: peer_hex.clone(),
            endpoint: "203.0.113.55:41641".into(),
            allowed_ips: vec!["100.64.0.2/32".into()],
            ..Default::default()
        }],
    ..Default::default() })
    .expect("roam sync");
    let eps = eng.peer_endpoints();
    assert_eq!(
        eps[0].1,
        Some("203.0.113.55:41641".parse().unwrap()),
        "WgEngine effective endpoint stayed pinned on stale live_endpoint after roam"
    );

    // 2. Transition to DERP-only (empty endpoint): live_endpoint MUST clear to None!
    rt.sync_peers(&TailscalePeerSyncRequest {
        interface: "ts0".into(),
        peers: vec![TailscalePeerWire {
            public_key_hex: peer_hex,
            endpoint: String::new(),
            allowed_ips: vec!["100.64.0.2/32".into()],
            derp_region: 900,
            ..Default::default()
        }],
    ..Default::default() })
    .expect("derp-only sync");
    let eps_derp = eng.peer_endpoints();
    assert_eq!(
        eps_derp[0].1, None,
        "WgEngine effective endpoint stayed pinned after DERP-only transition"
    );
}

#[test]
fn derp_only_noise_ik_handshake_and_egress_fallback_bidirectional_19619() {
    let rt_a = TailscaleRuntime::default();
    let rt_b = TailscaleRuntime::default();

    rt_a.apply_claim(&TailscaleClaimRequest {
        interface: "ts0".into(),
        listen_port: 41641,
        ha_active: true,
        logical_ifindex: 77,
        tailscale_local_privkey_hex: sample_privkey_hex(0x91).into(),
        ..Default::default()
    })
    .expect("claim A");
    rt_b.apply_claim(&TailscaleClaimRequest {
        interface: "ts0".into(),
        listen_port: 41641,
        ha_active: true,
        logical_ifindex: 88,
        tailscale_local_privkey_hex: sample_privkey_hex(0x92).into(),
        ..Default::default()
    })
    .expect("claim B");

    let pub_a = rt_a.wg_engine.load_full().unwrap().local_public_key();
    let pub_b = rt_b.wg_engine.load_full().unwrap().local_public_key();

    // Both peers are DERP-only: endpoint == "" and derp_region == 900.
    rt_a.sync_peers(&TailscalePeerSyncRequest {
        interface: "ts0".into(),
        peers: vec![TailscalePeerWire {
            public_key_hex: encode_hex(&pub_b),
            endpoint: String::new(),
            allowed_ips: vec!["100.64.0.2/32".into()],
            derp_region: 900,
            ..Default::default()
        }],
    ..Default::default() })
    .expect("sync A");
    rt_b.sync_peers(&TailscalePeerSyncRequest {
        interface: "ts0".into(),
        peers: vec![TailscalePeerWire {
            public_key_hex: encode_hex(&pub_a),
            endpoint: String::new(),
            allowed_ips: vec!["100.64.0.1/32".into()],
            derp_region: 900,
            ..Default::default()
        }],
    ..Default::default() })
    .expect("sync B");

    let mut fwd_a = ForwardingState::default();
    fwd_a.ifindex_to_name.insert(77, "ts0".into());

    let inner_ip =
        sample_ipv4_udp_packet([100, 64, 0, 1], [100, 64, 0, 2], 0, b"derp-bidir-payload");
    let mut inner_eth = vec![0u8; 14 + inner_ip.len()];
    inner_eth[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    inner_eth[14..].copy_from_slice(&inner_ip);
    let in_meta = ForwardPacketMeta {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_UDP,
        l3_offset: 14,
        l4_offset: 34,
        ..Default::default()
    };
    let decision = SessionDecision {
        resolution: crate::afxdp::ForwardingResolution {
            disposition: ForwardingDisposition::ForwardCandidate,
            local_ifindex: 0,
            egress_ifindex: 77,
            tx_ifindex: 0,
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
        nat: crate::afxdp::NatDecision::default(),
        install_table_domain: 0,
        install_table_check: 0,
    };

    // TX dispatch MUST identify this relay-only peer so it doesn't drop at no_egress_binding.
    assert!(
        rt_a.is_relay_only_egress_candidate(
            &decision,
            &fwd_a,
            &inner_eth,
            in_meta.addr_family,
            in_meta.l3_offset
        ),
        "DERP-only peer must be detected as relay-only egress candidate"
    );

    // First encap_egress_frame has NoSession -> arms handshake request on A.
    assert!(
        rt_a.encap_egress_frame(&inner_eth, in_meta, &decision, &fwd_a, None)
            .is_none()
    );

    // Tick A with DERP enabled -> emits msg1 onto `derp_egress` punt queue (NOT `derp`!).
    let eng_a = rt_a.wg_engine.load_full().unwrap();
    let peers_a = rt_a.peers.load();
    let direct_out = drive_handshake_tick_with_derp(
        &eng_a,
        &rt_a.handshake_shared,
        Some(peers_a.as_ref()),
        Some(&rt_a.punt_queue),
        None,
        monotonic_nanos(),
    );
    assert!(
        direct_out.is_empty(),
        "DERP-only peer must not emit direct UDP"
    );
    let punts_a1 = rt_a.drain_punted(8);
    assert_eq!(punts_a1.len(), 1, "expected 1 DERP msg1 punt from A");
    assert_eq!(punts_a1[0].kind, "derp_egress");
    let raw_msg1 = super::punt::decode_hex_bytes(&punts_a1[0].payload_hex, 2048).unwrap();
    assert_eq!(&raw_msg1[..4], b"DERP");
    assert_eq!(&raw_msg1[4..36], &pub_b);

    // Inject msg1 into B -> B responds with msg2 on `derp_egress`.
    rt_b.inject_derp_payload(&crate::protocol::TailscaleDerpInjectRequest {
        from_pub_hex: encode_hex(&pub_a),
        payload_hex: encode_hex(&raw_msg1[36..]),
    })
    .expect("inject msg1 into B");
    let punts_b = rt_b.drain_punted(8);
    assert_eq!(punts_b.len(), 1, "expected msg2 reply from B");
    assert_eq!(punts_b[0].kind, "derp_egress");
    let raw_msg2 = super::punt::decode_hex_bytes(&punts_b[0].payload_hex, 2048).unwrap();
    assert_eq!(&raw_msg2[4..36], &pub_a);

    // Inject msg2 into A -> A responds with 32-byte confirmation keepalive on `derp_egress`.
    rt_a.inject_derp_payload(&crate::protocol::TailscaleDerpInjectRequest {
        from_pub_hex: encode_hex(&pub_b),
        payload_hex: encode_hex(&raw_msg2[36..]),
    })
    .expect("inject msg2 into A");
    let punts_a2 = rt_a.drain_punted(8);
    assert_eq!(punts_a2.len(), 1, "expected confirmation keepalive from A");
    assert_eq!(punts_a2[0].kind, "derp_egress");
    let raw_ka = super::punt::decode_hex_bytes(&punts_a2[0].payload_hex, 2048).unwrap();

    // Inject confirmation keepalive into B -> BOTH nodes now have confirmed Noise IK sessions!
    rt_b.inject_derp_payload(&crate::protocol::TailscaleDerpInjectRequest {
        from_pub_hex: encode_hex(&pub_a),
        payload_hex: encode_hex(&raw_ka[36..]),
    })
    .expect("inject keepalive into B");
    assert!(
        rt_a.status().peers[0].has_session,
        "A must have DERP session"
    );
    assert!(
        rt_b.status().peers[0].has_session,
        "B must have DERP session"
    );

    // #20021: Attach a live worker WgUncoveredIngressQueue to rt_b so DERP-relayed
    // decrypted plaintext is queued into real worker logical-ingress adjudication.
    let worker_q = Arc::new(crate::afxdp::wg_uncovered_forward::WgUncoveredIngressQueue::new());
    let mut qmap = BTreeMap::new();
    qmap.insert(0u32, Arc::clone(&worker_q));
    rt_b.wg_uncovered_queues.store(Arc::new(qmap));

    // Now send real inner IPv4 packet from A -> encap_egress_frame -> `derp_egress` -> B decrypts -> worker queue!
    assert!(
        rt_a.encap_egress_frame(&inner_eth, in_meta, &decision, &fwd_a, None)
            .is_none()
    );
    let data_punts = rt_a.drain_punted(8);
    assert_eq!(
        data_punts.len(),
        1,
        "expected encrypted data frame on derp_egress"
    );
    assert_eq!(data_punts[0].kind, "derp_egress");
    let raw_data = super::punt::decode_hex_bytes(&data_punts[0].payload_hex, 2048).unwrap();
    rt_b.inject_derp_payload(&crate::protocol::TailscaleDerpInjectRequest {
        from_pub_hex: encode_hex(&pub_a),
        payload_hex: encode_hex(&raw_data[36..]),
    })
    .expect("inject encrypted data into B");

    let mut drained_descs = Vec::new();
    let n_drained = worker_q.drain_tailscale_derp_into(&mut drained_descs, 8);
    assert_eq!(
        n_drained, 1,
        "DERP-relayed decrypted inner packet MUST be delivered to worker ingress queue (#20021)"
    );
    let mut fwd_b = ForwardingState::default();
    fwd_b.tailscale = Arc::new(rt_b);
    fwd_b.ifindex_to_name.insert(88, "ts0".into());
    fwd_b.ifindex_to_zone_id.insert(88, 3);
    let (injected_eth, injected_meta) = crate::afxdp::wg_uncovered_forward::build_injected_packet(
        &drained_descs[0],
        &fwd_b,
        crate::afxdp::ValidationState {
            config_generation: 1,
            fib_generation: 1,
            ..Default::default()
        },
        0,
    )
    .expect("build_injected_packet must build logical-ingress frame for Tailscale DERP");
    assert_eq!(injected_meta.ingress_ifindex, 88);
    assert_eq!(injected_meta.ingress_zone, 3);
    assert_eq!(&injected_eth[14..], inner_ip.as_slice());

    let st_b = fwd_b.tailscale.status();
    assert_eq!(
        st_b.wg_fastpath_rx_packets, 1,
        "B should have decrypted and queued the DERP-relayed data packet"
    );
    assert_eq!(
        st_b.wg_fastpath_drops, 0,
        "DERP confirmation keepalive must not count as a drop"
    );
    assert!(
        st_b.wg_fastpath_rx_bytes >= inner_ip.len() as u64,
        "B rx_bytes must account for inner payload"
    );
}

#[test]
fn recreated_ts0_ifindex_matches_in_o1_19611() {
    let rt = TailscaleRuntime::default();
    rt.apply_claim(&TailscaleClaimRequest {
        interface: "ts0".into(),
        listen_port: 41641,
        ha_active: true,
        logical_ifindex: 77,
        tailscale_local_privkey_hex: sample_privkey_hex(0x93).into(),
        ..Default::default()
    })
    .expect("claim");

    // Simulate `ts0` being recreated in kernel with new ifindex 88 while unrelated eth1 is 99.
    let mut fwd = ForwardingState::default();
    fwd.ifindex_to_name.insert(88, "ts0".into());
    fwd.ifindex_to_name.insert(99, "eth1".into());

    assert!(
        rt.matches_egress_ifindex_in(&fwd, 88),
        "recreated ts0 at ifindex 88 must still match in O(1)"
    );
    assert!(
        !rt.matches_egress_ifindex_in(&fwd, 99),
        "unrelated eth1 at ifindex 99 must not match"
    );
}

#[test]
fn drain_punt_summary_omits_peers_while_status_includes_them_19620() {
    let rt = TailscaleRuntime::default();
    rt.apply_claim(&TailscaleClaimRequest {
        interface: "ts0".into(),
        listen_port: 41641,
        ha_active: true,
        tailscale_local_privkey_hex: sample_privkey_hex(0x94).into(),
        ..Default::default()
    })
    .expect("claim");
    rt.sync_peers(&TailscalePeerSyncRequest {
        interface: "ts0".into(),
        peers: vec![
            TailscalePeerWire {
                public_key_hex: encode_hex(&[0x41u8; 32]),
                allowed_ips: vec!["100.64.0.2/32".into()],
                ..Default::default()
            },
            TailscalePeerWire {
                public_key_hex: encode_hex(&[0x42u8; 32]),
                allowed_ips: vec!["100.64.0.3/32".into()],
                ..Default::default()
            },
        ],
    ..Default::default() })
    .expect("sync");

    let summary = rt.status_summary();
    assert_eq!(summary.peer_count, 2);
    assert!(
        summary.peers.is_empty(),
        "status_summary must omit per-peer rows"
    );

    let full = rt.status();
    assert_eq!(full.peer_count, 2);
    assert_eq!(full.peers.len(), 2, "full status must return all peer rows");
}

#[test]
fn expired_wg_session_reports_has_session_false_19626() {
    let rt = TailscaleRuntime::default();
    rt.apply_claim(&TailscaleClaimRequest {
        interface: "ts0".into(),
        listen_port: 41641,
        ha_active: true,
        tailscale_local_privkey_hex: sample_privkey_hex(0x95).into(),
        ..Default::default()
    })
    .expect("claim");
    let peer_pk = [0x55u8; 32];
    rt.sync_peers(&TailscalePeerSyncRequest {
        interface: "ts0".into(),
        peers: vec![TailscalePeerWire {
            public_key_hex: encode_hex(&peer_pk),
            endpoint: "198.51.100.9:41641".into(),
            allowed_ips: vec!["100.64.0.9/32".into()],
            local_index: 7001,
            peer_index: 7002,
            tailscale_send_key_hex: encode_hex(&[0xaau8; 32]).into(),
            tailscale_recv_key_hex: encode_hex(&[0xbbu8; 32]).into(),
            initiator: true,
            ..Default::default()
        }],
    ..Default::default() })
    .expect("sync");

    assert!(
        rt.status().peers[0].has_session,
        "fresh session must report has_session=true"
    );
    // Advance engine clock past REJECT_AFTER_TIME (180s) without calling expire_sessions yet.
    let eng = rt.wg_engine.load_full().unwrap();
    let expired_ts = monotonic_nanos() + 200_000_000_000;
    assert!(
        !eng.peer_has_usable_session(&peer_pk, expired_ts),
        "expired session (>180s) must not be usable"
    );
    let _ = eng.expire_sessions(expired_ts);
    assert!(
        !rt.status().peers[0].has_session,
        "expired session must report has_session=false"
    );
}
