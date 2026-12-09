// Tests for afxdp/tunnel.rs — relocated from inline
// `#[cfg(test)] mod tests` to keep tunnel.rs under the modularity-discipline
// LOC threshold. Loaded as a sibling submodule via
// `#[path = "tunnel_tests.rs"]` from tunnel.rs.

use super::*;

fn dummy_session_key(id: u16) -> SessionKey {
    SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        src_port: id,
        dst_port: 5201,
            discriminator: Default::default(),
            routing_domain: 0,
    }
}

#[test]
fn prune_local_tunnel_sessions_drops_old_entries_when_threshold_exceeded() {
    let now_ns = 100_000_000_000u64;
    let mut sessions = FastMap::default();
    let mut last_prune_ns = 0;
    for idx in 0..LOCAL_TUNNEL_SESSION_PRUNE_THRESHOLD {
        sessions.insert(
            dummy_session_key(idx as u16),
            now_ns.saturating_sub(LOCAL_TUNNEL_SESSION_STALE_NS + 1),
        );
    }
    sessions.insert(dummy_session_key(60000), now_ns);

    prune_local_tunnel_sessions(&mut sessions, &mut last_prune_ns, now_ns);

    assert_eq!(sessions.len(), 1);
    assert!(sessions.contains_key(&dummy_session_key(60000)));
    assert_eq!(last_prune_ns, now_ns);
}

#[test]
fn local_tunnel_io_error_is_fatal_for_permanent_tunnel_fd_errors() {
    assert!(local_tunnel_io_error_is_fatal(
        &io::Error::from_raw_os_error(libc::EINVAL,)
    ));
    assert!(local_tunnel_io_error_is_fatal(
        &io::Error::from_raw_os_error(libc::EBADF,)
    ));
    assert!(local_tunnel_io_error_is_fatal(
        &io::Error::from_raw_os_error(libc::EBADFD,)
    ));
    assert!(local_tunnel_io_error_is_fatal(
        &io::Error::from_raw_os_error(libc::ENODEV,)
    ));
    assert!(local_tunnel_io_error_is_fatal(
        &io::Error::from_raw_os_error(libc::ENXIO,)
    ));
}

#[test]
fn local_tunnel_io_error_is_not_fatal_for_retryable_io() {
    assert!(!local_tunnel_io_error_is_fatal(&io::Error::from(
        io::ErrorKind::WouldBlock
    ),));
    assert!(!local_tunnel_io_error_is_fatal(&io::Error::from(
        io::ErrorKind::Interrupted
    ),));
    assert!(!local_tunnel_io_error_is_fatal(
        &io::Error::from_raw_os_error(libc::ETIMEDOUT),
    ));
}

// #16520: fixture with two bound bindings on ifindex 10 (+ one on 11).
fn select_fixture() -> (
    BTreeMap<u32, BindingIdentity>,
    BTreeMap<u32, Arc<BindingLiveState>>,
    Arc<BindingLiveState>,
    Arc<BindingLiveState>,
    Arc<BindingLiveState>,
) {
    let live_a = Arc::new(BindingLiveState::new());
    live_a.bound.store(true, Ordering::Relaxed);
    let live_b = Arc::new(BindingLiveState::new());
    live_b.bound.store(true, Ordering::Relaxed);
    let live_other = Arc::new(BindingLiveState::new());
    live_other.bound.store(true, Ordering::Relaxed);
    let identities = BTreeMap::from([
        (
            1,
            BindingIdentity {
                slot: 1,
                queue_id: 0,
                worker_id: 0,
                interface: Arc::<str>::from("ge-0-0-0"),
                ifindex: 10,
            },
        ),
        (
            2,
            BindingIdentity {
                slot: 2,
                queue_id: 1,
                worker_id: 0,
                interface: Arc::<str>::from("ge-0-0-0"),
                ifindex: 10,
            },
        ),
        (
            3,
            BindingIdentity {
                slot: 3,
                queue_id: 0,
                worker_id: 0,
                interface: Arc::<str>::from("ge-0-0-1"),
                ifindex: 11,
            },
        ),
    ]);
    let live = BTreeMap::from([
        (1, live_a.clone()),
        (2, live_b.clone()),
        (3, live_other.clone()),
    ]);
    (identities, live, live_a, live_b, live_other)
}

#[test]
fn select_live_binding_same_flow_stays_on_same_binding_16520() {
    let (identities, live, _a, _b, _other) = select_fixture();
    let key = dummy_session_key(1000);
    // Regression: pre-fix per-packet counter alternated bindings for
    // consecutive packets of this flow. Now repeated selection with
    // the same flow key must always return the identical binding.
    let first =
        select_live_binding_for_ifindex(&identities, &live, 10, Some(&key)).expect("first");
    for _ in 0..16 {
        let next =
            select_live_binding_for_ifindex(&identities, &live, 10, Some(&key)).expect("repeat");
        assert!(
            Arc::ptr_eq(&first, &next),
            "same flow must not spray across bindings"
        );
    }
}

#[test]
fn select_live_binding_distinct_flows_spread_16520() {
    let (identities, live, live_a, live_b, _other) = select_fixture();
    // Distinct flows must still spread across both bindings.
    let mut seen_a = false;
    let mut seen_b = false;
    for id in 0..256u16 {
        let key = dummy_session_key(id);
        let picked =
            select_live_binding_for_ifindex(&identities, &live, 10, Some(&key)).expect("flow");
        if Arc::ptr_eq(&picked, &live_a) {
            seen_a = true;
        } else if Arc::ptr_eq(&picked, &live_b) {
            seen_b = true;
        } else {
            panic!("flow on ifindex 10 picked a binding for another ifindex");
        }
    }
    assert!(seen_a && seen_b, "distinct flows must spread over bindings");
}

#[test]
fn select_live_binding_flowless_uses_fixed_binding_16520() {
    let (identities, live, live_a, _b, _other) = select_fixture();
    // Flowless packets pin to the first bound binding every time,
    // never spray; unknown ifindex still yields None.
    for _ in 0..8 {
        let picked = select_live_binding_for_ifindex(&identities, &live, 10, None)
            .expect("flowless");
        assert!(Arc::ptr_eq(&picked, &live_a));
    }
    assert!(select_live_binding_for_ifindex(&identities, &live, 12, None).is_none());
    assert!(select_live_binding_for_ifindex(
        &identities,
        &live,
        12,
        Some(&dummy_session_key(1))
    )
    .is_none());
}

#[test]
fn select_live_binding_skips_unbound_and_missing_16520() {
    let (identities, mut live, live_a, _b, _other) = select_fixture();
    // Unbind B: every flow (and flowless) must land on A, the only
    // bound candidate — hash modulo is over bound candidates only.
    live.get(&2).unwrap().bound.store(false, Ordering::Relaxed);
    for id in 0..32u16 {
        let key = dummy_session_key(id);
        let picked =
            select_live_binding_for_ifindex(&identities, &live, 10, Some(&key)).expect("flow");
        assert!(Arc::ptr_eq(&picked, &live_a));
    }
    // Remove A from live map entirely: only unbound B remains -> None.
    live.remove(&1);
    assert!(select_live_binding_for_ifindex(
        &identities,
        &live,
        10,
        Some(&dummy_session_key(1))
    )
    .is_none());
}

// --- #1881 D.1b rotation gate -----------------------------------------

use super::super::test_fixtures::native_gre_snapshot;

fn gre1881_state() -> ForwardingState {
    // native_gre_snapshot: GRE endpoint id=1, logical ifindex 362,
    // attachment label "gr-0-0-0" (linux_name).
    build_forwarding_state(&native_gre_snapshot(false))
}

#[test]
fn endpoint_attachment_valid_accepts_matching_attachment() {
    let state = gre1881_state();
    assert!(endpoint_attachment_valid(&state, 1, 362, "gr-0-0-0"));
}

#[test]
fn endpoint_attachment_valid_rejects_missing_id_and_drift() {
    let state = gre1881_state();
    assert!(
        !endpoint_attachment_valid(&state, 2, 362, "gr-0-0-0"),
        "absent id must park (removed endpoint)"
    );
    assert!(
        !endpoint_attachment_valid(&state, 1, 363, "gr-0-0-0"),
        "ifindex drift must park (reattached endpoint)"
    );
    assert!(
        !endpoint_attachment_valid(&state, 1, 362, "gr-0-0-1"),
        "name drift must park (renamed attachment)"
    );
}

#[test]
fn endpoint_attachment_valid_rejects_mode_flip() {
    let mut state = gre1881_state();
    state
        .tunnel_endpoints
        .get_mut(&1)
        .expect("fixture endpoint")
        .mode = "wireguard".to_string();
    state
        .tunnel_endpoints
        .get_mut(&1)
        .expect("fixture endpoint")
        .kind = crate::afxdp::TunnelKind::WireGuard;
    assert!(
        !endpoint_attachment_valid(&state, 1, 362, "gr-0-0-0"),
        "same-id mode flip must park — the #1873 owner check cannot \
         detect a thread reading the wrong TUN (Codex plan r1 MAJOR 1)"
    );
}

// --- #1881 delivery-drain stop latency (Codex plan r1 MAJOR 2) --------

#[test]
fn drain_local_tunnel_deliveries_observes_stop_under_busy_producer() {
    let (tx, rx) = mpsc::sync_channel::<Vec<u8>>(8);
    let stop = Arc::new(AtomicBool::new(true));
    let recent = Arc::new(Mutex::new(ExceptionEventRing::new()));
    let producer_quit = Arc::new(AtomicBool::new(false));
    let producer_quit_clone = producer_quit.clone();
    let producer = thread::spawn(move || {
        // Busy producer: keep the queue non-empty for the whole test.
        while !producer_quit_clone.load(Ordering::Relaxed) {
            let _ = tx.try_send(vec![0u8; 64]);
        }
    });
    let started = std::time::Instant::now();
    let mut sink: Vec<u8> = Vec::new();
    let outcome = {
        let mut write_packet = |buf: &[u8]| {
            sink.extend_from_slice(buf);
            Ok(())
        };
        drain_local_tunnel_deliveries(&mut write_packet, &rx, &stop, "gre1881drain", &recent)
    };
    let elapsed = started.elapsed();
    producer_quit.store(true, Ordering::Relaxed);
    producer.join().expect("producer joins");
    assert!(
        matches!(outcome, LocalTunnelDrainOutcome::Stopped),
        "stop observed before any recv"
    );
    assert!(sink.is_empty(), "stopped drain consumes nothing");
    assert!(
        elapsed < Duration::from_millis(500),
        "stop must bound the drain even with a producer refilling the \
         queue (was unbounded pre-#1881): took {elapsed:?}"
    );
}

#[test]
fn drain_local_tunnel_deliveries_drains_then_returns_when_not_stopped() {
    let (tx, rx) = mpsc::sync_channel::<Vec<u8>>(8);
    tx.try_send(vec![1, 2, 3]).expect("queued");
    tx.try_send(vec![4, 5]).expect("queued");
    let stop = Arc::new(AtomicBool::new(false));
    let recent = Arc::new(Mutex::new(ExceptionEventRing::new()));
    let mut sink: Vec<u8> = Vec::new();
    let outcome = {
        let mut write_packet = |buf: &[u8]| {
            sink.extend_from_slice(buf);
            Ok(())
        };
        drain_local_tunnel_deliveries(&mut write_packet, &rx, &stop, "gre1881drain2", &recent)
    };
    assert!(matches!(outcome, LocalTunnelDrainOutcome::Drained));
    assert_eq!(sink, vec![1, 2, 3, 4, 5], "all queued deliveries written");
}

// --- #1881 write-vs-read fatal-errno split (live finding) -------------

#[test]
fn local_tunnel_write_error_einval_is_not_fatal() {
    // A TUN write EINVAL is a per-packet rejection (malformed inner),
    // observed live: the off-by-VLAN local-delivery slice made every
    // peer keepalive reply kill the thread (forever on pre-#1881
    // master; 15s respawn churn with liveness). Drop the packet, keep
    // the thread.
    let einval = io::Error::from_raw_os_error(libc::EINVAL);
    assert!(!local_tunnel_write_error_is_fatal(&einval));
    assert!(
        local_tunnel_io_error_is_fatal(&einval),
        "read-side EINVAL stays fatal (fd/iface-level condition)"
    );
    for code in [libc::EBADF, libc::EBADFD, libc::ENODEV, libc::ENXIO] {
        let err = io::Error::from_raw_os_error(code);
        assert!(
            local_tunnel_write_error_is_fatal(&err),
            "fd-death errnos stay fatal on writes too"
        );
    }
}

#[test]
fn drain_survives_einval_write_and_thread_keeps_draining() {
    // #2438: the write seam is now a closure (was an `impl Write` sink).
    // A per-packet EINVAL rejection is still non-fatal — drop, record,
    // keep draining.
    let mut einval_writer = |_buf: &[u8]| Err(io::Error::from_raw_os_error(libc::EINVAL));
    let (tx, rx) = mpsc::sync_channel::<Vec<u8>>(8);
    tx.try_send(vec![0u8, 0x50, 0x86, 0xdd]).expect("queued");
    let stop = Arc::new(AtomicBool::new(false));
    let recent = Arc::new(Mutex::new(ExceptionEventRing::new()));
    let outcome =
        drain_local_tunnel_deliveries(&mut einval_writer, &rx, &stop, "gre1881einval", &recent);
    assert!(
        matches!(outcome, LocalTunnelDrainOutcome::Drained),
        "EINVAL delivery write must NOT be FatalIo — the loop continues"
    );
    assert_eq!(
        recent.lock().unwrap().len(),
        1,
        "the rejected delivery is recorded as an exception"
    );
}

// --- #2438 GRE local-delivery TUN write: whole-packet (non-blocking) --
//
// The substantive no-remainder / WouldBlock-retry / partial-drop
// semantics live in `crate::slowpath::write_packet_nonblocking` (the
// helper the production drain closure calls) and are fail-on-revert
// tested there (slowpath.rs `nb_*` tests). At the drain level the
// invariant to pin is that ONE queued delivery is handed to the write
// seam EXACTLY ONCE with the WHOLE packet — never a second, remainder
// write. A restored `Write::write_all` remainder loop would re-issue a
// `buf[n..]` write on a short count; this asserts that never happens.

#[test]
fn drain_gre_delivery_calls_write_seam_once_with_whole_packet() {
    let observed_lens = std::cell::RefCell::new(Vec::<usize>::new());
    // A short-count drop (EMSGSIZE, the helper's genuine-partial errno).
    // Non-fatal — the loop continues; the delivery is dropped, not
    // resumed.
    let mut short_writer = |buf: &[u8]| -> io::Result<()> {
        observed_lens.borrow_mut().push(buf.len());
        Err(io::Error::from_raw_os_error(libc::EMSGSIZE))
    };
    let (tx, rx) = mpsc::sync_channel::<Vec<u8>>(8);
    tx.try_send(vec![0xAAu8; 100]).expect("queued");
    let stop = Arc::new(AtomicBool::new(false));
    let recent = Arc::new(Mutex::new(ExceptionEventRing::new()));
    let outcome =
        drain_local_tunnel_deliveries(&mut short_writer, &rx, &stop, "gre2438short", &recent);
    assert!(
        matches!(outcome, LocalTunnelDrainOutcome::Drained),
        "a short/partial packet write is a non-fatal drop, loop continues"
    );
    assert_eq!(
        observed_lens.into_inner(),
        vec![100usize],
        "the delivery write seam must be called exactly ONCE with the \
         WHOLE 100-byte packet — never a remainder write of len-n"
    );
    assert_eq!(
        recent.lock().unwrap().len(),
        1,
        "the dropped delivery is recorded as an exception"
    );
}

// --- #2303 GRE outer-header DSCP/ECN propagation ----------------------

/// Build a minimal well-formed inner IPv4 packet (20-byte header, no
/// L4 payload beyond the header) with the given TOS byte (DSCP high 6
/// bits + ECN low 2 bits) so the encap site has a real inner to copy.
fn inner_ipv4_with_tos(tos: u8) -> Vec<u8> {
    let mut pkt = vec![0u8; 20];
    pkt[0] = 0x45; // version 4, IHL 5
    pkt[1] = tos; // DSCP + ECN
    pkt[2..4].copy_from_slice(&20u16.to_be_bytes()); // total length
    pkt[8] = 64; // TTL (> 1 so the build-path decrement guard passes)
    pkt[9] = PROTO_TCP;
    pkt[12..16].copy_from_slice(&[10, 0, 0, 1]); // src
    pkt[16..20].copy_from_slice(&[10, 0, 0, 2]); // dst
    pkt
}

/// Resolution that points the gre1881 fixture endpoint (id=1, logical
/// ifindex 362, IPv6 outer) at itself with both MACs resolved, so
/// `encapsulate_native_gre_frame` builds a full frame (the #1873 R-C
/// gate requires egress_ifindex == endpoint.logical_ifindex).
fn gre_encap_resolution() -> ForwardingResolution {
    ForwardingResolution {
        disposition: ForwardingDisposition::ForwardCandidate,
        local_ifindex: 12,
        egress_ifindex: 362,
        tx_ifindex: 12,
        tunnel_endpoint_id: 1,
        next_hop: Some(IpAddr::V6("2001:559:8585:80::1".parse().unwrap())),
        neighbor_mac: Some([0x00, 0x11, 0x22, 0x33, 0x44, 0x55]),
        src_mac: Some([0x02, 0xbf, 0x72, 0x00, 0x50, 0x08]),
        tx_vlan_id: 80,
        source_ifindex: 0,
        route_mtu: 0,
        transport_route_mtu: 0,
        outer_egress_ifindex: 0,
    }
}

#[test]
fn gre_encap_copies_inner_dscp_ecn_to_outer_ipv6_traffic_class() {
    // #2303: the outer IPv6 Traffic Class must carry the inner DSCP+ECN,
    // not the pre-fix hardcoded 0. Inner TOS = EF (DSCP 46) + ECT(1)
    // (ECN 0b01) = (46 << 2) | 1 = 0xB9.
    let inner_tos = (46u8 << 2) | 0x01;
    let inner = inner_ipv4_with_tos(inner_tos);
    let inner_frame = wrap_raw_ip_packet_for_tunnel(&inner, libc::AF_INET as u8);

    let state = gre1881_state();
    let decision = SessionDecision {
        resolution: gre_encap_resolution(),
        nat: NatDecision::default(),
        install_table_domain: 0,
        install_table_check: 0,
    };
    let mut meta = ForwardPacketMeta::default();
    meta.addr_family = libc::AF_INET as u8;
    meta.protocol = PROTO_TCP;
    meta.l3_offset = 14;

    let out = encapsulate_native_gre_frame(&inner_frame, meta, &decision, &state)
        .expect("gre encap must build a frame");

    // Outer is IPv6 (fixture outer_family inet6). With a VLAN-80 tag the
    // L2 header is 18 bytes; the IPv6 Traffic Class spans the low nibble
    // of octet 0 and the high nibble of octet 1: TC = (b0 << 4) | (b1 >> 4).
    let ip = &out[18..];
    let outer_tc = (ip[0] << 4) | (ip[1] >> 4);
    assert_eq!(
        outer_tc, inner_tos,
        "outer IPv6 Traffic Class must equal the inner TOS (DSCP+ECN); \
         pre-#2303 this was hardcoded 0"
    );
    // Fail-on-revert sharpener: the byte must be non-zero (the exact
    // failure the hardcoded-0 path produced).
    assert_ne!(outer_tc, 0, "stripped DSCP/ECN regression");
}

/// #10865: even if the GRE caller carries a stale IPv4 stamp, an IPv6 inner
/// must not be emitted with PT=IPv4. This fixture is long enough and has an
/// IPv4-shaped length field so metadata-only trimming would previously have
/// built the mismatched GRE packet.
#[test]
fn gre_encap_refuses_metadata_family_that_disagrees_with_inner_nibble_10865() {
    let mut inner = vec![0u8; 80];
    inner[0] = 0x60; // bytes are IPv6
    inner[2..4].copy_from_slice(&40u16.to_be_bytes()); // IPv4-shaped total length
    inner[4..6].copy_from_slice(&40u16.to_be_bytes()); // IPv6 payload length
    inner[6] = PROTO_TCP;
    inner[7] = 64;
    let inner_frame = wrap_raw_ip_packet_for_tunnel(&inner, libc::AF_INET6 as u8);

    let state = gre1881_state();
    let decision = SessionDecision {
        resolution: gre_encap_resolution(),
        nat: NatDecision::default(),
        install_table_domain: 0,
        install_table_check: 0,
    };
    let mut meta = ForwardPacketMeta::default();
    meta.addr_family = libc::AF_INET as u8;
    meta.protocol = PROTO_TCP;
    meta.l3_offset = 14;

    assert!(
        encapsulate_native_gre_frame(&inner_frame, meta, &decision, &state).is_none(),
        "a stale IPv4 metadata stamp must not encode IPv6 bytes as PT=IPv4"
    );
}

/// Build a valid IPv4 inner packet of exactly `total` bytes (>= 20),
/// with the IPv4 total-length field set to `total` so
/// `packet_trimmed_len` keeps the whole buffer (no trim).
fn inner_ipv4_of_len(total: usize) -> Vec<u8> {
    assert!(total >= 20 && total <= u16::MAX as usize);
    let mut pkt = vec![0u8; total];
    pkt[0] = 0x45; // version 4, IHL 5
    pkt[1] = 0; // TOS
    pkt[2..4].copy_from_slice(&(total as u16).to_be_bytes()); // total length
    pkt[8] = 64; // TTL
    pkt[9] = PROTO_TCP;
    pkt[12..16].copy_from_slice(&[10, 0, 0, 1]); // src
    pkt[16..20].copy_from_slice(&[10, 0, 0, 2]); // dst
    pkt
}

// --- #2331 native-GRE encap DF-set oversized-outer MTU guard -----------

use super::super::gre::{gre_encapped_outer_len, GRE_ENCAP_DF_OVERSIZE_DROPS};

/// The pure outer-L3 arithmetic must fold in the GRE key bytes (already
/// part of `gre_len`) and EXCLUDE the L2 header. Fail-on-revert: if the
/// helper ever starts counting eth/VLAN, or drops the key term, the
/// expected sums below diverge.
#[test]
fn gre_encapped_outer_len_is_outer_l3_only() {
    // IPv6 outer (40) + GRE no-key (4) + 1000 inner = 1044.
    assert_eq!(gre_encapped_outer_len(40, 4, 1000), 1044);
    // IPv4 outer (20) + GRE with key (8) + 1000 inner = 1028; the 4-byte
    // key adds exactly 4 vs the no-key (20 + 4 + 1000 = 1024) case.
    assert_eq!(gre_encapped_outer_len(20, 8, 1000), 1028);
    assert_eq!(gre_encapped_outer_len(20, 4, 1000), 1024);
}

#[test]
fn gre_encap_drops_oversized_df_outer_and_bumps_counter() {
    // The gre1881 fixture is IPv6-outer (40-byte outer IP), no key
    // (gre_len 4), 1500-byte transport MTU. Discover the resolved outer
    // MTU, then size the inner so the built outer L3 (40 + 4 + inner)
    // exceeds it by one byte — the DF-set / un-fragmentable oversized
    // case the builder must refuse.
    let state = gre1881_state();
    let decision = SessionDecision {
        resolution: gre_encap_resolution(),
        nat: NatDecision::default(),
        install_table_domain: 0,
        install_table_check: 0,
    };
    let endpoint = state.tunnel_endpoints.get(&1).expect("fixture endpoint");
    let outer_mtu = tunnel_outer_mtu(&state, &decision, endpoint);
    assert!(outer_mtu > 64, "fixture outer MTU should be ~1500");

    // outer L3 = 40 (IPv6) + 4 (GRE no-key) + inner_len; pick inner_len so
    // the outer is exactly outer_mtu + 1.
    let inner_len = outer_mtu + 1 - (40 + 4);
    let inner = inner_ipv4_of_len(inner_len);
    let inner_frame = wrap_raw_ip_packet_for_tunnel(&inner, libc::AF_INET as u8);
    let mut meta = ForwardPacketMeta::default();
    meta.addr_family = libc::AF_INET as u8;
    meta.protocol = PROTO_TCP;
    meta.l3_offset = 14;

    let before = GRE_ENCAP_DF_OVERSIZE_DROPS.load(Ordering::Relaxed);
    let out = encapsulate_native_gre_frame(&inner_frame, meta, &decision, &state);

    assert!(
        out.is_none(),
        "an outer datagram larger than the transport MTU must NOT be \
         emitted (DF-set / un-fragmentable blackhole) — pre-#2331 it was"
    );
    // `>=` not `== before + 1`: GRE_ENCAP_DF_OVERSIZE_DROPS is a
    // process-global static and the other oversize tests (key-present)
    // may bump it between the snapshots when tests run in parallel.
    assert!(
        GRE_ENCAP_DF_OVERSIZE_DROPS.load(Ordering::Relaxed) >= before + 1,
        "the oversized-DF-outer drop must advance the counter"
    );
}

#[test]
fn gre_encap_emits_when_outer_within_mtu() {
    // Same fixture, but size the inner so the outer L3 is exactly at the
    // MTU — the legitimate in-MTU case must still build a frame.
    let state = gre1881_state();
    let decision = SessionDecision {
        resolution: gre_encap_resolution(),
        nat: NatDecision::default(),
        install_table_domain: 0,
        install_table_check: 0,
    };
    let endpoint = state.tunnel_endpoints.get(&1).expect("fixture endpoint");
    let outer_mtu = tunnel_outer_mtu(&state, &decision, endpoint);

    let inner_len = outer_mtu - (40 + 4); // outer L3 == outer_mtu exactly
    let inner = inner_ipv4_of_len(inner_len);
    let inner_frame = wrap_raw_ip_packet_for_tunnel(&inner, libc::AF_INET as u8);
    let mut meta = ForwardPacketMeta::default();
    meta.addr_family = libc::AF_INET as u8;
    meta.protocol = PROTO_TCP;
    meta.l3_offset = 14;

    let out = encapsulate_native_gre_frame(&inner_frame, meta, &decision, &state);

    // The Some(_) return is the fail-on-revert signal here: an outer
    // exactly AT the MTU must still build a frame (the guard is strictly
    // `>`, not `>=`). We do NOT assert the global drop counter is
    // unchanged — it is a process-global static shared with the parallel
    // oversize tests, which would race a `== before` check.
    assert!(
        out.is_some(),
        "an outer exactly AT the transport MTU must still be emitted"
    );
}

#[test]
fn gre_encap_mtu_accounts_for_4byte_key() {
    // Boundary test: pick an inner_len so the NO-key outer (gre_len 4) is
    // exactly at the MTU, then flip the endpoint to key-present (gre_len
    // 8). The extra 4 key bytes push the same inner one over the MTU —
    // proving the key is folded into the MTU math (#2331 / issue's
    // key-present requirement). No-key: emits. Key-present: drops.
    let mut state = gre1881_state();
    let decision = SessionDecision {
        resolution: gre_encap_resolution(),
        nat: NatDecision::default(),
        install_table_domain: 0,
        install_table_check: 0,
    };
    let endpoint = state.tunnel_endpoints.get(&1).expect("fixture endpoint");
    let outer_mtu = tunnel_outer_mtu(&state, &decision, endpoint);

    // outer L3 (no key) = 40 + 4 + inner_len == outer_mtu exactly.
    let inner_len = outer_mtu - (40 + 4);
    let inner = inner_ipv4_of_len(inner_len);
    let inner_frame = wrap_raw_ip_packet_for_tunnel(&inner, libc::AF_INET as u8);
    let mut meta = ForwardPacketMeta::default();
    meta.addr_family = libc::AF_INET as u8;
    meta.protocol = PROTO_TCP;
    meta.l3_offset = 14;

    // No key: at the MTU, must emit.
    assert!(
        encapsulate_native_gre_frame(&inner_frame, meta, &decision, &state).is_some(),
        "no-key outer exactly at MTU must emit"
    );

    // Flip the endpoint to key-present: the +4 key bytes tip it oversize.
    state
        .tunnel_endpoints
        .get_mut(&1)
        .expect("fixture endpoint")
        .key = 0x1234_5678;

    let before = GRE_ENCAP_DF_OVERSIZE_DROPS.load(Ordering::Relaxed);
    let out = encapsulate_native_gre_frame(&inner_frame, meta, &decision, &state);
    assert!(
        out.is_none(),
        "with a 4-byte GRE key the same inner exceeds the MTU and must \
         be dropped — the key bytes MUST be counted in the MTU math"
    );
    // `>=`: process-global static, parallel-test-safe (see the sibling
    // oversize test's note).
    assert!(
        GRE_ENCAP_DF_OVERSIZE_DROPS.load(Ordering::Relaxed) >= before + 1,
        "key-present oversize must advance the counter"
    );
}

#[test]
fn inner_tos_byte_reads_ipv4_and_ipv6() {
    // IPv4: TOS is octet 1.
    let v4 = inner_ipv4_with_tos(0xB9);
    assert_eq!(
        crate::afxdp::gre::inner_tos_byte(&v4, libc::AF_INET as u8),
        0xB9
    );

    // IPv6: TC spans the low nibble of octet 0 and high nibble of octet 1.
    // Encode TC = 0xB9: octet0 low nibble = 0xB, octet1 high nibble = 0x9.
    let mut v6 = vec![0u8; 40];
    v6[0] = 0x60 | 0x0B; // version 6 + TC high nibble
    v6[1] = 0x90; // TC low nibble in the high nibble of octet 1
    assert_eq!(
        crate::afxdp::gre::inner_tos_byte(&v6, libc::AF_INET6 as u8),
        0xB9
    );

    // Too-short / unknown family fall back to 0, never panic.
    assert_eq!(crate::afxdp::gre::inner_tos_byte(&[], libc::AF_INET as u8), 0);
    assert_eq!(
        crate::afxdp::gre::inner_tos_byte(&v4, 99u8),
        0,
        "unknown family yields 0"
    );
}

// --- #5381 native-GRE encap: borrowed inner, single copy ---------------
//
// `encapsulate_native_gre_frame` used to `.to_vec()` the inner packet
// (redundant heap alloc + copy) and THEN `copy_from_slice` it into the
// output frame — two copies on the egress fast path. #5381 replaces the
// `.to_vec()` with a borrowed slice into `inner_frame`; every use of the
// inner is read-only, so the wire output is unchanged and the copy count
// drops from two to one.
//
// This is a PERF fix: reverting to `.to_vec()` produces a byte-identical
// frame, so a pure byte-equality test cannot go RED on the revert. It is
// therefore a REGRESSION GUARD — it pins that the alloc removal keeps the
// built frame byte-for-byte correct. The alloc removal itself is verified
// by inspection (one fewer `Vec` allocation on the path; see gre.rs). The
// guard is sharpened against the borrow/reslice math the fix touches: the
// inner buffer carries trailing slack beyond its IPv4 total-length, and
// the emitted inner region MUST be the TRIMMED bytes only (the slack must
// never leak into the encapsulated output).
#[test]
fn gre_encap_output_is_byte_identical_and_trims_inner_slack() {
    // Inner IPv4: 20-byte header declaring total_length = 40, a
    // distinctive 20-byte payload, then 20 bytes of 0xEE trailing slack
    // that `packet_trimmed_len` must drop. If the #5381 reslice math were
    // wrong (wrong offset/length, or slicing the untrimmed backing), the
    // slack would leak or the payload would shift — this test would fail.
    let inner_declared = 40usize;
    let slack = 20usize;
    let mut inner = vec![0u8; inner_declared + slack];
    inner[0] = 0x45; // version 4, IHL 5
    inner[1] = 0x00; // TOS 0 -> outer IPv6 Traffic Class 0
    inner[2..4].copy_from_slice(&(inner_declared as u16).to_be_bytes()); // total length = 40
    inner[8] = 64; // TTL
    inner[9] = PROTO_TCP;
    inner[12..16].copy_from_slice(&[10, 0, 0, 1]); // src
    inner[16..20].copy_from_slice(&[10, 0, 0, 2]); // dst
    for (i, b) in inner[20..40].iter_mut().enumerate() {
        *b = 0xA0 + i as u8; // distinctive payload pattern
    }
    for b in inner[40..].iter_mut() {
        *b = 0xEE; // trailing slack — must NOT appear in the output
    }
    let expected_inner = inner[..inner_declared].to_vec();

    let inner_frame = wrap_raw_ip_packet_for_tunnel(&inner, libc::AF_INET as u8);

    let state = gre1881_state();
    let decision = SessionDecision {
        resolution: gre_encap_resolution(),
        nat: NatDecision::default(),
        install_table_domain: 0,
        install_table_check: 0,
    };
    let mut meta = ForwardPacketMeta::default();
    meta.addr_family = libc::AF_INET as u8;
    meta.protocol = PROTO_TCP;
    meta.l3_offset = 14;

    let out = encapsulate_native_gre_frame(&inner_frame, meta, &decision, &state)
        .expect("gre encap must build a frame");

    // Independently derive the expected wire frame from the fixture
    // constants (gre1881 endpoint: IPv6 outer, no key, ttl 64, src
    // 2001:559:8585:80::8, dst 2602:ffd3:0:2::7; resolution: VLAN 80,
    // dst_mac 00:11:22:33:44:55, src_mac 02:bf:72:00:50:08).
    let mut expected = Vec::new();
    // Ethernet + 802.1Q VLAN-80 tag (18 bytes).
    expected.extend_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]); // dst mac
    expected.extend_from_slice(&[0x02, 0xbf, 0x72, 0x00, 0x50, 0x08]); // src mac
    expected.extend_from_slice(&0x8100u16.to_be_bytes()); // TPID 802.1Q
    expected.extend_from_slice(&80u16.to_be_bytes()); // TCI: PCP0/DEI0/VID80
    expected.extend_from_slice(&0x86ddu16.to_be_bytes()); // ethertype IPv6
    // Outer IPv6 header (40 bytes).
    let payload_len = (4 + inner_declared) as u16; // GRE(4) + inner
    expected.push(0x60); // version 6, TC high nibble 0
    expected.push(0x00); // TC low nibble 0, flow-label high nibble 0
    expected.push(0x00); // flow label
    expected.push(0x00); // flow label
    expected.extend_from_slice(&payload_len.to_be_bytes());
    expected.push(crate::ip_proto::PROTO_GRE); // next header
    expected.push(64); // hop limit (endpoint ttl)
    expected.extend_from_slice(
        &"2001:559:8585:80::8"
            .parse::<std::net::Ipv6Addr>()
            .unwrap()
            .octets(),
    );
    expected.extend_from_slice(
        &"2602:ffd3:0:2::7"
            .parse::<std::net::Ipv6Addr>()
            .unwrap()
            .octets(),
    );
    // GRE header (4 bytes, no key): flags 0x0000, proto 0x0800 (inner IPv4).
    expected.extend_from_slice(&0x0000u16.to_be_bytes());
    expected.extend_from_slice(&0x0800u16.to_be_bytes());
    // Inner packet — TRIMMED (slack dropped).
    expected.extend_from_slice(&expected_inner);

    assert_eq!(
        out.len(),
        18 + 40 + 4 + inner_declared,
        "frame length = eth/VLAN(18) + IPv6 outer(40) + GRE(4) + trimmed inner(40)"
    );
    assert_eq!(
        out, expected,
        "#5381: the borrowed-inner encap must emit a byte-identical frame; \
         the trailing 0xEE slack must be trimmed, not copied"
    );
    // Explicit sharpener on the region the fix touches: the inner bytes
    // land verbatim at offset 62 and carry no slack.
    assert_eq!(
        &out[62..], &expected_inner[..],
        "inner region must equal the trimmed inner packet exactly"
    );
    assert!(
        !out[62..].contains(&0xEE),
        "trailing slack must never leak into the encapsulated inner"
    );
}

// --- #2315 RFC 6040 §4.2 decap-side ECN combine -----------------------

use super::super::gre::{
    apply_decap_ecn_combine, decap_ecn_combine, DecapEcn, GRE_DECAP_ECN_ILLEGAL_DROPS,
};

// 2-bit ECN codepoints (low 2 bits of the DiffServ octet).
const NOT_ECT: u8 = 0b00;
const ECT_1: u8 = 0b01;
const ECT_0: u8 = 0b10;
const CE: u8 = 0b11;

#[test]
fn rfc6040_combine_table_is_exact() {
    // The full 4×4 RFC 6040 §4.2 decapsulation table. Rows = arriving
    // inner ECN; columns = arriving outer ECN. Every cell is asserted
    // so a future edit that flips one entry fails here.
    use DecapEcn::*;
    let table: [[(u8, DecapEcn); 4]; 4] = [
        // inner Not-ECT: outer CE is the illegal combo (Drop); else Keep.
        [
            (NOT_ECT, Keep),
            (ECT_0, Keep),
            (ECT_1, Keep),
            (CE, Drop),
        ],
        // inner ECT(0): outer CE → SetCe; outer ECT(1) → Keep (MAY,
        // compliant); else Keep.
        [
            (NOT_ECT, Keep),
            (ECT_0, Keep),
            (ECT_1, Keep),
            (CE, SetCe),
        ],
        // inner ECT(1): outer CE → SetCe; else Keep.
        [
            (NOT_ECT, Keep),
            (ECT_0, Keep),
            (ECT_1, Keep),
            (CE, SetCe),
        ],
        // inner CE: already the strongest signal — always Keep.
        [(NOT_ECT, Keep), (ECT_0, Keep), (ECT_1, Keep), (CE, Keep)],
    ];
    let inner_codes = [NOT_ECT, ECT_0, ECT_1, CE];
    for (row, inner) in inner_codes.iter().enumerate() {
        for (outer, expect) in table[row].iter() {
            assert_eq!(
                decap_ecn_combine(*inner, *outer),
                *expect,
                "RFC 6040 §4.2 cell inner={inner:#04b} outer={outer:#04b} \
                 must be {expect:?}"
            );
        }
    }
}

#[test]
fn rfc6040_combine_masks_high_bits() {
    // High DSCP bits in the byte must not leak into the ECN decision —
    // only the low 2 bits matter.
    assert_eq!(
        decap_ecn_combine(0xFC | ECT_0, 0xFC | CE),
        DecapEcn::SetCe,
        "DSCP bits must be masked off before the combine"
    );
    assert_eq!(
        decap_ecn_combine(0xFC | NOT_ECT, 0xFC | CE),
        DecapEcn::Drop,
        "DSCP bits must not turn the illegal combo into a keep"
    );
}

/// Validate an IPv4 header checksum. The folded one's-complement sum
/// over the full header (including the checksum field) is 0xFFFF for a
/// valid header; `checksum16` returns the one's-complement of that
/// folded sum, so a valid header verifies as 0.
fn ipv4_header_checksum_ok(packet: &[u8]) -> bool {
    let ihl = usize::from(packet[0] & 0x0f) * 4;
    crate::afxdp::frame::checksum16(&packet[..ihl]) == 0
}

#[test]
fn apply_decap_combine_sets_ipv4_ce_and_recomputes_checksum() {
    // Inner IPv4, ECT(0), valid checksum. Outer CE → inner must become
    // CE and the IPv4 header checksum must stay valid after the TOS
    // byte changed.
    // Test-local counter so the "must not bump" assertion is
    // deterministic regardless of parallel tests touching the global.
    let counter = AtomicU64::new(0);
    let mut inner = inner_ipv4_with_tos((0u8 << 2) | ECT_0); // DSCP 0, ECT(0)
    // Seed a correct checksum for the starting header.
    inner[10] = 0;
    inner[11] = 0;
    let cs = crate::afxdp::frame::checksum16(&inner[..20]);
    inner[10..12].copy_from_slice(&cs.to_be_bytes());
    assert!(ipv4_header_checksum_ok(&inner), "fixture must start valid");

    let forward = apply_decap_ecn_combine(&mut inner, libc::AF_INET as u8, CE, &counter);
    assert!(forward, "ECT inner + outer CE forwards (after CE upgrade)");
    assert_eq!(inner[1] & 0x03, CE, "inner ECN must be upgraded to CE");
    assert_eq!(inner[1] >> 2, 0, "inner DSCP must be untouched (was 0)");
    assert!(
        ipv4_header_checksum_ok(&inner),
        "IPv4 header checksum must be recomputed after the TOS change"
    );
    assert_eq!(
        counter.load(Ordering::Relaxed),
        0,
        "a legal upgrade must not bump the illegal-drop counter"
    );
}

#[test]
fn apply_decap_combine_preserves_dscp_on_ce_upgrade() {
    // EF (DSCP 46) + ECT(1), outer CE → DSCP stays 46, ECN becomes CE.
    let mut inner = inner_ipv4_with_tos((46u8 << 2) | ECT_1);
    inner[10] = 0;
    inner[11] = 0;
    let cs = crate::afxdp::frame::checksum16(&inner[..20]);
    inner[10..12].copy_from_slice(&cs.to_be_bytes());

    assert!(apply_decap_ecn_combine(
        &mut inner,
        libc::AF_INET as u8,
        CE,
        &GRE_DECAP_ECN_ILLEGAL_DROPS,
    ));
    assert_eq!(inner[1] >> 2, 46, "DSCP (EF) must survive the CE upgrade");
    assert_eq!(inner[1] & 0x03, CE);
    assert!(ipv4_header_checksum_ok(&inner));
}

#[test]
fn apply_decap_combine_drops_illegal_ipv4_combo_and_counts() {
    // Inner Not-ECT + outer CE → drop + counter bump.
    let before = GRE_DECAP_ECN_ILLEGAL_DROPS.load(Ordering::Relaxed);
    let mut inner = inner_ipv4_with_tos((34u8 << 2) | NOT_ECT); // AF41, Not-ECT
    let forward = apply_decap_ecn_combine(
        &mut inner,
        libc::AF_INET as u8,
        CE,
        &GRE_DECAP_ECN_ILLEGAL_DROPS,
    );
    assert!(!forward, "outer CE over a Not-ECT inner must DROP (§4.2)");
    // `>=` not `== before + 1`: GRE_DECAP_ECN_ILLEGAL_DROPS is a
    // process-global static and other parallel tests (the IPv6 drop test,
    // the WG-wiring test) may bump it between the snapshots.
    assert!(
        GRE_DECAP_ECN_ILLEGAL_DROPS.load(Ordering::Relaxed) >= before + 1,
        "the illegal-combo drop must advance the counter"
    );
}

#[test]
fn apply_decap_combine_keeps_inner_when_outer_not_congested() {
    // Outer Not-ECT must never touch the inner (no checksum change, no
    // ECN change), even for an ECN-capable inner.
    let mut inner = inner_ipv4_with_tos((10u8 << 2) | ECT_0);
    inner[10] = 0;
    inner[11] = 0;
    let cs = crate::afxdp::frame::checksum16(&inner[..20]);
    inner[10..12].copy_from_slice(&cs.to_be_bytes());
    let snapshot = inner.clone();

    assert!(apply_decap_ecn_combine(
        &mut inner,
        libc::AF_INET as u8,
        NOT_ECT,
        &GRE_DECAP_ECN_ILLEGAL_DROPS,
    ));
    assert_eq!(
        inner, snapshot,
        "outer Not-ECT must leave the inner byte-for-byte unchanged"
    );
}

#[test]
fn apply_decap_combine_sets_ipv6_ce_without_checksum() {
    // Inner IPv6 with DSCP 0 + ECT(0). The Traffic Class spans the low
    // nibble of octet 0 and the high nibble of octet 1; ECN is the low 2
    // bits of TC = bits 4-5 of octet 1. Start: version 6 + TC high
    // nibble 0 (octet0 = 0x60); ECN(ECT0) in octet1 high nibble
    // (octet1 = ECT_0 << 4 = 0x20).
    let mut v6 = vec![0u8; 40];
    v6[0] = 0x60; // version 6, TC high nibble = 0 (DSCP top bits 0)
    v6[1] = ECT_0 << 4; // ECN = ECT(0) in the high nibble of octet 1
    let snapshot_octet0 = v6[0];

    assert!(apply_decap_ecn_combine(
        &mut v6,
        libc::AF_INET6 as u8,
        CE,
        &GRE_DECAP_ECN_ILLEGAL_DROPS,
    ));
    // ECN = (octet1 >> 4) & 0x03 must be CE.
    assert_eq!((v6[1] >> 4) & 0x03, CE, "inner IPv6 ECN must become CE");
    assert_eq!(
        v6[0], snapshot_octet0,
        "octet 0 (version + DSCP high bits) untouched"
    );
}

#[test]
fn apply_decap_combine_drops_illegal_ipv6_combo_and_counts() {
    let before = GRE_DECAP_ECN_ILLEGAL_DROPS.load(Ordering::Relaxed);
    let mut v6 = vec![0u8; 40];
    v6[0] = 0x60;
    v6[1] = (NOT_ECT) << 4; // inner Not-ECT
    assert!(!apply_decap_ecn_combine(
        &mut v6,
        libc::AF_INET6 as u8,
        CE,
        &GRE_DECAP_ECN_ILLEGAL_DROPS,
    ));
    // `>=`: process-global static; parallel tests may also bump it.
    assert!(GRE_DECAP_ECN_ILLEGAL_DROPS.load(Ordering::Relaxed) >= before + 1);
}

#[test]
fn apply_decap_combine_short_packet_forwards_unchanged() {
    // Too short to hold the TOS byte: forward, never panic, no counter.
    // Test-local counter so the "no bump" assertion is deterministic.
    let counter = AtomicU64::new(0);
    let mut tiny = vec![0x45u8]; // 1 byte
    assert!(apply_decap_ecn_combine(
        &mut tiny,
        libc::AF_INET as u8,
        CE,
        &counter,
    ));
    assert_eq!(counter.load(Ordering::Relaxed), 0);
}

// --- #2299 WG SYN MSS clamp uses the WG-overhead formula --------------

#[test]
fn tunnel_tcp_mss_wireguard_uses_wg_overhead_not_gre() {
    // The gre1881 fixture endpoint is IPv6-outer with a 1500-byte
    // transport (reth0.80). Resolve the MSS for an inner IPv4 segment
    // under GRE mode, then flip the SAME endpoint to wireguard and
    // re-resolve: the WG value MUST be strictly smaller (the WG record +
    // UDP + §5.4.6 padding overhead the GRE formula ignores) and MUST
    // equal the standalone wg_tcp_mss() computed from the same outer
    // family / inner family / outer MTU.
    let mut state = gre1881_state();
    let decision = SessionDecision {
        resolution: gre_encap_resolution(),
        nat: NatDecision::default(),
        install_table_domain: 0,
        install_table_check: 0,
    };
    let inner_family = libc::AF_INET as u8;

    let gre_mss = tunnel_tcp_mss(&state, &decision, inner_family);
    assert!(gre_mss > 0, "GRE branch must produce a clamp value");

    state
        .tunnel_endpoints
        .get_mut(&1)
        .expect("fixture endpoint")
        .mode = "wireguard".to_string();
    state
        .tunnel_endpoints
        .get_mut(&1)
        .expect("fixture endpoint")
        .kind = crate::afxdp::TunnelKind::WireGuard;

    let wg_mss = tunnel_tcp_mss(&state, &decision, inner_family);
    assert!(wg_mss > 0, "WG branch must produce a clamp value");

    // The WG overhead (UDP 8 + WG hdr 16 + tag 16 + pad ≤15) is larger
    // than the GRE overhead (4/8), so the WG-clamped MSS is smaller.
    assert!(
        wg_mss < gre_mss,
        "WG MSS ({wg_mss}) must be smaller than GRE MSS ({gre_mss}); \
         pre-#2299 both went through native_gre_tcp_mss and matched"
    );

    // Cross-check against the canonical WG formula with the same inputs.
    let endpoint = state.tunnel_endpoints.get(&1).unwrap();
    let outer_mtu =
        tunnel_outer_mtu(&state, &decision, endpoint);
    let expected = crate::afxdp::wg::mss::wg_tcp_mss(
        endpoint.outer_family,
        inner_family as i32,
        outer_mtu,
    );
    assert_eq!(
        wg_mss, expected,
        "tunnel_tcp_mss must route WG endpoints through wg_tcp_mss"
    );
}

#[test]
fn tunnel_tcp_mss_gre_caps_derived_inner_budget_by_route_mtu_11687() {
    let state = gre1881_state();
    let mut decision = SessionDecision {
        resolution: gre_encap_resolution(),
        nat: NatDecision::default(),
        install_table_domain: 0,
        install_table_check: 0,
    };
    decision.resolution.route_mtu = 1400;

    assert_eq!(
        tunnel_tcp_mss(&state, &decision, libc::AF_INET as u8),
        1360,
        "route_mtu=1400 must cap the 1456-byte GRE inner budget before \
         subtracting the IPv4 and TCP headers"
    );
}

#[test]
fn tunnel_tcp_mss_gre_out_knob_is_capped_by_overlay_route_mtu_11687() {
    let mut state = gre1881_state();
    state.tcp_mss_gre_out = 1400;
    let mut decision = SessionDecision {
        resolution: gre_encap_resolution(),
        nat: NatDecision::default(),
        install_table_domain: 0,
        install_table_check: 0,
    };
    decision.resolution.route_mtu = 1400;

    assert_eq!(
        tunnel_tcp_mss(&state, &decision, libc::AF_INET as u8),
        1360,
        "the explicit gre-out MSS must not exceed the route-derived cap"
    );
}

#[test]
fn tunnel_tcp_mss_gre_route_mtu_zero_preserves_previous_value_11687() {
    let state = gre1881_state();
    let decision = SessionDecision {
        resolution: gre_encap_resolution(),
        nat: NatDecision::default(),
        install_table_domain: 0,
        install_table_check: 0,
    };
    assert_eq!(
        tunnel_tcp_mss(&state, &decision, libc::AF_INET as u8),
        1416,
        "route_mtu=0 must not replace the known tunnel inner budget"
    );
}

#[test]
fn tunnel_tcp_mss_wireguard_caps_inner_budget_by_route_mtu_11687() {
    let mut state = gre1881_state();
    state
        .tunnel_endpoints
        .get_mut(&1)
        .expect("fixture endpoint")
        .mode = "wireguard".to_string();
    state
        .tunnel_endpoints
        .get_mut(&1)
        .expect("fixture endpoint")
        .kind = crate::afxdp::TunnelKind::WireGuard;
    let mut decision = SessionDecision {
        resolution: gre_encap_resolution(),
        nat: NatDecision::default(),
        install_table_domain: 0,
        install_table_check: 0,
    };
    decision.resolution.route_mtu = 1400;

    assert_eq!(
        tunnel_tcp_mss(&state, &decision, libc::AF_INET as u8),
        1360,
        "WireGuard MSS must use the min of its pad-aware inner MTU and \
         the overlay route MTU"
    );
}

// --- #2517 GRE MSS clamp survives a transient egress-map miss ---------

// --- #14664 all-tcp is a ceiling on MTU-derived tunnel egress ---------

fn tunnel_decision() -> SessionDecision {
    SessionDecision {
        resolution: gre_encap_resolution(),
        nat: NatDecision::default(),
        install_table_domain: 0,
        install_table_check: 0,
    }
}

fn tunnel_meta() -> ForwardPacketMeta {
    let mut meta = ForwardPacketMeta::default();
    meta.addr_family = libc::AF_INET as u8;
    meta
}

#[test]
fn select_tcp_mss_gre_all_tcp_caps_mtu_derived_value_14664() {
    // Fixture derived GRE MSS is 1416 (see the #2517 tests above).
    let mut state = gre1881_state();
    state.tcp_mss_all_tcp = 1200;
    let decision = tunnel_decision();
    assert_eq!(
        select_tcp_mss(&state, &decision, &tunnel_meta()),
        1200,
        "all-tcp 1200 must cap the MTU-derived GRE MSS 1416 when no \
         gre-out is configured (#14664)"
    );
}

#[test]
fn select_tcp_mss_gre_all_tcp_zero_keeps_derived_value_14664() {
    let state = gre1881_state();
    let decision = tunnel_decision();
    assert_eq!(
        select_tcp_mss(&state, &decision, &tunnel_meta()),
        1416,
        "all-tcp unset (0) must leave the MTU-derived GRE MSS unchanged"
    );
}

#[test]
fn select_tcp_mss_gre_explicit_gre_out_ignores_all_tcp_14664() {
    // Explicit gre-out is more specific than all-tcp: it stays
    // min(gre-out, derived) irrespective of all-tcp (#14664, pinned).
    let mut state = gre1881_state();
    state.tcp_mss_all_tcp = 1200;
    state.tcp_mss_gre_out = 1300;
    let decision = tunnel_decision();
    assert_eq!(
        select_tcp_mss(&state, &decision, &tunnel_meta()),
        1300,
        "gre-out 1300 must yield min(1300, derived 1416) = 1300, not \
         the smaller all-tcp 1200"
    );
    // And a gre-out below all-tcp also wins unchanged: min(1100, 1416).
    state.tcp_mss_gre_out = 1100;
    assert_eq!(
        select_tcp_mss(&state, &decision, &tunnel_meta()),
        1100,
        "gre-out 1100 must yield min(1100, derived 1416) = 1100"
    );
}

#[test]
fn select_tcp_mss_gre_all_tcp_above_derived_keeps_derived_14664() {
    // all-tcp is a ceiling, not a floor: a larger all-tcp must not raise
    // the tunnel-bound MSS above what the tunnel budget allows.
    let mut state = gre1881_state();
    state.tcp_mss_all_tcp = 1460;
    let decision = tunnel_decision();
    assert_eq!(
        select_tcp_mss(&state, &decision, &tunnel_meta()),
        1416,
        "all-tcp 1460 must not raise the derived GRE MSS 1416"
    );
}

#[test]
fn select_tcp_mss_wg_all_tcp_caps_mtu_derived_value_14664() {
    // WG arm: gre-out is a GRE knob and is never consulted for WG, so with
    // no GRE knob in play the derived WG value is MTU-derived and all-tcp
    // must cap it. Fixture endpoint is IPv6-outer, so the derived value is
    // wg_tcp_mss(v6, v4, 1500) = 1500 - (40+8+16+16) - 15 - 20 - 20 = 1365.
    // First assertion (capped to 1200) carries the RED; the controls below
    // pin the uncapped value and the gre-out non-interference.
    let mut state = gre1881_state();
    state
        .tunnel_endpoints
        .get_mut(&1)
        .expect("fixture endpoint")
        .mode = "wireguard".to_string();
    state
        .tunnel_endpoints
        .get_mut(&1)
        .expect("fixture endpoint")
        .kind = crate::afxdp::TunnelKind::WireGuard;
    state.tcp_mss_all_tcp = 1200;
    let decision = tunnel_decision();
    assert_eq!(
        select_tcp_mss(&state, &decision, &tunnel_meta()),
        1200,
        "all-tcp 1200 must cap the MTU-derived WG MSS 1365 (#14664)"
    );
    // Control: all-tcp unset leaves the derived WG value.
    state.tcp_mss_all_tcp = 0;
    assert_eq!(
        select_tcp_mss(&state, &decision, &tunnel_meta()),
        1365,
        "all-tcp unset must leave the MTU-derived WG MSS 1365 unchanged"
    );
    // Control: gre-out set must not affect the WG value at all.
    state.tcp_mss_gre_out = 1100;
    assert_eq!(
        select_tcp_mss(&state, &decision, &tunnel_meta()),
        1365,
        "gre-out is a GRE knob and must not cap the WG-derived MSS"
    );
}

#[test]
fn native_gre_inner_mtu_falls_back_to_1500_on_egress_miss() {
    // Reproduce the transient egress-map miss (re-reconciliation /
    // interface bringup): a valid GRE endpoint but NO egress entry for
    // the transport / resolution-egress / endpoint-logical ifindex.
    // Pre-#2517 `native_gre_inner_mtu` did `unwrap_or_default()` → 0, so
    // `native_gre_tcp_mss` returned 0 and silently DISABLED a configured
    // GRE outbound TCP MSS clamp. After #2517 it shares the
    // `tunnel_outer_mtu` SSOT (1500 fallback) → a REAL clamp.
    let mut state = gre1881_state();
    state.egress.clear(); // every egress lookup now misses
    let decision = SessionDecision {
        resolution: gre_encap_resolution(),
        nat: NatDecision::default(),
        install_table_domain: 0,
        install_table_check: 0,
    };

    // Endpoint is IPv6-outer (40), no key (gre 4): inner MTU =
    // 1500 - 40 - 4 = 1456. Fail-on-revert: with unwrap_or_default()
    // this was 0.
    let inner_mtu = native_gre_inner_mtu(&state, &decision);
    assert_eq!(
        inner_mtu, 1456,
        "GRE inner MTU on an egress miss must fall back to the 1500 \
         underlay (1500 - 40 outer IPv6 - 4 GRE), NOT 0 (pre-#2517 \
         unwrap_or_default disabled the clamp)"
    );

    // The configured MSS clamp must therefore be non-zero. Inner IPv4
    // (20) + TCP (20): MSS = 1456 - 40 = 1416.
    let mss = native_gre_tcp_mss(&state, &decision, libc::AF_INET as u8);
    assert_eq!(
        mss, 1416,
        "native_gre_tcp_mss on an egress miss must compute a real clamp \
         from the 1500 fallback (1456 - 20 IP - 20 TCP); pre-#2517 it \
         returned 0 and the clamp was silently disabled"
    );
    assert_ne!(mss, 0, "the GRE clamp must NOT be disabled on a map miss");

    // It must match what the WG-sibling SSOT resolver yields for the same
    // miss — proving the two tunnel paths can no longer drift.
    let endpoint = state.tunnel_endpoints.get(&1).expect("fixture endpoint");
    assert_eq!(
        tunnel_outer_mtu(&state, &decision, endpoint),
        1500,
        "tunnel_outer_mtu (the shared #2300 SSOT) falls back to 1500 on \
         the same miss — native_gre_inner_mtu now reads this exact value"
    );
}

#[test]
fn native_gre_inner_mtu_uses_real_egress_mtu_when_present() {
    // No-regression: when the egress entry IS present the clamp must use
    // the real resolved MTU exactly as before the #2517 fallback change.
    // The gre1881 fixture egress for reth0.80 is 1500.
    let state = gre1881_state();
    let decision = SessionDecision {
        resolution: gre_encap_resolution(),
        nat: NatDecision::default(),
        install_table_domain: 0,
        install_table_check: 0,
    };

    let inner_mtu = native_gre_inner_mtu(&state, &decision);
    assert_eq!(
        inner_mtu, 1456,
        "with the egress present the GRE inner MTU is the real underlay \
         1500 - 40 - 4 = 1456 (unchanged by #2517)"
    );

    // And the present-egress path equals the SSOT-resolved outer MTU minus
    // the GRE overhead — i.e. #2517 did not alter the hit path.
    let endpoint = state.tunnel_endpoints.get(&1).expect("fixture endpoint");
    let outer = tunnel_outer_mtu(&state, &decision, endpoint);
    assert_eq!(outer, 1500, "fixture present-egress outer MTU is 1500");
    assert_eq!(
        inner_mtu,
        outer - 40 - 4,
        "present-egress GRE inner MTU == outer MTU - outer IPv6 - GRE"
    );

    let mss = native_gre_tcp_mss(&state, &decision, libc::AF_INET as u8);
    assert_eq!(mss, 1416, "present-egress GRE clamp unchanged");
}

#[test]
fn tunnel_tcp_mss_gre_unchanged_for_gre_endpoint() {
    // Fail-on-revert guard: a GRE endpoint must keep the exact GRE
    // formula value (the dispatcher must not regress GRE).
    let state = gre1881_state();
    let decision = SessionDecision {
        resolution: gre_encap_resolution(),
        nat: NatDecision::default(),
        install_table_domain: 0,
        install_table_check: 0,
    };
    let inner_family = libc::AF_INET as u8;
    assert_eq!(
        tunnel_tcp_mss(&state, &decision, inner_family),
        native_gre_tcp_mss(&state, &decision, inner_family),
        "GRE endpoint must take the GRE branch bit-for-bit"
    );
}

// === #2412: eventfd wake replaces the 1ms busy-poll =====================

#[test]
fn tunnel_wake_signal_makes_poll_return_ready_promptly() {
    // The loop blocks in poll(2) on {tun_fd, wake_fd}. With no readable
    // fd it must time out (Idle); after signal() the wake fd is readable
    // and poll returns Ready without burning the full cap. Use a pipe
    // read end as the stand-in TUN fd (never readable here).
    let mut pipe = [0i32; 2];
    // SAFETY: pipe(2) into a 2-element array.
    assert_eq!(unsafe { libc::pipe(pipe.as_mut_ptr()) }, 0);
    let tun_read = pipe[0];
    let wake = TunnelWake::new().expect("eventfd");

    // Idle: nothing readable -> times out (use a short cap via Backoff).
    let start = std::time::Instant::now();
    let idle = wait_for_local_tunnel_event(tun_read, wake.raw_fd(), &wake, LocalTunnelWait::Backoff);
    assert!(
        matches!(idle, LocalTunnelPollOutcome::Idle),
        "no readable fd must time out, not spin"
    );
    assert!(
        start.elapsed() >= Duration::from_millis(40),
        "Backoff wait must actually block, not return instantly"
    );

    // Signalled: wake fd readable -> Ready promptly, well under the cap.
    wake.signal();
    let start = std::time::Instant::now();
    let ready = wait_for_local_tunnel_event(tun_read, wake.raw_fd(), &wake, LocalTunnelWait::Block);
    assert!(
        matches!(ready, LocalTunnelPollOutcome::Ready),
        "a signalled wake must return Ready"
    );
    assert!(
        start.elapsed() < Duration::from_millis(100),
        "signalled wake must return promptly, not after the {LOCAL_TUNNEL_POLL_CAP_MS}ms cap"
    );

    // Ready drained the eventfd: a follow-up Block wait times out again
    // (proves the wake is edge-cleared, so the loop will block, not spin).
    let start = std::time::Instant::now();
    let idle_again =
        wait_for_local_tunnel_event(tun_read, wake.raw_fd(), &wake, LocalTunnelWait::Backoff);
    assert!(
        matches!(idle_again, LocalTunnelPollOutcome::Idle),
        "drained wake must not stay readable (would re-spin the loop)"
    );
    assert!(
        start.elapsed() >= Duration::from_millis(40),
        "drained wake must block again instead of returning instantly"
    );

    // SAFETY: closing the pipe fds owned by this test.
    unsafe {
        libc::close(pipe[0]);
        libc::close(pipe[1]);
    }
}

#[test]
fn local_tunnel_delivery_try_send_enqueues_and_wakes() {
    // The worker slow path calls LocalTunnelDelivery::try_send: it must
    // enqueue the packet AND wake the poll so the loop drains it without
    // waiting for the cap.
    let (tx, rx) = std::sync::mpsc::sync_channel(4);
    let wake = Arc::new(TunnelWake::new().expect("eventfd"));
    let delivery = LocalTunnelDelivery {
        tx,
        wake: wake.clone(),
    };
    delivery.try_send(vec![1, 2, 3]).expect("enqueue");
    assert_eq!(rx.try_recv().expect("queued"), vec![1, 2, 3]);

    // The wake fd is readable (poll Ready), proving the send woke the loop.
    let mut pipe = [0i32; 2];
    // SAFETY: pipe(2) into a 2-element array.
    assert_eq!(unsafe { libc::pipe(pipe.as_mut_ptr()) }, 0);
    let outcome =
        wait_for_local_tunnel_event(pipe[0], wake.raw_fd(), &wake, LocalTunnelWait::Block);
    assert!(
        matches!(outcome, LocalTunnelPollOutcome::Ready),
        "try_send must signal the wake eventfd"
    );
    // SAFETY: closing the pipe fds owned by this test.
    unsafe {
        libc::close(pipe[0]);
        libc::close(pipe[1]);
    }
}

// #16512: GRE-1300 budget/guard arithmetic the dispatcher diversion
// keys on. A 1280-byte IPv6 inner (outer 1304) is refused whole; an
// in-budget inner still builds.
#[test]
fn gre_encap_sub1280_v6_inner_clears_outer_df_16512() {
    let mut state = gre1881_state();
    {
        let ep = state.tunnel_endpoints.get_mut(&1).expect("endpoint");
        ep.outer_family = libc::AF_INET;
        ep.source = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        ep.destination = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    }
    state.egress.insert(
        12,
        EgressInterface {
            bind_ifindex: 11,
            vlan_id: 0,
            mtu: 1300,
            src_mac: [0x02, 0xbf, 0x72, 0, 0, 1],
            zone_id: 0,
            redundancy_group: 0,
            primary_v4: Some(Ipv4Addr::new(10, 0, 0, 1)),
            primary_v6: None,
        },
    );
    let decision = SessionDecision {
        resolution: gre_encap_resolution(),
        nat: NatDecision::default(),
        install_table_domain: 0,
        install_table_check: 0,
    };
    assert_eq!(native_gre_inner_mtu(&state, &decision), 1276, "GRE-1300 budget");
    let mut inner6 = vec![0u8; 1280];
    inner6[0] = 0x60;
    inner6[4..6].copy_from_slice(&1240u16.to_be_bytes());
    inner6[6] = PROTO_UDP;
    inner6[7] = 64;
    inner6[8..24].copy_from_slice(&"2001:db8::1".parse::<std::net::Ipv6Addr>().unwrap().octets());
    inner6[24..40].copy_from_slice(&"2001:db8::2".parse::<std::net::Ipv6Addr>().unwrap().octets());
    let frame6 = wrap_raw_ip_packet_for_tunnel(&inner6, libc::AF_INET6 as u8);
    let mut meta6 = ForwardPacketMeta::default();
    meta6.addr_family = libc::AF_INET6 as u8;
    meta6.protocol = PROTO_UDP;
    meta6.l3_offset = 14;
    assert!(
        encapsulate_native_gre_frame(&frame6, meta6, &decision, &state).is_none(),
        "1304 outer over 1300 MTU refused whole; dispatcher fragments"
    );
    let mut small = inner6.clone();
    small.truncate(1200);
    small[4..6].copy_from_slice(&1160u16.to_be_bytes());
    let frame_small = wrap_raw_ip_packet_for_tunnel(&small, libc::AF_INET6 as u8);
    assert!(
        encapsulate_native_gre_frame(&frame_small, meta6, &decision, &state).is_some(),
        "in-budget inner builds whole"
    );
}

// =========================================================================
// #19327: local-origin native GRE meta stamping, +14 pkt_len invariant,
//         frame-backed TermMatchExtra, and output-filter drop attribution.
// =========================================================================

const GRE_LOGICAL_IFINDEX_19327: i32 = 362;

fn gre_filter_snapshot_19327(
    filter_output_v4: &str,
    filter_output_v6: &str,
    filters: Vec<crate::FirewallFilterSnapshot>,
) -> crate::ConfigSnapshot {
    let mut snap = native_gre_snapshot(true);
    if let Some(gre) = snap
        .interfaces
        .iter_mut()
        .find(|iface| iface.ifindex == GRE_LOGICAL_IFINDEX_19327)
    {
        gre.filter_output_v4 = filter_output_v4.to_string();
        gre.filter_output_v6 = filter_output_v6.to_string();
        gre.addresses.push(crate::InterfaceAddressSnapshot {
            family: "inet6".to_string(),
            address: "2001:db8:255:192::42/64".to_string(),
            scope: 0,
            ..Default::default()
        });
    }
    snap.routes.push(crate::RouteSnapshot {
        table: "sfmix.inet6.0".to_string(),
        family: "inet6".to_string(),
        destination: "::/0".to_string(),
        next_hops: vec!["2001:db8:255:192::41".to_string()],
        ..Default::default()
    });
    snap.filters = filters;
    snap
}

fn active_ha_runtime_19327() -> BTreeMap<i32, HAGroupRuntime> {
    BTreeMap::from([(
        1,
        HAGroupRuntime {
            active: true,
            watchdog_timestamp: u64::MAX,
            lease: crate::afxdp::types::HAForwardingLease::ActiveUntil(u64::MAX),
        },
    )])
}

fn raw_v4_packet_19327(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    protocol: u8,
    dscp: u8,
    frag_flags_off: u16,
    l4_payload: &[u8],
) -> Vec<u8> {
    let total_len = (20 + l4_payload.len()) as u16;
    let mut pkt = Vec::with_capacity(total_len as usize);
    pkt.push(0x45);
    pkt.push(dscp << 2);
    pkt.extend_from_slice(&total_len.to_be_bytes());
    pkt.extend_from_slice(&0x1932u16.to_be_bytes());
    pkt.extend_from_slice(&frag_flags_off.to_be_bytes());
    pkt.push(64);
    pkt.push(protocol);
    pkt.extend_from_slice(&[0, 0]);
    pkt.extend_from_slice(&src.octets());
    pkt.extend_from_slice(&dst.octets());
    let csum = checksum16(&pkt[..20]);
    pkt[10..12].copy_from_slice(&csum.to_be_bytes());
    pkt.extend_from_slice(l4_payload);
    pkt
}

fn raw_v6_packet_19327(
    src: std::net::Ipv6Addr,
    dst: std::net::Ipv6Addr,
    next_header: u8,
    dscp: u8,
    l4_payload: &[u8],
) -> Vec<u8> {
    let tc = dscp << 2;
    let mut pkt = Vec::with_capacity(40 + l4_payload.len());
    pkt.push(0x60 | (tc >> 4));
    pkt.push(tc << 4);
    pkt.push(0);
    pkt.push(0);
    pkt.extend_from_slice(&(l4_payload.len() as u16).to_be_bytes());
    pkt.push(next_header);
    pkt.push(64);
    pkt.extend_from_slice(&src.octets());
    pkt.extend_from_slice(&dst.octets());
    pkt.extend_from_slice(l4_payload);
    pkt
}

fn tcp_hdr_19327(src_port: u16, dst_port: u16, flags: u8) -> [u8; 20] {
    let mut tcp = [0u8; 20];
    tcp[0..2].copy_from_slice(&src_port.to_be_bytes());
    tcp[2..4].copy_from_slice(&dst_port.to_be_bytes());
    tcp[12] = 0x50; // data offset = 5 (20 bytes)
    tcp[13] = flags;
    tcp[14..16].copy_from_slice(&65535u16.to_be_bytes());
    tcp
}

#[test]
fn local_origin_packet_meta_stamps_l3_addrs_dscp_tcp_flags_and_ports_19327() {
    let src4 = Ipv4Addr::new(10, 255, 192, 42);
    let dst4 = Ipv4Addr::new(10, 255, 192, 41);
    let src6: std::net::Ipv6Addr = "2001:db8:255:192::42".parse().unwrap();
    let dst6: std::net::Ipv6Addr = "2001:db8:255:192::41".parse().unwrap();

    // 1. IPv4 TCP SYN with CS6 (48) DSCP.
    let v4_tcp = raw_v4_packet_19327(
        src4,
        dst4,
        PROTO_TCP,
        48,
        0,
        &tcp_hdr_19327(51234, 179, crate::tcp_flags::TCP_SYN),
    );
    let meta4 = local_origin_packet_meta(&v4_tcp).expect("v4 TCP meta");
    assert_eq!(meta4.l3_offset, 0);
    assert_eq!(meta4.l4_offset, 20);
    assert_eq!(meta4.payload_offset, 40);
    assert_eq!(meta4.pkt_len, v4_tcp.len() as u16);
    assert_eq!(meta4.dscp, 48);
    assert_eq!(meta4.tcp_flags, crate::tcp_flags::TCP_SYN);
    assert_eq!(meta4.tcp_flags_unknown, 0);
    assert_eq!(&meta4.flow_src_addr[..4], &src4.octets());
    assert_eq!(&meta4.flow_dst_addr[..4], &dst4.octets());
    assert_eq!(meta4.flow_src_port, 51234);
    assert_eq!(meta4.flow_dst_port, 179);

    // 2. IPv6 TCP SYN+ACK with CS6 (48) DSCP.
    let v6_tcp = raw_v6_packet_19327(
        src6,
        dst6,
        PROTO_TCP,
        48,
        &tcp_hdr_19327(
            51234,
            179,
            crate::tcp_flags::TCP_SYN | crate::tcp_flags::TCP_ACK,
        ),
    );
    let meta6 = local_origin_packet_meta(&v6_tcp).expect("v6 TCP meta");
    assert_eq!(meta6.dscp, 48);
    assert_eq!(
        meta6.tcp_flags,
        crate::tcp_flags::TCP_SYN | crate::tcp_flags::TCP_ACK
    );
    assert_eq!(meta6.tcp_flags_unknown, 0);
    assert_eq!(meta6.flow_src_addr, src6.octets());
    assert_eq!(meta6.flow_dst_addr, dst6.octets());
    assert_eq!(meta6.flow_src_port, 51234);
    assert_eq!(meta6.flow_dst_port, 179);

    // 3. Flowless IPv4 OSPF Hello -> 224.0.0.5 (CS6).
    let ospf_dst = Ipv4Addr::new(224, 0, 0, 5);
    let v4_ospf = raw_v4_packet_19327(
        src4,
        ospf_dst,
        crate::ip_proto::PROTO_OSPF,
        48,
        0,
        &[2, 1, 0, 44, 10, 255, 192, 42],
    );
    let meta_ospf = local_origin_packet_meta(&v4_ospf).expect("v4 OSPF meta");
    assert_eq!(meta_ospf.dscp, 48);
    assert_eq!(meta_ospf.tcp_flags, 0);
    assert_eq!(&meta_ospf.flow_src_addr[..4], &src4.octets());
    assert_eq!(&meta_ospf.flow_dst_addr[..4], &ospf_dst.octets());
    assert_eq!(meta_ospf.flow_src_port, 0);
    assert_eq!(meta_ospf.flow_dst_port, 0);

    // 4. Flowless IPv6 OSPFv3 Hello -> ff02::5 (CS6).
    let ospf6_dst: std::net::Ipv6Addr = "ff02::5".parse().unwrap();
    let v6_ospf = raw_v6_packet_19327(
        src6,
        ospf6_dst,
        crate::ip_proto::PROTO_OSPF,
        48,
        &[3, 1, 0, 36, 10, 255, 192, 42],
    );
    let meta_ospf6 = local_origin_packet_meta(&v6_ospf).expect("v6 OSPFv3 meta");
    assert_eq!(meta_ospf6.dscp, 48);
    assert_eq!(meta_ospf6.tcp_flags, 0);
    assert_eq!(meta_ospf6.flow_src_addr, src6.octets());
    assert_eq!(meta_ospf6.flow_dst_addr, ospf6_dst.octets());
    assert_eq!(meta_ospf6.flow_src_port, 0);
    assert_eq!(meta_ospf6.flow_dst_port, 0);

    // 5. ICMPv4 & ICMPv6 Echo Request preserve real ICMP identifier in flow_src_port.
    let icmp_echo = [8u8, 0, 0, 0, 0x42, 0x42, 0, 1];
    let v4_icmp = raw_v4_packet_19327(src4, dst4, PROTO_ICMP, 0, 0, &icmp_echo);
    let meta_icmp = local_origin_packet_meta(&v4_icmp).expect("v4 ICMP echo meta");
    assert_eq!(&meta_icmp.flow_src_addr[..4], &src4.octets());
    assert_eq!(&meta_icmp.flow_dst_addr[..4], &dst4.octets());
    assert_eq!(meta_icmp.flow_src_port, 0x4242);
    assert_eq!(meta_icmp.flow_dst_port, 0);
    assert_eq!(meta_icmp.tcp_flags, 0);

    let icmp6_echo = [128u8, 0, 0, 0, 0x77, 0x88, 0, 1];
    let v6_icmp = raw_v6_packet_19327(src6, dst6, PROTO_ICMPV6, 0, &icmp6_echo);
    let meta_icmp6 = local_origin_packet_meta(&v6_icmp).expect("v6 ICMPv6 echo meta");
    assert_eq!(meta_icmp6.flow_src_addr, src6.octets());
    assert_eq!(meta_icmp6.flow_dst_addr, dst6.octets());
    assert_eq!(meta_icmp6.flow_src_port, 0x7788);
    assert_eq!(meta_icmp6.flow_dst_port, 0);

    // 6. Non-first IPv4 TCP fragment (payload mimics SYN at byte 13) MUST NOT stamp
    // tcp_flags or ports, while still stamping real L3 addresses and DSCP.
    let fake_tcp_payload = tcp_hdr_19327(179, 179, crate::tcp_flags::TCP_SYN);
    let v4_non_first = raw_v4_packet_19327(src4, dst4, PROTO_TCP, 46, 0x0002, &fake_tcp_payload);
    let meta_frag4 = local_origin_packet_meta(&v4_non_first).expect("v4 non-first frag meta");
    assert_eq!(meta_frag4.protocol, crate::session::SHIM_PROTO_FRAGMENT_NO_L4);
    assert_eq!(meta_frag4.tcp_flags, 0);
    assert_eq!(meta_frag4.tcp_flags_unknown, 0);
    assert_eq!(meta_frag4.flow_src_port, 0);
    assert_eq!(meta_frag4.flow_dst_port, 0);
    assert_eq!(meta_frag4.dscp, 46);
    assert_eq!(&meta_frag4.flow_src_addr[..4], &src4.octets());
    assert_eq!(&meta_frag4.flow_dst_addr[..4], &dst4.octets());

    // 7. Non-first IPv6 TCP fragment (Fragment ext hdr offset=16) MUST NOT stamp
    // tcp_flags or ports, while still stamping real L3 addresses and DSCP.
    let mut v6_frag_payload = Vec::with_capacity(8 + fake_tcp_payload.len());
    v6_frag_payload.push(PROTO_TCP);
    v6_frag_payload.push(0);
    v6_frag_payload.extend_from_slice(&0x0010u16.to_be_bytes());
    v6_frag_payload.extend_from_slice(&0x12345678u32.to_be_bytes());
    v6_frag_payload.extend_from_slice(&fake_tcp_payload);
    let v6_non_first = raw_v6_packet_19327(src6, dst6, 44, 46, &v6_frag_payload);
    let meta_frag6 = local_origin_packet_meta(&v6_non_first).expect("v6 non-first frag meta");
    assert_eq!(meta_frag6.protocol, crate::session::SHIM_PROTO_FRAGMENT_NO_L4);
    assert_eq!(meta_frag6.tcp_flags, 0);
    assert_eq!(meta_frag6.flow_src_port, 0);
    assert_eq!(meta_frag6.flow_dst_port, 0);
    assert_eq!(meta_frag6.dscp, 46);
    assert_eq!(meta_frag6.flow_src_addr, src6.octets());
    assert_eq!(meta_frag6.flow_dst_addr, dst6.octets());

    // 8. Tiny first IPv4 TCP fragment (MF=1, off=0, 8 bytes TCP -> no flags byte):
    // tcp_flags stays 0 and tcp_flags_unknown is 1 (#16007).
    let tiny_first = raw_v4_packet_19327(src4, dst4, PROTO_TCP, 48, 0x2000, &fake_tcp_payload[..8]);
    let meta_tiny = local_origin_packet_meta(&tiny_first).expect("tiny first frag meta");
    assert_eq!(meta_tiny.protocol, PROTO_TCP);
    assert_eq!(meta_tiny.tcp_flags, 0);
    assert_eq!(meta_tiny.tcp_flags_unknown, 1);
    assert_eq!(&meta_tiny.flow_src_addr[..4], &src4.octets());
    assert_eq!(&meta_tiny.flow_dst_addr[..4], &dst4.octets());
}

#[test]
fn local_origin_gre_output_filter_matches_flowless_ospf_v4_and_v6_addrs_and_dscp_19327() {
    let filters = vec![
        crate::FirewallFilterSnapshot {
            name: "gre-out-v4".to_string(),
            family: "inet".to_string(),
            terms: vec![
                crate::FirewallTermSnapshot {
                    name: "allow-ospf-cs6".to_string(),
                    source_addresses: vec!["10.255.192.42/32".to_string()],
                    destination_addresses: vec!["224.0.0.5/32".to_string()],
                    protocols: vec!["ospf".to_string()],
                    dscp_values: vec![48],
                    count: "ospf-v4-ok".to_string(),
                    action: "accept".to_string(),
                    ..Default::default()
                },
                crate::FirewallTermSnapshot {
                    name: "default-deny".to_string(),
                    action: "discard".to_string(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        },
        crate::FirewallFilterSnapshot {
            name: "gre-out-v6".to_string(),
            family: "inet6".to_string(),
            terms: vec![
                crate::FirewallTermSnapshot {
                    name: "allow-ospfv3-cs6".to_string(),
                    source_addresses: vec!["2001:db8:255:192::42/128".to_string()],
                    destination_addresses: vec!["ff02::5/128".to_string()],
                    protocols: vec!["ospf".to_string()],
                    dscp_values: vec![48],
                    count: "ospf-v6-ok".to_string(),
                    action: "accept".to_string(),
                    ..Default::default()
                },
                crate::FirewallTermSnapshot {
                    name: "default-deny-v6".to_string(),
                    action: "discard".to_string(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        },
    ];
    let snap = gre_filter_snapshot_19327("gre-out-v4", "gre-out-v6", filters);
    let forwarding = build_forwarding_state(&snap);
    let ha_runtime = active_ha_runtime_19327();
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::default());
    let ike = crate::afxdp::forwarding::IkeExchangeTable::new();

    let src4 = Ipv4Addr::new(10, 255, 192, 42);
    let ospf_hello_v4 = raw_v4_packet_19327(
        src4,
        Ipv4Addr::new(224, 0, 0, 5),
        crate::ip_proto::PROTO_OSPF,
        48,
        0,
        &[2, 1, 0, 44, 10, 255, 192, 42],
    );
    let plan4 = build_local_origin_tunnel_tx_request(
        &ospf_hello_v4,
        1,
        &forwarding,
        &ha_runtime,
        &dynamic_neighbors,
        &ike,
    )
    .expect("matching OSPF Hello (224.0.0.5, CS6) must pass GRE output filter");
    assert!(plan4.tx_request.flow_key.is_none());

    crate::filter::flush_recorded_filter_counters();
    let f4 = forwarding
        .filter_state
        .iface_filter_out_v4_fast
        .get(&GRE_LOGICAL_IFINDEX_19327)
        .expect("v4 GRE output filter");
    assert_eq!(f4.terms[0].counter.packets.load(Ordering::Relaxed), 1);
    assert_eq!(
        f4.terms[0].counter.bytes.load(Ordering::Relaxed),
        (14 + ospf_hello_v4.len()) as u64,
        "#8581: local-origin GRE pkt_len must include the 14-byte synthetic Ethernet header"
    );

    // Non-matching destination address (224.0.0.6) must be dropped with filter/policer reason.
    let wrong_dst_v4 = raw_v4_packet_19327(
        src4,
        Ipv4Addr::new(224, 0, 0, 6),
        crate::ip_proto::PROTO_OSPF,
        48,
        0,
        &[2, 1, 0, 44, 10, 255, 192, 42],
    );
    let err_dst = build_local_origin_tunnel_tx_request(
        &wrong_dst_v4,
        1,
        &forwarding,
        &ha_runtime,
        &dynamic_neighbors,
        &ike,
    )
    .expect_err("non-matching OSPF dst 224.0.0.6 must be dropped by output filter");
    assert_eq!(
        err_dst,
        "local_tunnel_packet_dropped_by_output_filter_or_policer"
    );

    // Non-matching DSCP (0 instead of CS6=48) must be dropped.
    let wrong_dscp_v4 = raw_v4_packet_19327(
        src4,
        Ipv4Addr::new(224, 0, 0, 5),
        crate::ip_proto::PROTO_OSPF,
        0,
        0,
        &[2, 1, 0, 44, 10, 255, 192, 42],
    );
    assert!(
        build_local_origin_tunnel_tx_request(
            &wrong_dscp_v4,
            1,
            &forwarding,
            &ha_runtime,
            &dynamic_neighbors,
            &ike,
        )
        .is_err(),
        "OSPF with DSCP 0 must not match CS6 term"
    );

    // IPv6 OSPFv3 Hello -> ff02::5 with CS6.
    let src6: std::net::Ipv6Addr = "2001:db8:255:192::42".parse().unwrap();
    let ospf_hello_v6 = raw_v6_packet_19327(
        src6,
        "ff02::5".parse().unwrap(),
        crate::ip_proto::PROTO_OSPF,
        48,
        &[3, 1, 0, 36, 10, 255, 192, 42],
    );
    let plan6 = build_local_origin_tunnel_tx_request(
        &ospf_hello_v6,
        1,
        &forwarding,
        &ha_runtime,
        &dynamic_neighbors,
        &ike,
    )
    .expect("matching OSPFv3 Hello (ff02::5, CS6) must pass GRE v6 output filter");
    assert!(plan6.tx_request.flow_key.is_none());

    crate::filter::flush_recorded_filter_counters();
    let f6 = forwarding
        .filter_state
        .iface_filter_out_v6_fast
        .get(&GRE_LOGICAL_IFINDEX_19327)
        .expect("v6 GRE output filter");
    assert_eq!(f6.terms[0].counter.packets.load(Ordering::Relaxed), 1);
    assert_eq!(
        f6.terms[0].counter.bytes.load(Ordering::Relaxed),
        (14 + ospf_hello_v6.len()) as u64,
        "#8581: v6 local-origin GRE pkt_len must include the 14-byte synthetic Ethernet header"
    );

    let wrong_dst_v6 = raw_v6_packet_19327(
        src6,
        "ff02::6".parse().unwrap(),
        crate::ip_proto::PROTO_OSPF,
        48,
        &[3, 1, 0, 36, 10, 255, 192, 42],
    );
    assert!(
        build_local_origin_tunnel_tx_request(
            &wrong_dst_v6,
            1,
            &forwarding,
            &ha_runtime,
            &dynamic_neighbors,
            &ike,
        )
        .is_err(),
        "OSPFv3 to ff02::6 must be dropped by output filter"
    );
}

#[test]
fn local_origin_gre_output_filter_matches_tcp_flags_syn_and_dscp_v4_and_v6_19327() {
    let filters = vec![
        crate::FirewallFilterSnapshot {
            name: "bgp-out-v4".to_string(),
            family: "inet".to_string(),
            terms: vec![
                crate::FirewallTermSnapshot {
                    name: "allow-bgp-syn-cs6".to_string(),
                    protocols: vec!["tcp".to_string()],
                    destination_ports: vec!["179".to_string()],
                    dscp_values: vec![48],
                    tcp_flags: Some(crate::tcp_flags::TCP_SYN),
                    tcp_flags_forbidden: Some(crate::tcp_flags::TCP_ACK),
                    count: "bgp-syn-v4".to_string(),
                    action: "accept".to_string(),
                    ..Default::default()
                },
                crate::FirewallTermSnapshot {
                    name: "deny-rest".to_string(),
                    action: "reject".to_string(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        },
        crate::FirewallFilterSnapshot {
            name: "bgp-out-v6".to_string(),
            family: "inet6".to_string(),
            terms: vec![
                crate::FirewallTermSnapshot {
                    name: "allow-bgp-syn-cs6-v6".to_string(),
                    protocols: vec!["tcp".to_string()],
                    destination_ports: vec!["179".to_string()],
                    dscp_values: vec![48],
                    tcp_flags: Some(crate::tcp_flags::TCP_SYN),
                    tcp_flags_forbidden: Some(crate::tcp_flags::TCP_ACK),
                    count: "bgp-syn-v6".to_string(),
                    action: "accept".to_string(),
                    ..Default::default()
                },
                crate::FirewallTermSnapshot {
                    name: "deny-rest-v6".to_string(),
                    action: "discard".to_string(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        },
    ];
    let snap = gre_filter_snapshot_19327("bgp-out-v4", "bgp-out-v6", filters);
    let forwarding = build_forwarding_state(&snap);
    let ha_runtime = active_ha_runtime_19327();
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::default());
    let ike = crate::afxdp::forwarding::IkeExchangeTable::new();

    let src4 = Ipv4Addr::new(10, 255, 192, 42);
    let dst4 = Ipv4Addr::new(10, 255, 192, 41);
    let bgp_syn_v4 = raw_v4_packet_19327(
        src4,
        dst4,
        PROTO_TCP,
        48,
        0,
        &tcp_hdr_19327(50179, 179, crate::tcp_flags::TCP_SYN),
    );
    let plan4 = build_local_origin_tunnel_tx_request(
        &bgp_syn_v4,
        1,
        &forwarding,
        &ha_runtime,
        &dynamic_neighbors,
        &ike,
    )
    .expect("BGP TCP SYN with CS6 must pass GRE output filter");
    assert!(plan4.tx_request.flow_key.is_some());

    crate::filter::flush_recorded_filter_counters();
    let f4 = forwarding
        .filter_state
        .iface_filter_out_v4_fast
        .get(&GRE_LOGICAL_IFINDEX_19327)
        .expect("v4 filter");
    assert_eq!(f4.terms[0].counter.packets.load(Ordering::Relaxed), 1);
    assert_eq!(
        f4.terms[0].counter.bytes.load(Ordering::Relaxed),
        (14 + bgp_syn_v4.len()) as u64
    );

    // Same 5-tuple & CS6, but ACK (no SYN) -> must hit reject term.
    let bgp_ack_v4 = raw_v4_packet_19327(
        src4,
        dst4,
        PROTO_TCP,
        48,
        0,
        &tcp_hdr_19327(50179, 179, crate::tcp_flags::TCP_ACK),
    );
    let err_ack = build_local_origin_tunnel_tx_request(
        &bgp_ack_v4,
        1,
        &forwarding,
        &ha_runtime,
        &dynamic_neighbors,
        &ike,
    )
    .expect_err("BGP TCP ACK must fail tcp-flags syn term");
    assert_eq!(err_ack, "local_tunnel_packet_rejected_by_output_filter");

    // IPv6 BGP SYN with CS6 passes; IPv6 BGP SYN with DSCP 0 fails.
    let src6: std::net::Ipv6Addr = "2001:db8:255:192::42".parse().unwrap();
    let dst6: std::net::Ipv6Addr = "2001:db8:255:192::41".parse().unwrap();
    let bgp_syn_v6 = raw_v6_packet_19327(
        src6,
        dst6,
        PROTO_TCP,
        48,
        &tcp_hdr_19327(50179, 179, crate::tcp_flags::TCP_SYN),
    );
    build_local_origin_tunnel_tx_request(
        &bgp_syn_v6,
        1,
        &forwarding,
        &ha_runtime,
        &dynamic_neighbors,
        &ike,
    )
    .expect("v6 BGP TCP SYN with CS6 must pass GRE v6 output filter");

    let bgp_syn_be_v6 = raw_v6_packet_19327(
        src6,
        dst6,
        PROTO_TCP,
        0,
        &tcp_hdr_19327(50179, 179, crate::tcp_flags::TCP_SYN),
    );
    assert!(
        build_local_origin_tunnel_tx_request(
            &bgp_syn_be_v6,
            1,
            &forwarding,
            &ha_runtime,
            &dynamic_neighbors,
            &ike,
        )
        .is_err(),
        "v6 BGP TCP SYN with DSCP 0 must be dropped"
    );
}

#[test]
fn local_origin_gre_output_filter_matches_icmp_type_code_and_fragment_terms_19327() {
    let ha_runtime = active_ha_runtime_19327();
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::default());
    let ike = crate::afxdp::forwarding::IkeExchangeTable::new();
    let src4 = Ipv4Addr::new(10, 255, 192, 42);
    let dst4 = Ipv4Addr::new(10, 255, 192, 41);
    let src6: std::net::Ipv6Addr = "2001:db8:255:192::42".parse().unwrap();
    let dst6: std::net::Ipv6Addr = "2001:db8:255:192::41".parse().unwrap();

    // (a) ICMPv4 error (type 3 code 4, flowless) + ICMPv4 Echo Request (type 8, flow-bearing)
    //     + ICMPv6 NS (type 135 code 0, flowless).
    let icmp_filters = vec![
        crate::FirewallFilterSnapshot {
            name: "icmp-out-v4".to_string(),
            family: "inet".to_string(),
            terms: vec![
                crate::FirewallTermSnapshot {
                    name: "allow-frag-needed".to_string(),
                    source_addresses: vec!["10.255.192.42/32".to_string()],
                    destination_addresses: vec!["10.255.192.41/32".to_string()],
                    protocols: vec!["icmp".to_string()],
                    icmp_types: vec![3],
                    icmp_codes: vec![4],
                    action: "accept".to_string(),
                    ..Default::default()
                },
                crate::FirewallTermSnapshot {
                    name: "allow-echo-req".to_string(),
                    protocols: vec!["icmp".to_string()],
                    icmp_types: vec![8],
                    icmp_codes: vec![0],
                    action: "accept".to_string(),
                    ..Default::default()
                },
                crate::FirewallTermSnapshot {
                    name: "deny-all".to_string(),
                    action: "discard".to_string(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        },
        crate::FirewallFilterSnapshot {
            name: "icmp-out-v6".to_string(),
            family: "inet6".to_string(),
            terms: vec![
                crate::FirewallTermSnapshot {
                    name: "allow-nd-ns".to_string(),
                    source_addresses: vec!["2001:db8:255:192::42/128".to_string()],
                    protocols: vec!["icmp6".to_string()],
                    icmp_types: vec![135],
                    icmp_codes: vec![0],
                    action: "accept".to_string(),
                    ..Default::default()
                },
                crate::FirewallTermSnapshot {
                    name: "deny-all-v6".to_string(),
                    action: "discard".to_string(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        },
    ];
    let icmp_fw = build_forwarding_state(&gre_filter_snapshot_19327(
        "icmp-out-v4",
        "icmp-out-v6",
        icmp_filters,
    ));

    let frag_needed =
        raw_v4_packet_19327(src4, dst4, PROTO_ICMP, 0, 0, &[3, 4, 0, 0, 0, 0, 0x05, 0xDC]);
    build_local_origin_tunnel_tx_request(
        &frag_needed,
        1,
        &icmp_fw,
        &ha_runtime,
        &dynamic_neighbors,
        &ike,
    )
    .expect("flowless ICMP type 3 code 4 must match icmp-type/icmp-code output filter");

    let time_exceeded =
        raw_v4_packet_19327(src4, dst4, PROTO_ICMP, 0, 0, &[11, 0, 0, 0, 0, 0, 0, 0]);
    assert!(
        build_local_origin_tunnel_tx_request(
            &time_exceeded,
            1,
            &icmp_fw,
            &ha_runtime,
            &dynamic_neighbors,
            &ike,
        )
        .is_err(),
        "flowless ICMP type 11 must not match type 3/8 terms"
    );

    let echo_req =
        raw_v4_packet_19327(src4, dst4, PROTO_ICMP, 0, 0, &[8, 0, 0, 0, 0x42, 0x42, 0, 1]);
    let echo_plan = build_local_origin_tunnel_tx_request(
        &echo_req,
        1,
        &icmp_fw,
        &ha_runtime,
        &dynamic_neighbors,
        &ike,
    )
    .expect("flow-bearing ICMP echo request must match icmp-type 8 output filter");
    assert_eq!(
        echo_plan.tx_request.flow_key.as_ref().map(|k| k.src_port),
        Some(0x4242),
        "ICMP echo identifier must be preserved in flow_key"
    );

    let nd_ns = raw_v6_packet_19327(src6, dst6, PROTO_ICMPV6, 0, &[135, 0, 0, 0, 0, 0, 0, 0]);
    build_local_origin_tunnel_tx_request(
        &nd_ns,
        1,
        &icmp_fw,
        &ha_runtime,
        &dynamic_neighbors,
        &ike,
    )
    .expect("flowless ICMPv6 NS (type 135) must match icmp6 output filter");

    // (b) Non-first TCP fragment with SYN-shaped payload byte 13:
    //     - MUST NOT match `tcp-flags syn; then discard`
    //     - MUST match `protocol tcp; is-fragment; destination-address; then discard`
    let syn_deny_fw = build_forwarding_state(&gre_filter_snapshot_19327(
        "deny-syn",
        "",
        vec![crate::FirewallFilterSnapshot {
            name: "deny-syn".to_string(),
            family: "inet".to_string(),
            terms: vec![
                crate::FirewallTermSnapshot {
                    name: "drop-syn".to_string(),
                    protocols: vec!["tcp".to_string()],
                    tcp_flags: Some(crate::tcp_flags::TCP_SYN),
                    action: "discard".to_string(),
                    ..Default::default()
                },
                crate::FirewallTermSnapshot {
                    name: "allow-rest".to_string(),
                    action: "accept".to_string(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        }],
    ));
    let fake_tcp_payload = tcp_hdr_19327(50179, 179, crate::tcp_flags::TCP_SYN);
    let non_first_frag =
        raw_v4_packet_19327(src4, dst4, PROTO_TCP, 0, 0x0002, &fake_tcp_payload);
    build_local_origin_tunnel_tx_request(
        &non_first_frag,
        1,
        &syn_deny_fw,
        &ha_runtime,
        &dynamic_neighbors,
        &ike,
    )
    .expect("non-first TCP fragment must not false-match tcp-flags syn");

    let frag_deny_fw = build_forwarding_state(&gre_filter_snapshot_19327(
        "deny-tcp-frag",
        "",
        vec![crate::FirewallFilterSnapshot {
            name: "deny-tcp-frag".to_string(),
            family: "inet".to_string(),
            terms: vec![
                crate::FirewallTermSnapshot {
                    name: "drop-tcp-frag".to_string(),
                    destination_addresses: vec!["10.255.192.41/32".to_string()],
                    protocols: vec!["tcp".to_string()],
                    is_fragment: true,
                    action: "discard".to_string(),
                    ..Default::default()
                },
                crate::FirewallTermSnapshot {
                    name: "allow-rest".to_string(),
                    action: "accept".to_string(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        }],
    ));
    assert!(
        build_local_origin_tunnel_tx_request(
            &non_first_frag,
            1,
            &frag_deny_fw,
            &ha_runtime,
            &dynamic_neighbors,
            &ike,
        )
        .is_err(),
        "non-first TCP fragment must match protocol tcp + is-fragment + destination-address"
    );
}

#[test]
fn wg_tun_origin_parse_maintains_pkt_len_and_icmp_ident_parity_19327() {
    let forwarding = build_forwarding_state(&crate::afxdp::test_fixtures::wg_outer_mtu_snapshot());
    let src4 = Ipv4Addr::new(10, 123, 0, 1);
    let dst4 = Ipv4Addr::new(10, 123, 0, 5);

    let tcp_pkt = raw_v4_packet_19327(
        src4,
        dst4,
        PROTO_TCP,
        48,
        0,
        &tcp_hdr_19327(51234, 179, crate::tcp_flags::TCP_SYN),
    );
    let parsed_tcp =
        crate::afxdp::coordinator::parse_wg_tun_origin_flow(&tcp_pkt, &forwarding, 1)
            .expect("WG TUN-origin TCP flow must parse");
    assert_eq!(parsed_tcp.meta.l3_offset, 14);
    assert_eq!(
        parsed_tcp.meta.pkt_len,
        parsed_tcp.frame.len() as u16,
        "#8581: WG TUN-origin meta.pkt_len must equal wrapped frame length"
    );
    assert_eq!(parsed_tcp.meta.dscp, 48);
    assert_eq!(parsed_tcp.meta.tcp_flags, crate::tcp_flags::TCP_SYN);
    assert_eq!(&parsed_tcp.meta.flow_src_addr[..4], &src4.octets());
    assert_eq!(&parsed_tcp.meta.flow_dst_addr[..4], &dst4.octets());

    let icmp_pkt =
        raw_v4_packet_19327(src4, dst4, PROTO_ICMP, 0, 0, &[8, 0, 0, 0, 0x31, 0x37, 0, 1]);
    let parsed_icmp =
        crate::afxdp::coordinator::parse_wg_tun_origin_flow(&icmp_pkt, &forwarding, 1)
            .expect("WG TUN-origin ICMP echo flow must parse");
    assert_eq!(parsed_icmp.flow.forward_key.src_port, 0x3137);
    assert_eq!(parsed_icmp.meta.pkt_len, parsed_icmp.frame.len() as u16);
}

#[test]
fn local_origin_gre_output_filter_ipv6_ah_evaluates_under_proto_ah_19327() {
    let ha_runtime = active_ha_runtime_19327();
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::default());
    let ike = crate::afxdp::forwarding::IkeExchangeTable::new();
    let src6: std::net::Ipv6Addr = "2001:db8:255:192::42".parse().unwrap();
    let dst6: std::net::Ipv6Addr = "ff02::5".parse().unwrap();

    // IPv6 + AH (24 bytes: next_hdr=89 OSPF, hdr_len=4 => (4+2)*4=24) + OSPF payload.
    let mut ah_and_ospf = vec![0u8; 24 + 8];
    ah_and_ospf[0] = crate::ip_proto::PROTO_OSPF;
    ah_and_ospf[1] = 4;
    ah_and_ospf[24..32].copy_from_slice(&[3, 1, 0, 36, 10, 255, 192, 42]);
    let pkt_ah_ospf = raw_v6_packet_19327(src6, dst6, 51, 48, &ah_and_ospf);

    // Verify directly that the flowless wire enforcement flow resolves to
    // PROTO_AH (51), not the authenticated inner OSPF (89) (#10729).
    let mut ah_meta = local_origin_packet_meta(&pkt_ah_ospf).expect("IPv6+AH+OSPF meta");
    let ah_frame = wrap_raw_ip_packet_for_tunnel(&pkt_ah_ospf, ah_meta.addr_family);
    advance_local_origin_meta_for_ethernet(&mut ah_meta, ah_frame.len())
        .expect("advance IPv6+AH+OSPF meta");
    let wire_flow = crate::afxdp::frame::l3_enforcement_flow_from_frame(&ah_frame, ah_meta)
        .expect("flowless wire flow for IPv6+AH+OSPF");
    assert_eq!(
        wire_flow.forward_key.protocol, 51,
        "IPv6 AH-sighted chain must evaluate under PROTO_AH (51), not inner OSPF (89)"
    );

    // 1. `from protocol ospf; then accept` + default discard MUST NOT match IPv6+AH+OSPF
    //    (effective flowless protocol is AH=51, not authenticated inner OSPF=89;
    //    note #14633 forbids authoring `protocol ah` in an inet6 filter itself).
    //    Fail-on-revert: without `flowless_wire`, `resolve_cos_tx_selection_at`
    //    falls back to `meta.protocol` (89) and falsely ACCEPTS this packet.
    let allow_ospf_only_fw = build_forwarding_state(&gre_filter_snapshot_19327(
        "",
        "allow-ospf-only-v6",
        vec![crate::FirewallFilterSnapshot {
            name: "allow-ospf-only-v6".to_string(),
            family: "inet6".to_string(),
            terms: vec![
                crate::FirewallTermSnapshot {
                    name: "allow-ospf".to_string(),
                    protocols: vec!["ospf".to_string()],
                    action: "accept".to_string(),
                    ..Default::default()
                },
                crate::FirewallTermSnapshot {
                    name: "deny-rest".to_string(),
                    action: "discard".to_string(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        }],
    ));
    let err_ospf = build_local_origin_tunnel_tx_request(
        &pkt_ah_ospf,
        1,
        &allow_ospf_only_fw,
        &ha_runtime,
        &dynamic_neighbors,
        &ike,
    )
    .expect_err("IPv6+AH+OSPF must not match `from protocol ospf` when AH is sighted");
    assert_eq!(
        err_ospf,
        "local_tunnel_packet_dropped_by_output_filter_or_policer"
    );

    // Control: plain OSPFv3 (no AH) DOES match the exact same `from protocol ospf` filter.
    let plain_ospf_v6 = raw_v6_packet_19327(
        src6,
        dst6,
        crate::ip_proto::PROTO_OSPF,
        48,
        &[3, 1, 0, 36, 10, 255, 192, 42],
    );
    build_local_origin_tunnel_tx_request(
        &plain_ospf_v6,
        1,
        &allow_ospf_only_fw,
        &ha_runtime,
        &dynamic_neighbors,
        &ike,
    )
    .expect("plain OSPFv3 (no AH) must still match `from protocol ospf`");

    // 2. Protocol-unconstrained L3+DSCP term MUST still match and accept IPv6+AH+OSPF.
    let allow_l3_dscp_fw = build_forwarding_state(&gre_filter_snapshot_19327(
        "",
        "allow-l3-dscp-v6",
        vec![crate::FirewallFilterSnapshot {
            name: "allow-l3-dscp-v6".to_string(),
            family: "inet6".to_string(),
            terms: vec![
                crate::FirewallTermSnapshot {
                    name: "allow-src-dst-cs6".to_string(),
                    source_addresses: vec!["2001:db8:255:192::42/128".to_string()],
                    destination_addresses: vec!["ff02::5/128".to_string()],
                    dscp_values: vec![48],
                    action: "accept".to_string(),
                    ..Default::default()
                },
                crate::FirewallTermSnapshot {
                    name: "deny-rest".to_string(),
                    action: "discard".to_string(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        }],
    ));
    let plan = build_local_origin_tunnel_tx_request(
        &pkt_ah_ospf,
        1,
        &allow_l3_dscp_fw,
        &ha_runtime,
        &dynamic_neighbors,
        &ike,
    )
    .expect("IPv6+AH+OSPF must pass protocol-unconstrained src/dst/dscp term");
    assert!(plan.tx_request.flow_key.is_none());
}

#[test]
fn local_origin_packet_meta_bounds_tcp_slack_and_icmp_variants_19327() {
    let src4 = Ipv4Addr::new(10, 255, 192, 42);
    let dst4 = Ipv4Addr::new(10, 255, 192, 41);
    let src6: std::net::Ipv6Addr = "2001:db8:255:192::42".parse().unwrap();
    let dst6: std::net::Ipv6Addr = "2001:db8:255:192::41".parse().unwrap();

    // 1. Short-declared IPv4 TCP (`total_len = 28` => only 8 declared L4 bytes)
    //    with 12 bytes of trailing TCP slack carrying data-offset=5 (0x50) and
    //    SYN (0x02): MUST NOT read tcp[12] (`payload_offset`) or tcp[13] (`tcp_flags`)
    //    out of trailing slack.
    let mut short_with_slack = raw_v4_packet_19327(
        src4,
        dst4,
        PROTO_TCP,
        48,
        0,
        &tcp_hdr_19327(51234, 179, crate::tcp_flags::TCP_SYN),
    );
    short_with_slack[2..4].copy_from_slice(&28u16.to_be_bytes());
    short_with_slack[10..12].copy_from_slice(&[0, 0]);
    let csum = checksum16(&short_with_slack[..20]);
    short_with_slack[10..12].copy_from_slice(&csum.to_be_bytes());
    let mut meta_slack =
        local_origin_packet_meta(&short_with_slack).expect("short-declared TCP meta");
    assert_eq!(meta_slack.l4_offset, 20);
    assert_eq!(
        meta_slack.payload_offset, 20,
        "payload_offset must not read tcp[12] past IP-declared total_len"
    );
    assert_eq!(
        meta_slack.tcp_flags, 0,
        "tcp_flags must not read tcp[13] past IP-declared total_len"
    );
    assert_eq!(meta_slack.tcp_flags_unknown, 1);

    // 2. `advance_local_origin_meta_for_ethernet` fails closed when `frame_len > u16::MAX`.
    assert!(
        advance_local_origin_meta_for_ethernet(&mut meta_slack, usize::from(u16::MAX) + 1)
            .is_none(),
        "wrapped frame_len exceeding u16::MAX must fail closed"
    );
    assert_eq!(
        meta_slack.l3_offset, 0,
        "failed advance must leave meta untouched"
    );

    // 3. Non-query ICMPv4 & ICMPv6 leave flow ports at 0 even with non-zero bytes
    //    at [l4+4..l4+6], while stamping real L3 addresses.
    let non_query_v4 = raw_v4_packet_19327(
        src4,
        dst4,
        PROTO_ICMP,
        0,
        0,
        &[3, 4, 0, 0, 0xAB, 0xCD, 0x05, 0xDC],
    );
    let meta_nq4 = local_origin_packet_meta(&non_query_v4).expect("non-query ICMPv4 meta");
    assert_eq!(&meta_nq4.flow_src_addr[..4], &src4.octets());
    assert_eq!(&meta_nq4.flow_dst_addr[..4], &dst4.octets());
    assert_eq!(meta_nq4.flow_src_port, 0);
    assert_eq!(meta_nq4.flow_dst_port, 0);

    let non_query_v6 = raw_v6_packet_19327(
        src6,
        dst6,
        PROTO_ICMPV6,
        0,
        &[135, 0, 0, 0, 0xAB, 0xCD, 0, 0],
    );
    let meta_nq6 = local_origin_packet_meta(&non_query_v6).expect("non-query ICMPv6 meta");
    assert_eq!(meta_nq6.flow_src_addr, src6.octets());
    assert_eq!(meta_nq6.flow_dst_addr, dst6.octets());
    assert_eq!(meta_nq6.flow_src_port, 0);
    assert_eq!(meta_nq6.flow_dst_port, 0);

    // 4. ICMPv4 Timestamp (13/14) and Information (15/16) queries stamp their
    //    identifier in `flow_src_port` (#3067).
    for icmp_type in [13u8, 14, 15, 16] {
        let q = raw_v4_packet_19327(
            src4,
            dst4,
            PROTO_ICMP,
            0,
            0,
            &[icmp_type, 0, 0, 0, 0x55, 0xAA, 0, 1],
        );
        let meta_q = local_origin_packet_meta(&q).expect("ICMPv4 query meta");
        assert_eq!(
            meta_q.flow_src_port, 0x55AA,
            "ICMPv4 type {icmp_type} must stamp real query identifier"
        );
        assert_eq!(meta_q.flow_dst_port, 0);
    }
}
