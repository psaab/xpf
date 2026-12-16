use super::*;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// #1736 S2b regression: a v4-mapped learned endpoint must unmap to
/// canonical V4 so the encap MTU guard charges IPv4 outer overhead.
#[test]
fn canonicalize_endpoint_unmaps_v4_mapped() {
    let mapped: SocketAddr = "[::ffff:10.0.61.103]:51820".parse().unwrap();
    let got = canonicalize_endpoint(mapped);
    assert_eq!(
        got,
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 61, 103)), 51820)
    );
    assert!(!got.is_ipv6());
}

/// Native v6 and native v4 endpoints pass through untouched.
#[test]
fn canonicalize_endpoint_passthrough() {
    let v6: SocketAddr = "[2001:db8::1]:51820".parse().unwrap();
    assert_eq!(canonicalize_endpoint(v6), v6);
    let v4: SocketAddr = "192.0.2.1:51820".parse().unwrap();
    assert_eq!(canonicalize_endpoint(v4), v4);
    // A non-mapped v6 with an embedded v4-looking tail stays v6.
    let nat64: SocketAddr = SocketAddr::new(
        IpAddr::V6(Ipv6Addr::new(0x64, 0xff9b, 0, 0, 0, 0, 0x0a00, 0x3d67)),
        51820,
    );
    assert_eq!(canonicalize_endpoint(nat64), nat64);
}

/// #15101 acceptance: an A-only answer adopted on the dual-stack socket must
/// be DELIVERABLE through `wg_send_to` — adoption without delivery would
/// just move the silent no-initiate from the resolver to the send path.
/// The receiver binds a V4 loopback socket; the sender is the production
/// `bind_wg_socket` dual-stack socket, and the target is the canonical V4
/// form the resolver now stores. Skips (like the mapped-send test above)
/// on hosts where the dual-stack bind falls back to v4.
#[test]
fn wg_send_to_delivers_resolved_v4_on_dual_stack_socket_15101() {
    let rx = UdpSocket::bind("127.0.0.1:0").expect("bind v4 rx");
    let rx_port = rx.local_addr().unwrap().port();
    let (tx, tx_is_v6) = bind_wg_socket(0).expect("bind tx");
    if !tx_is_v6 {
        return;
    }
    let target: SocketAddr = format!("127.0.0.1:{rx_port}").parse().unwrap();
    assert!(!target.is_ipv6(), "the resolver stores the canonical V4 form");
    wg_send_to(&tx, tx_is_v6, b"wg-15101", target, None, None)
        .expect("dual-stack send to the resolved A record must succeed");
    rx.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let mut buf = [0u8; 16];
    let (n, _) = rx.recv_from(&mut buf).expect("datagram must arrive");
    assert_eq!(&buf[..n], b"wg-15101");
}

/// #1736 S2b regression (strace-proven live): a v4 target on the
/// dual-stack AF_INET6 socket must be sent as its V4-MAPPED form —
/// Linux returns EINVAL for an AF_INET destination sockaddr on an
/// AF_INET6 socket, which silently killed every initiation toward
/// the configured v4 endpoint. Loopback round-trip proves the
/// mapped send actually lands.
#[test]
fn wg_send_to_maps_v4_target_on_v6_socket() {
    let (rx, rx_is_v6) = bind_wg_socket(0).expect("bind rx");
    if !rx_is_v6 {
        // Production supports the v4-fallback socket on hosts
        // without dual-stack v6; the mapped-send regression is
        // untestable there (covered by the v4 round-trip below).
        return;
    }
    let rx_port = rx.local_addr().unwrap().port();
    let (tx, tx_is_v6) = bind_wg_socket(0).expect("bind tx");
    // The plain V4 loopback target — the failing live shape.
    let target: SocketAddr = format!("127.0.0.1:{rx_port}").parse().unwrap();
    wg_send_to(&tx, tx_is_v6, b"wg-test", target, None, None).expect("mapped v4 send must succeed");
    rx.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let mut buf = [0u8; 16];
    let (n, _) = rx.recv_from(&mut buf).expect("datagram must arrive");
    assert_eq!(&buf[..n], b"wg-test");
    // Direct unmapped send documents WHY the helper exists; accept
    // either kernel behavior (EINVAL on Linux mainline) without
    // asserting it so the test stays portable.
    let _ = tx.send_to(b"raw", target);
}

/// The v4-fallback socket path: native v4 sends must pass through
/// wg_send_to UNMAPPED (socket_is_v6=false) and round-trip.
#[test]
fn wg_send_to_native_v4_socket_roundtrip() {
    let rx = UdpSocket::bind("127.0.0.1:0").expect("bind v4 rx");
    let rx_port = rx.local_addr().unwrap().port();
    let tx = UdpSocket::bind("127.0.0.1:0").expect("bind v4 tx");
    let target: SocketAddr = format!("127.0.0.1:{rx_port}").parse().unwrap();
    wg_send_to(&tx, false, b"wg-v4", target, None, None).expect("native v4 send");
    rx.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let mut buf = [0u8; 16];
    let (n, _) = rx.recv_from(&mut buf).expect("datagram must arrive");
    assert_eq!(&buf[..n], b"wg-v4");
}

/// Build a `recvmsg`-shaped `sockaddr_storage` for an AF_INET6 peer
/// with an explicit interface scope, mirroring what the kernel writes
/// into `msg_name` for a datagram received from a link-local source.
fn make_sin6_storage(
    ip: Ipv6Addr,
    port: u16,
    flowinfo: u32,
    scope_id: u32,
) -> (libc::sockaddr_storage, libc::socklen_t) {
    let sin6 = libc::sockaddr_in6 {
        sin6_family: libc::AF_INET6 as libc::sa_family_t,
        sin6_port: port.to_be(),
        sin6_flowinfo: flowinfo,
        sin6_addr: libc::in6_addr {
            s6_addr: ip.octets(),
        },
        sin6_scope_id: scope_id,
    };
    // SAFETY: sockaddr_storage is large enough for sockaddr_in6 and we
    // only read back the populated prefix via the conversion under test.
    let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    unsafe {
        std::ptr::copy_nonoverlapping(
            &sin6 as *const libc::sockaddr_in6 as *const u8,
            &mut storage as *mut libc::sockaddr_storage as *mut u8,
            std::mem::size_of::<libc::sockaddr_in6>(),
        );
    }
    (
        storage,
        std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
    )
}

/// #2995 fail-on-revert: a link-local (`fe80::/10`) WG peer endpoint
/// learned from `recvmsg` MUST carry the receiving interface scope
/// (`sin6_scope_id` = ifindex) through `sockaddr_storage_to_socketaddr`.
/// If the conversion reverts to `SocketAddr::new(...)` the scope is
/// dropped to 0 and `wg_send_to` toward the endpoint is rejected with
/// EINVAL/ENODEV, so the tunnel never establishes. This asserts the
/// scope (and `sin6_flowinfo`) survive; it goes RED if scope_id == 0.
#[test]
fn sockaddr_storage_to_socketaddr_preserves_link_local_scope() {
    let ll = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0x1);
    let ifindex: u32 = 7;
    let flowinfo: u32 = 0x0001_2345;
    let (storage, len) = make_sin6_storage(ll, 51820, flowinfo, ifindex);
    let got = sockaddr_storage_to_socketaddr(&storage, len).expect("AF_INET6 storage must convert");
    match got {
        SocketAddr::V6(v6) => {
            assert_eq!(*v6.ip(), ll);
            assert_eq!(v6.port(), 51820);
            assert_eq!(
                v6.scope_id(),
                ifindex,
                "link-local scope_id must equal the receiving ifindex \
                     (reverting to SocketAddr::new drops it to 0)"
            );
            assert_eq!(v6.flowinfo(), flowinfo, "flowinfo must survive");
        }
        other => panic!("expected V6, got {other:?}"),
    }
}

/// A global v6 endpoint carries scope_id 0 from the kernel; the
/// conversion must preserve that 0 unchanged (the fix is a no-op for
/// global addresses — it only matters for link-local).
#[test]
fn sockaddr_storage_to_socketaddr_global_v6_scope_zero() {
    let g = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x1);
    let (storage, len) = make_sin6_storage(g, 51820, 0, 0);
    let got = sockaddr_storage_to_socketaddr(&storage, len).expect("convert");
    match got {
        SocketAddr::V6(v6) => {
            assert_eq!(*v6.ip(), g);
            assert_eq!(v6.scope_id(), 0);
        }
        other => panic!("expected V6, got {other:?}"),
    }
}

// =======================================================================
// #1889: poll(2) loop tests on pre-opened fds (run_wg_control_loop —
// a pipe read-end stands in for the TUN; no real device needed).
// =======================================================================

fn poll_loop_fixture() -> (
    std::sync::Arc<crate::afxdp::wg::WgEngine>,
    UdpSocket,
    std::fs::File, // tun stand-in (pipe read end)
    std::fs::File, // pipe write end (keep open!)
    std::sync::Arc<Mutex<ExceptionEventRing>>,
    std::sync::Arc<AtomicBool>,
) {
    use std::os::fd::FromRawFd;
    let engine = std::sync::Arc::new(crate::afxdp::wg::WgEngine::new(
        crate::afxdp::wg::WgEngineConfig {
            local_private_key: [7u8; 32].into(),
            listen_port: 0,
            peers: vec![crate::afxdp::wg::WgPeerConfig {
                pubkey: [9u8; 32],
                endpoint: None, // responder-only: no bring-up sends
                endpoint_host: None,
                persistent_keepalive: 0,
                allowed_ips: vec![],
                preshared_key: [0u8; 32].into(),
            }],
        },
    ));
    let socket = UdpSocket::bind("127.0.0.1:0").expect("bind");
    socket.set_nonblocking(true).unwrap();
    let mut fds = [0i32; 2];
    let rc = unsafe { libc::pipe(fds.as_mut_ptr()) };
    assert_eq!(rc, 0, "pipe");
    let (read_fd, write_fd) = (fds[0], fds[1]);
    set_fd_nonblocking(read_fd).unwrap();
    let tun = unsafe { std::fs::File::from_raw_fd(read_fd) };
    let pipe_w = unsafe { std::fs::File::from_raw_fd(write_fd) };
    let exceptions = std::sync::Arc::new(Mutex::new(ExceptionEventRing::new()));
    let stop = std::sync::Arc::new(AtomicBool::new(false));
    (engine, socket, tun, pipe_w, exceptions, stop)
}

/// #10038: session-publish handles for loop cells that do not test publish.
/// An empty runtime (no endpoint row → detached → parse/publish skipped, so
/// encap behavior is bit-identical) plus fresh maps. Moved into the loop
/// thread's closure; the loop borrows them.
struct TunOriginLoopTestHandles {
    reader: crate::afxdp::types::RuntimeViewReader,
    ha: Arc<EpochArcSwap<BTreeMap<i32, HAGroupRuntime>>>,
    neighbors: Arc<ShardedNeighborMap>,
    shared: Arc<crate::afxdp::ShardedSharedSessions>,
    nat: Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    forward_wire: Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    indexes: SharedSessionOwnerRgIndexes,
}

impl TunOriginLoopTestHandles {
    fn detached() -> Self {
        Self {
            reader: crate::afxdp::types::RuntimeViewChannel::default().reader(),
            ha: Arc::new(EpochArcSwap::from_pointee(BTreeMap::new())),
            neighbors: Arc::new(ShardedNeighborMap::new()),
            shared: std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new()),
            nat: Arc::new(Mutex::new(FastMap::default())),
            forward_wire: Arc::new(Mutex::new(FastMap::default())),
            indexes: SharedSessionOwnerRgIndexes::default(),
        }
    }
}

fn spawn_poll_loop(
    engine: std::sync::Arc<crate::afxdp::wg::WgEngine>,
    socket: UdpSocket,
    tun: std::fs::File,
    exceptions: std::sync::Arc<Mutex<ExceptionEventRing>>,
    stop: std::sync::Arc<AtomicBool>,
) -> std::thread::JoinHandle<()> {
    let tun_origin = TunOriginLoopTestHandles::detached();
    std::thread::spawn(move || {
        run_wg_control_loop(
            "wg-test",
            &engine,
            &socket,
            false,
            None,
            tun,
            WG_DEFAULT_OUTER_MTU,
            // #5291: no per-peer overrides in the idle poll-loop tests —
            // every peer falls back to the scalar (WG_DEFAULT_OUTER_MTU).
            &std::collections::HashMap::new(),
            // #7158: no hostname endpoints in these fixtures, so no resolver.
            // `None` is also the production shape for every literal-only
            // tunnel, so these tests keep exercising the unchanged path.
            None,
            &exceptions,
            &stop,
            crate::afxdp::types::WgKernelTransport::Deliver,
            // #10038: detached publish handles (empty runtime → no publish).
            1,
            400,
            &tun_origin.reader,
            &tun_origin.ha,
            &tun_origin.neighbors,
            &tun_origin.shared,
            &tun_origin.nat,
            &tun_origin.forward_wire,
            &tun_origin.indexes,
        );
    })
}

/// #1889 constraint 1: an idle-blocked loop must stop+join within
/// the poll cap budget (no eventfd — the 100ms cap bounds it).
#[test]
fn poll_loop_stop_joins_promptly_while_idle_blocked() {
    let (engine, socket, tun, _pipe_w, exceptions, stop) = poll_loop_fixture();
    let handle = spawn_poll_loop(engine, socket, tun, exceptions, stop.clone());
    // Let the loop settle into its idle poll.
    std::thread::sleep(Duration::from_millis(150));
    let started = std::time::Instant::now();
    stop.store(true, Ordering::Relaxed);
    handle.join().expect("join");
    assert!(
        started.elapsed() < Duration::from_millis(500),
        "stop->join took {:?} (budget 500ms; cap is 100ms)",
        started.elapsed()
    );
}

/// #1889 constraint 2: a datagram arriving while idle-blocked wakes
/// the loop and is processed promptly (no 1s timer wait). A non-WG
/// type byte lands in rx_unknown_type deterministically.
#[test]
fn poll_loop_wakes_on_socket_readiness() {
    let (engine, socket, tun, _pipe_w, exceptions, stop) = poll_loop_fixture();
    let target = socket.local_addr().unwrap();
    let counters_engine = engine.clone();
    let handle = spawn_poll_loop(engine, socket, tun, exceptions, stop.clone());
    std::thread::sleep(Duration::from_millis(120)); // reach idle poll
    let tx = UdpSocket::bind("127.0.0.1:0").unwrap();
    tx.send_to(&[0xee, 1, 2, 3], target).unwrap();
    let mut seen = false;
    for _ in 0..30 {
        if counters_engine
            .counters()
            .rx_unknown_type
            .load(Ordering::Relaxed)
            == 1
        {
            seen = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    stop.store(true, Ordering::Relaxed);
    handle.join().expect("join");
    assert!(seen, "datagram not processed within 300ms of arrival");
}

/// #10409: a worker-decapped packet addressed to the WG interface must reach
/// the persistent wgN TUN through the WG control thread's local-delivery
/// channel. This cell pins queue consumption, wakeup, attachment fencing, and
/// byte-exact TUN delivery; publication is pinned separately below.
#[cfg(test)]
#[test]
fn worker_local_delivery_reaches_wg_tun_10409() {
    let engine = Arc::new(crate::afxdp::wg::WgEngine::new(
        crate::afxdp::wg::WgEngineConfig {
            local_private_key: [7u8; 32].into(),
            listen_port: 0,
            peers: vec![],
        },
    ));
    let socket = UdpSocket::bind("127.0.0.1:0").expect("bind");
    socket.set_nonblocking(true).unwrap();
    let (tun, tun_test_end) = super::tun_standin_pair_9521();
    let exceptions = Arc::new(Mutex::new(ExceptionEventRing::new()));
    let stop = Arc::new(AtomicBool::new(false));
    let forwarding = Arc::new(build_forwarding_state(
        &crate::afxdp::test_fixtures::wg_outer_mtu_snapshot(),
    ));
    assert!(
        super::tun_origin::wg_endpoint_attachment_valid(&forwarding, 1, 400, "wg0"),
        "WG delivery fixture must have the endpoint attachment fence"
    );
    let channel = crate::afxdp::types::RuntimeViewChannel::default();
    channel.publish(Arc::new(crate::afxdp::types::RuntimeView::new( // runtime-view-canary: test-local
        crate::afxdp::types::ValidationState::default(),
        forwarding,
    )));
    let tun_origin = TunOriginLoopTestHandles {
        reader: channel.reader(),
        ..TunOriginLoopTestHandles::detached()
    };
    let (delivery_tx, delivery_rx) =
        std::sync::mpsc::sync_channel(LOCAL_TUNNEL_DELIVERY_QUEUE_DEPTH);
    let delivery_wake = Arc::new(TunnelWake::new().expect("delivery eventfd"));
    let delivery = LocalTunnelDelivery {
        tx: delivery_tx,
        wake: delivery_wake.clone(),
    };
    let (stop_t, exc_t, wake_t) = (stop.clone(), exceptions.clone(), delivery_wake.clone());
    let handle = std::thread::spawn(move || {
        run_wg_control_loop_with_kernel_path(
            "wg0",
            &engine,
            &socket,
            false,
            None,
            tun,
            WG_DEFAULT_OUTER_MTU,
            &std::collections::HashMap::new(),
            None,
            &exc_t,
            &stop_t,
            crate::afxdp::types::WgKernelTransport::Deliver,
            &kernel_path::UncoveredKernelPathView,
            1,
            400,
            &tun_origin.reader,
            &tun_origin.ha,
            &tun_origin.neighbors,
            &tun_origin.shared,
            &tun_origin.nat,
            &tun_origin.forward_wire,
            &tun_origin.indexes,
            Some(delivery_rx),
            Some(wake_t),
        );
    });
    std::thread::sleep(Duration::from_millis(120));
    let packet = super::inner_v4_9521();
    delivery.try_send(packet.clone()).expect("queue WG local delivery");
    let mut delivered = None;
    for _ in 0..50 {
        if let Some(bytes) = super::tun_standin_recv_9521(&tun_test_end) {
            delivered = Some(bytes);
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    stop.store(true, Ordering::Relaxed);
    delivery_wake.signal();
    handle.join().expect("WG control thread");
    assert_eq!(
        delivered,
        Some(packet),
        "worker local delivery must be written byte-identically to wgN TUN"
    );
}


/// #10409: the coordinator publishes live WG delivery senders and removes
/// them before a tombstone/stopped entry can retain a cloned sender.
#[test]
fn wg_local_delivery_publication_tracks_live_entry_10409() {
    let mut coordinator = Coordinator::new();
    let (tx, _rx) = std::sync::mpsc::sync_channel(1);
    let wake = Arc::new(TunnelWake::new().expect("delivery eventfd"));
    coordinator.wg_control_threads.insert(
        7,
        WgControlEntry {
            handle: Some(LocalTunnelSourceHandle {
                stop: Arc::new(AtomicBool::new(false)),
                wake: Some(wake.clone()),
                join: None,
            }),
            delivery_tx: Some(LocalTunnelDelivery {
                tx,
                wake: wake.clone(),
            }),
            // #17089: hand-built entry; the publication path needs the
            // captured ifindex, so it carries a full spawn capture.
            spawned: Some(crate::afxdp::types::WgSpawnInputs {
                engine: Arc::new(crate::afxdp::wg::WgEngine::new(
                    crate::afxdp::wg::WgEngineConfig {
                        local_private_key: [0u8; 32].into(),
                        listen_port: 51820,
                        peers: Vec::new(),
                    },
                )),
                ifindex: 400,
                tunnel_name: "wg0".into(),
                listen_port: 51820,
                outer_mtu: WG_DEFAULT_OUTER_MTU,
                per_peer_outer_mtu: std::collections::HashMap::new(),
                outer_bind_device: None,
                kernel_transport: crate::afxdp::types::WgKernelTransport::Deliver,
                peer_config: Vec::new(),
                endpoint_hosts: Vec::new(),
                outer_source: None,
                preferred_v6: None,
            }),
            last_spawn_attempt_ns: 0,
            resolver_telemetry: None,
        },
    );
    coordinator.publish_local_tunnel_deliveries_excluding(&[]);
    assert!(
        coordinator
            .local_tunnel_deliveries
            .load()
            .contains_key(&400),
        "live WG control entry must publish its delivery sender"
    );

    let entry = coordinator
        .wg_control_threads
        .get_mut(&7)
        .expect("WG entry");
    entry.handle = None;
    entry.delivery_tx = None;
    coordinator.publish_local_tunnel_deliveries_excluding(&[]);
    assert!(
        !coordinator
            .local_tunnel_deliveries
            .load()
            .contains_key(&400),
        "tombstoned WG entry must be absent from the delivery map"
    );
}
/// Fatal-fd guard: destroying the TUN under the loop (pipe write
/// end dropped => POLLHUP on the read end) exits the thread
/// cleanly WITHOUT the stop flag — the #1872 tombstone respawn is
/// the recovery path. No busy-spin, no hang.
#[test]
fn poll_loop_exits_on_tun_teardown() {
    let (engine, socket, tun, pipe_w, exceptions, stop) = poll_loop_fixture();
    let handle = spawn_poll_loop(engine, socket, tun, exceptions, stop.clone());
    std::thread::sleep(Duration::from_millis(120));
    drop(pipe_w); // TUN "destroyed": POLLHUP forever
    let started = std::time::Instant::now();
    // Join must complete without stop ever being set.
    handle.join().expect("join");
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "fatal-TUN exit took {:?}",
        started.elapsed()
    );
    assert!(!stop.load(Ordering::Relaxed));
}

/// #5291 fail-on-revert: TUN-origin egress to a NON-first peer must
/// size the encap MTU guard against THAT peer's underlay, not the
/// first-peer scalar. This mirrors the AF_XDP transit path, which already
/// resolves the outer MTU per peer (#2845/#3219,
/// `wg_selected_peer_outer`/`wg_peer_outer_dst`); before this fix the control
/// thread captured ONE first-peer scalar at spawn and applied it to every peer.
///
/// Scenario: a multi-peer WG tunnel with asymmetric underlays — peer A
/// @1500 (the first-peer scalar), peer B @1400. An inner packet
/// destined into peer B's AllowedIPs (`10.72.0.5`), sized so its
/// WG-encapped wire size (1468B: pad_to_16(1400)=1408 + 16 data-hdr +
/// 16 tag + 20 outer-IP + 8 UDP) FITS 1500 but EXCEEDS 1400, must be
/// dropped by the per-peer guard (`encap_mtu_drops` bumps). Reverting
/// the TUN-origin path to the first-peer 1500 scalar would ADMIT it
/// (`encap_mtu_drops` stays 0, and it falls through to the NoSession
/// handshake request), so the per-peer lookup is load-bearing here.
#[test]
fn wg_tun_origin_egress_uses_per_peer_outer_mtu_5291() {
    use std::io::Write;
    use std::os::fd::FromRawFd;
    use std::sync::atomic::Ordering as AtomicOrdering;

    // Two peers, distinct AllowedIPs + configured v4 endpoints. Peer A
    // is the first endpoint-bearing peer (its underlay 1500 becomes the
    // scalar passed below); peer B rides a smaller 1400 underlay.
    let pk_a = [0xA1u8; 32];
    let pk_b = [0xB2u8; 32];
    let ep_a: SocketAddr = "127.0.0.1:40001".parse().unwrap();
    let ep_b: SocketAddr = "127.0.0.1:40002".parse().unwrap();
    let engine = std::sync::Arc::new(crate::afxdp::wg::WgEngine::new(
        crate::afxdp::wg::WgEngineConfig {
            local_private_key: [7u8; 32].into(),
            listen_port: 0,
            peers: vec![
                crate::afxdp::wg::WgPeerConfig {
                    pubkey: pk_a,
                    endpoint: Some(ep_a),
                    endpoint_host: None,
                    persistent_keepalive: 0,
                    allowed_ips: vec!["10.71.0.0/24".parse().unwrap()],
                    preshared_key: [0u8; 32].into(),
                },
                crate::afxdp::wg::WgPeerConfig {
                    pubkey: pk_b,
                    endpoint: Some(ep_b),
                    endpoint_host: None,
                    persistent_keepalive: 0,
                    allowed_ips: vec!["10.72.0.0/24".parse().unwrap()],
                    preshared_key: [0u8; 32].into(),
                },
            ],
        },
    ));
    let socket = UdpSocket::bind("127.0.0.1:0").expect("bind");
    socket.set_nonblocking(true).unwrap();
    let mut fds = [0i32; 2];
    assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0, "pipe");
    let (read_fd, write_fd) = (fds[0], fds[1]);
    set_fd_nonblocking(read_fd).unwrap();
    let tun = unsafe { std::fs::File::from_raw_fd(read_fd) };
    let mut pipe_w = unsafe { std::fs::File::from_raw_fd(write_fd) };
    let exceptions = std::sync::Arc::new(Mutex::new(ExceptionEventRing::new()));
    let stop = std::sync::Arc::new(AtomicBool::new(false));

    // First-peer scalar = peer A's underlay (1500) — what a revert would
    // apply to EVERY peer. The per-peer map carries ONLY peer B's smaller
    // underlay (1400); a peer absent from the map falls back to the
    // scalar (the pre-#5291 behaviour for that peer).
    let outer_mtu = 1500usize;
    let mut per_peer: std::collections::HashMap<[u8; 32], usize> =
        std::collections::HashMap::new();
    per_peer.insert(pk_b, 1400);

    let counters_engine = engine.clone();
    let stop_thread = stop.clone();
    let tun_origin = TunOriginLoopTestHandles::detached();
    let handle = std::thread::spawn(move || {
        run_wg_control_loop(
            "wg-test-5291",
            &engine,
            &socket,
            false,
            None,
            tun,
            outer_mtu,
            &per_peer,
            // #7158: no hostname endpoints in these fixtures, so no resolver.
            // `None` is also the production shape for every literal-only
            // tunnel, so these tests keep exercising the unchanged path.
            None,
            &exceptions,
            &stop_thread,
            crate::afxdp::types::WgKernelTransport::Deliver,
            // #10038: detached publish handles (empty runtime → no publish).
            1,
            400,
            &tun_origin.reader,
            &tun_origin.ha,
            &tun_origin.neighbors,
            &tun_origin.shared,
            &tun_origin.nat,
            &tun_origin.forward_wire,
            &tun_origin.indexes,
        );
    });
    std::thread::sleep(Duration::from_millis(120)); // reach the idle poll

    // Inner IPv4 packet destined into peer B's AllowedIPs. Byte 0 = 0x45
    // (IPv4, IHL 5); dst octets 16..20 = 10.72.0.5. 1400 payload bytes.
    let mut inner = vec![0u8; 1400];
    inner[0] = 0x45;
    inner[16..20].copy_from_slice(&[10, 72, 0, 5]);
    pipe_w.write_all(&inner).expect("write inner packet to TUN pipe");

    let mut dropped = 0u64;
    for _ in 0..50 {
        dropped = counters_engine
            .counters()
            .encap_mtu_drops
            .load(AtomicOrdering::Relaxed);
        if dropped >= 1 {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    stop.store(true, AtomicOrdering::Relaxed);
    handle.join().expect("join");
    assert_eq!(
        dropped, 1,
        "TUN-origin egress to peer B must size against peer B's 1400 \
         underlay MTU and DROP the 1468B encap; reverting to the \
         first-peer 1500 scalar would admit it (encap_mtu_drops == 0)"
    );
}

/// Codex code-r1 BLOCKER regression: a T5 give-up must NOT
/// evaluate the (pre-cleanup) TimerActions in the same pass — a T7
/// DeadPeer trigger captured before the cleanup would resurrect a
/// fresh 90s window immediately, bypassing the give-up boundary.
#[test]
fn attempt_give_up_ignores_same_pass_stale_actions() {
    use crate::afxdp::wg::session::REKEY_ATTEMPT_TIME_NS;
    use crate::afxdp::wg::timers::{InitiateReason, TimerActions, WG_NO_DEADLINE_NS};
    let (engine, socket, _tun, _pipe_w, exceptions, _stop) = poll_loop_fixture();
    let pk = engine.first_peer_pubkey().unwrap();
    let ep: SocketAddr = "127.0.0.1:39999".parse().unwrap();
    let mut encap_buf = vec![0u8; 2048];
    let now = 200_000_000_000u64;
    let mut attempt = Some(HandshakeAttempt {
        started_ns: now - REKEY_ATTEMPT_TIME_NS - 1,
        last_tx_ns: now - 1_000_000_000,
        baseline_session: None,
    });
    // Stale actions captured BEFORE the give-up cleanup, carrying a
    // due T7 trigger.
    let stale_actions = TimerActions {
        initiate: Some(InitiateReason::DeadPeer),
        send_keepalive: None,
        next_deadline_ns: WG_NO_DEADLINE_NS,
    };
    let deadline = drive_attempt_machine(
        &engine,
        &socket,
        false,
        None,
        &pk,
        Some(ep),
        &stale_actions,
        now,
        &mut attempt,
        &mut encap_buf,
        "wg-test",
        &exceptions,
    );
    assert!(
        attempt.is_none(),
        "give-up must not resurrect an attempt from stale same-pass actions"
    );
    assert_eq!(deadline, WG_NO_DEADLINE_NS);
    assert_eq!(
        engine
            .counters()
            .rekeys_initiated_dead_peer
            .load(Ordering::Relaxed),
        0,
        "no DeadPeer attempt may start in the give-up pass"
    );
}

/// Build a poll-loop fixture engine whose single peer has a
/// persistent-keepalive of `keepalive_secs`. Mirrors
/// `poll_loop_fixture` but parameterizes the keepalive so the T8
/// pacing path can be exercised.
fn keepalive_engine(keepalive_secs: u16) -> std::sync::Arc<crate::afxdp::wg::WgEngine> {
    std::sync::Arc::new(crate::afxdp::wg::WgEngine::new(
        crate::afxdp::wg::WgEngineConfig {
            local_private_key: [7u8; 32].into(),
            listen_port: 0,
            peers: vec![crate::afxdp::wg::WgPeerConfig {
                pubkey: [9u8; 32],
                endpoint: None,
                endpoint_host: None,
                persistent_keepalive: keepalive_secs,
                allowed_ips: vec![],
                preshared_key: [0u8; 32].into(),
            }],
        },
    ))
}

/// #2961: a persistent-keepalive peer whose handshake can NEVER
/// complete must NOT enter a zero-cooldown 90s handshake storm. After
/// the attempt machine GIVES UP at T+90, the next KeepaliveNoSession
/// initiation must be gated until give_up_time + keepalive_interval —
/// one keepalive interval of cooldown — not fired on the next ~1s
/// tick.
///
/// Fail-on-revert: delete the `engine.note_t8_attempt(...)` call in
/// the give-up branch and the `at give-up: gated` assertion goes RED
/// (the un-advanced anchor makes T8 perpetually due, re-firing every
/// tick).
#[test]
fn giveup_paces_keepalive_no_session_by_one_interval() {
    use crate::afxdp::wg::session::REKEY_ATTEMPT_TIME_NS;
    use crate::afxdp::wg::timers::{InitiateReason, TimerActions, WG_NO_DEADLINE_NS};
    let keepalive_secs: u16 = 25;
    let interval_ns = u64::from(keepalive_secs) * 1_000_000_000;
    let engine = keepalive_engine(keepalive_secs);
    let pk = engine.first_peer_pubkey().unwrap();
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.set_nonblocking(true).unwrap();
    let ep: SocketAddr = "127.0.0.1:39998".parse().unwrap();
    let exceptions = std::sync::Arc::new(Mutex::new(ExceptionEventRing::new()));
    let mut encap_buf = vec![0u8; 2048];

    // An attempt that has run the full 90s window — the next
    // drive_attempt_machine pass takes the GIVE-UP branch. No real
    // sends occurred (last_send_any/last_recv_any stay 0), so the only
    // thing that can pace T8 across the boundary is the give-up
    // anchor advance under test.
    let give_up = 200_000_000_000u64;
    let mut attempt = Some(HandshakeAttempt {
        started_ns: give_up - REKEY_ATTEMPT_TIME_NS,
        last_tx_ns: give_up - 1_000_000_000,
        baseline_session: None,
    });
    let idle_actions = TimerActions {
        initiate: None,
        send_keepalive: None,
        next_deadline_ns: WG_NO_DEADLINE_NS,
    };
    let deadline = drive_attempt_machine(
        &engine,
        &socket,
        false,
        None,
        &pk,
        Some(ep),
        &idle_actions,
        give_up,
        &mut attempt,
        &mut encap_buf,
        "wg-test",
        &exceptions,
    );
    assert!(attempt.is_none(), "give-up must clear the attempt");
    assert_eq!(deadline, WG_NO_DEADLINE_NS);

    // At give-up time the next attempt must be GATED (cooldown just
    // started). This is the assertion that goes RED without the fix:
    // an un-advanced anchor (0) makes due = 0 + interval, already
    // past at give_up=200s → KeepaliveNoSession fires immediately.
    let at_giveup = engine.timer_pass_for_peer(&pk, give_up, true);
    assert_eq!(
        at_giveup.initiate, None,
        "give-up must start a keepalive cooldown, not re-fire immediately"
    );
    assert_eq!(
        at_giveup.next_deadline_ns,
        give_up + interval_ns,
        "next KeepaliveNoSession due is one keepalive interval after give-up"
    );

    // One nanosecond before the cooldown elapses: still gated.
    let just_before = engine.timer_pass_for_peer(&pk, give_up + interval_ns - 1, true);
    assert_eq!(
        just_before.initiate, None,
        "must stay gated until the full keepalive interval elapses"
    );

    // At give_up + interval: the next attempt is finally due.
    let at_due = engine.timer_pass_for_peer(&pk, give_up + interval_ns, true);
    assert_eq!(
        at_due.initiate,
        Some(InitiateReason::KeepaliveNoSession),
        "after the cooldown a fresh KeepaliveNoSession attempt may start"
    );
}

/// #2961: the give-up cooldown is a FLOOR, not a ceiling — a peer
/// that comes back to life (authenticated traffic resumes / a
/// handshake succeeds) re-anchors T8 on the fresh traffic and is NOT
/// held back by a prior give-up's cooldown. Proves the give-up anchor
/// advance does not regress the live/successful peer: the T8 anchor is
/// max(last_send_any, last_recv_any, t8_last_attempt), so newer
/// traffic wins.
#[test]
fn live_peer_paces_on_fresh_traffic_not_giveup_cooldown() {
    let keepalive_secs: u16 = 25;
    let interval_ns = u64::from(keepalive_secs) * 1_000_000_000;
    let engine = keepalive_engine(keepalive_secs);
    let pk = engine.first_peer_pubkey().unwrap();

    // Simulate a give-up cooldown stamped at T.
    let give_up = 200_000_000_000u64;
    engine.note_t8_attempt(&pk, give_up);

    // Authenticated traffic resumes 5s later (e.g. a handshake
    // finally completed and data flows) — advances last_send_any.
    let traffic = give_up + 5_000_000_000;
    engine.note_handshake_sent(&pk, traffic);

    // T8 must now pace off the FRESH traffic anchor (traffic +
    // interval), NOT the older give-up cooldown (give_up + interval).
    let actions = engine.timer_pass_for_peer(&pk, traffic + interval_ns - 1, true);
    assert_eq!(
        actions.initiate, None,
        "a live peer is paced off fresh traffic, not the give-up cooldown"
    );
    assert_eq!(
        actions.next_deadline_ns,
        traffic + interval_ns,
        "the anchor follows the most recent authenticated traversal"
    );
}

/// AGY r3 G3: the ns->ms conversion clamps to the cap and never
/// yields a negative/zero-spin timeout for future deadlines.
#[test]
fn poll_timeout_ms_clamps_and_converts() {
    let now = 1_000_000_000u64;
    // Far-future deadline: capped.
    assert_eq!(poll_timeout_ms(u64::MAX, now), WG_POLL_CAP_MS);
    // 7ms out: exact conversion.
    assert_eq!(poll_timeout_ms(now + 7_000_000, now), 7);
    // Past deadline: 0 (the timer arm runs it on the next
    // iteration via the now >= next_deadline condition).
    assert_eq!(poll_timeout_ms(now - 1, now), 0);
}

/// #16499: for these standard-MTU budgets (all below the engine ceiling),
/// the capped pad lets a full-budget inner packet encap to exactly the
/// outer MTU. Budget v6/1500 = 1420, v4/1500 = 1440, v4/1492 = 1432,
/// v4/1450 = 1390, v6/1450 = 1370.
#[test]
fn encapped_size_capped_pad_fits_standard_formula_rows_16499() {
    use super::mtu::{wg_encapped_size_with_outer_mtu, wg_inner_budget};
    for (outer_mtu, outer_v6, budget) in [
        (1500usize, true, 1420usize),
        (1500, false, 1440),
        (1492, false, 1432),
        (1450, false, 1390),
        (1450, true, 1370),
    ] {
        assert_eq!(wg_inner_budget(outer_mtu, outer_v6), budget);
        for len in budget.saturating_sub(15)..=budget {
            assert!(
                wg_inner_fits_outer_mtu(len, outer_v6, outer_mtu),
                "len {len} budget {budget} outer {outer_mtu} v6={outer_v6} must fit (#16499)"
            );
        }
        assert_eq!(wg_encapped_size_with_outer_mtu(budget, outer_v6, outer_mtu), outer_mtu);
        assert!(!wg_inner_fits_outer_mtu(budget + 1, outer_v6, outer_mtu));
    }
    assert!(wg_inner_fits_outer_mtu(1440, false, 1500));
    assert!(wg_inner_fits_outer_mtu(1400, true, 1500));
}

/// The guard math this protects: at the v4/v6 boundary the cutoff is
/// the budget itself (1440 v4 / 1420 v6, #16499), not budget-15.
#[test]
fn encapped_size_v4_vs_v6_window() {
    assert!(wg_inner_fits_outer_mtu(1420, true, WG_DEFAULT_OUTER_MTU));
    assert!(wg_inner_fits_outer_mtu(1420, false, WG_DEFAULT_OUTER_MTU));
    assert!(!wg_inner_fits_outer_mtu(1421, true, WG_DEFAULT_OUTER_MTU));
    assert!(wg_inner_fits_outer_mtu(1421, false, WG_DEFAULT_OUTER_MTU));
}

/// #2300/#16499: the egress guard uses the THREADED outer MTU, not the
/// 1500 constant. A 1409-byte inner (v4, budget 1440 at 1500) fits a
/// 1500 link but MUST be dropped on a 1450 underlay (budget 1390).
#[test]
fn guard_uses_threaded_outer_mtu_not_constant() {
    assert!(wg_inner_fits_outer_mtu(1409, false, 1500));
    assert!(!wg_inner_fits_outer_mtu(1409, false, 1450));
    assert!(wg_inner_fits_outer_mtu(1409, false, 1492));
    assert!(wg_inner_fits_outer_mtu(5000, false, 9000));
    assert!(!wg_inner_fits_outer_mtu(5000, false, 1500));
}

/// #16499 acceptance: `encap_and_send` with a 1420-byte inner, v6 peer,
/// outer_mtu 1500 returns Sent with a capped 1452-byte WG record
/// (pre-fix: MtuDrop, 16+1424+16+40+8 = 1504 > 1500).
#[test]
fn encap_and_send_full_mtu_v6_inner_sends_capped_16499() {
    let (tx, tx_is_v6) = bind_wg_socket(0).expect("bind tx");
    let (rx, _rx_is_v6) = bind_wg_socket(0).expect("bind rx");
    rx.set_read_timeout(Some(Duration::from_secs(2))).ok();
    let rx_port = rx.local_addr().expect("rx addr").port();
    let (init_engine, resp_engine, _init_pub, resp_pub) =
        crate::afxdp::wg::tests::established_pair(
            vec!["0.0.0.0/0".parse().unwrap()],
            vec!["0.0.0.0/0".parse().unwrap()],
        );
    let mut inner = vec![0u8; 1420];
    inner[0] = 0x45;
    inner[2..4].copy_from_slice(&1420u16.to_be_bytes());
    inner[12..16].copy_from_slice(&[10, 0, 0, 5]);
    inner[16..20].copy_from_slice(&[10, 0, 1, 5]);
    let target: SocketAddr = format!("[::1]:{rx_port}").parse().unwrap();
    let exceptions = std::sync::Arc::new(Mutex::new(ExceptionEventRing::new()));
    let mut out = vec![0u8; 4096];
    let outcome = encap_and_send(
        &init_engine, &tx, tx_is_v6, None, &resp_pub, target, &inner, &mut out, 1500, "wg0", &exceptions,
    );
    assert!(matches!(outcome, EncapOutcome::Sent), "full-budget v6 inner must Sent (#16499)");
    let mut buf = [0u8; 4096];
    let (n, _from) = rx.recv_from(&mut buf).expect("capped datagram must arrive");
    assert_eq!(n, 16 + 1420 + 16, "capped WG record must be 1452, not uncapped 1456");
    let mut plain = [0u8; 4096];
    let dec = resp_engine.try_decap(&buf[..n], &mut plain).expect("decap capped record");
    assert_eq!(dec.len, 1420);
    assert_eq!(&plain[..1420], &inner[..]);
}

// =======================================================================
// #2317: recvmsg / cmsg outer-ECN capture + RFC 6040 §4.2 WG decap
// combine. The cmsg-parse tests build a synthetic control buffer with
// the real libc CMSG_* macros and feed it to the same
// `parse_outer_ecn_from_cmsg` the recv path uses, so the alignment +
// walk logic is exercised exactly as in production.
// =======================================================================

/// Build a `msghdr` whose msg_control holds a single cmsg of
/// `(level, ctype)` carrying the one-byte DS payload `ds`, and return
/// the parsed outer ECN. The cmsg buffer is a stack `CmsgBuf`
/// (8-byte-aligned, #2334) that the msghdr borrows for the duration
/// of the parse.
fn parse_ecn_with_cmsg(level: libc::c_int, ctype: libc::c_int, ds: u8) -> Option<u8> {
    unsafe {
        // CMSG_SPACE(1) bytes hold a header + 1 padded payload byte.
        // Back the control buffer with the same 8-byte-aligned `CmsgBuf`
        // the production recv path uses (#2334) so the synthetic cmsg
        // header-field writes/reads here are aligned exactly as in
        // `wg_recvmsg` — a bare `vec![0u8; _]` would be align-1.
        let space = libc::CMSG_SPACE(1) as usize;
        assert!(space <= 256, "CMSG_SPACE(1) exceeds CmsgBuf storage");
        let mut buf = CmsgBuf([0u8; 256]);
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_control = buf.0.as_mut_ptr() as *mut libc::c_void;
        msg.msg_controllen = space as _;
        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        assert!(!cmsg.is_null(), "CMSG_FIRSTHDR null");
        (*cmsg).cmsg_level = level;
        (*cmsg).cmsg_type = ctype;
        (*cmsg).cmsg_len = libc::CMSG_LEN(1) as _;
        *libc::CMSG_DATA(cmsg) = ds;
        // msg_controllen must reflect the actual bytes written for the
        // walk to terminate correctly.
        msg.msg_controllen = libc::CMSG_SPACE(1) as _;
        parse_outer_ecn_from_cmsg(&msg)
    }
}

#[test]
fn cmsg_parse_v4_ip_tos_extracts_ecn() {
    // IPv4 IP_TOS cmsg: DS byte 0xB8 = EF (DSCP 46) + Not-ECT(00).
    assert_eq!(
        parse_ecn_with_cmsg(libc::IPPROTO_IP, libc::IP_TOS, 0xB8),
        Some(0b00)
    );
    // DS byte with ECT(0) low bits: DSCP 0 + ECT(0)=0b10.
    assert_eq!(
        parse_ecn_with_cmsg(libc::IPPROTO_IP, libc::IP_TOS, 0b10),
        Some(0b10)
    );
    // DS byte with CE low bits: AF41 (DSCP 34 << 2 = 0x88) | CE(0b11).
    assert_eq!(
        parse_ecn_with_cmsg(libc::IPPROTO_IP, libc::IP_TOS, 0x88 | 0b11),
        Some(0b11)
    );
}

#[test]
fn cmsg_parse_v6_tclass_extracts_ecn() {
    // IPv6 IPV6_TCLASS cmsg: Traffic Class byte with ECT(1) low bits.
    assert_eq!(
        parse_ecn_with_cmsg(libc::IPPROTO_IPV6, libc::IPV6_TCLASS, 0b01),
        Some(0b01)
    );
    // CE in the low 2 bits.
    assert_eq!(
        parse_ecn_with_cmsg(libc::IPPROTO_IPV6, libc::IPV6_TCLASS, 0xFF),
        Some(0b11)
    );
}

#[test]
fn cmsg_parse_ignores_unrelated_cmsg() {
    // A non-TOS cmsg (e.g. SOL_SOCKET / SO_TIMESTAMP-shaped) yields no
    // ECN — only IP_TOS / IPV6_TCLASS are honored.
    assert_eq!(
        parse_ecn_with_cmsg(libc::SOL_SOCKET, libc::SCM_RIGHTS, 0xFF),
        None
    );
}

#[test]
fn cmsg_parse_empty_control_yields_none() {
    // No control buffer at all (kernel ignored the sockopt) → None,
    // and the decap combine is skipped.
    unsafe {
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_control = std::ptr::null_mut();
        msg.msg_controllen = 0;
        assert_eq!(parse_outer_ecn_from_cmsg(&msg), None);
    }
}

/// The WG decap site reuses the shared `apply_decap_ecn_combine`: an
/// outer CE over an ECN-capable IPv4 inner upgrades the inner to CE
/// and recomputes the IPv4 header checksum, and a LEGAL upgrade does
/// NOT touch the (per-tunnel) illegal-drop counter. A test-local
/// `AtomicU64` stands in for the counter so the strict delta is
/// deterministic regardless of concurrent tests touching the
/// process-global GRE/WG statics.
#[test]
fn wg_apply_combine_sets_ipv4_ce_and_recomputes_checksum() {
    use crate::afxdp::gre::apply_decap_ecn_combine;
    // Minimal 20-byte IPv4 header, DSCP 0 + ECT(0), valid checksum.
    let mut inner = vec![0u8; 20];
    inner[0] = 0x45; // version 4, IHL 5
    inner[1] = 0b10; // DSCP 0, ECT(0)
    inner[9] = PROTO_TCP;
    let cs = crate::afxdp::frame::checksum16(&inner[..20]);
    inner[10..12].copy_from_slice(&cs.to_be_bytes());
    assert_eq!(crate::afxdp::frame::checksum16(&inner[..20]), 0);

    let counter = AtomicU64::new(0);
    let forward = apply_decap_ecn_combine(&mut inner, libc::AF_INET as u8, 0b11, &counter);
    assert!(forward, "ECT inner + outer CE forwards after CE upgrade");
    assert_eq!(inner[1] & 0x03, 0b11, "inner ECN upgraded to CE");
    assert_eq!(inner[1] >> 2, 0, "inner DSCP untouched");
    assert_eq!(
        crate::afxdp::frame::checksum16(&inner[..20]),
        0,
        "IPv4 header checksum recomputed after the TOS change"
    );
    assert_eq!(
        counter.load(Ordering::Relaxed),
        0,
        "a legal CE upgrade must not bump the illegal-drop counter"
    );
}

/// The illegal §4.2 combo (outer CE over a Not-ECT inner) DROPS and
/// bumps the passed counter exactly once. The WG production wiring
/// passes `WG_DECAP_ECN_ILLEGAL_DROPS` (asserted separately below with
/// a concurrency-tolerant `>=` check); the strict +1 is verified on a
/// test-local atomic so it is deterministic under parallel tests.
#[test]
fn wg_apply_combine_drops_illegal_combo_and_counts() {
    use crate::afxdp::gre::{WG_DECAP_ECN_ILLEGAL_DROPS, apply_decap_ecn_combine};
    let mut inner = vec![0u8; 20];
    inner[0] = 0x45;
    inner[1] = 0x88; // AF41 (DSCP 34), ECN Not-ECT(00)

    // Strict +1 on an isolated counter — deterministic.
    let counter = AtomicU64::new(0);
    let forward = apply_decap_ecn_combine(&mut inner, libc::AF_INET as u8, 0b11, &counter);
    assert!(!forward, "outer CE over a Not-ECT inner must DROP (§4.2)");
    assert_eq!(
        counter.load(Ordering::Relaxed),
        1,
        "the illegal combo must bump the passed counter exactly once"
    );

    // Production wiring: the WG global advances (>= because other
    // parallel tests may also bump it). Proves the WG path routes to
    // the WG counter, not just an arbitrary one.
    let wg_before = WG_DECAP_ECN_ILLEGAL_DROPS.load(Ordering::Relaxed);
    let mut inner2 = vec![0u8; 20];
    inner2[0] = 0x45;
    inner2[1] = 0x88;
    assert!(!apply_decap_ecn_combine(
        &mut inner2,
        libc::AF_INET as u8,
        0b11,
        &WG_DECAP_ECN_ILLEGAL_DROPS,
    ));
    assert!(
        WG_DECAP_ECN_ILLEGAL_DROPS.load(Ordering::Relaxed) >= wg_before + 1,
        "the WG global illegal-drop counter must advance on the WG path"
    );
}

// ---------------------------------------------------------------------------
// #7758: RFC 6040 §4.1 ingress on the HOST-ORIGINATED encap path.
//
// WireGuard has TWO encap paths. The transit one (`frame/wg.rs`) has copied the
// inner DS byte onto the outer header since #2303, exactly as GRE does. The
// host-originated one (`encap_and_send`, inner read from the wgN TUN) did not,
// so the SAME inner marking produced a DIFFERENT outer DSCP depending on which
// path a packet took — an internal routing detail no operator can see, visible
// to every downstream classifier.
//
// These cells assert on the DS byte AS RECEIVED ON THE WIRE rather than on the
// helper's return value. The helper was never the missing part; the wiring was,
// and a cell that called `inner_tos_byte` directly would have stayed green
// through the entire defect.
//
// Reading the outer DS back also verifies something this code cannot assume:
// which cmsg family a v4-mapped destination on the dual-stack AF_INET6 socket
// takes. The send path picks `IP_TOS` by the destination's WIRE family; if that
// choice is wrong the kernel silently sends unmarked and these cells red.
// ---------------------------------------------------------------------------

/// Read the full DS byte the kernel reports for the next datagram. Deliberately
/// a SECOND cmsg parser rather than production's `parse_outer_ecn_from_cmsg`:
/// that one masks to the 2 ECN bits, and DSCP is six of the eight bits under
/// test here. An independent reader also cannot inherit a bug from the parser
/// it is checking.
fn recv_outer_ds_byte(sock: &UdpSocket, payload: &mut [u8]) -> Option<u8> {
    let mut cbuf = CmsgBuf([0u8; 256]);
    let mut iov = libc::iovec {
        iov_base: payload.as_mut_ptr() as *mut libc::c_void,
        iov_len: payload.len(),
    };
    // SAFETY: msghdr fully populated; iov/control buffers outlive the call.
    unsafe {
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cbuf.0.as_mut_ptr() as *mut libc::c_void;
        msg.msg_controllen = cbuf.0.len() as _;
        let n = libc::recvmsg(sock.as_raw_fd(), &mut msg, 0);
        if n < 0 {
            return None;
        }
        let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
        while !cmsg.is_null() {
            let level = (*cmsg).cmsg_level;
            let ctype = (*cmsg).cmsg_type;
            if (level == libc::IPPROTO_IP && ctype == libc::IP_TOS)
                || (level == libc::IPPROTO_IPV6 && ctype == libc::IPV6_TCLASS)
            {
                return Some(*libc::CMSG_DATA(cmsg));
            }
            cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
        }
    }
    None
}

/// An IPv4 packet carrying an explicit DS byte, addressed so the peer's
/// AllowedIPs cover it.
fn inner_v4_with_ds(ds: u8) -> Vec<u8> {
    let mut p = vec![0u8; 40];
    p[0] = 0x45; // v4, IHL 5
    p[1] = ds;
    p[2..4].copy_from_slice(&40u16.to_be_bytes());
    p[8] = 64; // TTL
    p[9] = 17; // UDP
    p[12..16].copy_from_slice(&Ipv4Addr::new(10, 0, 0, 5).octets());
    p[16..20].copy_from_slice(&Ipv4Addr::new(10, 0, 1, 5).octets());
    p
}

fn rx_socket_with_tos() -> Option<(UdpSocket, u16)> {
    let (rx, rx_is_v6) = bind_wg_socket(0).ok()?;
    set_recv_tos_options(rx.as_raw_fd(), rx_is_v6);
    rx.set_read_timeout(Some(Duration::from_secs(2))).ok()?;
    let port = rx.local_addr().ok()?.port();
    Some((rx, port))
}

/// The copy, end to end through `encap_and_send`, asserted on the wire.
///
/// RED on revert: pass `None` for `outer_tos` at the `wg_send_to` call in
/// `encap_and_send` — which is the pre-#7758 tree — and the received DS byte
/// falls to 0.
///
/// The second assertion is the one the issue is actually about: the byte on the
/// wire must equal what the TRANSIT path's own helper derives from the same
/// inner packet. Pinning a literal would let the two paths drift apart while
/// this stayed green; asserting the agreement cannot.
#[test]
fn host_encap_copies_inner_ds_onto_the_outer_7758() {
    let Some((rx, rx_port)) = rx_socket_with_tos() else {
        return; // no usable UDP socket in this sandbox
    };
    let (tx, tx_is_v6) = bind_wg_socket(0).expect("bind tx");
    let (init_engine, _resp_engine, _init_pub, resp_pub) =
        crate::afxdp::wg::tests::established_pair(
            vec!["10.0.0.0/24".parse().unwrap()],
            vec!["10.0.1.0/24".parse().unwrap()],
        );

    // DSCP EF (46) with Not-ECT: 46 << 2 = 0xB8. A value with bits in BOTH
    // halves of the byte, so a mask error in either direction is visible.
    const DS: u8 = 0xB8;
    let inner = inner_v4_with_ds(DS);
    let target: SocketAddr = format!("127.0.0.1:{rx_port}").parse().unwrap();
    let exceptions = std::sync::Arc::new(Mutex::new(ExceptionEventRing::new()));
    let mut out = vec![0u8; 2048];

    encap_and_send(
        &init_engine,
        &tx,
        tx_is_v6,
        None,
        &resp_pub,
        target,
        &inner,
        &mut out,
        1500,
        "wg0",
        &exceptions,
    );

    let mut payload = [0u8; 2048];
    let got = recv_outer_ds_byte(&rx, &mut payload)
        .expect("the encapped datagram must arrive with a TOS cmsg");
    assert_eq!(
        got, DS,
        "the outer DS byte must carry the inner marking (RFC 6040 §4.1 ingress + \
         uniform DSCP); 0 here is the pre-#7758 behaviour where the host-originated \
         path sent unmarked while the transit path copied"
    );
    assert_eq!(
        got,
        crate::afxdp::gre::inner_tos_byte(&inner, libc::AF_INET as u8),
        "the two WG encap paths must agree on the outer DS for one inner packet — \
         this asserts the AGREEMENT rather than a literal, so it still fails if \
         either path later changes what it means by the inner DS byte"
    );
}

/// The exemption. A keepalive carries NO inner IP packet, so there is nothing
/// for RFC 6040 §4.1 to propagate and it must go out unmarked.
///
/// This drives the real `send_keepalive` rather than `wg_send_to` directly,
/// because the claim is about the CALL SITE's choice. A cell that only checked
/// data packets could not see a change that started stamping keepalives — and a
/// keepalive inheriting some previous packet's DSCP is precisely the bug a
/// per-datagram cmsg exists to avoid.
#[test]
fn keepalives_are_not_marked_7758() {
    let Some((rx, rx_port)) = rx_socket_with_tos() else {
        return;
    };
    let (tx, tx_is_v6) = bind_wg_socket(0).expect("bind tx");
    let (init_engine, _resp_engine, _init_pub, resp_pub) =
        crate::afxdp::wg::tests::established_pair(
            vec!["10.0.0.0/24".parse().unwrap()],
            vec!["10.0.1.0/24".parse().unwrap()],
        );
    let target: SocketAddr = format!("127.0.0.1:{rx_port}").parse().unwrap();
    let exceptions = std::sync::Arc::new(Mutex::new(ExceptionEventRing::new()));
    let mut encap_buf = vec![0u8; 2048];

    send_keepalive(
        &init_engine,
        &tx,
        tx_is_v6,
        None,
        &resp_pub,
        target,
        crate::afxdp::wg::timers::KeepaliveKind::Passive,
        1,
        &mut encap_buf,
        "wg0",
        &exceptions,
    );

    let mut payload = [0u8; 2048];
    let got = recv_outer_ds_byte(&rx, &mut payload).unwrap_or(0);
    assert_eq!(
        got, 0,
        "a keepalive has no inner packet, so its outer DS must stay 0; a non-zero \
         value means a send site grew a TOS copy it has no source for"
    );
}

// =======================================================================
// #9521: an UNSTEERED listen port's kernel-path transport plaintext is
// dropped, not written to the wgN TUN.
// =======================================================================

struct LoopObservation9521 {
    delivered: Option<Vec<u8>>,
    unsteered_drops: u64,
    degraded_drops: u64,
    decap_packets: u64,
}

/// Run the real control loop with `kernel_transport`, send it ONE authenticated
/// transport record over IPv4 or IPv6, and report what happened to it.
fn observe_one_record_9521(
    kernel_transport: crate::afxdp::types::WgKernelTransport,
    outer_v6: bool,
    inner: &[u8],
) -> LoopObservation9521 {
    use std::sync::atomic::Ordering;
    let allowed: Vec<ipnet::IpNet> =
        vec!["10.95.21.0/24".parse().unwrap(), "fd95:21::/64".parse().unwrap()];
    let (init, resp, _init_pub, resp_pub) =
        crate::afxdp::wg::tests::established_pair(allowed.clone(), allowed);
    let resp = std::sync::Arc::new(resp);
    let loopback = if outer_v6 { "[::1]:0" } else { "127.0.0.1:0" };
    let socket = UdpSocket::bind(loopback).expect("bind the control socket");
    socket.set_nonblocking(true).unwrap();
    let dst = socket.local_addr().unwrap();
    let (tun, tun_test_end) = super::tun_standin_pair_9521();
    let exceptions = std::sync::Arc::new(Mutex::new(ExceptionEventRing::new()));
    let stop = std::sync::Arc::new(AtomicBool::new(false));
    let (engine_t, stop_t, exc_t) = (resp.clone(), stop.clone(), exceptions.clone());
    let tun_origin = TunOriginLoopTestHandles::detached();
    let handle = std::thread::spawn(move || {
        run_wg_control_loop(
            "wg-test-9521",
            &engine_t,
            &socket,
            outer_v6,
            None,
            tun,
            WG_DEFAULT_OUTER_MTU,
            &std::collections::HashMap::new(),
            None,
            &exc_t,
            &stop_t,
            kernel_transport,
            // #10038: detached publish handles (empty runtime → no publish).
            1,
            400,
            &tun_origin.reader,
            &tun_origin.ha,
            &tun_origin.neighbors,
            &tun_origin.shared,
            &tun_origin.nat,
            &tun_origin.forward_wire,
            &tun_origin.indexes,
        );
    });

    let mut wire = vec![0u8; 2048];
    let enc = init.try_encap(&resp_pub, inner, &mut wire).expect("initiator encap");
    let sender = UdpSocket::bind(loopback).unwrap();
    sender.send_to(&wire[..enc.len], dst).unwrap();

    // Wait until the record is ACCOUNTED FOR one way or the other. Silence alone
    // is not an observation: a record that never arrived also writes nothing.
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    let mut delivered = None;
    while std::time::Instant::now() < deadline {
        if let Some(bytes) = super::tun_standin_recv_9521(&tun_test_end) {
            delivered = Some(bytes);
            break;
        }
        if resp.counters().rx_unsteered_transport_drops.load(Ordering::Relaxed) > 0
            || resp.counters().rx_degraded_transit_drops.load(Ordering::Relaxed) > 0
        {
            // A write racing either drop counter would land here.
            std::thread::sleep(Duration::from_millis(50));
            delivered = super::tun_standin_recv_9521(&tun_test_end);
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    stop.store(true, Ordering::Relaxed);
    handle.join().expect("control loop thread");
    LoopObservation9521 {
        delivered,
        unsteered_drops: resp.counters().rx_unsteered_transport_drops.load(Ordering::Relaxed),
        degraded_drops: resp.counters().rx_degraded_transit_drops.load(Ordering::Relaxed),
        decap_packets: resp.counters().decap_packets.load(Ordering::Relaxed),
    }
}

/// #9521: the control thread is where an unsteered port's plaintext left the
/// dataplane. The shim claims transport data for the steered listen-port set
/// (#9587), so a record for any port outside the set reaches this socket on every path, and the loop
/// used to decrypt it straight onto the wgN TUN for the kernel to forward with
/// no zone policy. Now it authenticates the record and drops the plaintext.
///
/// Both outer families are covered, because the socket is dual-stack and a v4-
/// only cell would say nothing about the v6 path an operator's peers may use.
/// The STEERED run is now the #10527 regression: its shim-uncovered transit
/// plaintext must be dropped and counted, while the UNSTEERED run is refused
/// by #9521 before the posture gate. `decap_packets` proves each record arrived
/// and authenticated before its respective drop.
#[test]
fn unsteered_port_kernel_transport_is_dropped_not_written_9521() {
    use crate::afxdp::types::WgKernelTransport;
    for (outer_v6, inner) in [
        (false, super::inner_v4_9521()),
        (true, super::inner_v6_9521()),
    ] {
        let family = if outer_v6 { "IPv6" } else { "IPv4" };

        let steered = observe_one_record_9521(WgKernelTransport::Deliver, outer_v6, &inner);
        assert_eq!(
            steered.decap_packets, 1,
            "{family}: the steered record never authenticated, so this run observed nothing"
        );
        assert_eq!(
            steered.degraded_drops, 1,
            "{family}: uncovered transit on the steered port must be counted as a degraded drop"
        );
        assert!(
            steered.delivered.is_none(),
            "{family}: the STEERED port wrote uncovered TRANSIT plaintext to the wgN TUN (#10527): {:?}",
            steered.delivered
        );
        assert_eq!(
            steered.unsteered_drops, 0,
            "{family}: the steered port counted an unsteered drop"
        );

        let unsteered = observe_one_record_9521(WgKernelTransport::DropUnsteered, outer_v6, &inner);
        assert_eq!(
            unsteered.decap_packets, 1,
            "{family}: the unsteered record never authenticated, so this run observed nothing"
        );
        assert_eq!(
            unsteered.unsteered_drops, 1,
            "{family}: an authenticated record on an unsteered port must be counted as an \
             unsteered-port drop"
        );
        assert!(
            unsteered.delivered.is_none(),
            "{family}: an UNSTEERED port's plaintext reached the wgN TUN, where the kernel \
             forwards it with no zone policy (#9521): {:?}",
            unsteered.delivered
        );
    }
}

/// #9587: an empty steered set delivers for NO endpoint; membership is per
/// port, not positional. Successor to the #9521 scalar cell of the same name.
#[test]
fn kernel_transport_decision_fails_closed_9587() {
    use crate::afxdp::types::WgKernelTransport;
    let set = |ports: &[u16]| WgKernelTransport::for_listen_port(51820, ports);
    assert_eq!(set(&[51820]), WgKernelTransport::Deliver);
    assert_eq!(set(&[51819, 51820]), WgKernelTransport::Deliver);
    assert_eq!(
        WgKernelTransport::for_listen_port(51821, &[51820]),
        WgKernelTransport::DropUnsteered
    );
    assert_eq!(
        WgKernelTransport::for_listen_port(51820, &[]),
        WgKernelTransport::DropUnsteered,
        "no steered port named must fail closed, not deliver for every port"
    );
    assert_eq!(WgKernelTransport::for_listen_port(0, &[]), WgKernelTransport::DropUnsteered);
    assert_eq!(
        WgKernelTransport::for_listen_port(0, &[51820]),
        WgKernelTransport::DropUnsteered,
        "port zero never matches, even against a non-empty set"
    );
}

// =======================================================================
// #9594: the STEERED port's kernel-path transport gets the XDP shim's own
// degraded posture when it arrives on an ingress the shim adjudicates.
// =======================================================================

struct FixedKernelPathView9594 {
    ingress: super::kernel_path::WgKernelPathIngress,
    local: std::collections::HashSet<std::net::IpAddr>,
    asked: Mutex<Vec<Option<u32>>>,
}

impl super::kernel_path::WgKernelPathView for FixedKernelPathView9594 {
    fn ingress(&self, ifindex: Option<u32>) -> super::kernel_path::WgKernelPathIngress {
        self.asked.lock().unwrap_or_else(|e| e.into_inner()).push(ifindex);
        self.ingress
    }
    fn destination_is_local(&self, dst: std::net::IpAddr, _tunnel_logical_ifindex: i32) -> bool {
        self.local.contains(&dst)
    }
}

struct LoopObservation9594 {
    delivered: Option<Vec<u8>>,
    degraded_drops: u64,
    unsteered_drops: u64,
    decap_packets: u64,
    asked: Vec<Option<u32>>,
}

/// `observe_one_record_9521` with a posture view: run the real loop, send ONE
/// authenticated transport record over loopback, report what happened to it.
fn observe_one_record_9594(
    kernel_transport: crate::afxdp::types::WgKernelTransport,
    ingress: super::kernel_path::WgKernelPathIngress,
    inner_is_local: bool,
    outer_v6: bool,
    inner: &[u8],
) -> LoopObservation9594 {
    use std::sync::atomic::Ordering;
    let allowed: Vec<ipnet::IpNet> =
        vec!["10.95.21.0/24".parse().unwrap(), "fd95:21::/64".parse().unwrap()];
    let (init, resp, _init_pub, resp_pub) =
        crate::afxdp::wg::tests::established_pair(allowed.clone(), allowed);
    let resp = std::sync::Arc::new(resp);
    let mut local = std::collections::HashSet::new();
    if inner_is_local {
        local.insert(super::kernel_path::inner_destination(inner).expect("parseable inner"));
    }
    let view = std::sync::Arc::new(FixedKernelPathView9594 {
        ingress,
        local,
        asked: Mutex::new(Vec::new()),
    });
    let loopback = if outer_v6 { "[::1]:0" } else { "127.0.0.1:0" };
    let socket = UdpSocket::bind(loopback).expect("bind the control socket");
    socket.set_nonblocking(true).unwrap();
    let dst = socket.local_addr().unwrap();
    let (tun, tun_test_end) = super::tun_standin_pair_9521();
    let exceptions = std::sync::Arc::new(Mutex::new(ExceptionEventRing::new()));
    let stop = std::sync::Arc::new(AtomicBool::new(false));
    let raw_fd = socket.as_raw_fd();
    let (engine_t, stop_t, exc_t, view_t) = (resp.clone(), stop.clone(), exceptions.clone(), view.clone());
    let tun_origin = TunOriginLoopTestHandles::detached();
    let handle = std::thread::spawn(move || {
        run_wg_control_loop_with_kernel_path(
            "wg-test-9594",
            &engine_t,
            &socket,
            outer_v6,
            None,
            tun,
            WG_DEFAULT_OUTER_MTU,
            &std::collections::HashMap::new(),
            None,
            &exc_t,
            &stop_t,
            kernel_transport,
            &*view_t,
            // #10038: detached publish handles (empty runtime → no publish).
            1,
            400,
            &tun_origin.reader,
            &tun_origin.ha,
            &tun_origin.neighbors,
            &tun_origin.shared,
            &tun_origin.nat,
            &tun_origin.forward_wire,
            &tun_origin.indexes,
            None,
            None,
        );
    });
    // The loop enables pktinfo on its first line, and a datagram queued before
    // that carries no receiving interface. Observed under load: the send won the
    // race and the ingress assertion saw `None` for a reason that had nothing to do
    // with the code under test. Wait (bounded) until the option is on, so that
    // assertion observes the loop and not the race. If the loop never sets it, the
    // wait expires and the assertion fails exactly as it should.
    let (opt_level, opt_name) = if outer_v6 {
        (libc::IPPROTO_IPV6, libc::IPV6_RECVPKTINFO)
    } else {
        (libc::IPPROTO_IP, libc::IP_PKTINFO)
    };
    let armed_deadline = std::time::Instant::now() + Duration::from_secs(2);
    while std::time::Instant::now() < armed_deadline {
        let mut val: libc::c_int = 0;
        let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                raw_fd,
                opt_level,
                opt_name,
                &mut val as *mut libc::c_int as *mut libc::c_void,
                &mut len,
            )
        };
        if rc == 0 && val != 0 {
            break;
        }
        std::thread::sleep(Duration::from_millis(2));
    }

    let mut wire = vec![0u8; 2048];
    let enc = init.try_encap(&resp_pub, inner, &mut wire).expect("initiator encap");
    let sender = UdpSocket::bind(loopback).unwrap();
    sender.send_to(&wire[..enc.len], dst).unwrap();

    let counted = |r: &crate::afxdp::wg::WgEngine| {
        r.counters().rx_degraded_transit_drops.load(Ordering::Relaxed)
            + r.counters().rx_unsteered_transport_drops.load(Ordering::Relaxed)
    };
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    let mut delivered = None;
    while std::time::Instant::now() < deadline {
        if let Some(bytes) = super::tun_standin_recv_9521(&tun_test_end) {
            delivered = Some(bytes);
            break;
        }
        if counted(&resp) > 0 {
            std::thread::sleep(Duration::from_millis(50));
            delivered = super::tun_standin_recv_9521(&tun_test_end);
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    stop.store(true, Ordering::Relaxed);
    handle.join().expect("control loop thread");
    let asked = view.asked.lock().unwrap_or_else(|e| e.into_inner()).clone();
    LoopObservation9594 {
        delivered,
        degraded_drops: resp.counters().rx_degraded_transit_drops.load(Ordering::Relaxed),
        unsteered_drops: resp.counters().rx_unsteered_transport_drops.load(Ordering::Relaxed),
        decap_packets: resp.counters().decap_packets.load(Ordering::Relaxed),
        asked,
    }
}
struct ForwardObservation10597 {
    forwarded: Vec<crate::afxdp::wg_uncovered_forward::WgUncoveredDescriptor>,
    delivered: Option<Vec<u8>>,
    degraded_drops: u64,
    unsteered_drops: u64,
    decap_packets: u64,
    asked: Vec<Option<u32>>,
}

/// #10597 observer: the Half-B seam for `observe_one_record_9594`. Runs the
/// real loop with a POPULATED worker queue table and an attached runtime
/// (fixture endpoint 1 = wg0/400), sends ONE authenticated transport record
/// over loopback, and reports what the control thread did with it: queued
/// for worker adjudication (`forwarded`), refused as transit
/// (`degraded_drops`), or — the bypass this seam removes — written straight
/// to the TUN (`delivered`, always expected `None` now).
#[cfg(test)]
fn observe_one_record_forwarded_10597(
    kernel_transport: crate::afxdp::types::WgKernelTransport,
    ingress: super::kernel_path::WgKernelPathIngress,
    inner_is_local: bool,
    outer_v6: bool,
    inner: &[u8],
) -> ForwardObservation10597 {
    use std::sync::atomic::Ordering;
    let allowed: Vec<ipnet::IpNet> =
        vec!["10.95.21.0/24".parse().unwrap(), "fd95:21::/64".parse().unwrap()];
    let (init, resp, _init_pub, resp_pub) =
        crate::afxdp::wg::tests::established_pair(allowed.clone(), allowed);
    let resp = std::sync::Arc::new(resp);
    let mut local = std::collections::HashSet::new();
    if inner_is_local {
        local.insert(super::kernel_path::inner_destination(inner).expect("parseable inner"));
    }
    let view = std::sync::Arc::new(FixedKernelPathView9594 {
        ingress,
        local,
        asked: Mutex::new(Vec::new()),
    });
    // Attached runtime: the fixture endpoint row (id 1, wireguard, wg0/400)
    // is what the control thread fences the enqueue against. A detached
    // runtime would shed the record as stale before it reached the queue.
    let forwarding = std::sync::Arc::new(build_forwarding_state(
        &crate::afxdp::test_fixtures::wg_outer_mtu_snapshot(),
    ));
    assert!(
        super::tun_origin::wg_endpoint_attachment_valid(&forwarding, 1, 400, "wg0"),
        "setup: the queue observer must run attached"
    );
    let channel = crate::afxdp::types::RuntimeViewChannel::default();
    channel.publish(std::sync::Arc::new(crate::afxdp::types::RuntimeView::new( // runtime-view-canary: test-local
        crate::afxdp::types::ValidationState::default(),
        forwarding,
    )));
    let tun_origin = TunOriginLoopTestHandles {
        reader: channel.reader(),
        ..TunOriginLoopTestHandles::detached()
    };
    // One live worker owns every flow (a single-entry table steers to id 0).
    let worker_queue = std::sync::Arc::new(
        crate::afxdp::wg_uncovered_forward::WgUncoveredIngressQueue::new(),
    );
    let mut queue_map = std::collections::BTreeMap::new();
    queue_map.insert(0u32, worker_queue.clone());
    let forward_queues = std::sync::Arc::new(EpochArcSwap::from_pointee(queue_map));
    let loopback = if outer_v6 { "[::1]:0" } else { "127.0.0.1:0" };
    let socket = UdpSocket::bind(loopback).expect("bind the control socket");
    socket.set_nonblocking(true).unwrap();
    let dst = socket.local_addr().unwrap();
    let (tun, tun_test_end) = super::tun_standin_pair_9521();
    let exceptions = std::sync::Arc::new(Mutex::new(ExceptionEventRing::new()));
    let stop = std::sync::Arc::new(AtomicBool::new(false));
    let raw_fd = socket.as_raw_fd();
    let (engine_t, stop_t, exc_t, view_t) = (resp.clone(), stop.clone(), exceptions.clone(), view.clone());
    let handle = std::thread::spawn(move || {
        run_wg_control_loop_with_kernel_path_and_forward(
            "wg0",
            &engine_t,
            &socket,
            outer_v6,
            None,
            tun,
            WG_DEFAULT_OUTER_MTU,
            &std::collections::HashMap::new(),
            None,
            &exc_t,
            &stop_t,
            kernel_transport,
            &*view_t,
            1,
            400,
            &tun_origin.reader,
            &tun_origin.ha,
            &tun_origin.neighbors,
            &tun_origin.shared,
            &tun_origin.nat,
            &tun_origin.forward_wire,
            &tun_origin.indexes,
            None,
            None,
            Some(forward_queues),
        );
    });
    // Same pktinfo-arm wait as `observe_one_record_9594`: a datagram queued
    // before the loop sets the option carries no receiving interface, and
    // the ingress assertion must observe the loop, not the race.
    let (opt_level, opt_name) = if outer_v6 {
        (libc::IPPROTO_IPV6, libc::IPV6_RECVPKTINFO)
    } else {
        (libc::IPPROTO_IP, libc::IP_PKTINFO)
    };
    let armed_deadline = std::time::Instant::now() + Duration::from_secs(2);
    while std::time::Instant::now() < armed_deadline {
        let mut val: libc::c_int = 0;
        let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                raw_fd,
                opt_level,
                opt_name,
                &mut val as *mut libc::c_int as *mut libc::c_void,
                &mut len,
            )
        };
        if rc == 0 && val != 0 {
            break;
        }
        std::thread::sleep(Duration::from_millis(2));
    }

    let mut wire = vec![0u8; 2048];
    let enc = init.try_encap(&resp_pub, inner, &mut wire).expect("initiator encap");
    let sender = UdpSocket::bind(loopback).unwrap();
    sender.send_to(&wire[..enc.len], dst).unwrap();

    let counted = |r: &crate::afxdp::wg::WgEngine| {
        r.counters().rx_degraded_transit_drops.load(Ordering::Relaxed)
            + r.counters().rx_unsteered_transport_drops.load(Ordering::Relaxed)
    };
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    let mut forwarded = Vec::new();
    while std::time::Instant::now() < deadline {
        worker_queue.drain_into(&mut forwarded, 64);
        if !forwarded.is_empty() || counted(&resp) > 0 {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    // Settle: a bypass TUN write racing the queue drain must still be caught.
    std::thread::sleep(Duration::from_millis(50));
    worker_queue.drain_into(&mut forwarded, 64);
    let delivered = super::tun_standin_recv_9521(&tun_test_end);
    stop.store(true, Ordering::Relaxed);
    handle.join().expect("control loop thread");
    let asked = view.asked.lock().unwrap_or_else(|e| e.into_inner()).clone();
    ForwardObservation10597 {
        forwarded,
        delivered,
        degraded_drops: resp.counters().rx_degraded_transit_drops.load(Ordering::Relaxed),
        unsteered_drops: resp.counters().rx_unsteered_transport_drops.load(Ordering::Relaxed),
        decap_packets: resp.counters().decap_packets.load(Ordering::Relaxed),
        asked,
    }
}

/// #10527 cell 1: a steered-port transport record on a shim-uncovered
/// configured ingress is authenticated, counted as transit refusal, and never
/// written to the wgN TUN. Both outer families exercise the real pktinfo path.
///
/// #10597: migrated to the forwarded observer. Half-B routes uncovered decap
/// through the worker queue for adjudication, so the cell additionally pins
/// that transit is NOT queued — the legacy observer cannot see the queue and
/// would pass while transit rode to a worker.
#[test]
fn steered_port_uncovered_transit_is_dropped_not_written_10527() {
    use super::kernel_path::WgKernelPathIngress::Uncovered;
    use crate::afxdp::types::WgKernelTransport::Deliver;
    let lo = unsafe { libc::if_nametoindex(c"lo".as_ptr()) };
    assert!(lo > 0, "setup: the loopback interface has no ifindex");
    for (outer_v6, inner) in [
        (false, super::inner_v4_9521()),
        (true, super::inner_v6_9521()),
    ] {
        let family = if outer_v6 { "IPv6" } else { "IPv4" };
        let obs = observe_one_record_forwarded_10597(Deliver, Uncovered, false, outer_v6, &inner);
        assert_eq!(
            obs.decap_packets,
            1,
            "{family}: record did not authenticate"
        );
        assert_eq!(
            obs.degraded_drops, 1,
            "{family}: uncovered transit must increment the degraded-transit refusal counter"
        );
        assert!(
            obs.delivered.is_none(),
            "{family}: uncovered transit was written to the wgN TUN: {:?}",
            obs.delivered
        );
        assert!(
            obs.forwarded.is_empty(),
            "{family}: uncovered transit was queued for worker adjudication instead of refused"
        );
        assert_eq!(
            obs.asked,
            vec![Some(lo)],
            "{family}: posture did not receive the real pktinfo ifindex"
        );
    }
}

/// #10597 successor of #10527 cell 2: the uncovered-ingress fix is not a
/// blanket drop. A steered-port record addressed to the firewall is QUEUED
/// for worker adjudication (Half-B) instead of written straight to the TUN
/// (Half-A); the queued descriptor carries the exact inner bytes. Both outer
/// families exercise the real pktinfo path.
#[test]
fn steered_port_uncovered_host_inbound_still_forwarded_10597() {
    use super::kernel_path::WgKernelPathIngress::Uncovered;
    use crate::afxdp::types::WgKernelTransport::Deliver;
    for (outer_v6, inner) in [
        (false, super::inner_v4_9521()),
        (true, super::inner_v6_9521()),
    ] {
        let family = if outer_v6 { "IPv6" } else { "IPv4" };
        let obs = observe_one_record_forwarded_10597(Deliver, Uncovered, true, outer_v6, &inner);
        assert_eq!(
            obs.forwarded.len(),
            1,
            "{family}: uncovered host-inbound traffic was not queued for adjudication"
        );
        assert_eq!(
            obs.forwarded[0].inner, inner,
            "{family}: the queued descriptor does not carry the inner bytes"
        );
        assert!(
            obs.delivered.is_none(),
            "{family}: uncovered host-inbound bypassed the queue with a direct TUN write: {:?}",
            obs.delivered
        );
        assert_eq!(
            obs.degraded_drops, 0,
            "{family}: uncovered host-inbound traffic was counted as transit"
        );
    }
}

/// #9594: while the dataplane is degraded the shim passes a steered-port
/// record addressed to the firewall up to the kernel, and the steered port's
/// thread used to write its plaintext to the wgN TUN whatever it was — so inner
/// TRANSIT rode the kernel's then-open forward hook while every other transit
/// packet was being dropped. (#9594 predates the #10302 armed fence, which now
/// drops wgN-ingress transit as unallowlisted; the posture below is the
/// attributed, counted layer.) The thread applies the shim's local-vs-transit
/// degraded posture on covered ingresses.
///
/// Every arm runs in both outer families. Covered transit, covered host-inbound,
/// and unknown-ingress transit are the #9594 controls. The record's REAL
/// receiving interface — the loopback ifindex, from the kernel's pktinfo cmsg
/// through `wg_recvmsg` — is what the posture was asked about, so the decision
/// is not being made on a value the loop never learned.
///
/// #10597: migrated to the forwarded observer. Half-B queues covered
/// host-inbound for worker adjudication instead of TUN-writing it, and the
/// transit arms additionally pin that refused transit is NOT queued.
#[test]
fn steered_port_kernel_transport_gets_the_degraded_posture_on_covered_ingress_9594() {
    use super::kernel_path::WgKernelPathIngress::{Covered, Unknown};
    use crate::afxdp::types::WgKernelTransport::Deliver;
    for (outer_v6, inner) in [(false, super::inner_v4_9521()), (true, super::inner_v6_9521())] {
        let family = if outer_v6 { "IPv6" } else { "IPv4" };
        let transit = observe_one_record_forwarded_10597(Deliver, Covered, false, outer_v6, &inner);
        assert_eq!(
            transit.decap_packets, 1,
            "{family}: the covered-ingress record never authenticated, so this run observed nothing"
        );
        assert_eq!(
            transit.degraded_drops, 1,
            "{family}: transit on a covered ingress must be counted as a degraded-transit drop"
        );
        assert!(
            transit.delivered.is_none(),
            "{family}: refused covered transit reached the TUN bypassing the worker queue (#9594/#10597)"
        );
        assert!(
            transit.forwarded.is_empty(),
            "{family}: refused covered transit was queued for adjudication instead of dropped"
        );

        let host_inbound = observe_one_record_forwarded_10597(Deliver, Covered, true, outer_v6, &inner);
        assert_eq!(
            host_inbound.forwarded.len(),
            1,
            "{family}: a covered-ingress record addressed to the firewall must still be queued — \
             the shim's degraded posture passes local traffic, and a blanket drop would cut \
             management over the VPN during a failover"
        );
        assert_eq!(
            host_inbound.forwarded[0].inner, inner,
            "{family}: the queued descriptor does not carry the inner bytes"
        );
        assert!(
            host_inbound.delivered.is_none(),
            "{family}: covered host-inbound bypassed the queue with a direct TUN write: {:?}",
            host_inbound.delivered
        );
        assert_eq!(host_inbound.degraded_drops, 0, "{family}: host-inbound counted a degraded drop");

        let unknown = observe_one_record_forwarded_10597(Deliver, Unknown, false, outer_v6, &inner);
        assert_eq!(unknown.degraded_drops, 1, "{family}: an unplaceable ingress must fail closed for transit");
        assert!(unknown.delivered.is_none(), "{family}: unplaceable-ingress transit reached the TUN");
        assert!(
            unknown.forwarded.is_empty(),
            "{family}: unplaceable-ingress transit was queued instead of refused"
        );
    }
}

/// #9594: an UNSTEERED port is refused by #9521 before the degraded posture is
/// consulted, and is counted as #9521 counts it — not double-counted, and not
/// relabelled as a degraded drop.
#[test]
fn unsteered_port_is_refused_before_the_degraded_posture_is_consulted_9594() {
    use super::kernel_path::WgKernelPathIngress::Covered;
    use crate::afxdp::types::WgKernelTransport::DropUnsteered;
    let inner = super::inner_v4_9521();
    let obs = observe_one_record_9594(DropUnsteered, Covered, false, false, &inner);
    assert_eq!(obs.unsteered_drops, 1, "the unsteered record must be counted by #9521");
    assert_eq!(obs.degraded_drops, 0, "an unsteered record was counted as a degraded drop");
    assert!(obs.asked.is_empty(), "the posture was consulted for an unsteered port: {:?}", obs.asked);
    assert!(obs.delivered.is_none(), "unsteered plaintext reached the TUN");
}

/// #9594: the production socket must already be asking for the receiving
/// interface when `bind_wg_socket` returns — before the control loop's first line
/// runs. Otherwise a record queued in between reads as an unplaceable ingress and
/// is counted as a degraded-transit drop on a healthy box at every control-thread
/// spawn under traffic.
#[test]
fn bind_wg_socket_requests_pktinfo_before_any_datagram_9594() {
    let (socket, is_v6) = bind_wg_socket(0).expect("bind an ephemeral WireGuard socket");
    let (level, name) = if is_v6 {
        (libc::IPPROTO_IPV6, libc::IPV6_RECVPKTINFO)
    } else {
        (libc::IPPROTO_IP, libc::IP_PKTINFO)
    };
    let mut val: libc::c_int = 0;
    let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            level,
            name,
            &mut val as *mut libc::c_int as *mut libc::c_void,
            &mut len,
        )
    };
    assert_eq!(rc, 0, "getsockopt failed: {}", std::io::Error::last_os_error());
    assert_ne!(
        val, 0,
        "bind_wg_socket returned a socket that does not yet request the receiving interface \
         (v6={is_v6}): records queued before the loop enables it would be counted as \
         degraded-transit drops on a healthy box"
    );
}

// =======================================================================
// #10038: the TUN-burst publish wiring (parse->dedup->encap->publish-on-Sent),
// driven through the real loop on a TUN stand-in. The builder units pin the
// entries; these cells pin that the BURST calls the builder at the right time
// (after a Sent encap, never after a drop) and honors the dedup map.
// =======================================================================

/// An established initiator engine WITH a configured peer endpoint (what
/// `established_pair` cannot express — its endpoints are `None`, which leaves
/// the loop's effective-endpoint map empty and every TUN packet dropped before
/// encap). Same handshake drive; only the initiator side is installed (the
/// loop under test encaps from it).
fn established_initiator_with_endpoint_10038(
    allowed: Vec<ipnet::IpNet>,
    endpoint: SocketAddr,
) -> (std::sync::Arc<crate::afxdp::wg::WgEngine>, [u8; 32]) {
    let (init_priv, init_pub) = crate::afxdp::wg::tests::keypair();
    let (resp_priv, resp_pub) = crate::afxdp::wg::tests::keypair();
    let init_engine = crate::afxdp::wg::WgEngine::new(crate::afxdp::wg::WgEngineConfig {
        local_private_key: init_priv.into(),
        listen_port: 0,
        peers: vec![crate::afxdp::wg::WgPeerConfig {
            pubkey: resp_pub,
            endpoint: Some(endpoint),
            endpoint_host: None,
            persistent_keepalive: 0,
            allowed_ips: allowed,
            preshared_key: [0u8; 32].into(),
        }],
    });
    let _ = init_pub;
    let resp_engine = crate::afxdp::wg::WgEngine::new(crate::afxdp::wg::WgEngineConfig {
        local_private_key: resp_priv.into(),
        listen_port: 0,
        peers: vec![crate::afxdp::wg::WgPeerConfig {
            pubkey: init_pub,
            endpoint: None,
            endpoint_host: None,
            persistent_keepalive: 0,
            allowed_ips: vec![],
            preshared_key: [0u8; 32].into(),
        }],
    });
    let mut init_hs = init_engine.build_initiator_handshake(&resp_pub).unwrap();
    let mut resp_hs = resp_engine.build_responder_handshake().unwrap();
    let mut buf = [0u8; 1024];
    let n1 = init_hs.write_message(&[], &mut buf).unwrap();
    let mut sink = [0u8; 1024];
    resp_hs.read_message(&buf[..n1], &mut sink).unwrap();
    let n2 = resp_hs.write_message(&[], &mut buf).unwrap();
    init_hs.read_message(&buf[..n2], &mut sink).unwrap();
    let init_xport = init_hs.into_stateless_transport_mode().unwrap();
    let init_session = std::sync::Arc::new(crate::afxdp::wg::session::WgSession::new_with_role(
        init_xport,
        0xaaaa_1038,
        0xbbbb_1038,
        resp_pub,
        crate::afxdp::wg::session::SessionRole::Initiator,
        crate::afxdp::wg::counters::monotonic_now_ns(),
    ));
    init_engine
        .install_session(&resp_pub, init_session)
        .unwrap();
    (std::sync::Arc::new(init_engine), resp_pub)
}

/// A bare inner IPv4 UDP packet 10.123.0.1:sport -> 10.123.0.5:5002
/// (the firewall's WG address toward the peer — the TUN-origin shape).
fn tun_origin_inner_10038(sport: u16) -> Vec<u8> {
    let mut p = vec![0u8; 20 + 8];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&28u16.to_be_bytes());
    p[8] = 64;
    p[9] = 17;
    p[12..16].copy_from_slice(&[10, 123, 0, 1]);
    p[16..20].copy_from_slice(&[10, 123, 0, 5]);
    p[20..22].copy_from_slice(&sport.to_be_bytes());
    p[22..24].copy_from_slice(&5002u16.to_be_bytes());
    p[24..26].copy_from_slice(&8u16.to_be_bytes());
    p
}

/// A bare inner IPv4 UDP packet with explicit addrs (the Uncovered-ingress
/// producer's output shape: peer-net src the kernel looped onto a TUN).
fn tun_origin_inner_with_addrs_10038(src: [u8; 4], dst: [u8; 4], sport: u16) -> Vec<u8> {
    let mut p = vec![0u8; 20 + 8];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&28u16.to_be_bytes());
    p[8] = 64;
    p[9] = 17;
    p[12..16].copy_from_slice(&src);
    p[16..20].copy_from_slice(&dst);
    p[20..22].copy_from_slice(&sport.to_be_bytes());
    p[22..24].copy_from_slice(&5002u16.to_be_bytes());
    p[24..26].copy_from_slice(&8u16.to_be_bytes());
    p
}

/// A bare inner IPv4 ICMP packet (TUN-shaped: no L2) with explicit type.
fn tun_origin_icmp_inner_10038(icmp_type: u8, src: [u8; 4], dst: [u8; 4], ident: u16) -> Vec<u8> {
    let mut p = vec![0u8; 20 + 8];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&28u16.to_be_bytes());
    p[8] = 64;
    p[9] = 1;
    p[12..16].copy_from_slice(&src);
    p[16..20].copy_from_slice(&dst);
    p[20] = icmp_type;
    p[24..26].copy_from_slice(&ident.to_be_bytes());
    p
}

/// Poll a shared map for `key` (the loop runs on another thread). `None` on
/// timeout — the caller fails with a message naming the missing key.
fn poll_shared_for_key_10038(
    shared: &Arc<crate::afxdp::ShardedSharedSessions>,
    key: &SessionKey,
) -> Option<SyncedSessionEntry> {
    for _ in 0..100 {
        if let Some(entry) = shared.lock().expect("shared map").get(key).cloned() {
            return Some(entry);
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    None
}

/// #10038 (pins A3): a TUN packet the loop encap-successfully (`Sent`)
/// publishes its forward + reverse to the shared maps with the TUN-origin
/// marker — and a redelivery within the refresh window does NOT republish
/// (proven by poisoning the published forward and showing the poison intact
/// after a redelivery the loop provably consumed: the datagram pair is FIFO,
/// so the later flow-B publish proves the earlier redelivery was read).
#[cfg(test)]
#[test]
fn wg_tun_burst_publishes_pair_on_sent_10038() {
    use std::io::Write;
    // The peer endpoint MUST be sendable from the sandbox (loopback): the
    // publish is gated on `Sent`, and a UDP send to an unroutable address
    // fails (SendFailed → no publish — correct behavior, wrong fixture).
    // The bound socket also observes the emission half of
    // session-implies-emission below.
    let rx = UdpSocket::bind("127.0.0.1:0").expect("bind rx");
    rx.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let peer_ep: SocketAddr = rx.local_addr().unwrap();
    let (engine, _resp_pub) =
        established_initiator_with_endpoint_10038(vec!["10.123.0.0/24".parse().unwrap()], peer_ep);
    let forwarding = Arc::new(build_forwarding_state(
        &crate::afxdp::test_fixtures::wg_outer_mtu_snapshot(),
    ));
    let channel = crate::afxdp::types::RuntimeViewChannel::default();
    channel.publish(Arc::new(crate::afxdp::types::RuntimeView::new( // runtime-view-canary: test-local
        crate::afxdp::types::ValidationState::default(),
        forwarding.clone(),
    )));
    let reader = channel.reader();
    let mut ha_map = BTreeMap::new();
    // Live lease (#10645): the reverse publish now attributes its real owner
    // RG, so the RG must actually be active — a 1970-stale lease reads
    // HAInactive and the reverse publishes HAInactive instead of
    // LocalDelivery. Pre-fix the owner collapsed to 0 and skipped the check.
    let now_secs = crate::afxdp::neighbor::monotonic_nanos() / 1_000_000_000;
    for rg in [1, 2] {
        ha_map.insert(
            rg,
            HAGroupRuntime {
                active: true,
                watchdog_timestamp: now_secs,
                lease: HAGroupRuntime::active_lease_until(now_secs, now_secs),
            },
        );
    }
    let ha_state = Arc::new(EpochArcSwap::from_pointee(ha_map));
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::new());
    let shared_sessions = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
    let shared_nat_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_forward_wire_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_owner_rg_indexes = SharedSessionOwnerRgIndexes::default();
    // The test thread keeps clones: the loop publishes through the moved
    // originals, this thread polls through these.
    let test_shared = shared_sessions.clone();
    let socket = UdpSocket::bind("127.0.0.1:0").expect("bind");
    socket.set_nonblocking(true).unwrap();
    // SOCK_DGRAM socketpair, not a pipe: the A-redelivery + B sequence below
    // needs packet boundaries (a pipe would coalesce the back-to-back writes
    // into one read and flow B would never publish).
    let (tun, mut tun_test) = super::tun_standin_pair_9521();
    let exceptions = std::sync::Arc::new(Mutex::new(ExceptionEventRing::new()));
    let stop = std::sync::Arc::new(AtomicBool::new(false));
    let (stop_t, exc_t) = (stop.clone(), exceptions.clone());
    let engine_probe = engine.clone();
    let handle = std::thread::spawn(move || {
        run_wg_control_loop(
            "wg0",
            &engine,
            &socket,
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
            400,
            &reader,
            &ha_state,
            &dynamic_neighbors,
            &shared_sessions,
            &shared_nat_sessions,
            &shared_forward_wire_sessions,
            &shared_owner_rg_indexes,
        );
    });
    std::thread::sleep(Duration::from_millis(150)); // reach the idle poll

    // Fixture pre-checks (fail here, not in the poll below, when the harness
    // is miswired rather than the burst).
    assert!(
        super::tun_origin::wg_endpoint_attachment_valid(&forwarding, 1, 400, "wg0"),
        "the test runtime must attach tunnel 1 to wg0/400 or the burst skips parsing"
    );
    let probe = tun_origin_inner_10038(5001);
    let mut probe_out = vec![0u8; 2048];
    let probe_ep = engine_probe
        .peer_endpoints()
        .into_iter()
        .find_map(|(pk, ep)| if pk == _resp_pub { ep } else { None });
    assert_eq!(probe_ep, Some(peer_ep), "the peer endpoint must be seeded");
    engine_probe
        .try_encap(&_resp_pub, &probe, &mut probe_out)
        .expect("the fixture engine must encap (else no Sent is possible)");
    let flow_a = tun_origin_inner_10038(5001);
    tun_test.write_all(&flow_a).expect("write flow A");
    let key_a = super::tun_origin::parse_wg_tun_origin_flow(&flow_a, &forwarding, 1)
        .expect("flow A must parse")
        .flow
        .forward_key;
    let fwd_a = poll_shared_for_key_10038(&test_shared, &key_a).expect(
        "the loop must publish flow A's forward after a Sent encap (revert the burst \
         publish call and this times out)",
    );
    // Emission half of session-implies-emission: a WG transport record (type
    // byte 4) for flow A must have reached the peer socket. (The BringUp
    // initiation arrives first — drain past non-transport records.)
    let mut datagram = [0u8; 2048];
    let mut saw_transport = false;
    for _ in 0..10 {
        match rx.recv_from(&mut datagram) {
            Ok((n, _)) if n > 0 && datagram[0] == 4 => {
                saw_transport = true;
                break;
            }
            Ok(_) => continue,
            Err(_) => break,
        }
    }
    assert!(
        saw_transport,
        "flow A's encapped transport record must be emitted"
    );
    assert_eq!(fwd_a.origin, SessionOrigin::TunOrigin);
    assert!(!fwd_a.metadata.is_reverse);
    assert_eq!(fwd_a.metadata.ingress_ifindex, 0);
    assert_eq!(fwd_a.decision.resolution.tunnel_endpoint_id, 1);
    assert_eq!(fwd_a.metadata.policy_counter_idx, 0);
    let rev_key_a = crate::session::reverse_session_key(&key_a, fwd_a.decision.nat);
    let rev_a = poll_shared_for_key_10038(&test_shared, &rev_key_a)
        .expect("the loop must publish flow A's reverse alongside the forward");
    assert!(rev_a.metadata.is_reverse);
    assert_eq!(
        rev_a.decision.resolution.disposition,
        ForwardingDisposition::LocalDelivery
    );

    // Poison the published forward, redeliver A (dedup-hit: no republish),
    // then deliver B (dedup-miss: publishes). B's appearance proves the loop
    // consumed the redelivery (FIFO datagrams), so the intact poison proves
    // the redelivery did not republish.
    test_shared
        .lock()
        .expect("shared map")
        .get_mut(&key_a)
        .expect("flow A forward")
        .metadata
        .policy_counter_idx = 99;
    tun_test.write_all(&flow_a).expect("redeliver flow A");
    let flow_b = tun_origin_inner_10038(5003);
    tun_test.write_all(&flow_b).expect("write flow B");
    let key_b = super::tun_origin::parse_wg_tun_origin_flow(&flow_b, &forwarding, 1)
        .expect("flow B must parse")
        .flow
        .forward_key;
    assert_ne!(key_a, key_b, "the two flows must key differently");
    poll_shared_for_key_10038(&test_shared, &key_b)
        .expect("flow B must publish (dedup-miss on a new flow)");
    assert_eq!(
        test_shared
            .lock()
            .expect("shared map")
            .get(&key_a)
            .expect("flow A forward")
            .metadata
            .policy_counter_idx,
        99,
        "the consumed redelivery must NOT have republished flow A (a republish \
         restamps policy_counter_idx 0 over the poison)"
    );
    stop.store(true, Ordering::Relaxed);
    handle.join().expect("join");
}

/// #10038 (pins the Sent gate through the real burst): with no confirmed
/// session the encap takes the NoSession arm (handshake requested, packet
/// dropped) and NOTHING is published — the shared maps stay empty. Proves the
/// publish is gated on encap success, not merely on reaching the burst.
#[cfg(test)]
#[test]
fn wg_tun_burst_skips_publish_without_session_10038() {
    use std::io::Write;
    let pk = [0x51u8; 32];
    let engine = std::sync::Arc::new(crate::afxdp::wg::WgEngine::new(
        crate::afxdp::wg::WgEngineConfig {
            local_private_key: [7u8; 32].into(),
            listen_port: 0,
            peers: vec![crate::afxdp::wg::WgPeerConfig {
                pubkey: pk,
                endpoint: Some("127.0.0.1:9".parse().unwrap()),
                endpoint_host: None,
                persistent_keepalive: 0,
                allowed_ips: vec!["10.123.0.0/24".parse().unwrap()],
                preshared_key: [0u8; 32].into(),
            }],
        },
    ));
    let forwarding = Arc::new(build_forwarding_state(
        &crate::afxdp::test_fixtures::wg_outer_mtu_snapshot(),
    ));
    let channel = crate::afxdp::types::RuntimeViewChannel::default();
    channel.publish(Arc::new(crate::afxdp::types::RuntimeView::new( // runtime-view-canary: test-local
        crate::afxdp::types::ValidationState::default(),
        forwarding.clone(),
    )));
    let reader = channel.reader();
    let mut ha_map = BTreeMap::new();
    for rg in [1, 2] {
        ha_map.insert(
            rg,
            HAGroupRuntime {
                active: true,
                watchdog_timestamp: 123,
                lease: HAGroupRuntime::active_lease_until(123, 123),
            },
        );
    }
    let ha_state = Arc::new(EpochArcSwap::from_pointee(ha_map));
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::new());
    let shared_sessions = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
    let shared_nat_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_forward_wire_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_owner_rg_indexes = SharedSessionOwnerRgIndexes::default();
    let test_shared = shared_sessions.clone();
    let test_nat = shared_nat_sessions.clone();
    let test_wire = shared_forward_wire_sessions.clone();
    let socket = UdpSocket::bind("127.0.0.1:0").expect("bind");
    socket.set_nonblocking(true).unwrap();
    let (tun, mut tun_test) = super::tun_standin_pair_9521();
    let exceptions = std::sync::Arc::new(Mutex::new(ExceptionEventRing::new()));
    let stop = std::sync::Arc::new(AtomicBool::new(false));
    let (stop_t, exc_t) = (stop.clone(), exceptions.clone());
    let engine_t = engine.clone();
    let handle = std::thread::spawn(move || {
        run_wg_control_loop(
            "wg0",
            &engine_t,
            &socket,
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
            400,
            &reader,
            &ha_state,
            &dynamic_neighbors,
            &shared_sessions,
            &shared_nat_sessions,
            &shared_forward_wire_sessions,
            &shared_owner_rg_indexes,
        );
    });
    std::thread::sleep(Duration::from_millis(150)); // reach the idle poll

    tun_test
        .write_all(&tun_origin_inner_10038(5001))
        .expect("write inner packet");
    // A second inner packet, read and encapsulated AFTER the first by the same
    // single-threaded burst. Once it has reached encap, the first packet's
    // iteration is over, including the publish a missing gate would make right
    // after `encap_and_send` returns. So the empty maps below are checked after
    // that publish point, not after a settle sleep.
    tun_test
        .write_all(&tun_origin_inner_10038(5002))
        .expect("write second inner packet");
    // #19138: witness through COUNTERS, which the control loop never consumes.
    // The NoSession handshake request is a consume-once EDGE, and the control
    // loop takes it too: its attempt machine drains it when a handshake attempt
    // gives up (attempt.rs), and with no attempt active it takes it to start
    // one. In this cell the BringUp attempt normally outlives the test (90 s),
    // but a VM pause longer than that jumps the guest's monotonic clock past it
    // (#19142), and a cell that polls the edge can then lose it. A counter
    // cannot be taken away.
    // The bound counts ITERATIONS, not elapsed time: a pause spans one sleep,
    // so it cannot use up the budget. It is only a hang guard, for a burst that
    // never reaches encap.
    let counters = engine.counters();
    for _ in 0..12_000 {
        if counters.encap_drops_no_session.load(Ordering::Relaxed) >= 2 {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    // Stop and JOIN the control thread before judging anything. The counters
    // are separate Relaxed atomics, so seeing one reach 2 does not order a
    // read of the other; the join makes every write the thread made visible
    // here (a happens-before edge), so the reads below are exact.
    stop.store(true, Ordering::Relaxed);
    handle.join().expect("join");
    let drops = counters.encap_drops_no_session.load(Ordering::Relaxed);
    assert!(
        drops >= 2,
        "the burst did not take the NoSession arm for both packets in 12000 polls (no-session drops {drops})"
    );
    // The first packet's NoSession arm requested the handshake before the
    // second packet was read; the request is rate-limited, so it is one edge.
    assert!(
        counters.hs_requests_armed.load(Ordering::Relaxed) >= 1,
        "the NoSession encap must request a handshake"
    );
    assert!(
        test_shared.lock().expect("shared map").is_empty()
            && test_nat.lock().expect("nat map").is_empty()
            && test_wire.lock().expect("wire map").is_empty(),
        "a non-Sent encap must publish nothing"
    );
}

/// Parent-review (GPT-3 + SPARK-A1): TUN-read provenance through the real
/// burst. A peer-src'd (AllowedIPs, non-local) inner with a live session is
/// still ENCAPSULATED (the transport record reaches the wire — encap is never
/// gated) but publishes NOTHING (the provenance gate drops it at parse). The
/// fw-src'd control half then publishes, proving the loop can publish and
/// this cell is not vacuous. RED without the `owns_configured_ip` gate (the
/// looped flow publishes a TUN-origin pair).
#[cfg(test)]
#[test]
fn wg_tun_burst_nonlocal_src_encaps_without_publish_10038() {
    use std::io::Write;
    let rx = UdpSocket::bind("127.0.0.1:0").expect("bind rx");
    rx.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let peer_ep: SocketAddr = rx.local_addr().unwrap();
    let (engine, _resp_pub) =
        established_initiator_with_endpoint_10038(vec!["10.123.0.0/24".parse().unwrap()], peer_ep);
    let forwarding = Arc::new(build_forwarding_state(
        &crate::afxdp::test_fixtures::wg_outer_mtu_snapshot(),
    ));
    let channel = crate::afxdp::types::RuntimeViewChannel::default();
    channel.publish(Arc::new(crate::afxdp::types::RuntimeView::new( // runtime-view-canary: test-local
        crate::afxdp::types::ValidationState::default(),
        forwarding.clone(),
    )));
    let reader = channel.reader();
    let mut ha_map = BTreeMap::new();
    for rg in [1, 2] {
        ha_map.insert(
            rg,
            HAGroupRuntime {
                active: true,
                watchdog_timestamp: 123,
                lease: HAGroupRuntime::active_lease_until(123, 123),
            },
        );
    }
    let ha_state = Arc::new(EpochArcSwap::from_pointee(ha_map));
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::new());
    let shared_sessions = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
    let shared_nat_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_forward_wire_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_owner_rg_indexes = SharedSessionOwnerRgIndexes::default();
    let test_shared = shared_sessions.clone();
    let test_nat = shared_nat_sessions.clone();
    let test_wire = shared_forward_wire_sessions.clone();
    let socket = UdpSocket::bind("127.0.0.1:0").expect("bind");
    socket.set_nonblocking(true).unwrap();
    let (tun, mut tun_test) = super::tun_standin_pair_9521();
    let exceptions = std::sync::Arc::new(Mutex::new(ExceptionEventRing::new()));
    let stop = std::sync::Arc::new(AtomicBool::new(false));
    let (stop_t, exc_t) = (stop.clone(), exceptions.clone());
    let handle = std::thread::spawn(move || {
        run_wg_control_loop(
            "wg0",
            &engine,
            &socket,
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
            400,
            &reader,
            &ha_state,
            &dynamic_neighbors,
            &shared_sessions,
            &shared_nat_sessions,
            &shared_forward_wire_sessions,
            &shared_owner_rg_indexes,
        );
    });
    std::thread::sleep(Duration::from_millis(150)); // reach the idle poll
    // The looped-transit shape: peer-net src (non-local), peer-claimed dst
    // (so cryptokey routing selects the live peer and the encap Sends).
    let looped = tun_origin_inner_with_addrs_10038([10, 123, 0, 5], [10, 123, 0, 9], 5001);
    tun_test.write_all(&looped).expect("write looped packet");
    // Sent proof first: a transport record must reach the wire (else empty
    // maps below mean "never encapsulated", not "gated at parse").
    let mut datagram = [0u8; 2048];
    let mut saw_transport = false;
    for _ in 0..10 {
        match rx.recv_from(&mut datagram) {
            Ok((n, _)) if n > 0 && datagram[0] == 4 => {
                saw_transport = true;
                break;
            }
            Ok(_) => continue,
            Err(_) => break,
        }
    }
    assert!(
        saw_transport,
        "the looped packet must be encapsulated and sent"
    );
    // A publish (if the gate were missing) lands synchronously in the same
    // burst iteration, so the settle sleep closes the race.
    std::thread::sleep(Duration::from_millis(200));
    assert!(
        test_shared.lock().expect("shared map").is_empty()
            && test_nat.lock().expect("nat map").is_empty()
            && test_wire.lock().expect("wire map").is_empty(),
        "a non-local inner src must publish nothing"
    );
    // Control: the firewall-src'd flow publishes through the same loop.
    let flow_b = tun_origin_inner_10038(5003);
    tun_test.write_all(&flow_b).expect("write control flow");
    let key_b = super::tun_origin::parse_wg_tun_origin_flow(&flow_b, &forwarding, 1)
        .expect("control flow must parse")
        .flow
        .forward_key;
    poll_shared_for_key_10038(&test_shared, &key_b)
        .expect("the control flow must publish (else this cell is vacuous)");
    stop.store(true, Ordering::Relaxed);
    handle.join().expect("join");
}

/// Parent-review item 4: inbound orientation through the real burst. A
/// kernel echo RESPONSE (firewall→peer type 0 — the shape of an answer to
/// admitted inbound) is still ENCAPSULATED (the peer must receive it) but
/// publishes NOTHING (it must not become a forward that exempts future
/// requests); a redelivery still publishes nothing (a skip marks nothing).
/// The echo-REQUEST control half then publishes, proving the loop can
/// publish. Distinct idents keep the two flows keyed apart.
#[cfg(test)]
#[test]
fn wg_tun_burst_response_shaped_skips_create_10038() {
    use std::io::Write;
    let rx = UdpSocket::bind("127.0.0.1:0").expect("bind rx");
    rx.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let peer_ep: SocketAddr = rx.local_addr().unwrap();
    let (engine, _resp_pub) =
        established_initiator_with_endpoint_10038(vec!["10.123.0.0/24".parse().unwrap()], peer_ep);
    let forwarding = Arc::new(build_forwarding_state(
        &crate::afxdp::test_fixtures::wg_outer_mtu_snapshot(),
    ));
    let channel = crate::afxdp::types::RuntimeViewChannel::default();
    channel.publish(Arc::new(crate::afxdp::types::RuntimeView::new( // runtime-view-canary: test-local
        crate::afxdp::types::ValidationState::default(),
        forwarding.clone(),
    )));
    let reader = channel.reader();
    let mut ha_map = BTreeMap::new();
    for rg in [1, 2] {
        ha_map.insert(
            rg,
            HAGroupRuntime {
                active: true,
                watchdog_timestamp: 123,
                lease: HAGroupRuntime::active_lease_until(123, 123),
            },
        );
    }
    let ha_state = Arc::new(EpochArcSwap::from_pointee(ha_map));
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::new());
    let shared_sessions = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
    let shared_nat_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_forward_wire_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_owner_rg_indexes = SharedSessionOwnerRgIndexes::default();
    let test_shared = shared_sessions.clone();
    let test_nat = shared_nat_sessions.clone();
    let test_wire = shared_forward_wire_sessions.clone();
    let socket = UdpSocket::bind("127.0.0.1:0").expect("bind");
    socket.set_nonblocking(true).unwrap();
    let (tun, mut tun_test) = super::tun_standin_pair_9521();
    let exceptions = std::sync::Arc::new(Mutex::new(ExceptionEventRing::new()));
    let stop = std::sync::Arc::new(AtomicBool::new(false));
    let (stop_t, exc_t) = (stop.clone(), exceptions.clone());
    let handle = std::thread::spawn(move || {
        run_wg_control_loop(
            "wg0",
            &engine,
            &socket,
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
            400,
            &reader,
            &ha_state,
            &dynamic_neighbors,
            &shared_sessions,
            &shared_nat_sessions,
            &shared_forward_wire_sessions,
            &shared_owner_rg_indexes,
        );
    });
    std::thread::sleep(Duration::from_millis(150)); // reach the idle poll
    // Kernel echo response (firewall→peer, type 0): must be Sent but not
    // published.
    let response = tun_origin_icmp_inner_10038(0, [10, 123, 0, 1], [10, 123, 0, 5], 0x3857);
    tun_test.write_all(&response).expect("write response");
    let mut datagram = [0u8; 2048];
    let mut saw_transport = false;
    for _ in 0..10 {
        match rx.recv_from(&mut datagram) {
            Ok((n, _)) if n > 0 && datagram[0] == 4 => {
                saw_transport = true;
                break;
            }
            Ok(_) => continue,
            Err(_) => break,
        }
    }
    assert!(saw_transport, "the response must be encapsulated and sent");
    std::thread::sleep(Duration::from_millis(200));
    assert!(
        test_shared.lock().expect("shared map").is_empty()
            && test_nat.lock().expect("nat map").is_empty()
            && test_wire.lock().expect("wire map").is_empty(),
        "a response-shaped TUN packet must publish nothing"
    );
    // Redelivery: a skip marks nothing, so it skips again (no tombstone, no
    // pair — never escalates into an exempting forward).
    tun_test.write_all(&response).expect("redeliver response");
    std::thread::sleep(Duration::from_millis(200));
    assert!(
        test_shared.lock().expect("shared map").is_empty(),
        "a redelivered response must still publish nothing"
    );
    // Control: the echo request through the same loop publishes.
    let request = tun_origin_icmp_inner_10038(8, [10, 123, 0, 1], [10, 123, 0, 5], 0x3858);
    tun_test.write_all(&request).expect("write control request");
    let key_c = super::tun_origin::parse_wg_tun_origin_flow(&request, &forwarding, 1)
        .expect("control request must parse")
        .flow
        .forward_key;
    poll_shared_for_key_10038(&test_shared, &key_c)
        .expect("the control request must publish (else this cell is vacuous)");
    stop.store(true, Ordering::Relaxed);
    handle.join().expect("join");
}

fn socket_bound_device_10196(socket: &std::net::UdpSocket) -> String {
    let mut buf = [0u8; 16];
    let mut len = buf.len() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            buf.as_mut_ptr() as *mut libc::c_void,
            &mut len,
        )
    };
    assert_eq!(rc, 0, "getsockopt(SO_BINDTODEVICE) must succeed");
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    String::from_utf8_lossy(&buf[..end]).into_owned()
}

/// #10196: the normal/default-table WireGuard socket remains unbound. The
/// positive VRF path must not change main-table WireGuard behavior.
#[test]
fn wg_socket_default_table_remains_unbound_10196() {
    let (socket, _is_v6) = bind_wg_socket(0).expect("bind ephemeral WG socket");
    assert!(
        socket_bound_device_10196(&socket).is_empty(),
        "main-table WireGuard socket must remain unbound"
    );
}
/// #10196: an IPv6-only occupant must not strand an unscoped main-table WG
/// socket; the v6 bind conflict falls back to an AF_INET socket.
#[test]
fn wg_socket_default_table_falls_back_on_v6_only_conflict_10196() {
    use std::os::fd::FromRawFd;

    let fd = unsafe { libc::socket(libc::AF_INET6, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        let err = io::Error::last_os_error();
        if matches!(
            err.raw_os_error(),
            Some(libc::EAFNOSUPPORT | libc::EPROTONOSUPPORT | libc::ENOPROTOOPT)
        ) {
            return;
        }
        panic!("create IPv6-only squatter socket: {err}");
    }
    let squatter = unsafe { std::net::UdpSocket::from_raw_fd(fd) };
    let on: libc::c_int = 1;
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::IPPROTO_IPV6,
            libc::IPV6_V6ONLY,
            &on as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        let err = io::Error::last_os_error();
        if matches!(
            err.raw_os_error(),
            Some(libc::EAFNOSUPPORT | libc::EPROTONOSUPPORT | libc::ENOPROTOOPT)
        ) {
            return;
        }
        panic!("set IPV6_V6ONLY on squatter socket: {err}");
    }
    let addr = libc::sockaddr_in6 {
        sin6_family: libc::AF_INET6 as libc::sa_family_t,
        sin6_port: 0,
        sin6_flowinfo: 0,
        sin6_addr: libc::in6_addr { s6_addr: [0; 16] },
        sin6_scope_id: 0,
    };
    let rc = unsafe {
        libc::bind(
            fd,
            &addr as *const _ as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        let err = io::Error::last_os_error();
        if matches!(
            err.raw_os_error(),
            Some(libc::EAFNOSUPPORT | libc::EPROTONOSUPPORT | libc::ENOPROTOOPT)
        ) {
            return;
        }
        panic!("bind IPv6-only squatter socket: {err}");
    }
    let port = squatter
        .local_addr()
        .expect("read IPv6-only squatter port")
        .port();
    let (socket, is_v6) = bind_wg_socket(port).expect("main-table WG socket must fall back to v4");
    assert!(
        !is_v6,
        "IPv6-only conflict must select the AF_INET fallback"
    );
    drop(socket);
}

/// #10196: a named transport table resolves to the corresponding VRF master,
/// and the raw UDP socket applies SO_BINDTODEVICE before wildcard bind.
#[test]
fn wg_socket_named_transport_binds_vrf_device_10196() {
    assert_eq!(
        wg_outer_bind_device_for_transport_table("inet.0"),
        None,
        "default IPv4 table must not select a VRF device"
    );
    assert_eq!(
        wg_outer_bind_device_for_transport_table("inet6.0"),
        None,
        "default IPv6 table must not select a VRF device"
    );
    assert_eq!(
        wg_outer_bind_device_for_transport_table("blue.inet.0").as_deref(),
        Some("vrf-blue")
    );
    assert_eq!(
        wg_outer_bind_device_for_transport_table("blue.inet6.0").as_deref(),
        Some("vrf-blue")
    );

    // `lo` is an always-present device in the unit-test environment and
    // exercises the same SO_BINDTODEVICE syscall as a kernel VRF master.
    let (socket, _is_v6) =
        bind_wg_socket_with_device(0, Some("lo")).expect("bind socket to loopback device");
    assert_eq!(socket_bound_device_10196(&socket), "lo");
}

/// #10196: a failed VRF bind must not fall back to an unbound v4 socket.
#[test]
fn wg_socket_vrf_bind_failure_is_not_swallowed_10196() {
    let err = bind_wg_socket_with_device(0, Some("vrf-10196-does-not-exist"))
        .expect_err("missing VRF device must fail the requested scoped bind");
    assert_eq!(
        err.raw_os_error(),
        Some(libc::ENODEV),
        "missing SO_BINDTODEVICE target must surface ENODEV, got {err}"
    );
}

/// #20093: Tailscale twin of #10196 — a requested VRF device bind failure must
/// return Err (ENODEV) and NEVER fall back to an unbound default-VRF socket,
/// while a real device pins SO_BINDTODEVICE verbatim.
#[test]
fn tailscale_socket_vrf_bind_is_fail_closed_20093() {
    let v4_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);
    let err4 = bind_tailscale_reuseport_udp(v4_addr, Some("vrf-20093-does-not-exist"))
        .expect_err("missing VRF device must fail Tailscale v4 control bind");
    assert_eq!(
        err4.raw_os_error(),
        Some(libc::ENODEV),
        "missing SO_BINDTODEVICE target must surface ENODEV on v4, got {err4}"
    );
    let v6_addr = SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0);
    let err6 = bind_tailscale_reuseport_udp(v6_addr, Some("vrf-20093-does-not-exist"))
        .expect_err("missing VRF device must fail Tailscale v6 control bind");
    assert_eq!(
        err6.raw_os_error(),
        Some(libc::ENODEV),
        "missing SO_BINDTODEVICE target must surface ENODEV on v6, got {err6}"
    );
    let sock = bind_tailscale_reuseport_udp(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        Some("lo"),
    )
    .expect("bind Tailscale control socket to loopback device");
    assert_eq!(socket_bound_device_10196(&sock), "lo");
}

/// #10196: only IPv6 capability failures are eligible for the v4 fallback;
/// EINVAL from device pinning or final bind remains fatal.
#[test]
fn wg_socket_v6_capability_fallback_predicate_is_stage_aware_10196() {
    let capability = io::Error::from_raw_os_error(libc::EAFNOSUPPORT);
    assert!(v6_bind_can_fallback(V6BindStage::Socket, &capability));
    let einval = io::Error::from_raw_os_error(libc::EINVAL);
    assert!(v6_bind_can_fallback(V6BindStage::V6Only, &einval));
    assert!(!v6_bind_can_fallback(V6BindStage::BindDevice, &einval));
    assert!(!v6_bind_can_fallback(V6BindStage::AddressBind, &einval));
    let missing_device = io::Error::from_raw_os_error(libc::ENODEV);
    assert!(!v6_bind_can_fallback(
        V6BindStage::BindDevice,
        &missing_device
    ));
}

// ===== #13665 D10-08: report send completion accurately =====

/// #13665: a failed Type-2 send must not report CompletedResponder (which
/// drains rekey/handshake request edges at the caller) — the msg1 still
/// authenticated, so the outcome degrades to Authenticated and the armed
/// edges survive for the retry the peer's retransmitted msg1 will drive.
/// The v4 socket sending to an IPv6 target fails deterministically
/// (EADDRNOTAVAIL-class, counted either way).
#[test]
fn failed_response_send_is_not_a_responder_completion_13665() {
    use std::sync::atomic::Ordering;
    let allowed: Vec<ipnet::IpNet> = vec!["10.136.65.0/24".parse().unwrap()];
    let (init, resp, init_pub, resp_pub) =
        crate::afxdp::wg::tests::established_pair(allowed.clone(), allowed);
    // Build a FRESH msg1 against the responder (the established_pair helper
    // already consumed one handshake; a new Noise initiation is required).
    let mut msg1 = [0u8; crate::afxdp::wg::WG_MSG_INIT_LEN];
    init.create_initiation(&resp_pub, &mut msg1).expect("build msg1");

    // Arm both request edges on the responder for the initiator peer.
    resp.request_rekey(&init_pub);
    assert!(resp.request_handshake(&init_pub, 1));

    // v4 socket + IPv6 target: every send fails deterministically.
    let dead = UdpSocket::bind("127.0.0.1:0").unwrap();
    let v6_from: SocketAddr = "[::1]:51820".parse().unwrap();
    let (mut tun, _tun_test) = super::tun_standin_pair_9521();
    let exceptions = Arc::new(Mutex::new(ExceptionEventRing::new()));
    let view = super::kernel_path::UncoveredKernelPathView;
    let mut response_buf = vec![0u8; 4096];
    let hs_err_before = resp.counters().hs_send_errors.load(Ordering::Relaxed);
    let mut msg1_mut = msg1.clone();
    let outcome = dispatch_inbound(
        &resp,
        &dead,
        false,
        None,
        &mut tun,
        &mut msg1_mut,
        v6_from,
        None,
        None,
        &mut response_buf,
        "wg-test-13665",
        &exceptions,
        crate::afxdp::types::WgKernelTransport::Deliver,
        None,
        &view,
        None,
        1,
        400,
        false,
        0,
        0,
    );
    assert!(
        !matches!(outcome, InboundOutcome::CompletedResponder(_)),
        "failed msg2 send must not report CompletedResponder, got authenticated={} peer={:?}",
        outcome.authenticated(),
        outcome.peer().map(|p| p == init_pub),
    );
    assert_eq!(
        outcome.peer(),
        Some(init_pub),
        "authenticated msg1 must still learn the endpoint (Authenticated parity)"
    );
    assert!(
        resp.counters().hs_send_errors.load(Ordering::Relaxed) > hs_err_before,
        "failed send must be counted"
    );
    // The caller drains these ONLY on CompletedResponder; they must survive.
    assert!(resp.take_rekey_request(&init_pub), "rekey edge must survive failed msg2 send");
    assert!(resp.take_handshake_request(&init_pub), "handshake edge must survive failed msg2 send");
}

/// #13665 narrowing: Type-1 send failure retains the existing pending
/// reservation; retries/give-up remain governed by the handshake attempt
/// state machine. The responder completion report is the affected leg.
#[test]
fn failed_initiation_send_retains_pending_13665() {
    use std::sync::atomic::Ordering;
    let allowed: Vec<ipnet::IpNet> = vec!["10.136.65.0/24".parse().unwrap()];
    let (init, _resp, _init_pub, resp_pub) =
        crate::afxdp::wg::tests::established_pair(allowed.clone(), allowed);
    assert_eq!(init.pending_count(), 0);
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let exceptions = Arc::new(Mutex::new(ExceptionEventRing::new()));
    let mut out = vec![0u8; 2048];
    let v6_ep: SocketAddr = "[::1]:51820".parse().unwrap();
    let hs_err_before = init.counters().hs_send_errors.load(Ordering::Relaxed);
    super::attempt::drive_initiation(&init, &socket, false, None, &resp_pub, v6_ep, &mut out, "wg-test-13665", &exceptions);
    assert!(
        init.counters().hs_send_errors.load(Ordering::Relaxed) > hs_err_before,
        "failed send must be counted"
    );
    assert_eq!(
        init.pending_count(),
        1,
        "failed msg1 send must RETAIN the pending reservation for retry (narrowed acceptance; no nonce rollback)"
    );
    // Success parity: a deliverable initiation keeps its reservation.
    let rx = UdpSocket::bind("127.0.0.1:0").unwrap();
    let ep = rx.local_addr().unwrap();
    super::attempt::drive_initiation(&init, &socket, false, None, &resp_pub, ep, &mut out, "wg-test-13665", &exceptions);
    assert_eq!(init.pending_count(), 1, "sent msg1 must keep its pending reservation");
}

/// #17291: `dispatch_inbound` maps `Refused::Busy` (lock contention) and
/// `Refused::Closed` to `WG_UNCOVERED_QUEUE_SHED_TOTAL` (never `FULL`), while
/// genuine capacity exhaustion (`Refused::Full`) increments
/// `WG_UNCOVERED_QUEUE_FULL_TOTAL` only.
#[test]
fn dispatch_inbound_counts_busy_as_shed_and_full_as_full_17291() {
    use crate::afxdp::wg_uncovered_forward::{
        WG_UNCOVERED_QUEUE_DEPTH, WG_UNCOVERED_QUEUE_FULL_TOTAL, WG_UNCOVERED_QUEUE_SHED_TOTAL,
        WgUncoveredDescriptor, WgUncoveredIngressQueue,
    };
    use std::sync::atomic::Ordering;

    let allowed: Vec<ipnet::IpNet> = vec!["10.95.21.0/24".parse().unwrap()];
    let (init, resp, init_pub, resp_pub) =
        crate::afxdp::wg::tests::established_pair(allowed.clone(), allowed);

    // Valid minimal 20-byte IPv4 inner packet addressed to firewall-local dst.
    let mut inner = vec![0u8; 20];
    inner[0] = 0x45;
    inner[2..4].copy_from_slice(&20u16.to_be_bytes());
    inner[8] = 64;
    inner[9] = 1;
    inner[12..16].copy_from_slice(&[10, 95, 21, 2]);
    inner[16..20].copy_from_slice(&[10, 95, 21, 1]);

    let mut local = std::collections::HashSet::new();
    local.insert(super::kernel_path::inner_destination(&inner).expect("parseable inner"));
    let view = FixedKernelPathView9594 {
        ingress: super::kernel_path::WgKernelPathIngress::Uncovered,
        local,
        asked: Mutex::new(Vec::new()),
    };

    let worker_queue = Arc::new(WgUncoveredIngressQueue::new());
    let mut queue_map = std::collections::BTreeMap::new();
    queue_map.insert(0u32, worker_queue.clone());
    let forward_queues = Arc::new(EpochArcSwap::from_pointee(queue_map));

    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let from: SocketAddr = "127.0.0.1:51820".parse().unwrap();
    let (mut tun, _tun_test) = super::tun_standin_pair_9521();
    let exceptions = Arc::new(Mutex::new(ExceptionEventRing::new()));
    let mut wire = vec![0u8; 2048];
    let mut response_buf = vec![0u8; 4096];

    // 1. Busy (contended queue lock) -> SHED, never FULL.
    let enc1 = init.try_encap(&resp_pub, &inner, &mut wire).expect("encap1");
    let shed_before = WG_UNCOVERED_QUEUE_SHED_TOTAL.load(Ordering::Relaxed);
    let full_before = WG_UNCOVERED_QUEUE_FULL_TOTAL.load(Ordering::Relaxed);
    let held = worker_queue.lock_for_test();
    let out1 = dispatch_inbound(
        &resp,
        &socket,
        false,
        None,
        &mut tun,
        &mut wire[..enc1.len],
        from,
        None,
        None,
        &mut response_buf,
        "wg0",
        &exceptions,
        crate::afxdp::types::WgKernelTransport::Deliver,
        None,
        &view,
        Some(&forward_queues),
        1,
        400,
        true,
        7,
        9,
    );
    drop(held);
    assert_eq!(out1.peer(), Some(init_pub));
    assert_eq!(
        WG_UNCOVERED_QUEUE_SHED_TOTAL.load(Ordering::Relaxed) - shed_before,
        1,
        "Refused::Busy must count WG_UNCOVERED_QUEUE_SHED_TOTAL"
    );
    assert_eq!(
        WG_UNCOVERED_QUEUE_FULL_TOTAL.load(Ordering::Relaxed) - full_before,
        0,
        "Refused::Busy must NOT masquerade as WG_UNCOVERED_QUEUE_FULL_TOTAL"
    );
    assert_eq!(worker_queue.len(), 0);

    // 2. Full (genuine capacity exhaustion) -> FULL, never SHED.
    for id in 0..WG_UNCOVERED_QUEUE_DEPTH as u16 {
        worker_queue
            .try_enqueue(WgUncoveredDescriptor {
                tunnel_endpoint_id: id,
                logical_ifindex: 400,
                tunnel_name: "wg0".to_string(),
                inner: inner.clone(),
                outer_ecn: None,
                config_generation: 7,
                fib_generation: 9,
            })
            .expect("fill queue");
    }
    let enc2 = init.try_encap(&resp_pub, &inner, &mut wire).expect("encap2");
    let shed_before = WG_UNCOVERED_QUEUE_SHED_TOTAL.load(Ordering::Relaxed);
    let full_before = WG_UNCOVERED_QUEUE_FULL_TOTAL.load(Ordering::Relaxed);
    let out2 = dispatch_inbound(
        &resp,
        &socket,
        false,
        None,
        &mut tun,
        &mut wire[..enc2.len],
        from,
        None,
        None,
        &mut response_buf,
        "wg0",
        &exceptions,
        crate::afxdp::types::WgKernelTransport::Deliver,
        None,
        &view,
        Some(&forward_queues),
        1,
        400,
        true,
        7,
        9,
    );
    assert_eq!(out2.peer(), Some(init_pub));
    assert_eq!(
        WG_UNCOVERED_QUEUE_FULL_TOTAL.load(Ordering::Relaxed) - full_before,
        1,
        "Refused::Full must count WG_UNCOVERED_QUEUE_FULL_TOTAL"
    );
    assert_eq!(
        WG_UNCOVERED_QUEUE_SHED_TOTAL.load(Ordering::Relaxed) - shed_before,
        0,
        "Refused::Full must NOT count WG_UNCOVERED_QUEUE_SHED_TOTAL"
    );

    // 3. Closed -> SHED, never FULL.
    let _ = worker_queue.close_and_drain();
    let enc3 = init.try_encap(&resp_pub, &inner, &mut wire).expect("encap3");
    let shed_before = WG_UNCOVERED_QUEUE_SHED_TOTAL.load(Ordering::Relaxed);
    let full_before = WG_UNCOVERED_QUEUE_FULL_TOTAL.load(Ordering::Relaxed);
    let out3 = dispatch_inbound(
        &resp,
        &socket,
        false,
        None,
        &mut tun,
        &mut wire[..enc3.len],
        from,
        None,
        None,
        &mut response_buf,
        "wg0",
        &exceptions,
        crate::afxdp::types::WgKernelTransport::Deliver,
        None,
        &view,
        Some(&forward_queues),
        1,
        400,
        true,
        7,
        9,
    );
    assert_eq!(out3.peer(), Some(init_pub));
    assert_eq!(
        WG_UNCOVERED_QUEUE_SHED_TOTAL.load(Ordering::Relaxed) - shed_before,
        1,
        "Refused::Closed must count WG_UNCOVERED_QUEUE_SHED_TOTAL"
    );
    assert_eq!(
        WG_UNCOVERED_QUEUE_FULL_TOTAL.load(Ordering::Relaxed) - full_before,
        0,
        "Refused::Closed must NOT count WG_UNCOVERED_QUEUE_FULL_TOTAL"
    );
}

/// #19237: helper to walk a `populate_send_cmsg`-built control buffer and
/// return `(level, type, payload_bytes)` tuples so tests assert exact cmsg
/// encoding for every `(target_family, outer_source, outer_tos)` combination.
fn decode_send_cmsgs_19237(cbuf: &mut CmsgBuf, controllen: usize) -> Vec<(i32, i32, Vec<u8>)> {
    let mut out = Vec::new();
    if controllen == 0 {
        return out;
    }
    unsafe {
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_control = cbuf.0.as_mut_ptr() as *mut libc::c_void;
        msg.msg_controllen = controllen as _;
        let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
        while !cmsg.is_null() {
            let level = (*cmsg).cmsg_level;
            let ctype = (*cmsg).cmsg_type;
            let data = libc::CMSG_DATA(cmsg);
            let data_off = data as usize - cmsg as usize;
            let payload_len = ((*cmsg).cmsg_len as usize).saturating_sub(data_off);
            let slice = std::slice::from_raw_parts(data, payload_len);
            out.push((level, ctype, slice.to_vec()));
            cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
        }
    }
    out
}

/// #19237 fail-on-revert (cmsg codec): verify `populate_send_cmsg` encodes
/// `IP_PKTINFO` / `IPV6_PKTINFO` (with `ifindex == 0`) alone and combined with
/// `IP_TOS` / `IPV6_TCLASS`, respects v4-mapped IPv6 targets on dual-stack
/// sockets, and omits `PKTINFO` for unspecified or cross-family sources.
#[test]
fn populate_send_cmsg_encodes_pktinfo_and_tos_variants_19237() {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    let v4_target: SocketAddr = "203.0.113.7:51820".parse().unwrap();
    let v4_mapped_target: SocketAddr = SocketAddr::new(
        IpAddr::V6(Ipv4Addr::new(203, 0, 113, 7).to_ipv6_mapped()),
        51820,
    );
    let v6_target: SocketAddr = "[2001:db8:113::7]:51820".parse().unwrap();
    let src_v4 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99));
    let src_v6 = IpAddr::V6("2001:db8:80::99".parse::<Ipv6Addr>().unwrap());

    // 1. Neither source nor TOS -> 0 bytes (keeps plain send_to path).
    let mut cbuf = CmsgBuf([0u8; 256]);
    assert_eq!(populate_send_cmsg(&mut cbuf, v4_target, None, None).unwrap(), 0);
    assert_eq!(
        populate_send_cmsg(&mut cbuf, v4_target, Some(IpAddr::V4(Ipv4Addr::UNSPECIFIED)), None)
            .unwrap(),
        0
    );
    assert_eq!(
        populate_send_cmsg(&mut cbuf, v6_target, Some(IpAddr::V6(Ipv6Addr::UNSPECIFIED)), None)
            .unwrap(),
        0
    );

    // 2. Native v4 target + v4 source (no TOS) -> single IP_PKTINFO cmsg.
    let len = populate_send_cmsg(&mut cbuf, v4_target, Some(src_v4), None).unwrap();
    let cmsgs = decode_send_cmsgs_19237(&mut cbuf, len);
    assert_eq!(cmsgs.len(), 1);
    assert_eq!((cmsgs[0].0, cmsgs[0].1), (libc::IPPROTO_IP, libc::IP_PKTINFO));
    let info: libc::in_pktinfo =
        unsafe { std::ptr::read_unaligned(cmsgs[0].2.as_ptr() as *const libc::in_pktinfo) };
    assert_eq!(info.ipi_ifindex, 0, "ipi_ifindex must be 0 to preserve route/VRF scoping");
    assert_eq!(
        Ipv4Addr::from(info.ipi_spec_dst.s_addr.to_ne_bytes()),
        Ipv4Addr::new(198, 51, 100, 99)
    );
    assert_eq!(info.ipi_addr.s_addr, 0);

    // 3. v4-mapped dual-stack target + v4 source + TOS -> IP_PKTINFO + IP_TOS.
    let len = populate_send_cmsg(&mut cbuf, v4_mapped_target, Some(src_v4), Some(0x2e)).unwrap();
    let cmsgs = decode_send_cmsgs_19237(&mut cbuf, len);
    assert_eq!(cmsgs.len(), 2);
    assert_eq!((cmsgs[0].0, cmsgs[0].1), (libc::IPPROTO_IP, libc::IP_PKTINFO));
    assert_eq!((cmsgs[1].0, cmsgs[1].1), (libc::IPPROTO_IP, libc::IP_TOS));
    let tos_val =
        unsafe { std::ptr::read_unaligned(cmsgs[1].2.as_ptr() as *const libc::c_int) };
    assert_eq!(tos_val, 0x2e);

    // 4. Native v6 target + v6 source + TCLASS -> IPV6_PKTINFO + IPV6_TCLASS.
    let len = populate_send_cmsg(&mut cbuf, v6_target, Some(src_v6), Some(0xb8)).unwrap();
    let cmsgs = decode_send_cmsgs_19237(&mut cbuf, len);
    assert_eq!(cmsgs.len(), 2);
    assert_eq!((cmsgs[0].0, cmsgs[0].1), (libc::IPPROTO_IPV6, libc::IPV6_PKTINFO));
    let info6: libc::in6_pktinfo =
        unsafe { std::ptr::read_unaligned(cmsgs[0].2.as_ptr() as *const libc::in6_pktinfo) };
    assert_eq!(info6.ipi6_ifindex, 0, "ipi6_ifindex must be 0 to preserve route/VRF scoping");
    assert_eq!(
        Ipv6Addr::from(info6.ipi6_addr.s6_addr),
        "2001:db8:80::99".parse::<Ipv6Addr>().unwrap()
    );
    assert_eq!((cmsgs[1].0, cmsgs[1].1), (libc::IPPROTO_IPV6, libc::IPV6_TCLASS));
    let tclass_val =
        unsafe { std::ptr::read_unaligned(cmsgs[1].2.as_ptr() as *const libc::c_int) };
    assert_eq!(tclass_val, 0xb8);

    // 5. Cross-family: v4 source with v6 target -> NO PKTINFO (and TCLASS only if requested).
    assert_eq!(populate_send_cmsg(&mut cbuf, v6_target, Some(src_v4), None).unwrap(), 0);
    let len = populate_send_cmsg(&mut cbuf, v6_target, Some(src_v4), Some(0x2e)).unwrap();
    let cmsgs = decode_send_cmsgs_19237(&mut cbuf, len);
    assert_eq!(cmsgs.len(), 1);
    assert_eq!((cmsgs[0].0, cmsgs[0].1), (libc::IPPROTO_IPV6, libc::IPV6_TCLASS));

    // 6. Cross-family: v6 source with v4-mapped target -> NO PKTINFO (IP_TOS only if requested).
    assert_eq!(populate_send_cmsg(&mut cbuf, v4_mapped_target, Some(src_v6), None).unwrap(), 0);
    let len = populate_send_cmsg(&mut cbuf, v4_mapped_target, Some(src_v6), Some(0x2e)).unwrap();
    let cmsgs = decode_send_cmsgs_19237(&mut cbuf, len);
    assert_eq!(cmsgs.len(), 1);
    assert_eq!((cmsgs[0].0, cmsgs[0].1), (libc::IPPROTO_IP, libc::IP_TOS));
}

/// #19237 fail-on-revert (live kernel socket proof): sending via `wg_send_to`
/// on a wildcard dual-stack `[::]` socket AND a wildcard `0.0.0.0` socket with
/// `outer_source = Some(127.0.0.2)` (non-primary loopback IP; kernel default
/// toward `127.0.0.1` is `127.0.0.1`) MUST emit packets observed by the peer
/// with source IP `127.0.0.2`, both without TOS (handshake/keepalive) and with
/// `IP_TOS` (TUN-origin data), AND `wg_recvmsg` must report exact `local_dst`.
#[test]
fn wg_send_to_pins_non_primary_v4_source_on_dual_stack_and_v4_sockets_19237() {
    use std::net::{IpAddr, Ipv4Addr};

    let (rx, rx_is_v6) = bind_wg_socket(0).expect("bind wildcard rx");
    set_recv_tos_options(rx.as_raw_fd(), rx_is_v6);
    sock::set_recv_pktinfo_options(rx.as_raw_fd(), rx_is_v6);
    rx.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let rx_port = rx.local_addr().unwrap().port();

    let non_primary = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2));
    let target_primary: SocketAddr = format!("127.0.0.1:{rx_port}").parse().unwrap();
    let target_secondary: SocketAddr = format!("127.0.0.2:{rx_port}").parse().unwrap();

    // Test both dual-stack AF_INET6 socket and native AF_INET wildcard socket.
    let (tx_dual, dual_is_v6) = bind_wg_socket(0).expect("bind dual-stack tx");
    let tx_v4 = UdpSocket::bind("0.0.0.0:0").expect("bind native v4 wildcard tx");
    let senders: Vec<(&str, &UdpSocket, bool)> = vec![
        ("dual_stack", &tx_dual, dual_is_v6),
        ("native_v4", &tx_v4, false),
    ];

    let mut buf = [0u8; 64];
    for (label, tx, is_v6) in senders {
        // (a) Without TOS (handshake / keepalive path): src must be 127.0.0.2.
        wg_send_to(tx, is_v6, b"wg-19237-hs", target_primary, Some(non_primary), None)
            .unwrap_or_else(|e| panic!("{label}: send with IP_PKTINFO failed: {e}"));
        let rec = wg_recvmsg(&rx, &mut buf).expect("recv pktinfo-only datagram");
        assert_eq!(&buf[..rec.len], b"wg-19237-hs");
        assert_eq!(
            canonicalize_endpoint(rec.from).ip(),
            non_primary,
            "{label}: #19237 peer must observe configured non-primary source 127.0.0.2, not 127.0.0.1"
        );
        assert_eq!(
            rec.local_dst,
            Some(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))),
            "{label}: wg_recvmsg must capture local_dst = 127.0.0.1"
        );

        // (b) Combined IP_PKTINFO + IP_TOS (TUN-origin data path): BOTH source
        // pin and ECN marking must arrive together on the wire.
        let ds = (46u8 << 2) | 0x02; // EF + ECT(0)
        wg_send_to(tx, is_v6, b"wg-19237-data", target_secondary, Some(non_primary), Some(ds))
            .unwrap_or_else(|e| panic!("{label}: send with IP_PKTINFO+IP_TOS failed: {e}"));
        let rec = wg_recvmsg(&rx, &mut buf).expect("recv pktinfo+tos datagram");
        assert_eq!(&buf[..rec.len], b"wg-19237-data");
        assert_eq!(
            canonicalize_endpoint(rec.from).ip(),
            non_primary,
            "{label}: #19237 combined IP_PKTINFO+IP_TOS must preserve source pin 127.0.0.2"
        );
        assert_eq!(
            rec.local_dst,
            Some(non_primary),
            "{label}: wg_recvmsg must capture local_dst = 127.0.0.2 when addressed to secondary IP"
        );
        assert_eq!(
            rec.outer_ecn,
            Some(0x02),
            "{label}: combined IP_PKTINFO+IP_TOS must preserve outer ECN bits"
        );
    }
}

/// #19237 live kernel IPv6 proof: `wg_send_to` with `IPV6_PKTINFO` + `IPV6_TCLASS`
/// round-trips cleanly on a dual-stack socket over `[::1]` and delivers both
/// `local_dst == Some(::1)` and the outer ECN bits via `wg_recvmsg`.
#[test]
fn wg_send_to_pins_v6_source_with_tclass_roundtrip_19237() {
    use std::net::{IpAddr, Ipv6Addr};

    let (rx, rx_is_v6) = bind_wg_socket(0).expect("bind rx");
    if !rx_is_v6 {
        return;
    }
    let (tx, tx_is_v6) = bind_wg_socket(0).expect("bind tx");
    if !tx_is_v6 {
        return;
    }
    set_recv_tos_options(rx.as_raw_fd(), true);
    sock::set_recv_pktinfo_options(rx.as_raw_fd(), true);
    rx.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let rx_port = rx.local_addr().unwrap().port();
    let target: SocketAddr = format!("[::1]:{rx_port}").parse().unwrap();
    let src_v6 = IpAddr::V6(Ipv6Addr::LOCALHOST);

    let ds = (46u8 << 2) | 0x01; // EF + ECT(1)
    wg_send_to(&tx, true, b"wg-19237-v6", target, Some(src_v6), Some(ds))
        .expect("v6 send with IPV6_PKTINFO+IPV6_TCLASS must succeed");
    let mut buf = [0u8; 64];
    let rec = wg_recvmsg(&rx, &mut buf).expect("recv v6 datagram");
    assert_eq!(&buf[..rec.len], b"wg-19237-v6");
    assert_eq!(rec.from.ip(), src_v6);
    assert_eq!(rec.local_dst, Some(src_v6));
    assert_eq!(rec.outer_ecn, Some(0x01));
}

/// #19237 fail-on-revert (control-socket inbound filter + all control emit
/// sites):
///   1. `wg_inbound_local_dst_matches` accepts exact same-family, cross-family,
///      and unspecified sources, and rejects same-family mismatch (`Y != X`).
///   2. `dispatch_inbound` refuses a valid msg1 arriving on a mismatched
///      same-family `local_dst` (`127.0.0.1 != 127.0.0.2`), and when msg1
///      arrives on `127.0.0.2`, emits msg2 pinned to `127.0.0.2`.
///   3. `drive_initiation`, `send_keepalive`, and `encap_and_send` all emit
///      from `127.0.0.2` on a wildcard dual-stack socket.
#[test]
fn wg_control_inbound_local_dst_filter_and_pinned_emit_19237() {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    let src_x = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2));
    let primary_y = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1));
    let cross_v6 = IpAddr::V6(Ipv6Addr::LOCALHOST);

    assert!(wg_inbound_local_dst_matches(Some(src_x), Some(src_x)));
    assert!(
        !wg_inbound_local_dst_matches(Some(src_x), Some(primary_y)),
        "same-family local_dst != configured outer_source must be rejected"
    );
    // #19237 Fold 1: defensive unmapping of IPv4-mapped IPv6 `local_dst`
    // prevents a direct caller from misclassifying a same-family mismatch as
    // cross-family.
    let mapped_y = IpAddr::V6(Ipv4Addr::new(127, 0, 0, 1).to_ipv6_mapped());
    let mapped_x = IpAddr::V6(Ipv4Addr::new(127, 0, 0, 2).to_ipv6_mapped());
    assert!(
        !wg_inbound_local_dst_matches(Some(src_x), Some(mapped_y)),
        "v4-mapped local_dst != configured v4 outer_source must be rejected"
    );
    assert!(
        wg_inbound_local_dst_matches(Some(src_x), Some(mapped_x)),
        "v4-mapped local_dst == configured v4 outer_source must match"
    );
    assert!(
        wg_inbound_local_dst_matches(Some(src_x), Some(cross_v6)),
        "cross-family local_dst must stay admitted (dual-stack fallback)"
    );
    assert!(wg_inbound_local_dst_matches(None, Some(primary_y)));
    assert!(wg_inbound_local_dst_matches(Some(src_x), None));

    let allowed: Vec<ipnet::IpNet> = vec!["10.192.37.0/24".parse().unwrap()];
    let (init_hs, resp_hs, init_pub_hs, resp_pub_hs) =
        crate::afxdp::wg::tests::established_pair(allowed.clone(), allowed.clone());
    let (fw_sock, fw_is_v6) = bind_wg_socket(0).expect("bind fw wildcard");
    let peer_sock = UdpSocket::bind("127.0.0.1:0").expect("bind peer");
    peer_sock
        .set_read_timeout(Some(Duration::from_millis(300)))
        .unwrap();
    let peer_addr = peer_sock.local_addr().unwrap();
    let (mut tun, _tun_peer) = tun_standin_pair_9521();
    let exceptions = Arc::new(Mutex::new(ExceptionEventRing::new()));
    let view = super::kernel_path::UncoveredKernelPathView;
    let mut response_buf = vec![0u8; 4096];

    // Build a valid msg1 from init_hs -> resp_hs.
    let mut msg1 = vec![0u8; crate::afxdp::wg::WG_MSG_INIT_LEN];
    init_hs
        .create_initiation(&resp_pub_hs, &mut msg1)
        .expect("create msg1");

    // (a) Arriving on wrong same-family IP (127.0.0.1 != 127.0.0.2): MUST be
    // rejected as Unauthenticated with no msg2 emitted.
    let rejected = dispatch_inbound(
        &resp_hs,
        &fw_sock,
        fw_is_v6,
        Some(src_x),
        &mut tun,
        &mut msg1,
        peer_addr,
        None,
        Some(primary_y),
        &mut response_buf,
        "wg-19237",
        &exceptions,
        crate::afxdp::types::WgKernelTransport::Deliver,
        None,
        &view,
        None,
        1,
        400,
        false,
        0,
        0,
    );
    assert!(
        !rejected.authenticated(),
        "#19237: msg1 addressed to non-source primary Y must not authenticate or roam peer"
    );
    let mut rx_buf = [0u8; 256];
    assert!(
        peer_sock.recv_from(&mut rx_buf).is_err(),
        "rejected msg1 must not emit a msg2 response"
    );

    // (b) Same valid msg1 arriving on configured source (127.0.0.2): MUST
    // complete responder and send msg2 pinned to 127.0.0.2.
    let accepted = dispatch_inbound(
        &resp_hs,
        &fw_sock,
        fw_is_v6,
        Some(src_x),
        &mut tun,
        &mut msg1,
        peer_addr,
        None,
        Some(src_x),
        &mut response_buf,
        "wg-19237",
        &exceptions,
        crate::afxdp::types::WgKernelTransport::Deliver,
        None,
        &view,
        None,
        1,
        400,
        false,
        0,
        0,
    );
    assert_eq!(accepted.peer(), Some(init_pub_hs));
    let (n, from) = peer_sock.recv_from(&mut rx_buf).expect("msg2 must arrive");
    assert_eq!(n, crate::afxdp::wg::WG_MSG_RESPONSE_LEN);
    assert_eq!(
        from.ip(),
        src_x,
        "#19237: msg2 response must be sourced from configured tunnel source 127.0.0.2"
    );

    // (c) drive_initiation, send_keepalive, and encap_and_send all pin 127.0.0.2.
    let (init_eng, _resp_eng, _ipk, rpk) =
        crate::afxdp::wg::tests::established_pair(allowed.clone(), allowed);
    let mut out = vec![0u8; 2048];
    super::attempt::drive_initiation(
        &init_eng,
        &fw_sock,
        fw_is_v6,
        Some(src_x),
        &rpk,
        peer_addr,
        &mut out,
        "wg-19237",
        &exceptions,
    );
    let (n, from) = peer_sock.recv_from(&mut rx_buf).expect("msg1 must arrive");
    assert_eq!(n, crate::afxdp::wg::WG_MSG_INIT_LEN);
    assert_eq!(from.ip(), src_x, "#19237: msg1 must be sourced from 127.0.0.2");

    send_keepalive(
        &init_eng,
        &fw_sock,
        fw_is_v6,
        Some(src_x),
        &rpk,
        peer_addr,
        crate::afxdp::wg::timers::KeepaliveKind::Passive,
        1,
        &mut out,
        "wg-19237",
        &exceptions,
    );
    let (_n, from) = peer_sock.recv_from(&mut rx_buf).expect("keepalive must arrive");
    assert_eq!(from.ip(), src_x, "#19237: keepalive must be sourced from 127.0.0.2");

    let mut inner = vec![0u8; 28];
    inner[0] = 0x45;
    inner[1] = (46u8 << 2) | 0x02;
    inner[2..4].copy_from_slice(&28u16.to_be_bytes());
    inner[8] = 64;
    inner[9] = 17;
    inner[12..16].copy_from_slice(&[10, 192, 37, 1]);
    inner[16..20].copy_from_slice(&[10, 192, 37, 9]);
    inner[24..26].copy_from_slice(&8u16.to_be_bytes());
    let outcome = encap_and_send(
        &init_eng,
        &fw_sock,
        fw_is_v6,
        Some(src_x),
        &rpk,
        peer_addr,
        &inner,
        &mut out,
        1500,
        "wg-19237",
        &exceptions,
    );
    assert!(matches!(outcome, EncapOutcome::Sent));
    let (_n, from) = peer_sock.recv_from(&mut rx_buf).expect("tun-origin data must arrive");
    assert_eq!(
        from.ip(),
        src_x,
        "#19237: TUN-origin data must be sourced from configured tunnel source 127.0.0.2"
    );
}

/// #19237 end-to-end control-loop proof: a real `run_wg_control_loop` bound on
/// a wildcard dual-stack socket with `outer_source = Some(127.0.0.2)` drives
/// BringUp msg1 -> peer msg2 to `127.0.0.2:port` -> post-msg2 keepalive ->
/// TUN-origin data, and EVERY datagram the peer receives is sourced from
/// `127.0.0.2` (never default `127.0.0.1`).
#[test]
fn wg_control_loop_end_to_end_pins_configured_source_19237() {
    use std::io::Write;
    use std::net::{IpAddr, Ipv4Addr};

    let src_x = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2));
    let (fw_sock, fw_is_v6) = bind_wg_socket(0).expect("bind fw wildcard");
    fw_sock.set_nonblocking(true).unwrap();
    let fw_port = fw_sock.local_addr().unwrap().port();
    let peer_sock = UdpSocket::bind("127.0.0.1:0").expect("bind peer");
    peer_sock
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let peer_addr = peer_sock.local_addr().unwrap();

    let (init_priv, init_pub) = crate::afxdp::wg::tests::keypair();
    let (resp_priv, resp_pub) = crate::afxdp::wg::tests::keypair();
    let init_engine = Arc::new(crate::afxdp::wg::WgEngine::new(
        crate::afxdp::wg::WgEngineConfig {
            local_private_key: init_priv.into(),
            listen_port: fw_port,
            peers: vec![crate::afxdp::wg::WgPeerConfig {
                pubkey: resp_pub,
                endpoint: Some(peer_addr),
                endpoint_host: None,
                persistent_keepalive: 0,
                allowed_ips: vec!["10.192.37.0/24".parse().unwrap()],
                preshared_key: [0u8; 32].into(),
            }],
        },
    ));
    let resp_engine = crate::afxdp::wg::WgEngine::new(crate::afxdp::wg::WgEngineConfig {
        local_private_key: resp_priv.into(),
        listen_port: peer_addr.port(),
        peers: vec![crate::afxdp::wg::WgPeerConfig {
            pubkey: init_pub,
            endpoint: None,
            endpoint_host: None,
            persistent_keepalive: 0,
            allowed_ips: vec!["10.192.37.0/24".parse().unwrap()],
            preshared_key: [0u8; 32].into(),
        }],
    });

    let (tun, mut tun_test_end) = tun_standin_pair_9521();
    let exceptions = Arc::new(Mutex::new(ExceptionEventRing::new()));
    let stop = Arc::new(AtomicBool::new(false));
    let (engine_t, stop_t, exc_t) = (init_engine.clone(), stop.clone(), exceptions.clone());
    let tun_origin = TunOriginLoopTestHandles::detached();
    let handle = std::thread::spawn(move || {
        run_wg_control_loop(
            "wg-19237-e2e",
            &engine_t,
            &fw_sock,
            fw_is_v6,
            Some(src_x),
            tun,
            WG_DEFAULT_OUTER_MTU,
            &std::collections::HashMap::new(),
            None,
            &exc_t,
            &stop_t,
            crate::afxdp::types::WgKernelTransport::Deliver,
            1,
            400,
            &tun_origin.reader,
            &tun_origin.ha,
            &tun_origin.neighbors,
            &tun_origin.shared,
            &tun_origin.nat,
            &tun_origin.forward_wire,
            &tun_origin.indexes,
        );
    });

    // 1. BringUp initiation arrives from 127.0.0.2:fw_port.
    let mut buf = [0u8; 2048];
    let (n, from_msg1) = peer_sock
        .recv_from(&mut buf)
        .expect("BringUp msg1 must arrive");
    assert_eq!(buf[0], crate::afxdp::wg::WG_TYPE_INITIATION);
    assert_eq!(
        from_msg1.ip(),
        src_x,
        "#19237: BringUp msg1 must arrive from configured tunnel source 127.0.0.2"
    );

    // 2. Peer replies with msg2 to the observed `from_msg1` (127.0.0.2:fw_port).
    let mut msg2 = vec![0u8; crate::afxdp::wg::WG_MSG_RESPONSE_LEN];
    resp_engine
        .consume_initiation_create_response(&buf[..n], &mut msg2)
        .expect("peer consumes msg1");
    peer_sock
        .send_to(&msg2, from_msg1)
        .expect("peer sends msg2 to 127.0.0.2");

    // 3. Post-msg2 confirmation keepalive arrives from 127.0.0.2:fw_port.
    let (n_ka, from_ka) = peer_sock
        .recv_from(&mut buf)
        .expect("post-msg2 keepalive must arrive");
    assert_eq!(buf[0], crate::afxdp::wg::WG_TYPE_DATA);
    assert_eq!(
        from_ka.ip(),
        src_x,
        "#19237: post-msg2 keepalive must arrive from configured tunnel source 127.0.0.2"
    );
    let mut plain = [0u8; 2048];
    assert!(matches!(
        resp_engine.try_decap(&buf[..n_ka], &mut plain),
        Err(crate::afxdp::wg::DecapError::Keepalive(pk)) if pk == init_pub
    ));

    // 4. Write inner packet to TUN stand-in -> encapped transport data arrives
    // from 127.0.0.2 and decrypts cleanly.
    let mut inner = vec![0u8; 28];
    inner[0] = 0x45;
    inner[2..4].copy_from_slice(&28u16.to_be_bytes());
    inner[8] = 64;
    inner[9] = 17;
    inner[12..16].copy_from_slice(&[10, 192, 37, 1]);
    inner[16..20].copy_from_slice(&[10, 192, 37, 9]);
    inner[24..26].copy_from_slice(&8u16.to_be_bytes());
    tun_test_end.write_all(&inner).expect("write inner to tun");

    let (n_data, from_data) = peer_sock
        .recv_from(&mut buf)
        .expect("TUN-origin WG data must arrive");
    assert_eq!(
        from_data.ip(),
        src_x,
        "#19237: TUN-origin data must arrive from configured tunnel source 127.0.0.2"
    );
    let dec = resp_engine
        .try_decap(&buf[..n_data], &mut plain)
        .expect("peer decrypts TUN-origin WG data");
    assert_eq!(&plain[..dec.len], &inner[..]);

    stop.store(true, Ordering::Relaxed);
    handle.join().expect("join wg control loop");
}

/// #19237 Fold 1 (HA-standby fail-closed proof): when `outer_source` is a
/// configured IP not locally assigned on this host (e.g. a passive HA node
/// before VIP failover), `wg_send_to` MUST fail closed (`EINVAL` /
/// `EADDRNOTAVAIL` / `ENETUNREACH`) and emit zero datagrams rather than
/// silently falling back to an unintended local IP.
#[test]
fn wg_send_to_fails_closed_for_unassigned_source_19237() {
    use std::net::{IpAddr, Ipv4Addr};

    let rx = UdpSocket::bind("127.0.0.1:0").expect("bind v4 rx");
    rx.set_nonblocking(true).unwrap();
    let target = rx.local_addr().unwrap();
    let unassigned = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 99));

    let (tx_dual, dual_is_v6) = bind_wg_socket(0).expect("bind dual-stack tx");
    let tx_v4 = UdpSocket::bind("0.0.0.0:0").expect("bind native v4 tx");

    for (label, tx, is_v6) in [
        ("dual_stack", &tx_dual, dual_is_v6),
        ("native_v4", &tx_v4, false),
    ] {
        for tos in [None, Some(0x2e)] {
            let err = wg_send_to(tx, is_v6, b"wg-ha-standby", target, Some(unassigned), tos)
                .expect_err("unassigned local source must fail closed");
            assert!(
                matches!(
                    err.raw_os_error(),
                    Some(libc::EINVAL | libc::EADDRNOTAVAIL | libc::ENETUNREACH)
                ),
                "{label} (tos={tos:?}): expected EINVAL/EADDRNOTAVAIL/ENETUNREACH for unassigned source, got {err} (errno={:?})",
                err.raw_os_error()
            );
        }
    }
    let mut buf = [0u8; 64];
    assert!(
        matches!(rx.recv_from(&mut buf), Err(e) if e.kind() == io::ErrorKind::WouldBlock),
        "failed unassigned-source sends must emit zero datagrams"
    );
}

