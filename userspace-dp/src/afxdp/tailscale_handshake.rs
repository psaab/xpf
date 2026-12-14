//! Noise IK handshake initiation, inbound consume/respond, rekey timer driver,
//! and outer UDP control loop for native Tailscale termination (#19608 / SYS-18).
//!
//! Keeps the worker AF_XDP RX/TX fast paths strictly lock-free:
//! - Worker TX calls `WgEngine::request_handshake` (relaxed atomic) on
//!   `EncapError::NoSession` and pokes the control thread condvar.
//! - Worker RX enqueues valid-length WireGuard type-1/2/3 handshake frames into
//!   a bounded inbox and wakes the control thread.
//! - The supervised control thread owns all Noise IK handshake crypto, rekey
//!   timers (`expire_sessions` + `timer_pass_for_peer`), and outer UDP sends.

use std::collections::{BTreeMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use arc_swap::ArcSwapOption;
use rustc_hash::FxHashMap;

use super::punt::{DiscoPriorityPuntQueue, TailscaleDatagramClass, classify_tailscale_payload};
use super::TailscaleClaimConfig;
use crate::afxdp::wg::cookie::WG_MSG_COOKIE_LEN;
use crate::afxdp::wg::engine::WgEngine;
use crate::afxdp::wg::session::{REKEY_ATTEMPT_TIME_NS, REKEY_TIMEOUT_NS};
use crate::afxdp::wg::timers::KeepaliveKind;
use crate::afxdp::wg::{
    WG_DATA_HEADER_LEN, WG_MSG_INIT_LEN, WG_MSG_RESPONSE_LEN, WG_TYPE_COOKIE, WG_TYPE_INITIATION,
    WG_TYPE_RESPONSE, POLY1305_TAG_LEN,
};
use crate::afxdp::{EpochArcSwap, HAGroupRuntime, monotonic_nanos};

const MAX_INBOUND_HANDSHAKES: usize = 256;
const CONTROL_POLL_INTERVAL: Duration = Duration::from_millis(50);

/// Per-peer active Noise IK handshake attempt window (5s retry pacing, 90s give-up).
struct TailscaleHandshakeAttempt {
    started_ns: u64,
    last_tx_ns: u64,
    baseline_session: Option<u32>,
}

/// Shared state between `TailscaleRuntime` and its supervised `tailscale-wg-ctrl` thread.
pub(super) struct TailscaleHandshakeShared {
    inbox: Mutex<VecDeque<(SocketAddr, Vec<u8>)>>,
    attempts: Mutex<FxHashMap<[u8; 32], TailscaleHandshakeAttempt>>,
    wake_mu: Mutex<u64>,
    wake_cv: Condvar,
    /// When false (unit tests that want deterministic manual ticks), the
    /// background UDP thread is not auto-spawned.
    auto_thread: AtomicBool,
}

impl TailscaleHandshakeShared {
    pub(super) fn new() -> Self {
        Self {
            inbox: Mutex::new(VecDeque::with_capacity(32)),
            attempts: Mutex::new(FxHashMap::default()),
            wake_mu: Mutex::new(0),
            wake_cv: Condvar::new(),
            auto_thread: AtomicBool::new(true),
        }
    }

    pub(super) fn notify(&self) {
        let mut seq = self.wake_mu.lock().unwrap_or_else(|e| e.into_inner());
        *seq = seq.wrapping_add(1);
        self.wake_cv.notify_all();
    }

    pub(super) fn enqueue_inbound(&self, from: SocketAddr, msg: &[u8]) -> bool {
        let mut q = self.inbox.lock().unwrap_or_else(|e| e.into_inner());
        if q.len() >= MAX_INBOUND_HANDSHAKES {
            return false;
        }
        q.push_back((from, msg.to_vec()));
        drop(q);
        self.notify();
        true
    }

    pub(super) fn clear(&self) {
        self.inbox
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        self.attempts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
    }
}

/// Owned handle to the supervised `tailscale-wg-ctrl` background thread.
pub(super) struct TailscaleControlThreadHandle {
    stop: Arc<AtomicBool>,
    join: Option<JoinHandle<()>>,
    bind_key: (u16, Option<Ipv4Addr>, Option<Ipv6Addr>),
}

/// Returns true iff `payload` is a valid-length WireGuard type-1 initiation (148 B),
/// type-2 response (92 B), or type-3 cookie reply (64 B).
#[inline]
pub(super) fn is_valid_wg_handshake_frame(payload: &[u8]) -> bool {
    if payload.len() < 4 || payload[1] != 0 || payload[2] != 0 || payload[3] != 0 {
        return false;
    }
    match payload[0] {
        WG_TYPE_INITIATION => payload.len() == WG_MSG_INIT_LEN,
        WG_TYPE_RESPONSE => payload.len() == WG_MSG_RESPONSE_LEN,
        WG_TYPE_COOKIE => payload.len() == WG_MSG_COOKIE_LEN,
        _ => false,
    }
}

/// Process one inbound WireGuard Noise IK handshake/cookie datagram against `engine`
/// and return any immediate wire replies (`msg2` response or post-`msg2` confirmation
/// keepalive) to transmit back to `from`.
pub(super) fn process_inbound_handshake_msg(
    engine: &WgEngine,
    from: SocketAddr,
    msg: &[u8],
    now_ns: u64,
) -> Vec<(SocketAddr, Vec<u8>)> {
    if !is_valid_wg_handshake_frame(msg) {
        return Vec::new();
    }
    let mut out = Vec::new();
    match msg[0] {
        WG_TYPE_INITIATION => {
            let mut resp_buf = [0u8; WG_MSG_RESPONSE_LEN];
            if let Ok((peer_pubkey, _local_index)) =
                engine.consume_initiation_create_response(msg, &mut resp_buf)
            {
                engine.adopt_live_endpoint(&peer_pubkey, from);
                out.push((from, resp_buf.to_vec()));
            }
        }
        WG_TYPE_RESPONSE => {
            if let Ok((peer_pubkey, _local_index)) = engine.consume_response(msg) {
                engine.adopt_live_endpoint(&peer_pubkey, from);
                // Immediately send a 32-byte encrypted WireGuard keepalive so the
                // responder receives an authenticated transport frame and promotes
                // its `next` session to `current` (enabling immediate responder TX).
                let mut ka_buf = [0u8; WG_DATA_HEADER_LEN + POLY1305_TAG_LEN];
                if let Ok(outcome) = engine.create_keepalive(&peer_pubkey, &mut ka_buf) {
                    engine.note_encap_sent(&peer_pubkey, outcome);
                    out.push((from, ka_buf[..outcome.len].to_vec()));
                }
            }
        }
        WG_TYPE_COOKIE => {
            let _ = engine.consume_cookie_reply(msg, now_ns);
        }
        _ => {}
    }
    out
}

/// Drain queued inbound handshakes, run `expire_sessions` + per-peer
/// `timer_pass_for_peer` + handshake attempt state machine, and return all
/// outbound UDP datagrams `(dst, payload)` to transmit.
pub(super) fn drive_handshake_tick_for_engine(
    engine: &WgEngine,
    shared: &TailscaleHandshakeShared,
    now_ns: u64,
) -> Vec<(SocketAddr, Vec<u8>)> {
    let mut outbound = Vec::new();

    // 1. Drain and process all queued inbound handshake frames.
    loop {
        let next = shared
            .inbox
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .pop_front();
        let Some((from, msg)) = next else {
            break;
        };
        outbound.extend(process_inbound_handshake_msg(engine, from, &msg, now_ns));
    }

    // 2. Expire stale sessions (180s REJECT_AFTER_TIME).
    let _ = engine.expire_sessions(now_ns);

    // 3. Drive per-peer initiation / rekey / keepalive state machine.
    let peer_eps = engine.peer_endpoints();
    let mut attempts = shared.attempts.lock().unwrap_or_else(|e| e.into_inner());
    let active_pks: FxHashMap<[u8; 32], Option<SocketAddr>> = peer_eps.iter().copied().collect();
    attempts.retain(|pk, _| active_pks.contains_key(pk));

    let mut init_buf = [0u8; WG_MSG_INIT_LEN];
    let mut ka_buf = [0u8; WG_DATA_HEADER_LEN + POLY1305_TAG_LEN];

    for (peer_pubkey, effective_endpoint) in peer_eps {
        let actions = engine.timer_pass_for_peer(&peer_pubkey, now_ns, effective_endpoint.is_some());

        // Check existing attempt for completion or 90s give-up.
        let mut gave_up = false;
        if let Some(att) = attempts.get(&peer_pubkey) {
            let current = engine.current_session_local_index(&peer_pubkey);
            if current.is_some() && current != att.baseline_session {
                attempts.remove(&peer_pubkey);
            } else if now_ns.saturating_sub(att.started_ns) >= REKEY_ATTEMPT_TIME_NS {
                engine.abort_pending_for_peer(&peer_pubkey);
                engine.clear_t7_arm(&peer_pubkey);
                let _ = engine.take_rekey_request(&peer_pubkey);
                let _ = engine.take_handshake_request(&peer_pubkey);
                engine.note_t8_attempt(&peer_pubkey, now_ns);
                attempts.remove(&peer_pubkey);
                gave_up = true;
            }
        }

        if !gave_up {
            if let Some(att) = attempts.get_mut(&peer_pubkey) {
                if now_ns.saturating_sub(att.last_tx_ns) >= REKEY_TIMEOUT_NS {
                    if let Some(ep) = effective_endpoint {
                        if engine.create_initiation(&peer_pubkey, &mut init_buf).is_ok() {
                            engine.note_handshake_sent(&peer_pubkey, now_ns);
                            outbound.push((ep, init_buf.to_vec()));
                        }
                    }
                    att.last_tx_ns = now_ns;
                }
            } else {
                let rekey_edge = engine.take_rekey_request(&peer_pubkey);
                let nosession_edge = engine.take_handshake_request(&peer_pubkey);
                let should_initiate = rekey_edge
                    || (nosession_edge && !engine.peer_has_confirmed_session(&peer_pubkey))
                    || actions.initiate.is_some();
                if should_initiate {
                    if let Some(ep) = effective_endpoint {
                        engine.clear_t7_arm(&peer_pubkey);
                        let baseline = engine.current_session_local_index(&peer_pubkey);
                        if engine.create_initiation(&peer_pubkey, &mut init_buf).is_ok() {
                            engine.note_handshake_sent(&peer_pubkey, now_ns);
                            outbound.push((ep, init_buf.to_vec()));
                            attempts.insert(
                                peer_pubkey,
                                TailscaleHandshakeAttempt {
                                    started_ns: now_ns,
                                    last_tx_ns: now_ns,
                                    baseline_session: baseline,
                                },
                            );
                        }
                    }
                }
            }
        }

        if let Some(ka_kind) = actions.send_keepalive {
            if let Some(ep) = effective_endpoint {
                match engine.create_keepalive(&peer_pubkey, &mut ka_buf) {
                    Ok(outcome) => {
                        engine.note_encap_sent(&peer_pubkey, outcome);
                        if matches!(ka_kind, KeepaliveKind::Persistent) {
                            engine.note_t8_attempt(&peer_pubkey, now_ns);
                        }
                        outbound.push((ep, ka_buf[..outcome.len].to_vec()));
                    }
                    Err(_) => match ka_kind {
                        KeepaliveKind::Passive => {
                            engine.pace_passive_keepalive_skip(&peer_pubkey, now_ns)
                        }
                        KeepaliveKind::Persistent => engine.note_t8_attempt(&peer_pubkey, now_ns),
                    },
                }
            }
        }
    }

    outbound
}

/// Bind an outer UDP control socket for Tailscale Noise IK handshake transmission
/// and direct-UDP fallback receipt.
fn bind_tailscale_control_udp(
    listen_port: u16,
    transport_addr: Option<Ipv4Addr>,
    transport_addr6: Option<Ipv6Addr>,
) -> Option<UdpSocket> {
    let mut candidates: Vec<SocketAddr> = Vec::with_capacity(4);
    if let Some(v4) = transport_addr {
        candidates.push(SocketAddr::new(IpAddr::V4(v4), listen_port));
    }
    if let Some(v6) = transport_addr6 {
        candidates.push(SocketAddr::new(IpAddr::V6(v6), listen_port));
    }
    candidates.push(SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), listen_port));
    candidates.push(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), listen_port));
    candidates.push(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0));

    for addr in candidates {
        if let Ok(sock) = UdpSocket::bind(addr) {
            let _ = sock.set_nonblocking(true);
            return Some(sock);
        }
    }
    None
}

#[expect(clippy::too_many_arguments, reason = "supervised control thread state handles")]
pub(super) fn spawn_tailscale_control_thread(
    bind_key: (u16, Option<Ipv4Addr>, Option<Ipv6Addr>),
    claim: Arc<ArcSwapOption<TailscaleClaimConfig>>,
    wg_engine: Arc<ArcSwapOption<WgEngine>>,
    ha_rg_runtime: Arc<EpochArcSwap<BTreeMap<i32, HAGroupRuntime>>>,
    standalone_ha_active: Arc<AtomicBool>,
    punt_queue: Arc<DiscoPriorityPuntQueue>,
    shared: Arc<TailscaleHandshakeShared>,
) -> TailscaleControlThreadHandle {
    let stop = Arc::new(AtomicBool::new(false));
    let stop_clone = Arc::clone(&stop);
    let join = std::thread::Builder::new()
        .name("tailscale-wg-ctrl".into())
        .spawn(move || {
            let (listen_port, transport_addr, transport_addr6) = bind_key;
            let sock = bind_tailscale_control_udp(listen_port, transport_addr, transport_addr6);
            let mut rx_buf = [0u8; 2048];
            let mut last_seq = *shared.wake_mu.lock().unwrap_or_else(|e| e.into_inner());

            while !stop_clone.load(Ordering::Acquire) {
                let ha_active = {
                    let c_guard = claim.load();
                    match c_guard.as_ref() {
                        Some(c) if c.ha_rg_id <= 0 => standalone_ha_active.load(Ordering::Acquire),
                        Some(c) => {
                            let now_secs = monotonic_nanos() / 1_000_000_000;
                            ha_rg_runtime
                                .load()
                                .get(&c.ha_rg_id)
                                .is_some_and(|g| g.is_forwarding_active(now_secs))
                        }
                        None => false,
                    }
                };

                if ha_active {
                    let engine_guard = wg_engine.load();
                    if let Some(engine) = engine_guard.as_ref() {
                        // Drain direct UDP socket RX (handles Noise IK handshakes &
                        // confirmation keepalives arriving on the kernel UDP socket).
                        if let Some(ref s) = sock {
                            for _ in 0..64 {
                                let (n, from) = match s.recv_from(&mut rx_buf) {
                                    Ok(pair) => pair,
                                    Err(_) => break,
                                };
                                let pkt = &rx_buf[..n];
                                let class = classify_tailscale_payload(pkt);
                                match class {
                                    TailscaleDatagramClass::WgHandshake
                                        if is_valid_wg_handshake_frame(pkt) =>
                                    {
                                        let replies = process_inbound_handshake_msg(
                                            engine,
                                            from,
                                            pkt,
                                            monotonic_nanos(),
                                        );
                                        for (dst, payload) in replies {
                                            let _ = s.send_to(&payload, dst);
                                        }
                                    }
                                    TailscaleDatagramClass::WgTransportData => {
                                        // Handle confirmation keepalives arriving on the UDP
                                        // control socket so responder `next -> current`
                                        // promotion succeeds even without AF_XDP steering.
                                        let mut tmp = [0u8; 2048];
                                        let _ = engine.try_decap(pkt, &mut tmp);
                                    }
                                    TailscaleDatagramClass::Disco
                                    | TailscaleDatagramClass::Stun => {
                                        let dst_ip = s
                                            .local_addr()
                                            .map(|a| a.ip())
                                            .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
                                        let dst_port =
                                            s.local_addr().map(|a| a.port()).unwrap_or(listen_port);
                                        let _ = punt_queue.enqueue_slice(
                                            from.ip(),
                                            from.port(),
                                            dst_ip,
                                            dst_port,
                                            class,
                                            pkt,
                                        );
                                    }
                                    _ => {}
                                }
                            }
                        }

                        // Drive queued AF_XDP inbound handshakes + initiation/rekey timers.
                        let outbound =
                            drive_handshake_tick_for_engine(engine, &shared, monotonic_nanos());
                        if let Some(ref s) = sock {
                            for (dst, payload) in outbound {
                                let _ = s.send_to(&payload, dst);
                            }
                        }
                    }
                }

                // Wait on condvar up to CONTROL_POLL_INTERVAL (wakes immediately on stop/notify).
                let guard = shared.wake_mu.lock().unwrap_or_else(|e| e.into_inner());
                if stop_clone.load(Ordering::Acquire) {
                    break;
                }
                if *guard == last_seq {
                    let (g, _) = shared
                        .wake_cv
                        .wait_timeout(guard, CONTROL_POLL_INTERVAL)
                        .unwrap_or_else(|e| e.into_inner());
                    last_seq = *g;
                } else {
                    last_seq = *guard;
                }
            }
        })
        .ok();

    TailscaleControlThreadHandle {
        stop,
        join,
        bind_key,
    }
}

pub(super) fn stop_tailscale_control_thread(
    slot: &Mutex<Option<TailscaleControlThreadHandle>>,
    shared: &TailscaleHandshakeShared,
) {
    let handle = slot.lock().unwrap_or_else(|e| e.into_inner()).take();
    if let Some(mut h) = handle {
        h.stop.store(true, Ordering::Release);
        shared.notify();
        if let Some(j) = h.join.take() {
            let _ = j.join();
        }
    }
}

impl TailscaleControlThreadHandle {
    pub(super) fn matches_bind(&self, key: (u16, Option<Ipv4Addr>, Option<Ipv6Addr>)) -> bool {
        self.bind_key == key && self.join.is_some()
    }
}

impl TailscaleHandshakeShared {
    #[cfg(test)]
    pub(super) fn set_auto_thread(&self, enabled: bool) {
        self.auto_thread.store(enabled, Ordering::Release);
    }

    pub(super) fn auto_thread_enabled(&self) -> bool {
        self.auto_thread.load(Ordering::Acquire)
    }
}
