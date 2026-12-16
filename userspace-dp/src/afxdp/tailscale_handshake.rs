//! Noise IK handshake initiation, inbound consume/respond, MAC2 cookie challenge,
//! rekey timer driver, DERP-only handshake relay fallback, and dual-stack outer
//! UDP control loop for native Tailscale termination (#19608 / SYS-18, #19619).
//!
//! Keeps the worker AF_XDP RX/TX fast paths strictly lock-free and allocation-free:
//! - Worker TX calls `WgEngine::request_handshake` (relaxed atomic) on
//!   `EncapError::NoSession` and calls `notify_fast()` ONLY on the rate-limited
//!   `true` edge.
//! - Worker RX copies valid-length WireGuard type-1/2/3 handshake frames into a
//!   pre-allocated fixed-slot inline ring via non-blocking `try_lock()` (zero
//!   heap allocations, never blocks AF_XDP workers).
//! - The supervised control thread owns all Noise IK handshake crypto, MAC2
//!   under-load cookie challenges, rekey timers (`expire_sessions` +
//!   `timer_pass_for_peer`), worker-observed roam endpoint adoption, and outer
//!   dual-stack UDP sends (`SO_REUSEADDR` + `SO_REUSEPORT` + optional VRF
//!   `SO_BINDTODEVICE`).

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use arc_swap::{ArcSwap, ArcSwapOption};
use rustc_hash::FxHashMap;

use super::punt::{DiscoPriorityPuntQueue, TailscaleDatagramClass, classify_tailscale_payload};
use super::{TailscaleClaimConfig, TailscalePeerMeta};
use crate::afxdp::wg::cookie::WG_MSG_COOKIE_LEN;
use crate::afxdp::wg::engine::{InitiationAction, WgEngine};
use crate::afxdp::wg::session::{REKEY_ATTEMPT_TIME_NS, REKEY_TIMEOUT_NS};
use crate::afxdp::wg::timers::KeepaliveKind;
use crate::afxdp::wg::{
    POLY1305_TAG_LEN, WG_DATA_HEADER_LEN, WG_MSG_INIT_LEN, WG_MSG_RESPONSE_LEN, WG_TYPE_COOKIE,
    WG_TYPE_INITIATION, WG_TYPE_RESPONSE,
};
use crate::afxdp::{EpochArcSwap, HAGroupRuntime, monotonic_nanos};

const MAX_INBOUND_HANDSHAKES: usize = 256;
const MAX_HANDSHAKE_FRAME_BYTES: usize = 256;
const MAX_INBOUND_DRAIN_PER_TICK: usize = 64;
const CONTROL_POLL_INTERVAL: Duration = Duration::from_millis(50);
/// After this many unanswered direct 5s initiation attempts, a peer with a
/// configured DERP region latches `direct_failed` and falls back to DERP (#19968).
const DIRECT_HANDSHAKE_FALLBACK_RETRIES: u32 = 2;

/// Control-thread bind identity: `(listen_port, transport_addr, transport_addr6, routing_instance)`.
pub(super) type TailscaleBindKey = (u16, Option<Ipv4Addr>, Option<Ipv6Addr>, String);

/// Fixed-size inline inbound handshake slot — zero per-packet heap allocations on RX.
#[derive(Clone, Copy)]
struct HandshakeInboxSlot {
    from: SocketAddr,
    len: u16,
    data: [u8; MAX_HANDSHAKE_FRAME_BYTES],
}

impl Default for HandshakeInboxSlot {
    fn default() -> Self {
        Self {
            from: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            len: 0,
            data: [0u8; MAX_HANDSHAKE_FRAME_BYTES],
        }
    }
}

/// Pre-allocated fixed-capacity ring buffer of inbound handshake frames.
struct HandshakeInboxRing {
    slots: Box<[HandshakeInboxSlot]>,
    head: usize,
    len: usize,
}

impl HandshakeInboxRing {
    fn new(cap: usize) -> Self {
        Self {
            slots: vec![HandshakeInboxSlot::default(); cap.max(1)].into_boxed_slice(),
            head: 0,
            len: 0,
        }
    }

    #[inline]
    fn push_back(&mut self, from: SocketAddr, msg: &[u8]) -> bool {
        let cap = self.slots.len();
        if self.len >= cap || msg.len() > MAX_HANDSHAKE_FRAME_BYTES {
            return false;
        }
        let tail = (self.head + self.len) % cap;
        let slot = &mut self.slots[tail];
        slot.from = from;
        slot.len = msg.len() as u16;
        slot.data[..msg.len()].copy_from_slice(msg);
        self.len += 1;
        true
    }

    #[inline]
    fn pop_front(&mut self) -> Option<HandshakeInboxSlot> {
        if self.len == 0 {
            return None;
        }
        let slot = self.slots[self.head];
        self.head = (self.head + 1) % self.slots.len();
        self.len -= 1;
        Some(slot)
    }

    fn clear(&mut self) {
        self.head = 0;
        self.len = 0;
    }
}

/// Per-peer active Noise IK handshake attempt window (5s retry pacing, 90s give-up).
struct TailscaleHandshakeAttempt {
    started_ns: u64,
    last_tx_ns: u64,
    baseline_session: Option<u32>,
    direct_retries: u32,
}

/// Shared state between `TailscaleRuntime` and its supervised `tailscale-wg-ctrl` thread.
pub(super) struct TailscaleHandshakeShared {
    inbox: Mutex<HandshakeInboxRing>,
    attempts: Mutex<FxHashMap<[u8; 32], TailscaleHandshakeAttempt>>,
    wake_seq: AtomicU64,
    wake_mu: Mutex<()>,
    wake_cv: Condvar,
    /// When false (unit tests that want deterministic manual ticks or avoid racing
    /// on host wildcard `:41641`), the background UDP thread is not auto-spawned.
    auto_thread: AtomicBool,
}

impl TailscaleHandshakeShared {
    pub(super) fn new() -> Self {
        Self {
            inbox: Mutex::new(HandshakeInboxRing::new(MAX_INBOUND_HANDSHAKES)),
            attempts: Mutex::new(FxHashMap::default()),
            wake_seq: AtomicU64::new(0),
            wake_mu: Mutex::new(()),
            wake_cv: Condvar::new(),
            // Default false under unit tests so tests never race on wildcard `:41641`;
            // real-UDP tests opt in explicitly via `set_auto_thread(true)`.
            auto_thread: AtomicBool::new(!cfg!(test)),
        }
    }

    /// Slow-path blocking wake (claim/sync/stop).
    pub(super) fn notify(&self) {
        self.wake_seq.fetch_add(1, Ordering::Release);
        let _guard = self.wake_mu.lock().unwrap_or_else(|e| e.into_inner());
        self.wake_cv.notify_all();
    }

    /// Lock-free / non-blocking wake for AF_XDP RX/TX workers (#19608).
    /// Increments `wake_seq` atomically first; if `wake_mu` is currently held by
    /// the control thread about to sleep, the control thread observes the updated
    /// `wake_seq` before entering `wait_timeout` and never misses the wakeup.
    #[inline]
    pub(super) fn notify_fast(&self) {
        self.wake_seq.fetch_add(1, Ordering::Release);
        if let Ok(_guard) = self.wake_mu.try_lock() {
            self.wake_cv.notify_all();
        }
    }

    /// Enqueue an inbound handshake frame into the pre-allocated inline ring
    /// without heap allocation or blocking on `inbox` (#19608).
    #[inline]
    pub(super) fn enqueue_inbound(&self, from: SocketAddr, msg: &[u8]) -> bool {
        let Ok(mut ring) = self.inbox.try_lock() else {
            return false;
        };
        if !ring.push_back(from, msg) {
            return false;
        }
        drop(ring);
        self.notify_fast();
        true
    }

    pub(super) fn clear(&self) {
        self.inbox.lock().unwrap_or_else(|e| e.into_inner()).clear();
        self.attempts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
    }

    #[cfg(test)]
    pub(super) fn set_auto_thread(&self, enabled: bool) {
        self.auto_thread.store(enabled, Ordering::Release);
    }

    pub(super) fn auto_thread_enabled(&self) -> bool {
        self.auto_thread.load(Ordering::Acquire)
    }
}

/// Owned handle to the supervised `tailscale-wg-ctrl` background thread.
pub(super) struct TailscaleControlThreadHandle {
    stop: Arc<AtomicBool>,
    join: Option<JoinHandle<()>>,
    bind_key: TailscaleBindKey,
}

impl TailscaleControlThreadHandle {
    pub(super) fn matches_bind(&self, key: &TailscaleBindKey) -> bool {
        self.bind_key == *key && self.join.is_some()
    }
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
/// (including MAC2 cookie challenges under load) and return immediate wire replies
/// `(peer_pubkey_opt, dst, payload)` to transmit back to `from`.
fn process_inbound_handshake_inner(
    engine: &WgEngine,
    from: Option<SocketAddr>,
    msg: &[u8],
    now_ns: u64,
) -> Vec<(Option<[u8; 32]>, Option<SocketAddr>, Vec<u8>)> {
    if !is_valid_wg_handshake_frame(msg) {
        return Vec::new();
    }
    let mut out = Vec::new();
    let cookie_addr = from.unwrap_or(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0));
    match msg[0] {
        WG_TYPE_INITIATION => {
            let mut cookie_buf = [0u8; WG_MSG_COOKIE_LEN];
            match engine.classify_initiation(msg, cookie_addr, &mut cookie_buf, now_ns) {
                InitiationAction::Process => {
                    let mut resp_buf = [0u8; WG_MSG_RESPONSE_LEN];
                    if let Ok((peer_pubkey, _local_index)) =
                        engine.consume_initiation_create_response(msg, &mut resp_buf)
                    {
                        engine.note_handshake_sent(&peer_pubkey, now_ns);
                        if let Some(ep) = from.filter(|a| !a.ip().is_unspecified() && a.port() > 0)
                        {
                            engine.adopt_live_endpoint(&peer_pubkey, ep);
                        }
                        out.push((Some(peer_pubkey), from, resp_buf.to_vec()));
                    }
                }
                InitiationAction::SendCookie(len) => {
                    out.push((None, from, cookie_buf[..len].to_vec()));
                }
                InitiationAction::Drop => {}
            }
        }
        WG_TYPE_RESPONSE => {
            if let Ok((peer_pubkey, _local_index)) = engine.consume_response(msg) {
                if let Some(ep) = from.filter(|a| !a.ip().is_unspecified() && a.port() > 0) {
                    engine.adopt_live_endpoint(&peer_pubkey, ep);
                }
                // Immediately send a 32-byte encrypted WireGuard keepalive so the
                // responder receives an authenticated transport frame and promotes
                // its `next` session to `current` (enabling immediate responder TX).
                let mut ka_buf = [0u8; WG_DATA_HEADER_LEN + POLY1305_TAG_LEN];
                if let Ok(outcome) = engine.create_keepalive(&peer_pubkey, &mut ka_buf) {
                    engine.note_encap_sent(&peer_pubkey, outcome);
                    out.push((Some(peer_pubkey), from, ka_buf[..outcome.len].to_vec()));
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

/// Process one direct-UDP inbound WireGuard handshake/cookie frame and return
/// `(dst, payload)` replies, clearing `direct_failed` for the authenticated
/// peer when a direct handshake arrives (#19968).
pub(super) fn process_inbound_handshake_msg_with_peers(
    engine: &WgEngine,
    peers: Option<&FxHashMap<[u8; 32], Arc<TailscalePeerMeta>>>,
    from: SocketAddr,
    msg: &[u8],
    now_ns: u64,
) -> Vec<(SocketAddr, Vec<u8>)> {
    process_inbound_handshake_inner(engine, Some(from), msg, now_ns)
        .into_iter()
        .filter_map(|(pk, dst, payload)| {
            if let (Some(peer_pk), Some(map)) = (pk, peers)
                && let Some(meta) = map.get(&peer_pk)
            {
                meta.direct_failed.store(false, Ordering::Release);
            }
            dst.map(|d| (d, payload))
        })
        .collect()
}

/// Process one direct-UDP inbound WireGuard handshake/cookie frame and return
/// `(dst, payload)` replies.
pub(super) fn process_inbound_handshake_msg(
    engine: &WgEngine,
    from: SocketAddr,
    msg: &[u8],
    now_ns: u64,
) -> Vec<(SocketAddr, Vec<u8>)> {
    process_inbound_handshake_msg_with_peers(engine, None, from, msg, now_ns)
}

/// Process one DERP-relayed inbound WireGuard handshake/cookie frame without
/// overwriting `live_endpoint` and return `(peer_pubkey, payload)` replies to
/// enqueue onto `derp_egress` (#19619).
pub(super) fn process_inbound_derp_handshake_msg(
    engine: &WgEngine,
    fallback_peer_pubkey: Option<[u8; 32]>,
    msg: &[u8],
    now_ns: u64,
) -> Vec<([u8; 32], Vec<u8>)> {
    process_inbound_handshake_inner(engine, None, msg, now_ns)
        .into_iter()
        .filter_map(|(pk, _, payload)| pk.or(fallback_peer_pubkey).map(|p| (p, payload)))
        .collect()
}

/// Drain up to `MAX_INBOUND_DRAIN_PER_TICK` queued inbound handshakes, adopt
/// worker-observed roaming endpoints, run `expire_sessions` + per-peer
/// `timer_pass_for_peer` + handshake attempt state machine (supporting BOTH
/// direct-UDP and DERP-only/DERP-fallback peers), and return all direct-UDP
/// `(dst, payload)` datagrams to transmit.
pub(super) fn drive_handshake_tick_with_derp(
    engine: &WgEngine,
    shared: &TailscaleHandshakeShared,
    peers: Option<&FxHashMap<[u8; 32], Arc<TailscalePeerMeta>>>,
    punt_queue: Option<&DiscoPriorityPuntQueue>,
    stop: Option<&AtomicBool>,
    now_ns: u64,
) -> Vec<(SocketAddr, Vec<u8>)> {
    drive_handshake_tick_with_derp_and_families(
        engine,
        shared,
        peers,
        punt_queue,
        stop,
        now_ns,
        (true, true),
    )
}

fn drive_handshake_tick_with_derp_and_families(
    engine: &WgEngine,
    shared: &TailscaleHandshakeShared,
    peers: Option<&FxHashMap<[u8; 32], Arc<TailscalePeerMeta>>>,
    punt_queue: Option<&DiscoPriorityPuntQueue>,
    stop: Option<&AtomicBool>,
    now_ns: u64,
    (has_sock4, has_sock6): (bool, bool),
) -> Vec<(SocketAddr, Vec<u8>)> {
    let mut outbound = Vec::new();

    // 1. Drain a bounded batch of queued inbound handshake frames per tick.
    for _ in 0..MAX_INBOUND_DRAIN_PER_TICK {
        if stop.is_some_and(|s| s.load(Ordering::Acquire)) {
            return outbound;
        }
        let next = shared
            .inbox
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .pop_front();
        let Some(slot) = next else {
            break;
        };
        let len = (slot.len as usize).min(MAX_HANDSHAKE_FRAME_BYTES);
        outbound.extend(process_inbound_handshake_msg_with_peers(
            engine,
            peers,
            slot.from,
            &slot.data[..len],
            now_ns,
        ));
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

    for (peer_pubkey, mut effective_endpoint) in peer_eps {
        if stop.is_some_and(|s| s.load(Ordering::Acquire)) {
            break;
        }
        // Adopt any authenticated worker-observed roaming endpoint (#19608).
        let peer_meta = peers.and_then(|map| map.get(&peer_pubkey));
        if let Some(obs) = engine.take_worker_observed_endpoint(&peer_pubkey) {
            engine.adopt_live_endpoint(&peer_pubkey, obs);
            effective_endpoint = Some(obs);
            if let Some(meta) = peer_meta {
                meta.direct_failed.store(false, Ordering::Release);
            }
        }

        let derp_region = peer_meta.map(|p| p.derp_region).unwrap_or(0);
        let direct_failed = peer_meta.is_some_and(|p| p.direct_failed.load(Ordering::Acquire));
        let derp_available = derp_region > 0 && punt_queue.is_some();
        // #20023: never count/send a direct handshake for a family with no bound socket.
        let direct_sock_ok = effective_endpoint.is_some_and(|ep| match ep {
            SocketAddr::V4(_) => has_sock4,
            SocketAddr::V6(_) => has_sock6,
        });
        let direct_endpoint = if direct_sock_ok {
            effective_endpoint
        } else {
            None
        };
        let mut use_derp = derp_available && (direct_endpoint.is_none() || direct_failed);
        let has_path = direct_endpoint.is_some() || derp_available;

        let actions = engine.timer_pass_for_peer(&peer_pubkey, now_ns, has_path);

        // Check existing attempt for completion or 90s give-up.
        let mut gave_up = false;
        if let Some(att) = attempts.get(&peer_pubkey) {
            let current = engine.current_session_local_index(&peer_pubkey);
            if current.is_some() && current != att.baseline_session {
                attempts.remove(&peer_pubkey);
            } else if now_ns.saturating_sub(att.started_ns) >= REKEY_ATTEMPT_TIME_NS {
                if effective_endpoint.is_some() && derp_available && !direct_failed {
                    if let Some(meta) = peer_meta {
                        meta.direct_failed.store(true, Ordering::Release);
                    }
                    use_derp = true;
                }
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
                    let mut send_via_derp = use_derp;
                    if !send_via_derp && effective_endpoint.is_some() {
                        att.direct_retries = att.direct_retries.saturating_add(1);
                        if derp_available && att.direct_retries >= DIRECT_HANDSHAKE_FALLBACK_RETRIES
                        {
                            if let Some(meta) = peer_meta {
                                meta.direct_failed.store(true, Ordering::Release);
                            }
                            use_derp = true;
                            send_via_derp = true;
                        }
                    }
                    if has_path
                        && engine
                            .create_initiation(&peer_pubkey, &mut init_buf)
                            .is_ok()
                    {
                        if send_via_derp {
                            if let Some(pq) = punt_queue
                                && pq
                                    .enqueue_derp_egress_fallback(&peer_pubkey, &init_buf)
                                    .is_ok()
                            {
                                engine.note_handshake_sent(&peer_pubkey, now_ns);
                            }
                        } else if let Some(ep) = direct_endpoint {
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
                if should_initiate && has_path {
                    engine.clear_t7_arm(&peer_pubkey);
                    let baseline = engine.current_session_local_index(&peer_pubkey);
                    if engine
                        .create_initiation(&peer_pubkey, &mut init_buf)
                        .is_ok()
                    {
                        let mut queued = false;
                        if use_derp {
                            if let Some(pq) = punt_queue
                                && pq
                                    .enqueue_derp_egress_fallback(&peer_pubkey, &init_buf)
                                    .is_ok()
                            {
                                queued = true;
                            }
                        } else if let Some(ep) = direct_endpoint {
                            outbound.push((ep, init_buf.to_vec()));
                            queued = true;
                        }
                        if queued {
                            engine.note_handshake_sent(&peer_pubkey, now_ns);
                            attempts.insert(
                                peer_pubkey,
                                TailscaleHandshakeAttempt {
                                    started_ns: now_ns,
                                    last_tx_ns: now_ns,
                                    baseline_session: baseline,
                                    direct_retries: 0,
                                },
                            );
                        }
                    }
                }
            }
        }

        if let Some(ka_kind) = actions.send_keepalive
            && has_path
        {
            match engine.create_keepalive(&peer_pubkey, &mut ka_buf) {
                Ok(outcome) => {
                    engine.note_encap_sent(&peer_pubkey, outcome);
                    if matches!(ka_kind, KeepaliveKind::Persistent) {
                        engine.note_t8_attempt(&peer_pubkey, now_ns);
                    }
                    let slice = &ka_buf[..outcome.len];
                    if use_derp {
                        if let Some(pq) = punt_queue {
                            let _ = pq.enqueue_derp_egress_fallback(&peer_pubkey, slice);
                        }
                    } else if let Some(ep) = direct_endpoint {
                        outbound.push((ep, slice.to_vec()));
                    }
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

    outbound
}

/// Test-friendly helper that drives a single tick without DERP fallback.
#[cfg(test)]
pub(super) fn drive_handshake_tick_for_engine(
    engine: &WgEngine,
    shared: &TailscaleHandshakeShared,
    now_ns: u64,
) -> Vec<(SocketAddr, Vec<u8>)> {
    drive_handshake_tick_with_derp(engine, shared, None, None, None, now_ns)
}

/// Dual-stack outer UDP control sockets (`SO_REUSEADDR` + `SO_REUSEPORT`).
pub(super) struct TailscaleControlSockets {
    pub(super) sock4: Option<UdpSocket>,
    pub(super) sock6: Option<UdpSocket>,
}

impl TailscaleControlSockets {
    pub(super) fn send_to(&self, payload: &[u8], dst: SocketAddr) -> bool {
        match dst {
            SocketAddr::V4(_) => self
                .sock4
                .as_ref()
                .is_some_and(|s| s.send_to(payload, dst).is_ok()),
            SocketAddr::V6(_) => self
                .sock6
                .as_ref()
                .is_some_and(|s| s.send_to(payload, dst).is_ok()),
        }
    }
}

/// #20093: map a Junos routing-instance name to its kernel VRF master device
/// using the canonical unconditional `vrf-` prefix rule (`pkg/routing/vrf.go`:
/// `VRFDeviceName`). An instance literally named `"vrf-cust"` resolves to
/// `"vrf-vrf-cust"`, never `"vrf-cust"`. Empty / `"main"` / `"default"` map to
/// `None` (default routing table).
pub(super) fn tailscale_vrf_bind_device(routing_instance: &str) -> Option<String> {
    if routing_instance.is_empty() || routing_instance == "main" || routing_instance == "default" {
        None
    } else {
        Some(format!("vrf-{routing_instance}"))
    }
}

/// Bind a non-blocking UDP socket with `SO_REUSEADDR` + `SO_REUSEPORT` (plus
/// `IPV6_V6ONLY = 1` for IPv6 and fail-closed `SO_BINDTODEVICE` when a VRF
/// routing-instance is configured, `#20093`) via the shared `wg_control::sock`
/// boundary.
fn bind_reuseport_udp(addr: SocketAddr, vrf_dev: Option<&str>) -> std::io::Result<UdpSocket> {
    crate::afxdp::coordinator::bind_tailscale_reuseport_udp(addr, vrf_dev)
}

fn bind_family_control_udp(
    explicit: Option<IpAddr>,
    unspecified: IpAddr,
    listen_port: u16,
    vrf_dev: Option<&str>,
) -> Option<UdpSocket> {
    let err = if let Some(ip) = explicit {
        match bind_reuseport_udp(SocketAddr::new(ip, listen_port), vrf_dev) {
            Ok(sock) => return Some(sock),
            Err(err)
                if vrf_dev.is_some()
                    && matches!(err.raw_os_error(), Some(libc::ENODEV | libc::EPERM)) =>
            {
                err
            }
            Err(_) => match bind_reuseport_udp(SocketAddr::new(unspecified, listen_port), vrf_dev) {
                Ok(sock) => return Some(sock),
                Err(err) => err,
            },
        }
    } else {
        match bind_reuseport_udp(SocketAddr::new(unspecified, listen_port), vrf_dev) {
            Ok(sock) => return Some(sock),
            Err(err) => err,
        }
    };
    eprintln!(
        "tailscale-wg-ctrl: fail-closed UDP bind failed (addr={}, port={}, vrf={:?}): {}",
        explicit.unwrap_or(unspecified),
        listen_port,
        vrf_dev,
        err
    );
    None
}

/// Bind dual-stack IPv4 and IPv6 outer UDP control sockets on `listen_port` with
/// `SO_REUSEADDR` + `SO_REUSEPORT` (NEVER silently falling back to `:0` when
/// `listen_port > 0`, #19608/#19617/#19618, and NEVER silently dropping VRF
/// binding into the default VRF on `ENODEV`/`EPERM`, #20093). Each family binds
/// independently (explicit address or wildcard) so pinning one family never
/// disables the other (#20023).
pub(super) fn bind_tailscale_control_udp(
    listen_port: u16,
    transport_addr: Option<Ipv4Addr>,
    transport_addr6: Option<Ipv6Addr>,
    routing_instance: &str,
) -> TailscaleControlSockets {
    let vrf_name = tailscale_vrf_bind_device(routing_instance);
    let vrf_dev = vrf_name.as_deref();

    let sock4 = bind_family_control_udp(
        transport_addr.map(IpAddr::V4),
        IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        listen_port,
        vrf_dev,
    );
    let sock6 = bind_family_control_udp(
        transport_addr6.map(IpAddr::V6),
        IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        listen_port,
        vrf_dev,
    );

    TailscaleControlSockets { sock4, sock6 }
}

#[expect(
    clippy::too_many_arguments,
    reason = "control socket drain context"
)]
fn drain_control_socket(
    sock: &UdpSocket,
    sockets: &TailscaleControlSockets,
    engine: &WgEngine,
    peers: &FxHashMap<[u8; 32], Arc<TailscalePeerMeta>>,
    punt_queue: &DiscoPriorityPuntQueue,
    listen_port: u16,
    rx_buf: &mut [u8; 2048],
    stop: &AtomicBool,
) {
    const WG_KEEPALIVE_LEN: usize = WG_DATA_HEADER_LEN + POLY1305_TAG_LEN;
    for _ in 0..MAX_INBOUND_DRAIN_PER_TICK {
        if stop.load(Ordering::Acquire) {
            break;
        }
        let (n, from) = match sock.recv_from(rx_buf) {
            Ok(pair) => pair,
            Err(_) => break,
        };
        let pkt = &rx_buf[..n];
        let class = classify_tailscale_payload(pkt);
        match class {
            TailscaleDatagramClass::WgHandshake if is_valid_wg_handshake_frame(pkt) => {
                let replies = process_inbound_handshake_msg_with_peers(
                    engine,
                    Some(peers),
                    from,
                    pkt,
                    monotonic_nanos(),
                );
                for (dst, payload) in replies {
                    let _ = sockets.send_to(&payload, dst);
                }
            }
            TailscaleDatagramClass::WgTransportData if pkt.len() == WG_KEEPALIVE_LEN => {
                // Only decap 32-byte empty WireGuard confirmation keepalives on
                // the control UDP socket so responder `next -> current` promotion
                // works without ever decrypting & discarding real user data (#19608).
                // An authenticated direct keepalive also proves direct reachability (#19968).
                let mut tmp = [0u8; 64];
                if let Err(crate::afxdp::wg::engine::DecapError::Keepalive(pk)) =
                    engine.try_decap(pkt, &mut tmp)
                {
                    if let Some(meta) = peers.get(&pk) {
                        meta.direct_failed.store(false, Ordering::Release);
                    }
                    engine.note_worker_observed_endpoint(&pk, from);
                }
            }
            TailscaleDatagramClass::Disco | TailscaleDatagramClass::Stun => {
                let dst_ip = sock
                    .local_addr()
                    .map(|a| a.ip())
                    .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
                let dst_port = sock.local_addr().map(|a| a.port()).unwrap_or(listen_port);
                let _ =
                    punt_queue.enqueue_slice(from.ip(), from.port(), dst_ip, dst_port, class, pkt);
            }
            _ => {}
        }
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "supervised control thread state handles"
)]
pub(super) fn spawn_tailscale_control_thread(
    bind_key: TailscaleBindKey,
    claim: Arc<ArcSwapOption<TailscaleClaimConfig>>,
    wg_engine: Arc<ArcSwapOption<WgEngine>>,
    peers: Arc<ArcSwap<FxHashMap<[u8; 32], Arc<TailscalePeerMeta>>>>,
    ha_rg_runtime: Arc<EpochArcSwap<BTreeMap<i32, HAGroupRuntime>>>,
    standalone_ha_active: Arc<AtomicBool>,
    punt_queue: Arc<DiscoPriorityPuntQueue>,
    shared: Arc<TailscaleHandshakeShared>,
) -> TailscaleControlThreadHandle {
    let stop = Arc::new(AtomicBool::new(false));
    let stop_clone = Arc::clone(&stop);
    let key_clone = bind_key.clone();
    let join = std::thread::Builder::new()
        .name("tailscale-wg-ctrl".into())
        .spawn(move || {
            let (listen_port, transport_addr, transport_addr6, routing_instance) = key_clone;
            let sockets = bind_tailscale_control_udp(
                listen_port,
                transport_addr,
                transport_addr6,
                &routing_instance,
            );
            let mut rx_buf = [0u8; 2048];
            let mut last_seq = shared.wake_seq.load(Ordering::Acquire);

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
                        let peers_guard = peers.load();
                        if let Some(ref s4) = sockets.sock4 {
                            drain_control_socket(
                                s4,
                                &sockets,
                                engine,
                                peers_guard.as_ref(),
                                &punt_queue,
                                listen_port,
                                &mut rx_buf,
                                &stop_clone,
                            );
                        }
                        if let Some(ref s6) = sockets.sock6 {
                            drain_control_socket(
                                s6,
                                &sockets,
                                engine,
                                peers_guard.as_ref(),
                                &punt_queue,
                                listen_port,
                                &mut rx_buf,
                                &stop_clone,
                            );
                        }

                        // Drive queued AF_XDP inbound handshakes + initiation/rekey timers.
                        let outbound = drive_handshake_tick_with_derp_and_families(
                            engine,
                            &shared,
                            Some(peers_guard.as_ref()),
                            Some(&punt_queue),
                            Some(&stop_clone),
                            monotonic_nanos(),
                            (sockets.sock4.is_some(), sockets.sock6.is_some()),
                        );
                        for (dst, payload) in outbound {
                            let _ = sockets.send_to(&payload, dst);
                        }
                    }
                }

                // Wait on condvar up to CONTROL_POLL_INTERVAL (wakes immediately on stop/notify).
                let guard = shared.wake_mu.lock().unwrap_or_else(|e| e.into_inner());
                let cur_seq = shared.wake_seq.load(Ordering::Acquire);
                if stop_clone.load(Ordering::Acquire) {
                    break;
                }
                if cur_seq == last_seq {
                    let (_g, _) = shared
                        .wake_cv
                        .wait_timeout(guard, CONTROL_POLL_INTERVAL)
                        .unwrap_or_else(|e| e.into_inner());
                    last_seq = shared.wake_seq.load(Ordering::Acquire);
                } else {
                    last_seq = cur_seq;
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

/// #20021: DERP-decapped Tailscale inner packet queued through the shared
/// per-worker ingress queue (distinct from `WgUncoveredDescriptor` so no real
/// WireGuard `tunnel_endpoint_id` in `1..=65535` can ever collide).
#[derive(Debug)]
pub(in crate::afxdp) struct TailscaleDerpDescriptor {
    pub(in crate::afxdp) claim_generation: u64,
    pub(in crate::afxdp) logical_ifindex: i32,
    pub(in crate::afxdp) interface_name: String,
    pub(in crate::afxdp) peer_pubkey: [u8; 32],
    pub(in crate::afxdp) inner: Vec<u8>,
    pub(in crate::afxdp) config_generation: u64,
    pub(in crate::afxdp) fib_generation: u32,
}

impl super::TailscaleRuntime {
    /// Inject an inbound DERP-relayed WireGuard handshake or encrypted transport
    /// payload delivered by the Go controller's `DERPRecvHandler` (#19619).
    pub(crate) fn inject_derp_payload(
        &self,
        req: &crate::protocol::TailscaleDerpInjectRequest,
    ) -> Result<crate::protocol::TailscaleStatusWire, String> {
        let claim_guard = self.claim.load();
        let Some(claim) = claim_guard.as_ref() else {
            return Err("tailscale_inject_derp: no Tailscale interface claimed".into());
        };
        if !self.is_ha_active_for(claim) {
            self.standby_counters
                .ha_standby_drops
                .fetch_add(1, Ordering::Relaxed);
            return Err("tailscale_inject_derp: HA standby".into());
        }
        let engine_guard = self.wg_engine.load();
        let Some(engine) = engine_guard.as_ref() else {
            return Err("tailscale_inject_derp: no WgEngine initialized".into());
        };
        let payload =
            super::punt::decode_hex_bytes(&req.payload_hex, super::punt::MAX_PUNT_PAYLOAD_BYTES)
                .map_err(|e| format!("tailscale_inject_derp: invalid payload_hex: {e}"))?;
        let from_pub = if req.from_pub_hex.is_empty() {
            None
        } else {
            Some(
                super::punt::decode_hex_32(&req.from_pub_hex)
                    .map_err(|e| format!("tailscale_inject_derp: invalid from_pub_hex: {e}"))?,
            )
        };
        if is_valid_wg_handshake_frame(&payload) {
            let replies =
                process_inbound_derp_handshake_msg(engine, from_pub, &payload, monotonic_nanos());
            for (pk, reply) in replies {
                // #19968: a session negotiated over DERP routes TX via DERP
                // until authenticated direct UDP RX proves direct reachability.
                self.mark_peer_direct_failed(&pk);
                let _ = self.punt_queue.enqueue_derp_egress_fallback(&pk, &reply);
            }
            return Ok(self.status_summary());
        }
        if classify_tailscale_payload(&payload) == TailscaleDatagramClass::WgTransportData {
            let mut decapped = [0u8; super::punt::MAX_PUNT_PAYLOAD_BYTES];
            match engine.try_decap(&payload, &mut decapped) {
                Ok(outcome) => {
                    let Some(inner) = decapped.get(..outcome.len) else {
                        self.rx_counters
                            .wg_fastpath_drops
                            .fetch_add(1, Ordering::Relaxed);
                        return Ok(self.status_summary());
                    };
                    let (inner_family, _) = match inner.first().map(|b| b >> 4) {
                        Some(4) => (libc::AF_INET as u8, 0x0800u16),
                        Some(6) => (libc::AF_INET6 as u8, 0x86ddu16),
                        _ => {
                            self.rx_counters
                                .wg_fastpath_drops
                                .fetch_add(1, Ordering::Relaxed);
                            return Ok(self.status_summary());
                        }
                    };
                    let Some(inner_len) =
                        crate::afxdp::frame::packet_trimmed_len(inner, inner_family)
                    else {
                        self.rx_counters
                            .wg_fastpath_drops
                            .fetch_add(1, Ordering::Relaxed);
                        return Ok(self.status_summary());
                    };
                    let Some(inner) = inner.get(..inner_len) else {
                        self.rx_counters
                            .wg_fastpath_drops
                            .fetch_add(1, Ordering::Relaxed);
                        return Ok(self.status_summary());
                    };
                    let Some((protocol, rel_l4_offset, _payload_offset)) =
                        crate::afxdp::frame::parse_inner_protocol_and_offsets(inner, inner_family)
                    else {
                        self.rx_counters
                            .wg_fastpath_drops
                            .fetch_add(1, Ordering::Relaxed);
                        return Ok(self.status_summary());
                    };

                    // Enforce Tailnet ACL (PacketFilter) on DERP-decapped inner packets (#19966).
                    if !self
                        .packet_filter
                        .load()
                        .allows(inner, inner_family, protocol, rel_l4_offset)
                    {
                        self.rx_counters
                            .wg_fastpath_drops
                            .fetch_add(1, Ordering::Relaxed);
                        return Ok(self.status_summary());
                    }

                    // Route authenticated plaintext through the shared `#10597`
                    // worker logical-ingress queue instead of discarding it (#20021).
                    // RX packet/byte counters are credited in `build_derp_injected_packet`
                    // ONLY when worker delivery succeeds (never on stale/drop).
                    let queues = self.wg_uncovered_queues.load();
                    let flow_hash =
                        crate::afxdp::wg_uncovered_forward::wg_uncovered_flow_hash(inner);
                    let Some((_worker_id, queue)) =
                        crate::afxdp::wg_uncovered_forward::steer_uncovered_queue(
                            &queues, flow_hash,
                        )
                    else {
                        self.rx_counters
                            .wg_fastpath_drops
                            .fetch_add(1, Ordering::Relaxed);
                        return Ok(self.status_summary());
                    };
                    let (config_generation, fib_generation) = self
                        .runtime_view
                        .as_ref()
                        .map(|rv| {
                            let v = rv.load().validation();
                            (v.config_generation, v.fib_generation)
                        })
                        .unwrap_or((0, 0));
                    let desc = TailscaleDerpDescriptor {
                        claim_generation: self.claim_generation.load(Ordering::Acquire),
                        logical_ifindex: claim.logical_ifindex,
                        interface_name: claim.interface.clone(),
                        peer_pubkey: outcome.peer_pubkey,
                        inner: inner.to_vec(),
                        config_generation,
                        fib_generation,
                    };
                    if queue.try_enqueue_tailscale_derp(desc).is_err() {
                        self.rx_counters
                            .wg_fastpath_drops
                            .fetch_add(1, Ordering::Relaxed);
                    }
                }
                Err(crate::afxdp::wg::engine::DecapError::Keepalive(_)) => {
                    // Validated 0-byte WireGuard confirmation keepalive promoted
                    // responder `next -> current`; not a drop.
                }
                Err(_) => {
                    self.rx_counters
                        .wg_fastpath_drops
                        .fetch_add(1, Ordering::Relaxed);
                }
            }
        }
        Ok(self.status_summary())
    }

    /// Worker-side builder for DERP-decapped Tailscale inner packets queued
    /// via `inject_derp_payload` (#20021). Revalidates claim generation,
    /// `#7167` config/FIB generation, HA state, logical ifindex, zone, and
    /// Tailnet ACL before building the synthetic Ethernet logical-ingress
    /// packet for full worker transit/local policy/NAT/session adjudication.
    pub(in crate::afxdp) fn build_derp_injected_packet(
        &self,
        descriptor: &TailscaleDerpDescriptor,
        forwarding: &crate::afxdp::ForwardingState,
        validation: crate::afxdp::ValidationState,
        rx_queue_index: u32,
    ) -> Option<(Vec<u8>, crate::afxdp::UserspaceDpMeta)> {
        if descriptor.claim_generation != self.claim_generation.load(Ordering::Acquire) {
            crate::afxdp::wg_uncovered_forward::WG_UNCOVERED_STALE_TOTAL
                .fetch_add(1, Ordering::Relaxed);
            self.rx_counters
                .wg_fastpath_drops
                .fetch_add(1, Ordering::Relaxed);
            return None;
        }
        if (self.runtime_view.is_some()
            || descriptor.config_generation != 0
            || descriptor.fib_generation != 0)
            && (descriptor.config_generation != validation.config_generation
                || descriptor.fib_generation != validation.fib_generation)
        {
            crate::afxdp::wg_uncovered_forward::WG_UNCOVERED_STALE_TOTAL
                .fetch_add(1, Ordering::Relaxed);
            self.rx_counters
                .wg_fastpath_drops
                .fetch_add(1, Ordering::Relaxed);
            return None;
        }
        let Some(claim) = self.claim_snapshot() else {
            crate::afxdp::wg_uncovered_forward::WG_UNCOVERED_STALE_TOTAL
                .fetch_add(1, Ordering::Relaxed);
            self.rx_counters
                .wg_fastpath_drops
                .fetch_add(1, Ordering::Relaxed);
            return None;
        };
        if !self.is_ha_active_for(&claim) || claim.interface != descriptor.interface_name {
            crate::afxdp::wg_uncovered_forward::WG_UNCOVERED_STALE_TOTAL
                .fetch_add(1, Ordering::Relaxed);
            self.rx_counters
                .wg_fastpath_drops
                .fetch_add(1, Ordering::Relaxed);
            return None;
        }
        let Some(logical_ifindex) = super::resolve_tailscale_logical_ifindex(&claim, forwarding)
        else {
            crate::afxdp::wg_uncovered_forward::WG_UNCOVERED_STALE_TOTAL
                .fetch_add(1, Ordering::Relaxed);
            self.rx_counters
                .wg_fastpath_drops
                .fetch_add(1, Ordering::Relaxed);
            return None;
        };
        // Fail closed unless `logical_ifindex` is bound to a non-zero security
        // zone in `forwarding.ifindex_to_zone_id` (the exact map `poll_descriptor`
        // consults for non-fabric ingress): never admit zone-0 DERP packets into
        // policy (#20021).
        let Some(zone_id) = forwarding
            .ifindex_to_zone_id
            .get(&logical_ifindex)
            .copied()
            .filter(|&z| z != 0)
        else {
            self.rx_counters
                .wg_fastpath_drops
                .fetch_add(1, Ordering::Relaxed);
            return None;
        };
        let (inner_family, inner_eth_proto) = match descriptor.inner.first().map(|b| b >> 4) {
            Some(4) => (libc::AF_INET as u8, 0x0800u16),
            Some(6) => (libc::AF_INET6 as u8, 0x86ddu16),
            _ => {
                crate::afxdp::wg_uncovered_forward::WG_UNCOVERED_MALFORMED_TOTAL
                    .fetch_add(1, Ordering::Relaxed);
                self.rx_counters
                    .wg_fastpath_drops
                    .fetch_add(1, Ordering::Relaxed);
                return None;
            }
        };
        let Some(inner_len) =
            crate::afxdp::frame::packet_trimmed_len(&descriptor.inner, inner_family)
        else {
            crate::afxdp::wg_uncovered_forward::WG_UNCOVERED_MALFORMED_TOTAL
                .fetch_add(1, Ordering::Relaxed);
            self.rx_counters
                .wg_fastpath_drops
                .fetch_add(1, Ordering::Relaxed);
            return None;
        };
        let Some(inner) = descriptor.inner.get(..inner_len) else {
            crate::afxdp::wg_uncovered_forward::WG_UNCOVERED_MALFORMED_TOTAL
                .fetch_add(1, Ordering::Relaxed);
            self.rx_counters
                .wg_fastpath_drops
                .fetch_add(1, Ordering::Relaxed);
            return None;
        };
        let Some((protocol, rel_l4_offset, payload_offset)) =
            crate::afxdp::frame::parse_inner_protocol_and_offsets(inner, inner_family)
        else {
            crate::afxdp::wg_uncovered_forward::WG_UNCOVERED_MALFORMED_TOTAL
                .fetch_add(1, Ordering::Relaxed);
            self.rx_counters
                .wg_fastpath_drops
                .fetch_add(1, Ordering::Relaxed);
            return None;
        };
        if !self
            .packet_filter
            .load()
            .allows(inner, inner_family, protocol, rel_l4_offset)
        {
            self.rx_counters
                .wg_fastpath_drops
                .fetch_add(1, Ordering::Relaxed);
            return None;
        }
        let Some((packet, mut inner_meta)) =
            crate::afxdp::logical_ingress::build_logical_ingress_ethernet_packet(
                forwarding,
                &crate::afxdp::logical_ingress::LogicalIngressParams {
                    inner_packet: inner,
                    inner_family,
                    inner_eth_proto,
                    protocol,
                    rel_l4_offset,
                    payload_offset,
                    logical_ifindex,
                    outer_ecn: None,
                    ecn_illegal_drops: &crate::afxdp::gre::WG_DECAP_ECN_ILLEGAL_DROPS,
                    meta_flags: crate::afxdp::icmp::TUNNEL_DECAP_INGRESS_FLAG
                        | crate::afxdp::wg_uncovered_forward::TAILSCALE_DERP_INGRESS_FLAG,
                    rx_queue_index,
                    config_generation: validation.config_generation,
                    fib_generation: validation.fib_generation,
                },
            )
        else {
            self.rx_counters
                .wg_fastpath_drops
                .fetch_add(1, Ordering::Relaxed);
            return None;
        };
        if inner_meta.ingress_zone == 0 {
            inner_meta.ingress_zone = zone_id;
        }
        self.rx_counters
            .wg_fastpath_rx_packets
            .fetch_add(1, Ordering::Relaxed);
        self.rx_counters
            .wg_fastpath_rx_bytes
            .fetch_add(inner.len() as u64, Ordering::Relaxed);
        self.bump_peer_rx(&descriptor.peer_pubkey);
        Some((packet, inner_meta))
    }
}
