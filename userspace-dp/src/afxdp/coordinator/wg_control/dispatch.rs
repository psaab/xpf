//! WG control-thread inbound dispatch + TUN-read encap: the type-byte
//! dispatch (handshake consume, cookie challenge/consume, transport
//! decap → TUN write), the auth-before-roam `InboundOutcome`
//! contract, and the cryptokey-routed encap-and-send egress helper.

use super::super::*;
use super::mtu::{wg_inner_budget, wg_inner_fits_outer_mtu};
use super::sock::wg_send_to;
use crate::afxdp::wg::counters::WgCounters;
use std::net::{IpAddr, SocketAddr, UdpSocket};

/// One inbound datagram's disposition. Handshake completions must be
/// handled INLINE at this site — before the same iteration's TUN
/// burst — so the attempt machine's later pass cannot erase legitimate
/// post-completion state (plan v9, Codex r5/r6 ordering traces).
pub(in crate::afxdp) enum InboundOutcome {
    /// Failed authentication / cookie / unknown type — no endpoint
    /// learning, no stamps.
    Unauthenticated,
    /// Authenticated transport record (data or keepalive), or an
    /// authenticated msg1 whose Type-2 response send failed (#13665:
    /// endpoint learning retained, completion NOT reported). Carries the
    /// peer that owned the session (#1434: endpoint roaming is
    /// per-peer — we learn THIS peer's endpoint from `from`).
    Authenticated([u8; 32]),
    /// Valid msg2 consumed — initiator-side handshake completion (carries
    /// the responding peer).
    CompletedInitiator([u8; 32]),
    /// Valid msg1 consumed + msg2 sent — responder-side completion
    /// (carries the initiating peer).
    CompletedResponder([u8; 32]),
}

impl InboundOutcome {
    pub(in crate::afxdp) fn authenticated(&self) -> bool {
        !matches!(self, InboundOutcome::Unauthenticated)
    }

    /// The authenticated peer's pubkey, if any (#1434 per-peer endpoint
    /// learning).
    pub(in crate::afxdp) fn peer(&self) -> Option<[u8; 32]> {
        match self {
            InboundOutcome::Unauthenticated => None,
            InboundOutcome::Authenticated(pk)
            | InboundOutcome::CompletedInitiator(pk)
            | InboundOutcome::CompletedResponder(pk) => Some(*pk),
        }
    }
}

/// #19237: verify that an inbound datagram's local destination IP (from
/// `IP_PKTINFO` / `IPV6_PKTINFO`) matches the tunnel's configured `outer_source`
/// when both are present and share the same address family. Cross-family
/// packets remain admitted (matching `wg/decap.rs` pass-1 fallback #10686 /
/// #15123), and unspecified sources (`None`) stay wildcard.
#[inline]
pub(super) fn wg_inbound_local_dst_matches(
    outer_source: Option<IpAddr>,
    local_dst: Option<IpAddr>,
) -> bool {
    let canonical_dst = local_dst.map(|dst| match dst {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        other => other,
    });
    let (Some(src), Some(dst)) = (
        outer_source.and_then(crate::afxdp::wg::canonical_wg_outer_source),
        canonical_dst,
    ) else {
        return true;
    };
    if src.is_ipv4() != dst.is_ipv4() {
        return true;
    }
    src == dst
}

/// #19812: maximum TUN-read inner IP packets batched into one
/// `WgEngine::try_encap_batch_into` call (one `PeerTable` load, one
/// `peer.current` load, one `now_ns()`, and one `LOCK XADD` nonce batch).
pub(super) const WG_TX_BATCH_MAX: usize = 8;

/// Dispatch one inbound WG datagram on its type byte. The returned
/// `InboundOutcome` tells the caller (a) whether the datagram
/// cryptographically AUTHENTICATED — gating endpoint-learning so a
/// spoofed source cannot redirect egress (Codex r3 MAJOR) — and (b)
/// whether it COMPLETED a handshake, which the caller must handle
/// inline (edge drain + post-msg2 keepalive) before this iteration's
/// TUN burst (plan v9 completion-site ordering). Type-3 (cookie),
/// unknown types, and failed authentication are `Unauthenticated`.
///
/// #19812: Type-4 transport records decrypt zero-copy in-place inside
/// `datagram` via `WgEngine::try_decap_in_place`.
#[expect(
    clippy::too_many_arguments,
    reason = "#17200: wide dataplane signature; census in docs/log/17200.md"
)]
pub(in crate::afxdp) fn dispatch_inbound(
    engine: &crate::afxdp::wg::WgEngine,
    socket: &UdpSocket,
    socket_is_v6: bool,
    outer_source: Option<IpAddr>,
    _tun: &mut std::fs::File,
    datagram: &mut [u8],
    from: SocketAddr,
    outer_ecn: Option<u8>,
    local_dst: Option<IpAddr>,
    response_buf: &mut [u8],
    tunnel_name: &str,
    recent_exceptions: &Arc<Mutex<ExceptionEventRing>>,
    kernel_transport: crate::afxdp::types::WgKernelTransport,
    // #9594: the interface the kernel received this datagram on, and the posture
    // that places it relative to the XDP shim's adjudicated ingress set.
    ingress_ifindex: Option<u32>,
    kernel_path_view: &dyn super::kernel_path::WgKernelPathView,
    // #10597: live control-to-worker queue table. Production always passes
    // this handle; an empty table selects the explicit G6a fallback.
    forward_queues: Option<
        &Arc<
            EpochArcSwap<
                BTreeMap<u32, Arc<crate::afxdp::wg_uncovered_forward::WgUncoveredIngressQueue>>,
            >,
        >,
    >,
    tunnel_endpoint_id: u16,
    spawned_logical_ifindex: i32,
    // Attachment state computed from the same forwarding Arc that supplies
    // the advisory generations below. A stale attachment never enqueues.
    tun_origin_attached: bool,
    advisory_config_generation: u64,
    advisory_fib_generation: u32,
) -> InboundOutcome {
    if !wg_inbound_local_dst_matches(outer_source, local_dst) {
        debug_log!(
            "WG[{}]: drop inbound local_dst={:?} != configured outer_source={:?}",
            tunnel_name,
            local_dst,
            outer_source
        );
        return InboundOutcome::Unauthenticated;
    }
    let Some(&wg_type) = datagram.first() else {
        return InboundOutcome::Unauthenticated;
    };
    match wg_type {
        crate::afxdp::wg::WG_TYPE_INITIATION => {
            // #4094 PR-A: responder under-load cookie gate. Before spending
            // a Noise handshake, classify the initiation — under load a
            // valid-MAC1 initiation without a valid MAC2 is answered with a
            // type-3 cookie challenge and dropped (no crypto), defeating a
            // spoofed-source initiation flood. `classify_initiation` writes
            // the cookie into `response_buf` only on the SendCookie arm, so
            // the buffer is free for the response on the Process arm.
            let now = engine.now_ns();
            match engine.classify_initiation(datagram, from, response_buf, now) {
                crate::afxdp::wg::InitiationAction::SendCookie(len) => {
                    // Challenge the real source; DROP the initiation. Not
                    // authenticated for endpoint-learning (a cookie reply is
                    // not proof the source holds the keys).
                    if let Err(e) = wg_send_to(
                        socket,
                        socket_is_v6,
                        &response_buf[..len],
                        from,
                        outer_source,
                        None,
                    ) {
                        WgCounters::bump(&engine.counters().hs_send_errors);
                        record_local_tunnel_exception(
                            recent_exceptions,
                            tunnel_name,
                            format!("wg_cookie_send:{from}:{e}"),
                        );
                    }
                    return InboundOutcome::Unauthenticated;
                }
                crate::afxdp::wg::InitiationAction::Drop => {
                    // Under load, a valid-MAC2 source admission or the
                    // cookie-reply budget may be exhausted — drop silently.
                    // The relevant counter was recorded by the classifier.
                    return InboundOutcome::Unauthenticated;
                }
                crate::afxdp::wg::InitiationAction::Process => {}
            }
            match engine.consume_initiation_create_response(datagram, response_buf) {
                Ok((peer_pubkey, _local_index)) => {
                    let len = crate::afxdp::wg::WG_MSG_RESPONSE_LEN;
                    // #1865: the response send error was silently
                    // discarded (`let _ =`) — the responder mirror of
                    // the #1736 initiator-EINVAL class. Count + record.
                    match wg_send_to(
                        socket,
                        socket_is_v6,
                        &response_buf[..len],
                        from,
                        outer_source,
                        None,
                    ) {
                        Ok(_) => {
                            // #1888 S5: msg2 on the wire is an
                            // authenticated SEND.
                            engine.note_handshake_sent(&peer_pubkey, monotonic_nanos());
                            InboundOutcome::CompletedResponder(peer_pubkey)
                        }
                        Err(e) => {
                            WgCounters::bump(&engine.counters().hs_send_errors);
                            record_local_tunnel_exception(
                                recent_exceptions,
                                tunnel_name,
                                format!("wg_response_send:{from}:{e}"),
                            );
                            // #13665: msg2 never left the host, so this is
                            // NOT a responder completion — reporting
                            // CompletedResponder would make the caller drain
                            // this peer's rekey/handshake request edges for
                            // a response the peer can never confirm. The
                            // msg1 did authenticate, so degrade to
                            // Authenticated (endpoint learning retained);
                            // the armed edges survive and the peer's
                            // retransmitted msg1 drives the retry. The
                            // installed responder session and the consumed
                            // handshake state are left untouched.
                            InboundOutcome::Authenticated(peer_pubkey)
                        }
                    }
                }
                Err(_e) => {
                    debug_log!("WG[{}]: drop initiation reason={:?}", tunnel_name, _e);
                    InboundOutcome::Unauthenticated
                }
            }
        }
        crate::afxdp::wg::WG_TYPE_RESPONSE => match engine.consume_response(datagram) {
            Ok((peer_pubkey, _idx)) => InboundOutcome::CompletedInitiator(peer_pubkey),
            Err(_e) => {
                debug_log!("WG[{}]: drop response reason={:?}", tunnel_name, _e);
                InboundOutcome::Unauthenticated
            }
        },
        crate::afxdp::wg::WG_TYPE_COOKIE => {
            // #4094 PR-B: initiator-side cookie-reply consume. A responder
            // under load answers our valid-MAC1 initiation with a type-3
            // cookie-reply instead of a handshake response; decrypt it and
            // store the cookie so our NEXT initiation to that peer carries a
            // valid MAC2 (completing the handshake under load). NOT
            // authenticated for endpoint-learning: a cookie-reply is
            // XChaCha-sealed under our own public-key-derived key and proves
            // nothing about whether the source holds the peer's keys.
            // consume_cookie_reply counts internally (hs_rx_cookie_consumed
            // on success, hs_rx_cookie_unsupported on a drop).
            if !engine.consume_cookie_reply(datagram, engine.now_ns()) {
                // Reply we could not attribute (no matching in-flight
                // initiation) or could not decrypt (wrong key / bad AAD /
                // tampered).
                debug_log!("WG[{}]: drop cookie (unconsumable)", tunnel_name);
            }
            InboundOutcome::Unauthenticated
        }
        crate::afxdp::wg::WG_TYPE_DATA => {
            // #19812: zero-copy in-place decryption directly inside `datagram`
            // (authenticated unpadded inner IP packet lives at
            // `datagram[WG_DATA_HEADER_LEN..WG_DATA_HEADER_LEN + outcome.len]`;
            // every post-AEAD error arm zeroizes the payload before returning).
            match engine.try_decap_in_place(datagram) {
                Ok(outcome) => {
                    let inner_plaintext = &datagram[crate::afxdp::wg::WG_DATA_HEADER_LEN
                        ..crate::afxdp::wg::WG_DATA_HEADER_LEN + outcome.len];
                    // #9521: an UNSTEERED listen port's transport record. The
                    // shim claims transport data for the steered listen-port
                    // SET (#9587), so a record for any port outside the set
                    // reaches this socket on every path, and writing its
                    // plaintext to the TUN hands it to the kernel, where the
                    // armed forward fence (#10302) drops it as unallowlisted
                    // wgN transit — with no zone verdict, no session and no
                    // tunnel counters. `try_decap_in_place` has
                    // already authenticated it, so key confirmation, the replay
                    // window and endpoint roaming behave as for a keepalive; the
                    // plaintext is dropped and counted instead of written,
                    // attributing the refusal to the port.
                    if kernel_transport == crate::afxdp::types::WgKernelTransport::DropUnsteered {
                        WgCounters::bump(&engine.counters().rx_unsteered_transport_drops);
                        return InboundOutcome::Authenticated(outcome.peer_pubkey);
                    }
                    // #9594/#10527: the STEERED port's record. A healthy shim
                    // claims every steered-port transport record on an ingress
                    // it adjudicates, so reaching this socket there means the
                    // shim took a degraded arm. An ingress it does not
                    // adjudicate is the #8274 residual; Half A applies the
                    // same local-vs-transit posture to it instead of leaving
                    // the TUN-written transit for the armed forward fence
                    // (#10302) to drop without tunnel attribution.
                    // Traffic addressed to the firewall is delivered (it meets
                    // the nftables input chains); transit is dropped and
                    // counted. See `kernel_path.rs`.
                    let ingress = kernel_path_view.ingress(ingress_ifindex);
                    let inner_is_local = super::kernel_path::inner_destination(inner_plaintext)
                        .is_some_and(|dst| {
                            // #14328: locality is resolved in the TUNNEL's
                            // routing domain (spawned_logical_ifindex),
                            // never the outer pktinfo ingress_ifindex.
                            kernel_path_view.destination_is_local(dst, spawned_logical_ifindex)
                        });
                    if super::kernel_path::kernel_path_disposition(ingress, inner_is_local)
                        == super::kernel_path::WgKernelPathDisposition::DropDegradedTransit
                    {
                        WgCounters::bump(&engine.counters().rx_degraded_transit_drops);
                        return InboundOutcome::Authenticated(outcome.peer_pubkey);
                    }
                    // #10597: every authenticated Deliver disposition now
                    // enters the worker pipeline, including Covered and
                    // Unknown degraded-path host-inbound records. Transit
                    // returned above and is never forwarded. The worker owns
                    // the RFC 6040 combine for this leg, exactly once.
                    if inner_is_local {
                        if !tun_origin_attached {
                            crate::afxdp::wg_uncovered_forward::WG_UNCOVERED_STALE_TOTAL
                                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            return InboundOutcome::Authenticated(outcome.peer_pubkey);
                        }
                        let queue_table = forward_queues.map(|queues| queues.load());
                        if queue_table.as_ref().map_or(true, |table| table.is_empty()) {
                            // No live worker owns this record. Fail closed:
                            // WG decap must never bypass the worker policy
                            // pipeline with a control-thread TUN write.
                            crate::afxdp::wg_uncovered_forward::WG_UNCOVERED_QUEUE_ORPHAN_TOTAL
                                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            return InboundOutcome::Authenticated(outcome.peer_pubkey);
                        }
                        let queue_table = queue_table.expect("non-empty queue table");
                        let Some((_worker_id, queue)) =
                            crate::afxdp::wg_uncovered_forward::steer_uncovered_queue(
                                &queue_table,
                                crate::afxdp::wg_uncovered_forward::wg_uncovered_flow_hash(
                                    inner_plaintext,
                                ),
                            )
                        else {
                            crate::afxdp::wg_uncovered_forward::WG_UNCOVERED_QUEUE_SHED_TOTAL
                                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            return InboundOutcome::Authenticated(outcome.peer_pubkey);
                        };
                        let descriptor =
                            crate::afxdp::wg_uncovered_forward::WgUncoveredDescriptor {
                                tunnel_endpoint_id,
                                logical_ifindex: spawned_logical_ifindex,
                                tunnel_name: tunnel_name.to_string(),
                                inner: inner_plaintext.to_vec(),
                                outer_ecn,
                                config_generation: advisory_config_generation,
                                fib_generation: advisory_fib_generation,
                            };
                        match queue.try_enqueue(descriptor) {
                            Ok(()) => {
                                crate::afxdp::wg_uncovered_forward::WG_UNCOVERED_ENQUEUED_TOTAL
                                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            }
                            Err(
                                crate::afxdp::bounded_inbox::Refused::Closed(_)
                                | crate::afxdp::bounded_inbox::Refused::Busy(_),
                            ) => {
                                crate::afxdp::wg_uncovered_forward::WG_UNCOVERED_QUEUE_SHED_TOTAL
                                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            }
                            Err(crate::afxdp::bounded_inbox::Refused::Full(_)) => {
                                crate::afxdp::wg_uncovered_forward::WG_UNCOVERED_QUEUE_FULL_TOTAL
                                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            }
                        }
                        return InboundOutcome::Authenticated(outcome.peer_pubkey);
                    }
                    // #10527 Half-A transit posture: no route to the worker
                    // leg and no control-thread TUN fallback. This is the
                    // authenticated transit drop counted above.
                    InboundOutcome::Authenticated(outcome.peer_pubkey)
                }
                Err(crate::afxdp::wg::DecapError::Keepalive(pk)) => {
                    // #7230: an authenticated zero-length keepalive, WITH
                    // the peer it came from. Attribution is proven, not
                    // inferred: try_decap demuxes the session from
                    // hdr.receiver_index before any AEAD work, and the
                    // record is authenticated by the time this variant is
                    // built, so `pk` is the peer that holds those session
                    // keys. Endpoint learning applies on ANY interface,
                    // multi-peer included.
                    InboundOutcome::Authenticated(pk)
                }
                Err(crate::afxdp::wg::DecapError::MalformedInner(pk)) => {
                    // POST-AEAD, so the sender provably holds the session
                    // keys and this counts for endpoint learning — the #1865
                    // basis, and the reason this arm was never a plain drop.
                    //
                    // #7686: the peer identity now comes OUT of the error
                    // rather than being guessed after it. Both construction
                    // sites in `try_decap` have the session in hand (it is
                    // demuxed from `hdr.receiver_index` before any AEAD work),
                    // so this attribution is proven.
                    //
                    // This closes the discard #7230 fixed for keepalives and
                    // deliberately left here. The `single_peer_pubkey()`
                    // fallback that stood at this site returned None on any
                    // MULTI-PEER interface, so a malformed-but-authenticated
                    // inner packet did not roam its peer's endpoint there —
                    // the same defect, one variant over. That fallback is gone
                    // rather than narrowed: it was the mechanism by which a
                    // discarded identity got guessed, and nothing reaches it
                    // any more.
                    InboundOutcome::Authenticated(pk)
                }
                Err(_e) => {
                    debug_log!("WG[{}]: drop transport reason={:?}", tunnel_name, _e);
                    InboundOutcome::Unauthenticated
                }
            }
        }
        _ => {
            // #1865: type byte outside {1,2,3,4}. Zero-length
            // datagrams never reach here (the recv loop's
            // `Ok(_) => break` arm consumes them), so this counter is
            // exactly "well-formed UDP, non-WG type byte".
            WgCounters::bump(&engine.counters().rx_unknown_type);
            debug_log!("WG[{}]: drop unknown type {}", tunnel_name, wg_type);
            InboundOutcome::Unauthenticated
        }
    }
}

/// #10038: what `encap_and_send` did with one TUN-read inner packet.
///
/// The caller publishes the TUN-origin session pair ONLY on `Sent`: every
/// other arm drops the packet after the decision point (MTU guard,
/// no-session handshake request, encap/sent failure), and a session for a
/// request that never left the box would admit replies with no causally-prior
/// outbound packet (GRE's session-implies-emission invariant — its builder
/// encapsulates BEFORE publishing).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::afxdp) enum EncapOutcome {
    Sent,
    NoSession,
    MtuDrop,
    EncapFailed,
    SendFailed,
}

/// #19812: zero-allocation batched encap + send for a contiguous run of inner IP
/// packets targeting the same `(peer_pubkey, endpoint, outer_mtu)`. Uses
/// `WgEngine::try_encap_batch_into` so the whole run pays one `PeerTable` load,
/// one `peer.current` load, one clock read, and one atomic nonce reservation.
#[expect(
    clippy::too_many_arguments,
    reason = "#17200: wide dataplane signature; census in docs/log/17200.md"
)]
pub(in crate::afxdp) fn encap_and_send_batch(
    engine: &crate::afxdp::wg::WgEngine,
    socket: &UdpSocket,
    socket_is_v6: bool,
    outer_source: Option<IpAddr>,
    peer_pubkey: &[u8; 32],
    endpoint: SocketAddr,
    inner_packets: &[&[u8]],
    outs: &mut [&mut [u8]],
    outer_mtu: usize,
    tunnel_name: &str,
    recent_exceptions: &Arc<Mutex<ExceptionEventRing>>,
    results: &mut [EncapOutcome],
) -> usize {
    let count = inner_packets
        .len()
        .min(outs.len())
        .min(results.len())
        .min(WG_TX_BATCH_MAX);
    if count == 0 {
        return 0;
    }

    let inner_budget = wg_inner_budget(outer_mtu, endpoint.is_ipv6());
    let mut eligible = [false; WG_TX_BATCH_MAX];
    let mut outer_tos = [None; WG_TX_BATCH_MAX];
    for i in 0..count {
        let inner_ip = inner_packets[i];
        // Exact pad-aware MTU guard (plan §4.3 / AGY H1) — symmetric with the
        // transit-egress guard in frame/wg.rs, AND against the SAME MTU model
        // (#2300 / #5291 / #16512).
        let sub1280_v6 = !endpoint.is_ipv6()
            && inner_ip.first().is_some_and(|b| b >> 4 == 6)
            && inner_ip.len() > wg_inner_budget(outer_mtu, false)
            && inner_ip.len() <= 1280;
        if !sub1280_v6 && !wg_inner_fits_outer_mtu(inner_ip.len(), endpoint.is_ipv6(), outer_mtu) {
            WgCounters::bump(&engine.counters().encap_mtu_drops);
            debug_log!(
                "WG[{}]: drop oversize inner {} (encapped > {})",
                tunnel_name,
                inner_ip.len(),
                outer_mtu
            );
            results[i] = EncapOutcome::MtuDrop;
            continue;
        }
        // #19812: pre-check engine ceiling (`WG_ENGINE_MAX_INNER_MTU`) and per-slot
        // output buffer capacity BEFORE calling `try_encap_batch_into`, so a single
        // oversized/short slot never aborts up to 7 valid packets in the same batch.
        let padded_len = crate::afxdp::wg::padded_len_capped(inner_ip.len(), inner_budget);
        let required =
            crate::afxdp::wg::WG_DATA_HEADER_LEN + padded_len + crate::afxdp::wg::POLY1305_TAG_LEN;
        if padded_len > crate::afxdp::wg::engine::WG_ENGINE_MAX_INNER_MTU
            || outs[i].len() < required
        {
            let _ = engine
                .counters()
                .count_encap_err(crate::afxdp::wg::EncapError::BufferTooSmall);
            results[i] = EncapOutcome::EncapFailed;
            continue;
        }
        // #7758: RFC 6040 §4.1 ingress + uniform DSCP (RFC 2983 §3).
        outer_tos[i] = match inner_ip.first().map(|b| b >> 4) {
            Some(4) => Some(crate::afxdp::gre::inner_tos_byte(
                inner_ip,
                libc::AF_INET as u8,
            )),
            Some(6) => Some(crate::afxdp::gre::inner_tos_byte(
                inner_ip,
                libc::AF_INET6 as u8,
            )),
            _ => None,
        };
        eligible[i] = true;
    }

    let mut i = 0usize;
    while i < count {
        if !eligible[i] {
            i += 1;
            continue;
        }
        let run_start = i;
        while i < count && eligible[i] {
            i += 1;
        }
        let run_len = i - run_start;
        let mut encap_outcomes = [crate::afxdp::wg::EncapOutcome {
            len: 0,
            receiver_index: 0,
            counter: 0,
            is_keepalive: false,
            inner_len: 0,
        }; WG_TX_BATCH_MAX];
        match engine.try_encap_batch_into(
            peer_pubkey,
            &inner_packets[run_start..i],
            &mut outs[run_start..i],
            inner_budget,
            &mut encap_outcomes[..run_len],
        ) {
            Ok(sealed) => {
                for k in 0..sealed {
                    let idx = run_start + k;
                    let outcome = encap_outcomes[k];
                    if let Err(e) = wg_send_to(
                        socket,
                        socket_is_v6,
                        &outs[idx][..outcome.len],
                        endpoint,
                        outer_source,
                        outer_tos[idx],
                    ) {
                        WgCounters::bump(&engine.counters().transport_send_errors);
                        record_local_tunnel_exception(
                            recent_exceptions,
                            tunnel_name,
                            format!("wg_socket_send:{e}"),
                        );
                        results[idx] = EncapOutcome::SendFailed;
                    } else {
                        engine.note_encap_sent(peer_pubkey, outcome);
                        results[idx] = EncapOutcome::Sent;
                    }
                }
            }
            Err(crate::afxdp::wg::EncapError::NoSession) => {
                // No confirmed session yet — request a handshake for THIS peer
                // (rate-limited, #5164) and drop this run.
                engine.request_handshake(peer_pubkey, monotonic_nanos());
                for slot in &mut results[run_start..i] {
                    *slot = EncapOutcome::NoSession;
                }
            }
            Err(_e) => {
                debug_log!("WG[{}]: encap batch drop reason={:?}", tunnel_name, _e);
                for slot in &mut results[run_start..i] {
                    *slot = EncapOutcome::EncapFailed;
                }
            }
        }
    }
    count
}

/// Encap one inner IP packet read from the TUN and send it to the peer.
/// Delegates to [`encap_and_send_batch`] (`WgEngine::try_encap_batch_into`).
#[expect(
    clippy::too_many_arguments,
    reason = "#17200: wide dataplane signature; census in docs/log/17200.md"
)]
pub(super) fn encap_and_send(
    engine: &crate::afxdp::wg::WgEngine,
    socket: &UdpSocket,
    socket_is_v6: bool,
    outer_source: Option<IpAddr>,
    peer_pubkey: &[u8; 32],
    endpoint: SocketAddr,
    inner_ip: &[u8],
    out: &mut [u8],
    outer_mtu: usize,
    tunnel_name: &str,
    recent_exceptions: &Arc<Mutex<ExceptionEventRing>>,
) -> EncapOutcome {
    let inners = [inner_ip];
    let mut outs = [out];
    let mut outcomes = [EncapOutcome::EncapFailed];
    let _ = encap_and_send_batch(
        engine,
        socket,
        socket_is_v6,
        outer_source,
        peer_pubkey,
        endpoint,
        &inners,
        &mut outs,
        outer_mtu,
        tunnel_name,
        recent_exceptions,
        &mut outcomes,
    );
    outcomes[0]
}
