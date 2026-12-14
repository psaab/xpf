//! Native Tailscale dataplane termination over AF_XDP (#19578).
//!
//! Claims the Tailscale UDP transport port directly in `userspace-dp`:
//! - Encrypted WireGuard transport data (`type == 4`) runs straight through
//!   `#19592`'s lock-free `WgEngine` (`install_confirmed_raw_session` /
//!   `try_decap` / `try_encap_capped` / `try_encap_batch_into`), completely
//!   bypassing kernel TUN and goroutine handoff on steady-state transit traffic.
//! - Non-data control frames (`DISCO` `TS💬`, RFC 5389 `STUN`, WireGuard
//!   handshakes/cookies, control/DERP) are punted to the Go `pkg/tailscale`
//!   controller via a bounded O(1) two-tier fixed-slot `DiscoPriorityPuntQueue`
//!   (in `tailscale_punt.rs`).
//! - HA standby gating binds directly to `Coordinator.ha.rg_runtime` (10s
//!   watchdog lease-aware, fail-closed whenever `ha_rg_id > 0` and the RG is
//!   missing/unknown/expired), gating BOTH fast-path data and control punts.

#[path = "tailscale_punt.rs"]
mod punt;

use std::collections::BTreeMap;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use arc_swap::{ArcSwap, ArcSwapOption};
use ipnet::IpNet;
use rustc_hash::FxHashMap;
use zeroize::Zeroizing;

pub(crate) use self::punt::{
    AlignedRxCounters, AlignedStandbyCounters, AlignedTxCounters, DEFAULT_PUNT_QUEUE_CAPACITY,
    TailscaleDatagramClass, classify_tailscale_payload, decode_hex_32, decode_hex_32_zeroizing,
    encode_hex,
};
#[cfg(test)]
pub(crate) use self::punt::{AlignedPuntCounters, DISCO_MAGIC, STUN_MAGIC_COOKIE};
use self::punt::{DiscoPriorityPuntQueue, write_outer_l2_l3_udp_headers};

use crate::afxdp::EpochArcSwap;
use crate::afxdp::forwarding::enforce_ha_resolution_snapshot;
use crate::afxdp::frame::{
    frame_l3_offset, ipv6_addr_is_v4_mapped_or_compat, ipv6_ah_sighted, nibble_checked_l3,
    nibble_trusted_stamp, packet_trimmed_len, parse_inner_protocol_and_offsets,
};
use crate::afxdp::gre::{
    WG_DECAP_ECN_ILLEGAL_DROPS, inner_dst_ip, inner_tos_byte, outer_datagram_end, outer_ecn_bits,
};
use crate::afxdp::logical_ingress::{LogicalIngressParams, build_logical_ingress_ethernet_packet};
use crate::afxdp::poll_stages::WgDecapStage;
#[cfg(test)]
use crate::afxdp::wg::engine::{EncapError, EncapOutcome};
use crate::afxdp::wg::engine::{DecapError, WgEngine, WgEngineConfig, WgPeerConfig};
use crate::afxdp::wg::session::SessionRole;
use crate::afxdp::wg::{
    POLY1305_TAG_LEN, WG_DATA_HEADER_LEN, WG_ZERO_PSK, padded_len_capped,
};
use crate::afxdp::{
    ForwardPacketMeta, ForwardingDisposition, ForwardingState, HAGroupRuntime, SessionDecision,
    ShardedNeighborMap, UserspaceDpMeta, lookup_forwarding_resolution_in_table_with_dynamic,
    monotonic_nanos,
};
use crate::ip_proto::PROTO_UDP;
use crate::protocol::{
    TailscaleClaimRequest, TailscalePeerStatusWire, TailscalePeerSyncRequest,
    TailscalePuntPacketWire, TailscaleStatusWire,
};

/// Maximum peers accepted in a single `tailscale_sync_peers` request.
pub(crate) const MAX_TAILSCALE_PEERS: usize = 4096;

/// Maximum AllowedIPs CIDRs accepted per peer.
pub(crate) const MAX_ALLOWED_IPS_PER_PEER: usize = 256;

/// Maximum identifier length for interface / zone / routing-instance names.
const MAX_IDENT_LEN: usize = 128;

/// Outcome of processing an inbound UDP datagram in direct-UDP unit tests.
#[cfg(test)]
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum TailscaleRxOutcome {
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

struct TailscalePeerMeta {
    pubkey: [u8; 32],
    endpoint: Option<SocketAddr>,
    allowed_ips: Vec<IpNet>,
    derp_region: u16,
    has_session: bool,
    rx_packets: Arc<AtomicU64>,
    tx_packets: Arc<AtomicU64>,
}

#[derive(Clone)]
struct TailscaleClaimConfig {
    interface: String,
    listen_port: u16,
    transport_addr: Option<Ipv4Addr>,
    transport_addr6: Option<Ipv6Addr>,
    zone: String,
    routing_instance: String,
    no_transport_checksum: bool,
    ha_rg_id: i32,
    derp_bulk_shed: bool,
    logical_ifindex: i32,
}

/// Native Tailscale AF_XDP runtime state owned by `Coordinator` and shared
/// lock-free onto every worker via `ForwardingState.tailscale`.
pub(crate) struct TailscaleRuntime {
    /// 1-instruction relaxed bail-out for non-Tailscale packets on the hot path.
    claimed_fast: AtomicBool,
    /// Lock-free claim config snapshot (swapped under `control_lock`).
    claim: ArcSwapOption<TailscaleClaimConfig>,
    /// Lock-free `#19592` WireGuard engine.
    wg_engine: ArcSwapOption<WgEngine>,
    /// Lock-free peer table snapshot (swapped under `control_lock`).
    peers: ArcSwap<FxHashMap<[u8; 32], Arc<TailscalePeerMeta>>>,
    /// Authoritative HA RG runtime shared with `Coordinator.ha.rg_runtime` (10s lease-aware).
    ha_rg_runtime: Arc<EpochArcSwap<BTreeMap<i32, HAGroupRuntime>>>,
    /// Standalone active flag used ONLY when `ha_rg_id == 0`.
    standalone_ha_active: AtomicBool,
    /// Serializes control-plane writers (`apply_claim`, `sync_peers`); NEVER taken on RX/TX.
    control_lock: Mutex<()>,
    punt_queue: DiscoPriorityPuntQueue,
    pub(crate) rx_counters: AlignedRxCounters,
    pub(crate) tx_counters: AlignedTxCounters,
    pub(crate) standby_counters: AlignedStandbyCounters,
}

impl Default for TailscaleRuntime {
    fn default() -> Self {
        Self::new(Arc::new(EpochArcSwap::from_pointee(BTreeMap::new())))
    }
}

impl fmt::Debug for TailscaleRuntime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let claim = self.claim.load();
        f.debug_struct("TailscaleRuntime")
            .field("claimed", &claim.is_some())
            .field("interface", &claim.as_ref().map(|c| c.interface.as_str()))
            .field("listen_port", &claim.as_ref().map(|c| c.listen_port))
            .field("peer_count", &self.peers.load().len())
            .finish()
    }
}

impl TailscaleRuntime {
    pub(in crate::afxdp) fn new(
        ha_rg_runtime: Arc<EpochArcSwap<BTreeMap<i32, HAGroupRuntime>>>,
    ) -> Self {
        Self {
            claimed_fast: AtomicBool::new(false),
            claim: ArcSwapOption::empty(),
            wg_engine: ArcSwapOption::empty(),
            peers: ArcSwap::from_pointee(FxHashMap::default()),
            ha_rg_runtime,
            standalone_ha_active: AtomicBool::new(false),
            control_lock: Mutex::new(()),
            punt_queue: DiscoPriorityPuntQueue::new(DEFAULT_PUNT_QUEUE_CAPACITY, true),
            rx_counters: AlignedRxCounters::new(),
            tx_counters: AlignedTxCounters::new(),
            standby_counters: AlignedStandbyCounters::new(),
        }
    }

    #[inline]
    pub(crate) fn is_claimed_fast(&self) -> bool {
        self.claimed_fast.load(Ordering::Relaxed)
    }

    /// Lock-free check whether `egress_ifindex` is the claimed Tailscale logical
    /// interface, resolving `logical_ifindex == 0` through `forwarding` using the
    /// same SSOT (`resolve_tailscale_logical_ifindex`) as RX decap.
    #[inline]
    pub(in crate::afxdp) fn matches_egress_ifindex_in(
        &self,
        forwarding: &ForwardingState,
        egress_ifindex: i32,
    ) -> bool {
        if egress_ifindex <= 0 || !self.is_claimed_fast() {
            return false;
        }
        let claim = self.claim.load();
        claim.as_ref().is_some_and(|c| {
            resolve_tailscale_logical_ifindex(c, forwarding) == Some(egress_ifindex)
        })
    }

    /// 10s lease-aware, fail-closed HA active check bound to `Coordinator.ha.rg_runtime`.
    #[inline]
    fn is_ha_active_for(&self, claim: &TailscaleClaimConfig) -> bool {
        if claim.ha_rg_id <= 0 {
            return self.standalone_ha_active.load(Ordering::Acquire);
        }
        let now_secs = monotonic_nanos() / 1_000_000_000;
        let ha_map = self.ha_rg_runtime.load();
        ha_map
            .get(&claim.ha_rg_id)
            .is_some_and(|g| g.is_forwarding_active(now_secs))
    }

    /// Claim, update, or release the Tailscale UDP transport port and `#19592` `WgEngine`.
    pub(crate) fn apply_claim(
        &self,
        req: &TailscaleClaimRequest,
    ) -> Result<TailscaleStatusWire, String> {
        if req.interface.len() > MAX_IDENT_LEN {
            return Err("tailscale_claim: interface name exceeds 128 bytes".into());
        }
        if req.zone.len() > MAX_IDENT_LEN {
            return Err("tailscale_claim: zone name exceeds 128 bytes".into());
        }
        if req.routing_instance.len() > MAX_IDENT_LEN {
            return Err("tailscale_claim: routing_instance exceeds 128 bytes".into());
        }
        if req.ha_rg_id < 0 {
            return Err("tailscale_claim: ha_rg_id must be >= 0".into());
        }
        if req.logical_ifindex < 0 {
            return Err("tailscale_claim: logical_ifindex must be >= 0".into());
        }

        let _ctrl = self.control_lock.lock().unwrap_or_else(|e| e.into_inner());

        if req.release {
            self.claimed_fast.store(false, Ordering::Release);
            self.claim.store(None);
            self.wg_engine.store(None);
            self.peers.store(Arc::new(FxHashMap::default()));
            self.standalone_ha_active.store(false, Ordering::Release);
            self.punt_queue.clear();
            return Ok(self.status());
        }

        if req.listen_port == 0 {
            return Err("tailscale_claim: listen_port must be 1..65535".into());
        }
        let iface = if req.interface.is_empty() {
            "ts0".to_string()
        } else {
            req.interface.clone()
        };
        let transport_addr = if req.transport_addr.is_empty() {
            None
        } else {
            Some(
                req.transport_addr
                    .parse::<Ipv4Addr>()
                    .map_err(|e| format!("tailscale_claim: invalid transport_addr: {e}"))?,
            )
        };
        let transport_addr6 = if req.transport_addr6.is_empty() {
            None
        } else {
            Some(
                req.transport_addr6
                    .parse::<Ipv6Addr>()
                    .map_err(|e| format!("tailscale_claim: invalid transport_addr6: {e}"))?,
            )
        };

        let existing_engine = self.wg_engine.load_full();
        let new_privkey: Option<Zeroizing<[u8; 32]>> = if !req.tailscale_local_privkey_hex.is_empty()
        {
            let decoded = decode_hex_32_zeroizing(&req.tailscale_local_privkey_hex)
                .map_err(|e| format!("tailscale_claim: invalid local private key: {e}"))?;
            if *decoded == [0u8; 32] {
                return Err("tailscale_claim: local private key must be non-zero".into());
            }
            Some(decoded)
        } else {
            None
        };

        let need_new_engine = match (&existing_engine, &new_privkey) {
            (None, None) => {
                return Err(
                    "tailscale_claim: tailscale_local_privkey_hex is required for initial claim"
                        .into(),
                );
            }
            (None, Some(_)) => true,
            (Some(_), None) => false,
            (Some(eng), Some(key)) => !eng.local_private_key_matches(key),
        };

        if need_new_engine {
            let key = new_privkey.expect("verified Some when need_new_engine is true");
            let engine = Arc::new(WgEngine::new(WgEngineConfig {
                local_private_key: key,
                listen_port: req.listen_port,
                peers: Vec::new(),
            }));
            self.wg_engine.store(Some(engine));
            self.peers.store(Arc::new(FxHashMap::default()));
        }

        let cap = if req.punt_queue_capacity == 0 {
            DEFAULT_PUNT_QUEUE_CAPACITY
        } else {
            req.punt_queue_capacity as usize
        };
        self.punt_queue.reconfigure(cap, req.derp_bulk_shed);
        self.standalone_ha_active
            .store(req.ha_active, Ordering::Release);

        let cfg = Arc::new(TailscaleClaimConfig {
            interface: iface,
            listen_port: req.listen_port,
            transport_addr,
            transport_addr6,
            zone: req.zone.clone(),
            routing_instance: req.routing_instance.clone(),
            no_transport_checksum: req.no_transport_checksum,
            ha_rg_id: req.ha_rg_id,
            derp_bulk_shed: req.derp_bulk_shed,
            logical_ifindex: req.logical_ifindex,
        });
        self.claim.store(Some(cfg));
        self.claimed_fast.store(true, Ordering::Release);
        Ok(self.status())
    }

    /// Atomically validate and sync Tailscale peers, AllowedIPs, endpoints, and
    /// `#19592` SIMD AEAD sessions. Validates ALL inputs BEFORE mutating state.
    pub(crate) fn sync_peers(
        &self,
        req: &TailscalePeerSyncRequest,
    ) -> Result<TailscaleStatusWire, String> {
        if req.interface.len() > MAX_IDENT_LEN {
            return Err("tailscale_sync_peers: interface name exceeds 128 bytes".into());
        }
        if req.peers.len() > MAX_TAILSCALE_PEERS {
            return Err(format!(
                "tailscale_sync_peers: peer count {} exceeds cap {MAX_TAILSCALE_PEERS}",
                req.peers.len()
            ));
        }

        let _ctrl = self.control_lock.lock().unwrap_or_else(|e| e.into_inner());

        let claim_guard = self.claim.load();
        let Some(claim) = claim_guard.as_ref() else {
            return Err("tailscale_sync_peers: no Tailscale interface claimed yet".into());
        };
        if !req.interface.is_empty() && req.interface != claim.interface {
            return Err(format!(
                "tailscale_sync_peers: interface {:?} does not match claimed {:?}",
                req.interface, claim.interface
            ));
        }

        let engine_guard = self.wg_engine.load();
        let Some(engine) = engine_guard.as_ref() else {
            return Err("tailscale_sync_peers: no Tailscale WgEngine initialized".into());
        };

        struct SessionInstallSpec {
            pubkey: [u8; 32],
            send_key: Zeroizing<[u8; 32]>,
            recv_key: Zeroizing<[u8; 32]>,
            local_index: u32,
            peer_index: u32,
            role: SessionRole,
        }

        enum ValidatedOp {
            Remove([u8; 32]),
            Upsert {
                pubkey: [u8; 32],
                endpoint: Option<SocketAddr>,
                allowed_ips: Vec<IpNet>,
                derp_region: u16,
                install: Option<SessionInstallSpec>,
            },
        }

        let mut ops = Vec::with_capacity(req.peers.len());
        let mut seen_local_indices: FxHashMap<u32, [u8; 32]> = FxHashMap::default();
        for pw in &req.peers {
            let pubkey = decode_hex_32(&pw.public_key_hex)
                .map_err(|e| format!("tailscale_sync_peers: invalid peer pubkey: {e}"))?;
            if pubkey == [0u8; 32] {
                return Err("tailscale_sync_peers: peer public key must be non-zero".into());
            }
            if pw.remove {
                ops.push(ValidatedOp::Remove(pubkey));
                continue;
            }
            let endpoint = if pw.endpoint.is_empty() {
                None
            } else {
                let sa = pw
                    .endpoint
                    .parse::<SocketAddr>()
                    .map_err(|e| format!("tailscale_sync_peers: invalid endpoint {}: {e}", pw.endpoint))?;
                if sa.port() == 0 || sa.ip().is_unspecified() {
                    return Err(format!(
                        "tailscale_sync_peers: endpoint {} must have non-zero IP and port",
                        pw.endpoint
                    ));
                }
                Some(sa)
            };
            if pw.allowed_ips.len() > MAX_ALLOWED_IPS_PER_PEER {
                return Err(format!(
                    "tailscale_sync_peers: allowed_ips count {} exceeds cap {MAX_ALLOWED_IPS_PER_PEER}",
                    pw.allowed_ips.len()
                ));
            }
            let mut allowed_ips = Vec::with_capacity(pw.allowed_ips.len());
            for cidr in &pw.allowed_ips {
                let net = cidr
                    .parse::<IpNet>()
                    .map_err(|e| format!("tailscale_sync_peers: invalid allowed_ip {cidr}: {e}"))?;
                allowed_ips.push(net);
            }

            let any_key_field = !pw.tailscale_send_key_hex.is_empty()
                || !pw.tailscale_recv_key_hex.is_empty()
                || pw.local_index != 0
                || pw.peer_index != 0;
            let all_key_fields = !pw.tailscale_send_key_hex.is_empty()
                && !pw.tailscale_recv_key_hex.is_empty()
                && pw.local_index != 0
                && pw.peer_index != 0;
            if any_key_field && !all_key_fields {
                return Err(
                    "tailscale_sync_peers: partial session key material (send_key, recv_key, local_index, peer_index must all be set or all omitted)"
                        .into(),
                );
            }

            let install = if all_key_fields {
                let send_key = decode_hex_32_zeroizing(&pw.tailscale_send_key_hex)
                    .map_err(|e| format!("tailscale_sync_peers: invalid send_key: {e}"))?;
                let recv_key = decode_hex_32_zeroizing(&pw.tailscale_recv_key_hex)
                    .map_err(|e| format!("tailscale_sync_peers: invalid recv_key: {e}"))?;
                if *send_key == [0u8; 32] || *recv_key == [0u8; 32] {
                    return Err(
                        "tailscale_sync_peers: session send/recv keys must be non-zero".into(),
                    );
                }
                if let Some(other_pk) = seen_local_indices.insert(pw.local_index, pubkey)
                    && other_pk != pubkey
                {
                    return Err(format!(
                        "tailscale_sync_peers: duplicate local_index {} in batch",
                        pw.local_index
                    ));
                }
                if engine.has_foreign_local_index(&pubkey, pw.local_index) {
                    return Err(format!(
                        "tailscale_sync_peers: local_index {} already owned by another peer",
                        pw.local_index
                    ));
                }
                Some(SessionInstallSpec {
                    pubkey,
                    send_key,
                    recv_key,
                    local_index: pw.local_index,
                    peer_index: pw.peer_index,
                    role: if pw.initiator {
                        SessionRole::Initiator
                    } else {
                        SessionRole::Responder
                    },
                })
            } else {
                None
            };

            ops.push(ValidatedOp::Upsert {
                pubkey,
                endpoint,
                allowed_ips,
                derp_region: pw.derp_region,
                install,
            });
        }

        let current_peers = self.peers.load();
        let has_explicit_removes = ops
            .iter()
            .any(|op| matches!(op, ValidatedOp::Remove(_)));
        // Full-snapshot replacement semantics (#19610): when the request carries
        // no explicit incremental `remove: true` ops (all production Go map syncs
        // and HA demotion clears with empty `peers`), rebuild `next_peers` from
        // only the supplied identities so departed peers are evicted from both
        // `self.peers` and `WgEngine` while preserving counters for survivors.
        let mut next_peers: FxHashMap<[u8; 32], Arc<TailscalePeerMeta>> = if has_explicit_removes {
            (**current_peers).clone()
        } else {
            FxHashMap::with_capacity_and_hasher(ops.len(), Default::default())
        };
        let mut installs: Vec<SessionInstallSpec> = Vec::new();

        for op in ops {
            match op {
                ValidatedOp::Remove(pk) => {
                    next_peers.remove(&pk);
                }
                ValidatedOp::Upsert {
                    pubkey,
                    endpoint,
                    allowed_ips,
                    derp_region,
                    install,
                } => {
                    let existing = next_peers
                        .get(&pubkey)
                        .or_else(|| current_peers.get(&pubkey));
                    let (prev_has_session, rx_packets, tx_packets) = existing
                        .map(|p| {
                            (
                                p.has_session,
                                Arc::clone(&p.rx_packets),
                                Arc::clone(&p.tx_packets),
                            )
                        })
                        .unwrap_or_else(|| {
                            (
                                false,
                                Arc::new(AtomicU64::new(0)),
                                Arc::new(AtomicU64::new(0)),
                            )
                        });
                    let has_session = prev_has_session
                        || install.is_some()
                        || engine.peer_has_active_session(&pubkey);
                    if let Some(spec) = install {
                        installs.push(spec);
                    }
                    next_peers.insert(
                        pubkey,
                        Arc::new(TailscalePeerMeta {
                            pubkey,
                            endpoint,
                            allowed_ips,
                            derp_region,
                            has_session,
                            rx_packets,
                            tx_packets,
                        }),
                    );
                }
            }
        }

        if next_peers.len() > MAX_TAILSCALE_PEERS {
            return Err(format!(
                "tailscale_sync_peers: total peer count {} exceeds cap {MAX_TAILSCALE_PEERS}",
                next_peers.len()
            ));
        }

        let wg_configs: Vec<WgPeerConfig> = next_peers
            .values()
            .map(|p| WgPeerConfig {
                pubkey: p.pubkey,
                endpoint: p.endpoint,
                endpoint_host: None,
                persistent_keepalive: 0,
                allowed_ips: p.allowed_ips.clone(),
                preshared_key: Zeroizing::new(WG_ZERO_PSK),
            })
            .collect();

        engine.reconcile_peers(&wg_configs);

        for spec in installs {
            if engine.peer_has_local_index(&spec.pubkey, spec.local_index) {
                continue;
            }
            engine
                .install_confirmed_raw_session(
                    &spec.pubkey,
                    &spec.send_key,
                    &spec.recv_key,
                    spec.local_index,
                    spec.peer_index,
                    spec.role,
                )
                .map_err(|e| {
                    format!("tailscale_sync_peers: install_confirmed_raw_session failed: {e:?}")
                })?;
        }

        self.peers.store(Arc::new(next_peers));
        Ok(self.status())
    }

    /// Real AF_XDP RX pipeline stage (`poll_stages::stage_wg_decap`).
    #[inline]
    pub(in crate::afxdp) fn try_decap_or_punt_from_frame(
        &self,
        raw_frame: &[u8],
        meta: UserspaceDpMeta,
        forwarding: &ForwardingState,
        wg_scratch: &crate::afxdp::wg::WgWorkerScratch,
        outer_input_filter_allows: &mut impl FnMut(&[u8], UserspaceDpMeta) -> bool,
    ) -> WgDecapStage {
        if !self.is_claimed_fast() {
            return WgDecapStage::NotWg(meta);
        }
        if meta.protocol != PROTO_UDP
            || crate::afxdp::gre_reassembly::frame_is_fragment_for_protocol(
                raw_frame, meta, PROTO_UDP,
            )
        {
            return WgDecapStage::NotWg(meta);
        }
        let claim_guard = self.claim.load();
        let Some(claim) = claim_guard.as_ref() else {
            return WgDecapStage::NotWg(meta);
        };

        if meta.addr_family as i32 == libc::AF_INET6
            && ipv6_ah_sighted(raw_frame, meta.addr_family, meta.l3_offset as usize)
        {
            return WgDecapStage::NotWg(meta);
        }

        let Some(outer_end) = outer_datagram_end(raw_frame, meta) else {
            return WgDecapStage::NotWg(meta);
        };
        let outer = &raw_frame[..outer_end];

        let l4 = meta.l4_offset as usize;
        let Some(udp) = outer.get(l4..l4.saturating_add(8)) else {
            return WgDecapStage::NotWg(meta);
        };
        let src_port = u16::from_be_bytes([udp[0], udp[1]]);
        let dst_port = u16::from_be_bytes([udp[2], udp[3]]);
        if dst_port != claim.listen_port {
            return WgDecapStage::NotWg(meta);
        }

        let Some((src_ip, dst_ip)) = parse_outer_ips(outer, meta) else {
            return WgDecapStage::NotWg(meta);
        };
        match dst_ip {
            IpAddr::V4(v4) => {
                if let Some(bound) = claim.transport_addr {
                    if bound != v4 {
                        return WgDecapStage::NotWg(meta);
                    }
                } else if !forwarding.owns_configured_ip(dst_ip) {
                    return WgDecapStage::NotWg(meta);
                }
            }
            IpAddr::V6(v6) => {
                if ipv6_addr_is_v4_mapped_or_compat(v6) {
                    return WgDecapStage::NotWg(meta);
                }
                if let Some(bound) = claim.transport_addr6 {
                    if bound != v6 {
                        return WgDecapStage::NotWg(meta);
                    }
                } else if !forwarding.owns_configured_ip(dst_ip) {
                    return WgDecapStage::NotWg(meta);
                }
            }
        }

        if !outer_input_filter_allows(raw_frame, meta) {
            return WgDecapStage::FilterDropped;
        }

        if !self.is_ha_active_for(claim) {
            self.standby_counters
                .ha_standby_drops
                .fetch_add(1, Ordering::Relaxed);
            return WgDecapStage::Buffered;
        }

        let Some(record) = outer.get(meta.payload_offset as usize..) else {
            return WgDecapStage::NotWg(meta);
        };

        let class = classify_tailscale_payload(record);
        if class == TailscaleDatagramClass::WgTransportData {
            let engine_guard = self.wg_engine.load();
            let Some(engine) = engine_guard.as_ref() else {
                self.rx_counters
                    .wg_fastpath_drops
                    .fetch_add(1, Ordering::Relaxed);
                return WgDecapStage::Buffered;
            };
            let mut decap_buf = wg_scratch.decap_out.borrow_mut();
            let outcome = match engine.try_decap(record, &mut decap_buf) {
                Ok(o) => o,
                Err(DecapError::Keepalive(pk)) => {
                    self.rx_counters
                        .wg_fastpath_rx_packets
                        .fetch_add(1, Ordering::Relaxed);
                    self.bump_peer_rx(&pk);
                    engine.note_worker_observed_endpoint(&pk, SocketAddr::new(src_ip, src_port));
                    return WgDecapStage::Buffered;
                }
                Err(_) => {
                    self.rx_counters
                        .wg_fastpath_drops
                        .fetch_add(1, Ordering::Relaxed);
                    return WgDecapStage::Buffered;
                }
            };

            let Some(inner) = decap_buf.get(..outcome.len) else {
                self.rx_counters
                    .wg_fastpath_drops
                    .fetch_add(1, Ordering::Relaxed);
                return WgDecapStage::Buffered;
            };
            if inner.is_empty() {
                return WgDecapStage::Buffered;
            }

            let (inner_family, inner_eth_proto) = match inner.first().map(|b| b >> 4) {
                Some(4) => (libc::AF_INET as u8, 0x0800u16),
                Some(6) => (libc::AF_INET6 as u8, 0x86ddu16),
                _ => {
                    self.rx_counters
                        .wg_fastpath_drops
                        .fetch_add(1, Ordering::Relaxed);
                    return WgDecapStage::Buffered;
                }
            };
            let Some(inner_len) = packet_trimmed_len(inner, inner_family) else {
                self.rx_counters
                    .wg_fastpath_drops
                    .fetch_add(1, Ordering::Relaxed);
                return WgDecapStage::Buffered;
            };
            let Some(inner) = inner.get(..inner_len) else {
                self.rx_counters
                    .wg_fastpath_drops
                    .fetch_add(1, Ordering::Relaxed);
                return WgDecapStage::Buffered;
            };
            let Some((protocol, rel_l4_offset, payload_offset)) =
                parse_inner_protocol_and_offsets(inner, inner_family)
            else {
                self.rx_counters
                    .wg_fastpath_drops
                    .fetch_add(1, Ordering::Relaxed);
                return WgDecapStage::Buffered;
            };

            let Some(logical_ifindex) = resolve_tailscale_logical_ifindex(claim, forwarding) else {
                self.rx_counters
                    .wg_fastpath_drops
                    .fetch_add(1, Ordering::Relaxed);
                return WgDecapStage::Buffered;
            };

            let Some((synthetic, inner_meta)) = build_logical_ingress_ethernet_packet(
                forwarding,
                &LogicalIngressParams {
                    inner_packet: inner,
                    inner_family,
                    inner_eth_proto,
                    protocol,
                    rel_l4_offset,
                    payload_offset,
                    logical_ifindex,
                    outer_ecn: outer_ecn_bits(raw_frame, meta),
                    ecn_illegal_drops: &WG_DECAP_ECN_ILLEGAL_DROPS,
                    meta_flags: crate::afxdp::icmp::TUNNEL_DECAP_INGRESS_FLAG,
                    rx_queue_index: meta.rx_queue_index,
                    config_generation: meta.config_generation,
                    fib_generation: meta.fib_generation,
                },
            ) else {
                self.rx_counters
                    .wg_fastpath_drops
                    .fetch_add(1, Ordering::Relaxed);
                return WgDecapStage::Buffered;
            };

            self.rx_counters
                .wg_fastpath_rx_packets
                .fetch_add(1, Ordering::Relaxed);
            self.rx_counters
                .wg_fastpath_rx_bytes
                .fetch_add(outcome.len as u64, Ordering::Relaxed);
            self.bump_peer_rx(&outcome.peer_pubkey);
            engine.note_worker_observed_endpoint(
                &outcome.peer_pubkey,
                SocketAddr::new(src_ip, src_port),
            );
            return WgDecapStage::Decapped(inner_meta, synthetic);
        }

        let _ = self
            .punt_queue
            .enqueue_slice(src_ip, src_port, dst_ip, dst_port, class, record);
        WgDecapStage::Buffered
    }

    #[cfg(test)]
    pub(in crate::afxdp) fn process_udp_rx_in_place(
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

        match self
            .punt_queue
            .enqueue_slice(src_ip, src_port, dst_ip, dst_port, class, payload)
        {
            Ok(c) => TailscaleRxOutcome::Punted(c),
            Err(true) => TailscaleRxOutcome::DerpShed,
            Err(false) => TailscaleRxOutcome::Dropped,
        }
    }

    /// Shared HA-judged underlay FIB lookup for Tailscale outer UDP egress.
    fn resolve_underlay_egress(
        &self,
        claim: &TailscaleClaimConfig,
        forwarding: &ForwardingState,
        peer_ip: IpAddr,
        dynamic_neighbors: Option<&Arc<ShardedNeighborMap>>,
    ) -> Option<crate::afxdp::ForwardingResolution> {
        let table = if claim.routing_instance.is_empty() {
            None
        } else {
            Some(claim.routing_instance.as_str())
        };
        let empty_neighbors;
        let dn = match dynamic_neighbors {
            Some(n) => n,
            None => {
                empty_neighbors = Arc::new(ShardedNeighborMap::default());
                &empty_neighbors
            }
        };
        let raw_outer =
            lookup_forwarding_resolution_in_table_with_dynamic(forwarding, dn, peer_ip, table);
        let now_secs = monotonic_nanos() / 1_000_000_000;
        let ha_snap = self.ha_rg_runtime.load();
        let judged_outer =
            enforce_ha_resolution_snapshot(forwarding, &ha_snap, now_secs, raw_outer.resolution);
        if judged_outer.disposition != ForwardingDisposition::ForwardCandidate {
            return None;
        }
        Some(judged_outer)
    }

    /// Resolve the physical underlay TX `ifindex` for a packet egressing the
    /// claimed Tailscale logical interface (SSOT shared with `forward_request.rs`).
    #[inline]
    pub(in crate::afxdp) fn egress_physical_ifindex(
        &self,
        decision: &SessionDecision,
        forwarding: &ForwardingState,
        inner_frame: &[u8],
        inner_addr_family: u8,
        inner_l3_offset: u16,
        dynamic_neighbors: Option<&Arc<ShardedNeighborMap>>,
    ) -> Option<i32> {
        if !self.matches_egress_ifindex_in(forwarding, decision.resolution.egress_ifindex) {
            return None;
        }
        let claim_guard = self.claim.load();
        let claim = claim_guard.as_ref()?;
        if !self.is_ha_active_for(claim) {
            return None;
        }
        let engine_guard = self.wg_engine.load();
        let engine = engine_guard.as_ref()?;
        let inner_dst = decision.nat.rewrite_dst.or_else(|| {
            let l3 = frame_l3_offset(inner_frame)
                .or_else(|| nibble_trusted_stamp(inner_frame, inner_l3_offset, inner_addr_family))?;
            let pkt = inner_frame.get(l3..)?;
            inner_dst_ip(pkt, inner_addr_family)
        })?;
        let (_, peer_endpoint) = engine.peer_for_dest(inner_dst)?;
        let peer_endpoint = peer_endpoint?;
        let judged_outer =
            self.resolve_underlay_egress(claim, forwarding, peer_endpoint.ip(), dynamic_neighbors)?;
        Some(judged_outer.egress_ifindex)
    }

    /// Compute inner MTU for PMTUD/PTB on a Tailscale logical egress flow.
    pub(in crate::afxdp) fn inner_mtu_for_dst(
        &self,
        forwarding: &ForwardingState,
        inner_dst: Option<IpAddr>,
        dynamic_neighbors: Option<&Arc<ShardedNeighborMap>>,
    ) -> usize {
        let Some(inner_dst) = inner_dst else {
            return 0;
        };
        let claim_guard = self.claim.load();
        let Some(claim) = claim_guard.as_ref() else {
            return 0;
        };
        let engine_guard = self.wg_engine.load();
        let Some(engine) = engine_guard.as_ref() else {
            return 0;
        };
        let Some((peer_pubkey, Some(peer_endpoint))) = engine.peer_for_dest(inner_dst) else {
            return 0;
        };
        let Some(judged_outer) =
            self.resolve_underlay_egress(claim, forwarding, peer_endpoint.ip(), dynamic_neighbors)
        else {
            return 0;
        };
        let egress = forwarding.egress.get(&judged_outer.egress_ifindex);
        let interface_mtu = egress.map(|e| e.mtu).filter(|m| *m > 0).unwrap_or(1500);
        let mut outer_mtu = crate::afxdp::forwarding::min_nonzero_mtu(
            interface_mtu,
            judged_outer.route_mtu as usize,
        );
        if let Some(pmtu) = engine.peer_pmtu(&peer_pubkey, monotonic_nanos()) {
            outer_mtu = crate::afxdp::forwarding::min_nonzero_mtu(outer_mtu, pmtu);
        }
        let outer_ip_len = if peer_endpoint.is_ipv6() { 40 } else { 20 };
        let overhead = WG_DATA_HEADER_LEN + POLY1305_TAG_LEN + outer_ip_len + 8;
        outer_mtu.saturating_sub(overhead)
    }

    /// Real AF_XDP TX pipeline encap (`frame::build_forwarded_frame_from_frame_inner`).
    pub(in crate::afxdp) fn encap_egress_frame(
        &self,
        inner_frame: &[u8],
        inner_meta: ForwardPacketMeta,
        decision: &SessionDecision,
        forwarding: &ForwardingState,
        dynamic_neighbors: Option<&Arc<ShardedNeighborMap>>,
    ) -> Option<crate::afxdp::cos::redirect_pool::PooledBuffer> {
        let claim_guard = self.claim.load();
        let claim = claim_guard.as_ref()?;
        if !self.is_ha_active_for(claim) {
            self.standby_counters
                .ha_standby_drops
                .fetch_add(1, Ordering::Relaxed);
            return None;
        }
        let engine_guard = self.wg_engine.load();
        let engine = engine_guard.as_ref()?;

        let inner_l3 = frame_l3_offset(inner_frame).or_else(|| {
            nibble_trusted_stamp(inner_frame, inner_meta.l3_offset, inner_meta.addr_family)
        })?;
        let inner_packet = inner_frame.get(inner_l3..)?;
        let inner_len = packet_trimmed_len(inner_packet, inner_meta.addr_family)?;
        let inner_packet = &inner_packet[..inner_len];

        let inner_dst = inner_dst_ip(inner_packet, inner_meta.addr_family)?;
        let (peer_pubkey, peer_endpoint) = engine.peer_for_dest(inner_dst)?;
        let Some(peer_endpoint) = peer_endpoint else {
            // Relay-only peer (no direct UDP endpoint): if a DERP region is
            // assigned, encrypt and enqueue onto the DERP punt path so the Go
            // controller relays it via DERPTransport (#19619).
            let derp_region = self
                .peers
                .load()
                .get(&peer_pubkey)
                .map(|p| p.derp_region)
                .unwrap_or(0);
            if derp_region > 0 {
                let mut wg_buf = [0u8; 1984];
                if let Ok(outcome) = engine.try_encap_capped(
                    &peer_pubkey,
                    inner_packet,
                    &mut wg_buf,
                    1420,
                ) {
                    engine.note_encap_sent(&peer_pubkey, outcome);
                    let _ = self
                        .punt_queue
                        .enqueue_derp_egress_fallback(&peer_pubkey, &wg_buf[..outcome.len]);
                    self.bump_peer_tx(&peer_pubkey, 1);
                }
            }
            return None;
        };
        let outer_tos = inner_tos_byte(inner_packet, inner_meta.addr_family);

        let outer_v6 = peer_endpoint.is_ipv6();
        let outer_ip_len = if outer_v6 { 40 } else { 20 };

        let judged_outer =
            self.resolve_underlay_egress(claim, forwarding, peer_endpoint.ip(), dynamic_neighbors)?;
        let phys_ifindex = judged_outer.egress_ifindex;
        let egress = forwarding.egress.get(&phys_ifindex);
        let interface_mtu = egress.map(|e| e.mtu).filter(|m| *m > 0).unwrap_or(1500);
        let mut outer_mtu = crate::afxdp::forwarding::min_nonzero_mtu(
            interface_mtu,
            judged_outer.route_mtu as usize,
        );
        if let Some(pmtu) = engine.peer_pmtu(&peer_pubkey, monotonic_nanos()) {
            outer_mtu = crate::afxdp::forwarding::min_nonzero_mtu(outer_mtu, pmtu);
        }

        let src_mac = match egress {
            Some(e) => e.src_mac,
            None => decision.resolution.src_mac?,
        };
        let vlan_id = match egress {
            Some(_) => forwarding.egress_tx_vlan_id(phys_ifindex),
            None => decision.resolution.tx_vlan_id,
        };
        let dst_mac = judged_outer.neighbor_mac?;
        let outer_eth_len = if vlan_id > 0 { 18 } else { 14 };

        let overhead = WG_DATA_HEADER_LEN + POLY1305_TAG_LEN + outer_ip_len + 8;
        let inner_budget = outer_mtu.saturating_sub(overhead);
        if inner_packet.len() > inner_budget {
            return None;
        }
        let wg_record_max = WG_DATA_HEADER_LEN
            + padded_len_capped(inner_packet.len(), inner_budget)
            + POLY1305_TAG_LEN;
        if wg_record_max + outer_ip_len + 8 > outer_mtu {
            return None;
        }

        let src_ip = match peer_endpoint.ip() {
            IpAddr::V4(_) => IpAddr::V4(
                claim
                    .transport_addr
                    .or_else(|| egress.and_then(|e| e.primary_v4))?,
            ),
            IpAddr::V6(_) => IpAddr::V6(
                claim
                    .transport_addr6
                    .or_else(|| egress.and_then(|e| e.primary_v6))?,
            ),
        };

        let payload_start = outer_eth_len + outer_ip_len + 8;
        let max_frame_len = payload_start + wg_record_max;
        let mut out = crate::afxdp::cos::redirect_pool::checkout_with_capacity(max_frame_len);
        crate::afxdp::cos::redirect_pool::extend_pooled_for_build(&mut out, max_frame_len);

        let built = (|| -> Option<usize> {
            let outcome = engine
                .try_encap_capped(
                    &peer_pubkey,
                    inner_packet,
                    out.get_mut(payload_start..payload_start + wg_record_max)?,
                    inner_budget,
                )
                .ok()?;
            let frame_len = write_outer_l2_l3_udp_headers(
                &mut out,
                dst_mac,
                src_mac,
                vlan_id,
                src_ip,
                peer_endpoint.ip(),
                claim.listen_port,
                peer_endpoint.port(),
                outer_tos,
                claim.no_transport_checksum,
                outcome.len,
            )?;
            engine.note_encap_sent(&peer_pubkey, outcome);
            self.tx_counters
                .wg_fastpath_tx_packets
                .fetch_add(1, Ordering::Relaxed);
            self.tx_counters
                .wg_fastpath_tx_bytes
                .fetch_add(outcome.inner_len as u64, Ordering::Relaxed);
            self.bump_peer_tx(&peer_pubkey, 1);
            Some(frame_len)
        })();

        match built {
            Some(frame_len) => {
                out.truncate(frame_len);
                Some(out)
            }
            None => {
                crate::afxdp::cos::redirect_pool::recycle(out);
                None
            }
        }
    }

    #[cfg(test)]
    pub(in crate::afxdp) fn encap_tx_batch(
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

    #[cfg(test)]
    #[expect(clippy::too_many_arguments, reason = "explicit outer L2/L3/L4 header parameters")]
    pub(in crate::afxdp) fn build_outer_udp_frame(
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

    pub(crate) fn drain_punted(&self, max: usize) -> Vec<TailscalePuntPacketWire> {
        let iface = self
            .claim
            .load()
            .as_ref()
            .map(|c| c.interface.clone())
            .unwrap_or_else(|| "ts0".to_string());
        self.punt_queue.drain(&iface, max)
    }

    pub(crate) fn status(&self) -> TailscaleStatusWire {
        self.build_status(true)
    }

    /// Compact O(1) status summary without per-peer iteration, string formatting,
    /// or sorting — used by routine `tailscale_drain_punt` polls (#19620).
    pub(crate) fn status_summary(&self) -> TailscaleStatusWire {
        self.build_status(false)
    }

    fn build_status(&self, include_peers: bool) -> TailscaleStatusWire {
        let claim_guard = self.claim.load();
        let peers_guard = self.peers.load();
        let peer_count = peers_guard.len() as u32;
        let peers = if include_peers {
            let engine_guard = self.wg_engine.load();
            let mut list: Vec<TailscalePeerStatusWire> = peers_guard
                .values()
                .map(|p| TailscalePeerStatusWire {
                    public_key_hex: encode_hex(&p.pubkey),
                    endpoint: p.endpoint.map(|e| e.to_string()).unwrap_or_default(),
                    allowed_ips: p.allowed_ips.iter().map(ToString::to_string).collect(),
                    derp_region: p.derp_region,
                    has_session: p.has_session
                        || engine_guard
                            .as_ref()
                            .is_some_and(|e| e.peer_has_active_session(&p.pubkey)),
                    rx_packets: p.rx_packets.load(Ordering::Relaxed),
                    tx_packets: p.tx_packets.load(Ordering::Relaxed),
                })
                .collect();
            list.sort_by(|a, b| a.public_key_hex.cmp(&b.public_key_hex));
            list
        } else {
            Vec::new()
        };

        let (
            claimed,
            interface,
            listen_port,
            zone,
            routing_instance,
            ha_rg_id,
            ha_active,
            no_transport_checksum,
            derp_bulk_shed,
        ) = match claim_guard.as_ref() {
            Some(c) => (
                true,
                c.interface.clone(),
                c.listen_port,
                c.zone.clone(),
                c.routing_instance.clone(),
                c.ha_rg_id,
                self.is_ha_active_for(c),
                c.no_transport_checksum,
                c.derp_bulk_shed,
            ),
            None => (
                false,
                String::new(),
                0,
                String::new(),
                String::new(),
                0,
                false,
                false,
                true,
            ),
        };

        TailscaleStatusWire {
            claimed,
            interface,
            listen_port,
            zone,
            routing_instance,
            ha_rg_id,
            ha_active,
            no_transport_checksum,
            derp_bulk_shed,
            peer_count,
            wg_fastpath_rx_packets: self
                .rx_counters
                .wg_fastpath_rx_packets
                .load(Ordering::Relaxed),
            wg_fastpath_rx_bytes: self
                .rx_counters
                .wg_fastpath_rx_bytes
                .load(Ordering::Relaxed),
            wg_fastpath_tx_packets: self
                .tx_counters
                .wg_fastpath_tx_packets
                .load(Ordering::Relaxed),
            wg_fastpath_tx_bytes: self
                .tx_counters
                .wg_fastpath_tx_bytes
                .load(Ordering::Relaxed),
            wg_fastpath_drops: self.rx_counters.wg_fastpath_drops.load(Ordering::Relaxed),
            disco_admitted: self
                .punt_queue
                .counters
                .disco_admitted
                .load(Ordering::Relaxed),
            disco_evictions: self
                .punt_queue
                .counters
                .disco_evictions
                .load(Ordering::Relaxed),
            stun_punted: self
                .punt_queue
                .counters
                .stun_punted
                .load(Ordering::Relaxed),
            handshake_punted: self
                .punt_queue
                .counters
                .handshake_punted
                .load(Ordering::Relaxed),
            derp_shed: self
                .punt_queue
                .counters
                .derp_shed
                .load(Ordering::Relaxed),
            punt_queue_depth: self.punt_queue.depth(),
            punt_queue_drops: self
                .punt_queue
                .counters
                .queue_drops
                .load(Ordering::Relaxed),
            ha_standby_drops: self
                .standby_counters
                .ha_standby_drops
                .load(Ordering::Relaxed),
            peers,
        }
    }

    #[inline]
    fn bump_peer_rx(&self, pubkey: &[u8; 32]) {
        let guard = self.peers.load();
        if let Some(p) = guard.get(pubkey) {
            p.rx_packets.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[inline]
    fn bump_peer_tx(&self, pubkey: &[u8; 32], n: u64) {
        let guard = self.peers.load();
        if let Some(p) = guard.get(pubkey) {
            p.tx_packets.fetch_add(n, Ordering::Relaxed);
        }
    }
}

#[inline]
fn resolve_tailscale_logical_ifindex(
    claim: &TailscaleClaimConfig,
    forwarding: &ForwardingState,
) -> Option<i32> {
    if claim.logical_ifindex > 0 {
        return Some(claim.logical_ifindex);
    }
    if claim.interface.is_empty() {
        return None;
    }
    // Resolve strictly by exact configured logical interface name from the
    // forwarding snapshot; NEVER substitute an arbitrary same-zone interface (#19611).
    for (&ifidx, name) in &forwarding.ifindex_to_name {
        if ifidx > 0 && name == &claim.interface {
            return Some(ifidx);
        }
    }
    for (&ifidx, cfg_name) in &forwarding.ifindex_to_config_name {
        if ifidx > 0 && cfg_name == &claim.interface {
            return Some(ifidx);
        }
    }
    None
}

#[inline]
fn parse_outer_ips(outer: &[u8], meta: UserspaceDpMeta) -> Option<(IpAddr, IpAddr)> {
    let l3 = nibble_checked_l3(outer, meta.l3_offset, meta.addr_family)?.l3;
    match meta.addr_family as i32 {
        libc::AF_INET => {
            let src = outer.get(l3.checked_add(12)?..l3.checked_add(16)?)?;
            let dst = outer.get(l3.checked_add(16)?..l3.checked_add(20)?)?;
            Some((
                IpAddr::V4(Ipv4Addr::new(src[0], src[1], src[2], src[3])),
                IpAddr::V4(Ipv4Addr::new(dst[0], dst[1], dst[2], dst[3])),
            ))
        }
        libc::AF_INET6 => {
            let src = outer.get(l3.checked_add(8)?..l3.checked_add(24)?)?;
            let dst = outer.get(l3.checked_add(24)?..l3.checked_add(40)?)?;
            let mut s = [0u8; 16];
            let mut d = [0u8; 16];
            s.copy_from_slice(src);
            d.copy_from_slice(dst);
            Some((
                IpAddr::V6(Ipv6Addr::from(s)),
                IpAddr::V6(Ipv6Addr::from(d)),
            ))
        }
        _ => None,
    }
}

#[cfg(test)]
#[path = "tailscale_tests.rs"]
mod tests;
