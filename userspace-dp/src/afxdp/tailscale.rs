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

#[path = "tailscale_acl.rs"]
mod acl;
#[path = "tailscale_handshake.rs"]
mod handshake;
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

use self::acl::CompiledPacketFilter;
pub(in crate::afxdp) use self::handshake::TailscaleDerpDescriptor;
use self::handshake::{
    TailscaleControlThreadHandle, TailscaleHandshakeShared, is_valid_wg_handshake_frame,
    spawn_tailscale_control_thread, stop_tailscale_control_thread,
};
#[cfg(test)]
use self::handshake::{drive_handshake_tick_for_engine, drive_handshake_tick_with_derp};
#[cfg(test)]
pub(crate) use self::punt::{AlignedPuntCounters, DISCO_MAGIC, STUN_MAGIC_COOKIE};
pub(crate) use self::punt::{
    AlignedRxCounters, AlignedStandbyCounters, AlignedTxCounters, DEFAULT_PUNT_QUEUE_CAPACITY,
    TailscaleDatagramClass, classify_tailscale_payload, decode_hex_32, decode_hex_32_zeroizing,
    encode_hex,
};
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
use crate::afxdp::wg::engine::{DecapError, EncapError, WgEngine, WgEngineConfig, WgPeerConfig};
use crate::afxdp::wg::session::SessionRole;
use crate::afxdp::wg::{POLY1305_TAG_LEN, WG_DATA_HEADER_LEN, WG_ZERO_PSK, padded_len_capped};
use crate::afxdp::wg_uncovered_forward::WgUncoveredIngressQueue;
use crate::afxdp::{
    ForwardPacketMeta, ForwardingDisposition, ForwardingState, HAGroupRuntime, SessionDecision,
    ShardedNeighborMap, UserspaceDpMeta, lookup_forwarding_resolution_in_table_with_dynamic,
    monotonic_nanos,
};
use crate::ip_proto::PROTO_UDP;
use crate::protocol::{
    TailscaleClaimRequest, TailscalePeerSyncRequest, TailscalePuntPacketWire, TailscaleStatusWire,
};

/// Maximum peers accepted in a single `tailscale_sync_peers` request.
pub(crate) const MAX_TAILSCALE_PEERS: usize = 4096;

/// Maximum AllowedIPs CIDRs accepted per peer.
pub(crate) const MAX_ALLOWED_IPS_PER_PEER: usize = 256;

/// Maximum identifier length for interface / zone / routing-instance names.
const MAX_IDENT_LEN: usize = 128;

pub(super) struct TailscalePeerMeta {
    pub(super) pubkey: [u8; 32],
    pub(super) endpoint: Option<SocketAddr>,
    pub(super) allowed_ips: Vec<IpNet>,
    pub(super) derp_region: u16,
    /// Lock-free direct-path failure latch (#19968): when set on a peer with
    /// `derp_region > 0`, TX and handshake paths fall back to DERP even while
    /// an unreachable direct endpoint remains advertised, and clear once
    /// authenticated direct traffic/handshake arrives or the endpoint changes.
    pub(super) direct_failed: Arc<AtomicBool>,
    pub(super) rx_packets: Arc<AtomicU64>,
    pub(super) tx_packets: Arc<AtomicU64>,
}

#[derive(Clone)]
pub(super) struct TailscaleClaimConfig {
    pub(super) interface: String,
    pub(super) listen_port: u16,
    pub(super) transport_addr: Option<Ipv4Addr>,
    pub(super) transport_addr6: Option<Ipv6Addr>,
    pub(super) zone: String,
    pub(super) routing_instance: String,
    pub(super) no_transport_checksum: bool,
    pub(super) ha_rg_id: i32,
    pub(super) derp_bulk_shed: bool,
    pub(super) logical_ifindex: i32,
}

/// Native Tailscale AF_XDP runtime state owned by `Coordinator` and shared
/// lock-free onto every worker via `ForwardingState.tailscale`.
pub(crate) struct TailscaleRuntime {
    /// 1-instruction relaxed bail-out for non-Tailscale packets on the hot path.
    claimed_fast: AtomicBool,
    /// Lock-free claim config snapshot (swapped under `control_lock`).
    claim: Arc<ArcSwapOption<TailscaleClaimConfig>>,
    /// Lock-free `#19592` WireGuard engine.
    wg_engine: Arc<ArcSwapOption<WgEngine>>,
    /// Lock-free peer table snapshot (swapped under `control_lock`).
    peers: Arc<ArcSwap<FxHashMap<[u8; 32], Arc<TailscalePeerMeta>>>>,
    /// Lock-free compiled Tailnet ACL (`PacketFilter`) snapshot (#19966).
    pub(super) packet_filter: Arc<ArcSwap<CompiledPacketFilter>>,
    /// Shared per-worker logical-ingress MPSC queues (`#10597`) for DERP-decapped
    /// plaintext adjudication (#20021).
    pub(super) wg_uncovered_queues: Arc<EpochArcSwap<BTreeMap<u32, Arc<WgUncoveredIngressQueue>>>>,
    /// Read-only handle to the coordinator's published `(config_generation, fib_generation)`
    /// rotation gate for `#7167` / `#20021` DERP descriptor fencing.
    pub(super) runtime_view: Option<crate::afxdp::types::RuntimeViewReader>,
    /// Monotonic claim generation bumped on release or claim identity rotation (#20021).
    pub(super) claim_generation: AtomicU64,
    /// Authoritative HA RG runtime shared with `Coordinator.ha.rg_runtime` (10s lease-aware).
    ha_rg_runtime: Arc<EpochArcSwap<BTreeMap<i32, HAGroupRuntime>>>,
    /// Standalone active flag used ONLY when `ha_rg_id == 0`.
    standalone_ha_active: Arc<AtomicBool>,
    /// Serializes control-plane writers (`apply_claim`, `sync_peers`); NEVER taken on RX/TX.
    control_lock: Mutex<()>,
    punt_queue: Arc<DiscoPriorityPuntQueue>,
    /// Supervised Noise IK handshake/rekey driver state (#19608).
    handshake_shared: Arc<TailscaleHandshakeShared>,
    control_thread: Mutex<Option<TailscaleControlThreadHandle>>,
    pub(crate) rx_counters: AlignedRxCounters,
    pub(crate) tx_counters: AlignedTxCounters,
    pub(crate) standby_counters: AlignedStandbyCounters,
}

impl Drop for TailscaleRuntime {
    fn drop(&mut self) {
        stop_tailscale_control_thread(&self.control_thread, &self.handshake_shared);
    }
}

impl Default for TailscaleRuntime {
    fn default() -> Self {
        Self::new(
            Arc::new(EpochArcSwap::from_pointee(BTreeMap::new())),
            Arc::new(EpochArcSwap::from_pointee(BTreeMap::new())),
        )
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
        wg_uncovered_queues: Arc<EpochArcSwap<BTreeMap<u32, Arc<WgUncoveredIngressQueue>>>>,
    ) -> Self {
        Self {
            claimed_fast: AtomicBool::new(false),
            claim: Arc::new(ArcSwapOption::empty()),
            wg_engine: Arc::new(ArcSwapOption::empty()),
            peers: Arc::new(ArcSwap::from_pointee(FxHashMap::default())),
            packet_filter: Arc::new(ArcSwap::from_pointee(CompiledPacketFilter::unenforced())),
            wg_uncovered_queues,
            runtime_view: None,
            claim_generation: AtomicU64::new(1),
            ha_rg_runtime,
            standalone_ha_active: Arc::new(AtomicBool::new(false)),
            control_lock: Mutex::new(()),
            punt_queue: Arc::new(DiscoPriorityPuntQueue::new(
                DEFAULT_PUNT_QUEUE_CAPACITY,
                true,
            )),
            handshake_shared: Arc::new(TailscaleHandshakeShared::new()),
            control_thread: Mutex::new(None),
            rx_counters: AlignedRxCounters::new(),
            tx_counters: AlignedTxCounters::new(),
            standby_counters: AlignedStandbyCounters::new(),
        }
    }

    pub(in crate::afxdp) fn with_runtime_view(
        mut self,
        runtime_view: crate::afxdp::types::RuntimeViewReader,
    ) -> Self {
        self.runtime_view = Some(runtime_view);
        self
    }

    #[inline]
    pub(super) fn claim_snapshot(&self) -> Option<Arc<TailscaleClaimConfig>> {
        self.claim.load_full()
    }

    #[inline]
    pub(super) fn mark_peer_direct_failed(&self, pubkey: &[u8; 32]) {
        let guard = self.peers.load();
        if let Some(p) = guard.get(pubkey)
            && p.derp_region > 0
            && !p.direct_failed.load(Ordering::Relaxed)
        {
            p.direct_failed.store(true, Ordering::Release);
        }
    }

    #[inline]
    fn peer_prefers_derp_fallback(&self, pubkey: &[u8; 32]) -> bool {
        self.peers
            .load()
            .get(pubkey)
            .is_some_and(|p| p.derp_region > 0 && p.direct_failed.load(Ordering::Relaxed))
    }

    #[inline]
    pub(super) fn clear_peer_direct_failed(&self, pubkey: &[u8; 32]) {
        let guard = self.peers.load();
        if let Some(p) = guard.get(pubkey)
            && p.direct_failed.load(Ordering::Relaxed)
        {
            p.direct_failed.store(false, Ordering::Release);
        }
    }

    #[inline]
    pub(crate) fn is_claimed_fast(&self) -> bool {
        self.claimed_fast.load(Ordering::Relaxed)
    }

    /// Lock-free O(1) check whether `egress_ifindex` is the claimed Tailscale
    /// logical interface, avoiding linear forwarding-table scans on every
    /// forwarded packet (#19611) and tolerating recreated `ts0` link ifindexes.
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
        let Some(c) = claim.as_ref() else {
            return false;
        };
        if c.logical_ifindex > 0 {
            if c.logical_ifindex == egress_ifindex {
                return true;
            }
            // If the previously claimed logical_ifindex is still bound to the
            // claimed interface name, this egress_ifindex is a different link.
            if forwarding
                .ifindex_to_name
                .get(&c.logical_ifindex)
                .is_some_and(|n| n == &c.interface)
            {
                return false;
            }
        }
        if c.interface.is_empty() {
            return false;
        }
        forwarding
            .ifindex_to_name
            .get(&egress_ifindex)
            .is_some_and(|n| n == &c.interface)
            || forwarding
                .ifindex_to_config_name
                .get(&egress_ifindex)
                .is_some_and(|n| n == &c.interface)
    }

    /// 10s lease-aware, fail-closed HA active check bound to `Coordinator.ha.rg_runtime`.
    #[inline]
    pub(super) fn is_ha_active_for(&self, claim: &TailscaleClaimConfig) -> bool {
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
            self.claim_generation.fetch_add(1, Ordering::AcqRel);
            self.claimed_fast.store(false, Ordering::Release);
            self.claim.store(None);
            self.wg_engine.store(None);
            self.peers.store(Arc::new(FxHashMap::default()));
            self.packet_filter
                .store(Arc::new(CompiledPacketFilter::unenforced()));
            self.standalone_ha_active.store(false, Ordering::Release);
            self.punt_queue.clear();
            self.handshake_shared.clear();
            stop_tailscale_control_thread(&self.control_thread, &self.handshake_shared);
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
        let new_privkey: Option<Zeroizing<[u8; 32]>> =
            if !req.tailscale_local_privkey_hex.is_empty() {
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
            self.handshake_shared.clear();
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
        let is_active = self.is_ha_active_for(&cfg);
        let bind_key = (
            req.listen_port,
            transport_addr,
            transport_addr6,
            req.routing_instance.clone(),
        );
        let prev_claim = self.claim.load_full();
        let identity_changed = prev_claim.as_ref().is_none_or(|p| {
            p.interface != cfg.interface
                || p.logical_ifindex != cfg.logical_ifindex
                || p.zone != cfg.zone
                || p.routing_instance != cfg.routing_instance
        });
        if identity_changed {
            self.claim_generation.fetch_add(1, Ordering::AcqRel);
        }
        self.claim.store(Some(cfg));
        self.claimed_fast.store(true, Ordering::Release);

        // HA standby nodes MUST NOT spawn `tailscale-wg-ctrl` or bind/hold UDP
        // listen_port sockets (#19608/#19617/#19618).
        if !is_active {
            stop_tailscale_control_thread(&self.control_thread, &self.handshake_shared);
        } else if self.handshake_shared.auto_thread_enabled() {
            let need_spawn = {
                let guard = self
                    .control_thread
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                !guard.as_ref().is_some_and(|h| h.matches_bind(&bind_key))
            };
            if need_spawn {
                stop_tailscale_control_thread(&self.control_thread, &self.handshake_shared);
                let handle = spawn_tailscale_control_thread(
                    bind_key,
                    Arc::clone(&self.claim),
                    Arc::clone(&self.wg_engine),
                    Arc::clone(&self.peers),
                    Arc::clone(&self.ha_rg_runtime),
                    Arc::clone(&self.standalone_ha_active),
                    Arc::clone(&self.punt_queue),
                    Arc::clone(&self.handshake_shared),
                );
                *self
                    .control_thread
                    .lock()
                    .unwrap_or_else(|e| e.into_inner()) = Some(handle);
            }
            self.handshake_shared.notify();
        }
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
        let has_explicit_removes_raw = req.peers.iter().any(|pw| pw.remove);
        for pw in &req.peers {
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

            let pubkey = match decode_hex_32(&pw.public_key_hex) {
                Ok(pk) if pk != [0u8; 32] => pk,
                Ok(_) if any_key_field || has_explicit_removes_raw => {
                    return Err("tailscale_sync_peers: peer public key must be non-zero".into());
                }
                Err(e) if any_key_field || has_explicit_removes_raw => {
                    return Err(format!("tailscale_sync_peers: invalid peer pubkey: {e}"));
                }
                _ => continue, // #20163: skip malformed peer instead of blocking snapshot eviction
            };
            if pw.remove {
                ops.push(ValidatedOp::Remove(pubkey));
                continue;
            }
            // #20163: an unparseable, unspecified, or port-0 endpoint degrades
            // that peer to DERP-only (`None`) instead of aborting the whole
            // full-snapshot sync and preserving revoked peers.
            let endpoint = if pw.endpoint.is_empty() {
                None
            } else {
                match pw.endpoint.parse::<SocketAddr>() {
                    Ok(sa) if sa.port() != 0 && !sa.ip().is_unspecified() => Some(sa),
                    _ => None,
                }
            };
            if pw.allowed_ips.len() > MAX_ALLOWED_IPS_PER_PEER {
                // #20163: skip offending peer (>256 AllowedIPs) rather than
                // rejecting the full snapshot and keeping departed peers alive.
                continue;
            }
            let mut allowed_ips = Vec::with_capacity(pw.allowed_ips.len());
            let mut bad_cidr = false;
            for cidr in &pw.allowed_ips {
                match cidr.parse::<IpNet>() {
                    Ok(net) => allowed_ips.push(net),
                    Err(_) => {
                        bad_cidr = true;
                        break;
                    }
                }
            }
            if bad_cidr {
                continue;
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
        let has_explicit_removes = ops.iter().any(|op| matches!(op, ValidatedOp::Remove(_)));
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
                    let (rx_packets, tx_packets, direct_failed) = existing
                        .map(|p| {
                            // Preserve direct_failed across periodic resyncs of the
                            // same dead endpoint; reset when endpoint changes (#19968).
                            let df = if p.endpoint == endpoint {
                                Arc::clone(&p.direct_failed)
                            } else {
                                Arc::new(AtomicBool::new(false))
                            };
                            (Arc::clone(&p.rx_packets), Arc::clone(&p.tx_packets), df)
                        })
                        .unwrap_or_else(|| {
                            (
                                Arc::new(AtomicU64::new(0)),
                                Arc::new(AtomicU64::new(0)),
                                Arc::new(AtomicBool::new(false)),
                            )
                        });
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
                            direct_failed,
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
        // Sync authoritative endpoints (including `None` for DERP-only fallback)
        // so stale `WgPeer::live_endpoint` overrides never pin AF_XDP TX or
        // rekeys to an outdated address after DISCO roaming or coordinator moves (#19608/#19621).
        for p in next_peers.values() {
            engine.set_authoritative_endpoint(&p.pubkey, p.endpoint);
        }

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
        self.packet_filter.store(Arc::new(
            CompiledPacketFilter::from_wire(req.packet_filter_enforced, &req.packet_filter),
        ));
        self.handshake_shared.notify();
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
                    self.clear_peer_direct_failed(&pk);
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

            // Enforce destination-side Tailnet ACL (PacketFilter) before
            // admitting decapsulated inner traffic to zone policy (#19966).
            if !self
                .packet_filter
                .load()
                .allows(inner, inner_family, protocol, rel_l4_offset)
            {
                self.rx_counters
                    .wg_fastpath_drops
                    .fetch_add(1, Ordering::Relaxed);
                return WgDecapStage::Buffered;
            }

            let Some(logical_ifindex) = resolve_tailscale_logical_ifindex(claim, forwarding) else {
                self.rx_counters
                    .wg_fastpath_drops
                    .fetch_add(1, Ordering::Relaxed);
                return WgDecapStage::Buffered;
            };

            let Some((synthetic, mut inner_meta)) = build_logical_ingress_ethernet_packet(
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
            if inner_meta.ingress_zone == 0
                && !claim.zone.is_empty()
                && let Some(&zid) = forwarding.zone_name_to_id.get(&claim.zone)
            {
                inner_meta.ingress_zone = zid;
            }

            self.rx_counters
                .wg_fastpath_rx_packets
                .fetch_add(1, Ordering::Relaxed);
            self.rx_counters
                .wg_fastpath_rx_bytes
                .fetch_add(outcome.len as u64, Ordering::Relaxed);
            self.bump_peer_rx(&outcome.peer_pubkey);
            self.clear_peer_direct_failed(&outcome.peer_pubkey);
            engine.note_worker_observed_endpoint(
                &outcome.peer_pubkey,
                SocketAddr::new(src_ip, src_port),
            );
            return WgDecapStage::Decapped(inner_meta, synthetic);
        }

        if class == TailscaleDatagramClass::WgHandshake && is_valid_wg_handshake_frame(record) {
            if self
                .handshake_shared
                .enqueue_inbound(SocketAddr::new(src_ip, src_port), record)
            {
                self.punt_queue
                    .counters
                    .handshake_punted
                    .fetch_add(1, Ordering::Relaxed);
            } else {
                self.punt_queue
                    .counters
                    .queue_drops
                    .fetch_add(1, Ordering::Relaxed);
            }
            return WgDecapStage::Buffered;
        }

        let _ = self
            .punt_queue
            .try_enqueue_slice(src_ip, src_port, dst_ip, dst_port, class, record);
        WgDecapStage::Buffered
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
            let l3 = frame_l3_offset(inner_frame).or_else(|| {
                nibble_trusted_stamp(inner_frame, inner_l3_offset, inner_addr_family)
            })?;
            let pkt = inner_frame.get(l3..)?;
            inner_dst_ip(pkt, inner_addr_family)
        })?;
        let (peer_pubkey, peer_endpoint) = engine.peer_for_dest(inner_dst)?;
        if self.peer_prefers_derp_fallback(&peer_pubkey) {
            return None;
        }
        let peer_endpoint = peer_endpoint?;
        let judged_outer =
            self.resolve_underlay_egress(claim, forwarding, peer_endpoint.ip(), dynamic_neighbors)?;
        Some(judged_outer.egress_ifindex)
    }

    /// Lock-free check whether a forwarded packet egressing `ts0` targets a
    /// DERP-only peer (`endpoint == None && derp_region > 0`) that has no XSK
    /// physical TX binding and must run through `encap_egress_frame` ->
    /// `derp_egress` punt fallback (#19619).
    #[inline]
    pub(in crate::afxdp) fn is_relay_only_egress_candidate(
        &self,
        decision: &SessionDecision,
        forwarding: &ForwardingState,
        inner_frame: &[u8],
        inner_addr_family: u8,
        inner_l3_offset: u16,
    ) -> bool {
        if !self.matches_egress_ifindex_in(forwarding, decision.resolution.egress_ifindex) {
            return false;
        }
        let claim_guard = self.claim.load();
        let Some(claim) = claim_guard.as_ref() else {
            return false;
        };
        if !self.is_ha_active_for(claim) {
            return false;
        }
        let engine_guard = self.wg_engine.load();
        let Some(engine) = engine_guard.as_ref() else {
            return false;
        };
        let Some(inner_dst) = decision.nat.rewrite_dst.or_else(|| {
            let l3 = frame_l3_offset(inner_frame).or_else(|| {
                nibble_trusted_stamp(inner_frame, inner_l3_offset, inner_addr_family)
            })?;
            let pkt = inner_frame.get(l3..)?;
            inner_dst_ip(pkt, inner_addr_family)
        }) else {
            return false;
        };
        let Some((peer_pubkey, peer_endpoint)) = engine.peer_for_dest(inner_dst) else {
            return false;
        };
        let has_derp = self
            .peers
            .load()
            .get(&peer_pubkey)
            .is_some_and(|p| p.derp_region > 0);
        if !has_derp {
            return false;
        }
        if peer_endpoint.is_none() || self.peer_prefers_derp_fallback(&peer_pubkey) {
            return true;
        }
        // #19968: if the advertised direct endpoint has no resolvable underlay
        // egress route, treat the peer as DERP relay-eligible instead of
        // dropping at `missing_egress_binding`.
        peer_endpoint.is_some_and(|ep| {
            self.resolve_underlay_egress(claim, forwarding, ep.ip(), None)
                .is_none()
        })
    }

    /// Compute inner MTU for PMTUD/PTB on a Tailscale logical egress flow.
    pub(in crate::afxdp) fn inner_mtu_for_dst(
        &self,
        forwarding: &ForwardingState,
        inner_dst: Option<IpAddr>,
        dynamic_neighbors: Option<&Arc<ShardedNeighborMap>>,
    ) -> usize {
        const DERP_INNER_MTU: usize = 1280;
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
        let Some((peer_pubkey, peer_endpoint)) = engine.peer_for_dest(inner_dst) else {
            return 0;
        };
        let has_derp = self
            .peers
            .load()
            .get(&peer_pubkey)
            .is_some_and(|p| p.derp_region > 0);
        if self.peer_prefers_derp_fallback(&peer_pubkey) {
            return if has_derp { DERP_INNER_MTU } else { 0 };
        }
        let Some(peer_endpoint) = peer_endpoint else {
            return if has_derp { DERP_INNER_MTU } else { 0 };
        };
        let Some(judged_outer) =
            self.resolve_underlay_egress(claim, forwarding, peer_endpoint.ip(), dynamic_neighbors)
        else {
            return if has_derp { DERP_INNER_MTU } else { 0 };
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
        let effective_direct = if self.peer_prefers_derp_fallback(&peer_pubkey) {
            None
        } else {
            peer_endpoint.and_then(|ep| {
                self.resolve_underlay_egress(claim, forwarding, ep.ip(), dynamic_neighbors)
                    .map(|j| (ep, j))
            })
        };
        let Some((peer_endpoint, judged_outer)) = effective_direct else {
            // Relay-only, direct-failed, or unroutable-endpoint peer (#19619/#19968):
            // if a DERP region is assigned, latch direct_failed when an endpoint was
            // unroutable so handshakes also use DERP, then encap onto derp_egress.
            let derp_region = self
                .peers
                .load()
                .get(&peer_pubkey)
                .map(|p| p.derp_region)
                .unwrap_or(0);
            if derp_region > 0 {
                if peer_endpoint.is_some() {
                    self.mark_peer_direct_failed(&peer_pubkey);
                }
                let mut wg_buf = [0u8; 1984];
                match engine.try_encap_capped(&peer_pubkey, inner_packet, &mut wg_buf, 1420) {
                    Ok(outcome) => {
                        engine.note_encap_sent(&peer_pubkey, outcome);
                        let _ = self
                            .punt_queue
                            .try_enqueue_derp_egress_fallback(&peer_pubkey, &wg_buf[..outcome.len]);
                        self.bump_peer_tx(&peer_pubkey, 1);
                    }
                    Err(EncapError::NoSession) => {
                        if engine.request_handshake(&peer_pubkey, monotonic_nanos()) {
                            self.handshake_shared.notify_fast();
                        }
                    }
                    Err(_) => {}
                }
            }
            return None;
        };
        let outer_tos = inner_tos_byte(inner_packet, inner_meta.addr_family);

        let outer_v6 = peer_endpoint.is_ipv6();
        let outer_ip_len = if outer_v6 { 40 } else { 20 };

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
            let outcome = match engine.try_encap_capped(
                &peer_pubkey,
                inner_packet,
                out.get_mut(payload_start..payload_start + wg_record_max)?,
                inner_budget,
            ) {
                Ok(o) => o,
                Err(EncapError::NoSession) => {
                    if engine.request_handshake(&peer_pubkey, monotonic_nanos()) {
                        self.handshake_shared.notify_fast();
                    }
                    return None;
                }
                Err(_) => return None,
            };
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

    #[inline]
    pub(super) fn bump_peer_rx(&self, pubkey: &[u8; 32]) {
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
pub(super) fn resolve_tailscale_logical_ifindex(
    claim: &TailscaleClaimConfig,
    forwarding: &ForwardingState,
) -> Option<i32> {
    if claim.logical_ifindex > 0
        && (claim.interface.is_empty()
            || forwarding
                .ifindex_to_name
                .get(&claim.logical_ifindex)
                .is_none_or(|n| n == &claim.interface))
    {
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
            Some((IpAddr::V6(Ipv6Addr::from(s)), IpAddr::V6(Ipv6Addr::from(d))))
        }
        _ => None,
    }
}

#[cfg(test)]
#[path = "tailscale_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "tailscale_wave1_tests.rs"]
mod wave1_tests;
