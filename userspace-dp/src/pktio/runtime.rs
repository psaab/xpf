//! Runtime coordinator for pluggable non-AF_XDP `PktIo` ports (`af_packet`,
//! `in_memory`) and software TX GSO segmentation on `tx_port_batch` /
//! `inject_raw_l2` (#19808, #19980, #20037, #20041, #20271).
//!
//! # Production Scope vs. Test-Only Primitives (#20271, #20037, #20264)
//! - **Live in production**: `af_packet` raw-L2 TX (`pktio_inject_l2` for LCP
//!   TAP mirror frames), `in_memory` loopback (control-socket integration tests),
//!   and software TX GSO segmentation on `tx_port_batch`.
//! - **Not wired to production workers (rejected at `apply_config`)**:
//!   `memif` (no external `SOCK_SEQPACKET` peer handshake / region-FD passing,
//!   #20037), `vhost_user` (no guest vring negotiation, #20271), `bond`
//!   (no worker egress caller, #20271), and `tunnel_gro` (no worker WG decap
//!   caller, #20264/#20271). Their standalone component helpers remain
//!   `#[cfg(test)]`-only.
//! - **No frame-discarding poll thread (#19980)**: `PktIoRuntime` does NOT
//!   spawn a background thread that drains and discards `rx_batch` frames.
//!
//! # Fast-Path HPC Invariant
//! - Read-mostly config atomics live on their own 64-byte cache line
//!   (`PktIoHotConfig`) strictly isolated from write-heavy stats counters
//!   (`PktIoCounters`) to prevent false sharing.
//! - When standard AF_XDP is used without `pktio` ports or GSO enabled,
//!   `has_active_hooks()` returns `false` from a single relaxed atomic load —
//!   **zero locks, zero heap allocations, and zero background threads**.
//! - `ManagedPort` table lookups use `ArcSwap` (lock-free reads); each port
//!   owns its own per-port `Mutex` so I/O syscalls on one port never serialize
//!   another.

use super::afpacket::{AfPacketConfig, AfPacketPktIo};
#[cfg(test)]
use super::bond::{BondTable, bond_flow_hash_v4};
use super::gso::{self, GsoError, GsoStats};
#[cfg(test)]
use super::tunnel_gro::{TunnelGroBatch, TunnelGroStats};
use super::{
    InMemoryPktIo, PktBuf, PktIo, PktIoBackendKind, PktIoError, PktIoStats,
    VIRTIO_NET_HDR_F_NEEDS_CSUM, VIRTIO_NET_HDR_GSO_TCPV4, VIRTIO_NET_HDR_GSO_TCPV6, VirtioNetHdr,
};
use arc_swap::ArcSwap;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

/// Read-mostly configuration flags isolated on their own 64-byte cache line.
#[repr(align(64))]
pub(crate) struct PktIoHotConfig {
    fast_path_hooks_active: AtomicBool,
    gso_enabled: AtomicBool,
    tunnel_gro_enabled: AtomicBool,
    has_bonds: AtomicBool,
    tunnel_gro_max_flows: AtomicU32,
}

impl PktIoHotConfig {
    fn new() -> Self {
        Self {
            fast_path_hooks_active: AtomicBool::new(false),
            gso_enabled: AtomicBool::new(false),
            tunnel_gro_enabled: AtomicBool::new(false),
            has_bonds: AtomicBool::new(false),
            tunnel_gro_max_flows: AtomicU32::new(64),
        }
    }
}

/// Write-heavy packet counters isolated on a separate 64-byte cache line
/// (eliminates false sharing with `PktIoHotConfig` fast-path loads).
#[repr(align(64))]
pub(crate) struct PktIoCounters {
    gso_packets_in: AtomicU64,
    gso_segments_out: AtomicU64,
    gso_errors: AtomicU64,
    tunnel_gro_packets_in: AtomicU64,
    tunnel_gro_packets_out: AtomicU64,
    tunnel_gro_coalesced: AtomicU64,
    tunnel_gro_flushes: AtomicU64,
    l2_injected_packets: AtomicU64,
}

impl PktIoCounters {
    fn new() -> Self {
        Self {
            gso_packets_in: AtomicU64::new(0),
            gso_segments_out: AtomicU64::new(0),
            gso_errors: AtomicU64::new(0),
            tunnel_gro_packets_in: AtomicU64::new(0),
            tunnel_gro_packets_out: AtomicU64::new(0),
            tunnel_gro_coalesced: AtomicU64::new(0),
            tunnel_gro_flushes: AtomicU64::new(0),
            l2_injected_packets: AtomicU64::new(0),
        }
    }
}

/// Static-dispatch enum over live non-AF_XDP packet I/O backends (zero vtable).
pub(crate) enum LivePktIoPort {
    AfPacket(AfPacketPktIo),
    InMemory(InMemoryPktIo),
}

impl LivePktIoPort {
    #[inline]
    pub(crate) fn driver_name(&self) -> &'static str {
        match self {
            Self::AfPacket(p) => p.driver_name(),
            Self::InMemory(p) => p.driver_name(),
        }
    }

    #[inline]
    pub(crate) fn link_up(&self) -> bool {
        match self {
            Self::AfPacket(p) => p.link_up(),
            Self::InMemory(p) => p.link_up(),
        }
    }

    #[inline]
    pub(crate) fn stats(&self) -> PktIoStats {
        match self {
            Self::AfPacket(p) => p.stats(),
            Self::InMemory(p) => p.stats(),
        }
    }

    #[cfg(test)]
    pub(crate) fn rx_batch(&mut self, out: &mut [PktBuf]) -> Result<usize, PktIoError> {
        match self {
            Self::AfPacket(p) => p.rx_batch(out),
            Self::InMemory(p) => p.rx_batch(out),
        }
    }

    pub(crate) fn tx_batch(&mut self, pkts: &[PktBuf]) -> Result<usize, PktIoError> {
        match self {
            Self::AfPacket(p) => p.tx_batch(pkts),
            Self::InMemory(p) => p.tx_batch(pkts),
        }
    }
}

/// Test-only per-worker reusable Tunnel GRO state (#20264/#20271: not wired to
/// production worker WG decap).
#[cfg(test)]
pub(crate) struct WorkerTunnelGro {
    batch: TunnelGroBatch,
    max_flows: usize,
    bare_l3: bool,
}

#[cfg(test)]
impl WorkerTunnelGro {
    pub(crate) fn new_bare_l3(max_flows: usize) -> Self {
        let cap = max_flows.clamp(1, 4096);
        Self {
            batch: TunnelGroBatch::new_bare_l3(cap),
            max_flows: cap,
            bare_l3: true,
        }
    }

    /// Coalesces a burst of decrypted inner packets into `out` and flushes
    /// cumulative burst deltas to `runtime` once per burst.
    #[inline(never)]
    pub(crate) fn coalesce_burst(
        &mut self,
        runtime: &PktIoRuntime,
        pkts: impl IntoIterator<Item = PktBuf>,
        out: &mut Vec<PktBuf>,
    ) -> TunnelGroStats {
        let desired = runtime.hot.tunnel_gro_max_flows.load(Ordering::Relaxed) as usize;
        let desired = desired.clamp(1, 4096);
        if desired != self.max_flows {
            self.max_flows = desired;
            self.batch = if self.bare_l3 {
                TunnelGroBatch::new_bare_l3(desired)
            } else {
                TunnelGroBatch::new(desired)
            };
        }
        let before = self.batch.stats();
        for pkt in pkts {
            self.batch.push(pkt, out);
        }
        self.batch.flush_all(out);
        let after = self.batch.stats();
        let delta = TunnelGroStats {
            packets_in: after.packets_in.saturating_sub(before.packets_in),
            packets_out: after.packets_out.saturating_sub(before.packets_out),
            merged_segs: after.merged_segs.saturating_sub(before.merged_segs),
            trains_built: after.trains_built.saturating_sub(before.trains_built),
            passthrough_pkts: after
                .passthrough_pkts
                .saturating_sub(before.passthrough_pkts),
        };
        runtime.record_tunnel_gro_delta(delta);
        delta
    }
}

/// Configuration for one runtime-managed `PktIo` port.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RuntimePortConfig {
    pub(crate) name: String,
    pub(crate) driver: PktIoBackendKind,
    pub(crate) port_id: u16,
    pub(crate) ifindex: i32,
    pub(crate) socket_path: String,
    pub(crate) vnet_hdr: bool,
    pub(crate) gso_enabled: bool,
    pub(crate) mtu: u32,
}

/// Configuration for one LAG/bond group in `PktIoRuntime`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RuntimeBondConfig {
    pub(crate) bond_if_id: u16,
    pub(crate) name: String,
    pub(crate) members: Vec<u16>,
    /// `None` = all members active; `Some(vec)` = exact active subset (`Some([])` = all down).
    pub(crate) active_members: Option<Vec<u16>>,
}

/// Status snapshot for one active `PktIo` port.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct RuntimePortStatus {
    pub(crate) name: String,
    pub(crate) driver: String,
    pub(crate) port_id: u16,
    pub(crate) link_up: bool,
    pub(crate) rx_packets: u64,
    pub(crate) rx_bytes: u64,
    pub(crate) tx_packets: u64,
    pub(crate) tx_bytes: u64,
    pub(crate) tx_drops: u64,
}

/// Full runtime status snapshot exported via `pktio_status` control verb.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct RuntimePktIoStatus {
    pub(crate) compiled_drivers: Vec<String>,
    pub(crate) active_ports: Vec<RuntimePortStatus>,
    pub(crate) bonds: Vec<RuntimeBondConfig>,
    pub(crate) gso_enabled: bool,
    pub(crate) gso_packets_in: u64,
    pub(crate) gso_segments_out: u64,
    pub(crate) gso_errors: u64,
    pub(crate) tunnel_gro_enabled: bool,
    pub(crate) tunnel_gro_packets_in: u64,
    pub(crate) tunnel_gro_packets_out: u64,
    pub(crate) tunnel_gro_coalesced: u64,
    pub(crate) tunnel_gro_flushes: u64,
}

struct ManagedPort {
    cfg: RuntimePortConfig,
    io: LivePktIoPort,
}

/// Shared runtime owner for pluggable non-AF_XDP packet I/O ports and
/// software TX GSO segmentation.
pub(crate) struct PktIoRuntime {
    pub(crate) hot: PktIoHotConfig,
    pub(crate) counters: PktIoCounters,
    /// Test-only bond table (#20271: not wired to production worker egress).
    #[cfg(test)]
    bonds: ArcSwap<BondTable>,
    /// Lock-free port registry mapping port_id -> per-port locked `ManagedPort`.
    ports: Arc<ArcSwap<BTreeMap<u16, Arc<Mutex<ManagedPort>>>>>,
    /// Control-plane serialization for `apply_config`.
    ctrl_mu: Mutex<ControlState>,
}

struct ControlState {
    bond_configs: BTreeMap<u16, RuntimeBondConfig>,
}

impl Default for PktIoRuntime {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for PktIoRuntime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PktIoRuntime")
            .field("fast_path_hooks_active", &self.has_active_hooks())
            .field("gso_enabled", &self.gso_enabled())
            .field("tunnel_gro_enabled", &self.tunnel_gro_enabled())
            .field("has_bonds", &self.has_bonds())
            .finish()
    }
}

impl PktIoRuntime {
    pub(crate) fn new() -> Self {
        Self {
            hot: PktIoHotConfig::new(),
            counters: PktIoCounters::new(),
            #[cfg(test)]
            bonds: ArcSwap::from_pointee(BondTable::new()),
            ports: Arc::new(ArcSwap::from_pointee(BTreeMap::new())),
            ctrl_mu: Mutex::new(ControlState {
                bond_configs: BTreeMap::new(),
            }),
        }
    }

    /// Single-instruction fast-path check: `false` on standard AF_XDP deployments.
    #[inline(always)]
    pub(crate) fn has_active_hooks(&self) -> bool {
        self.hot.fast_path_hooks_active.load(Ordering::Relaxed)
    }

    #[inline(always)]
    pub(crate) fn gso_enabled(&self) -> bool {
        self.hot.gso_enabled.load(Ordering::Relaxed)
    }

    #[inline(always)]
    pub(crate) fn tunnel_gro_enabled(&self) -> bool {
        self.hot.tunnel_gro_enabled.load(Ordering::Relaxed)
    }

    #[inline(always)]
    pub(crate) fn has_bonds(&self) -> bool {
        self.hot.has_bonds.load(Ordering::Relaxed)
    }

    /// Reconciles configured `PktIo` ports and GSO settings from the control
    /// plane (`sync_pktio`).
    ///
    /// - Rejects unwired production features (`bonds`, `tunnel_gro_enabled`,
    ///   `memif`, `vhost_user`) explicitly (#20037, #20264, #20271) so status
    ///   never reports them active while no worker consumes them.
    /// - Reconciles ports **independently** (#20041): unchanged ports preserve
    ///   live handles and counters, valid ports and removals are always
    ///   published even if another port in the request failed to open (e.g. a
    ///   vanished veth), and any per-port open errors are surfaced afterward.
    pub(crate) fn apply_config(
        &self,
        ports: Vec<RuntimePortConfig>,
        bonds: Vec<RuntimeBondConfig>,
        gso_enabled: bool,
        tunnel_gro_enabled: bool,
        tunnel_gro_max_flows: u32,
    ) -> Result<(), String> {
        if !bonds.is_empty() {
            return Err(
                "pktio bonding is not wired to production worker egress (#20271)".to_string(),
            );
        }
        if tunnel_gro_enabled {
            return Err(
                "tunnel_gro is not wired to production worker decap (#20264/#20271)".to_string(),
            );
        }
        // Pre-validate all requested port drivers and port_id uniqueness BEFORE
        // opening any sockets or mutating live ports (#20037/#20041/#20271).
        // Partial reconciliation (open_errors) is reserved strictly for runtime
        // AfPacket open I/O failures (e.g., a vanished host veth).
        let mut seen_ids = std::collections::BTreeSet::new();
        for p in &ports {
            if !seen_ids.insert(p.port_id) {
                return Err(format!("duplicate pktio port_id {}", p.port_id));
            }
            if let Err(e) = validate_live_port_driver(p) {
                return Err(format!("open pktio port {}: {e}", p.name));
            }
        }
        let mut ctrl = self.ctrl_mu.lock().unwrap_or_else(|e| e.into_inner());
        let existing_ports = self.ports.load();

        let mut next_ports: BTreeMap<u16, Arc<Mutex<ManagedPort>>> = BTreeMap::new();
        let mut open_errors: Vec<String> = Vec::new();
        for p in ports {
            // Diff by (port_id, cfg): preserve unchanged live port handles & counters!
            if let Some(prev_arc) = existing_ports.get(&p.port_id) {
                let prev = prev_arc.lock().unwrap_or_else(|e| e.into_inner());
                if prev.cfg == p {
                    drop(prev);
                    next_ports.insert(p.port_id, Arc::clone(prev_arc));
                    continue;
                }
            }
            match open_live_port(&p) {
                Ok(io) => {
                    next_ports.insert(p.port_id, Arc::new(Mutex::new(ManagedPort { cfg: p, io })));
                }
                Err(e) => {
                    open_errors.push(format!("open pktio port {}: {e}", p.name));
                }
            }
        }

        let any_ports = !next_ports.is_empty();
        let max_flows = if tunnel_gro_max_flows == 0 {
            64
        } else {
            tunnel_gro_max_flows.min(4096)
        };

        // Always commit reconciled live ports & removals (#20041) so one
        // vanished veth cannot block removing or updating healthy ports.
        self.ports.store(Arc::new(next_ports));
        ctrl.bond_configs.clear();

        self.hot.gso_enabled.store(gso_enabled, Ordering::Release);
        self.hot.tunnel_gro_enabled.store(false, Ordering::Release);
        self.hot
            .tunnel_gro_max_flows
            .store(max_flows, Ordering::Release);
        self.hot.has_bonds.store(false, Ordering::Release);
        self.hot
            .fast_path_hooks_active
            .store(gso_enabled || any_ports, Ordering::Release);

        if !open_errors.is_empty() {
            return Err(open_errors.join("; "));
        }
        Ok(())
    }

    /// Test-only helper enabling bond and Tunnel GRO component exercises in
    /// unit tests without exposing unwired features through production
    /// `apply_config` (#20264/#20271).
    #[cfg(test)]
    pub(crate) fn apply_config_with_unwired_for_test(
        &self,
        ports: Vec<RuntimePortConfig>,
        bonds: Vec<RuntimeBondConfig>,
        gso_enabled: bool,
        tunnel_gro_enabled: bool,
        tunnel_gro_max_flows: u32,
    ) -> Result<(), String> {
        let mut ctrl = self.ctrl_mu.lock().unwrap_or_else(|e| e.into_inner());
        let existing_ports = self.ports.load();

        let mut next_ports: BTreeMap<u16, Arc<Mutex<ManagedPort>>> = BTreeMap::new();
        for p in ports {
            if next_ports.contains_key(&p.port_id) {
                return Err(format!("duplicate pktio port_id {}", p.port_id));
            }
            if let Some(prev_arc) = existing_ports.get(&p.port_id) {
                let prev = prev_arc.lock().unwrap_or_else(|e| e.into_inner());
                if prev.cfg == p {
                    drop(prev);
                    next_ports.insert(p.port_id, Arc::clone(prev_arc));
                    continue;
                }
            }
            let io = open_live_port(&p).map_err(|e| format!("open pktio port {}: {e}", p.name))?;
            next_ports.insert(p.port_id, Arc::new(Mutex::new(ManagedPort { cfg: p, io })));
        }

        let mut next_bond_table = BondTable::new();
        let mut next_bond_cfgs = BTreeMap::new();
        for mut b in bonds {
            if b.members.is_empty() {
                return Err(format!("bond {} has no members", b.name));
            }
            next_bond_table
                .add_bond(b.bond_if_id, b.name.clone(), [0u8; 6], &b.members)
                .map_err(|e| format!("bond {}: {e}", b.name))?;
            if let Some(ref active) = b.active_members {
                for &m in &b.members {
                    let up = active.contains(&m);
                    next_bond_table.set_member_carrier(m, up);
                }
            }
            if let Some(group) = next_bond_table.get_bond(b.bond_if_id) {
                b.active_members = Some(group.active_members().to_vec());
            }
            next_bond_cfgs.insert(b.bond_if_id, b);
        }

        let any_bonds = !next_bond_cfgs.is_empty();
        let any_ports = !next_ports.is_empty();
        let max_flows = if tunnel_gro_max_flows == 0 {
            64
        } else {
            tunnel_gro_max_flows.min(4096)
        };

        self.ports.store(Arc::new(next_ports));
        self.bonds.store(Arc::new(next_bond_table));
        ctrl.bond_configs = next_bond_cfgs;

        self.hot.gso_enabled.store(gso_enabled, Ordering::Release);
        self.hot
            .tunnel_gro_enabled
            .store(tunnel_gro_enabled, Ordering::Release);
        self.hot
            .tunnel_gro_max_flows
            .store(max_flows, Ordering::Release);
        self.hot.has_bonds.store(any_bonds, Ordering::Release);
        self.hot.fast_path_hooks_active.store(
            gso_enabled || tunnel_gro_enabled || any_bonds || any_ports,
            Ordering::Release,
        );
        Ok(())
    }

    /// Test-only bond carrier update (#20271).
    #[cfg(test)]
    pub(crate) fn set_bond_member_carrier(&self, phys_port: u16, up: bool) {
        let mut ctrl = self.ctrl_mu.lock().unwrap_or_else(|e| e.into_inner());
        let mut next_table = BondTable::new();
        for cfg in ctrl.bond_configs.values_mut() {
            if next_table
                .add_bond(cfg.bond_if_id, cfg.name.clone(), [0u8; 6], &cfg.members)
                .is_err()
            {
                continue;
            }
            if let Some(ref prev_active) = cfg.active_members {
                for &m in &cfg.members {
                    let member_up = if m == phys_port {
                        up
                    } else {
                        prev_active.contains(&m)
                    };
                    next_table.set_member_carrier(m, member_up);
                }
            } else {
                next_table.set_member_carrier(phys_port, up);
            }
            if let Some(group) = next_table.get_bond(cfg.bond_if_id) {
                cfg.active_members = Some(group.active_members().to_vec());
            }
        }
        self.bonds.store(Arc::new(next_table));
    }

    /// Test-only LAG/bond egress port selection for IPv4 flows (#20271).
    #[cfg(test)]
    #[inline]
    pub(crate) fn select_bond_egress_v4(
        &self,
        logical_if_id: u16,
        src_ip: [u8; 4],
        dst_ip: [u8; 4],
        proto: u8,
        src_port: u16,
        dst_port: u16,
    ) -> Option<u16> {
        if !self.has_bonds() {
            return None;
        }
        let hash = bond_flow_hash_v4(src_ip, dst_ip, src_port, dst_port, proto);
        self.bonds.load().select_egress_port(logical_if_id, hash)
    }

    /// Cold-path software GSO segmentation hook invoked when `gso_enabled` is true.
    /// `seg_cap` is the maximum output packet byte length (e.g. 1514 for Ethernet MTU 1500).
    #[inline(never)]
    pub(crate) fn segment_tx_gso(
        &self,
        pkt: &PktBuf,
        seg_cap: usize,
        out: &mut Vec<PktBuf>,
    ) -> Result<usize, GsoError> {
        let mut stats = GsoStats::default();
        let cap = if seg_cap == 0 { 1514 } else { seg_cap };
        let res = gso::segment_packet(pkt, cap, out, &mut stats);
        self.counters
            .gso_packets_in
            .fetch_add(stats.frames_segmented, Ordering::Relaxed);
        self.counters
            .gso_segments_out
            .fetch_add(stats.segments_out, Ordering::Relaxed);
        self.counters
            .gso_errors
            .fetch_add(stats.drop_bad_frame, Ordering::Relaxed);
        res
    }

    #[cfg(test)]
    #[inline(never)]
    pub(crate) fn record_tunnel_gro_delta(&self, st: TunnelGroStats) {
        self.counters
            .tunnel_gro_packets_in
            .fetch_add(st.packets_in, Ordering::Relaxed);
        self.counters
            .tunnel_gro_packets_out
            .fetch_add(st.packets_out, Ordering::Relaxed);
        self.counters
            .tunnel_gro_coalesced
            .fetch_add(st.merged_segs, Ordering::Relaxed);
        self.counters
            .tunnel_gro_flushes
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Transmits a packet batch on a runtime-managed non-AF_XDP port using the
    /// port's own per-port lock (no global lock contention). Applies software
    /// GSO segmentation with parsed L2/IP/TCP header lengths when enabled.
    #[inline(never)]
    pub(crate) fn tx_port_batch(&self, port_id: u16, pkts: &[PktBuf]) -> Result<usize, PktIoError> {
        let table = self.ports.load();
        let Some(port_arc) = table.get(&port_id) else {
            return Err(PktIoError::InvalidConfig(format!(
                "unknown pktio port_id {port_id}"
            )));
        };
        let mut port = port_arc.lock().unwrap_or_else(|e| e.into_inner());
        let mtu = if port.cfg.mtu >= 68 {
            port.cfg.mtu as usize
        } else {
            1500
        };
        let seg_cap = mtu + 18;

        let gso_active = self.gso_enabled() || port.cfg.gso_enabled;
        if gso_active
            && pkts
                .iter()
                .any(|p| p.vnet_hdr.has_gso() || p.data.len() > seg_cap)
        {
            let mut expanded = Vec::with_capacity(pkts.len() * 2);
            for pkt in pkts {
                if pkt.vnet_hdr.has_gso() {
                    self.segment_tx_gso(pkt, seg_cap, &mut expanded)
                        .map_err(|e| PktIoError::Protocol(format!("gso error: {e:?}")))?;
                } else if pkt.data.len() > seg_cap {
                    if let Some(auto_vnet) = derive_tcp_gso_vnet_hdr(&pkt.data, mtu) {
                        let marked = PktBuf {
                            data: pkt.data.clone(),
                            vnet_hdr: auto_vnet,
                            ..*pkt
                        };
                        self.segment_tx_gso(&marked, seg_cap, &mut expanded)
                            .map_err(|e| PktIoError::Protocol(format!("gso error: {e:?}")))?;
                    } else {
                        expanded.push(pkt.clone());
                    }
                } else {
                    expanded.push(pkt.clone());
                }
            }
            return port.io.tx_batch(&expanded);
        }
        port.io.tx_batch(pkts)
    }

    /// Receives a packet batch from a runtime-managed non-AF_XDP port using the
    /// port's own per-port lock (test-only until worker RX integration lands,
    /// #19980).
    #[cfg(test)]
    #[inline(never)]
    pub(crate) fn rx_port_batch(
        &self,
        port_id: u16,
        out: &mut [PktBuf],
    ) -> Result<usize, PktIoError> {
        let table = self.ports.load();
        let Some(port_arc) = table.get(&port_id) else {
            return Err(PktIoError::InvalidConfig(format!(
                "unknown pktio port_id {port_id}"
            )));
        };
        let mut port = port_arc.lock().unwrap_or_else(|e| e.into_inner());
        port.io.rx_batch(out)
    }

    /// Injects a complete L2 Ethernet frame (e.g. LCP TAP mirror control-plane
    /// frame) onto `port_id` preserving every byte verbatim (#19808).
    #[inline(never)]
    pub(crate) fn inject_raw_l2(&self, port_id: u16, bytes: &[u8]) -> Result<usize, PktIoError> {
        if bytes.len() < 14 {
            return Err(PktIoError::InvalidConfig(
                "raw L2 frame shorter than 14-byte Ethernet header".into(),
            ));
        }
        let pkt = PktBuf::with_vnet_hdr(bytes, VirtioNetHdr::default());
        let sent = self.tx_port_batch(port_id, &[pkt])?;
        self.counters
            .l2_injected_packets
            .fetch_add(sent as u64, Ordering::Relaxed);
        Ok(sent)
    }

    /// Builds a full observability status snapshot for the `pktio_status` verb.
    pub(crate) fn status_snapshot(&self) -> RuntimePktIoStatus {
        let table = self.ports.load();
        let active_ports = table
            .values()
            .map(|port_arc| {
                let p = port_arc.lock().unwrap_or_else(|e| e.into_inner());
                let st = p.io.stats();
                RuntimePortStatus {
                    name: p.cfg.name.clone(),
                    driver: p.io.driver_name().to_string(),
                    port_id: p.cfg.port_id,
                    link_up: p.io.link_up(),
                    rx_packets: st.rx_packets,
                    rx_bytes: st.rx_bytes,
                    tx_packets: st.tx_packets,
                    tx_bytes: st.tx_bytes,
                    tx_drops: st.tx_drops,
                }
            })
            .collect();
        let ctrl = self.ctrl_mu.lock().unwrap_or_else(|e| e.into_inner());
        let bonds = ctrl.bond_configs.values().cloned().collect();
        drop(ctrl);

        RuntimePktIoStatus {
            compiled_drivers: super::compiled_drivers()
                .into_iter()
                .map(str::to_string)
                .collect(),
            active_ports,
            bonds,
            gso_enabled: self.gso_enabled(),
            gso_packets_in: self.counters.gso_packets_in.load(Ordering::Relaxed),
            gso_segments_out: self.counters.gso_segments_out.load(Ordering::Relaxed),
            gso_errors: self.counters.gso_errors.load(Ordering::Relaxed),
            tunnel_gro_enabled: self.tunnel_gro_enabled(),
            tunnel_gro_packets_in: self.counters.tunnel_gro_packets_in.load(Ordering::Relaxed),
            tunnel_gro_packets_out: self.counters.tunnel_gro_packets_out.load(Ordering::Relaxed),
            tunnel_gro_coalesced: self.counters.tunnel_gro_coalesced.load(Ordering::Relaxed),
            tunnel_gro_flushes: self.counters.tunnel_gro_flushes.load(Ordering::Relaxed),
        }
    }
}

/// Parses real Ethernet (including optional 802.1Q VLAN), IPv4 IHL / IPv6
/// header, and TCP `doff` lengths to synthesize exact `VirtioNetHdr` GSO
/// metadata for oversized TCP frames (never hardcoding `+ 20`).
pub(crate) fn derive_tcp_gso_vnet_hdr(frame: &[u8], mtu: usize) -> Option<VirtioNetHdr> {
    let (l2_len, ethertype) = gso::GsoPlan::parse_l2(frame)?;
    let l3 = frame.get(l2_len..)?;
    let (gso_type, ip_hdr_len) = match ethertype {
        0x0800 => {
            if l3.len() < 20 || (l3[0] >> 4) != 4 || l3[9] != 6 {
                return None;
            }
            let ihl = ((l3[0] & 0x0f) as usize) * 4;
            if ihl < 20 || l3.len() < ihl + 20 {
                return None;
            }
            (VIRTIO_NET_HDR_GSO_TCPV4, ihl)
        }
        0x86dd => {
            if l3.len() < 60 || (l3[0] >> 4) != 6 || l3[6] != 6 {
                return None;
            }
            (VIRTIO_NET_HDR_GSO_TCPV6, 40)
        }
        _ => return None,
    };
    let tcp = l3.get(ip_hdr_len..)?;
    if tcp.len() < 20 {
        return None;
    }
    let tcp_hdr_len = ((tcp[12] >> 4) as usize) * 4;
    if tcp_hdr_len < 20 || tcp.len() < tcp_hdr_len {
        return None;
    }
    let total_hdr = l2_len + ip_hdr_len + tcp_hdr_len;
    if total_hdr > u16::MAX as usize || l2_len + ip_hdr_len > u16::MAX as usize {
        return None;
    }
    let mss = mtu.saturating_sub(ip_hdr_len + tcp_hdr_len);
    if mss == 0 || mss > u16::MAX as usize {
        return None;
    }
    Some(VirtioNetHdr {
        flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
        gso_type,
        hdr_len: total_hdr as u16,
        gso_size: mss as u16,
        csum_start: (l2_len + ip_hdr_len) as u16,
        csum_offset: 16,
    })
}

fn validate_live_port_driver(cfg: &RuntimePortConfig) -> Result<(), PktIoError> {
    match cfg.driver {
        PktIoBackendKind::AfPacket | PktIoBackendKind::InMemory => Ok(()),
        PktIoBackendKind::Memif => Err(PktIoError::InvalidConfig(
            "memif external peer SOCK_SEQPACKET handshake is not implemented (#20037)".into(),
        )),
        PktIoBackendKind::VhostUser => Err(PktIoError::InvalidConfig(
            "vhost_user guest negotiation is not implemented (#20271)".into(),
        )),
        PktIoBackendKind::AfXdp => Err(PktIoError::InvalidConfig(
            "af_xdp ports are managed by the AF_XDP binding plan, not pktio runtime".into(),
        )),
        PktIoBackendKind::Dpdk => Err(PktIoError::DriverUnavailable {
            driver: "dpdk",
            feature_hint: "rebuild with --features dpdk",
        }),
        PktIoBackendKind::Mlx5 => Err(PktIoError::DriverUnavailable {
            driver: "mlx5",
            feature_hint: "rebuild with --features mlx5",
        }),
    }
}

fn open_live_port(cfg: &RuntimePortConfig) -> Result<LivePktIoPort, PktIoError> {
    validate_live_port_driver(cfg)?;
    match cfg.driver {
        PktIoBackendKind::AfPacket => {
            let ap_cfg = AfPacketConfig::new(cfg.name.clone(), cfg.port_id, cfg.vnet_hdr);
            let io = AfPacketPktIo::open(&ap_cfg)?;
            Ok(LivePktIoPort::AfPacket(io))
        }
        PktIoBackendKind::InMemory => Ok(LivePktIoPort::InMemory(InMemoryPktIo::loopback(256))),
        PktIoBackendKind::Memif
        | PktIoBackendKind::VhostUser
        | PktIoBackendKind::AfXdp
        | PktIoBackendKind::Dpdk
        | PktIoBackendKind::Mlx5 => unreachable!("validated by validate_live_port_driver"),
    }
}

#[cfg(test)]
#[path = "runtime_tests.rs"]
mod tests;
