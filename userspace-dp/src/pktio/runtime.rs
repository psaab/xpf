//! Live runtime coordinator for pluggable `PktIo` backends (`af_packet`,
//! `memif`, `vhost_user`, `in_memory`), lock-free LAG/bond active-member
//! hashing, software TX GSO segmentation, and per-worker RX Tunnel GRO
//! coalescing (#19808).
//!
//! # Fast-Path HPC Invariant
//! - Read-mostly config atomics live on their own 64-byte cache line
//!   (`PktIoHotConfig`) strictly isolated from write-heavy stats counters
//!   (`PktIoCounters`) to prevent false sharing.
//! - When standard AF_XDP is used without `pktio` ports, bonds, GSO, or
//!   Tunnel GRO enabled, `has_active_hooks()` returns `false` from a single
//!   relaxed atomic load — **zero locks, zero heap allocations, and zero
//!   background threads**.
//! - `BondTable` lookups and `ManagedPort` table lookups use `ArcSwap`
//!   (lock-free reads); each non-AF_XDP port owns its own per-port `Mutex`
//!   so I/O syscalls on one port never serialize another.

use super::afpacket::{AfPacketConfig, AfPacketPktIo};
use super::bond::{BondTable, bond_flow_hash_v4, bond_flow_hash_v6};
use super::gso::{self, GsoError, GsoStats};
use super::memif::{MEMIF_DEFAULT_BUF_SIZE, MEMIF_DEFAULT_LOG2_RING, MemifConfig, MemifPktIo};
use super::tunnel_gro::{TunnelGroBatch, TunnelGroStats};
use super::vhostuser::{VhostUserControlState, VhostUserPktIo};
use super::{
    InMemoryPktIo, PktBuf, PktIo, PktIoBackendKind, PktIoError, PktIoStats,
    VIRTIO_NET_HDR_F_NEEDS_CSUM, VIRTIO_NET_HDR_GSO_TCPV4, VIRTIO_NET_HDR_GSO_TCPV6, VirtioNetHdr,
};
use arc_swap::ArcSwap;
use std::collections::BTreeMap;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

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

/// Bound Unix listener socket owned by a `memif` or `vhost_user` port.
/// Unlinks the socket path on Drop only if its `(dev, ino)` still matches.
pub(crate) struct BoundUnixEndpoint {
    path: PathBuf,
    dev: u64,
    ino: u64,
    listener: UnixListener,
}

impl BoundUnixEndpoint {
    fn bind(sock_path: &str) -> Result<Self, PktIoError> {
        if sock_path.is_empty() || sock_path.contains('\0') {
            return Err(PktIoError::InvalidConfig("empty or NUL socket_path".into()));
        }
        let path = PathBuf::from(sock_path);
        if !path.is_absolute() {
            return Err(PktIoError::InvalidConfig(format!(
                "socket_path {sock_path:?} must be absolute"
            )));
        }
        if sock_path.len() > 107 {
            return Err(PktIoError::InvalidConfig(format!(
                "socket_path {sock_path:?} exceeds Linux sun_path ceiling"
            )));
        }
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        if let Ok(meta) = std::fs::symlink_metadata(&path) {
            if !meta.file_type().is_socket() {
                return Err(PktIoError::InvalidConfig(format!(
                    "refusing to unlink non-socket path {sock_path:?}"
                )));
            }
            let _ = std::fs::remove_file(&path);
        }
        let listener = UnixListener::bind(&path)?;
        listener.set_nonblocking(true)?;
        let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
        let meta = std::fs::symlink_metadata(&path)?;
        Ok(Self {
            path,
            dev: meta.dev(),
            ino: meta.ino(),
            listener,
        })
    }

    fn poll_accept_nonblocking(&self) {
        // Accept pending control handshake connections without blocking worker poll.
        let _ = self.listener.accept();
    }
}

impl Drop for BoundUnixEndpoint {
    fn drop(&mut self) {
        if let Ok(meta) = std::fs::symlink_metadata(&self.path) {
            if meta.file_type().is_socket() && meta.dev() == self.dev && meta.ino() == self.ino {
                let _ = std::fs::remove_file(&self.path);
            }
        }
    }
}

/// Static-dispatch enum over live non-AF_XDP packet I/O backends (zero vtable).
pub(crate) enum LivePktIoPort {
    AfPacket(AfPacketPktIo),
    Memif {
        cfg: MemifConfig,
        endpoint: Option<BoundUnixEndpoint>,
        master: MemifPktIo,
        _peer: MemifPktIo,
    },
    VhostUser {
        socket_path: String,
        endpoint: Option<BoundUnixEndpoint>,
        control: VhostUserControlState,
        port: Option<VhostUserPktIo>,
    },
    InMemory(InMemoryPktIo),
}

impl LivePktIoPort {
    #[inline]
    pub(crate) fn driver_name(&self) -> &'static str {
        match self {
            Self::AfPacket(p) => p.driver_name(),
            Self::Memif { master, .. } => master.driver_name(),
            Self::VhostUser { .. } => "vhost_user",
            Self::InMemory(p) => p.driver_name(),
        }
    }

    #[inline]
    pub(crate) fn link_up(&self) -> bool {
        match self {
            Self::AfPacket(p) => p.link_up(),
            Self::Memif { master, .. } => master.link_up(),
            Self::VhostUser { port, .. } => port.as_ref().is_some_and(PktIo::link_up),
            Self::InMemory(p) => p.link_up(),
        }
    }

    #[inline]
    pub(crate) fn stats(&self) -> PktIoStats {
        match self {
            Self::AfPacket(p) => p.stats(),
            Self::Memif { master, .. } => master.stats(),
            Self::VhostUser { port, .. } => {
                port.as_ref().map_or_else(PktIoStats::default, PktIo::stats)
            }
            Self::InMemory(p) => p.stats(),
        }
    }

    pub(crate) fn poll_control_endpoint(&self) {
        match self {
            Self::Memif {
                endpoint: Some(ep), ..
            }
            | Self::VhostUser {
                endpoint: Some(ep), ..
            } => ep.poll_accept_nonblocking(),
            _ => {}
        }
    }

    pub(crate) fn rx_batch(&mut self, out: &mut [PktBuf]) -> Result<usize, PktIoError> {
        match self {
            Self::AfPacket(p) => p.rx_batch(out),
            Self::Memif { master, .. } => master.rx_batch(out),
            Self::VhostUser { port, .. } => match port {
                Some(v) => v.rx_batch(out),
                None => Ok(0),
            },
            Self::InMemory(p) => p.rx_batch(out),
        }
    }

    pub(crate) fn tx_batch(&mut self, pkts: &[PktBuf]) -> Result<usize, PktIoError> {
        match self {
            Self::AfPacket(p) => p.tx_batch(pkts),
            Self::Memif { master, .. } => master.tx_batch(pkts),
            Self::VhostUser { port, .. } => match port {
                Some(v) => v.tx_batch(pkts),
                None => Err(PktIoError::LinkDown),
            },
            Self::InMemory(p) => p.tx_batch(pkts),
        }
    }
}

/// Per-worker reusable Tunnel GRO state (zero per-packet heap allocation,
/// zero shared locks; flushes counters to `PktIoRuntime` once per burst).
pub(crate) struct WorkerTunnelGro {
    batch: TunnelGroBatch,
    max_flows: usize,
    bare_l3: bool,
}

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

struct PollWorkerHandle {
    stop: Arc<AtomicBool>,
    join: Option<JoinHandle<()>>,
}

impl Drop for PollWorkerHandle {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(h) = self.join.take() {
            let _ = h.join();
        }
    }
}

/// Shared runtime owner for pluggable packet I/O, lock-free bond hashing, GSO,
/// and Tunnel GRO.
pub(crate) struct PktIoRuntime {
    pub(crate) hot: PktIoHotConfig,
    pub(crate) counters: PktIoCounters,
    /// Lock-free bond table for worker-thread egress selection & RX classification.
    bonds: ArcSwap<BondTable>,
    /// Lock-free port registry mapping port_id -> per-port locked `ManagedPort`.
    ports: Arc<ArcSwap<BTreeMap<u16, Arc<Mutex<ManagedPort>>>>>,
    /// Control-plane serialization for `apply_config`, bond carrier updates, and poll worker lifecycle.
    ctrl_mu: Mutex<ControlState>,
}

struct ControlState {
    bond_configs: BTreeMap<u16, RuntimeBondConfig>,
    poll_worker: Option<PollWorkerHandle>,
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
            bonds: ArcSwap::from_pointee(BondTable::new()),
            ports: Arc::new(ArcSwap::from_pointee(BTreeMap::new())),
            ctrl_mu: Mutex::new(ControlState {
                bond_configs: BTreeMap::new(),
                poll_worker: None,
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

    /// Reconciles configured `PktIo` ports, LAG/bond groups, GSO, and Tunnel GRO
    /// settings atomically from the control plane (`sync_pktio`).
    /// Unchanged ports keep their existing live handles and packet counters.
    pub(crate) fn apply_config(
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
            // Diff by (port_id, cfg): preserve unchanged live port handles & counters!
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
        let need_poll_worker = next_ports.values().any(|p| {
            let g = p.lock().unwrap_or_else(|e| e.into_inner());
            matches!(
                g.cfg.driver,
                PktIoBackendKind::AfPacket | PktIoBackendKind::Memif | PktIoBackendKind::VhostUser
            )
        });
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

        // Spawn a lightweight background control/RX poll worker ONLY when real
        // non-AF_XDP kernel/socket ports exist; stop it when none remain.
        if need_poll_worker && ctrl.poll_worker.is_none() {
            let stop = Arc::new(AtomicBool::new(false));
            let stop_c = Arc::clone(&stop);
            let ports_ref = Arc::clone(&self.ports);
            let join = std::thread::Builder::new()
                .name("pktio-poll".into())
                .spawn(move || {
                    let mut rx_scratch = vec![PktBuf::default(); 32];
                    while !stop_c.load(Ordering::Relaxed) {
                        let table = ports_ref.load();
                        let mut did_work = false;
                        for port_arc in table.values() {
                            let mut port = port_arc.lock().unwrap_or_else(|e| e.into_inner());
                            port.io.poll_control_endpoint();
                            if !matches!(port.io, LivePktIoPort::InMemory(_)) {
                                if let Ok(n) = port.io.rx_batch(&mut rx_scratch) {
                                    if n > 0 {
                                        did_work = true;
                                    }
                                }
                            }
                        }
                        if !did_work {
                            std::thread::sleep(Duration::from_millis(5));
                        }
                    }
                })
                .ok();
            ctrl.poll_worker = Some(PollWorkerHandle { stop, join });
        } else if !need_poll_worker {
            ctrl.poll_worker = None;
        }
        Ok(())
    }

    /// Updates carrier state for a physical bond member port and atomically
    /// publishes a fresh lock-free `BondTable` snapshot.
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

    /// Lock-free LAG/bond egress port selection for IPv4 flows.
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

    /// Lock-free LAG/bond egress port selection for IPv6 flows.
    #[inline]
    pub(crate) fn select_bond_egress_v6(
        &self,
        logical_if_id: u16,
        src_ip: [u8; 16],
        dst_ip: [u8; 16],
        proto: u8,
        src_port: u16,
        dst_port: u16,
    ) -> Option<u16> {
        if !self.has_bonds() {
            return None;
        }
        let hash = bond_flow_hash_v6(src_ip, dst_ip, src_port, dst_port, proto);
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

    /// Cold-path Tunnel GRO RX coalescing hook for L2 or bare-L3 (WireGuard) batches.
    #[inline(never)]
    pub(crate) fn coalesce_tunnel_gro_batch(
        &self,
        bare_l3: bool,
        pkts: Vec<PktBuf>,
        out: &mut Vec<PktBuf>,
    ) -> TunnelGroStats {
        let max_flows = self.hot.tunnel_gro_max_flows.load(Ordering::Relaxed) as usize;
        let mut batch = if bare_l3 {
            TunnelGroBatch::new_bare_l3(max_flows)
        } else {
            TunnelGroBatch::new(max_flows)
        };
        for pkt in pkts {
            batch.push(pkt, out);
        }
        batch.flush_all(out);
        let st = batch.stats();
        self.record_tunnel_gro_delta(st);
        st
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
    /// port's own per-port lock.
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

fn should_bind_unix_endpoint(sock_path: &str) -> bool {
    let p = Path::new(sock_path);
    p.parent().is_some_and(Path::exists) || !sock_path.starts_with("/run/xpf/")
}

fn open_live_port(cfg: &RuntimePortConfig) -> Result<LivePktIoPort, PktIoError> {
    match cfg.driver {
        PktIoBackendKind::AfPacket => {
            let ap_cfg = AfPacketConfig::new(cfg.name.clone(), cfg.port_id, cfg.vnet_hdr);
            let io = AfPacketPktIo::open(&ap_cfg)?;
            Ok(LivePktIoPort::AfPacket(io))
        }
        PktIoBackendKind::Memif => {
            if cfg.socket_path.is_empty() {
                return Err(PktIoError::InvalidConfig(
                    "memif port requires socket_path".into(),
                ));
            }
            let buf_size = if cfg.mtu >= 64 {
                (cfg.mtu as usize + 64).max(MEMIF_DEFAULT_BUF_SIZE)
            } else {
                MEMIF_DEFAULT_BUF_SIZE
            };
            let memif_cfg = MemifConfig {
                socket_path: cfg.socket_path.clone(),
                interface_id: u32::from(cfg.port_id),
                port_id: cfg.port_id,
                log2_ring_size: MEMIF_DEFAULT_LOG2_RING,
                buffer_size: buf_size,
                is_master: true,
            };
            let endpoint = if should_bind_unix_endpoint(&cfg.socket_path) {
                Some(BoundUnixEndpoint::bind(&cfg.socket_path)?)
            } else {
                None
            };
            let (master, peer) = MemifPktIo::new_pair(
                memif_cfg.log2_ring_size,
                memif_cfg.buffer_size,
                cfg.port_id,
                cfg.port_id,
            )?;
            Ok(LivePktIoPort::Memif {
                cfg: memif_cfg,
                endpoint,
                master,
                _peer: peer,
            })
        }
        PktIoBackendKind::VhostUser => {
            if cfg.socket_path.is_empty() {
                return Err(PktIoError::InvalidConfig(
                    "vhost_user port requires socket_path".into(),
                ));
            }
            let endpoint = if should_bind_unix_endpoint(&cfg.socket_path) {
                Some(BoundUnixEndpoint::bind(&cfg.socket_path)?)
            } else {
                None
            };
            Ok(LivePktIoPort::VhostUser {
                socket_path: cfg.socket_path.clone(),
                endpoint,
                control: VhostUserControlState::default(),
                port: None,
            })
        }
        PktIoBackendKind::InMemory => Ok(LivePktIoPort::InMemory(InMemoryPktIo::loopback(256))),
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

#[cfg(test)]
#[path = "runtime_tests.rs"]
mod tests;
