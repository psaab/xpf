#![allow(dead_code)] // #19590: Phase-1 pluggable PktIo abstraction & driver seams; worker dispatch integrates incrementally.

//! Zero-overhead pluggable packet I/O (`PktIo`) abstraction and backends.
//!
//! Designed for static dispatch (monomorphized worker loops `fn run<P: PktIo>`)
//! so the existing AF_XDP fast path pays zero vtable or dynamic-allocation tax
//! while unlocking `AF_PACKET` (`TPACKET_V3` + `PACKET_VNET_HDR`), `memif`,
//! `vhost-user`, and feature-gated `dpdk` / `mlx5` kernel-bypass seams.

pub(crate) mod afpacket;
pub(crate) mod bond;
pub(crate) mod dpdk;
pub(crate) mod gso;
pub(crate) mod memif;
pub(crate) mod mlx5;
pub(crate) mod runtime;
pub(crate) mod tunnel_gro;
pub(crate) mod vhostuser;

use std::collections::VecDeque;
use std::fmt;
use std::sync::{Arc, Mutex};

/// Virtio-net header flags (`linux/virtio_net.h`).
pub(crate) const VIRTIO_NET_HDR_F_NEEDS_CSUM: u8 = 0x01;
pub(crate) const VIRTIO_NET_HDR_F_DATA_VALID: u8 = 0x02;

/// Virtio-net GSO types (`linux/virtio_net.h`).
pub(crate) const VIRTIO_NET_HDR_GSO_NONE: u8 = 0x00;
pub(crate) const VIRTIO_NET_HDR_GSO_TCPV4: u8 = 0x01;
pub(crate) const VIRTIO_NET_HDR_GSO_UDP: u8 = 0x03;
pub(crate) const VIRTIO_NET_HDR_GSO_TCPV6: u8 = 0x04;
pub(crate) const VIRTIO_NET_HDR_GSO_UDP_L4: u8 = 0x05;
pub(crate) const VIRTIO_NET_HDR_GSO_ECN: u8 = 0x80;

/// Standard 10-byte `struct virtio_net_hdr` used by `PACKET_VNET_HDR`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct VirtioNetHdr {
    pub(crate) flags: u8,
    pub(crate) gso_type: u8,
    pub(crate) hdr_len: u16,
    pub(crate) gso_size: u16,
    pub(crate) csum_start: u16,
    pub(crate) csum_offset: u16,
}

impl VirtioNetHdr {
    pub(crate) const SIZE: usize = 10;

    #[inline]
    pub(crate) fn base_gso_type(self) -> u8 {
        self.gso_type & !VIRTIO_NET_HDR_GSO_ECN
    }

    #[inline]
    pub(crate) fn has_gso(self) -> bool {
        self.base_gso_type() != VIRTIO_NET_HDR_GSO_NONE
    }

    #[inline]
    pub(crate) fn has_ecn(self) -> bool {
        (self.gso_type & VIRTIO_NET_HDR_GSO_ECN) != 0
    }

    #[inline]
    pub(crate) fn to_le_bytes(self) -> [u8; Self::SIZE] {
        let mut b = [0u8; Self::SIZE];
        b[0] = self.flags;
        b[1] = self.gso_type;
        b[2..4].copy_from_slice(&self.hdr_len.to_le_bytes());
        b[4..6].copy_from_slice(&self.gso_size.to_le_bytes());
        b[6..8].copy_from_slice(&self.csum_start.to_le_bytes());
        b[8..10].copy_from_slice(&self.csum_offset.to_le_bytes());
        b
    }

    #[inline]
    pub(crate) fn from_le_bytes(b: &[u8]) -> Option<Self> {
        if b.len() < Self::SIZE {
            return None;
        }
        Some(Self {
            flags: b[0],
            gso_type: b[1],
            hdr_len: u16::from_le_bytes([b[2], b[3]]),
            gso_size: u16::from_le_bytes([b[4], b[5]]),
            csum_start: u16::from_le_bytes([b[6], b[7]]),
            csum_offset: u16::from_le_bytes([b[8], b[9]]),
        })
    }
}

/// 12-byte mergeable virtio-net header (`struct virtio_net_hdr_mrg_rxbuf`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct VirtioNetHdrMrg {
    pub(crate) hdr: VirtioNetHdr,
    pub(crate) num_buffers: u16,
}

impl VirtioNetHdrMrg {
    pub(crate) const SIZE: usize = 12;

    #[inline]
    pub(crate) fn to_le_bytes(self) -> [u8; Self::SIZE] {
        let mut b = [0u8; Self::SIZE];
        b[..10].copy_from_slice(&self.hdr.to_le_bytes());
        b[10..12].copy_from_slice(&self.num_buffers.to_le_bytes());
        b
    }

    #[inline]
    pub(crate) fn from_le_bytes(b: &[u8]) -> Option<Self> {
        if b.len() < Self::SIZE {
            return None;
        }
        let hdr = VirtioNetHdr::from_le_bytes(&b[..10])?;
        let num_buffers = u16::from_le_bytes([b[10], b[11]]);
        Some(Self { hdr, num_buffers })
    }
}

/// Hardware / backend offload capability bitset advertised by a `PktIo` driver.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct HwOffloadCaps {
    pub(crate) rx_csum: bool,
    pub(crate) tx_csum: bool,
    pub(crate) tcp_gso_v4: bool,
    pub(crate) tcp_gso_v6: bool,
    pub(crate) udp_uso: bool,
    pub(crate) vnet_hdr: bool,
    pub(crate) vlan_offload: bool,
    pub(crate) zero_copy: bool,
    pub(crate) scatter_gather: bool,
}

impl HwOffloadCaps {
    #[inline]
    pub(crate) fn supports_gso_type(self, gso_type: u8) -> bool {
        match gso_type & !VIRTIO_NET_HDR_GSO_ECN {
            VIRTIO_NET_HDR_GSO_NONE => true,
            VIRTIO_NET_HDR_GSO_TCPV4 => self.vnet_hdr && self.tcp_gso_v4,
            VIRTIO_NET_HDR_GSO_TCPV6 => self.vnet_hdr && self.tcp_gso_v6,
            VIRTIO_NET_HDR_GSO_UDP_L4 => self.vnet_hdr && self.udp_uso,
            _ => false,
        }
    }
}

/// Per-port packet I/O statistics snapshot.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct PktIoStats {
    pub(crate) rx_packets: u64,
    pub(crate) rx_bytes: u64,
    pub(crate) rx_drops: u64,
    pub(crate) tx_packets: u64,
    pub(crate) tx_bytes: u64,
    pub(crate) tx_drops: u64,
    pub(crate) tx_retries: u64,
}

/// Owned packet buffer with inline offload, VLAN, and L2/L3 framing metadata.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct PktBuf {
    pub(crate) data: Vec<u8>,
    pub(crate) vnet_hdr: VirtioNetHdr,
    pub(crate) rx_port: u16,
    pub(crate) tx_port: u16,
    pub(crate) vlan_tci: u16,
    pub(crate) has_vlan_tci: bool,
    /// True when `data` begins directly at the L3 IP header (no Ethernet header),
    /// e.g., decrypted WireGuard inner IP payloads.
    pub(crate) is_bare_l3: bool,
}

impl PktBuf {
    #[inline]
    pub(crate) fn from_slice(bytes: &[u8]) -> Self {
        Self {
            data: bytes.to_vec(),
            ..Self::default()
        }
    }

    #[inline]
    pub(crate) fn with_vnet_hdr(bytes: &[u8], vnet_hdr: VirtioNetHdr) -> Self {
        Self {
            data: bytes.to_vec(),
            vnet_hdr,
            ..Self::default()
        }
    }

    #[inline]
    pub(crate) fn bare_l3(bytes: &[u8]) -> Self {
        Self {
            data: bytes.to_vec(),
            is_bare_l3: true,
            ..Self::default()
        }
    }

    #[inline]
    pub(crate) fn len(&self) -> usize {
        self.data.len()
    }

    #[inline]
    pub(crate) fn is_empty(&self) -> bool {
        self.data.is_empty()
    }
}

/// Typed error surface shared across all `PktIo` backends.
#[derive(Debug)]
pub(crate) enum PktIoError {
    DriverUnavailable {
        driver: &'static str,
        feature_hint: &'static str,
    },
    InvalidConfig(String),
    Io(std::io::Error),
    Protocol(String),
    RingFull,
    BufferTooSmall {
        need: usize,
        have: usize,
    },
    LinkDown,
}

impl fmt::Display for PktIoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DriverUnavailable {
                driver,
                feature_hint,
            } => write!(
                f,
                "pktio driver {driver:?} is unavailable ({feature_hint})"
            ),
            Self::InvalidConfig(msg) => write!(f, "pktio invalid config: {msg}"),
            Self::Io(err) => write!(f, "pktio I/O error: {err}"),
            Self::Protocol(msg) => write!(f, "pktio protocol error: {msg}"),
            Self::RingFull => write!(f, "pktio TX ring full"),
            Self::BufferTooSmall { need, have } => {
                write!(f, "pktio buffer too small: need {need} bytes, have {have}")
            }
            Self::LinkDown => write!(f, "pktio link is down"),
        }
    }
}

impl std::error::Error for PktIoError {}

impl From<std::io::Error> for PktIoError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}

/// Supported packet I/O backend kinds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum PktIoBackendKind {
    AfXdp,
    AfPacket,
    Memif,
    VhostUser,
    Dpdk,
    Mlx5,
    InMemory,
}

impl PktIoBackendKind {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::AfXdp => "af_xdp",
            Self::AfPacket => "af_packet",
            Self::Memif => "memif",
            Self::VhostUser => "vhost_user",
            Self::Dpdk => "dpdk",
            Self::Mlx5 => "mlx5",
            Self::InMemory => "in_memory",
        }
    }

    pub(crate) fn from_name(name: &str) -> Option<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "af_xdp" | "afxdp" | "xsk" => Some(Self::AfXdp),
            "af_packet" | "afpacket" | "tpacket_v3" => Some(Self::AfPacket),
            "memif" => Some(Self::Memif),
            "vhost_user" | "vhost-user" | "vhostuser" => Some(Self::VhostUser),
            "dpdk" => Some(Self::Dpdk),
            "mlx5" | "mlx5_verbs" | "mlx5-verbs" => Some(Self::Mlx5),
            "in_memory" | "in-memory" | "memory" => Some(Self::InMemory),
            _ => None,
        }
    }
}

/// Returns the list of packet I/O drivers compiled into this binary.
pub(crate) fn compiled_drivers() -> Vec<&'static str> {
    vec![
        "af_xdp",
        "af_packet",
        "memif",
        "vhost_user",
        "in_memory",
        #[cfg(feature = "dpdk")]
        "dpdk",
        #[cfg(feature = "mlx5")]
        "mlx5",
    ]
}

/// Zero-overhead monomorphizable packet I/O trait.
pub(crate) trait PktIo {
    fn driver_name(&self) -> &'static str;
    fn hw_offload_caps(&self) -> HwOffloadCaps;
    fn rx_batch(&mut self, out: &mut [PktBuf]) -> Result<usize, PktIoError>;
    fn tx_batch(&mut self, pkts: &[PktBuf]) -> Result<usize, PktIoError>;
    fn stats(&self) -> PktIoStats;

    #[inline]
    fn link_up(&self) -> bool {
        true
    }

    #[inline]
    fn flush(&mut self) -> Result<(), PktIoError> {
        Ok(())
    }
}

/// Monomorphized static-dispatch forwarding helper: drains up to `scratch.len()`
/// frames from `rx` and transmits them onto `tx` with zero vtable indirection.
#[inline]
pub(crate) fn forward_batch_static<R: PktIo, T: PktIo>(
    rx: &mut R,
    tx: &mut T,
    scratch: &mut [PktBuf],
) -> Result<usize, PktIoError> {
    let n = rx.rx_batch(scratch)?;
    if n == 0 {
        return Ok(0);
    }
    let sent = tx.tx_batch(&scratch[..n])?;
    tx.flush()?;
    Ok(sent)
}

#[derive(Debug)]
struct MemRing {
    queue: VecDeque<PktBuf>,
    capacity: usize,
}

impl MemRing {
    fn new(capacity: usize) -> Self {
        let cap = capacity.max(1);
        Self {
            queue: VecDeque::with_capacity(cap),
            capacity: cap,
        }
    }
}

/// In-memory `PktIo` backend for deterministic unit, soak, and pipeline tests.
pub(crate) struct InMemoryPktIo {
    rx: Arc<Mutex<MemRing>>,
    tx: Arc<Mutex<MemRing>>,
    caps: HwOffloadCaps,
    stats: PktIoStats,
    link_up: bool,
}

impl InMemoryPktIo {
    pub(crate) fn loopback(capacity: usize) -> Self {
        let ring = Arc::new(Mutex::new(MemRing::new(capacity)));
        Self {
            rx: Arc::clone(&ring),
            tx: ring,
            caps: HwOffloadCaps {
                rx_csum: true,
                tx_csum: true,
                tcp_gso_v4: true,
                tcp_gso_v6: true,
                udp_uso: true,
                vnet_hdr: true,
                vlan_offload: false,
                zero_copy: true,
                scatter_gather: false,
            },
            stats: PktIoStats::default(),
            link_up: true,
        }
    }

    pub(crate) fn pair(capacity: usize) -> (Self, Self) {
        let a_to_b = Arc::new(Mutex::new(MemRing::new(capacity)));
        let b_to_a = Arc::new(Mutex::new(MemRing::new(capacity)));
        let caps = HwOffloadCaps {
            rx_csum: true,
            tx_csum: true,
            tcp_gso_v4: true,
            tcp_gso_v6: true,
            udp_uso: true,
            vnet_hdr: true,
            vlan_offload: false,
            zero_copy: true,
            scatter_gather: false,
        };
        let left = Self {
            rx: Arc::clone(&b_to_a),
            tx: Arc::clone(&a_to_b),
            caps,
            stats: PktIoStats::default(),
            link_up: true,
        };
        let right = Self {
            rx: a_to_b,
            tx: b_to_a,
            caps,
            stats: PktIoStats::default(),
            link_up: true,
        };
        (left, right)
    }

    pub(crate) fn set_caps(&mut self, caps: HwOffloadCaps) {
        self.caps = caps;
    }

    pub(crate) fn set_link_up(&mut self, up: bool) {
        self.link_up = up;
    }

    pub(crate) fn inject_rx(&mut self, pkt: PktBuf) -> Result<(), PktIoError> {
        let mut ring = self.rx.lock().unwrap_or_else(|e| e.into_inner());
        if ring.queue.len() >= ring.capacity {
            self.stats.rx_drops += 1;
            return Err(PktIoError::RingFull);
        }
        ring.queue.push_back(pkt);
        Ok(())
    }
}

impl PktIo for InMemoryPktIo {
    #[inline]
    fn driver_name(&self) -> &'static str {
        "in_memory"
    }

    #[inline]
    fn hw_offload_caps(&self) -> HwOffloadCaps {
        self.caps
    }

    fn rx_batch(&mut self, out: &mut [PktBuf]) -> Result<usize, PktIoError> {
        if !self.link_up {
            return Ok(0);
        }
        let mut ring = self.rx.lock().unwrap_or_else(|e| e.into_inner());
        let mut count = 0usize;
        while count < out.len() {
            let Some(pkt) = ring.queue.pop_front() else {
                break;
            };
            self.stats.rx_packets += 1;
            self.stats.rx_bytes += pkt.data.len() as u64;
            out[count] = pkt;
            count += 1;
        }
        Ok(count)
    }

    fn tx_batch(&mut self, pkts: &[PktBuf]) -> Result<usize, PktIoError> {
        if !self.link_up {
            self.stats.tx_drops += pkts.len() as u64;
            return Err(PktIoError::LinkDown);
        }
        let mut ring = self.tx.lock().unwrap_or_else(|e| e.into_inner());
        let mut sent = 0usize;
        for pkt in pkts {
            if ring.queue.len() >= ring.capacity {
                self.stats.tx_retries += 1;
                break;
            }
            self.stats.tx_packets += 1;
            self.stats.tx_bytes += pkt.data.len() as u64;
            ring.queue.push_back(pkt.clone());
            sent += 1;
        }
        Ok(sent)
    }

    #[inline]
    fn stats(&self) -> PktIoStats {
        self.stats
    }

    #[inline]
    fn link_up(&self) -> bool {
        self.link_up
    }
}

#[cfg(test)]
#[path = "pktio_tests.rs"]
mod tests;
