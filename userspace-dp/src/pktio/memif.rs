//! In-process `memif` v2.0 shared-memory ring primitive (test-only).
//!
//! NOTE (#20037): External `SOCK_SEQPACKET` peer handshake and shareable
//! memfd/region FD passing are NOT wired in production `PktIoRuntime`; this
//! module currently provides in-process paired anonymous rings for component
//! tests and codec verification only. Uses independent 16-bit atomics for
//! `flags` (offset 4), `head` (offset 6), and `tail` (offset 64) so producer TX
//! never clobbers consumer-owned flags, and validates all descriptor offsets
//! against the buffer sub-region so a peer can never alias ring header atomics.

use crate::pktio::{HwOffloadCaps, PktBuf, PktIo, PktIoError, PktIoStats, VirtioNetHdr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU16, Ordering};

pub(crate) const MEMIF_VERSION: u16 = 0x0200;
pub(crate) const MEMIF_COOKIE: u32 = 0x03E3_1F20;
pub(crate) const MEMIF_MSG_SIZE: usize = 128;
pub(crate) const MEMIF_MAX_REGION_SIZE: u64 = 1 << 30;
pub(crate) const MEMIF_RING_HDR_SIZE: usize = 128;
pub(crate) const MEMIF_DESC_SIZE: usize = 16;
pub(crate) const MEMIF_DEFAULT_LOG2_RING: u8 = 10;
pub(crate) const MEMIF_MAX_LOG2_RING: u8 = 14;
pub(crate) const MEMIF_DEFAULT_BUF_SIZE: usize = 2048;

pub(crate) const MEMIF_RING_FLAG_MASK_INT: u16 = 1 << 0;
pub(crate) const MEMIF_DESC_FLAG_NEXT: u16 = 1 << 0;
pub(crate) const MEMIF_ADD_RING_FLAG_S2M: u16 = 1 << 0;

/// Control-channel message discriminator (offset 0, u16 LE).
#[repr(u16)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MemifMsgType {
    None = 0,
    Ack = 1,
    Hello = 2,
    Init = 3,
    AddRegion = 4,
    AddRing = 5,
    Connect = 6,
    Connected = 7,
    Disconnect = 8,
}

impl MemifMsgType {
    pub(crate) fn from_u16(v: u16) -> Option<Self> {
        match v {
            0 => Some(Self::None),
            1 => Some(Self::Ack),
            2 => Some(Self::Hello),
            3 => Some(Self::Init),
            4 => Some(Self::AddRegion),
            5 => Some(Self::AddRing),
            6 => Some(Self::Connect),
            7 => Some(Self::Connected),
            8 => Some(Self::Disconnect),
            _ => None,
        }
    }
}

/// Decoded 128-byte `memif` v2.0 control message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum MemifControlMsg {
    Ack,
    Hello {
        name: [u8; 32],
        min_version: u16,
        max_version: u16,
        max_region: u16,
        max_m2s_ring: u16,
        max_s2m_ring: u16,
        max_log2_ring_size: u8,
    },
    Init {
        version: u16,
        id: u32,
        mode: u8,
        secret: [u8; 24],
        name: [u8; 32],
    },
    AddRegion {
        index: u16,
        size: u64,
    },
    AddRing {
        s2m: bool,
        index: u16,
        region: u16,
        offset: u32,
        log2_ring_size: u8,
        private_hdr_size: u16,
    },
    Connect {
        if_name: [u8; 32],
    },
    Connected {
        if_name: [u8; 32],
    },
    Disconnect {
        code: u32,
        reason: String,
    },
}

impl MemifControlMsg {
    pub(crate) fn encode(&self) -> [u8; MEMIF_MSG_SIZE] {
        let mut b = [0u8; MEMIF_MSG_SIZE];
        match self {
            Self::Ack => {
                b[0..2].copy_from_slice(&(MemifMsgType::Ack as u16).to_le_bytes());
            }
            Self::Hello {
                name,
                min_version,
                max_version,
                max_region,
                max_m2s_ring,
                max_s2m_ring,
                max_log2_ring_size,
            } => {
                b[0..2].copy_from_slice(&(MemifMsgType::Hello as u16).to_le_bytes());
                b[2..34].copy_from_slice(name);
                b[34..36].copy_from_slice(&min_version.to_le_bytes());
                b[36..38].copy_from_slice(&max_version.to_le_bytes());
                b[38..40].copy_from_slice(&max_region.to_le_bytes());
                b[40..42].copy_from_slice(&max_m2s_ring.to_le_bytes());
                b[42..44].copy_from_slice(&max_s2m_ring.to_le_bytes());
                b[44] = *max_log2_ring_size;
            }
            Self::Init {
                version,
                id,
                mode,
                secret,
                name,
            } => {
                b[0..2].copy_from_slice(&(MemifMsgType::Init as u16).to_le_bytes());
                b[2..4].copy_from_slice(&version.to_le_bytes());
                b[4..8].copy_from_slice(&id.to_le_bytes());
                b[8] = *mode;
                b[9..33].copy_from_slice(secret);
                b[33..65].copy_from_slice(name);
            }
            Self::AddRegion { index, size } => {
                b[0..2].copy_from_slice(&(MemifMsgType::AddRegion as u16).to_le_bytes());
                b[2..4].copy_from_slice(&index.to_le_bytes());
                b[4..12].copy_from_slice(&size.to_le_bytes());
            }
            Self::AddRing {
                s2m,
                index,
                region,
                offset,
                log2_ring_size,
                private_hdr_size,
            } => {
                b[0..2].copy_from_slice(&(MemifMsgType::AddRing as u16).to_le_bytes());
                let flags = if *s2m { MEMIF_ADD_RING_FLAG_S2M } else { 0 };
                b[2..4].copy_from_slice(&flags.to_le_bytes());
                b[4..6].copy_from_slice(&index.to_le_bytes());
                b[6..8].copy_from_slice(&region.to_le_bytes());
                b[8..12].copy_from_slice(&offset.to_le_bytes());
                b[12] = *log2_ring_size;
                b[13..15].copy_from_slice(&private_hdr_size.to_le_bytes());
            }
            Self::Connect { if_name } => {
                b[0..2].copy_from_slice(&(MemifMsgType::Connect as u16).to_le_bytes());
                b[2..34].copy_from_slice(if_name);
            }
            Self::Connected { if_name } => {
                b[0..2].copy_from_slice(&(MemifMsgType::Connected as u16).to_le_bytes());
                b[2..34].copy_from_slice(if_name);
            }
            Self::Disconnect { code, reason } => {
                b[0..2].copy_from_slice(&(MemifMsgType::Disconnect as u16).to_le_bytes());
                b[2..6].copy_from_slice(&code.to_le_bytes());
                let bytes = reason.as_bytes();
                let n = bytes.len().min(95);
                b[6..6 + n].copy_from_slice(&bytes[..n]);
            }
        }
        b
    }

    pub(crate) fn decode(b: &[u8]) -> Result<Self, PktIoError> {
        if b.len() != MEMIF_MSG_SIZE {
            return Err(PktIoError::Protocol(format!(
                "memif control message must be {MEMIF_MSG_SIZE} bytes, got {}",
                b.len()
            )));
        }
        let kind = MemifMsgType::from_u16(u16::from_le_bytes([b[0], b[1]]))
            .ok_or_else(|| PktIoError::Protocol("unknown memif message type".into()))?;
        match kind {
            MemifMsgType::Ack => Ok(Self::Ack),
            MemifMsgType::Hello => decode_hello(b),
            MemifMsgType::Init => decode_init(b),
            MemifMsgType::AddRegion => decode_add_region(b),
            MemifMsgType::AddRing => decode_add_ring(b),
            MemifMsgType::Connect => {
                let mut if_name = [0u8; 32];
                if_name.copy_from_slice(&b[2..34]);
                Ok(Self::Connect { if_name })
            }
            MemifMsgType::Connected => {
                let mut if_name = [0u8; 32];
                if_name.copy_from_slice(&b[2..34]);
                Ok(Self::Connected { if_name })
            }
            MemifMsgType::Disconnect => {
                let code = u32::from_le_bytes([b[2], b[3], b[4], b[5]]);
                let raw = &b[6..102];
                let end = raw.iter().position(|&c| c == 0).unwrap_or(raw.len());
                let reason = String::from_utf8_lossy(&raw[..end]).into_owned();
                Ok(Self::Disconnect { code, reason })
            }
            MemifMsgType::None => Err(PktIoError::Protocol("unexpected MEMIF_MSG_NONE".into())),
        }
    }
}

fn decode_hello(b: &[u8]) -> Result<MemifControlMsg, PktIoError> {
    let mut name = [0u8; 32];
    name.copy_from_slice(&b[2..34]);
    let min_version = u16::from_le_bytes([b[34], b[35]]);
    let max_version = u16::from_le_bytes([b[36], b[37]]);
    let max_log2_ring_size = b[44];
    if min_version == 0 || min_version > max_version {
        return Err(PktIoError::Protocol("invalid memif hello version range".into()));
    }
    if max_log2_ring_size == 0 || max_log2_ring_size > MEMIF_MAX_LOG2_RING {
        return Err(PktIoError::Protocol(format!(
            "invalid memif hello max_log2_ring_size {max_log2_ring_size}"
        )));
    }
    Ok(MemifControlMsg::Hello {
        name,
        min_version,
        max_version,
        max_region: u16::from_le_bytes([b[38], b[39]]),
        max_m2s_ring: u16::from_le_bytes([b[40], b[41]]),
        max_s2m_ring: u16::from_le_bytes([b[42], b[43]]),
        max_log2_ring_size,
    })
}

fn decode_init(b: &[u8]) -> Result<MemifControlMsg, PktIoError> {
    let version = u16::from_le_bytes([b[2], b[3]]);
    let mode = b[8];
    if version != MEMIF_VERSION {
        return Err(PktIoError::Protocol(format!(
            "unsupported memif version {version:#x}"
        )));
    }
    if mode > 2 {
        return Err(PktIoError::Protocol(format!("invalid memif mode {mode}")));
    }
    let mut secret = [0u8; 24];
    secret.copy_from_slice(&b[9..33]);
    let mut name = [0u8; 32];
    name.copy_from_slice(&b[33..65]);
    Ok(MemifControlMsg::Init {
        version,
        id: u32::from_le_bytes([b[4], b[5], b[6], b[7]]),
        mode,
        secret,
        name,
    })
}

fn decode_add_region(b: &[u8]) -> Result<MemifControlMsg, PktIoError> {
    let size = u64::from_le_bytes([b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11]]);
    if size == 0 || size > MEMIF_MAX_REGION_SIZE {
        return Err(PktIoError::Protocol(format!(
            "memif region size {size} exceeds cap {MEMIF_MAX_REGION_SIZE}"
        )));
    }
    Ok(MemifControlMsg::AddRegion {
        index: u16::from_le_bytes([b[2], b[3]]),
        size,
    })
}

fn decode_add_ring(b: &[u8]) -> Result<MemifControlMsg, PktIoError> {
    let private_hdr_size = u16::from_le_bytes([b[13], b[14]]);
    if private_hdr_size != 0 {
        return Err(PktIoError::Protocol(
            "memif private_hdr_size must be 0".into(),
        ));
    }
    let log2 = b[12];
    if log2 == 0 || log2 > MEMIF_MAX_LOG2_RING {
        return Err(PktIoError::Protocol(format!(
            "invalid memif log2_ring_size {log2}"
        )));
    }
    let offset = u32::from_le_bytes([b[8], b[9], b[10], b[11]]);
    if !offset.is_multiple_of(64) || u64::from(offset) >= MEMIF_MAX_REGION_SIZE {
        return Err(PktIoError::Protocol(format!(
            "invalid memif ring offset {offset}"
        )));
    }
    Ok(MemifControlMsg::AddRing {
        s2m: (u16::from_le_bytes([b[2], b[3]]) & MEMIF_ADD_RING_FLAG_S2M) != 0,
        index: u16::from_le_bytes([b[4], b[5]]),
        region: u16::from_le_bytes([b[6], b[7]]),
        offset,
        log2_ring_size: log2,
        private_hdr_size,
    })
}

/// Anonymous shared-memory region (`mmap(MAP_SHARED|MAP_ANONYMOUS)`) backing
/// `memif` rings and packet buffers.
pub(crate) struct SharedMemRegion {
    ptr: *mut u8,
    len: usize,
}

unsafe impl Send for SharedMemRegion {}
unsafe impl Sync for SharedMemRegion {}

impl SharedMemRegion {
    pub(crate) fn allocate(len: usize) -> Result<Self, PktIoError> {
        if len == 0 || (len as u64) > MEMIF_MAX_REGION_SIZE {
            return Err(PktIoError::InvalidConfig(format!(
                "invalid memif region size {len}"
            )));
        }
        let ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if ptr == libc::MAP_FAILED {
            return Err(PktIoError::Io(std::io::Error::last_os_error()));
        }
        Ok(Self {
            ptr: ptr.cast::<u8>(),
            len,
        })
    }

    #[inline]
    pub(crate) fn len(&self) -> usize {
        self.len
    }

    #[inline]
    pub(crate) fn as_ptr(&self) -> *mut u8 {
        self.ptr
    }
}

impl Drop for SharedMemRegion {
    fn drop(&mut self) {
        if !self.ptr.is_null() && self.len > 0 {
            unsafe {
                libc::munmap(self.ptr.cast::<libc::c_void>(), self.len);
            }
            self.ptr = std::ptr::null_mut();
        }
    }
}

/// View over one `memif` v2.0 shared-memory ring inside a `SharedMemRegion`.
#[derive(Clone)]
struct MemifRingView {
    region: Arc<SharedMemRegion>,
    base: usize,
    size: usize,
    mask: u16,
    buf_base: usize,
    buf_end: usize,
    buf_size: usize,
}

impl MemifRingView {
    fn ring_bytes(size: usize) -> Result<usize, PktIoError> {
        let desc_bytes = size
            .checked_mul(MEMIF_DESC_SIZE)
            .ok_or_else(|| PktIoError::InvalidConfig("memif ring size overflow".into()))?;
        MEMIF_RING_HDR_SIZE
            .checked_add(desc_bytes)
            .ok_or_else(|| PktIoError::InvalidConfig("memif ring size overflow".into()))
    }

    fn init(&self) {
        unsafe {
            std::ptr::write_bytes(self.region.as_ptr().add(self.base), 0, MEMIF_RING_HDR_SIZE);
            std::ptr::copy_nonoverlapping(
                MEMIF_COOKIE.to_le_bytes().as_ptr(),
                self.region.as_ptr().add(self.base),
                4,
            );
        }
        // Consumer initializes its interrupt mask flag at offset 4 cleanly.
        self.flags_atomic()
            .store(MEMIF_RING_FLAG_MASK_INT, Ordering::Release);
        for slot in 0..self.size {
            let buf_off = (self.buf_base + slot * self.buf_size) as u32;
            self.write_desc(slot as u16, 0, buf_off, self.buf_size as u32, 0);
        }
    }

    #[inline]
    fn cookie(&self) -> u32 {
        let mut b = [0u8; 4];
        unsafe {
            std::ptr::copy_nonoverlapping(self.region.as_ptr().add(self.base), b.as_mut_ptr(), 4);
        }
        u32::from_le_bytes(b)
    }

    #[inline]
    fn flags_atomic(&self) -> &AtomicU16 {
        // Offset 4 (2-byte aligned, consumer-owned interrupt flag).
        unsafe { &*self.region.as_ptr().add(self.base + 4).cast::<AtomicU16>() }
    }

    #[inline]
    fn head_atomic(&self) -> &AtomicU16 {
        // Offset 6 (2-byte aligned, producer-owned cursor — never touches flags at offset 4).
        unsafe { &*self.region.as_ptr().add(self.base + 6).cast::<AtomicU16>() }
    }

    #[inline]
    fn tail_atomic(&self) -> &AtomicU16 {
        // Offset 64 (separate 64-byte cache line, consumer-owned cursor).
        unsafe { &*self.region.as_ptr().add(self.base + 64).cast::<AtomicU16>() }
    }

    #[inline]
    fn load_head(&self) -> u16 {
        self.head_atomic().load(Ordering::Acquire)
    }

    #[inline]
    fn store_head(&self, head: u16) {
        self.head_atomic().store(head, Ordering::Release);
    }

    #[inline]
    fn load_tail(&self) -> u16 {
        self.tail_atomic().load(Ordering::Acquire)
    }

    #[inline]
    fn store_tail(&self, tail: u16) {
        self.tail_atomic().store(tail, Ordering::Release);
    }

    #[inline]
    fn desc_offset(&self, slot: u16) -> usize {
        self.base + MEMIF_RING_HDR_SIZE + usize::from(slot & self.mask) * MEMIF_DESC_SIZE
    }

    fn write_desc(&self, slot: u16, flags: u16, offset: u32, length: u32, region_idx: u16) {
        let off = self.desc_offset(slot);
        let mut raw = [0u8; MEMIF_DESC_SIZE];
        raw[0..2].copy_from_slice(&flags.to_le_bytes());
        raw[2..4].copy_from_slice(&region_idx.to_le_bytes());
        raw[4..8].copy_from_slice(&length.to_le_bytes());
        raw[8..12].copy_from_slice(&offset.to_le_bytes());
        unsafe {
            std::ptr::copy_nonoverlapping(raw.as_ptr(), self.region.as_ptr().add(off), MEMIF_DESC_SIZE);
        }
    }

    fn read_desc(&self, slot: u16) -> (u16, u16, u32, u32) {
        let off = self.desc_offset(slot);
        let mut raw = [0u8; MEMIF_DESC_SIZE];
        unsafe {
            std::ptr::copy_nonoverlapping(self.region.as_ptr().add(off), raw.as_mut_ptr(), MEMIF_DESC_SIZE);
        }
        (
            u16::from_le_bytes([raw[0], raw[1]]),
            u16::from_le_bytes([raw[2], raw[3]]),
            u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
        )
    }
}

/// Configuration for a `memif` interface.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct MemifConfig {
    pub(crate) socket_path: String,
    pub(crate) interface_id: u32,
    pub(crate) port_id: u16,
    pub(crate) log2_ring_size: u8,
    pub(crate) buffer_size: usize,
    pub(crate) is_master: bool,
}

impl Default for MemifConfig {
    fn default() -> Self {
        Self {
            socket_path: "/run/xpf/memif.sock".into(),
            interface_id: 0,
            port_id: 0,
            log2_ring_size: MEMIF_DEFAULT_LOG2_RING,
            buffer_size: MEMIF_DEFAULT_BUF_SIZE,
            is_master: true,
        }
    }
}

/// Zero-copy shared-memory `memif` `PktIo` endpoint (either master or slave).
pub(crate) struct MemifPktIo {
    port_id: u16,
    is_master: bool,
    rx_ring: MemifRingView,
    tx_ring: MemifRingView,
    rx_tail: u16,
    tx_head: u16,
    stats: PktIoStats,
}

impl MemifPktIo {
    /// Creates a connected `(master, slave)` `memif` pair backed by one real
    /// `MAP_SHARED` memory region. All layout math is checked against overflow.
    pub(crate) fn new_pair(
        log2_ring_size: u8,
        buffer_size: usize,
        master_port: u16,
        slave_port: u16,
    ) -> Result<(Self, Self), PktIoError> {
        if log2_ring_size == 0 || log2_ring_size > MEMIF_MAX_LOG2_RING {
            return Err(PktIoError::InvalidConfig(format!(
                "invalid log2_ring_size {log2_ring_size}"
            )));
        }
        if buffer_size < 64 {
            return Err(PktIoError::InvalidConfig(
                "memif buffer_size must be >= 64".into(),
            ));
        }
        let ring_size = 1usize << log2_ring_size;
        let ring_bytes = MemifRingView::ring_bytes(ring_size)?;
        let data_bytes = ring_size
            .checked_mul(buffer_size)
            .ok_or_else(|| PktIoError::InvalidConfig("memif data size overflow".into()))?;
        let s2m_base = 0usize;
        let m2s_base = ring_bytes;
        let s2m_buf_base = m2s_base
            .checked_add(ring_bytes)
            .ok_or_else(|| PktIoError::InvalidConfig("memif s2m_buf_base overflow".into()))?;
        let s2m_buf_end = s2m_buf_base
            .checked_add(data_bytes)
            .ok_or_else(|| PktIoError::InvalidConfig("memif s2m_buf_end overflow".into()))?;
        let m2s_buf_base = s2m_buf_end;
        let total_len = m2s_buf_base
            .checked_add(data_bytes)
            .ok_or_else(|| PktIoError::InvalidConfig("memif total_len overflow".into()))?;

        let region = Arc::new(SharedMemRegion::allocate(total_len)?);
        let s2m = MemifRingView {
            region: Arc::clone(&region),
            base: s2m_base,
            size: ring_size,
            mask: (ring_size - 1) as u16,
            buf_base: s2m_buf_base,
            buf_end: s2m_buf_end,
            buf_size: buffer_size,
        };
        let m2s = MemifRingView {
            region,
            base: m2s_base,
            size: ring_size,
            mask: (ring_size - 1) as u16,
            buf_base: m2s_buf_base,
            buf_end: total_len,
            buf_size: buffer_size,
        };
        s2m.init();
        m2s.init();

        let master = Self {
            port_id: master_port,
            is_master: true,
            rx_ring: s2m.clone(),
            tx_ring: m2s.clone(),
            rx_tail: 0,
            tx_head: 0,
            stats: PktIoStats::default(),
        };
        let slave = Self {
            port_id: slave_port,
            is_master: false,
            rx_ring: m2s,
            tx_ring: s2m,
            rx_tail: 0,
            tx_head: 0,
            stats: PktIoStats::default(),
        };
        Ok((master, slave))
    }

    #[inline]
    pub(crate) fn is_master(&self) -> bool {
        self.is_master
    }

    #[inline]
    pub(crate) fn ring_cookie_valid(&self) -> bool {
        self.rx_ring.cookie() == MEMIF_COOKIE && self.tx_ring.cookie() == MEMIF_COOKIE
    }
}

impl PktIo for MemifPktIo {
    #[inline]
    fn driver_name(&self) -> &'static str {
        "memif"
    }

    #[inline]
    fn hw_offload_caps(&self) -> HwOffloadCaps {
        HwOffloadCaps {
            rx_csum: false,
            tx_csum: false,
            tcp_gso_v4: false,
            tcp_gso_v6: false,
            udp_uso: false,
            vnet_hdr: false,
            vlan_offload: false,
            zero_copy: true,
            scatter_gather: false,
        }
    }

    fn rx_batch(&mut self, out: &mut [PktBuf]) -> Result<usize, PktIoError> {
        let head = self.rx_ring.load_head();
        // Clamp peer-reported delta to ring size so a hostile peer advancing head
        // beyond `ring_size` cannot cause duplicate/unbounded ring reads.
        let avail = (head.wrapping_sub(self.rx_tail) as usize).min(self.rx_ring.size);
        let to_read = avail.min(out.len());
        if to_read == 0 {
            return Ok(0);
        }

        let buf_base = self.rx_ring.buf_base;
        let buf_end = self.rx_ring.buf_end;
        let mut count = 0usize;
        for _ in 0..to_read {
            let slot = self.rx_tail;
            self.rx_tail = self.rx_tail.wrapping_add(1);
            let (flags, region_idx, length, offset) = self.rx_ring.read_desc(slot);
            // Reject unsupported chained descriptors, wrong region index, and any
            // offset outside this ring's data sub-region (prevents aliasing ring atomics).
            let start = offset as usize;
            let len = length as usize;
            let end = start.checked_add(len);
            if (flags & MEMIF_DESC_FLAG_NEXT) != 0
                || region_idx != 0
                || len == 0
                || start < buf_base
                || end.is_none_or(|e| e > buf_end)
            {
                self.stats.rx_drops += 1;
                continue;
            }
            let slice = unsafe {
                std::slice::from_raw_parts(self.rx_ring.region.as_ptr().add(start), len)
            };
            out[count] = PktBuf {
                data: slice.to_vec(),
                vnet_hdr: VirtioNetHdr::default(),
                rx_port: self.port_id,
                tx_port: 0,
                vlan_tci: 0,
                has_vlan_tci: false,
                is_bare_l3: false,
            };
            self.stats.rx_packets += 1;
            self.stats.rx_bytes += len as u64;
            count += 1;
        }
        self.rx_ring.store_tail(self.rx_tail);
        Ok(count)
    }

    fn tx_batch(&mut self, pkts: &[PktBuf]) -> Result<usize, PktIoError> {
        let peer_tail = self.tx_ring.load_tail();
        let used = self.tx_head.wrapping_sub(peer_tail) as usize;
        let free = self.tx_ring.size.saturating_sub(used);
        if free == 0 {
            if !pkts.is_empty() {
                self.stats.tx_retries += 1;
            }
            return Ok(0);
        }

        // Pre-validate every packet in the batch slice before mutating ring state.
        let batch = &pkts[..pkts.len().min(free)];
        for pkt in batch {
            if pkt.data.is_empty() || pkt.data.len() > self.tx_ring.buf_size {
                self.stats.tx_drops += 1;
                return Err(PktIoError::BufferTooSmall {
                    need: pkt.data.len(),
                    have: self.tx_ring.buf_size,
                });
            }
        }

        let buf_end = self.tx_ring.buf_end;
        let mut sent = 0usize;
        for pkt in batch {
            let slot = self.tx_head;
            let slot_idx = usize::from(slot & self.tx_ring.mask);
            let buf_off = self.tx_ring.buf_base + slot_idx * self.tx_ring.buf_size;
            if buf_off + pkt.data.len() > buf_end {
                self.stats.tx_drops += 1;
                break;
            }
            unsafe {
                std::ptr::copy_nonoverlapping(
                    pkt.data.as_ptr(),
                    self.tx_ring.region.as_ptr().add(buf_off),
                    pkt.data.len(),
                );
            }
            self.tx_ring
                .write_desc(slot, 0, buf_off as u32, pkt.data.len() as u32, 0);
            self.tx_head = self.tx_head.wrapping_add(1);
            self.stats.tx_packets += 1;
            self.stats.tx_bytes += pkt.data.len() as u64;
            sent += 1;
        }
        if sent > 0 {
            self.tx_ring.store_head(self.tx_head);
        }
        Ok(sent)
    }

    #[inline]
    fn stats(&self) -> PktIoStats {
        self.stats
    }
}
