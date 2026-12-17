//! Linux `AF_PACKET` (`TPACKET_V3` mmap RX ring + `PACKET_VNET_HDR` GSO/USO)
//! packet I/O backend.
//!
//! Provides a universal zero-XDP fallback for cloud VMs, unprivileged
//! containers, veth service chains, and NICs without native XDP driver
//! support. Uses `TPACKET_V3` block-based mmap rings on RX (one atomic
//! acquire/release per block) and optional `PACKET_VNET_HDR` for TCP GSO /
//! UDP USO super-frames.

#[cfg(test)]
use crate::pktio::{HwOffloadCaps, VirtioNetHdr};
use crate::pktio::{PktBuf, PktIo, PktIoError, PktIoStats};
use std::ffi::CString;
use std::io;
use std::mem::{size_of, zeroed};
use std::ptr;
#[cfg(test)]
use std::sync::atomic::{AtomicU32, Ordering};

pub(crate) const SOL_PACKET: libc::c_int = 263;
pub(crate) const PACKET_ADD_MEMBERSHIP: libc::c_int = 1;
pub(crate) const PACKET_RX_RING: libc::c_int = 5;
pub(crate) const PACKET_VERSION: libc::c_int = 10;
pub(crate) const PACKET_VNET_HDR: libc::c_int = 15;
pub(crate) const PACKET_FANOUT: libc::c_int = 18;
pub(crate) const PACKET_IGNORE_OUTGOING: libc::c_int = 23;
pub(crate) const PACKET_MR_MULTICAST: u16 = 0;
pub(crate) const PACKET_MR_PROMISC: u16 = 1;
pub(crate) const PACKET_FANOUT_HASH: u32 = 0;

pub(crate) const TPACKET_V3: libc::c_int = 2;
pub(crate) const TPACKET_ALIGNMENT: u32 = 16;
#[cfg(test)]
pub(crate) const TP_STATUS_KERNEL: u32 = 0;
#[cfg(test)]
pub(crate) const TP_STATUS_USER: u32 = 1 << 0;
#[cfg(test)]
pub(crate) const TP_STATUS_VLAN_VALID: u32 = 1 << 4;
#[cfg(test)]
pub(crate) const TP_STATUS_VLAN_TPID_VALID: u32 = 1 << 6;

/// Default non-GSO ring geometry: 160 blocks x 64 KiB (page-aligned on 4K and 64K hosts).
pub(crate) const DEFAULT_FRAME_SIZE: u32 = 2048;
pub(crate) const DEFAULT_FRAMES_PER_BLOCK: u32 = 32;
pub(crate) const DEFAULT_BLOCK_SIZE: u32 = DEFAULT_FRAME_SIZE * DEFAULT_FRAMES_PER_BLOCK;
pub(crate) const DEFAULT_BLOCK_NR: u32 = 160;
pub(crate) const DEFAULT_RETIRE_TOV_MS: u32 = 1;

/// GSO (`PACKET_VNET_HDR`) ring geometry: 65536-aligned blocks (256 KiB per block,
/// 4x 65536 + headroom -> 4x 131072 = 512 KiB blocks on 64K-page systems or
/// 4x 69632 on 4K-page systems).
pub(crate) const GSO_FRAME_SIZE_4K: u32 = 69_632;
pub(crate) const GSO_FRAME_SIZE_64K: u32 = 131_072;
pub(crate) const GSO_FRAMES_PER_BLOCK: u32 = 4;
pub(crate) const GSO_BLOCK_NR: u32 = 64;

/// Mirrors `struct tpacket_req3` (`linux/if_packet.h`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct TpacketReq3 {
    pub(crate) tp_block_size: u32,
    pub(crate) tp_block_nr: u32,
    pub(crate) tp_frame_size: u32,
    pub(crate) tp_frame_nr: u32,
    pub(crate) tp_retire_blk_tov: u32,
    pub(crate) tp_sizeof_priv: u32,
    pub(crate) tp_feature_req_word: u32,
}

/// Mirrors `struct tpacket_block_desc` (`linux/if_packet.h`, 48 bytes).
#[cfg(test)]
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct TpacketBlockDesc {
    pub(crate) version: u32,
    pub(crate) offset_to_priv: u32,
    pub(crate) block_status: u32,
    pub(crate) num_pkts: u32,
    pub(crate) offset_to_first_pkt: u32,
    pub(crate) blk_len: u32,
    pub(crate) seq_num: u64,
    pub(crate) ts_first_sec: u32,
    pub(crate) ts_first_nsec: u32,
    pub(crate) ts_last_sec: u32,
    pub(crate) ts_last_nsec: u32,
}

/// Mirrors `struct tpacket3_hdr` (`linux/if_packet.h`, 48 bytes).
#[cfg(test)]
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Tpacket3Hdr {
    pub(crate) tp_next_offset: u32,
    pub(crate) tp_sec: u32,
    pub(crate) tp_nsec: u32,
    pub(crate) tp_snaplen: u32,
    pub(crate) tp_len: u32,
    pub(crate) tp_status: u32,
    pub(crate) tp_mac: u16,
    pub(crate) tp_net: u16,
    pub(crate) tp_rxhash: u32,
    pub(crate) tp_vlan_tci: u32,
    pub(crate) tp_vlan_tpid: u16,
    pub(crate) tp_padding: u16,
    pub(crate) tp_pad2: [u8; 8],
}

fn host_page_size() -> u32 {
    let ps = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if ps >= 4096 && ps <= i64::from(u32::MAX) {
        ps as u32
    } else {
        4096
    }
}

/// Configuration for opening an `AfPacketPktIo` socket.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AfPacketConfig {
    pub(crate) ifname: String,
    pub(crate) ifindex: Option<i32>,
    pub(crate) port_id: u16,
    pub(crate) eth_proto: u16,
    pub(crate) use_rx_ring: bool,
    pub(crate) vnet_hdr: bool,
    pub(crate) promisc: bool,
    pub(crate) block_size: u32,
    pub(crate) block_nr: u32,
    pub(crate) frame_size: u32,
    pub(crate) retire_tov_ms: u32,
    pub(crate) fanout_group: Option<u16>,
}

impl AfPacketConfig {
    pub(crate) fn new(ifname: impl Into<String>, port_id: u16, vnet_hdr: bool) -> Self {
        let page = host_page_size();
        let (block_size, block_nr, frame_size) = if vnet_hdr {
            let fs = if page > 4096 {
                GSO_FRAME_SIZE_64K.max(page * 2)
            } else {
                GSO_FRAME_SIZE_4K
            };
            (fs * GSO_FRAMES_PER_BLOCK, GSO_BLOCK_NR, fs)
        } else {
            let bs = DEFAULT_BLOCK_SIZE.max(page);
            (bs, DEFAULT_BLOCK_NR, DEFAULT_FRAME_SIZE)
        };
        Self {
            ifname: ifname.into(),
            ifindex: None,
            port_id,
            eth_proto: libc::ETH_P_ALL as u16,
            use_rx_ring: true,
            vnet_hdr,
            promisc: false,
            block_size,
            block_nr,
            frame_size,
            retire_tov_ms: DEFAULT_RETIRE_TOV_MS,
            fanout_group: None,
        }
    }

    /// Lightweight non-blocking `SOCK_RAW` socket bound to a single EtherType
    /// (e.g. `0x8809` IEEE 802.3 slow protocols) on a physical `ifindex`, with
    /// zero TPACKET_V3 mmap ring overhead (#20932).
    pub(crate) fn new_slow_proto(ifindex: i32, port_id: u16, eth_proto: u16) -> Self {
        Self {
            ifname: String::new(),
            ifindex: Some(ifindex),
            port_id,
            eth_proto,
            use_rx_ring: false,
            vnet_hdr: false,
            promisc: false,
            block_size: 0,
            block_nr: 0,
            frame_size: 0,
            retire_tov_ms: 0,
            fanout_group: None,
        }
    }

    pub(crate) fn validate(&self) -> Result<TpacketReq3, PktIoError> {
        let page = host_page_size();
        self.validate_with_page_size(page)
    }

    pub(crate) fn validate_with_page_size(&self, page_size: u32) -> Result<TpacketReq3, PktIoError> {
        if let Some(idx) = self.ifindex {
            if idx <= 0 {
                return Err(PktIoError::InvalidConfig(format!(
                    "invalid interface index {idx}"
                )));
            }
        } else if self.ifname.is_empty() || self.ifname.len() >= libc::IFNAMSIZ {
            return Err(PktIoError::InvalidConfig(format!(
                "invalid interface name {:?}",
                self.ifname
            )));
        }
        if !self.use_rx_ring {
            return Ok(TpacketReq3::default());
        }
        let page = page_size.max(4096);
        if self.block_size == 0
            || self.block_nr == 0
            || self.frame_size < TPACKET_ALIGNMENT
            || !self.frame_size.is_multiple_of(TPACKET_ALIGNMENT)
            || !self.block_size.is_multiple_of(page)
            || self.block_size < self.frame_size
            || !self.block_size.is_multiple_of(self.frame_size)
        {
            return Err(PktIoError::InvalidConfig(format!(
                "invalid TPACKET_V3 geometry (block_size={}, frame_size={}, page={})",
                self.block_size, self.frame_size, page
            )));
        }
        let frames_per_block = self.block_size / self.frame_size;
        let frame_nr = frames_per_block
            .checked_mul(self.block_nr)
            .ok_or_else(|| PktIoError::InvalidConfig("ring frame_nr overflow".into()))?;
        let _total_bytes = (self.block_size as usize)
            .checked_mul(self.block_nr as usize)
            .ok_or_else(|| PktIoError::InvalidConfig("ring total size overflow".into()))?;
        Ok(TpacketReq3 {
            tp_block_size: self.block_size,
            tp_block_nr: self.block_nr,
            tp_frame_size: self.frame_size,
            tp_frame_nr: frame_nr,
            tp_retire_blk_tov: self.retire_tov_ms,
            tp_sizeof_priv: 0,
            tp_feature_req_word: 0,
        })
    }
}

/// Pure-memory `TPACKET_V3` block decoder shared by the live mmap ring and unit
/// tests. All offsets are checked with `checked_add` and bounded against
/// `block.len()` before any unaligned header read or slice copy.
#[cfg(test)]
pub(crate) fn parse_tpacket3_block(
    block: &[u8],
    vnet_hdr: bool,
    port_id: u16,
    cursor: &mut (u32, usize),
    out: &mut [PktBuf],
) -> (usize, bool) {
    let desc_sz = size_of::<TpacketBlockDesc>();
    let hdr_sz = size_of::<Tpacket3Hdr>();
    if block.len() < desc_sz {
        return (0, true);
    }
    let desc = unsafe { ptr::read_unaligned(block.as_ptr() as *const TpacketBlockDesc) };
    let num_pkts = desc.num_pkts;
    if num_pkts == 0 {
        return (0, true);
    }
    if cursor.0 == 0 && cursor.1 == 0 {
        let first = desc.offset_to_first_pkt as usize;
        if first < desc_sz || first > block.len() {
            return (0, true);
        }
        cursor.1 = first;
    }

    let min_tp_mac = hdr_sz + if vnet_hdr { VirtioNetHdr::SIZE } else { 0 };
    let mut written = 0usize;
    while cursor.0 < num_pkts && written < out.len() {
        let off = cursor.1;
        let Some(hdr_end) = off.checked_add(hdr_sz) else {
            return (written, true);
        };
        if hdr_end > block.len() {
            return (written, true);
        }
        let hdr = unsafe { ptr::read_unaligned(block.as_ptr().add(off) as *const Tpacket3Hdr) };
        let tp_mac = usize::from(hdr.tp_mac);
        let snaplen = hdr.tp_snaplen as usize;

        if tp_mac >= min_tp_mac {
            if let Some(mac_off) = off.checked_add(tp_mac) {
                if let Some(data_end) = mac_off.checked_add(snaplen) {
                    if data_end <= block.len() && snaplen > 0 {
                        let vnet = if vnet_hdr {
                            VirtioNetHdr::from_le_bytes(&block[mac_off - VirtioNetHdr::SIZE..mac_off])
                                .unwrap_or_default()
                        } else {
                            VirtioNetHdr::default()
                        };
                        let has_vlan =
                            (hdr.tp_status & (TP_STATUS_VLAN_VALID | TP_STATUS_VLAN_TPID_VALID)) != 0;
                        out[written] = PktBuf {
                            data: block[mac_off..data_end].to_vec(),
                            vnet_hdr: vnet,
                            rx_port: port_id,
                            tx_port: 0,
                            vlan_tci: hdr.tp_vlan_tci as u16,
                            has_vlan_tci: has_vlan,
                            is_bare_l3: false,
                        };
                        written += 1;
                    }
                }
            }
        }

        cursor.0 += 1;
        if hdr.tp_next_offset == 0 {
            return (written, true);
        }
        let next_delta = hdr.tp_next_offset as usize;
        if next_delta < hdr_sz {
            return (written, true);
        }
        let Some(next_off) = off.checked_add(next_delta) else {
            return (written, true);
        };
        if next_off > block.len() {
            return (written, true);
        }
        cursor.1 = next_off;
    }

    (written, cursor.0 >= num_pkts)
}

/// Live Linux `AF_PACKET` (`TPACKET_V3`) packet I/O backend.
pub(crate) struct AfPacketPktIo {
    fd: libc::c_int,
    #[cfg(test)]
    port_id: u16,
    vnet_hdr: bool,
    ring_ptr: *mut u8,
    ring_len: usize,
    #[cfg(test)]
    block_size: usize,
    #[cfg(test)]
    block_nr: usize,
    #[cfg(test)]
    cur_block: usize,
    #[cfg(test)]
    cur_pkt_cursor: (u32, usize),
    stats: PktIoStats,
}

// SAFETY: `AfPacketPktIo` owns its socket fd and mmap region exclusively.
unsafe impl Send for AfPacketPktIo {}

impl AfPacketPktIo {
    /// Opens an `AF_PACKET` `SOCK_RAW` socket on `cfg.ifname`, configures
    /// `TPACKET_V3` (+ optional `PACKET_VNET_HDR`), mmaps the RX ring, and binds.
    pub(crate) fn open(cfg: &AfPacketConfig) -> Result<Self, PktIoError> {
        let req = cfg.validate()?;
        let ifindex = if let Some(idx) = cfg.ifindex {
            idx as libc::c_int
        } else {
            let c_ifname = CString::new(cfg.ifname.as_str())
                .map_err(|_| PktIoError::InvalidConfig("ifname contains interior NUL".into()))?;
            let idx = unsafe { libc::if_nametoindex(c_ifname.as_ptr()) } as libc::c_int;
            if idx == 0 {
                return Err(PktIoError::Io(io::Error::last_os_error()));
            }
            idx
        };

        let proto = cfg.eth_proto.to_be() as libc::c_int;
        let fd = unsafe {
            libc::socket(
                libc::AF_PACKET,
                libc::SOCK_RAW | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                proto,
            )
        };
        if fd < 0 {
            return Err(PktIoError::Io(io::Error::last_os_error()));
        }

        match setup_afpacket_socket(fd, ifindex, cfg, &req) {
            Ok((ring_ptr, ring_len)) => Ok(Self {
                fd,
                #[cfg(test)]
                port_id: cfg.port_id,
                vnet_hdr: cfg.vnet_hdr,
                ring_ptr,
                ring_len,
                #[cfg(test)]
                block_size: req.tp_block_size as usize,
                #[cfg(test)]
                block_nr: req.tp_block_nr as usize,
                #[cfg(test)]
                cur_block: 0,
                #[cfg(test)]
                cur_pkt_cursor: (0, 0),
                stats: PktIoStats::default(),
            }),
            Err(err) => {
                unsafe {
                    libc::close(fd);
                }
                Err(err)
            }
        }
    }

    /// Non-blocking single-frame `recvfrom` for slow-protocol (`0x8809`) sockets,
    /// explicitly skipping `PACKET_OUTGOING` frames so local TX never loops back
    /// into LACP RX (#20932).
    pub(crate) fn recv_slow_frame(&mut self, buf: &mut [u8]) -> Result<Option<usize>, PktIoError> {
        loop {
            let (rc, pkttype) = unsafe {
                let mut sll: libc::sockaddr_ll = zeroed();
                let mut sll_len = size_of::<libc::sockaddr_ll>() as libc::socklen_t;
                let n = libc::recvfrom(
                    self.fd,
                    buf.as_mut_ptr().cast::<libc::c_void>(),
                    buf.len(),
                    libc::MSG_DONTWAIT,
                    (&mut sll as *mut libc::sockaddr_ll).cast::<libc::sockaddr>(),
                    &mut sll_len,
                );
                (n, sll.sll_pkttype)
            };
            if rc < 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EAGAIN)
                    || err.raw_os_error() == Some(libc::EWOULDBLOCK)
                {
                    return Ok(None);
                }
                return Err(PktIoError::Io(err));
            }
            if pkttype == libc::PACKET_OUTGOING {
                continue;
            }
            let n = (rc as usize).min(buf.len());
            self.stats.rx_packets += 1;
            self.stats.rx_bytes += n as u64;
            return Ok(Some(n));
        }
    }

    #[cfg(test)]
    fn block_status_atomic(&self, block_idx: usize) -> &AtomicU32 {
        let base = unsafe { self.ring_ptr.add(block_idx * self.block_size) };
        let status_ptr = unsafe { base.add(8).cast::<AtomicU32>() };
        unsafe { &*status_ptr }
    }
}

fn setup_afpacket_socket(
    fd: libc::c_int,
    ifindex: libc::c_int,
    cfg: &AfPacketConfig,
    req: &TpacketReq3,
) -> Result<(*mut u8, usize), PktIoError> {
    let one: libc::c_int = 1;
    let _ = setsockopt_val(fd, SOL_PACKET, PACKET_IGNORE_OUTGOING, &one);
    if !cfg.use_rx_ring {
        bind_and_configure_options(fd, ifindex, cfg)?;
        return Ok((ptr::null_mut(), 0));
    }
    let ver: libc::c_int = TPACKET_V3;
    setsockopt_val(fd, SOL_PACKET, PACKET_VERSION, &ver)?;
    if cfg.vnet_hdr {
        let on: libc::c_int = 1;
        setsockopt_val(fd, SOL_PACKET, PACKET_VNET_HDR, &on)?;
    }
    setsockopt_val(fd, SOL_PACKET, PACKET_RX_RING, req)?;

    let ring_len = (req.tp_block_size as usize) * (req.tp_block_nr as usize);
    let mapped = unsafe {
        libc::mmap(
            ptr::null_mut(),
            ring_len,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED,
            fd,
            0,
        )
    };
    if mapped == libc::MAP_FAILED {
        let err = io::Error::last_os_error();
        let zero_req = TpacketReq3::default();
        let _ = setsockopt_val(fd, SOL_PACKET, PACKET_RX_RING, &zero_req);
        return Err(PktIoError::Io(err));
    }

    if let Err(err) = bind_and_configure_options(fd, ifindex, cfg) {
        unsafe {
            libc::munmap(mapped, ring_len);
        }
        return Err(err);
    }
    Ok((mapped.cast::<u8>(), ring_len))
}

fn bind_and_configure_options(
    fd: libc::c_int,
    ifindex: libc::c_int,
    cfg: &AfPacketConfig,
) -> Result<(), PktIoError> {
    let rc = unsafe {
        let mut sll: libc::sockaddr_ll = zeroed();
        sll.sll_family = libc::AF_PACKET as u16;
        sll.sll_protocol = cfg.eth_proto.to_be();
        sll.sll_ifindex = ifindex;
        let bind_rc = libc::bind(
            fd,
            (&sll as *const libc::sockaddr_ll).cast::<libc::sockaddr>(),
            size_of::<libc::sockaddr_ll>() as libc::socklen_t,
        );
        if bind_rc == 0 && cfg.eth_proto == crate::pktio::lacp::ETHERTYPE_SLOW_PROTOCOLS {
            // Program the IEEE 802.3 Slow Protocols multicast MAC (01:80:c2:00:00:02)
            // on the physical member NIC so hardware RX filters admit LACPDUs under
            // balance-xor kernel bonding (#20932). Best-effort for virtual NICs.
            let mut mreq: libc::packet_mreq = zeroed();
            mreq.mr_ifindex = ifindex;
            mreq.mr_type = PACKET_MR_MULTICAST;
            mreq.mr_alen = 6;
            mreq.mr_address[..6].copy_from_slice(&crate::pktio::lacp::SLOW_PROTOCOLS_MAC);
            let _ = libc::setsockopt(
                fd,
                SOL_PACKET,
                PACKET_ADD_MEMBERSHIP,
                (&mreq as *const libc::packet_mreq).cast::<libc::c_void>(),
                size_of::<libc::packet_mreq>() as libc::socklen_t,
            );
        }
        bind_rc
    };
    if rc < 0 {
        return Err(PktIoError::Io(io::Error::last_os_error()));
    }
    if cfg.promisc {
        let mut mreq: libc::packet_mreq = unsafe { zeroed() };
        mreq.mr_ifindex = ifindex;
        mreq.mr_type = PACKET_MR_PROMISC;
        setsockopt_val(fd, SOL_PACKET, PACKET_ADD_MEMBERSHIP, &mreq)?;
    }
    if let Some(group) = cfg.fanout_group {
        let fanout_arg: u32 = u32::from(group) | (PACKET_FANOUT_HASH << 16);
        setsockopt_val(fd, SOL_PACKET, PACKET_FANOUT, &fanout_arg)?;
    }
    Ok(())
}

impl Drop for AfPacketPktIo {
    fn drop(&mut self) {
        if !self.ring_ptr.is_null() && self.ring_len > 0 {
            unsafe {
                libc::munmap(self.ring_ptr.cast::<libc::c_void>(), self.ring_len);
            }
            self.ring_ptr = ptr::null_mut();
        }
        if self.fd >= 0 {
            unsafe {
                libc::close(self.fd);
            }
            self.fd = -1;
        }
    }
}

impl PktIo for AfPacketPktIo {
    #[inline]
    fn driver_name(&self) -> &'static str {
        "af_packet"
    }

    #[cfg(test)]
    #[inline]
    fn hw_offload_caps(&self) -> HwOffloadCaps {
        HwOffloadCaps {
            rx_csum: self.vnet_hdr,
            tx_csum: self.vnet_hdr,
            tcp_gso_v4: self.vnet_hdr,
            tcp_gso_v6: self.vnet_hdr,
            udp_uso: self.vnet_hdr,
            vnet_hdr: self.vnet_hdr,
            // AF_PACKET TX does not perform hardware VLAN tag insertion; callers
            // keep 802.1Q tags inline in `PktBuf.data`.
            vlan_offload: false,
            zero_copy: false,
            scatter_gather: self.vnet_hdr,
        }
    }

    #[cfg(test)]
    fn rx_batch(&mut self, out: &mut [PktBuf]) -> Result<usize, PktIoError> {
        let mut total = 0usize;
        let mut blocks_checked = 0usize;
        while total < out.len() && blocks_checked < self.block_nr {
            let status = self
                .block_status_atomic(self.cur_block)
                .load(Ordering::Acquire);
            if (status & TP_STATUS_USER) == 0 {
                break;
            }
            let block_slice = unsafe {
                std::slice::from_raw_parts(
                    self.ring_ptr.add(self.cur_block * self.block_size),
                    self.block_size,
                )
            };
            let (n, exhausted) = parse_tpacket3_block(
                block_slice,
                self.vnet_hdr,
                self.port_id,
                &mut self.cur_pkt_cursor,
                &mut out[total..],
            );
            for pkt in &out[total..total + n] {
                self.stats.rx_packets += 1;
                self.stats.rx_bytes += pkt.data.len() as u64;
            }
            total += n;
            if exhausted {
                self.block_status_atomic(self.cur_block)
                    .store(TP_STATUS_KERNEL, Ordering::Release);
                self.cur_block = (self.cur_block + 1) % self.block_nr;
                self.cur_pkt_cursor = (0, 0);
                blocks_checked += 1;
            } else {
                break;
            }
        }
        Ok(total)
    }

    fn tx_batch(&mut self, pkts: &[PktBuf]) -> Result<usize, PktIoError> {
        let mut sent = 0usize;
        for pkt in pkts {
            let rc = if self.vnet_hdr {
                let hdr_bytes = pkt.vnet_hdr.to_le_bytes();
                let mut iov = [
                    libc::iovec {
                        iov_base: hdr_bytes.as_ptr() as *mut libc::c_void,
                        iov_len: hdr_bytes.len(),
                    },
                    libc::iovec {
                        iov_base: pkt.data.as_ptr() as *mut libc::c_void,
                        iov_len: pkt.data.len(),
                    },
                ];
                let mut msg: libc::msghdr = unsafe { zeroed() };
                msg.msg_iov = iov.as_mut_ptr();
                msg.msg_iovlen = iov.len();
                unsafe { libc::sendmsg(self.fd, &msg, libc::MSG_DONTWAIT) }
            } else {
                unsafe {
                    libc::send(
                        self.fd,
                        pkt.data.as_ptr().cast::<libc::c_void>(),
                        pkt.data.len(),
                        libc::MSG_DONTWAIT,
                    )
                }
            };
            if rc < 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EAGAIN)
                    || err.raw_os_error() == Some(libc::ENOBUFS)
                {
                    self.stats.tx_retries += 1;
                    break;
                }
                self.stats.tx_drops += 1;
                if sent > 0 {
                    return Ok(sent);
                }
                return Err(PktIoError::Io(err));
            }
            self.stats.tx_packets += 1;
            self.stats.tx_bytes += pkt.data.len() as u64;
            sent += 1;
        }
        Ok(sent)
    }

    #[inline]
    fn stats(&self) -> PktIoStats {
        self.stats
    }
}

fn setsockopt_val<T>(
    fd: libc::c_int,
    level: libc::c_int,
    optname: libc::c_int,
    val: &T,
) -> Result<(), PktIoError> {
    let rc = unsafe {
        libc::setsockopt(
            fd,
            level,
            optname,
            (val as *const T).cast::<libc::c_void>(),
            size_of::<T>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        Err(PktIoError::Io(io::Error::last_os_error()))
    } else {
        Ok(())
    }
}
