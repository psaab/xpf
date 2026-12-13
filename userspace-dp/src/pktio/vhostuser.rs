//! `vhost-user` backend (server) control protocol + split-virtqueue rings.
//!
//! Security boundary: every guest address, descriptor chain, ring index, and
//! `VirtioNetHdrMrg` comes from an untrusted guest/frontend. All guest memory
//! access funnels through `GuestMemoryTable::translate`, ring alignment is
//! validated before any atomic view, TX chains are byte-capped against OOM,
//! indirect descriptors and cycles are rejected, and invalid descriptors are
//! retired rather than leaked or HOL-wedged.

use crate::pktio::{
    HwOffloadCaps, PktBuf, PktIo, PktIoError, PktIoStats, VirtioNetHdr, VirtioNetHdrMrg,
};
use std::io::Write;
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::sync::atomic::{AtomicU16, Ordering};

pub(crate) const VHOST_USER_HDR_SIZE: usize = 12;
pub(crate) const VHOST_USER_FLAG_VERSION1: u32 = 0x1;
pub(crate) const VHOST_USER_FLAG_REPLY: u32 = 0x4;
pub(crate) const VHOST_USER_FLAG_NEED_REPLY: u32 = 0x8;
pub(crate) const VHOST_USER_VERSION_MASK: u32 = 0x3;
pub(crate) const VHOST_USER_MAX_PAYLOAD: u32 = 1 << 16;
pub(crate) const VHOST_USER_MAX_REGIONS: usize = 8;
pub(crate) const VHOST_USER_MAX_RING_SIZE: u16 = 32_768;
pub(crate) const VHOST_USER_MAX_QUEUE_PAIRS: u64 = 16;

/// Hard upper bound on a single gathered guest TX packet (64 KiB GSO + L2/virtio hdr).
pub(crate) const MAX_GSO_PACKET_BYTES: usize = 65_536 + 128;

/// Virtio feature bits advertised by our `vhost-user` backend.
pub(crate) const VIRTIO_NET_F_CSUM: u64 = 1 << 0;
pub(crate) const VIRTIO_NET_F_GUEST_CSUM: u64 = 1 << 1;
pub(crate) const VIRTIO_NET_F_MTU: u64 = 1 << 3;
pub(crate) const VIRTIO_NET_F_GUEST_TSO4: u64 = 1 << 7;
pub(crate) const VIRTIO_NET_F_GUEST_TSO6: u64 = 1 << 8;
pub(crate) const VIRTIO_NET_F_HOST_TSO4: u64 = 1 << 11;
pub(crate) const VIRTIO_NET_F_HOST_TSO6: u64 = 1 << 12;
pub(crate) const VIRTIO_NET_F_MRG_RXBUF: u64 = 1 << 15;
pub(crate) const VIRTIO_NET_F_MQ: u64 = 1 << 22;
pub(crate) const VHOST_USER_F_PROTOCOL_FEATURES: u64 = 1 << 30;
pub(crate) const VIRTIO_F_VERSION_1: u64 = 1 << 32;

/// Note: `VIRTIO_RING_F_EVENT_IDX` is deliberately NOT advertised until
/// `avail_event`/`used_event` notification suppression is implemented.
pub(crate) const BACKEND_FEATURES: u64 = VIRTIO_F_VERSION_1
    | VHOST_USER_F_PROTOCOL_FEATURES
    | VIRTIO_NET_F_MRG_RXBUF
    | VIRTIO_NET_F_MQ
    | VIRTIO_NET_F_MTU
    | VIRTIO_NET_F_CSUM
    | VIRTIO_NET_F_GUEST_CSUM
    | VIRTIO_NET_F_HOST_TSO4
    | VIRTIO_NET_F_HOST_TSO6
    | VIRTIO_NET_F_GUEST_TSO4
    | VIRTIO_NET_F_GUEST_TSO6;

pub(crate) const VHOST_USER_PROTOCOL_F_MQ: u64 = 1 << 0;
pub(crate) const VHOST_USER_PROTOCOL_F_REPLY_ACK: u64 = 1 << 3;
pub(crate) const VHOST_USER_PROTOCOL_F_NET_MTU: u64 = 1 << 4;

pub(crate) const BACKEND_PROTOCOL_FEATURES: u64 =
    VHOST_USER_PROTOCOL_F_MQ | VHOST_USER_PROTOCOL_F_REPLY_ACK | VHOST_USER_PROTOCOL_F_NET_MTU;

/// Split-virtqueue descriptor flags.
pub(crate) const VRING_DESC_F_NEXT: u16 = 0x1;
pub(crate) const VRING_DESC_F_WRITE: u16 = 0x2;
pub(crate) const VRING_DESC_F_INDIRECT: u16 = 0x4;

/// Bit 8 in `SET_VRING_{KICK,CALL,ERR}` payload indicates no eventfd is attached.
const VHOST_USER_VRING_NOFD_MASK: u64 = 1 << 8;

/// `vhost-user` request codes (subset for split-ring `virtio-net` backend).
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum VhostUserRequest {
    GetFeatures = 1,
    SetFeatures = 2,
    SetOwner = 3,
    ResetOwner = 4,
    SetMemTable = 5,
    SetVringNum = 8,
    SetVringAddr = 9,
    SetVringBase = 10,
    GetVringBase = 11,
    SetVringKick = 12,
    SetVringCall = 13,
    SetVringErr = 14,
    GetProtocolFeatures = 15,
    SetProtocolFeatures = 16,
    GetQueueNum = 17,
    SetVringEnable = 18,
    NetSetMtu = 20,
}

impl VhostUserRequest {
    pub(crate) fn from_u32(v: u32) -> Option<Self> {
        match v {
            1 => Some(Self::GetFeatures),
            2 => Some(Self::SetFeatures),
            3 => Some(Self::SetOwner),
            4 => Some(Self::ResetOwner),
            5 => Some(Self::SetMemTable),
            8 => Some(Self::SetVringNum),
            9 => Some(Self::SetVringAddr),
            10 => Some(Self::SetVringBase),
            11 => Some(Self::GetVringBase),
            12 => Some(Self::SetVringKick),
            13 => Some(Self::SetVringCall),
            14 => Some(Self::SetVringErr),
            15 => Some(Self::GetProtocolFeatures),
            16 => Some(Self::SetProtocolFeatures),
            17 => Some(Self::GetQueueNum),
            18 => Some(Self::SetVringEnable),
            20 => Some(Self::NetSetMtu),
            _ => None,
        }
    }
}

/// 12-byte little-endian `vhost-user` control-socket message header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct VhostUserMsgHeader {
    pub(crate) request: u32,
    pub(crate) flags: u32,
    pub(crate) size: u32,
}

impl VhostUserMsgHeader {
    pub(crate) fn encode(self) -> [u8; VHOST_USER_HDR_SIZE] {
        let mut b = [0u8; VHOST_USER_HDR_SIZE];
        b[0..4].copy_from_slice(&self.request.to_le_bytes());
        b[4..8].copy_from_slice(&self.flags.to_le_bytes());
        b[8..12].copy_from_slice(&self.size.to_le_bytes());
        b
    }

    pub(crate) fn decode(b: &[u8]) -> Result<Self, PktIoError> {
        if b.len() < VHOST_USER_HDR_SIZE {
            return Err(PktIoError::Protocol("short vhost-user header".into()));
        }
        let hdr = Self {
            request: u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
            flags: u32::from_le_bytes([b[4], b[5], b[6], b[7]]),
            size: u32::from_le_bytes([b[8], b[9], b[10], b[11]]),
        };
        if (hdr.flags & VHOST_USER_VERSION_MASK) != VHOST_USER_FLAG_VERSION1 {
            return Err(PktIoError::Protocol("unsupported vhost-user version".into()));
        }
        if hdr.size > VHOST_USER_MAX_PAYLOAD {
            return Err(PktIoError::Protocol(format!(
                "vhost-user payload {} exceeds max {VHOST_USER_MAX_PAYLOAD}",
                hdr.size
            )));
        }
        Ok(hdr)
    }
}

/// Control-plane state negotiated over the `vhost-user` Unix socket.
#[derive(Clone, Debug, Default)]
pub(crate) struct VhostUserControlState {
    pub(crate) features: u64,
    pub(crate) protocol_features: u64,
    pub(crate) mtu: u16,
    pub(crate) owner_set: bool,
    pub(crate) vring_sizes: [u16; 32],
    pub(crate) vring_bases: [u16; 32],
    pub(crate) vring_enabled: [bool; 32],
}

impl VhostUserControlState {
    /// Reads one `vhost-user` control message (including any `SCM_RIGHTS` FDs)
    /// from `stream`, updates state, and writes any required reply.
    pub(crate) fn handle_stream_message(
        &mut self,
        stream: &mut UnixStream,
    ) -> Result<VhostUserRequest, PktIoError> {
        let (hdr, payload, fds) = recv_vhost_message(stream)?;
        let req = VhostUserRequest::from_u32(hdr.request).ok_or_else(|| {
            close_fds(&fds);
            PktIoError::Protocol(format!("unsupported vhost-user request {}", hdr.request))
        })?;
        let need_reply = (hdr.flags & VHOST_USER_FLAG_NEED_REPLY) != 0;

        let res = self.dispatch_request(stream, req, hdr.request, need_reply, &payload, &fds);
        close_fds(&fds);
        res?;
        Ok(req)
    }

    fn dispatch_request(
        &mut self,
        stream: &mut UnixStream,
        req: VhostUserRequest,
        raw_req: u32,
        need_reply: bool,
        payload: &[u8],
        fds: &[libc::c_int],
    ) -> Result<(), PktIoError> {
        let reply_u64 = match req {
            VhostUserRequest::GetFeatures => Some(BACKEND_FEATURES),
            VhostUserRequest::SetFeatures => {
                let asked = decode_u64(payload, "SET_FEATURES")?;
                if (asked & !BACKEND_FEATURES) != 0 {
                    return Err(PktIoError::Protocol(
                        "frontend negotiated unsupported feature bits".into(),
                    ));
                }
                self.features = asked;
                need_reply.then_some(0)
            }
            VhostUserRequest::SetOwner => {
                self.owner_set = true;
                need_reply.then_some(0)
            }
            VhostUserRequest::ResetOwner => {
                self.owner_set = false;
                need_reply.then_some(0)
            }
            VhostUserRequest::GetProtocolFeatures => Some(BACKEND_PROTOCOL_FEATURES),
            VhostUserRequest::SetProtocolFeatures => {
                let pf = decode_u64(payload, "SET_PROTOCOL_FEATURES")?;
                if (pf & !BACKEND_PROTOCOL_FEATURES) != 0 {
                    return Err(PktIoError::Protocol(
                        "frontend negotiated unsupported protocol features".into(),
                    ));
                }
                self.protocol_features = pf;
                need_reply.then_some(0)
            }
            VhostUserRequest::GetQueueNum => Some(VHOST_USER_MAX_QUEUE_PAIRS),
            VhostUserRequest::SetVringNum => {
                self.handle_vring_num(payload)?;
                need_reply.then_some(0)
            }
            VhostUserRequest::SetVringBase => {
                self.handle_vring_base(payload)?;
                need_reply.then_some(0)
            }
            VhostUserRequest::GetVringBase => {
                return self.handle_get_vring_base(stream, raw_req, payload);
            }
            VhostUserRequest::SetVringEnable => {
                self.handle_vring_enable(payload)?;
                need_reply.then_some(0)
            }
            VhostUserRequest::NetSetMtu => {
                let mtu = decode_u64(payload, "NET_SET_MTU")?;
                if !(68..=65_535).contains(&mtu) {
                    return Err(PktIoError::Protocol("invalid NET_SET_MTU value".into()));
                }
                self.mtu = mtu as u16;
                need_reply.then_some(0)
            }
            VhostUserRequest::SetVringKick
            | VhostUserRequest::SetVringCall
            | VhostUserRequest::SetVringErr => {
                let bits = decode_u64(payload, "SET_VRING_FD")?;
                let nofd = (bits & VHOST_USER_VRING_NOFD_MASK) != 0;
                if !nofd && fds.is_empty() {
                    if need_reply {
                        send_u64_reply(stream, raw_req, 1)?;
                    }
                    return Err(PktIoError::Protocol(
                        "missing SCM_RIGHTS eventfd for vring notification".into(),
                    ));
                }
                need_reply.then_some(0)
            }
            VhostUserRequest::SetMemTable | VhostUserRequest::SetVringAddr => {
                if need_reply {
                    send_u64_reply(stream, raw_req, 1)?;
                }
                return Err(PktIoError::Protocol(format!(
                    "vhost-user request {req:?} requires external memory/vring attachment"
                )));
            }
        };

        if let Some(val) = reply_u64 {
            send_u64_reply(stream, raw_req, val)?;
        }
        Ok(())
    }

    fn handle_vring_num(&mut self, payload: &[u8]) -> Result<(), PktIoError> {
        let (idx, num) = decode_vring_pair(payload, "SET_VRING_NUM")?;
        if idx >= self.vring_sizes.len()
            || num == 0
            || num > u32::from(VHOST_USER_MAX_RING_SIZE)
            || !num.is_power_of_two()
        {
            return Err(PktIoError::Protocol("invalid vring index or non-pow2 size".into()));
        }
        self.vring_sizes[idx] = num as u16;
        Ok(())
    }

    fn handle_vring_base(&mut self, payload: &[u8]) -> Result<(), PktIoError> {
        let (idx, base) = decode_vring_pair(payload, "SET_VRING_BASE")?;
        if idx >= self.vring_bases.len() {
            return Err(PktIoError::Protocol("invalid vring index".into()));
        }
        self.vring_bases[idx] = base as u16;
        Ok(())
    }

    fn handle_get_vring_base(
        &self,
        stream: &mut UnixStream,
        raw_req: u32,
        payload: &[u8],
    ) -> Result<(), PktIoError> {
        let (idx, _) = decode_vring_pair(payload, "GET_VRING_BASE")?;
        if idx >= self.vring_bases.len() {
            return Err(PktIoError::Protocol("invalid vring index".into()));
        }
        let mut reply = [0u8; 8];
        reply[0..4].copy_from_slice(&(idx as u32).to_le_bytes());
        reply[4..8].copy_from_slice(&u32::from(self.vring_bases[idx]).to_le_bytes());
        let rhdr = VhostUserMsgHeader {
            request: raw_req,
            flags: VHOST_USER_FLAG_VERSION1 | VHOST_USER_FLAG_REPLY,
            size: 8,
        };
        stream.write_all(&rhdr.encode())?;
        stream.write_all(&reply)?;
        Ok(())
    }

    fn handle_vring_enable(&mut self, payload: &[u8]) -> Result<(), PktIoError> {
        let (idx, en) = decode_vring_pair(payload, "SET_VRING_ENABLE")?;
        if idx >= self.vring_enabled.len() {
            return Err(PktIoError::Protocol("invalid vring index".into()));
        }
        self.vring_enabled[idx] = en != 0;
        Ok(())
    }
}

fn decode_u64(payload: &[u8], name: &str) -> Result<u64, PktIoError> {
    if payload.len() != 8 {
        return Err(PktIoError::Protocol(format!("{name} payload != 8")));
    }
    Ok(u64::from_le_bytes(payload[..8].try_into().unwrap()))
}

fn decode_vring_pair(payload: &[u8], name: &str) -> Result<(usize, u32), PktIoError> {
    if payload.len() != 8 {
        return Err(PktIoError::Protocol(format!("{name} payload != 8")));
    }
    let idx = u32::from_le_bytes(payload[0..4].try_into().unwrap()) as usize;
    let val = u32::from_le_bytes(payload[4..8].try_into().unwrap());
    Ok((idx, val))
}

fn send_u64_reply(stream: &mut UnixStream, raw_req: u32, val: u64) -> Result<(), PktIoError> {
    let rhdr = VhostUserMsgHeader {
        request: raw_req,
        flags: VHOST_USER_FLAG_VERSION1 | VHOST_USER_FLAG_REPLY,
        size: 8,
    };
    stream.write_all(&rhdr.encode())?;
    stream.write_all(&val.to_le_bytes())?;
    Ok(())
}

fn recv_exact_with_fds(
    fd: libc::c_int,
    buf: &mut [u8],
    fds_out: &mut Vec<libc::c_int>,
) -> Result<(), PktIoError> {
    let mut read_total = 0usize;
    let mut cbuf = [0usize; 32];
    while read_total < buf.len() {
        let mut iov = libc::iovec {
            iov_base: unsafe { buf.as_mut_ptr().add(read_total).cast::<libc::c_void>() },
            iov_len: buf.len() - read_total,
        };
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cbuf.as_mut_ptr().cast::<libc::c_void>();
        msg.msg_controllen = std::mem::size_of_val(&cbuf);

        let n = unsafe { libc::recvmsg(fd, &mut msg, libc::MSG_CMSG_CLOEXEC) };
        if n < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(PktIoError::Io(err));
        }
        if n == 0 {
            return Err(PktIoError::Io(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "vhost-user peer closed control socket",
            )));
        }
        extract_scm_rights(&msg, fds_out);
        if (msg.msg_flags & libc::MSG_CTRUNC) != 0 {
            return Err(PktIoError::Protocol(
                "vhost-user control message truncated (MSG_CTRUNC)".into(),
            ));
        }
        read_total += n as usize;
    }
    Ok(())
}

fn extract_scm_rights(msg: &libc::msghdr, fds_out: &mut Vec<libc::c_int>) {
    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(msg);
        while !cmsg.is_null() {
            if (*cmsg).cmsg_level == libc::SOL_SOCKET && (*cmsg).cmsg_type == libc::SCM_RIGHTS {
                let data_len = ((*cmsg).cmsg_len as usize)
                    .saturating_sub(libc::CMSG_LEN(0) as usize);
                let count = data_len / std::mem::size_of::<libc::c_int>();
                let ptr = libc::CMSG_DATA(cmsg);
                for i in 0..count {
                    let fd = std::ptr::read_unaligned(
                        ptr.add(i * std::mem::size_of::<libc::c_int>())
                            .cast::<libc::c_int>(),
                    );
                    fds_out.push(fd);
                }
            }
            cmsg = libc::CMSG_NXTHDR(msg, cmsg);
        }
    }
}

fn recv_vhost_message(
    stream: &UnixStream,
) -> Result<(VhostUserMsgHeader, Vec<u8>, Vec<libc::c_int>), PktIoError> {
    let fd = stream.as_raw_fd();
    let mut hdr_buf = [0u8; VHOST_USER_HDR_SIZE];
    let mut fds = Vec::new();
    if let Err(err) = recv_exact_with_fds(fd, &mut hdr_buf, &mut fds) {
        close_fds(&fds);
        return Err(err);
    }
    let hdr = match VhostUserMsgHeader::decode(&hdr_buf) {
        Ok(h) => h,
        Err(err) => {
            close_fds(&fds);
            return Err(err);
        }
    };
    let mut payload = vec![0u8; hdr.size as usize];
    if !payload.is_empty() {
        if let Err(err) = recv_exact_with_fds(fd, &mut payload, &mut fds) {
            close_fds(&fds);
            return Err(err);
        }
    }
    Ok((hdr, payload, fds))
}

fn close_fds(fds: &[libc::c_int]) {
    for &fd in fds {
        if fd >= 0 {
            unsafe {
                libc::close(fd);
            }
        }
    }
}

/// One guest physical memory region backed by mmap'd shared RAM.
pub(crate) struct GuestMemRegion {
    pub(crate) guest_phys_addr: u64,
    pub(crate) size: u64,
    base: *mut u8,
}

unsafe impl Send for GuestMemRegion {}
unsafe impl Sync for GuestMemRegion {}

impl GuestMemRegion {
    pub(crate) fn allocate_anon(guest_phys_addr: u64, size: usize) -> Result<Self, PktIoError> {
        if size == 0 {
            return Err(PktIoError::InvalidConfig("guest memory region size == 0".into()));
        }
        let ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                size,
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
            guest_phys_addr,
            size: size as u64,
            base: ptr.cast::<u8>(),
        })
    }
}

impl Drop for GuestMemRegion {
    fn drop(&mut self) {
        if !self.base.is_null() && self.size > 0 {
            unsafe {
                libc::munmap(self.base.cast::<libc::c_void>(), self.size as usize);
            }
            self.base = std::ptr::null_mut();
        }
    }
}

/// Bounds-checked guest physical address (GPA) -> host pointer table.
pub(crate) struct GuestMemoryTable {
    regions: Vec<GuestMemRegion>,
}

impl GuestMemoryTable {
    pub(crate) fn new(regions: Vec<GuestMemRegion>) -> Result<Self, PktIoError> {
        if regions.len() > VHOST_USER_MAX_REGIONS {
            return Err(PktIoError::Protocol("too many guest memory regions".into()));
        }
        Ok(Self { regions })
    }

    pub(crate) fn translate(&self, gpa: u64, len: usize) -> Result<*mut u8, PktIoError> {
        let end = gpa
            .checked_add(len as u64)
            .ok_or_else(|| PktIoError::Protocol("GPA + len overflow".into()))?;
        for r in &self.regions {
            let r_end = r.guest_phys_addr.saturating_add(r.size);
            if gpa >= r.guest_phys_addr && end <= r_end {
                let off = (gpa - r.guest_phys_addr) as usize;
                return Ok(unsafe { r.base.add(off) });
            }
        }
        Err(PktIoError::Protocol(format!(
            "GPA range [{gpa:#x}, {end:#x}) outside guest memory"
        )))
    }
}

/// Split-virtqueue descriptor (16 bytes, `struct vring_desc`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct VringDesc {
    pub(crate) addr: u64,
    pub(crate) len: u32,
    pub(crate) flags: u16,
    pub(crate) next: u16,
}

/// Split-virtqueue used element (8 bytes, `struct vring_used_elem`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct VringUsedElem {
    pub(crate) id: u32,
    pub(crate) len: u32,
}

/// Split-virtqueue view inside guest shared memory with validated alignment.
#[derive(Clone)]
pub(crate) struct SplitVring {
    mem: Arc<GuestMemoryTable>,
    size: u16,
    mask: u16,
    desc_ptr: *mut u8,
    avail_ptr: *mut u8,
    used_ptr: *mut u8,
    last_avail_idx: u16,
    used_idx: u16,
}

// SAFETY: pointers are validated against `mem` (which is `Arc<GuestMemoryTable>` kept alive).
unsafe impl Send for SplitVring {}

impl SplitVring {
    pub(crate) fn new(
        mem: Arc<GuestMemoryTable>,
        size: u16,
        desc_gpa: u64,
        avail_gpa: u64,
        used_gpa: u64,
    ) -> Result<Self, PktIoError> {
        if size == 0 || !size.is_power_of_two() || size > VHOST_USER_MAX_RING_SIZE {
            return Err(PktIoError::InvalidConfig("vring size must be power-of-two".into()));
        }
        let desc_ptr = mem.translate(desc_gpa, usize::from(size) * 16)?;
        let avail_ptr = mem.translate(avail_gpa, 4 + usize::from(size) * 2 + 2)?;
        let used_ptr = mem.translate(used_gpa, 4 + usize::from(size) * 8 + 2)?;

        // Virtio 1.2 §2.7 alignment guarantees: desc 16B, avail 2B, used 4B.
        if !(desc_ptr as usize).is_multiple_of(16)
            || !(avail_ptr as usize).is_multiple_of(2)
            || !(used_ptr as usize).is_multiple_of(4)
        {
            return Err(PktIoError::Protocol(
                "misaligned vring table address (violates virtio alignment)".into(),
            ));
        }

        Ok(Self {
            mem,
            size,
            mask: size - 1,
            desc_ptr,
            avail_ptr,
            used_ptr,
            last_avail_idx: 0,
            used_idx: 0,
        })
    }

    #[inline]
    fn avail_idx(&self) -> u16 {
        // SAFETY: `avail_ptr` is 2-byte aligned and covers at least 6 bytes.
        unsafe { (&*self.avail_ptr.add(2).cast::<AtomicU16>()).load(Ordering::Acquire) }
    }

    #[inline]
    fn read_avail_ring(&self, idx: u16) -> u16 {
        let off = 4 + usize::from(idx & self.mask) * 2;
        unsafe { std::ptr::read_unaligned(self.avail_ptr.add(off).cast::<u16>()) }
    }

    #[inline]
    fn read_desc(&self, id: u16) -> Result<VringDesc, PktIoError> {
        if id >= self.size {
            return Err(PktIoError::Protocol(format!(
                "vring desc id {id} >= size {}",
                self.size
            )));
        }
        let off = usize::from(id) * 16;
        Ok(unsafe { std::ptr::read_unaligned(self.desc_ptr.add(off).cast::<VringDesc>()) })
    }

    fn push_used(&mut self, head_id: u16, len: u32) {
        let elem = VringUsedElem {
            id: u32::from(head_id),
            len,
        };
        let off = 4 + usize::from(self.used_idx & self.mask) * 8;
        unsafe {
            std::ptr::write_unaligned(self.used_ptr.add(off).cast::<VringUsedElem>(), elem);
        }
        self.used_idx = self.used_idx.wrapping_add(1);
        // SAFETY: `used_ptr` is 4-byte aligned, so `used_ptr + 2` is 2-byte aligned.
        unsafe {
            (&*self.used_ptr.add(2).cast::<AtomicU16>()).store(self.used_idx, Ordering::Release);
        }
    }

    /// Guest -> Backend RX: drains one descriptor chain with byte cap and
    /// guaranteed retirement (`push_used`) on every error path.
    fn pop_tx_from_guest(
        &mut self,
        buf: &mut Vec<u8>,
    ) -> Result<Option<(u16, VirtioNetHdr)>, PktIoError> {
        if self.avail_idx() == self.last_avail_idx {
            return Ok(None);
        }
        let head = self.read_avail_ring(self.last_avail_idx);
        self.last_avail_idx = self.last_avail_idx.wrapping_add(1);

        let res = self.gather_guest_tx_chain(head, buf);
        // Always retire the consumed descriptor chain so it never leaks.
        self.push_used(head, 0);
        res.map(|hdr| Some((head, hdr)))
    }

    fn gather_guest_tx_chain(
        &self,
        head: u16,
        buf: &mut Vec<u8>,
    ) -> Result<VirtioNetHdr, PktIoError> {
        buf.clear();
        let mut cur = head;
        let mut steps = 0u16;
        loop {
            steps += 1;
            if steps > self.size {
                return Err(PktIoError::Protocol("vring descriptor cycle detected".into()));
            }
            let d = self.read_desc(cur)?;
            if (d.flags & VRING_DESC_F_INDIRECT) != 0 {
                return Err(PktIoError::Protocol(
                    "indirect vring descriptors rejected".into(),
                ));
            }
            if (d.flags & VRING_DESC_F_WRITE) != 0 {
                return Err(PktIoError::Protocol(
                    "guest TX descriptor must not have VRING_DESC_F_WRITE".into(),
                ));
            }
            let seg_len = d.len as usize;
            let new_total = buf
                .len()
                .checked_add(seg_len)
                .ok_or_else(|| PktIoError::Protocol("guest TX chain length overflow".into()))?;
            if new_total > MAX_GSO_PACKET_BYTES {
                return Err(PktIoError::Protocol(format!(
                    "guest TX packet {new_total} exceeds cap {MAX_GSO_PACKET_BYTES}"
                )));
            }
            let ptr = self.mem.translate(d.addr, seg_len)?;
            let slice = unsafe { std::slice::from_raw_parts(ptr, seg_len) };
            buf.extend_from_slice(slice);
            if (d.flags & VRING_DESC_F_NEXT) == 0 {
                break;
            }
            cur = d.next;
        }

        if buf.len() < VirtioNetHdrMrg::SIZE {
            return Err(PktIoError::Protocol(
                "guest TX frame shorter than virtio_net_hdr_mrg".into(),
            ));
        }
        let mrg = VirtioNetHdrMrg::from_le_bytes(&buf[..VirtioNetHdrMrg::SIZE])
            .ok_or_else(|| PktIoError::Protocol("bad virtio_net_hdr_mrg".into()))?;
        buf.drain(..VirtioNetHdrMrg::SIZE);
        Ok(mrg.hdr)
    }

    /// Backend -> Guest TX: writes `VirtioNetHdrMrg` + packet bytes across a
    /// single OR multi-descriptor (`VRING_DESC_F_NEXT`) guest RX chain.
    /// Invalid chains are retired with `len = 0` so they never wedge HOL.
    fn push_rx_to_guest(&mut self, pkt: &PktBuf) -> Result<bool, PktIoError> {
        if self.avail_idx() == self.last_avail_idx {
            return Ok(false);
        }
        let head = self.read_avail_ring(self.last_avail_idx);
        self.last_avail_idx = self.last_avail_idx.wrapping_add(1);

        let mrg = VirtioNetHdrMrg {
            hdr: pkt.vnet_hdr,
            num_buffers: 1,
        };
        let hdr_bytes = mrg.to_le_bytes();
        let total_need = hdr_bytes.len() + pkt.data.len();

        let mut remaining = total_need;
        let mut src_off = 0usize;
        let mut cur = head;
        let mut steps = 0u16;
        loop {
            steps += 1;
            if steps > self.size {
                self.push_used(head, 0);
                return Err(PktIoError::Protocol("guest RX descriptor cycle".into()));
            }
            let d = match self.read_desc(cur) {
                Ok(d) => d,
                Err(err) => {
                    self.push_used(head, 0);
                    return Err(err);
                }
            };
            if (d.flags & VRING_DESC_F_WRITE) == 0 || (d.flags & VRING_DESC_F_INDIRECT) != 0 {
                self.push_used(head, 0);
                return Err(PktIoError::Protocol(
                    "guest RX descriptor must be writable direct".into(),
                ));
            }
            let chunk = remaining.min(d.len as usize);
            if chunk > 0 {
                let dst = match self.mem.translate(d.addr, chunk) {
                    Ok(p) => p,
                    Err(err) => {
                        self.push_used(head, 0);
                        return Err(err);
                    }
                };
                copy_hdr_and_payload(&hdr_bytes, &pkt.data, src_off, dst, chunk);
                src_off += chunk;
                remaining -= chunk;
            }
            if remaining == 0 {
                self.push_used(head, total_need as u32);
                return Ok(true);
            }
            if (d.flags & VRING_DESC_F_NEXT) == 0 {
                self.push_used(head, 0);
                return Err(PktIoError::BufferTooSmall {
                    need: total_need,
                    have: src_off,
                });
            }
            cur = d.next;
        }
    }
}

fn copy_hdr_and_payload(
    hdr: &[u8; VirtioNetHdrMrg::SIZE],
    data: &[u8],
    mut src_off: usize,
    mut dst: *mut u8,
    mut len: usize,
) {
    if src_off < hdr.len() && len > 0 {
        let take = (hdr.len() - src_off).min(len);
        unsafe {
            std::ptr::copy_nonoverlapping(hdr.as_ptr().add(src_off), dst, take);
            dst = dst.add(take);
        }
        src_off += take;
        len -= take;
    }
    if len > 0 {
        let data_off = src_off - hdr.len();
        unsafe {
            std::ptr::copy_nonoverlapping(data.as_ptr().add(data_off), dst, len);
        }
    }
}

/// `vhost-user` split-virtqueue `PktIo` backend.
pub(crate) struct VhostUserPktIo {
    port_id: u16,
    features: u64,
    guest_rx_vring: SplitVring,
    guest_tx_vring: SplitVring,
    stats: PktIoStats,
}

impl VhostUserPktIo {
    pub(crate) fn new(
        port_id: u16,
        features: u64,
        guest_rx_vring: SplitVring,
        guest_tx_vring: SplitVring,
    ) -> Self {
        Self {
            port_id,
            features,
            guest_rx_vring,
            guest_tx_vring,
            stats: PktIoStats::default(),
        }
    }
}

impl PktIo for VhostUserPktIo {
    #[inline]
    fn driver_name(&self) -> &'static str {
        "vhost_user"
    }

    #[inline]
    fn hw_offload_caps(&self) -> HwOffloadCaps {
        HwOffloadCaps {
            rx_csum: (self.features & VIRTIO_NET_F_CSUM) != 0,
            tx_csum: (self.features & VIRTIO_NET_F_GUEST_CSUM) != 0,
            tcp_gso_v4: (self.features & VIRTIO_NET_F_GUEST_TSO4) != 0,
            tcp_gso_v6: (self.features & VIRTIO_NET_F_GUEST_TSO6) != 0,
            udp_uso: false,
            vnet_hdr: true,
            vlan_offload: false,
            zero_copy: true,
            scatter_gather: true,
        }
    }

    fn rx_batch(&mut self, out: &mut [PktBuf]) -> Result<usize, PktIoError> {
        let mut count = 0usize;
        let mut scratch = Vec::with_capacity(2048);
        while count < out.len() {
            match self.guest_tx_vring.pop_tx_from_guest(&mut scratch) {
                Ok(Some((_head, vnet_hdr))) => {
                    self.stats.rx_packets += 1;
                    self.stats.rx_bytes += scratch.len() as u64;
                    out[count] = PktBuf {
                        data: std::mem::take(&mut scratch),
                        vnet_hdr,
                        rx_port: self.port_id,
                        tx_port: 0,
                        vlan_tci: 0,
                        has_vlan_tci: false,
                        is_bare_l3: false,
                    };
                    count += 1;
                }
                Ok(None) => break,
                Err(err) => {
                    self.stats.rx_drops += 1;
                    if count > 0 {
                        return Ok(count);
                    }
                    return Err(err);
                }
            }
        }
        Ok(count)
    }

    fn tx_batch(&mut self, pkts: &[PktBuf]) -> Result<usize, PktIoError> {
        let mut sent = 0usize;
        for pkt in pkts {
            match self.guest_rx_vring.push_rx_to_guest(pkt) {
                Ok(true) => {
                    self.stats.tx_packets += 1;
                    self.stats.tx_bytes += pkt.data.len() as u64;
                    sent += 1;
                }
                Ok(false) => {
                    self.stats.tx_retries += 1;
                    break;
                }
                Err(err) => {
                    self.stats.tx_drops += 1;
                    if sent > 0 {
                        return Ok(sent);
                    }
                    return Err(err);
                }
            }
        }
        Ok(sent)
    }

    #[inline]
    fn stats(&self) -> PktIoStats {
        self.stats
    }
}
