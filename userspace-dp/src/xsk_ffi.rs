//! AF_XDP socket layer over libxdp's XSK helpers via the C bridge in
//! `csrc/xsk_bridge.c`.
//!
//! Types consumed by the dataplane:
//!   - `Umem`, `UmemConfig`, `UmemChunk`, `BufIdx`
//!   - `IfInfo`, `SocketConfig`, `User`
//!   - `DeviceQueue`, `RingRx`, `RingTx`
//!   - `ReadRx`, `WriteTx`, `WriteFill`, `ReadComplete`
//!   - `XdpDesc` (re-export from `xdp` submodule)

use core::ffi::{c_char, c_int, c_void};
use core::ptr::NonNull;
use std::ffi::CString;

// ── C bridge FFI declarations ────────────────────────────────────────

#[repr(C)]
pub(crate) struct XskRingProd {
    cached_prod: u32,
    cached_cons: u32,
    mask: u32,
    size: u32,
    producer: *mut u32,
    consumer: *mut u32,
    ring: *mut c_void,
    flags: *mut u32,
}

#[repr(C)]
pub(crate) struct XskRingCons {
    cached_prod: u32,
    cached_cons: u32,
    mask: u32,
    size: u32,
    producer: *mut u32,
    consumer: *mut u32,
    ring: *mut c_void,
    flags: *mut u32,
}

/// Opaque libxdp types — we only hold pointers to these.
#[repr(C)]
pub(crate) struct XskUmemOpaque {
    _opaque: [u8; 0],
}

#[repr(C)]
pub(crate) struct XskSocketOpaque {
    _opaque: [u8; 0],
}

// SAFETY: plain-old-data ring headers (integers plus raw pointers
// into the mmap'd UMEM / libxdp-owned ring storage). Moving the
// header to the worker thread that owns the ring is sound only
// under that queue's single-writer discipline, which travels with
// it. The pointers ARE dereferenced from Rust, not only through
// the bridge: `RingRx::needs_wakeup` reads `*flags` directly, and
// the bridge consumes the producer/consumer pointers. Both are
// sound only while the owning queue exclusively drives the ring.
unsafe impl Send for XskRingProd {}
unsafe impl Send for XskRingCons {}

// ── Build-time ABI coupling to libxdp's ring structs (#4976) ──────────
//
// `XskRingProd`/`XskRingCons` above hand-mirror libxdp's
// `struct xsk_ring_prod`/`xsk_ring_cons` (the `DEFINE_XSK_RING` macro in
// `/usr/include/xdp/xsk.h`). Rust allocates zeroed boxes of these
// (see `Umem::new` / `Socket::create`) and hands them to libxdp's C
// creation functions via `csrc/xsk_bridge.c`, which populates them in
// place as native libxdp structs. Nothing otherwise couples the installed
// libxdp layout to this independent Rust copy: a libxdp/header package
// upgrade that reorders or resizes the ring struct — a routine ops event
// given the project's image-baking + kernel/OS upgrades (#1930) — would
// turn a clean rebuild into out-of-bounds writes / misread indices in the
// AF_XDP ownership core (silent memory corruption, not a bind error).
//
// This const block pins the Rust mirror to a fixed 64-bit ABI contract.
// `csrc/xsk_bridge.c` pins the *installed libxdp* structs to the SAME
// numbers with `_Static_assert`. The two halves couple all three copies
// (installed header ↔ C bridge ↔ Rust mirror) through one shared numeric
// contract: any layout drift on either side fails the build here instead
// of corrupting memory at runtime. Keep these numbers in lockstep with the
// `_Static_assert`s in `csrc/xsk_bridge.c`.
const _: () = {
    // The fixed pointer-field offsets below assume 64-bit pointers, which
    // is the only target the AF_XDP dataplane builds for.
    assert!(
        core::mem::size_of::<*const u32>() == 8,
        "xsk ring ABI assumes 64-bit pointers"
    );

    macro_rules! assert_xsk_ring_layout {
        ($t:ty) => {
            assert!(
                core::mem::size_of::<$t>() == 48,
                "xsk ring size drift vs libxdp DEFINE_XSK_RING"
            );
            assert!(
                core::mem::align_of::<$t>() == 8,
                "xsk ring align drift vs libxdp DEFINE_XSK_RING"
            );
            assert!(core::mem::offset_of!($t, cached_prod) == 0, "cached_prod offset drift");
            assert!(core::mem::offset_of!($t, cached_cons) == 4, "cached_cons offset drift");
            assert!(core::mem::offset_of!($t, mask) == 8, "mask offset drift");
            assert!(core::mem::offset_of!($t, size) == 12, "size offset drift");
            assert!(core::mem::offset_of!($t, producer) == 16, "producer offset drift");
            assert!(core::mem::offset_of!($t, consumer) == 24, "consumer offset drift");
            assert!(core::mem::offset_of!($t, ring) == 32, "ring offset drift");
            assert!(core::mem::offset_of!($t, flags) == 40, "flags offset drift");
        };
    }

    assert_xsk_ring_layout!(XskRingProd);
    assert_xsk_ring_layout!(XskRingCons);
    // Kernel `struct xdp_desc` ABI contract for direct Rust RX ring batch reads.
    assert!(core::mem::size_of::<XdpDesc>() == 16, "XdpDesc size drift");
    assert!(core::mem::align_of::<XdpDesc>() == 8, "XdpDesc align drift");
    assert!(core::mem::offset_of!(XdpDesc, addr) == 0, "XdpDesc.addr offset drift");
    assert!(core::mem::offset_of!(XdpDesc, len) == 8, "XdpDesc.len offset drift");
    assert!(core::mem::offset_of!(XdpDesc, options) == 12, "XdpDesc.options offset drift");
};

unsafe extern "C" {
    fn bridge_xsk_umem_create(
        umem_out: *mut *mut XskUmemOpaque,
        umem_area: *mut c_void,
        size: u64,
        fill: *mut XskRingProd,
        comp: *mut XskRingCons,
        fill_size: u32,
        comp_size: u32,
        frame_size: u32,
        headroom: u32,
        flags: u32,
    ) -> c_int;

    fn bridge_xsk_umem_delete(umem: *mut XskUmemOpaque) -> c_int;
    #[allow(dead_code)] // test-only bridge accessor via Umem::fd under cfg(test) (#17212)
    fn bridge_xsk_umem_fd(umem: *const XskUmemOpaque) -> c_int;

    fn bridge_xsk_socket_create_private(
        xsk_out: *mut *mut XskSocketOpaque,
        ifname: *const c_char,
        queue_id: u32,
        umem: *mut XskUmemOpaque,
        rx: *mut XskRingCons,
        tx: *mut XskRingProd,
        fill: *mut XskRingProd,
        comp: *mut XskRingCons,
        rx_size: u32,
        tx_size: u32,
        bind_flags: u16,
    ) -> c_int;

    fn bridge_xsk_socket_create_shared(
        xsk_out: *mut *mut XskSocketOpaque,
        ifname: *const c_char,
        queue_id: u32,
        umem: *mut XskUmemOpaque,
        rx: *mut XskRingCons,
        tx: *mut XskRingProd,
        fill: *mut XskRingProd,
        comp: *mut XskRingCons,
        rx_size: u32,
        tx_size: u32,
        bind_flags: u16,
    ) -> c_int;

    // #15088 (A61-02): owner variant — no fill/comp parameters; the C side
    // passes NULL so libxdp substitutes the UMEM's fill_save/comp_save.
    fn bridge_xsk_socket_create_shared_owner(
        xsk_out: *mut *mut XskSocketOpaque,
        ifname: *const c_char,
        queue_id: u32,
        umem: *mut XskUmemOpaque,
        rx: *mut XskRingCons,
        tx: *mut XskRingProd,
        rx_size: u32,
        tx_size: u32,
        bind_flags: u16,
    ) -> c_int;

    fn bridge_xsk_socket_delete(xsk: *mut XskSocketOpaque);
    fn bridge_xsk_socket_fd(xsk: *const XskSocketOpaque) -> c_int;
    #[allow(dead_code)] // test-only bridge seam exercised by xsk_ffi_tests (#17212)
    fn bridge_xsk_libxdp_inhibit_prog_load_flag() -> c_int;
    // #9726: the test-only seam in csrc/xsk_bridge.c; production never calls it.
    #[allow(dead_code)] // test-only bridge seam exercised by xsk_ffi_tests (#17212)
    fn bridge_xsk_capture_socket_create_for_test(enable: c_int);
    #[allow(dead_code)] // test-only bridge seam exercised by xsk_ffi_tests (#17212)
    fn bridge_xsk_captured_libxdp_flags() -> u32;
    // #15088: 1 when the last captured shared create received NULL
    // fill/comp (the owner contract), 0 when it received ring structs.
    #[allow(dead_code)] // test-only bridge seam exercised by xsk_ffi_tests (#17212)
    fn bridge_xsk_captured_shared_fill_is_null() -> c_int;

    fn bridge_xsk_ring_prod_reserve(ring: *mut XskRingProd, nb: u32, idx_out: *mut u32) -> u32;
    fn bridge_xsk_ring_prod_submit(ring: *mut XskRingProd, nb: u32);
    fn bridge_xsk_ring_prod_cancel(ring: *mut XskRingProd, nb: u32);
    fn bridge_xsk_ring_prod_needs_wakeup(ring: *const XskRingProd) -> c_int;
    fn bridge_xsk_fill_addr_set(fill: *mut XskRingProd, idx: u32, addr: u64);
    fn bridge_xsk_tx_desc_set(tx: *mut XskRingProd, idx: u32, addr: u64, len: u32, options: u32);

    fn bridge_xsk_ring_cons_peek(ring: *mut XskRingCons, nb: u32, idx_out: *mut u32) -> u32;
    fn bridge_xsk_ring_cons_release(ring: *mut XskRingCons, nb: u32);
    #[allow(dead_code)]
    fn bridge_xsk_ring_cons_cancel(ring: *mut XskRingCons, nb: u32);
    #[allow(dead_code)]
    fn bridge_xsk_rx_desc_get(
        rx: *const XskRingCons,
        idx: u32,
        addr_out: *mut u64,
        len_out: *mut u32,
        options_out: *mut u32,
    );
    fn bridge_xsk_comp_addr_get(comp: *const XskRingCons, idx: u32) -> u64;

    fn bridge_xsk_cons_nb_avail(ring: *mut XskRingCons, nb: u32) -> u32;
    fn bridge_xsk_prod_nb_free(ring: *mut XskRingProd, nb: u32) -> u32;

    fn bridge_xsk_ring_prod_producer(ring: *const XskRingProd) -> u32;
    fn bridge_xsk_ring_prod_consumer(ring: *const XskRingProd) -> u32;
    fn bridge_xsk_ring_cons_producer(ring: *const XskRingCons) -> u32;
    fn bridge_xsk_ring_cons_consumer(ring: *const XskRingCons) -> u32;

    fn bridge_xsk_get_stats_v2(
        fd: c_int,
        rx_dropped: *mut u64,
        rx_invalid_descs: *mut u64,
        tx_invalid_descs: *mut u64,
        rx_ring_full: *mut u64,
        rx_fill_ring_empty_descs: *mut u64,
        tx_ring_empty_descs: *mut u64,
    ) -> c_int;
}

// ── XDP descriptor (kernel ABI) ──────────────────────────────────────

pub mod xdp {
    /// Rx/Tx descriptor — matches `struct xdp_desc` from the kernel.
    #[repr(C)]
    #[derive(Default, Debug, Copy, Clone)]
    pub struct XdpDesc {
        pub addr: u64,
        pub len: u32,
        pub options: u32,
    }
}

pub use xdp::XdpDesc;

// ── Error type ───────────────────────────────────────────────────────

/// Error wrapper for the libxdp bridge calls.
pub struct Errno(pub c_int);

impl Errno {
    pub fn last_os_error() -> Self {
        Errno(unsafe { *libc::__errno_location() })
    }

    #[expect(dead_code, reason = "test-only errno accessor (#17212)")]
    pub fn get_raw(&self) -> c_int {
        self.0
    }
}

impl core::fmt::Display for Errno {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let st = unsafe { libc::strerror(self.0) };
        let cstr = unsafe { core::ffi::CStr::from_ptr(st) };
        write!(f, "{}", cstr.to_string_lossy())
    }
}

impl core::fmt::Debug for Errno {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Errno({}: {})", self.0, self)
    }
}

// ── BufIdx ───────────────────────────────────────────────────────────

/// Buffer index — transparent wrapper around u32.
#[repr(transparent)]
#[derive(Debug, Copy, Clone)]
pub struct BufIdx(pub u32);

// ── UmemConfig ───────────────────────────────────────────────────────

#[derive(Debug, Clone)]
pub struct UmemConfig {
    pub fill_size: u32,
    pub complete_size: u32,
    pub frame_size: u32,
    pub headroom: u32,
    pub flags: u32,
}

impl Default for UmemConfig {
    fn default() -> Self {
        UmemConfig {
            fill_size: 1 << 11,
            complete_size: 1 << 11,
            frame_size: 1 << 12,
            headroom: 0,
            flags: 0,
        }
    }
}

// ── UmemChunk ────────────────────────────────────────────────────────

#[derive(Clone, Copy, Debug)]
pub struct UmemChunk {
    #[expect(dead_code, reason = "frame address retained for test assertions (#17212)")]
    pub addr: NonNull<[u8]>,
    pub offset: u64,
}

// ── SocketConfig ─────────────────────────────────────────────────────

#[derive(Debug, Default, Clone)]
pub struct SocketConfig {
    #[expect(dead_code, reason = "xdpilone-era field; bind flags are passed directly to the bridge (#17212)")]
    pub rx_size: Option<core::num::NonZeroU32>,
    #[expect(dead_code, reason = "xdpilone-era field; bind flags are passed directly to the bridge (#17212)")]
    pub tx_size: Option<core::num::NonZeroU32>,
    #[expect(dead_code, reason = "xdpilone-era field; bind flags are passed directly to the bridge (#17212)")]
    pub bind_flags: u16,
}

impl SocketConfig {
    pub const XDP_BIND_SHARED_UMEM: u16 = 1 << 0;
    pub const XDP_BIND_COPY: u16 = 1 << 1;
    pub const XDP_BIND_ZEROCOPY: u16 = 1 << 2;
    pub const XDP_BIND_NEED_WAKEUP: u16 = 1 << 3;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum XskCreateMode {
    PrivateUmem,
    SharedUmem,
    /// #15088 (A61-02): the first (owner) socket on a shared UMEM. Its
    /// fill/comp rings ARE the UMEM's `fill_save`/`comp_save` (passed as
    /// NULL to libxdp), so libxdp takes the `unmap == false` error path on
    /// a failed create and the UMEM rings survive for the reconcile loop.
    SharedOwnerUmem,
}

impl XskCreateMode {
    fn as_str(self) -> &'static str {
        match self {
            Self::PrivateUmem => "private",
            Self::SharedUmem => "shared",
            Self::SharedOwnerUmem => "shared-owner",
        }
    }

    /// Whether the fill/comp rings handed back to the caller are borrowed
    /// from the UMEM (the `fill_save`/`comp_save` pair) rather than fresh
    /// per-socket copies. True for the private create and for the shared
    /// owner; false for shared secondaries, which keep libxdp's memcpy'd
    /// per-socket structs.
    pub(crate) fn borrows_umem_rings(self) -> bool {
        matches!(self, Self::PrivateUmem | Self::SharedOwnerUmem)
    }
}

// ── IfInfo ───────────────────────────────────────────────────────────

/// Interface info — tracks ifindex/queue_id/ifname for socket creation.
#[derive(Clone, Copy)]
pub struct IfInfo {
    ifindex: u32,
    queue_id: u32,
    ifname: [u8; libc::IFNAMSIZ],
}

impl IfInfo {
    pub fn invalid() -> Self {
        IfInfo {
            ifindex: 0,
            queue_id: 0,
            ifname: [0u8; libc::IFNAMSIZ],
        }
    }

    pub fn from_ifindex(&mut self, index: u32) -> Result<(), Errno> {
        let mut buf = [0i8; libc::IFNAMSIZ];
        let err = unsafe { libc::if_indextoname(index, buf.as_mut_ptr()) };
        if err.is_null() {
            return Err(Errno::last_os_error());
        }
        self.ifindex = index;
        self.queue_id = 0;
        // Copy name bytes
        for (i, &b) in buf.iter().enumerate() {
            self.ifname[i] = b as u8;
        }
        Ok(())
    }

    pub fn set_queue(&mut self, queue_id: u32) {
        self.queue_id = queue_id;
    }

    pub fn ifindex(&self) -> u32 {
        self.ifindex
    }

    #[expect(dead_code, reason = "test-only queue accessor (#17212)")]
    pub fn queue_id(&self) -> u32 {
        self.queue_id
    }

    pub(crate) fn ifname_cstring(&self) -> CString {
        let nul_pos = self
            .ifname
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(self.ifname.len());
        CString::new(&self.ifname[..nul_pos]).unwrap_or_else(|_| CString::new("").unwrap())
    }
}

// ── Umem ─────────────────────────────────────────────────────────────

/// UMEM region backed by libxdp's `xsk_umem__create`.
pub struct Umem {
    inner: *mut XskUmemOpaque,
    fill: Box<XskRingProd>,
    comp: Box<XskRingCons>,
    config: UmemConfig,
    umem_area: NonNull<[u8]>,
}

// SAFETY: `Umem` is not actually thread-safe (single-writer rings), but
// the previous xdpilone code used it as Send-able. We preserve that:
// the value is moved once to the worker that owns its queues, and the
// fill/completion rings are only driven from that owner thereafter.
unsafe impl Send for Umem {}

impl Umem {
    /// Create a new Umem using libxdp's `xsk_umem__create`.
    ///
    /// # Safety
    /// The caller must ensure `area` points to a valid, page-aligned
    /// mmap'd region that outlives this Umem.
    pub unsafe fn new(config: UmemConfig, area: NonNull<[u8]>) -> Result<Self, Errno> {
        // Safety: all operations here require the caller-guaranteed valid area.
        unsafe {
            let area_ptr = area.as_ptr() as *mut u8;
            let area_len = area.len() as u64;

            let mut fill: Box<XskRingProd> = Box::new(core::mem::zeroed());
            let mut comp: Box<XskRingCons> = Box::new(core::mem::zeroed());
            let mut umem_ptr: *mut XskUmemOpaque = core::ptr::null_mut();

            let rc = bridge_xsk_umem_create(
                &mut umem_ptr,
                area_ptr.cast::<c_void>(),
                area_len,
                &mut *fill,
                &mut *comp,
                config.fill_size,
                config.complete_size,
                config.frame_size,
                config.headroom,
                config.flags,
            );

            if rc != 0 {
                return Err(Errno(if rc < 0 { -rc } else { rc }));
            }

            Ok(Umem {
                inner: umem_ptr,
                fill,
                comp,
                config,
                umem_area: area,
            })
        }
    }

    /// Get the address/offset for a buffer index.
    pub fn frame(&self, idx: BufIdx) -> Option<UmemChunk> {
        let pitch = self.config.frame_size;
        let area_len = self.umem_area.len() as u64;
        let offset = u64::from(pitch) * u64::from(idx.0);
        if area_len.checked_sub(u64::from(pitch)) < Some(offset) {
            return None;
        }
        let base = unsafe { self.umem_area.cast::<u8>().as_ptr().offset(offset as isize) };
        let slice = core::ptr::slice_from_raw_parts_mut(base, pitch as usize);
        let addr = unsafe { NonNull::new_unchecked(slice) };
        Some(UmemChunk { addr, offset })
    }

    /// Count frames.
    #[cfg(test)]
    pub fn len_frames(&self) -> u32 {
        let area_len = self.umem_area.len() as u64;
        let count = area_len / u64::from(self.config.frame_size);
        u32::try_from(count).unwrap_or(u32::MAX)
    }

    /// Get raw FD of the UMEM socket.
    #[cfg(test)]
    pub fn fd(&self) -> c_int {
        unsafe { bridge_xsk_umem_fd(self.inner) }
    }

    /// Get the raw libxdp UMEM pointer for socket creation.
    pub(crate) fn as_raw_ptr(&self) -> *mut XskUmemOpaque {
        self.inner
    }

    /// #15088 (A61-02): the UMEM's own fill/comp ring structs — the pair
    /// libxdp saved as `fill_save`/`comp_save` at UMEM creation and hands
    /// to an owner socket created with NULL fill/comp. The owner socket's
    /// `DeviceQueue` borrows these (never owns them), exactly like the
    /// private create, so a failed owner create leaves the structs — and
    /// the kernel FILL/COMP mapping behind them — untouched.
    pub(crate) fn fill_comp_rings_mut(
        &mut self,
    ) -> (&mut Box<XskRingProd>, &mut Box<XskRingCons>) {
        (&mut self.fill, &mut self.comp)
    }

    #[cfg(test)]
    pub(crate) fn new_for_test(config: UmemConfig, area: NonNull<[u8]>) -> Self {
        Umem {
            inner: core::ptr::null_mut(),
            fill: test_prod_ring::<u64>(config.fill_size),
            comp: test_cons_ring::<u64>(config.complete_size),
            config,
            umem_area: area,
        }
    }
}

impl Drop for Umem {
    fn drop(&mut self) {
        // #5192: record BEFORE the null check — the ordering fact under
        // test is when this destructor runs relative to the backing
        // `MmapArea`'s, and the hermetic `new_for_test` Umem carries a
        // null `inner`.
        #[cfg(test)]
        crate::drop_order_probe::record(crate::drop_order_probe::DropTag::Umem);
        if !self.inner.is_null() {
            unsafe { bridge_xsk_umem_delete(self.inner) };
        }
    }
}

#[cfg(test)]
fn test_ring_capacity(capacity: u32) -> u32 {
    capacity.max(1).next_power_of_two()
}

#[cfg(test)]
fn test_prod_ring<T: Default + Clone>(capacity: u32) -> Box<XskRingProd> {
    let capacity = test_ring_capacity(capacity);
    // Test-only ring backing is intentionally leaked: `XskRingProd`
    // mirrors libxdp's borrowed mmap pointers and has no ownership
    // hook for freeing the producer/consumer/ring memory.
    let entries = vec![T::default(); capacity as usize].into_boxed_slice();
    let ring = Box::leak(entries).as_mut_ptr().cast::<c_void>();
    Box::new(XskRingProd {
        cached_prod: 0,
        cached_cons: capacity,
        mask: capacity - 1,
        size: capacity,
        producer: Box::leak(Box::new(0)),
        consumer: Box::leak(Box::new(0)),
        ring,
        flags: Box::leak(Box::new(0)),
    })
}

#[cfg(test)]
fn test_cons_ring<T: Default + Clone>(capacity: u32) -> Box<XskRingCons> {
    let capacity = test_ring_capacity(capacity);
    // See `test_prod_ring`: these raw pointers model libxdp-owned
    // mmap state for hermetic unit tests and live for the test process.
    let entries = vec![T::default(); capacity as usize].into_boxed_slice();
    let ring = Box::leak(entries).as_mut_ptr().cast::<c_void>();
    Box::new(XskRingCons {
        cached_prod: 0,
        cached_cons: 0,
        mask: capacity - 1,
        size: capacity,
        producer: Box::leak(Box::new(0)),
        consumer: Box::leak(Box::new(0)),
        ring,
        flags: Box::leak(Box::new(0)),
    })
}

// ── User ─────────────────────────────────────────────────────────────

/// Socket FD holder for XSK map registration. With libxdp,
/// `xsk_socket__create_shared` does socket creation and binding, so
/// `User` just holds the resulting socket FD.
pub struct User {
    fd: c_int,
}

impl User {
    pub fn as_raw_fd(&self) -> c_int {
        self.fd
    }

    #[cfg(test)]
    pub(crate) fn new_for_test(fd: c_int) -> Self {
        Self { fd }
    }
}

impl std::os::fd::AsRawFd for User {
    fn as_raw_fd(&self) -> c_int {
        self.fd
    }
}

// ── Partial-reservation helper ───────────────────────────────────────
//
// libxdp's `xsk_ring_prod__reserve(ring, n, idx)` is **all-or-nothing**:
// it returns `n` when `free >= n`, otherwise 0.  xdpilone accepted a
// *range* `1..=n` and reserved however many slots were available (≥1).
//
// This helper restores partial-reservation semantics.  It queries the
// actual free count via `xsk_prod_nb_free`, clamps it to `max`, and
// calls reserve with the clamped value.  Because `nb_free` already
// refreshed `cached_cons`, the subsequent `reserve(clamped)` is
// guaranteed to succeed (no entries can become *less* free between the
// two calls — the kernel only advances the consumer).

#[inline]
fn prod_ring_free(ring: &mut XskRingProd, max: u32) -> u32 {
    unsafe { bridge_xsk_prod_nb_free(ring, max) }
}

fn reserve_up_to(ring: &mut XskRingProd, max: u32, idx: &mut u32) -> u32 {
    if max == 0 {
        return 0;
    }
    // First try the fast path: ask for everything at once.
    let reserved = unsafe { bridge_xsk_ring_prod_reserve(ring, max, idx) };
    if reserved > 0 {
        return reserved;
    }
    // All-or-nothing failed.  Query actual free count (this refreshes
    // the cached consumer from the kernel side) and retry with that.
    let free = prod_ring_free(ring, max);
    let want = free.min(max);
    if want == 0 {
        return 0;
    }
    unsafe { bridge_xsk_ring_prod_reserve(ring, want, idx) }
}

// ── DeviceQueue ──────────────────────────────────────────────────────

enum DeviceQueueRings {
    /// Shared-secondary UMEM sockets get socket-local fill/completion
    /// rings from `xsk_socket__create_shared` (libxdp memcpy's the UMEM's
    /// rings into these per-socket structs).
    Owned {
        fill: Box<XskRingProd>,
        comp: Box<XskRingCons>,
    },
    /// Private UMEM sockets and the shared-UMEM owner use the
    /// fill/completion rings owned by `Umem` (its `fill_save`/`comp_save`).
    ///
    /// `DeviceQueue` must still drop before `Umem` so the XSK is deleted
    /// before the UMEM, but it must not own these boxes. `xsk_umem__delete`
    /// may inspect the UMEM ring structs during teardown, and
    /// `xsk_socket__delete` unmaps through the context's ring pointers —
    /// which for a borrowed owner are exactly these structs (#15088).
    BorrowedUmem {
        fill: NonNull<XskRingProd>,
        comp: NonNull<XskRingCons>,
    },
}

impl DeviceQueueRings {
    fn fill(&self) -> &XskRingProd {
        match self {
            Self::Owned { fill, .. } => fill,
            Self::BorrowedUmem { fill, .. } => unsafe { fill.as_ref() },
        }
    }

    fn fill_mut(&mut self) -> &mut XskRingProd {
        match self {
            Self::Owned { fill, .. } => fill,
            Self::BorrowedUmem { fill, .. } => unsafe { fill.as_mut() },
        }
    }

    fn comp(&self) -> &XskRingCons {
        match self {
            Self::Owned { comp, .. } => comp,
            Self::BorrowedUmem { comp, .. } => unsafe { comp.as_ref() },
        }
    }

    fn comp_mut(&mut self) -> &mut XskRingCons {
        match self {
            Self::Owned { comp, .. } => comp,
            Self::BorrowedUmem { comp, .. } => unsafe { comp.as_mut() },
        }
    }
}

/// Fill/completion ring pair + the underlying libxdp socket handle.
pub struct DeviceQueue {
    xsk: *mut XskSocketOpaque,
    rings: DeviceQueueRings,
    fd: c_int,
}

// SAFETY: owns the libxdp socket handle (`DeviceQueue::drop` calls
// `bridge_xsk_socket_delete`) — but NOT always its fill/completion
// rings. `DeviceQueueRings::Owned` (shared-secondary) owns the
// per-socket ring boxes; `BorrowedUmem` (private, shared owner)
// holds non-owning pointers to the rings `Umem` owns, so the
// `Umem` must outlive this queue and drop after it. The `fd` is a
// non-owning copy (also carried by `User`/`RingRx`/`RingTx`); no
// close happens through it here. Moved once to the owning worker,
// which exclusively drives socket and rings thereafter.
unsafe impl Send for DeviceQueue {}

impl DeviceQueue {
    #[cfg(test)]
    pub(crate) fn new_for_test(fd: c_int, capacity: u32) -> Self {
        Self {
            xsk: core::ptr::null_mut(),
            rings: DeviceQueueRings::Owned {
                fill: test_prod_ring::<u64>(capacity),
                comp: test_cons_ring::<u64>(capacity),
            },
            fd,
        }
    }

    /// Free slots available in the fill ring (refreshes the cached consumer
    /// from the kernel if fewer than `max` are cached free).
    #[inline]
    pub fn fill_free(&mut self, max: u32) -> u32 {
        prod_ring_free(self.rings.fill_mut(), max)
    }

    /// Submit buffers to the fill ring.
    ///
    /// Unlike libxdp's all-or-nothing `xsk_ring_prod__reserve`, this
    /// accepts a **partial** reservation (1..=max) matching xdpilone's
    /// `reserve(1..=n)` semantics. Without this, `reserve(max)` returns
    /// 0 whenever `free < max`, starving the fill ring and stalling TX.
    pub fn fill(&mut self, max: u32) -> WriteFill<'_> {
        let mut idx: u32 = 0;
        let ring = self.rings.fill_mut();
        let reserved = reserve_up_to(ring, max, &mut idx);
        WriteFill {
            ring,
            base_idx: idx,
            reserved,
            written: 0,
        }
    }

    /// Publish one completion-ring entry from the "kernel" side, for
    /// hermetic `ReadComplete` tests. Mirrors [`RingRx::push_for_test`].
    #[cfg(test)]
    pub(crate) fn push_comp_for_test(&mut self, addr: u64) {
        let ring = self.rings.comp_mut();
        let prod = unsafe { *ring.producer };
        let idx = prod & ring.mask;
        let slot = unsafe { (ring.ring as *mut u64).add(idx as usize) };
        unsafe {
            *slot = addr;
            *ring.producer = prod.wrapping_add(1);
        }
    }

    /// Reap completed TX buffers from the completion ring.
    pub fn complete(&mut self, n: u32) -> ReadComplete<'_> {
        let mut idx: u32 = 0;
        let ring = self.rings.comp_mut();
        let peeked = unsafe { bridge_xsk_ring_cons_peek(ring, n, &mut idx) };
        ReadComplete {
            ring,
            base_idx: idx,
            peeked,
            read_count: 0,
        }
    }

    /// Completion ring entries available.
    pub fn available(&self) -> u32 {
        // Use cached_prod - cached_cons (relaxed reads via the C struct fields).
        // This matches xdpilone's DeviceQueue::available() which calls count_pending().
        let comp = self.rings.comp();
        let prod = unsafe { bridge_xsk_ring_cons_producer(comp) };
        let cons = unsafe { bridge_xsk_ring_cons_consumer(comp) };
        prod.wrapping_sub(cons)
    }

    /// Fill ring entries pending (produced - consumed by kernel).
    pub fn pending(&self) -> u32 {
        let fill = self.rings.fill();
        let prod = unsafe { bridge_xsk_ring_prod_producer(fill) };
        let cons = unsafe { bridge_xsk_ring_prod_consumer(fill) };
        prod.wrapping_sub(cons)
    }

    /// Get the raw FD for poll/wake operations.
    pub fn as_raw_fd(&self) -> c_int {
        self.fd
    }

    /// Query if the fill ring needs wakeup.
    pub fn needs_wakeup(&self) -> bool {
        unsafe { bridge_xsk_ring_prod_needs_wakeup(self.rings.fill()) != 0 }
    }

    /// Get XDP statistics (v2).
    pub fn statistics_v2(&self) -> Result<XdpStatisticsV2, Errno> {
        let mut stats = XdpStatisticsV2::default();
        let rc = unsafe {
            bridge_xsk_get_stats_v2(
                self.fd,
                &mut stats.rx_dropped,
                &mut stats.rx_invalid_descs,
                &mut stats.tx_invalid_descs,
                &mut stats.rx_ring_full,
                &mut stats.rx_fill_ring_empty_descs,
                &mut stats.tx_ring_empty_descs,
            )
        };
        if rc != 0 {
            return Err(Errno(if rc < 0 { -rc } else { rc }));
        }
        Ok(stats)
    }

}

impl Drop for DeviceQueue {
    fn drop(&mut self) {
        if !self.xsk.is_null() {
            unsafe { bridge_xsk_socket_delete(self.xsk) };
        }
    }
}

impl std::os::fd::AsRawFd for DeviceQueue {
    fn as_raw_fd(&self) -> c_int {
        self.fd
    }
}

// ── XdpStatisticsV2 ──────────────────────────────────────────────────

#[derive(Debug, Default, Copy, Clone)]
pub struct XdpStatisticsV2 {
    pub rx_dropped: u64,
    pub rx_invalid_descs: u64,
    pub tx_invalid_descs: u64,
    pub rx_ring_full: u64,
    pub rx_fill_ring_empty_descs: u64,
    pub tx_ring_empty_descs: u64,
}

// ── RingRx ───────────────────────────────────────────────────────────

/// Receive ring backed by libxdp's consumer ring.
pub struct RingRx {
    ring: Box<XskRingCons>,
    #[cfg_attr(not(feature = "debug-log"), expect(dead_code, reason = "#17212: read only under debug-log"))]
    fd: c_int,
}

// SAFETY: owns a boxed consumer-ring header. The `fd` is a
// non-owning copy of the socket fd (also carried by `User` and
// `DeviceQueue`, whose drop deletes the socket); nothing closes
// it here. Moved once to the owning worker, which is the sole
// consumer of the ring thereafter.
unsafe impl Send for RingRx {}

impl RingRx {
    #[cfg(test)]
    pub(crate) fn new_for_test(fd: c_int, capacity: u32) -> Self {
        Self {
            ring: test_cons_ring::<XdpDesc>(capacity),
            fd,
        }
    }

    #[cfg(test)]
    pub(crate) fn push_for_test(&mut self, desc: XdpDesc) {
        let prod = unsafe { *self.ring.producer };
        let idx = prod & self.ring.mask;
        let slot = unsafe { (self.ring.ring as *mut XdpDesc).add(idx as usize) };
        unsafe {
            *slot = desc;
            *self.ring.producer = prod.wrapping_add(1);
        }
    }

    /// Peek and begin receiving up to `n` descriptors.
    pub fn receive(&mut self, n: u32) -> ReadRx<'_> {
        let mut idx: u32 = 0;
        let peeked = unsafe { bridge_xsk_ring_cons_peek(&mut *self.ring, n, &mut idx) };
        ReadRx {
            ring: &mut *self.ring,
            base_idx: idx,
            peeked,
            read_count: 0,
        }
    }

    /// Count of available RX descriptors using the same cached ring state
    /// that `receive`/`peek` uses internally (`xsk_cons_nb_avail`).
    ///
    /// Previous implementation read raw `*producer` / `*consumer` mmap
    /// pointers via relaxed atomics — a different code-path from the
    /// `cached_prod` / `cached_cons` state that `xsk_ring_cons__peek`
    /// maintains.  If `cached_prod` had not yet been refreshed (still 0
    /// from initialisation), `peek(n)` would load `*producer`, see the
    /// new value, and return entries — but the separate `available()`
    /// read could race or disagree with that cached state.
    ///
    /// By calling `xsk_cons_nb_avail` (the exact helper `peek` calls
    /// first), `available()` now refreshes `cached_prod` on the same
    /// struct the next `peek` will use, keeping them in sync.
    pub fn available(&mut self) -> u32 {
        unsafe { bridge_xsk_cons_nb_avail(&mut *self.ring, u32::MAX) }
    }

    /// Relaxed read of raw kernel producer/consumer pointers.
    /// Use for diagnostics only — does NOT touch cached ring state.
    #[cfg_attr(not(feature = "debug-log"), expect(dead_code, reason = "#17212: read only under debug-log"))]
    pub fn available_relaxed(&self) -> u32 {
        let prod = unsafe { bridge_xsk_ring_cons_producer(&*self.ring) };
        let cons = unsafe { bridge_xsk_ring_cons_consumer(&*self.ring) };
        prod.wrapping_sub(cons)
    }

    /// Query needs_wakeup on the RX ring (uses the flags field).
    #[expect(dead_code, reason = "diagnostic read only under the debug-log feature (#17212)")]
    pub fn needs_wakeup(&self) -> bool {
        // RX is a consumer ring; the flags field indicates kernel needs wakeup.
        let flags_ptr = self.ring.flags;
        if flags_ptr.is_null() {
            return false;
        }
        (unsafe { *flags_ptr } & 1) != 0
    }

    #[cfg_attr(not(feature = "debug-log"), expect(dead_code, reason = "#17212: read only under debug-log"))]
    pub fn as_raw_fd(&self) -> c_int {
        self.fd
    }
}

// ── RingTx ───────────────────────────────────────────────────────────

/// Transmit ring backed by libxdp's producer ring.
pub struct RingTx {
    ring: Box<XskRingProd>,
    fd: c_int,
}

// SAFETY: owns a boxed producer-ring header. The `fd` is a
// non-owning copy of the socket fd (also carried by `User` and
// `DeviceQueue`, whose drop deletes the socket); nothing closes
// it here. Moved once to the owning worker, which is the sole
// producer of the ring thereafter.
unsafe impl Send for RingTx {}

impl RingTx {
    #[cfg(test)]
    pub(crate) fn new_for_test(fd: c_int, capacity: u32) -> Self {
        Self {
            ring: test_prod_ring::<XdpDesc>(capacity),
            fd,
        }
    }

    /// Reserve slots and begin transmitting up to `n` descriptors.
    ///
    /// Uses partial-reservation semantics (1..=n) to match xdpilone.
    /// See [`DeviceQueue::fill`] for rationale.
    pub fn transmit(&mut self, n: u32) -> WriteTx<'_> {
        let mut idx: u32 = 0;
        let reserved = reserve_up_to(&mut *self.ring, n, &mut idx);
        WriteTx {
            ring: &mut *self.ring,
            base_idx: idx,
            reserved,
            written: 0,
        }
    }

    /// Query needs_wakeup on the TX ring.
    pub fn needs_wakeup(&self) -> bool {
        unsafe { bridge_xsk_ring_prod_needs_wakeup(&*self.ring) != 0 }
    }

    pub fn as_raw_fd(&self) -> c_int {
        self.fd
    }
}

impl std::os::fd::AsRawFd for RingTx {
    fn as_raw_fd(&self) -> c_int {
        self.fd
    }
}

// ── ReadRx ───────────────────────────────────────────────────────────

/// Iterator over received descriptors. Must call `release()` when done.
///
/// #5716: `release()` is a *checkpoint*, not a terminal seal — it advances
/// `base_idx` past the released entries and resets `read_count`, so a guard
/// that keeps reading after a release stays correct and every subsequent
/// batch is releasable. See [`ReadRx::release`].
pub struct ReadRx<'a> {
    ring: &'a mut XskRingCons,
    base_idx: u32,
    peeked: u32,
    read_count: u32,
}

impl ReadRx<'_> {
    /// Copy up to `out.len()` remaining peeked descriptors directly from the
    /// mmap'd `XskRingCons::ring` into `out` without per-descriptor C FFI calls.
    ///
    /// Does NOT advance `read_count`; the caller must call [`ReadRx::consume`]
    /// for the exact prefix actually consumed so [`ReadRx::release`] and
    /// `Drop` release only consumed descriptors and cancel any unconsumed tail
    /// (preserving `#19059` `unread_last()` semantics).
    #[inline]
    pub fn copy_remaining_into(&self, out: &mut [XdpDesc]) -> usize {
        let avail = (self.peeked - self.read_count) as usize;
        let count = avail.min(out.len());
        if count == 0 {
            return 0;
        }
        let ring_ptr = self.ring.ring as *const XdpDesc;
        debug_assert!(!ring_ptr.is_null(), "XskRingCons::ring must be non-null");
        let mask = self.ring.mask;
        let start = self.base_idx.wrapping_add(self.read_count);
        // SAFETY: `bridge_xsk_ring_cons_peek` already synchronized with the
        // kernel producer and reserved `self.peeked` readable slots starting at
        // `self.base_idx`. `XskRingCons` (`mask`, `ring`) and `XdpDesc` layouts
        // are const-asserted against the libxdp/kernel ABI (#4976). `count <= out.len()`
        // and every masked slot is in `0..=mask < size`.
        unsafe {
            if self.ring.size.is_power_of_two()
                && mask == self.ring.size - 1
                && count <= self.ring.size as usize
            {
                let ring_cap = self.ring.size as usize;
                let first_idx = (start & mask) as usize;
                let first = count.min(ring_cap - first_idx);
                core::ptr::copy_nonoverlapping(ring_ptr.add(first_idx), out.as_mut_ptr(), first);
                let second = count - first;
                if second > 0 {
                    core::ptr::copy_nonoverlapping(
                        ring_ptr,
                        out.as_mut_ptr().add(first),
                        second,
                    );
                }
            } else {
                let mut i = 0usize;
                while i < count {
                    let slot = start.wrapping_add(i as u32) & mask;
                    *out.get_unchecked_mut(i) = *ring_ptr.add(slot as usize);
                    i += 1;
                }
            }
        }
        count
    }

    /// Mark `n` additional peeked descriptors as consumed so `release()` /
    /// `Drop` releases only the consumed prefix and cancels any unconsumed tail.
    #[inline]
    pub fn consume(&mut self, n: u32) {
        let remaining = self.peeked - self.read_count;
        debug_assert!(
            n <= remaining,
            "consume({n}) exceeds remaining peeked descriptors ({remaining})"
        );
        self.read_count += n.min(remaining);
    }

    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "single-descriptor reader retained for unit tests")
    )]
    #[inline]
    pub fn read(&mut self) -> Option<XdpDesc> {
        let mut one = [XdpDesc::default(); 1];
        if self.copy_remaining_into(&mut one) == 0 {
            return None;
        }
        self.read_count += 1;
        Some(one[0])
    }

    /// #19059: put back the most recently read descriptor so `release()` does
    /// not advance past it and `Drop` cancels it (along with any remaining
    /// peeked descriptors) back to the RX ring.
    ///
    /// Valid only when at least one descriptor has been read since the last
    /// `release()`. Used by the straddling-batch guard so a current-view
    /// packet read right after parked older-view packets waits until the held
    /// pass finishes draining those parked packets.
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "single-descriptor unread retained for unit tests")
    )]
    #[inline]
    pub fn unread_last(&mut self) {
        debug_assert!(
            self.read_count > 0,
            "unread_last requires a prior read in this batch"
        );
        if self.read_count > 0 {
            self.read_count -= 1;
        }
    }

    /// Release the descriptors read so far back to the kernel.
    ///
    /// #5716: this ADVANCES the guard's base cursor past the released
    /// entries and resets `read_count`, exactly like
    /// [`ReadComplete::release`]. Pre-#5716 it instead set a sticky
    /// `released` flag, which made a post-release `read()` unreleasable:
    /// the second `release()` was swallowed by the flag and `Drop`'s
    /// `cancel(peeked - read_count)` then under-cancelled by the extra
    /// reads, leaving `cached_cons` permanently ahead of the kernel-facing
    /// `*consumer`. Those ring slots were leaked for the life of the
    /// socket — an unrecoverable RX capacity loss. No current caller reads
    /// after releasing (every production site is
    /// `receive -> read* -> release -> drop`), so this is API hardening,
    /// not a live-path fix.
    ///
    /// For a single release-then-drop (every current caller) the observable
    /// effect is unchanged: `Drop` still cancels exactly the peeked-but-
    /// unread remainder, because the advance decrements `peeked` by the
    /// same amount it zeroes from `read_count`.
    pub fn release(&mut self) {
        if self.read_count > 0 {
            // `self.ring` is `&mut XskRingCons`, so the release bridge (which
            // mutates `cached_cons` and the shared `*consumer`) is called
            // through an exclusive reference — no `*const -> *mut` cast, no
            // write-through-`&T` UB. Mirrors `ReadComplete::release`.
            unsafe { bridge_xsk_ring_cons_release(self.ring, self.read_count) };
            self.base_idx = self.base_idx.wrapping_add(self.read_count);
            self.peeked -= self.read_count;
            self.read_count = 0;
        }
    }
}

impl Drop for ReadRx<'_> {
    /// #5716: the condition is `read_count > 0` alone. It was
    /// `!self.released && self.read_count > 0`, which meant a guard that read
    /// anything AFTER an explicit `release()` reached drop with those reads
    /// neither released nor cancelled — `cached_cons` ended ahead of the
    /// kernel-facing `*consumer` and the slots were leaked for the life of the
    /// socket. `read_rx_drop_releases_a_batch_read_after_an_explicit_release`
    /// drives that shape; the reuse fixture beside it does NOT (it releases
    /// everything it reads, so it never enters this branch).
    fn drop(&mut self) {
        if self.read_count > 0 {
            unsafe { bridge_xsk_ring_cons_release(self.ring, self.read_count) };
        }
        // Cancel any peeked-but-unread entries so cached_cons doesn't
        // drift ahead of the real consumer pointer.
        let unreleased = self.peeked - self.read_count;
        if unreleased > 0 {
            unsafe { bridge_xsk_ring_cons_cancel(self.ring, unreleased) };
        }
    }
}

// ── WriteTx ──────────────────────────────────────────────────────────

/// Writer for the TX ring. Must call `commit()` when done.
pub struct WriteTx<'a> {
    ring: &'a mut XskRingProd,
    base_idx: u32,
    reserved: u32,
    written: u32,
}

impl WriteTx<'_> {
    /// Insert descriptors from an iterator. Returns count inserted.
    ///
    /// Append-safe: writes start after the slots filled by any prior
    /// `insert()` on this reservation (`base_idx + self.written + n`) and
    /// are bounded by the *remaining* reservation, so a second call
    /// appends rather than overwriting the first. libxdp masks the index
    /// against the ring size, so the unwrapped sum is correct.
    pub fn insert(&mut self, it: impl Iterator<Item = XdpDesc>) -> u32 {
        let remaining = self.reserved.saturating_sub(self.written);
        let mut n = 0u32;
        for desc in it {
            if n >= remaining {
                break;
            }
            let idx = self.base_idx.wrapping_add(self.written).wrapping_add(n);
            unsafe {
                bridge_xsk_tx_desc_set(self.ring, idx, desc.addr, desc.len, desc.options);
            }
            n += 1;
        }
        self.written += n;
        n
    }

    /// Commit written descriptors to the kernel.
    ///
    /// #5716: this ADVANCES `base_idx` past the submitted slots. Pre-#5716
    /// it reset `written` to 0 without moving the base cursor, so a second
    /// `insert()` on the same guard restarted at `base_idx + 0` and
    /// OVERWROTE the descriptors the commit had just handed to the kernel
    /// — a silent TX corruption (duplicate/garbled frames) for any
    /// insert -> commit -> insert caller. No current caller reuses a
    /// writer after committing (every production site is
    /// `transmit -> insert -> commit -> drop`), so this is API hardening,
    /// not a live-path fix. With the advance, `reserve(n) -> (insert,
    /// commit)*` is a correct streaming pattern.
    pub fn commit(&mut self) {
        if self.written > 0 {
            unsafe { bridge_xsk_ring_prod_submit(self.ring, self.written) };
            self.base_idx = self.base_idx.wrapping_add(self.written);
            self.reserved -= self.written;
            self.written = 0;
        }
    }
}

impl Drop for WriteTx<'_> {
    fn drop(&mut self) {
        // Submit anything written, then cancel only the *unused* part
        // of the reservation so `cached_prod` doesn't drift ahead of
        // the real producer — matching xdpilone's cancel-on-drop.
        if self.written > 0 {
            unsafe { bridge_xsk_ring_prod_submit(self.ring, self.written) };
        }
        let unused = self.reserved.saturating_sub(self.written);
        if unused > 0 {
            unsafe { bridge_xsk_ring_prod_cancel(self.ring, unused) };
        }
    }
}

// ── WriteFill ────────────────────────────────────────────────────────

/// Writer for the fill ring. Must call `commit()` when done.
pub struct WriteFill<'a> {
    ring: &'a mut XskRingProd,
    base_idx: u32,
    reserved: u32,
    written: u32,
}

impl WriteFill<'_> {
    /// Insert buffer offsets into the fill ring.
    ///
    /// Append-safe: writes start after the slots filled by any prior
    /// `insert()` on this reservation (`base_idx + self.written + n`) and
    /// are bounded by the *remaining* reservation, so a second call
    /// appends rather than overwriting the first. libxdp masks the index
    /// against the ring size, so the unwrapped sum is correct.
    pub fn insert(&mut self, it: impl Iterator<Item = u64>) -> u32 {
        let remaining = self.reserved.saturating_sub(self.written);
        let mut n = 0u32;
        for addr in it {
            if n >= remaining {
                break;
            }
            let idx = self.base_idx.wrapping_add(self.written).wrapping_add(n);
            unsafe { bridge_xsk_fill_addr_set(self.ring, idx, addr) };
            n += 1;
        }
        self.written += n;
        n
    }

    /// Commit written offsets to the kernel.
    ///
    /// #5716: ADVANCES `base_idx` past the submitted slots, for the same
    /// reason as [`WriteTx::commit`] — without it a second `insert()` on a
    /// committed guard would overwrite already-submitted fill entries,
    /// handing the kernel two RX slots pointing at one UMEM frame. No
    /// current caller reuses a fill writer after committing (the
    /// `prime_fill_ring` retry loop constructs a FRESH guard per attempt),
    /// so this is API hardening, not a live-path fix.
    pub fn commit(&mut self) {
        if self.written > 0 {
            unsafe { bridge_xsk_ring_prod_submit(self.ring, self.written) };
            self.base_idx = self.base_idx.wrapping_add(self.written);
            self.reserved -= self.written;
            self.written = 0;
        }
    }
}

impl Drop for WriteFill<'_> {
    fn drop(&mut self) {
        if self.written > 0 {
            unsafe { bridge_xsk_ring_prod_submit(self.ring, self.written) };
        }
        let unused = self.reserved.saturating_sub(self.written);
        if unused > 0 {
            unsafe { bridge_xsk_ring_prod_cancel(self.ring, unused) };
        }
    }
}

// ── ReadComplete ─────────────────────────────────────────────────────

/// Reader for the completion ring.
pub struct ReadComplete<'a> {
    ring: &'a mut XskRingCons,
    base_idx: u32,
    peeked: u32,
    read_count: u32,
}

impl ReadComplete<'_> {
    pub fn read(&mut self) -> Option<u64> {
        if self.read_count >= self.peeked {
            return None;
        }
        let idx = self.base_idx.wrapping_add(self.read_count);
        let addr = unsafe { bridge_xsk_comp_addr_get(self.ring, idx) };
        self.read_count += 1;
        Some(addr)
    }

    /// Release the completion entries read so far back to the kernel.
    ///
    /// #5716: ADVANCES `base_idx` past the released entries. Pre-#5716 it
    /// reset `read_count` to 0 (and shrank `peeked`) without moving the
    /// base cursor, so a post-release `read()` restarted at `base_idx + 0`
    /// and RE-READ completion addresses the caller had already reaped —
    /// the same UMEM frame offset handed out twice, which a TX-reap caller
    /// would recycle twice into the fill ring (two RX slots aliasing one
    /// frame). No current caller reads after releasing (`reap_tx_completions`
    /// is `complete -> read* -> release -> drop`), so this is API
    /// hardening, not a live-path fix.
    pub fn release(&mut self) {
        if self.read_count > 0 {
            unsafe { bridge_xsk_ring_cons_release(self.ring, self.read_count) };
            // Advance past the released entries and prevent double-release
            // in drop.
            self.base_idx = self.base_idx.wrapping_add(self.read_count);
            self.peeked -= self.read_count;
            self.read_count = 0;
        }
    }
}

impl Drop for ReadComplete<'_> {
    fn drop(&mut self) {
        if self.read_count > 0 {
            unsafe { bridge_xsk_ring_cons_release(self.ring, self.read_count) };
        }
        // Cancel peeked-but-unread entries (mirrors xdpilone cancel-on-drop).
        let unreleased = self.peeked - self.read_count;
        if unreleased > 0 {
            unsafe { bridge_xsk_ring_cons_cancel(self.ring, unreleased) };
        }
    }
}

// ── Unified creation ─────────────────────────────────────────────────
//
// With libxdp, xsk_socket__create or xsk_socket__create_shared does
// socket creation, UMEM registration, ring setup, and bind in one
// call. The private and shared entry points stay explicit because
// their fill/completion ring ownership differs.

/// Create an XSK socket bound to `ifname:queue_id`, returning all ring
/// handles needed by the worker.
///
/// `bind_flags` is the raw XDP bind flags (copy/zerocopy/need_wakeup).
///
/// # Safety
/// The returned `DeviceQueue` borrows this private UMEM's fill/completion ring
/// structs. It must be dropped before `umem`, so the XSK socket is deleted
/// while the UMEM ring structs are still live and before `xsk_umem__delete`.
pub(crate) unsafe fn create_xsk_binding_private(
    umem: &mut Umem,
    info: &IfInfo,
    ring_entries: u32,
    bind_flags: u16,
) -> Result<(User, RingRx, RingTx, DeviceQueue), Errno> {
    let umem_ptr = umem.as_raw_ptr();
    create_xsk_binding_impl(
        Some(umem),
        umem_ptr,
        info,
        ring_entries,
        bind_flags,
        XskCreateMode::PrivateUmem,
    )
}

/// Create a shared-UMEM XSK socket using per-socket fill/completion rings.
///
/// # Safety
/// `umem_ptr` must be a live libxdp UMEM pointer owned by a `WorkerUmem` that
/// outlives the returned `DeviceQueue`. The socket must be deleted before the
/// UMEM is deleted.
pub(crate) unsafe fn create_xsk_binding_shared(
    umem_ptr: *mut XskUmemOpaque,
    info: &IfInfo,
    ring_entries: u32,
    bind_flags: u16,
) -> Result<(User, RingRx, RingTx, DeviceQueue), Errno> {
    if umem_ptr.is_null() {
        return Err(Errno(libc::EINVAL));
    }
    create_xsk_binding_impl(
        None,
        umem_ptr,
        info,
        ring_entries,
        bind_flags,
        XskCreateMode::SharedUmem,
    )
}

/// #15088 (A61-02): create the shared-UMEM OWNER socket (the first socket
/// on a shared UMEM). Unlike [`create_xsk_binding_shared`], the owner is
/// created with NULL fill/comp (see `bridge_xsk_socket_create_shared_owner`
/// in `csrc/xsk_bridge.c`), so libxdp substitutes the UMEM's own
/// `fill_save`/`comp_save` ring structs — the Rust `Umem::fill`/`comp`
/// boxes — and:
///
/// * on a FAILED create (e.g. `-EBUSY` from the kernel's deferred XSK pool
///   release) libxdp computes `unmap = (fill_save != fill) == false` and
///   does NOT munmap the UMEM's only FILL/COMP mapping, so the UMEM
///   survives for the outer reconcile loop to rebuild on — the pre-fix
///   per-socket-copy path munmapped it and left every later socket on
///   that UMEM writing its fill ring into unmapped/aliased memory; and
/// * on success the returned `DeviceQueue` BORROWS the UMEM's ring
///   structs (like the private create) instead of owning libxdp's
///   memcpy'd copies, so the fill ring the worker primes is the mapping
///   the kernel actually reads.
///
/// # Safety
/// Same contract as [`create_xsk_binding_private`]: the returned
/// `DeviceQueue` borrows `umem`'s ring structs and must be dropped before
/// `umem` is deleted. `try_open_bind` never retries this create in place
/// (see `ebusy_retry_allowed` in `afxdp/bind.rs`); a failed owner create
/// fails the whole group bind and recovery rebuilds the UMEM wholesale.
pub(crate) unsafe fn create_xsk_binding_shared_owner(
    umem: &mut Umem,
    info: &IfInfo,
    ring_entries: u32,
    bind_flags: u16,
) -> Result<(User, RingRx, RingTx, DeviceQueue), Errno> {
    let umem_ptr = umem.as_raw_ptr();
    if umem_ptr.is_null() {
        return Err(Errno(libc::EINVAL));
    }
    create_xsk_binding_impl(
        Some(umem),
        umem_ptr,
        info,
        ring_entries,
        bind_flags,
        XskCreateMode::SharedOwnerUmem,
    )
}



fn create_xsk_binding_impl(
    mut umem: Option<&mut Umem>,
    umem_ptr: *mut XskUmemOpaque,
    info: &IfInfo,
    ring_entries: u32,
    bind_flags: u16,
    mode: XskCreateMode,
) -> Result<(User, RingRx, RingTx, DeviceQueue), Errno> {
    let ifname = info.ifname_cstring();

    let mut rx_ring: Box<XskRingCons> = Box::new(unsafe { core::mem::zeroed() });
    let mut tx_ring: Box<XskRingProd> = Box::new(unsafe { core::mem::zeroed() });
    // Shared-secondary create uses these per-socket fill/comp rings.
    // Private and shared-owner creates ignore them and use the UMEM's
    // original fill/comp rings instead (the owner via libxdp's
    // `fill_save`/`comp_save`, #15088).
    let mut fill_ring: Box<XskRingProd> = Box::new(unsafe { core::mem::zeroed() });
    let mut comp_ring: Box<XskRingCons> = Box::new(unsafe { core::mem::zeroed() });
    let mut xsk_ptr: *mut XskSocketOpaque = core::ptr::null_mut();

    // #9726: the C bridge sets the socket config's libxdp_flags
    // (INHIBIT_PROG_LOAD: we manage our own XDP program, so libxdp must not load
    // one) and xdp_flags (0) in bridge_fill_socket_config. A test captures the
    // libxdp_flags the create functions pass to libxdp.
    let rc = unsafe {
        match mode {
            XskCreateMode::PrivateUmem => bridge_xsk_socket_create_private(
                &mut xsk_ptr,
                ifname.as_ptr(),
                info.queue_id,
                umem_ptr,
                &mut *rx_ring,
                &mut *tx_ring,
                &mut *fill_ring,
                &mut *comp_ring,
                ring_entries,
                ring_entries,
                bind_flags,
            ),
            XskCreateMode::SharedUmem => bridge_xsk_socket_create_shared(
                &mut xsk_ptr,
                ifname.as_ptr(),
                info.queue_id,
                umem_ptr,
                &mut *rx_ring,
                &mut *tx_ring,
                &mut *fill_ring,
                &mut *comp_ring,
                ring_entries,
                ring_entries,
                bind_flags,
            ),
            XskCreateMode::SharedOwnerUmem => bridge_xsk_socket_create_shared_owner(
                &mut xsk_ptr,
                ifname.as_ptr(),
                info.queue_id,
                umem_ptr,
                &mut *rx_ring,
                &mut *tx_ring,
                ring_entries,
                ring_entries,
                bind_flags,
            ),
        }
    };

    if rc != 0 {
        return Err(Errno(if rc < 0 { -rc } else { rc }));
    }

    let fd = unsafe { bridge_xsk_socket_fd(xsk_ptr) };

    // The ring structs to report (and, for borrowed modes, to keep using)
    // are the UMEM's own boxes for private/owner creates — libxdp left the
    // fresh per-socket boxes untouched there — and the per-socket boxes
    // for a shared secondary.
    let borrowed = if mode.borrows_umem_rings() {
        umem.as_deref_mut()
            .map(|u| u.fill_comp_rings_mut())
    } else {
        None
    };
    let (diag_fill, _diag_comp): (&XskRingProd, &XskRingCons) = match &borrowed {
        Some((fill, comp)) => (&**fill, &**comp),
        None => (&*fill_ring, &*comp_ring),
    };

    // Diagnostic: verify ring structs were populated by the create.
    // If any pointer is null or size/mask is 0, the ring wasn't initialised.
    eprintln!(
        "xpf-xsk-ffi: create_xsk_binding mode={} fd={} rx_ring=[mask={:#x} size={} \
         producer={:?} consumer={:?} ring={:?} flags={:?} cached_prod={} cached_cons={}] \
         fill_ring=[mask={:#x} size={} cached_prod={} cached_cons={}]",
        mode.as_str(),
        fd,
        rx_ring.mask,
        rx_ring.size,
        rx_ring.producer,
        rx_ring.consumer,
        rx_ring.ring,
        rx_ring.flags,
        rx_ring.cached_prod,
        rx_ring.cached_cons,
        diag_fill.mask,
        diag_fill.size,
        diag_fill.cached_prod,
        diag_fill.cached_cons,
    );

    let user = User { fd };

    let rx = RingRx { ring: rx_ring, fd };

    let tx = RingTx { ring: tx_ring, fd };

    let rings = device_queue_rings_for_create(mode, borrowed, fill_ring, comp_ring);

    let device = DeviceQueue {
        xsk: xsk_ptr,
        rings,
        fd,
    };

    Ok((user, rx, tx, device))
}

/// #15088 (A61-02) ring-ownership decision for a successful create.
///
/// Borrowed modes (private, shared owner) keep the UMEM's ring boxes in
/// the `Umem` and hand the `DeviceQueue` non-owning pointers to them —
/// for the owner those boxes ARE libxdp's `fill_save`/`comp_save`, so the
/// mapping behind them is the UMEM's only FILL/COMP mapping and must
/// outlive every socket on the UMEM. The shared secondary owns libxdp's
/// per-socket memcpy'd structs. Deciding by `mode` (not by whether a
/// `&mut Umem` happened to be passed) is the #15088 invariant: an owner
/// create that fell into the `Owned` arm would prime a detached copy
/// while the kernel reads the UMEM mapping.
fn device_queue_rings_for_create(
    mode: XskCreateMode,
    umem_rings: Option<(&mut Box<XskRingProd>, &mut Box<XskRingCons>)>,
    fill_ring: Box<XskRingProd>,
    comp_ring: Box<XskRingCons>,
) -> DeviceQueueRings {
    if mode.borrows_umem_rings() {
        let (umem_fill, umem_comp) = umem_rings.expect(
            "borrowed create modes must pass the UMEM's fill/comp rings",
        );
        // The per-socket boxes passed toward the bridge are not part of a
        // borrowed socket's live ring state.
        drop(fill_ring);
        drop(comp_ring);
        DeviceQueueRings::BorrowedUmem {
            fill: NonNull::from(&mut **umem_fill),
            comp: NonNull::from(&mut **umem_comp),
        }
    } else {
        // Shared-secondary create uses the per-socket fill/comp rings
        // returned by xsk_socket__create_shared.
        DeviceQueueRings::Owned {
            fill: fill_ring,
            comp: comp_ring,
        }
    }
}

#[cfg(test)]
#[path = "xsk_ffi_tests.rs"]
mod tests;

/// #18748: test-only kernel side of the TX ring. It lives in a `#[cfg(test)]`
/// child module (a descendant may reach `RingTx`'s private ring) so the
/// #16187 unsafe ratchet, which blanks inline test-module bodies, does not
/// count fixture `unsafe` as production surface.
#[cfg(test)]
mod ring_tx_kernel_side_for_test {
    use super::{DeviceQueue, RingTx, XdpDesc};

    impl DeviceQueue {
        /// Set or clear `XDP_RING_NEED_WAKEUP` on the fill ring flags word for
        /// hermetic wakeup-threshold unit tests. Lives inside this `#[cfg(test)]`
        /// child module so the `#16187` production `unsafe` ratchet blanks it.
        pub(crate) fn set_fill_needs_wakeup_for_test(&mut self, needed: bool) {
            let flags_ptr = self.rings.fill_mut().flags;
            assert!(!flags_ptr.is_null(), "test fill ring missing flags word");
            unsafe {
                if needed {
                    *flags_ptr |= 1;
                } else {
                    *flags_ptr &= !1;
                }
            }
        }
    }

    impl RingTx {
        /// Play the kernel side of the TX ring in hermetic tests: take every
        /// descriptor the producer has submitted since the last call and
        /// release their slots (advance the consumer index). The caller
        /// completes them through [`super::DeviceQueue::push_comp_for_test`]
        /// so the frames recycle, which multi-step drain simulations need.
        pub(crate) fn take_submitted_for_test(&mut self, out: &mut Vec<XdpDesc>) {
            let prod = unsafe { *self.ring.producer };
            let mut cons = unsafe { *self.ring.consumer };
            while cons != prod {
                let idx = cons & self.ring.mask;
                let slot = unsafe { (self.ring.ring as *const XdpDesc).add(idx as usize) };
                out.push(unsafe { *slot });
                cons = cons.wrapping_add(1);
            }
            unsafe {
                *self.ring.consumer = cons;
            }
        }
    }
}
