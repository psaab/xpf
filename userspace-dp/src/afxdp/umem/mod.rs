use super::*;

mod fill_ledger;
pub(in crate::afxdp) use fill_ledger::CosFillFrameLedger;
mod mmap;
pub(in crate::afxdp) use mmap::MmapArea;
pub(in crate::afxdp) use mmap::umem_fallback_bytes_total;

/// F-069 (#9904): UMEM creation flags — `0` selects AF_XDP aligned-chunk
/// mode, the load-bearing precondition of the fill-alignment contract
/// (`umem/README.md`): only in aligned mode does the kernel mask FILL-ring
/// addresses to the chunk base (`xp_check_aligned`), which is what makes
/// the verbatim headroom-shifted RX recycle correct. Flipping bit 0
/// (`XDP_UMEM_UNALIGNED_CHUNK_FLAG`) without adding an explicit mask at the
/// fill-submit boundary would silently corrupt the fill ring. Both
/// constructors below must use this constant, and the test at the file end
/// pins its value.
pub(super) const UMEM_CREATE_FLAGS: u32 = 0;

/// The UMEM region plus the libxdp UMEM object registered against it.
///
/// **Field order is load-bearing (#5192).** `xsk_ffi::Umem::new` is
/// `unsafe` on the precondition that the mmap'd `area` "outlives this
/// Umem", and Rust destroys struct fields in DECLARATION order — so
/// `umem` (which calls `xsk_umem__delete`) MUST be declared before
/// `area` (which calls `munmap`). Reversed, the pages are unmapped
/// while the UMEM object is still registered against them: a latent
/// use-after-free whose only defence is that the linked libxdp's
/// `xsk_umem__delete` happens not to read the user area — an external
/// library's implementation detail, not an invariant this repo owns.
///
/// Rust offers no compile-time drop-order assertion, so the order is
/// pinned by observation instead: `afxdp::umem::tests::drop_order`
/// watches both destructors through `crate::drop_order_probe` and reds
/// if these two lines are ever swapped back.
/// #15730: the libxdp UMEM object is mutated only at socket-create time,
/// and every create reaches it through `WorkerUmem::umem_mut(&self)`.
/// `RefCell` (not `Rc::get_mut`) carries that exclusion: a shared group
/// clones one `WorkerUmem` for every member binding, so the `Rc` is
/// shared from the moment the group pool is built and `Rc::get_mut` can
/// never succeed for the group's owner — its `expect("single-owner
/// umem")` panicked the owner bind (and, via `BindingWorker::create`,
/// would have panicked the private fallback too, whose fresh pool is
/// the only unshared case) under the default CrossNic policy. The
/// field order below stays load-bearing (#5192): `umem` (whose drop
/// calls `xsk_umem__delete`) before `area` (`munmap`).
pub(super) struct WorkerUmemInner {
    umem: std::cell::RefCell<Umem>,
    area: MmapArea,
    total_frames: u32,
    /// #19311: separate `Rc` for CoS UMEM fill-frame accounting so
    /// `CoSQueueRuntime` can track pinned `FillOnSlot*` frames across shared
    /// bindings without extending the lifetime of `umem`/`area` (#5192).
    fill_ledger: Rc<CosFillFrameLedger>,
}

#[derive(Clone)]
pub(super) struct WorkerUmem {
    inner: Rc<WorkerUmemInner>,
}

impl WorkerUmem {
    pub(super) fn new(total_frames: u32) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        let area = MmapArea::new((total_frames as usize) * (UMEM_FRAME_SIZE as usize))?;
        let ring_size = umem_ring_size(total_frames);
        let umem_cfg = UmemConfig {
            fill_size: ring_size,
            complete_size: ring_size,
            frame_size: UMEM_FRAME_SIZE,
            headroom: UMEM_HEADROOM,
            flags: UMEM_CREATE_FLAGS,
        };
        let umem = unsafe { Umem::new(umem_cfg, area.as_nonnull_slice()) }
            .map_err(|e| format!("create umem: {e}"))?;
        Ok(Self {
            inner: Rc::new(WorkerUmemInner {
                umem: std::cell::RefCell::new(umem),
                area,
                total_frames,
                fill_ledger: Rc::new(CosFillFrameLedger::new()),
            }),
        })
    }

    #[cfg(test)]
    pub(super) fn new_for_test(
        total_frames: u32,
    ) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        let area = MmapArea::new((total_frames as usize) * (UMEM_FRAME_SIZE as usize))?;
        let ring_size = umem_ring_size(total_frames);
        let umem_cfg = UmemConfig {
            fill_size: ring_size,
            complete_size: ring_size,
            frame_size: UMEM_FRAME_SIZE,
            headroom: UMEM_HEADROOM,
            flags: UMEM_CREATE_FLAGS,
        };
        let umem = Umem::new_for_test(umem_cfg, area.as_nonnull_slice());
        Ok(Self {
            inner: Rc::new(WorkerUmemInner {
                umem: std::cell::RefCell::new(umem),
                area,
                total_frames,
                fill_ledger: Rc::new(CosFillFrameLedger::new()),
            }),
        })
    }

    pub(super) fn area(&self) -> &MmapArea {
        &self.inner.area
    }

    #[cfg(test)]
    pub(super) fn area_mut(&mut self) -> Option<&mut MmapArea> {
        Rc::get_mut(&mut self.inner).map(|inner| &mut inner.area)
    }

    pub(super) fn umem(&self) -> std::cell::Ref<'_, Umem> {
        self.inner.umem.borrow()
    }

    /// #15730: bind-time mutable access to the libxdp UMEM. Takes `&self`
    /// because a shared group's `WorkerUmem` is legitimately cloned across
    /// its member bindings (the owner borrows the UMEM's fill/comp rings,
    /// as does the private create). The pre-#15730
    /// `Rc::get_mut().expect("single-owner umem")` assumed sole ownership
    /// and panicked on the first cloned owner — after the zero-copy
    /// EINVAL had already been reported, so the copy fallback never ran.
    /// Each create's borrow is confined to that one socket create and
    /// released before the next binding's create; `RefCell` keeps any
    /// overlap a loud panic rather than an alias. Sequential private
    /// binds (the `XSK_BIND_FLAGS_COPY` fallback after a failed
    /// zero-copy attempt on the same UMEM) are unshared and unaffected.
    pub(super) fn umem_mut(&self) -> std::cell::RefMut<'_, Umem> {
        self.inner.umem.borrow_mut()
    }

    pub(super) fn as_raw_umem_ptr(&self) -> *mut crate::xsk_ffi::XskUmemOpaque {
        self.inner.umem.borrow().as_raw_ptr()
    }

    pub(super) fn total_frames(&self) -> u32 {
        self.inner.total_frames
    }

    pub(super) fn shares_allocation_with(&self, other: &Self) -> bool {
        Rc::ptr_eq(&self.inner, &other.inner)
    }

    pub(super) fn allocation_ptr(&self) -> *const WorkerUmemInner {
        Rc::as_ptr(&self.inner)
    }

    /// #19311: register (or update) a binding's ingress RX fill pool size on
    /// this UMEM's CoS fill-frame ledger.
    pub(in crate::afxdp) fn register_fill_slot(&self, slot: u32, rx_fill_frames: u32) {
        self.inner.fill_ledger.register_slot(slot, rx_fill_frames);
    }

    /// #19311: clone the lightweight `Rc<CosFillFrameLedger>` handle for a
    /// `CoSQueueRuntime` (cold-path materialization only; never extends UMEM
    /// lifetime).
    pub(in crate::afxdp) fn fill_ledger(&self) -> Rc<CosFillFrameLedger> {
        Rc::clone(&self.inner.fill_ledger)
    }

    /// #19311: borrow the CoS fill-frame ledger directly on the admission hot
    /// path (zero refcount traffic).
    #[inline]
    pub(in crate::afxdp) fn fill_ledger_ref(&self) -> &CosFillFrameLedger {
        &self.inner.fill_ledger
    }

    /// #19311: total RX fill frames belonging to ingress `slot` currently
    /// pinned inside CoS queues across all bindings sharing this UMEM.
    #[inline]
    pub(in crate::afxdp) fn cos_pinned_fill_frames(&self, slot: u32) -> u32 {
        self.inner.fill_ledger.pinned_frames(slot)
    }
}

/// #16184: Rc-clone UMEM-area handle for the poll / TX paths.
///
/// Replaces the raw area pointer that used to be threaded alongside
/// `&mut BindingWorker` borrows. Holding a clone of the existing
/// `WorkerUmem` (itself an `Rc<WorkerUmemInner>`) keeps the mmap'd
/// area alive for exactly as long as the handle lives, independent
/// of any mutable borrow of the owning binding — which is why this
/// form compiles where a borrowed area reference cannot: the caller
/// mints the handle from `binding.umem` BEFORE handing `binding`
/// out mutably, and thereafter reborrows the area from its own
/// owned clone. Cloning is one non-atomic `Rc` refcount bump, no
/// allocation; production mints one handle per RX batch / forward
/// batch, never per packet.
#[derive(Clone)]
pub(super) struct UmemAreaHandle {
    umem: WorkerUmem,
}

impl UmemAreaHandle {
    pub(super) fn from_umem(umem: &WorkerUmem) -> Self {
        Self { umem: umem.clone() }
    }

    /// Shared borrow of the mmap'd UMEM area. The pointee outlives
    /// this handle's callers because the handle owns an `Rc` clone
    /// of the allocation; the only mutable escape hatch into the
    /// inner UMEM (`WorkerUmem::umem_mut`, a `RefCell` borrow —
    /// #15730) runs solely at bind time, never while polling, so
    /// this shared reborrow cannot alias a mutable borrow.
    pub(super) fn area(&self) -> &MmapArea {
        self.umem.area()
    }

    /// Test-only: wrap a bare `MmapArea` (the flow-cache fixture's
    /// aliasing staging buffer, which carries no libxdp UMEM) so the
    /// stage's handle parameter can address it.
    #[cfg(test)]
    pub(super) fn from_mmap_area_for_test(area: MmapArea) -> Self {
        use std::cell::RefCell;
        Self {
            umem: WorkerUmem {
                inner: Rc::new(WorkerUmemInner {
                    umem: RefCell::new(Umem::new_for_test(
                        UmemConfig {
                            fill_size: 1,
                            complete_size: 1,
                            frame_size: UMEM_FRAME_SIZE,
                            headroom: UMEM_HEADROOM,
                            flags: UMEM_CREATE_FLAGS,
                        },
                        area.as_nonnull_slice(),
                    )),
                    area,
                    total_frames: 1,
                    fill_ledger: Rc::new(CosFillFrameLedger::new()),
                }),
            },
        }
    }
}

pub(super) struct WorkerUmemPool {
    pub(super) umem: WorkerUmem,
    pub(super) free_frames: VecDeque<u64>,
}

impl WorkerUmemPool {
    pub(super) fn new(total_frames: u32) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        let umem = WorkerUmem::new(total_frames.max(1))?;
        let mut free_frames = VecDeque::with_capacity(total_frames.max(1) as usize);
        for idx in 0..total_frames.max(1) {
            if let Some(frame) = umem.umem().frame(BufIdx(idx)) {
                free_frames.push_back(frame.offset);
            }
        }
        Ok(Self { umem, free_frames })
    }
}


#[cfg(test)]
mod tests;

#[cfg(test)]
mod create_flags_9904_tests {
    use super::*;

    // F-069 (#9904): pin the aligned-mode precondition. `0` is not "no
    // flags" trivia — it is the selected chunk mode, and bit 0 set means
    // unaligned (no kernel masking). If this ever needs to change, the
    // fill-alignment contract in `umem/README.md` must be re-proven first.
    #[test]
    fn umem_create_flags_select_aligned_chunk_mode_9904() {
        assert_eq!(UMEM_CREATE_FLAGS, 0);
        assert_eq!(
            UMEM_CREATE_FLAGS & 1,
            0,
            "bit 0 is XDP_UMEM_UNALIGNED_CHUNK_FLAG; setting it disables the \
             kernel FILL mask the recycle path relies on"
        );
        assert_eq!(UMEM_FRAME_SIZE, 4096);
    }
}
