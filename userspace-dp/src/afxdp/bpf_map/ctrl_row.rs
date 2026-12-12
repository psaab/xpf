// #18603: the shim's helper-only `userspace_ctrl_gen` row, written by the
// helper right after each worker-visible `RuntimeView` publish
// (`coordinator/ctrl_stamp.rs`). Separating this 16-byte row from Go's 56-byte
// `userspace_ctrl` removes the #18560 Go grant, 56-byte RMW race, and
// cache-line bounce against Go's 1 Hz `userspace_ctrl` updates. The two
// syscalls live here, beside every other map write, so the #16187 unsafe
// ratchet keeps them in one directory.

use super::*;

/// Byte-for-byte mirror of the shim's `UserspaceCtrlGen`
/// (`userspace-xdp/src/lib.rs`). `ctrl_gen_mirror_matches_shim_struct_18603`
/// pins the field order and types against the shim source; the asserts below
/// pin the size, alignment, and field offsets.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct UserspaceCtrlGenValue {
    pub(crate) config_generation: u64,
    pub(crate) fib_generation: u32,
    pub(crate) reserved: u32,
}

const _: () = assert!(std::mem::size_of::<UserspaceCtrlGenValue>() == 16);
const _: () = assert!(std::mem::align_of::<UserspaceCtrlGenValue>() == 8);
const _: () = assert!(std::mem::offset_of!(UserspaceCtrlGenValue, config_generation) == 0);
const _: () = assert!(std::mem::offset_of!(UserspaceCtrlGenValue, fib_generation) == 8);
const _: () = assert!(std::mem::offset_of!(UserspaceCtrlGenValue, reserved) == 12);

/// An fd verified to be the shim's `userspace_ctrl_gen` map: a one-entry
/// zero-flags BPF Array of 16-byte [`UserspaceCtrlGenValue`] values. Only
/// [`open_ctrl_gen_row`] constructs it after checking that exact shape, which
/// is what makes the raw update below sound.
pub(in crate::afxdp) struct CtrlGenFd(OwnedFd);

/// Open the pinned `userspace_ctrl_gen` map and refuse any pin whose shape is
/// not the shim ABI (`BPF_MAP_TYPE_ARRAY`, `key_size=4`, `value_size=16`,
/// `max_entries=1`, `flags=0`).
pub(in crate::afxdp) fn open_ctrl_gen_row(path: &str) -> io::Result<CtrlGenFd> {
    let fd = OwnedFd::open_bpf_map(path)?;
    #[cfg(test)]
    if fd.fd == -1 && path.starts_with(TEST_MAP_PIN_OK) {
        return Ok(CtrlGenFd(fd));
    }
    let mut info = libbpf_sys::bpf_map_info::default();
    let mut len = std::mem::size_of::<libbpf_sys::bpf_map_info>() as u32;
    // SAFETY: `info` is a live, writable `bpf_map_info` and `len` is its size;
    // the kernel writes at most `len` bytes.
    let rc = unsafe {
        libbpf_sys::bpf_obj_get_info_by_fd(
            fd.fd,
            (&mut info as *mut libbpf_sys::bpf_map_info).cast::<c_void>(),
            &mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    if info.type_ != libbpf_sys::BPF_MAP_TYPE_ARRAY
        || info.key_size != 4
        || info.value_size as usize != std::mem::size_of::<UserspaceCtrlGenValue>()
        || info.max_entries != 1
        || info.map_flags != 0
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "userspace_ctrl_gen shape type={} key={} value={} entries={} flags={:#x} is not the shim ABI",
                info.type_, info.key_size, info.value_size, info.max_entries, info.map_flags
            ),
        ));
    }
    Ok(CtrlGenFd(fd))
}

pub(in crate::afxdp) fn update_ctrl_gen_row(
    fd: &CtrlGenFd,
    value: &UserspaceCtrlGenValue,
) -> io::Result<()> {
    #[cfg(test)]
    if fd.0.fd == -1 {
        return Ok(());
    }
    let key = 0u32;
    // SAFETY: `key` (4B) and `value` (16B) point at live locals matching the
    // map's verified key and value sizes (`CtrlGenFd` invariant); `BPF_EXIST`
    // updates the preallocated single array slot in place.
    let rc = unsafe {
        libbpf_sys::bpf_map_update_elem(
            fd.0.fd,
            (&key as *const u32).cast::<c_void>(),
            (value as *const UserspaceCtrlGenValue).cast::<c_void>(),
            libbpf_sys::BPF_EXIST as u64,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
#[path = "ctrl_row_root_tests.rs"]
mod ctrl_gen_root_tests;
