//! #18603: production path of the helper-only `userspace_ctrl_gen` map against
//! a real kernel BPF map. Needs CAP_BPF and a bpffs at /sys/fs/bpf. Gated at
//! runtime: without privilege it prints SKIP and passes; with
//! `XPF_REQUIRE_CTRL_ROW_ROOT` set (`make test-ctrl-row-root`, part of
//! `make vm-test-root`) missing privilege fails it instead.

use super::*;

fn create_map(map_type: u32, value_size: u32, max_entries: u32, map_flags: u32) -> c_int {
    let name = std::ffi::CString::new("xpf_t18603").expect("name");
    let mut opts = libbpf_sys::bpf_map_create_opts {
        sz: std::mem::size_of::<libbpf_sys::bpf_map_create_opts>() as _,
        map_flags,
        ..Default::default()
    };
    // SAFETY: valid NUL-terminated name and initialized `bpf_map_create_opts`.
    let fd = unsafe {
        libbpf_sys::bpf_map_create(
            map_type,
            name.as_ptr(),
            4,
            value_size,
            max_entries,
            &mut opts,
        )
    };
    assert!(
        fd >= 0,
        "bpf_map_create(type={map_type} val={value_size} max={max_entries} flags={map_flags:#x}): {} (needs CAP_BPF)",
        io::Error::last_os_error()
    );
    fd
}

fn pin(fd: c_int, path: &str) {
    let c = std::ffi::CString::new(path).expect("path");
    // SAFETY: fd is a live map fd; path is NUL-terminated.
    let rc = unsafe { libbpf_sys::bpf_obj_pin(fd, c.as_ptr()) };
    assert_eq!(
        rc,
        0,
        "bpf_obj_pin {path}: {} (needs a bpffs at /sys/fs/bpf)",
        io::Error::last_os_error()
    );
}

fn lookup_raw_ctrl_gen(fd: c_int) -> UserspaceCtrlGenValue {
    let key = 0u32;
    let mut value = UserspaceCtrlGenValue::default();
    // SAFETY: test-only verification read against the 16-byte array map we created.
    let rc = unsafe {
        libbpf_sys::bpf_map_lookup_elem(
            fd,
            (&key as *const u32).cast::<c_void>(),
            (&mut value as *mut UserspaceCtrlGenValue).cast::<c_void>(),
        )
    };
    assert_eq!(rc, 0, "bpf_map_lookup_elem: {}", io::Error::last_os_error());
    value
}

struct Unpin(String, c_int);
impl Drop for Unpin {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
        // SAFETY: closing the fd this test created.
        let _ = unsafe { libc::close(self.1) };
    }
}

#[derive(Debug, PartialEq, Eq)]
enum CtrlGenRootAction {
    Continue,
    Skip,
    Fail,
}

fn ctrl_gen_root_action(capable: bool, must_run: bool) -> CtrlGenRootAction {
    match (capable, must_run) {
        (true, _) => CtrlGenRootAction::Continue,
        (false, false) => CtrlGenRootAction::Skip,
        (false, true) => CtrlGenRootAction::Fail,
    }
}

fn ctrl_gen_root_capable() -> Result<(), String> {
    let name = std::ffi::CString::new("xpf_t18603_probe").expect("name");
    // SAFETY: plain map create with NUL-terminated name and no opts.
    let fd = unsafe {
        libbpf_sys::bpf_map_create(
            libbpf_sys::BPF_MAP_TYPE_ARRAY,
            name.as_ptr(),
            4,
            16,
            1,
            std::ptr::null(),
        )
    };
    if fd < 0 {
        return Err(format!("bpf_map_create: {}", io::Error::last_os_error()));
    }
    let path = format!("/sys/fs/bpf/xpf_t18603_probe_{}", std::process::id());
    let c = std::ffi::CString::new(path.clone()).expect("path");
    // SAFETY: fd is a live map fd; path is NUL-terminated.
    let rc = unsafe { libbpf_sys::bpf_obj_pin(fd, c.as_ptr()) };
    let pin_err = io::Error::last_os_error();
    let _ = std::fs::remove_file(&path);
    // SAFETY: closing the probe fd.
    let _ = unsafe { libc::close(fd) };
    if rc != 0 {
        return Err(format!("bpf_obj_pin {path}: {pin_err}"));
    }
    Ok(())
}

fn require_ctrl_gen_root() -> bool {
    let must_run = std::env::var_os("XPF_REQUIRE_CTRL_ROW_ROOT").is_some();
    let probe = ctrl_gen_root_capable();
    match ctrl_gen_root_action(probe.is_ok(), must_run) {
        CtrlGenRootAction::Continue => true,
        CtrlGenRootAction::Skip => {
            eprintln!(
                "SKIP: ctrl_gen_root_18603 needs CAP_BPF and a bpffs ({}); make test-ctrl-row-root runs it",
                probe.err().unwrap_or_default()
            );
            false
        }
        CtrlGenRootAction::Fail => panic!(
            "XPF_REQUIRE_CTRL_ROW_ROOT is set, but this process cannot create and pin a BPF map ({}); \
             this cell must run in the privileged gate",
            probe.err().unwrap_or_default()
        ),
    }
}

#[test]
fn ctrl_gen_root_gate_skips_unprivileged_and_fails_when_required_18603() {
    assert_eq!(ctrl_gen_root_action(true, false), CtrlGenRootAction::Continue);
    assert_eq!(ctrl_gen_root_action(true, true), CtrlGenRootAction::Continue);
    assert_eq!(ctrl_gen_root_action(false, false), CtrlGenRootAction::Skip);
    assert_eq!(ctrl_gen_root_action(false, true), CtrlGenRootAction::Fail);
}

#[test]
fn ctrl_gen_root_18603() {
    if !require_ctrl_gen_root() {
        return;
    }
    let pid = std::process::id();
    let path = format!("/sys/fs/bpf/xpf_t18603_gen_{pid}");
    let fd = create_map(libbpf_sys::BPF_MAP_TYPE_ARRAY, 16, 1, 0);
    pin(fd, &path);
    let _cleanup = Unpin(path.clone(), fd);

    let gen_fd = open_ctrl_gen_row(&path).expect("open_ctrl_gen_row accepts the 16B Array ABI");
    assert_eq!(
        lookup_raw_ctrl_gen(fd),
        UserspaceCtrlGenValue::default(),
        "freshly created userspace_ctrl_gen must start zeroed"
    );

    let first = UserspaceCtrlGenValue {
        config_generation: 14,
        fib_generation: 5,
        reserved: 0,
    };
    update_ctrl_gen_row(&gen_fd, &first).expect("BPF_EXIST update of entry 0");
    assert_eq!(lookup_raw_ctrl_gen(fd), first);

    let second = UserspaceCtrlGenValue {
        config_generation: 0x1122_3344_5566_7788,
        fib_generation: 0x99aa_bbcc,
        reserved: 0,
    };
    update_ctrl_gen_row(&gen_fd, &second).expect("subsequent single-syscall update");
    assert_eq!(lookup_raw_ctrl_gen(fd), second);

    // Wrong value size (56B userspace_ctrl), wrong max_entries (2), wrong type
    // (Hash), and non-zero flags (BPF_F_MMAPABLE) must all be refused before
    // any write with InvalidData.
    let bad_shapes = [
        ("val56", libbpf_sys::BPF_MAP_TYPE_ARRAY, 56, 1, 0),
        ("max2", libbpf_sys::BPF_MAP_TYPE_ARRAY, 16, 2, 0),
        ("hash", libbpf_sys::BPF_MAP_TYPE_HASH, 16, 1, 0),
        ("flags", libbpf_sys::BPF_MAP_TYPE_ARRAY, 16, 1, libbpf_sys::BPF_F_MMAPABLE),
    ];
    for (label, map_type, val_size, max_entries, flags) in bad_shapes {
        let bad_path = format!("/sys/fs/bpf/xpf_t18603_bad_{label}_{pid}");
        let bad_fd = create_map(map_type, val_size, max_entries, flags);
        pin(bad_fd, &bad_path);
        let _bad_cleanup = Unpin(bad_path.clone(), bad_fd);
        let err = match open_ctrl_gen_row(&bad_path) {
            Ok(_) => panic!("bad shape {label} was accepted as userspace_ctrl_gen"),
            Err(err) => err,
        };
        assert_eq!(
            err.kind(),
            io::ErrorKind::InvalidData,
            "bad shape {label} must fail with InvalidData, got {err:?}"
        );
    }
}
