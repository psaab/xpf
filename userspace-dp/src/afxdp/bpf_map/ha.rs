// Redundancy-group active-validation / liveness slot helpers.
//
// Pure code motion out of `bpf_map/mod.rs` (#2003): the XSK-slot and
// per-binding heartbeat-slot map writes that gate active-binding state
// now live here. These functions write the `xsks_map` and `heartbeat`
// BPF maps the XDP shim consults to decide whether a binding is live,
// so they back the HA "is this redundancy-group member active" check.
//
// Behaviour-preserving: signatures, side effects, error/log strings, and
// the `HEARTBEAT_UPDATE_INTERVAL_NS` / `HEARTBEAT_STALE_AFTER` gating are
// unchanged from the pre-split orchestrator. The orchestrator-level call
// sites resolve these via the `bpf_map` re-export, exactly as before.
//
// Precedent: the sibling `publish_conntrack.rs` split (#1356).

use super::*;

pub(in crate::afxdp) fn register_xsk_slot(
    map_fd: c_int,
    slot: u32,
    sock_fd: c_int,
) -> io::Result<()> {
    let rc = unsafe {
        libbpf_sys::bpf_map_update_elem(
            map_fd,
            (&slot as *const u32).cast::<c_void>(),
            (&sock_fd as *const c_int).cast::<c_void>(),
            libbpf_sys::BPF_ANY as u64,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub(in crate::afxdp) fn update_heartbeat_slot(
    map_fd: c_int,
    slot: u32,
    timestamp_ns: u64,
) -> io::Result<()> {
    let rc = unsafe {
        libbpf_sys::bpf_map_update_elem(
            map_fd,
            (&slot as *const u32).cast::<c_void>(),
            (&timestamp_ns as *const u64).cast::<c_void>(),
            libbpf_sys::BPF_ANY as u64,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub(in crate::afxdp) fn delete_xsk_slot(map_fd: c_int, slot: u32) -> io::Result<()> {
    let rc =
        unsafe { libbpf_sys::bpf_map_delete_elem(map_fd, (&slot as *const u32).cast::<c_void>()) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Clear a stopped binding's heartbeat slot by writing `0`.
///
/// `userspace_heartbeat` is a `BPF_MAP_TYPE_ARRAY` (`Array<u64>` in
/// `userspace-xdp/src/lib.rs`), where `bpf_map_delete_elem` unconditionally
/// returns `-EINVAL`. Writing `0` causes `binding_ready_slot` in the XDP shim
/// to immediately treat the slot as `HEARTBEAT_STALE`
/// (`bpf_ktime_get_ns() > timeout_ns`).
pub(in crate::afxdp) fn clear_heartbeat_slot(map_fd: c_int, slot: u32) -> io::Result<()> {
    update_heartbeat_slot(map_fd, slot, 0)
}

#[cfg(test)]
pub(in crate::afxdp) fn lookup_heartbeat_slot(map_fd: c_int, slot: u32) -> io::Result<u64> {
    let mut value: u64 = 0;
    // SAFETY: `slot` and `value` are stack-allocated with sizes matching the
    // 4-byte key / 8-byte value layout of `userspace_heartbeat`.
    let rc = unsafe {
        libbpf_sys::bpf_map_lookup_elem(
            map_fd,
            (&slot as *const u32).cast::<c_void>(),
            (&mut value as *mut u64).cast::<c_void>(),
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(value)
}

#[inline]
pub(in crate::afxdp) fn maybe_touch_heartbeat(binding: &mut BindingWorker, now_ns: u64) {
    // The fill ring is primed before bind, so the driver's initial NAPI
    // posts WQEs immediately. All queues should be ready to receive.
    // No xsk_rx_confirmed gating needed.
    let age_ns = now_ns.saturating_sub(binding.timers.last_heartbeat_update_ns);
    if age_ns < HEARTBEAT_UPDATE_INTERVAL_NS {
        return;
    }
    touch_heartbeat_slow(binding, now_ns, age_ns);
}

#[cold]
#[inline(never)]
fn touch_heartbeat_slow(binding: &mut BindingWorker, now_ns: u64, age_ns: u64) {
    match touch_heartbeat(
        binding.bpf_maps.heartbeat_map_fd,
        binding.slot,
        &binding.live,
        now_ns,
    ) {
        Ok(()) => {
            if cfg!(feature = "debug-log") {
                thread_local! {
                    static HB_LOG_COUNT: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
                }
                let age_ms = age_ns / 1_000_000;
                if age_ms > 1000 {
                    debug_log!(
                        "HB_UPDATE slot={} fd={} age={}ms now_ns={} LATE",
                        binding.slot,
                        binding.bpf_maps.heartbeat_map_fd,
                        age_ms,
                        now_ns,
                    );
                }
                HB_LOG_COUNT.with(|c| {
                    let n = c.get();
                    if n < 5 {
                        c.set(n + 1);
                        debug_log!(
                            "HB_UPDATE[{}] slot={} fd={} age={}ms now_ns={} OK",
                            n,
                            binding.slot,
                            binding.bpf_maps.heartbeat_map_fd,
                            age_ms,
                            now_ns,
                        );
                    }
                });
            }
            binding.timers.last_heartbeat_update_ns = now_ns;
        }
        Err(err) => {
            eprintln!(
                "HB_UPDATE_ERR slot={} fd={} age={}ms err={}",
                binding.slot,
                binding.bpf_maps.heartbeat_map_fd,
                age_ns / 1_000_000,
                err,
            );
            binding
                .live
                .set_error(format!("update heartbeat slot: {err}"));
        }
    }
}

pub(in crate::afxdp) fn touch_heartbeat(
    map_fd: c_int,
    slot: u32,
    live: &BindingLiveState,
    now_ns: u64,
) -> io::Result<()> {
    update_heartbeat_slot(map_fd, slot, now_ns)?;
    live.set_last_heartbeat_at(now_ns);
    Ok(())
}

/// Decide whether a worker's last heartbeat is fresh, comparing two
/// CLOCK_MONOTONIC nanosecond readings: `last_heartbeat_ns` is the value
/// the worker thread stamped into its `BindingLiveState` slot via
/// `set_last_heartbeat_at(now_ns)` (a `monotonic_nanos()` reading), and
/// `now_mono_ns` is the coordinator's own `monotonic_nanos()` reading
/// taken in `snapshot()`. Both come from the SAME process's monotonic
/// clock, so the subtraction is a true elapsed interval.
///
/// HA liveness MUST NOT use the wall clock (`Utc::now()`). A forward
/// CLOCK_REALTIME step (NTP `makestep`, manual `date -s`, VM
/// pause/resume) would make a wall-clock age jump past
/// `HEARTBEAT_STALE_AFTER` and falsely mark a healthy binding unready —
/// which the control plane can read as a hung worker and turn into a
/// spurious VRRP failover / route withdrawal (the Rust-dataplane sibling
/// of the Go control-plane bug fixed in #1792). CLOCK_MONOTONIC is
/// immune to clock steps, so this decision is step-safe.
///
/// `last_heartbeat_ns == 0` is the sentinel for "never stamped" (see
/// `monotonic_timestamp_to_datetime`) and is treated as not-fresh. A
/// backward monotonic anomaly (`now_mono_ns < last_heartbeat_ns`, which
/// cannot happen on a well-behaved CLOCK_MONOTONIC) is clamped by
/// `saturating_sub` to a zero age, i.e. treated as fresh — the
/// fail-safe direction for a liveness check.
pub(in crate::afxdp) fn heartbeat_fresh_mono(last_heartbeat_ns: u64, now_mono_ns: u64) -> bool {
    if last_heartbeat_ns == 0 {
        return false;
    }
    let age_ns = now_mono_ns.saturating_sub(last_heartbeat_ns);
    // Compare in the u128 domain so the threshold can never be silently
    // truncated by an `as u64` cast (HEARTBEAT_STALE_AFTER is 5s today, far
    // below u64::MAX ns, but this keeps the bound exact if it ever grows).
    u128::from(age_ns) <= HEARTBEAT_STALE_AFTER.as_nanos()
}

#[cfg(test)]
#[derive(Debug, PartialEq, Eq)]
enum HeartbeatArrayRootAction {
    Continue,
    Skip,
    Fail,
}

#[cfg(test)]
fn heartbeat_array_root_action(capable: bool, must_run: bool) -> HeartbeatArrayRootAction {
    match (capable, must_run) {
        (true, _) => HeartbeatArrayRootAction::Continue,
        (false, false) => HeartbeatArrayRootAction::Skip,
        (false, true) => HeartbeatArrayRootAction::Fail,
    }
}

#[cfg(test)]
fn probe_heartbeat_array_capable() -> Result<(), String> {
    let name = CString::new("xpf_hb_probe").expect("name");
    // SAFETY: plain anonymous BPF_MAP_TYPE_ARRAY create with NUL-terminated
    // name and null opts; closed immediately on success.
    let fd = unsafe {
        libbpf_sys::bpf_map_create(
            libbpf_sys::BPF_MAP_TYPE_ARRAY,
            name.as_ptr(),
            std::mem::size_of::<u32>() as u32,
            std::mem::size_of::<u64>() as u32,
            1,
            std::ptr::null(),
        )
    };
    if fd < 0 {
        return Err(format!("bpf_map_create: {}", io::Error::last_os_error()));
    }
    // SAFETY: closing the probe fd created above.
    let _ = unsafe { libc::close(fd) };
    Ok(())
}

/// Runtime CAP_BPF gate matching `ctrl_row_root_tests::require_ctrl_row_root`:
/// skips cleanly when unprivileged, or panics when
/// `XPF_REQUIRE_HEARTBEAT_ARRAY_ROOT` is set.
#[cfg(test)]
pub(in crate::afxdp) fn require_heartbeat_array_root(test_name: &str) -> bool {
    let must_run = std::env::var_os("XPF_REQUIRE_HEARTBEAT_ARRAY_ROOT").is_some();
    let probe = probe_heartbeat_array_capable();
    match heartbeat_array_root_action(probe.is_ok(), must_run) {
        HeartbeatArrayRootAction::Continue => true,
        HeartbeatArrayRootAction::Skip => {
            eprintln!(
                "SKIP: {test_name} needs CAP_BPF ({}); make test-heartbeat-array-root runs it",
                probe.err().unwrap_or_default()
            );
            false
        }
        HeartbeatArrayRootAction::Fail => panic!(
            "XPF_REQUIRE_HEARTBEAT_ARRAY_ROOT is set, but this process cannot create a \
             BPF_MAP_TYPE_ARRAY ({}); {test_name} must run with CAP_BPF",
            probe.err().unwrap_or_default()
        ),
    }
}

#[cfg(test)]
pub(in crate::afxdp) fn create_heartbeat_array_map_for_test(max_entries: u32) -> OwnedFd {
    let name = CString::new("xpf_hb_t19469").expect("name");
    // SAFETY: plain anonymous BPF_MAP_TYPE_ARRAY create matching
    // `USERSPACE_HEARTBEAT: Array<u64>` (`key_size=4, value_size=8`).
    let fd = unsafe {
        libbpf_sys::bpf_map_create(
            libbpf_sys::BPF_MAP_TYPE_ARRAY,
            name.as_ptr(),
            std::mem::size_of::<u32>() as u32,
            std::mem::size_of::<u64>() as u32,
            max_entries,
            std::ptr::null(),
        )
    };
    assert!(
        fd >= 0,
        "bpf_map_create(BPF_MAP_TYPE_ARRAY): {} (needs CAP_BPF)",
        io::Error::last_os_error()
    );
    OwnedFd { fd }
}

#[cfg(test)]
mod heartbeat_clear_19469_tests {
    use super::*;

    /// Exact staleness predicate from `userspace-xdp/src/lib.rs`
    /// `binding_ready_slot`: returns `true` when the shim classifies the slot
    /// as `HEARTBEAT_STALE`.
    fn shim_binding_ready_slot_is_stale(
        last_heartbeat_ns: u64,
        now_ns: u64,
        timeout_ms: u32,
    ) -> bool {
        let timeout_ns = u64::from(timeout_ms) * 1_000_000;
        now_ns < last_heartbeat_ns || now_ns.wrapping_sub(last_heartbeat_ns) > timeout_ns
    }

    #[test]
    fn clear_heartbeat_slot_rejects_invalid_fd_19469() {
        let err = clear_heartbeat_slot(-1, 0).expect_err("fd=-1 must fail");
        assert_eq!(
            err.raw_os_error(),
            Some(libc::EBADF),
            "expected EBADF from bpf_map_update_elem on invalid fd, got {err}"
        );
    }

    #[test]
    fn heartbeat_zero_value_is_stale_for_shim_and_host_19469() {
        let timeout_ms = 5_000u32;
        let uptime_ns = 60_000_000_000u64; // 60s monotonic uptime
        let fresh_ts = uptime_ns - 100_000_000; // 100ms old

        assert!(!shim_binding_ready_slot_is_stale(
            fresh_ts, uptime_ns, timeout_ms
        ));
        assert!(heartbeat_fresh_mono(fresh_ts, uptime_ns));

        // Zero written by `clear_heartbeat_slot` must immediately read as stale
        // on both the XDP shim (`HEARTBEAT_STALE`) and the host liveness check.
        assert!(shim_binding_ready_slot_is_stale(0, uptime_ns, timeout_ms));
        assert!(!heartbeat_fresh_mono(0, uptime_ns));
        assert!(!heartbeat_fresh_mono(0, 0));
    }

    #[test]
    fn heartbeat_array_root_gate_skips_unprivileged_and_fails_when_required_19469() {
        assert_eq!(
            heartbeat_array_root_action(true, false),
            HeartbeatArrayRootAction::Continue
        );
        assert_eq!(
            heartbeat_array_root_action(true, true),
            HeartbeatArrayRootAction::Continue
        );
        assert_eq!(
            heartbeat_array_root_action(false, false),
            HeartbeatArrayRootAction::Skip
        );
        assert_eq!(
            heartbeat_array_root_action(false, true),
            HeartbeatArrayRootAction::Fail
        );
    }

    #[test]
    fn clear_heartbeat_slot_writes_zero_on_real_bpf_array_19469() {
        if !require_heartbeat_array_root("clear_heartbeat_slot_writes_zero_on_real_bpf_array_19469")
        {
            return;
        }
        let map = create_heartbeat_array_map_for_test(16);
        let now_ns = monotonic_nanos().max(60_000_000_000);
        update_heartbeat_slot(map.fd, 3, now_ns).expect("seed slot 3");
        update_heartbeat_slot(map.fd, 7, now_ns).expect("seed slot 7");
        assert_eq!(lookup_heartbeat_slot(map.fd, 3).expect("lookup 3"), now_ns);
        assert_eq!(lookup_heartbeat_slot(map.fd, 7).expect("lookup 7"), now_ns);

        // Pin the kernel root cause: bpf_map_delete_elem on BPF_MAP_TYPE_ARRAY
        // unconditionally returns -EINVAL and leaves the fresh timestamp intact.
        let slot: u32 = 3;
        // SAFETY: `map.fd` is a valid BPF array map fd and `slot` is a u32 key.
        let delete_rc = unsafe {
            libbpf_sys::bpf_map_delete_elem(map.fd, (&slot as *const u32).cast::<c_void>())
        };
        assert_ne!(delete_rc, 0, "array_map_delete_elem must fail");
        assert_eq!(
            io::Error::last_os_error().raw_os_error(),
            Some(libc::EINVAL),
            "array_map_delete_elem must return EINVAL"
        );
        assert_eq!(
            lookup_heartbeat_slot(map.fd, 3).expect("lookup 3 after delete"),
            now_ns,
            "failed delete leaves stale-fresh timestamp intact"
        );

        // The fix: clear_heartbeat_slot writes 0 via BPF_MAP_UPDATE_ELEM.
        clear_heartbeat_slot(map.fd, 3).expect("clear_heartbeat_slot must succeed");
        let cleared = lookup_heartbeat_slot(map.fd, 3).expect("lookup 3 after clear");
        assert_eq!(cleared, 0, "cleared heartbeat slot must read 0");
        assert!(
            shim_binding_ready_slot_is_stale(cleared, now_ns, 5_000),
            "zeroed slot must immediately classify as HEARTBEAT_STALE"
        );
        assert_eq!(
            lookup_heartbeat_slot(map.fd, 7).expect("lookup 7 after clear"),
            now_ns,
            "clearing slot 3 must not disturb unrelated slot 7"
        );

        // Out-of-bounds slot surfaces an error rather than succeeding silently.
        assert!(
            clear_heartbeat_slot(map.fd, 99).is_err(),
            "out-of-range array slot must return an error"
        );
    }
}
