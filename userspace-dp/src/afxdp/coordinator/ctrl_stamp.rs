//! #18603: the helper is the SOLE writer of the XDP shim's generation stamp
//! (`userspace_ctrl_gen`, a 1-entry 16-byte pinned BPF Array map).
//!
//! # Why a separate map replaces #18560's grant + 56-byte RMW
//!
//! The XDP shim copies `(config_generation, fib_generation)` into every
//! redirected packet's `UserspaceDpMeta`, and workers drop any packet whose
//! stamp disagrees with their published `RuntimeView` validation. #18560 had
//! the helper advance those two fields inside Go's shared 56-byte
//! `userspace_ctrl` row using a timed Go grant (`ctrl_stamp_deadline_mono_ns`)
//! and a read-modify-write, leaving a stated deschedule residual where a late
//! helper write could restore a stale `userspace_ctrl` row (e.g. re-enabling
//! `enabled=1`) and bouncing the `userspace_ctrl` cache line against Go's 1 Hz
//! status writes.
//!
//! Moving the stamp into `userspace_ctrl_gen` gives the helper exclusive
//! single-writer ownership:
//!
//! 1. **No grant, no RMW, no race.** `Coordinator::store_runtime_view` writes
//!    `UserspaceCtrlGenValue { config_generation, fib_generation, reserved: 0 }`
//!    in one `bpf_map_update_elem` syscall immediately after
//!    `self.ha.runtime.publish(view)` whenever `snapshot_installed == true`
//!    and `last_stamped != Some(entering)` — covering `apply_snapshot`,
//!    `bump_fib_generation`, `set_forwarding_state(armed=true)`, `rebind`,
//!    `set_binding_state`, and `set_queue_state` uniformly.
//! 2. **Bootstrap & teardown safety.** `stop_inner` resets `last_stamped = None`
//!    and drops the cached `CtrlGenFd`, and its 0/0 teardown publish has
//!    `snapshot_installed == false`, so it never writes `userspace_ctrl_gen`.
//!    Re-installing a freshly opened `CtrlGenFd` in `reconcile::snapshot::apply_snapshot`
//!    also resets `last_stamped = None`, guaranteeing the first publish after
//!    bootstrap or rebind always writes the active generation.
//! 3. **Retry on transient error.** `last_stamped` is updated ONLY on `Ok(())`,
//!    so a transient map error is counted in `ctrl_stamp_errors_total` and
//!    retried automatically on the next publish.

use std::io;

pub(crate) use crate::afxdp::bpf_map::ctrl_row::UserspaceCtrlGenValue;

/// The two validation fields the shim stamps into packet metadata.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct CtrlStamp {
    pub(crate) config_generation: u64,
    pub(crate) fib_generation: u32,
}

/// Write seam for `userspace_ctrl_gen`. Production uses the cached verified
/// [`crate::afxdp::bpf_map::CtrlGenFd`]; tests install a recording fake.
#[cfg(test)]
pub(crate) trait CtrlGenMapIo {
    fn update(&mut self, value: &UserspaceCtrlGenValue) -> io::Result<()>;
}

/// Coordinator-held `userspace_ctrl_gen` fd, last-stamped cache, and counters.
#[derive(Default)]
pub(crate) struct CtrlStampState {
    fd: Option<crate::afxdp::bpf_map::CtrlGenFd>,
    pin_path: Option<String>,
    last_stamped: Option<CtrlStamp>,
    /// #18603 (Seat 2 B2): suppresses stamping during
    /// `stop_preserving_forwarding_inner`'s baseline-preserving publish so
    /// `stop_for_link_cycle` / `stop_preserving_forwarding` never writes
    /// `userspace_ctrl_gen` (in production OR under `test_io`).
    suppress_stamping: bool,
    pub(crate) advances: u64,
    pub(crate) errors: u64,
    /// Last error string logged, so a persistent fault logs once per change.
    last_error: Option<String>,
    #[cfg(test)]
    pub(crate) test_io: Option<Box<dyn CtrlGenMapIo + Send + Sync>>,
}

impl CtrlStampState {
    pub(crate) fn has_fd(&self) -> bool {
        self.fd.is_some()
    }

    pub(crate) fn pin_path(&self) -> Option<&str> {
        self.pin_path.as_deref()
    }

    pub(crate) fn set_suppress_stamping(&mut self, suppress: bool) -> bool {
        std::mem::replace(&mut self.suppress_stamping, suppress)
    }

    /// Install a freshly opened & shape-verified `CtrlGenFd` (from
    /// `open_snapshot_maps` or armed `refresh_runtime_snapshot_inner`) and
    /// clear `last_stamped` so the next worker-visible publish always stamps
    /// the active generation onto the new map fd.
    pub(in crate::afxdp) fn install_fd(
        &mut self,
        fd: Option<crate::afxdp::bpf_map::CtrlGenFd>,
        pin_path: Option<&str>,
    ) {
        self.fd = fd;
        self.pin_path = if self.fd.is_some() {
            pin_path.filter(|p| !p.is_empty()).map(str::to_string)
        } else {
            None
        };
        self.last_stamped = None;
    }

    /// Clear the cached fd, pin path, and `last_stamped` on teardown
    /// (`stop_inner`), preserving cumulative `advances` / `errors` diagnostics.
    pub(crate) fn clear_for_teardown(&mut self) {
        self.fd = None;
        self.pin_path = None;
        self.last_stamped = None;
    }

    fn record_ok(&mut self, entering: CtrlStamp) {
        self.last_stamped = Some(entering);
        self.advances = self.advances.saturating_add(1);
        self.last_error = None;
    }

    fn record_err(&mut self, entering: CtrlStamp, err: &io::Error) {
        self.errors = self.errors.saturating_add(1);
        let msg = err.to_string();
        if self.last_error.as_deref() != Some(msg.as_str()) {
            self.last_error = Some(msg.clone());
            eprintln!(
                "xpf-userspace-dp: userspace_ctrl_gen write failed for {}/{}: {} (#18603)",
                entering.config_generation, entering.fib_generation, msg
            );
        }
    }
}

impl super::Coordinator {
    /// `(advances, errors)` for the status projection.
    pub(crate) fn ctrl_stamp_counters(&self) -> (u64, u64) {
        (self.ctrl_stamp.advances, self.ctrl_stamp.errors)
    }

    /// Called immediately after `self.ha.runtime.publish(view)` inside
    /// `Coordinator::store_runtime_view`. Unconditionally writes the active
    /// generation stamp to `userspace_ctrl_gen` whenever a snapshot is
    /// installed and the stamp differs from `last_stamped`.
    pub(super) fn sync_ctrl_gen_after_publish(&mut self) {
        if self.ctrl_stamp.suppress_stamping || !self.validation.snapshot_installed {
            return;
        }
        let entering = CtrlStamp {
            config_generation: self.validation.config_generation,
            fib_generation: self.validation.fib_generation,
        };
        if self.ctrl_stamp.last_stamped == Some(entering) {
            return;
        }
        let value = UserspaceCtrlGenValue {
            config_generation: entering.config_generation,
            fib_generation: entering.fib_generation,
            reserved: 0,
        };
        #[cfg(test)]
        if let Some(mut io) = self.ctrl_stamp.test_io.take() {
            let res = io.update(&value);
            self.ctrl_stamp.test_io = Some(io);
            match res {
                Ok(()) => self.ctrl_stamp.record_ok(entering),
                Err(err) => self.ctrl_stamp.record_err(entering, &err),
            }
            return;
        }
        let Some(fd) = self.ctrl_stamp.fd.as_ref() else {
            return;
        };
        match crate::afxdp::bpf_map::update_ctrl_gen_row(fd, &value) {
            Ok(()) => self.ctrl_stamp.record_ok(entering),
            Err(err) => self.ctrl_stamp.record_err(entering, &err),
        }
    }
}

/// Test double for `userspace_ctrl_gen`: shared value + write count.
#[cfg(test)]
#[derive(Clone, Default)]
pub(crate) struct SharedCtrlGenRow {
    pub(crate) value: std::sync::Arc<std::sync::Mutex<UserspaceCtrlGenValue>>,
    pub(crate) updates: std::sync::Arc<std::sync::atomic::AtomicU64>,
}

#[cfg(test)]
impl SharedCtrlGenRow {
    pub(crate) fn get(&self) -> UserspaceCtrlGenValue {
        *crate::sync_util::lock_tolerant(&self.value)
    }

    pub(crate) fn update_count(&self) -> u64 {
        self.updates.load(std::sync::atomic::Ordering::Relaxed)
    }
}

#[cfg(test)]
impl CtrlGenMapIo for SharedCtrlGenRow {
    fn update(&mut self, value: &UserspaceCtrlGenValue) -> io::Result<()> {
        *crate::sync_util::lock_tolerant(&self.value) = *value;
        self.updates
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Ok(())
    }
}

#[cfg(test)]
impl super::Coordinator {
    /// Install a shared fake `userspace_ctrl_gen` row and reset `last_stamped`.
    pub(crate) fn install_ctrl_gen_test_row(&mut self) -> SharedCtrlGenRow {
        let row = SharedCtrlGenRow::default();
        self.ctrl_stamp.test_io = Some(Box::new(row.clone()));
        self.ctrl_stamp.last_stamped = None;
        row
    }

    /// The shim stamp of the currently published view.
    pub(crate) fn published_ctrl_stamp(&self) -> CtrlStamp {
        let v = self.ha.runtime.load().validation();
        CtrlStamp {
            config_generation: v.config_generation,
            fib_generation: v.fib_generation,
        }
    }

    /// Mark the published view installed in server cells that run without armed
    /// workers, matching what a real reconcile or refresh installs.
    pub(crate) fn mark_snapshot_installed_for_test(&mut self) {
        self.validation.snapshot_installed = true;
        self.republish_runtime_validation();
    }
}

#[cfg(test)]
#[path = "ctrl_stamp_tests.rs"]
mod ctrl_stamp_tests;
