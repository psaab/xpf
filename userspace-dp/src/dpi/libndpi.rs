//! Pluggable DPI backend seam with optional `--features libndpi` hook.
//!
//! Default builds compile only [`PureRustBackend`] so `xpf-userspace-dp` stays
//! 100% offline-buildable with ZERO new `DT_NEEDED` shared library dependencies
//! (`make check-userspace-dt-needed`).
//!
//! Enabling `--features libndpi` activates [`LibNdpiBackend`], which implements
//! the same per-worker [`DpiBackend`] contract and delegates to a thread-local
//! libnDPI 5.0 detection module when linked, falling back to the pure-Rust
//! dissectors when no external hook is registered.

use super::{inspect_l4_payload, DissectResult};

/// Per-worker L7 packet inspection backend trait (strictly thread-local; not `Sync`).
pub(crate) trait DpiBackend {
    fn backend_name(&self) -> &'static str;
    fn inspect_packet(
        &mut self,
        ip_proto: u8,
        src_port: u16,
        dst_port: u16,
        l4_payload: &[u8],
    ) -> DissectResult;
}

/// Default pure-Rust zero-alloc L7 signature backend.
#[derive(Default)]
pub(crate) struct PureRustBackend;

impl DpiBackend for PureRustBackend {
    fn backend_name(&self) -> &'static str {
        "pure-rust-l7"
    }

    #[inline]
    fn inspect_packet(
        &mut self,
        ip_proto: u8,
        src_port: u16,
        dst_port: u16,
        l4_payload: &[u8],
    ) -> DissectResult {
        inspect_l4_payload(ip_proto, src_port, dst_port, l4_payload)
    }
}

/// Active backend name reported in `ProcessStatus` / CLI telemetry.
pub(crate) const fn active_backend_name() -> &'static str {
    #[cfg(feature = "libndpi")]
    {
        "libndpi-5.0+pure-rust-l7"
    }
    #[cfg(not(feature = "libndpi"))]
    {
        "pure-rust-l7"
    }
}

/// Optional libnDPI 5.0 adapter seam, compiled only when `--features libndpi` is active.
///
/// The adapter receives an optional safe callback wrapping a thread-local
/// `ndpi_detection_module_struct` bridge so the core crate keeps zero `unsafe`
/// surface under the #16187 per-directory unsafe ratchet while supporting
/// external libnDPI 5.0 bindings cleanly.
#[cfg(feature = "libndpi")]
pub(crate) struct LibNdpiBackend {
    fallback: PureRustBackend,
    hook: Option<fn(u8, u16, u16, &[u8]) -> Option<DissectResult>>,
}

#[cfg(feature = "libndpi")]
impl LibNdpiBackend {
    pub(crate) fn new(hook: Option<fn(u8, u16, u16, &[u8]) -> Option<DissectResult>>) -> Self {
        Self {
            fallback: PureRustBackend,
            hook,
        }
    }
}

#[cfg(feature = "libndpi")]
impl DpiBackend for LibNdpiBackend {
    fn backend_name(&self) -> &'static str {
        "libndpi-5.0+pure-rust-l7"
    }

    fn inspect_packet(
        &mut self,
        ip_proto: u8,
        src_port: u16,
        dst_port: u16,
        l4_payload: &[u8],
    ) -> DissectResult {
        if let Some(hook) = self.hook {
            if let Some(res) = hook(ip_proto, src_port, dst_port, l4_payload) {
                return res;
            }
        }
        self.fallback
            .inspect_packet(ip_proto, src_port, dst_port, l4_payload)
    }
}
