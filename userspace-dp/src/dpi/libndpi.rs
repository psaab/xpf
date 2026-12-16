//! Pluggable DPI backend seam (`#19583`, `#20269`).
//!
//! Production packet inspection runs strictly through the zero-allocation,
//! zero-`unsafe` pure-Rust L7 engine (`PureRustBackend`), with zero external
//! `DT_NEEDED` shared-library dependencies (`make check-userspace-dt-needed`).
//!
//! The `libndpi` Cargo feature is retained only as a compatibility build flag
//! and does NOT load a native shared library or claim native classification:
//! `active_backend_name()` always reports `"pure-rust-l7"` honestly.

#[cfg(test)]
use super::{DissectResult, inspect_l4_payload};

/// Per-worker L7 packet inspection backend trait (strictly thread-local; not `Sync`).
#[cfg(test)]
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
#[cfg(test)]
#[derive(Default)]
pub(crate) struct PureRustBackend;

#[cfg(test)]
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
/// Always reports `"pure-rust-l7"` honestly because production workers classify
/// strictly through the pure-Rust L7 engine (#20269).
pub(crate) fn active_backend_name() -> &'static str {
    "pure-rust-l7"
}
