//! #18713: compact per-offset quarantine scope tags for small PAT pools
//! (`range <= SMALL_POOL_QUARANTINE_MAX_RANGE`, 256 ports per address).
//!
//! Layout (`u32`):
//! - `0` (`QUARANTINE_TAG_ANY`): wildcard (any non-TCP protocol, any remote —
//!   used by clock-only test seams and cross-protocol overlap widening).
//! - `(protocol << 24) | 0`: protocol-wide `AnyRemote` (retired/cleared non-TCP
//!   persistent leases, persistent-lease allocation queries, and same-protocol
//!   multi-remote widening).
//! - `(protocol << 24) | hash24` (`hash24` in `1..=0x00ff_ffff`): per-remote
//!   tag for endpoint-dependent non-TCP PAT (`(protocol, dst_ip, dst_port)`
//!   keyed under the per-boot PAT secret).
//!
//! TCP (`PROTO_TCP`) is always exempt — even from `QUARANTINE_TAG_ANY` (e.g.
//! after UDP + ICMP cross-protocol widening on the same port). Clock-only test
//! seams pass `query = QUARANTINE_TAG_ANY` (`0 >> 24 == 0 != PROTO_TCP`) and
//! continue matching any stamped hold.

use super::occupancy::{pat_mix, pat_secret};
use crate::ip_proto::PROTO_TCP;
use std::net::IpAddr;

/// #16035 + #18713: minimum reuse delay for freed non-TCP PAT ports on SMALL
/// per-address ranges (`<= SMALL_POOL_QUARANTINE_MAX_RANGE`, 256 ports per
/// translated IP).
///
/// - **Protocol (#18713):** applies to UDP, ICMP, and other non-TCP protocols;
///   TCP (`PROTO_TCP`) validates ISN/seq + TIME_WAIT/RST and is never held.
/// - **Scope (#18713):** non-persistent (endpoint-dependent) PAT frees are
///   keyed per `(protocol, dst_ip, dst_port)` remote tag so a different remote
///   reuses the port immediately while the same remote waits out the 60 s hold.
///   Retired/cleared non-TCP persistent leases hold whole-port for that
///   protocol (`AnyRemote`).
/// - **HA standby (#18713):** synced imports bypass local quarantine (the
///   primary already enforced the hold before minting; standby delete-sync lag
///   must never cause standby refusals) and clear only expired or matching
///   local stamps, preserving unexpired non-matching holds.
/// - **Threshold:** evaluated PER TRANSLATED ADDRESS (`range <= 256`, not pool
///   total) because late-reply collisions occur per `(translated_ip, port,
///   remote)` and `address-persistent` / skew can churn one address alone.
///
/// 60 s matches the default UDP session timeout: a reply delayed longer than
/// the session that produced it would be dropped as sessionless anyway.
pub(in crate::nat::allocator) const PAT_PORT_QUARANTINE_NS: u64 = 60_000_000_000;

/// #16035 + #18713: per-address port range ceiling (`<= 256` ports per
/// translated address) that engages the small-pool quarantine. Above `256`
/// (`>= 257`), the bitmap is probed lock-free with zero recycle ring and zero
/// quarantine delay (#19245).
pub(in crate::nat::allocator) const SMALL_POOL_QUARANTINE_MAX_RANGE: u32 = 256;

/// Wildcard quarantine tag (any non-TCP protocol, any remote).
pub(in crate::nat::allocator) const QUARANTINE_TAG_ANY: u32 = 0;

/// Protocol-wide `AnyRemote` quarantine tag `(protocol << 24) | 0`.
#[inline]
pub(in crate::nat::allocator) fn quarantine_tag_for_protocol(protocol: u8) -> u32 {
    u32::from(protocol) << 24
}

/// Per-remote quarantine tag `(protocol << 24) | hash24`, keyed by
/// `(protocol, dst_ip, dst_port)` under the per-boot PAT secret. Non-zero
/// 24-bit hash (`1..=0x00ff_ffff`) reserves `0` for protocol-wide `AnyRemote`.
#[inline]
pub(in crate::nat::allocator) fn quarantine_tag_for_remote(
    protocol: u8,
    dst_ip: IpAddr,
    dst_port: u16,
) -> u32 {
    let mut h = pat_mix(pat_secret() ^ (u64::from(protocol) << 16) ^ u64::from(dst_port));
    match dst_ip {
        IpAddr::V4(v4) => {
            h = pat_mix(h ^ u64::from(u32::from_be_bytes(v4.octets())));
        }
        IpAddr::V6(v6) => {
            let o = v6.octets();
            let lo = u64::from_be_bytes([o[0], o[1], o[2], o[3], o[4], o[5], o[6], o[7]]);
            let hi = u64::from_be_bytes([o[8], o[9], o[10], o[11], o[12], o[13], o[14], o[15]]);
            h = pat_mix(h ^ lo);
            h = pat_mix(h ^ hi);
        }
    }
    let tag24 = ((h as u32) & 0x00ff_ffff).max(1);
    (u32::from(protocol) << 24) | tag24
}

/// Returns whether a stored quarantine tag blocks a querying tag.
///
/// TCP queries (`(query >> 24) == PROTO_TCP`) ALWAYS return `false`, even when
/// `stored == QUARANTINE_TAG_ANY` (e.g. after UDP + ICMP cross-protocol
/// widening on the same port). Wildcard clock-only test queries (`query == 0`)
/// have `qp == 0 != PROTO_TCP` and match any stored hold.
#[inline]
pub(in crate::nat::allocator) fn quarantine_tag_matches(stored: u32, query: u32) -> bool {
    let qp = query >> 24;
    if qp == u32::from(PROTO_TCP) {
        return false;
    }
    if stored == QUARANTINE_TAG_ANY || query == QUARANTINE_TAG_ANY {
        return true;
    }
    let sp = stored >> 24;
    if sp != 0 && qp != 0 && sp != qp {
        return false;
    }
    let sr = stored & 0x00ff_ffff;
    let qr = query & 0x00ff_ffff;
    sr == 0 || qr == 0 || sr == qr
}

/// Combine an existing unexpired tag with a new non-TCP free tag on the same
/// port: identical stays exact; distinct remotes on the same protocol widen to
/// protocol-wide `AnyRemote`; distinct non-TCP protocols widen to
/// `QUARANTINE_TAG_ANY`.
#[inline]
pub(in crate::nat::allocator) fn widen_quarantine_tag(old_tag: u32, new_tag: u32) -> u32 {
    if old_tag == new_tag {
        return new_tag;
    }
    if old_tag == QUARANTINE_TAG_ANY || new_tag == QUARANTINE_TAG_ANY {
        return QUARANTINE_TAG_ANY;
    }
    let op = old_tag >> 24;
    let np = new_tag >> 24;
    if op != 0 && op == np {
        old_tag & 0xff00_0000
    } else {
        QUARANTINE_TAG_ANY
    }
}
