//! LAND (equal source/destination) disposition for the XDP shim.
//!
//! #11087 put an unconditional LAND drop on the healthy shim's established
//! `USERSPACE_SESSION_ACTION_PASS_TO_KERNEL` arm only, because a live PASS row
//! is terminal there and never reaches worker screen stage 10. #13953
//! generalised it to every other shim arm that hands a packet to the kernel.
//!
//! #15789: that unconditional drop made the worker's profile-gated
//! `check_land` unreachable on every kernel-pass arm and bypassed the
//! ingress zone's `ScreenProfile.land` / `alarm-without-drop` contract:
//! a zone with LAND disabled, or in audit mode, still lost the packet at
//! the shim with no alarm accounting. The disposition therefore follows
//! the ingress zone's resolved screen profile, published per zone into
//! `userspace_land_screen` by the Go control plane:
//!
//! * `LAND_SCREEN_PASS` (0) or absent row for a resolved zone (`zone_id != 0`)
//!   — LAND check disabled (or unscreened zone); let the caller's normal
//!   kernel-pass arm proceed.
//! * `LAND_SCREEN_DROP` (1) — drop at the shim (`land_drop` counter).
//! * `LAND_SCREEN_ALARM` (2) — count `land_alarm` and let the caller's
//!   normal kernel-pass arm proceed (audit mode: alarm without drop).
//! * unresolved ingress zone (`zone_id == 0` in `userspace_wg_ingress_zones`,
//!   e.g. unzoned, quarantined, dropped-enforcement-child, or conflicting
//!   interface ownership) — always fail closed to DROP regardless of
//!   `userspace_land_screen`. (Note: a pre-#15789 control plane that already
//!   populates `userspace_wg_ingress_zones` without `userspace_land_screen`
//!   leaves resolved zones absent -> PASS; only unresolved zones drop
//!   unconditionally.)
//!
//! The address test itself is unchanged and identical for both families:
//! `ParsedPacket` stores IPv4 addresses in the first four bytes of a
//! zeroed 16-byte field, so one byte-array comparison is family-correct.
//! Loopback never traverses this XDP hook, so no legitimate
//! equal-address traffic exists here.

/// Shim LAND disposition for one ingress zone, as published in
/// `userspace_land_screen`. Mirrors the Go constants of the same name in
/// `pkg/dataplane/userspace/land_screen.go`.
pub const LAND_SCREEN_PASS: u8 = 0;
/// LAND enabled, drop-enforcing.
// Host-test-only: every non-PASS/non-ALARM value falls through as Drop.
#[allow(dead_code)]
pub const LAND_SCREEN_DROP: u8 = 1;
/// Audit mode: count the alarm and pass to the kernel.
pub const LAND_SCREEN_ALARM: u8 = 2;

/// Is this packet a LAND packet — source address equal to destination
/// address — on either address family?
#[inline(always)]
pub fn is_land(src_addr: &[u8; 16], dst_addr: &[u8; 16]) -> bool {
    src_addr == dst_addr
}

/// What the shim does with a LAND packet for one ingress zone.
///
/// `zone_known` says the ingress zone resolved (a WG ingress-zone row
/// named a non-zero zone). Only then does the byte from
/// `userspace_land_screen` (defaulting to `LAND_SCREEN_PASS` (0) when no row
/// is present) decide: PASS (LAND disabled / unscreened) and ALARM both let
/// the packet proceed — ALARM additionally counts `land_alarm` — and DROP
/// (or any unrecognized non-zero value) drops. An unresolved zone
/// (`zone_known == false`) ignores the byte and fails closed to Drop, so an
/// unzoned, quarantined, or dropped-enforcement-child interface can never
/// admit a LAND packet even if another zone publishes PASS.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum LandDisposition {
    /// Pass to the kernel unscreened (LAND disabled for this zone).
    Pass,
    /// Drop at the shim.
    Drop,
    /// Count an alarm and pass to the kernel.
    AlarmPass,
}

#[inline(always)]
pub fn land_disposition(zone_known: bool, screen_byte: u8) -> LandDisposition {
    if !zone_known {
        return LandDisposition::Drop;
    }
    match screen_byte {
        LAND_SCREEN_PASS => LandDisposition::Pass,
        LAND_SCREEN_ALARM => LandDisposition::AlarmPass,
        _ => LandDisposition::Drop,
    }
}
