// Single-rate policer lowering extracted from compiler.rs (#19644) to keep
// compiler.rs below the 2000-LOC modularity threshold.

use super::super::*;

/// A non-discard policer (`then loss-priority` / `then forwarding-class`) is
/// METERED but not acted upon — the marking action is not wired here (same
/// limitation as three-color `then loss-priority`, documented in the module
/// README). Returns `None` for a zero rate/burst so the caller can fail-closed
/// (discard) or skip (meter-only).
pub(super) fn parse_policer_dscp_rewrite(then_action: &str) -> Option<u8> {
    let rest = then_action.strip_prefix("dscp ")?.trim();
    if let Ok(v) = rest.parse::<u8>() {
        return (v <= 63).then_some(v);
    }
    match rest.to_ascii_lowercase().as_str() {
        "ef" => Some(46),
        "cs0" | "be" => Some(0),
        "cs1" => Some(8),
        "cs2" => Some(16),
        "cs3" => Some(24),
        "cs4" => Some(32),
        "cs5" => Some(40),
        "cs6" => Some(48),
        "cs7" => Some(56),
        "af11" => Some(10),
        "af12" => Some(12),
        "af13" => Some(14),
        "af21" => Some(18),
        "af22" => Some(20),
        "af23" => Some(22),
        "af31" => Some(26),
        "af32" => Some(28),
        "af33" => Some(30),
        "af41" => Some(34),
        "af42" => Some(36),
        "af43" => Some(38),
        _ => None,
    }
}

pub(super) fn build_single_rate_policer_state(
    snap: &PolicerSnapshot,
) -> Option<ThreeColorPolicerState> {
    let has_pps = snap.pps_limit > 0 || snap.burst_packets > 0;
    let has_byte = snap.bandwidth_bps > 0 || snap.burst_bytes > 0;
    // #19585: fail closed if both PPS and byte-rate fields are set on wire.
    if has_pps && has_byte {
        return Some(ThreeColorPolicerState::fail_closed(true));
    }
    let treatments = if snap.discard_excess {
        ThreeColorTreatments {
            green: ColorTreatment::default(),
            yellow: ColorTreatment::drop(),
            red: ColorTreatment::drop(),
        }
    } else if snap.then_action.starts_with("dscp ") {
        // #19585: fail closed on unresolvable `then dscp <val>` instead of
        // degrading to a meter-only no-op.
        let Some(dscp) = parse_policer_dscp_rewrite(&snap.then_action) else {
            return Some(ThreeColorPolicerState::fail_closed(true));
        };
        let remark = ColorTreatment {
            dscp_rewrite: Some(dscp),
            drop: false,
        };
        ThreeColorTreatments {
            green: ColorTreatment::default(),
            yellow: remark,
            red: remark,
        }
    } else {
        ThreeColorTreatments::default()
    };
    // #19585/#19644: per-packet (PPS) policer mode; fail closed above u32::MAX burst
    // (even when pps_limit == 0) instead of silently shrinking or skipping metering.
    if has_pps {
        if snap.burst_packets > u32::MAX as u64 {
            return Some(ThreeColorPolicerState::fail_closed(true));
        }
        if snap.pps_limit == 0 || snap.burst_packets == 0 {
            return None;
        }
        return match ThreeColorPolicerState::pps_with_treatments(
            snap.pps_limit,
            snap.burst_packets,
            treatments,
        ) {
            Ok(state) => Some(state),
            Err(PolicerConfigError::BurstExceedsMax) => {
                Some(ThreeColorPolicerState::fail_closed(true))
            }
            Err(_) => None,
        };
    }
    let committed_rate_bytes_per_sec = snap.bandwidth_bps / 8;
    let burst_bytes = snap.burst_bytes;
    if committed_rate_bytes_per_sec == 0 || burst_bytes == 0 {
        return None;
    }
    ThreeColorPolicerState::sr_tcm_with_treatments(
        committed_rate_bytes_per_sec,
        burst_bytes,
        burst_bytes,
        true,
        treatments,
    )
    .ok()
}
