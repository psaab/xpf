//! Zone-table population for `build_forwarding_state`.
//!
//! Populates `state.zone_name_to_id` and `state.zone_id_to_name`
//! from `snapshot.zones`. Rejects reserved-range zone IDs
//! (>= ZONE_ID_RESERVED_MIN). #3075 widened the event-stream zone
//! field to u32, so ids up to ZONE_ID_RESERVED_MIN-1 are addressable
//! (the former >u8::MAX skip is retired).

use super::super::*;

/// #3719 (H03): reject a snapshot in which two DIFFERENT security zones share
/// the same nonzero, non-reserved numeric zone id, BEFORE `populate_zones`
/// touches any id-keyed map. Two zone names can fold to the same
/// `config.StableZoneID`; publishing both would let the later zone silently
/// overwrite the earlier's `zone_id_to_name` / `zone_host_inbound` /
/// `zone_tcp_rst` entries below — merging two security zones under one id (a
/// zone-isolation failure). The Go control plane already QUARANTINES the
/// later-sorting colliding zone before it reaches the wire
/// (`config.QuarantinedZoneNames` -> `quarantineCollidingZones`,
/// pkg/dataplane/userspace/zones.go), so a clean snapshot never trips this; this
/// is the helper-boundary backstop for a corrupt / hand-built / version-drifted
/// snapshot, consistent with the #3402 / #3771 fail-closed family. Rejecting the
/// whole snapshot keeps the previous good forwarding state (a fresh boot keeps
/// the default-deny), never merging two zones.
///
/// The skip set mirrors `populate_zones`: an id of 0, an empty name, or an id in
/// the reserved range (`>= ZONE_ID_RESERVED_MIN`) is never installed, so it is
/// not a collision. Duplicate entries with the SAME name are the same zone, not
/// a collision. The first differing-name duplicate wins the error, naming both.
pub(super) fn reject_duplicate_zone_ids(
    snapshot: &ConfigSnapshot,
) -> Result<(), crate::policy::SnapshotIntegrityError> {
    let mut owner: std::collections::HashMap<u32, &str> =
        std::collections::HashMap::with_capacity(snapshot.zones.len());
    for zone in &snapshot.zones {
        if zone.id == 0 || zone.name.is_empty() || zone.id >= crate::policy::ZONE_ID_RESERVED_MIN {
            continue;
        }
        match owner.get(&zone.id) {
            Some(&first) if first != zone.name.as_str() => {
                return Err(crate::policy::SnapshotIntegrityError::DuplicateZoneId {
                    id: zone.id,
                    first: first.to_string(),
                    second: zone.name.clone(),
                });
            }
            Some(_) => {}
            None => {
                owner.insert(zone.id, zone.name.as_str());
            }
        }
    }
    Ok(())
}

/// Populate `state.zone_name_to_id` / `state.zone_id_to_name`.
/// Must run before any other pass that resolves zone names
/// (interfaces addresses pass, interfaces egress pass,
/// `parse_policy_state_with_counters`). Callers MUST run
/// `reject_duplicate_zone_ids` first so no two zones share an id.
pub(super) fn populate_zones(snapshot: &ConfigSnapshot, state: &mut ForwardingState) {
    // #3402: build the name→id map from the shared SSOT so the apply-time
    // integrity preflight (which has no live forwarding state yet) resolves
    // policy zones against the IDENTICAL validated map this build path uses.
    // The loop below only fills the id-keyed maps (zone_id_to_name /
    // host-inbound / tcp-rst) and emits the #919/#922 skip diagnostics.
    state.zone_name_to_id = crate::policy::zone_name_to_id_from_snapshot(&snapshot.zones);
    // #16026: more than one configured zone arms the steering-PASS
    // demotion. Counted on the same admitted set `zone_id_to_name`
    // carries below (nonzero, non-reserved ids; a duplicate name is the
    // same zone, a duplicate id with a different name was already
    // rejected by `reject_duplicate_zone_ids`).
    state.has_multiple_zones = snapshot
        .zones
        .iter()
        .filter(|zone| zone.id != 0 && !zone.name.is_empty() && zone.id < crate::policy::ZONE_ID_RESERVED_MIN)
        .map(|zone| zone.id)
        .collect::<std::collections::HashSet<u32>>()
        .len()
        > 1;
    for zone in &snapshot.zones {
        if zone.id == 0 || zone.name.is_empty() {
            continue;
        }
        // #919/#922: reserve the top of the u16 space for the
        // `JUNOS_GLOBAL_ZONE_ID` sentinel. Reject any snapshot that
        // would collide.
        if zone.id >= crate::policy::ZONE_ID_RESERVED_MIN {
            eprintln!(
                "xpf-userspace-dp: zone {:?} has reserved id {}; skipping (max usable id is {})",
                zone.name,
                zone.id,
                crate::policy::ZONE_ID_RESERVED_MIN - 1
            );
            continue;
        }
        // #3075: the event-stream codec now writes zone IDs as u32, so the
        // former >u8::MAX skip is retired — a stable name-hash zone id in
        // [1, ZONE_ID_RESERVED_MIN-1] = [1, 0xFFFF_FFFD] (#16557: full u32) is
        // fully addressable. The reserved-range reject above
        // (>= ZONE_ID_RESERVED_MIN) remains the only out-of-range guard. A V1
        // fabric stamp carries only the id's LOW 16 bits (#18518, see
        // `rebuild_zone_low16_index` below).
        // zone_name_to_id is populated above by the shared SSOT helper.
        state.zone_id_to_name.insert(zone.id, zone.name.clone());
        // #3070/#3405/#3705: build the host-inbound admission set keyed by the
        // SAME validated id for EVERY KNOWN zone (a zone present in the snapshot
        // with a valid, addressable id). Post-#3405 the Go control plane sends
        // HostInboundConfigured=true for every configured zone (security.go:70,
        // zones.go), so a configured zone with NO `host-inbound-traffic` stanza is
        // NOT left absent — it ships an EMPTY token set that inserts a default
        // `ZoneHostInbound` here (`admits()` -> false for every service/protocol
        // => default-DENY, Junos parity).
        //
        // #3705: the insert is NO LONGER gated on `host_inbound_configured`. A
        // KNOWN zone whose snapshot carries `host_inbound_configured == false` —
        // the tolerant / HA nil-zone shape (Security.Zones[name] == nil ships a
        // valid name+id but configured=false; #3493), or an old pre-#3405 Go
        // control plane that omits the field — would otherwise be left ABSENT from
        // this table and hit the `None => true` admit-all arm in
        // `host_inbound_admits`, making that known configured zone admit ALL
        // host-bound traffic (reopening the #3405 default-deny on the nil shape).
        // A configured=false zone carries empty token vecs, so it inserts an empty
        // `ZoneHostInbound` -> default-DENY, identical to a no-stanza zone. The
        // Go builder now also ships configured=true for a nil zone; this insert is
        // the fail-closed backstop for a mismatched-version control plane. The
        // `None => true` arm consequently fires ONLY for a genuinely unknown /
        // global ingress zone (id 0, never in this table — skipped above).
        // Lifeline interfaces (fxp0/em0/fab*) are exempt because they never reach
        // the AF_XDP local-delivery classifier (#3682). SSOT:
        // docs/host-inbound-service-matrix.md.
        state.zone_host_inbound.insert(
            zone.id,
            zone_host_inbound_from_snapshot(zone, snapshot.pcp_listen_port),
        );
        // #3618: one per-zone `reject`-reply rate-limit bucket per KNOWN zone,
        // keyed by the SAME validated zone id. Before #3618 a single
        // process-global bucket rate-limited every generated reject, so a
        // rejected-flow flood ingressing one zone drained it and starved
        // legitimate reject-generation in another zone. Building one bucket per
        // CONFIGURED zone here (not per-packet) bounds cardinality to the
        // configured zone set and gives each ingress zone an independent budget.
        // An unzoned / unknown from-zone (id 0, never in this table) falls back
        // to the shared `REJECT_FALLBACK_LIMITER` at the gate. Fresh limiters on
        // every build = reset-on-commit, accepted for a diagnostic limiter.
        state.reject_buckets.insert(
            zone.id,
            std::sync::Arc::new(crate::afxdp::icmp_ratelimit::ZoneLimiter::new()),
        );
        // #5856: one per-zone Time-Exceeded and one per-zone Packet-Too-Big
        // bucket per KNOWN zone, keyed by the SAME validated zone id, built
        // identically to the reject bucket above. Before #5856 these two
        // reasons shared a SINGLE process-global bucket, so a TTL=1/hop-limit=1
        // (Time-Exceeded) or oversized-DF (Packet-Too-Big) flood ingressing one
        // zone drained it and starved legitimate traceroute / PMTUD replies in
        // every OTHER zone. Building one bucket per CONFIGURED zone here (not
        // per-packet) bounds cardinality to the configured zone set and gives
        // each ingress zone an independent budget. An unzoned / unknown
        // from-zone (id 0, never in this table) falls back to the shared
        // per-reason `*_FALLBACK_LIMITER` at the gate. Fresh limiters on every
        // build = reset-on-commit, accepted for a diagnostic limiter.
        state.time_exceeded_buckets.insert(
            zone.id,
            std::sync::Arc::new(crate::afxdp::icmp_ratelimit::ZoneLimiter::new()),
        );
        state.packet_too_big_buckets.insert(
            zone.id,
            std::sync::Arc::new(crate::afxdp::icmp_ratelimit::ZoneLimiter::new()),
        );
        // #3071: record the per-zone Junos `tcp-rst` knob keyed by zone id so
        // the strict-SYN transit session-miss path can answer a non-SYN TCP
        // packet whose ingress (from) zone has tcp-rst with a RST. Policy
        // denies stay silent; only tcp-rst-enabled zones are inserted.
        // The absence of a key is "off".
        if zone.tcp_rst {
            state.zone_tcp_rst.insert(zone.id, true);
        }
    }
    // #18518: V1 fabric stamps name a zone by its low 16 bits.
    state.rebuild_zone_low16_index();
    // Two admitted zones sharing low 16 bits cannot be told apart in a V1
    // stamp, so their stamped split-RG punts drop as Invalid. Report it at
    // build time rather than leaving only a per-packet drop counter, and only
    // when a warning is NEW: snapshots republish on route churn, and an
    // unchanged collision set must not repeat on every forwarding build.
    report_zone_stamp_warnings(state);
}

/// #18518: log the V1 stamp warnings for `state` that the latch has not
/// reported yet. The one production caller is `populate_zones`; the
/// call-site cell drives it through `build_forwarding_state`
/// (`production_build_reports_each_stamp_warning_once_18518`).
fn report_zone_stamp_warnings(state: &ForwardingState) {
    let fresh = with_zone_stamp_latch(|latch| latch.fresh_lines(zone_stamp_warnings(state)));
    for line in &fresh {
        eprintln!("xpf-userspace-dp: {line}");
    }
    #[cfg(test)]
    ZONE_STAMP_LINES_EMITTED.with(|count| count.set(count.get() + fresh.len()));
}

/// #18518: process-wide memory of the V1 stamp warnings last reported, so
/// each distinct warning is logged once while it persists (and again only if
/// it clears and later returns). Control plane only; never on the packet path.
#[cfg(not(test))]
static ZONE_STAMP_WARNINGS: std::sync::Mutex<ZoneStampWarningLatch> =
    std::sync::Mutex::new(ZoneStampWarningLatch { reported: Vec::new() });

#[cfg(not(test))]
fn with_zone_stamp_latch<R>(f: impl FnOnce(&mut ZoneStampWarningLatch) -> R) -> R {
    f(&mut ZONE_STAMP_WARNINGS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner))
}

// Under test the latch (and an emitted-line count) are per test thread, so
// parallel cells building forwarding states cannot reset each other's latch.
#[cfg(test)]
thread_local! {
    static ZONE_STAMP_WARNINGS: std::cell::RefCell<ZoneStampWarningLatch> =
        std::cell::RefCell::new(ZoneStampWarningLatch::default());
    static ZONE_STAMP_LINES_EMITTED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
fn with_zone_stamp_latch<R>(f: impl FnOnce(&mut ZoneStampWarningLatch) -> R) -> R {
    ZONE_STAMP_WARNINGS.with(|latch| f(&mut latch.borrow_mut()))
}

#[derive(Default)]
struct ZoneStampWarningLatch {
    /// The sorted warning set of the previous build.
    reported: Vec<String>,
}

impl ZoneStampWarningLatch {
    /// The lines of `current` (sorted) that the previous build did not
    /// report; `current` becomes the reported set.
    fn fresh_lines(&mut self, current: Vec<String>) -> Vec<String> {
        let fresh = current
            .iter()
            .filter(|line| self.reported.binary_search(line).is_err())
            .cloned()
            .collect();
        self.reported = current;
        fresh
    }
}

/// #18518: the V1 stamp warnings for the admitted zone set, sorted so the
/// same set compares equal whatever the map iteration order. One line per
/// colliding low-16 value (names sorted), plus one per zone whose low 16 bits
/// are 0 (that zone stamps `0x0000`, which decodes as no zone). Low 16 bits 0
/// is reported only by the per-zone lines, never also as a collision.
fn zone_stamp_warnings(state: &ForwardingState) -> Vec<String> {
    let mut lines = Vec::new();
    for (&low, _) in state
        .zone_low16_to_id
        .iter()
        .filter(|(low, id)| **id == 0 && **low != 0)
    {
        let mut names: Vec<&str> = state
            .zone_id_to_name
            .iter()
            .filter(|(id, _)| **id as u16 == low)
            .map(|(_, name)| name.as_str())
            .collect();
        names.sort_unstable();
        lines.push(format!(
            "zones {names:?} share V1 fabric-stamp bits {low:#06x}; their stamped fabric punts cannot be attributed and will drop"
        ));
    }
    for (&id, name) in &state.zone_id_to_name {
        if id as u16 == 0 {
            lines.push(format!(
                "zone {name:?} (id {id:#010x}) has V1 fabric-stamp bits 0x0000; its stamped fabric punts cannot be attributed and will drop"
            ));
        }
    }
    lines.sort_unstable();
    lines
}

#[cfg(test)]
mod zone_stamp_warning_tests {
    use super::*;

    fn state_with_zones(ids: &[(u32, &str)]) -> ForwardingState {
        let mut state = ForwardingState::default();
        for &(id, name) in ids {
            state.zone_id_to_name.insert(id, name.to_string());
        }
        state.rebuild_zone_low16_index();
        state
    }

    /// #18518 review NIT: an unchanged warning set is reported once, not on
    /// every forwarding build; only a NEW line is reported again.
    /// FAIL-ON-REVERT: make `fresh_lines` return `current` unfiltered and
    /// the second build re-reports both lines.
    #[test]
    fn zone_stamp_warnings_report_each_line_once_18518() {
        let mut latch = ZoneStampWarningLatch::default();
        let a = "a".to_string();
        let b = "b".to_string();
        assert_eq!(latch.fresh_lines(vec![a.clone(), b.clone()]), vec![a.clone(), b.clone()]);
        assert!(latch.fresh_lines(vec![a.clone(), b.clone()]).is_empty(), "unchanged set re-reported");
        assert!(latch.fresh_lines(vec![a.clone()]).is_empty(), "a cleared line is not a new one");
        assert_eq!(latch.fresh_lines(vec![a.clone(), b.clone()]), vec![b.clone()], "a returning line is new again");
        assert!(latch.fresh_lines(Vec::new()).is_empty());
    }

    /// #18518 review NIT: two zones whose ids both have low 16 bits 0 are
    /// reported by their per-zone lines only, not also as a collision; a
    /// real collision names both zones once, independent of map order.
    /// FAIL-ON-REVERT: drop the `**low != 0` filter and a fourth line
    /// (the 0x0000 collision) appears.
    #[test]
    fn zone_stamp_warnings_do_not_double_report_zero_low16_18518() {
        let state = state_with_zones(&[
            (0x0001_0000, "z0a"),
            (0x0002_0000, "z0b"),
            (0x0001_0007, "c1"),
            (0x0002_0007, "c2"),
            (0x0000_0009, "solo"),
        ]);
        let lines = zone_stamp_warnings(&state);
        assert_eq!(lines.len(), 3, "{lines:#?}");
        assert!(lines.iter().any(|l| l.contains("[\"c1\", \"c2\"]") && l.contains("0x0007")), "{lines:#?}");
        assert_eq!(lines.iter().filter(|l| l.contains("bits 0x0000")).count(), 2, "{lines:#?}");
        assert!(!lines.iter().any(|l| l.contains("solo")), "{lines:#?}");
    }

    /// #18518 round-3 NIT: the latch must be consulted at the production
    /// call site, not only correct as a struct. Drives `populate_zones`
    /// through `build_forwarding_state` and counts the lines it emitted.
    /// FAIL-ON-REVERT: `populate_zones` not calling
    /// `report_zone_stamp_warnings` emits nothing on the first build; the
    /// call site iterating every warning instead of the latch's fresh lines
    /// (or using a fresh latch per build) re-emits on the second build.
    #[test]
    fn production_build_reports_each_stamp_warning_once_18518() {
        let emitted = || ZONE_STAMP_LINES_EMITTED.with(std::cell::Cell::get);
        with_zone_stamp_latch(|latch| *latch = ZoneStampWarningLatch::default());
        let colliding = || {
            let mut snapshot = crate::afxdp::test_fixtures::nat_snapshot_with_fabric();
            for (id, name) in [(0x0001_0007u32, "c1"), (0x0002_0007, "c2")] {
                snapshot.zones.push(crate::ZoneSnapshot {
                    name: name.to_string(),
                    id,
                    ..Default::default()
                });
            }
            snapshot
        };
        let start = emitted();
        let state = crate::afxdp::forwarding_build::build_forwarding_state(&colliding());
        assert_eq!(
            state.zone_low16_to_id.get(&0x0007),
            Some(&0),
            "FIXTURE: c1/c2 must collide in the stamp index"
        );
        assert_eq!(emitted() - start, 1, "first build must report the collision once");
        let _ = crate::afxdp::forwarding_build::build_forwarding_state(&colliding());
        assert_eq!(emitted() - start, 1, "an unchanged collision must not be re-reported");
        let _ = crate::afxdp::forwarding_build::build_forwarding_state(&crate::afxdp::test_fixtures::nat_snapshot_with_fabric());
        let _ = crate::afxdp::forwarding_build::build_forwarding_state(&colliding());
        assert_eq!(emitted() - start, 2, "a collision that clears and returns is reported again");
    }
}
