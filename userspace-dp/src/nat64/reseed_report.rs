//! #20440: NAT64 pool-change reporting for deterministic BIBs and generic
//! retained-address reseeds.
//!
//! Deterministic NAT64 BIBs populate `persistent_key` in the shared allocator,
//! so a pool/geometry edit populates `dropped_persistent_on_retained`,
//! `dropped_persistent_on_removed`, `reseeded_deterministic`, and
//! `skipped_deterministic_invalid`. Previously `nat64/state.rs` routed those
//! counters through source-NAT's `report_dropped_leases` ("source-nat pool ...
//! persistent-NAT lease(s) ... re-mapped to a new address") and omitted
//! `skipped_deterministic_invalid` from the `#6765` summary line.

use crate::nat::ReseedOutcome;

/// Format the NAT64 dropped-binding warning when a pool change drops
/// deterministic BIBs (or persistent bindings), or `None` when none dropped.
pub(crate) fn nat64_dropped_binding_note(
    rule_name: &str,
    is_deterministic: bool,
    outcome: &ReseedOutcome,
) -> Option<String> {
    if outcome.dropped_persistent_on_retained == 0 && outcome.dropped_persistent_on_removed == 0 {
        return None;
    }
    if is_deterministic {
        Some(format!(
            "xpf nat64: deterministic pool for rule {rule_name:?} changed: DROPPED {} \
             deterministic BIB(s) on RETAINED addresses and {} on removed addresses — \
             invalidated deterministic NAT64 bindings are torn down and re-evaluated \
             on the next packet (#20440)",
            outcome.dropped_persistent_on_retained, outcome.dropped_persistent_on_removed,
        ))
    } else {
        Some(format!(
            "xpf nat64: pool for rule {rule_name:?} changed: DROPPED {} persistent \
             binding(s) on RETAINED addresses and {} on removed addresses (#7560/#20440)",
            outcome.dropped_persistent_on_retained, outcome.dropped_persistent_on_removed,
        ))
    }
}

/// Format the NAT64 `#6765` pool-change carry/skip summary, including
/// deterministic carried/invalid BIB columns whenever deterministic reseeding
/// ran or recorded deterministic counts (#20440).
pub(crate) fn nat64_pool_change_summary(
    rule_name: &str,
    retained_addresses: usize,
    is_deterministic: bool,
    outcome: &ReseedOutcome,
) -> Option<String> {
    if outcome.reseeded == 0 && outcome.reseeded_deterministic == 0 && !outcome.needs_report() {
        return None;
    }
    if is_deterministic
        || outcome.reseeded_deterministic > 0
        || outcome.skipped_deterministic_invalid > 0
    {
        Some(format!(
            "xpf nat64: deterministic pool for rule {rule_name:?} changed: carried {} live \
             translation(s) ({} deterministic BIB(s)) onto {} retained address(es); {} not \
             carried (port outside the range), {} deterministic invalid, {} address-only \
             skipped, {} refused (#6765/#20440)",
            outcome.reseeded,
            outcome.reseeded_deterministic,
            retained_addresses,
            outcome.skipped_out_of_range,
            outcome.skipped_deterministic_invalid,
            outcome.skipped_address_only,
            outcome.refused,
        ))
    } else {
        Some(format!(
            "xpf nat64: pool for rule {rule_name:?} changed: carried {} live \
             translation(s) onto {} retained address(es); {} not carried (port outside \
             the range), {} address-only skipped, {} refused (#6765)",
            outcome.reseeded,
            retained_addresses,
            outcome.skipped_out_of_range,
            outcome.skipped_address_only,
            outcome.refused,
        ))
    }
}

/// Emit both NAT64 pool-change messages when applicable (#20440).
pub(super) fn report_nat64_pool_change(
    rule_name: &str,
    retained_addresses: usize,
    is_deterministic: bool,
    outcome: &ReseedOutcome,
) {
    if is_deterministic
        || outcome.reseeded_deterministic > 0
        || outcome.skipped_deterministic_invalid > 0
    {
        if let Some(note) = nat64_dropped_binding_note(rule_name, true, outcome) {
            eprintln!("{note}");
        }
    } else {
        // Non-deterministic NAT64 never allocates persistent_key entries, so
        // dropped_persistent_on_* stays 0 and this call remains latent/no-op
        // while keeping `crate::nat::report_dropped_leases` wired without
        // touching `userspace-dp/src/nat/`.
        crate::nat::report_dropped_leases(rule_name, outcome);
    }
    if let Some(summary) =
        nat64_pool_change_summary(rule_name, retained_addresses, is_deterministic, outcome)
    {
        eprintln!("{summary}");
    }
}
