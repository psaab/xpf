//! #8121 part 2: the `export_idle_leases` / `import_idle_leases` control verbs.
//!
//! The wire form is strings for addresses and a REMAINING lifetime, never an
//! absolute deadline — see `IdleLeaseWire` and part 1's module header for why
//! each of those is node-local and cannot be carried.
//!
//! Conversion refuses rather than defaults. An address that does not parse
//! yields no record: a `0.0.0.0` fallback would be a plausible-looking address
//! that the receiver could resolve to a real pool slot, which is how a
//! malformed record becomes a wrong binding instead of a dropped one.

use super::super::ServerState;
use crate::ControlResponse;
use crate::afxdp::{
    IdleLeaseImportCounts, LeasePoolId, LeasePoolMode, PoolDisplayLease, PoolIdleLease,
};
use crate::nat::{
    IdleLeaseRecord, MAX_PERSISTENT_NAT_LEASE_LIFETIME_NS, MIN_PERSISTENT_NAT_LEASE_TIMEOUT_NS,
};
use crate::protocol::{
    DisplayLeaseWire, IdleLeaseWire, LeaseExportRequest, MAX_CONTROL_RESPONSE_BYTES,
    PermittedRemoteWire,
};
use std::cmp::Ordering;
use std::net::IpAddr;

/// #16589: byte budget for ONE lease-export page's serialized response.
/// Half the control cap leaves the response envelope and any future
/// additive fields ample room while keeping every page far under the
/// Go bounded reader's refusal point.
const LEASE_EXPORT_PAGE_BUDGET: usize = MAX_CONTROL_RESPONSE_BYTES / 2;

const CURSOR_KIND_IDLE: &str = "idle";
const CURSOR_KIND_DISPLAY: &str = "display";

/// Whether an idle-lease import batch is worth a journald line.
///
/// ONE line per BATCH, never per record: this runs on every peer push, and a
/// per-record log on a bulk window is exactly the control-socket noise the
/// logging rules exist to prevent. So the predicate has to choose which
/// outcomes are worth a line at all, and it is extracted rather than inline
/// because that choice is the thing worth binding.
///
/// `skipped_existing` and `skipped_expired` are deliberately NOT notable. The
/// first is the ordinary steady state — the standby already rebuilt the lease
/// from a synced session — and the second is a lease that aged out in flight.
/// Logging either would put a line on every push.
///
/// #8573 ADDED `skipped_unknown_address`. It means the pool exists on this node
/// but does not contain the translated address the peer allocated from, i.e.
/// the two nodes disagree about the pool's address list. That is never normal,
/// and until #8573 it was also never logged: a batch in which EVERY lease was
/// refused for that reason emitted nothing, so the divergence was invisible.
/// That mattered less while the #1449 capability gate refused to forward
/// clustered persistent-NAT configs at all. #8573 removed that gate, on the
/// measurement that leases DO reach the standby — which makes the cases where
/// one does not the whole of the residual, and this line the operator's
/// surface for it.
fn idle_lease_import_is_notable(counts: &IdleLeaseImportCounts, malformed: u32) -> bool {
    counts.installed > 0
        || counts.skipped_port_busy > 0
        || counts.skipped_identity_busy > 0
        || counts.skipped_clear_fenced > 0
        || counts.skipped_capacity > 0
        || counts.skipped_unknown_pool > 0
        || counts.skipped_unknown_address > 0
        || malformed > 0
}

fn to_wire(rec: &PoolIdleLease) -> IdleLeaseWire {
    let (remote_ip, remote_port) = match rec.lease.remote {
        Some((ip, port)) => (ip.to_string(), port),
        None => (String::new(), 0),
    };
    IdleLeaseWire {
        pool_name: rec.pool_name.clone(),
        pool_kind: rec.pool.wire_kind(),
        nat64_prefix: rec.pool.nat64_prefix_text(),
        nat64_scope: rec.pool.nat64_scope_text(),
        protocol: rec.lease.protocol,
        src_ip: rec.lease.src_ip.to_string(),
        src_port: rec.lease.src_port,
        // #10018: scope is mandatory on the v25 control wire. It is emitted
        // even for domain 0 so a missing field remains distinguishable from
        // the real unscoped domain.
        routing_scope: Some(rec.lease.routing_scope),
        egress_scope: Some(rec.lease.egress_scope),
        mint_from_zone: rec.lease.mint_from_zone.clone(),
        remote_ip,
        remote_port,
        permit_any_remote: rec.lease.permit_any_remote,
        permitted_remotes: rec
            .lease
            .permitted_remotes
            .iter()
            .map(|(ip, port)| PermittedRemoteWire {
                ip: ip.to_string(),
                port: *port,
            })
            .collect(),
        translated_ip: rec.lease.translated_ip.to_string(),
        translated_port: rec.lease.translated_port,
        address_only: rec.lease.address_only,
        deterministic: rec.lease.deterministic,
        deterministic_mode: match rec.lease.deterministic_identity {
            Some(crate::nat::DeterministicPortedIdentity::V4(_)) => 1,
            Some(crate::nat::DeterministicPortedIdentity::V6(_)) => 2,
            None => 0,
        },
        deterministic_block_size: match rec.lease.deterministic_identity {
            Some(crate::nat::DeterministicPortedIdentity::V4(p)) => p.block_size,
            Some(crate::nat::DeterministicPortedIdentity::V6(p)) => p.block_size,
            None => 0,
        },
        deterministic_blocks_per_ip: match rec.lease.deterministic_identity {
            Some(crate::nat::DeterministicPortedIdentity::V4(p)) => p.blocks_per_ip,
            Some(crate::nat::DeterministicPortedIdentity::V6(p)) => p.blocks_per_ip,
            None => 0,
        },
        deterministic_host_prefix_len: match rec.lease.deterministic_identity {
            Some(crate::nat::DeterministicPortedIdentity::V6(p)) => p.host_prefix_len,
            _ => 0,
        },
        deterministic_host_base: match rec.lease.deterministic_identity {
            Some(crate::nat::DeterministicPortedIdentity::V4(p)) => {
                std::net::Ipv4Addr::from(p.host_base).to_string()
            }
            Some(crate::nat::DeterministicPortedIdentity::V6(p)) => {
                std::net::Ipv6Addr::from(p.host_base).to_string()
            }
            None => String::new(),
        },
        deterministic_host_count: match rec.lease.deterministic_identity {
            Some(crate::nat::DeterministicPortedIdentity::V4(p)) => p.host_count,
            Some(crate::nat::DeterministicPortedIdentity::V6(p)) => p.host_count,
            None => 0,
        },
        remaining_ns: rec.lease.remaining_ns,
        timeout_ns: rec.lease.timeout_ns,
    }
}

/// `None` when the record cannot be understood. The caller counts these rather
/// than substituting a default.
fn deterministic_identity_from_wire(
    w: &IdleLeaseWire,
) -> Option<Option<crate::nat::DeterministicPortedIdentity>> {
    if !w.deterministic {
        return Some(None);
    }
    match w.deterministic_mode {
        1 => {
            let base: std::net::Ipv4Addr = w.deterministic_host_base.parse().ok()?;
            Some(Some(crate::nat::DeterministicPortedIdentity::V4(
                crate::nat::DeterministicV4 {
                    block_size: w.deterministic_block_size,
                    blocks_per_ip: w.deterministic_blocks_per_ip,
                    host_base: u32::from(base),
                    host_count: w.deterministic_host_count,
                },
            )))
        }
        2 => {
            let base: std::net::Ipv6Addr = w.deterministic_host_base.parse().ok()?;
            Some(Some(crate::nat::DeterministicPortedIdentity::V6(
                crate::nat::DeterministicV6 {
                    block_size: w.deterministic_block_size,
                    blocks_per_ip: w.deterministic_blocks_per_ip,
                    host_prefix_len: w.deterministic_host_prefix_len,
                    host_base: base.octets(),
                    host_count: w.deterministic_host_count,
                },
            )))
        }
        _ => None,
    }
}
pub(super) fn from_wire(w: &IdleLeaseWire) -> Option<PoolIdleLease> {
    if w.pool_name.is_empty()
        || w.remaining_ns == 0
        || w.timeout_ns < MIN_PERSISTENT_NAT_LEASE_TIMEOUT_NS
    {
        return None;
    }
    // Address-only bindings preserve the source port. A mismatched peer value
    // is malformed rather than a different translated identity.
    if w.address_only && w.translated_port != w.src_port {
        return None;
    }
    // A release may re-arm expiry after the exporter samples `remaining_ns`;
    // clamp that honest skew, as well as peer values above the schema ceiling.
    let timeout_ns = w.timeout_ns.min(MAX_PERSISTENT_NAT_LEASE_LIFETIME_NS);
    let remaining_ns = w.remaining_ns.min(timeout_ns);
    // #10018: an old helper omits this field and serde maps that to `None`.
    // Refuse rather than defaulting to domain 0; otherwise a mixed helper
    // pair silently merges the record into the default tenant's lease.
    let routing_scope = w.routing_scope?;
    // #14322: same fail-closed rule as routing_scope — a pre-v50 helper
    // omits this field, and defaulting it to unscoped would merge egress
    // zones on the standby.
    let egress_scope = w.egress_scope?;
    let src_ip: IpAddr = w.src_ip.parse().ok()?;
    let translated_ip: IpAddr = w.translated_ip.parse().ok()?;
    // These legacy fields remain parse-validated for wire compatibility; the
    // endpoint-independent key and inbound admission use the permission set.
    let remote = if w.remote_ip.is_empty() {
        None
    } else {
        Some((w.remote_ip.parse::<IpAddr>().ok()?, w.remote_port))
    };
    let permitted_remotes = w
        .permitted_remotes
        .iter()
        .map(|remote| Some((remote.ip.parse::<IpAddr>().ok()?, remote.port)))
        .collect::<Option<Vec<_>>>()?;
    // #17099: typed identity wins. Kind 1 is explicit Source and resolves
    // source-or-unknown (never NAT64). Kind 0/absent is the one-release
    // legacy fallback. Kinds 2/3 require prefix+scope. Unknown kinds refuse.
    let pool = match w.pool_kind {
        0 => LeasePoolId::Legacy(w.pool_name.clone()),
        1 => LeasePoolId::Source(w.pool_name.clone()),
        2 | 3 => {
            if w.nat64_scope.is_empty() {
                return None;
            }
            crate::nat64::Nat64ScopeKey::parse_scope_text(&w.nat64_scope)?;
            let parsed: std::net::Ipv6Addr = w.nat64_prefix.parse().ok()?;
            let octets = parsed.octets();
            let mut prefix = [0u8; 12];
            prefix.copy_from_slice(&octets[..12]);
            LeasePoolId::Nat64 {
                prefix,
                scope: w.nat64_scope.clone(),
                mode: if w.pool_kind == 2 {
                    LeasePoolMode::Deterministic
                } else {
                    LeasePoolMode::RoundRobin
                },
            }
        }
        _ => return None,
    };
    Some(PoolIdleLease {
        pool,
        pool_name: w.pool_name.clone(),
        lease: IdleLeaseRecord {
            protocol: w.protocol,
            src_ip,
            src_port: w.src_port,
            routing_scope,
            egress_scope,
            mint_from_zone: w.mint_from_zone.clone(),
            remote,
            permit_any_remote: w.permit_any_remote,
            permitted_remotes,
            translated_ip,
            translated_port: w.translated_port,
            address_only: w.address_only,
            deterministic: w.deterministic,
            deterministic_identity: deterministic_identity_from_wire(w)?,
            remaining_ns,
            timeout_ns,
        },
    })
}

/// #19442: zero-allocation total order on typed pool identity (#17099).
fn cmp_lease_pool_id(a: &LeasePoolId, b: &LeasePoolId) -> Ordering {
    a.wire_kind().cmp(&b.wire_kind()).then_with(|| match (a, b) {
        (LeasePoolId::Source(na), LeasePoolId::Source(nb))
        | (LeasePoolId::Legacy(na), LeasePoolId::Legacy(nb)) => na.cmp(nb),
        (
            LeasePoolId::Nat64 {
                prefix: pa,
                scope: sa,
                ..
            },
            LeasePoolId::Nat64 {
                prefix: pb,
                scope: sb,
                ..
            },
        ) => pa.cmp(pb).then_with(|| sa.cmp(sb)),
        _ => Ordering::Equal,
    })
}

/// #19442: zero-allocation comparator for captured idle leases.
/// Replaces the pre-fix `idle_lease_sort_key` tuple builder that cloned three
/// `String`s and allocated a `Vec<(String, u16)>` on every comparison. Compares
/// binary `IpAddr`, typed `LeasePoolId`, and slice remotes directly in place.
fn cmp_pool_idle_lease(a: &PoolIdleLease, b: &PoolIdleLease) -> Ordering {
    a.pool_name
        .cmp(&b.pool_name)
        .then_with(|| cmp_lease_pool_id(&a.pool, &b.pool))
        .then_with(|| a.lease.protocol.cmp(&b.lease.protocol))
        .then_with(|| a.lease.src_ip.cmp(&b.lease.src_ip))
        .then_with(|| a.lease.src_port.cmp(&b.lease.src_port))
        .then_with(|| a.lease.routing_scope.cmp(&b.lease.routing_scope))
        .then_with(|| a.lease.egress_scope.cmp(&b.lease.egress_scope))
        .then_with(|| a.lease.translated_ip.cmp(&b.lease.translated_ip))
        .then_with(|| a.lease.translated_port.cmp(&b.lease.translated_port))
        .then_with(|| a.lease.permitted_remotes.cmp(&b.lease.permitted_remotes))
        .then_with(|| a.lease.permit_any_remote.cmp(&b.lease.permit_any_remote))
}

/// #19442: zero-allocation comparator for captured display leases.
fn cmp_pool_display_lease(a: &PoolDisplayLease, b: &PoolDisplayLease) -> Ordering {
    a.pool_name
        .cmp(&b.pool_name)
        .then_with(|| cmp_lease_pool_id(&a.pool, &b.pool))
        .then_with(|| a.lease.protocol.cmp(&b.lease.protocol))
        .then_with(|| a.lease.src_ip.cmp(&b.lease.src_ip))
        .then_with(|| a.lease.src_port.cmp(&b.lease.src_port))
        .then_with(|| a.lease.routing_scope.cmp(&b.lease.routing_scope))
        .then_with(|| a.lease.egress_scope.cmp(&b.lease.egress_scope))
        .then_with(|| a.lease.translated_ip.cmp(&b.lease.translated_ip))
        .then_with(|| a.lease.translated_port.cmp(&b.lease.translated_port))
        .then_with(|| a.lease.permitted_remotes.cmp(&b.lease.permitted_remotes))
        .then_with(|| a.lease.permit_any_remote.cmp(&b.lease.permit_any_remote))
}

fn export_at(
    guard: &mut ServerState,
    request: Option<&LeaseExportRequest>,
    now_ns: u64,
    response: &mut ControlResponse,
) {
    let result = match request.filter(|r| r.paged) {
        None => {
            // Reclaim expired captures before allocating a fresh full export.
            guard.afxdp.lease_export_captures.idle.prune_expired(now_ns);
            let mut all = guard.afxdp.export_idle_persistent_leases(now_ns);
            all.sort_unstable_by(cmp_pool_idle_lease);
            Ok((all.iter().map(to_wire).collect(), false, String::new()))
        }
        Some(req) if req.cursor.is_empty() => {
            // Reclaim expired captures before materializing the new snapshot
            // so a timeout-retry does not double peak RSS.
            guard.afxdp.lease_export_captures.idle.prune_expired(now_ns);
            let mut all = guard.afxdp.export_idle_persistent_leases(now_ns);
            all.sort_unstable_by(cmp_pool_idle_lease);
            guard.afxdp.lease_export_captures.idle.start_page(
                CURSOR_KIND_IDLE,
                all,
                req.max,
                LEASE_EXPORT_PAGE_BUDGET,
                now_ns,
                to_wire,
            )
        }
        Some(req) => guard.afxdp.lease_export_captures.idle.continue_page(
            CURSOR_KIND_IDLE,
            &req.cursor,
            req.max,
            LEASE_EXPORT_PAGE_BUDGET,
            now_ns,
            to_wire,
        ),
    };
    match result {
        Ok((page, more, next)) => {
            response.idle_leases = page;
            response.lease_export_more = more;
            response.lease_export_continuation = next;
            response.ok = true;
        }
        Err(e) => {
            response.ok = false;
            response.error = e;
            response.lease_export_more = false;
            response.lease_export_continuation.clear();
        }
    }
}

pub(super) fn export(
    guard: &mut ServerState,
    request: Option<&LeaseExportRequest>,
    response: &mut ControlResponse,
) {
    export_at(guard, request, crate::afxdp::monotonic_nanos(), response);
}

pub(super) fn import(
    guard: &mut ServerState,
    wire: &[IdleLeaseWire],
    generation_validated: bool,
    response: &mut ControlResponse,
) {
    let mut malformed = 0u32;
    let records: Vec<PoolIdleLease> = wire
        .iter()
        .filter_map(|w| {
            let parsed = from_wire(w);
            if parsed.is_none() {
                malformed += 1;
            }
            parsed
        })
        .collect();
    let counts = if generation_validated {
        guard
            .afxdp
            .import_idle_persistent_leases_after_generation_now(&records)
    } else {
        guard.afxdp.import_idle_persistent_leases_now(&records)
    };
    if idle_lease_import_is_notable(&counts, malformed) {
        eprintln!(
            "xpf-dp: idle-lease import installed={} existing={} clear_fenced={} expired={} \
             unknown_addr={} unknown_pool={} port_busy={} identity_busy={} capacity={} malformed={}",
            counts.installed,
            counts.skipped_existing,
            counts.skipped_clear_fenced,
            counts.skipped_expired,
            counts.skipped_unknown_address,
            counts.skipped_unknown_pool,
            counts.skipped_port_busy,
            counts.skipped_identity_busy,
            counts.skipped_capacity,
            malformed,
        );
    }
    response.ok = true;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::afxdp::{LeaseExportCaptureCache, serialized_json_len};

    fn wire() -> IdleLeaseWire {
        IdleLeaseWire {
            pool_name: "P".to_string(),
            pool_kind: 1,
            nat64_prefix: String::new(),
            nat64_scope: String::new(),
            protocol: 6,
            routing_scope: Some(0),
            egress_scope: Some(0),
            mint_from_zone: None,
            src_ip: "10.0.61.50".to_string(),
            src_port: 40000,
            remote_ip: "8.8.8.8".to_string(),
            remote_port: 443,
            permit_any_remote: false,
            permitted_remotes: vec![
                PermittedRemoteWire {
                    ip: "8.8.8.8".to_string(),
                    port: 0,
                },
                PermittedRemoteWire {
                    ip: "1.1.1.1".to_string(),
                    port: 443,
                },
            ],
            translated_ip: "203.0.113.1".to_string(),
            translated_port: 1024,
            address_only: false,
            deterministic: false,
            deterministic_mode: 0,
            deterministic_block_size: 0,
            deterministic_blocks_per_ip: 0,
            deterministic_host_prefix_len: 0,
            deterministic_host_base: String::new(),
            deterministic_host_count: 0,
            remaining_ns: 5_000_000_000,
            timeout_ns: 300_000_000_000,
        }
    }

    /// #8573: which import outcomes earn a journald line.
    ///
    /// The table carries BOTH directions on purpose. A predicate that is simply
    /// `true` satisfies every notable row, and one that is `false` satisfies
    /// every quiet row; only having both can tell them apart.
    #[test]
    fn only_actionable_import_outcomes_are_logged_8573() {
        let zero = IdleLeaseImportCounts::default();

        for (label, counts, malformed) in [
            (
                "installed",
                IdleLeaseImportCounts {
                    installed: 1,
                    ..zero
                },
                0u32,
            ),
            (
                "unknown address — the nodes disagree about the pool's addresses",
                IdleLeaseImportCounts {
                    skipped_unknown_address: 1,
                    ..zero
                },
                0,
            ),
            (
                "clear-fenced stale lease — the clear must be visible even after the entry is gone",
                IdleLeaseImportCounts {
                    skipped_clear_fenced: 1,
                    ..zero
                },
                0,
            ),
            (
                "unknown pool — the pool is missing here entirely",
                IdleLeaseImportCounts {
                    skipped_unknown_pool: 1,
                    ..zero
                },
                0,
            ),
            (
                "port busy — installing would duplicate a translated identity",
                IdleLeaseImportCounts {
                    skipped_port_busy: 1,
                    ..zero
                },
                0,
            ),
            (
                "address-only reverse identity already owned",
                IdleLeaseImportCounts {
                    skipped_identity_busy: 1,
                    ..zero
                },
                0,
            ),
            (
                "lease table at capacity",
                IdleLeaseImportCounts {
                    skipped_capacity: 1,
                    ..zero
                },
                0,
            ),
            ("malformed records", zero, 1),
        ] {
            assert!(
                idle_lease_import_is_notable(&counts, malformed),
                "#8573: a batch whose only outcome is {label} must be logged — it \
                 is the operator's only surface for a lease that did not reach \
                 this node, and after #8573 lifted the #1449 gate that is the \
                 whole of the residual"
            );
        }

        for (label, counts) in [
            (
                "already present — the steady state, rebuilt from a synced session",
                IdleLeaseImportCounts {
                    skipped_existing: 7,
                    ..zero
                },
            ),
            (
                "expired in flight",
                IdleLeaseImportCounts {
                    skipped_expired: 7,
                    ..zero
                },
            ),
        ] {
            assert!(
                !idle_lease_import_is_notable(&counts, 0),
                "a batch whose only outcome is {label} must stay QUIET — it \
                 happens on ordinary pushes, and a line here would be on every one"
            );
        }

        assert!(
            !idle_lease_import_is_notable(&zero, 0),
            "an empty batch must not log"
        );
    }

    /// Round trip: every field survives, so the wire form is not quietly
    /// dropping one that the receiver then defaults.
    #[test]
    fn idle_lease_wire_round_trips_8121() {
        let mut w = wire();
        w.mint_from_zone = Some("trust".to_string());
        let rec = from_wire(&w).expect("control: the well-formed record must parse");
        assert_eq!(to_wire(&rec), w);
    }

    /// #17099 fold B2: kind 1 decodes to explicit Source, kind 0 to Legacy.
    #[test]
    fn explicit_kind1_decodes_source_not_legacy_17099() {
        let mut w = wire();
        w.pool_name = "nat64-0".to_string();
        w.pool_kind = 1;
        let rec = from_wire(&w).expect("kind1 parses");
        assert_eq!(rec.pool, LeasePoolId::Source("nat64-0".to_string()));
        w.pool_kind = 0;
        let rec0 = from_wire(&w).expect("kind0 parses");
        assert_eq!(rec0.pool, LeasePoolId::Legacy("nat64-0".to_string()));
        w.pool_kind = 3;
        w.nat64_prefix = "64:ff9b::".to_string();
        assert!(from_wire(&w).is_none(), "nat64 without scope must refuse");
        w.nat64_scope = "tenant-b|zones=trust-b|ris=|src=|constrained=0".to_string();
        let rec64 = from_wire(&w).expect("scoped nat64 parses");
        assert!(
            matches!(&rec64.pool, LeasePoolId::Nat64 { scope, .. } if scope.contains("tenant-b"))
        );
        assert_eq!(to_wire(&rec64).nat64_scope, w.nat64_scope);
    }

    /// `permit-any-remote-host` is an EMPTY remote, and it must survive as
    /// `None` rather than as an address.
    #[test]
    fn an_empty_remote_is_any_remote_host_8121() {
        let mut w = wire();
        w.remote_ip = String::new();
        w.remote_port = 0;
        let rec = from_wire(&w).expect("an any-remote lease is well-formed");
        assert_eq!(rec.lease.remote, None);
        assert_eq!(to_wire(&rec), w, "and it round-trips back to empty");
    }

    /// The discriminator that matters: a NON-EMPTY remote that does not parse is
    /// MALFORMED, not "any remote". Collapsing those two would widen a lease's
    /// reuse scope on the standby — a different lease than the active holds,
    /// wearing the same key — and it would do so silently, because the widened
    /// lease still works for the client that prompted it.
    #[test]
    fn a_malformed_remote_is_refused_not_widened_to_any_remote_8121() {
        let mut w = wire();
        w.remote_ip = "not-an-address".to_string();
        assert!(
            from_wire(&w).is_none(),
            "#8121: a malformed remote must be refused, never read as \
             permit-any-remote-host"
        );
        // CONTROL: the same record with a PARSEABLE remote is accepted, so the
        // refusal above is attributable to the remote and not to the fixture.
        w.remote_ip = "8.8.8.8".to_string();
        assert!(from_wire(&w).is_some());
    }

    /// Every other unusable field is refused rather than defaulted. A
    /// `0.0.0.0` fallback would be a plausible address the receiver could
    /// resolve to a real pool slot — a wrong binding instead of a dropped one.
    #[test]
    fn unusable_records_are_refused_rather_than_defaulted_8121() {
        for (label, mutate) in [
            (
                "empty pool",
                Box::new(|w: &mut IdleLeaseWire| w.pool_name.clear())
                    as Box<dyn Fn(&mut IdleLeaseWire)>,
            ),
            (
                "zero remaining",
                Box::new(|w: &mut IdleLeaseWire| w.remaining_ns = 0),
            ),
            (
                "zero timeout",
                Box::new(|w: &mut IdleLeaseWire| w.timeout_ns = 0)
                    as Box<dyn Fn(&mut IdleLeaseWire)>,
            ),
            (
                "subsecond timeout",
                Box::new(|w: &mut IdleLeaseWire| w.timeout_ns = 1)
                    as Box<dyn Fn(&mut IdleLeaseWire)>,
            ),
            (
                "bad src",
                Box::new(|w: &mut IdleLeaseWire| w.src_ip = "x".to_string()),
            ),
            (
                "bad translated",
                Box::new(|w: &mut IdleLeaseWire| w.translated_ip = "x".to_string()),
            ),
            (
                "malformed permitted remote",
                Box::new(|w: &mut IdleLeaseWire| {
                    w.permitted_remotes[0].ip = "not-an-address".to_string()
                }),
            ),
            (
                "missing routing scope",
                Box::new(|w: &mut IdleLeaseWire| w.routing_scope = None)
                    as Box<dyn Fn(&mut IdleLeaseWire)>,
            ),
        ] {
            let mut w = wire();
            // CONTROL: unmutated, this fixture parses — so each `None` below is
            // caused by the mutation and not by a broken base record.
            assert!(from_wire(&w).is_some(), "control for {label}");
            mutate(&mut w);
            assert!(from_wire(&w).is_none(), "{label} must be refused");
        }
    }

    #[test]
    fn skewed_honest_wire_lifetimes_are_clamped_10789_f4() {
        let mut skewed = wire();
        skewed.remaining_ns = skewed.timeout_ns + 1_000_000;
        let parsed = from_wire(&skewed).expect("honest clock skew must not drop a record");
        assert_eq!(parsed.lease.timeout_ns, skewed.timeout_ns);
        assert_eq!(parsed.lease.remaining_ns, skewed.timeout_ns);
        let normalized = to_wire(&parsed);
        assert_eq!(normalized.remaining_ns, skewed.timeout_ns);

        let mut oversized = wire();
        oversized.timeout_ns = MAX_PERSISTENT_NAT_LEASE_LIFETIME_NS + 200;
        oversized.remaining_ns = u64::MAX;
        let parsed = from_wire(&oversized).expect("oversized lifetimes must clamp");
        assert_eq!(
            parsed.lease.timeout_ns,
            MAX_PERSISTENT_NAT_LEASE_LIFETIME_NS
        );
        assert_eq!(
            parsed.lease.remaining_ns,
            MAX_PERSISTENT_NAT_LEASE_LIFETIME_NS
        );
    }
    #[test]
    fn address_only_import_requires_the_preserved_source_port_11496() {
        let mut w = wire();
        w.address_only = true;
        w.translated_port = w.src_port;
        let parsed = from_wire(&w).expect("matching preserved source port is valid");
        assert_eq!(parsed.lease.translated_port, w.src_port);

        w.translated_port += 1;
        assert!(
            from_wire(&w).is_none(),
            "address-only imports cannot carry a translated port different \
             from the source port"
        );
    }

    fn cmp_idle_lease_wire(a: &IdleLeaseWire, b: &IdleLeaseWire) -> Ordering {
        a.pool_name
            .cmp(&b.pool_name)
            .then_with(|| a.pool_kind.cmp(&b.pool_kind))
            .then_with(|| a.nat64_prefix.cmp(&b.nat64_prefix))
            .then_with(|| a.nat64_scope.cmp(&b.nat64_scope))
            .then_with(|| a.protocol.cmp(&b.protocol))
            .then_with(|| a.src_ip.cmp(&b.src_ip))
            .then_with(|| a.src_port.cmp(&b.src_port))
            .then_with(|| a.routing_scope.unwrap_or(0).cmp(&b.routing_scope.unwrap_or(0)))
            .then_with(|| a.egress_scope.unwrap_or(0).cmp(&b.egress_scope.unwrap_or(0)))
            .then_with(|| a.translated_ip.cmp(&b.translated_ip))
            .then_with(|| a.translated_port.cmp(&b.translated_port))
            .then_with(|| {
                a.permitted_remotes
                    .iter()
                    .map(|r| (r.ip.as_str(), r.port))
                    .cmp(b.permitted_remotes.iter().map(|r| (r.ip.as_str(), r.port)))
            })
            .then_with(|| a.permit_any_remote.cmp(&b.permit_any_remote))
    }

    fn numbered_wire(i: u32, remotes: usize) -> IdleLeaseWire {
        let mut w = wire();
        w.src_ip = format!("10.{}.{}.{}", (i >> 16) & 0xff, (i >> 8) & 0xff, i & 0xff);
        w.src_port = 1000 + (i % 60000) as u16;
        w.translated_port = 1024 + (i % 60000) as u16;
        w.permitted_remotes = (0..remotes)
            .map(|r| PermittedRemoteWire {
                ip: format!("8.8.{}.{}", r & 0xff, (r >> 8) & 0xff),
                port: 0,
            })
            .collect();
        w.remote_ip = String::new();
        w.remote_port = 0;
        w
    }

    /// #16589 acceptance (helper half), updated for #19442 token-captured
    /// snapshot paging: 300k remote-less leases page completely, every page
    /// at/under the control cap, small population stays single-page with zero
    /// retained captures.
    #[test]
    fn paged_export_300k_leases_each_page_under_cap_16589() {
        let mut all: Vec<IdleLeaseWire> = (0..300_000).map(|i| numbered_wire(i, 0)).collect();
        all.sort_unstable_by(cmp_idle_lease_wire);
        // Control: 300k remote-less + 150k x 4 remotes unpaged crosses the cap.
        let mut ctrl = ControlResponse::default();
        ctrl.idle_leases = all.clone();
        ctrl.idle_leases
            .extend((0..150_000).map(|i| numbered_wire(300_000 + i, 4)));
        let ctrl_bytes = serialized_json_len(&ctrl).expect("serialize control") + 1;
        assert!(
            ctrl_bytes > MAX_CONTROL_RESPONSE_BYTES,
            "control: combined unpaged population must cross the cap, got {ctrl_bytes}"
        );
        let mut cache = LeaseExportCaptureCache::<IdleLeaseWire>::default();
        let mut seen = Vec::with_capacity(all.len());
        let mut cursor = String::new();
        let mut pages = 0usize;
        let now_ns = 1_000_000_000u64;
        loop {
            let (page, more, next) = if cursor.is_empty() {
                cache
                    .start_page(
                        CURSOR_KIND_IDLE,
                        all.clone(),
                        0,
                        LEASE_EXPORT_PAGE_BUDGET,
                        now_ns,
                        |w| w.clone(),
                    )
                    .expect("start page")
            } else {
                cache
                    .continue_page(
                        CURSOR_KIND_IDLE,
                        &cursor,
                        0,
                        LEASE_EXPORT_PAGE_BUDGET,
                        now_ns,
                        |w| w.clone(),
                    )
                    .expect("continue page")
            };
            let mut resp = ControlResponse::default();
            resp.idle_leases = page.clone();
            resp.lease_export_more = more;
            resp.lease_export_continuation = next.clone();
            let bytes = serialized_json_len(&resp).expect("serialize page") + 1;
            if pages == 0 || !more {
                assert_eq!(
                    bytes,
                    serde_json::to_vec(&resp).expect("serde_json::to_vec").len() + 1,
                    "JsonByteCounter must match serde_json::to_vec byte-for-byte"
                );
            }
            assert!(
                bytes <= MAX_CONTROL_RESPONSE_BYTES,
                "page {pages} is {bytes} bytes, over cap"
            );
            seen.extend(page);
            pages += 1;
            if !more {
                break;
            }
            assert!(
                !next.is_empty() && next != cursor,
                "continuation must advance"
            );
            cursor = next;
            assert!(pages < 1000, "pager must terminate");
        }
        assert!(pages > 1, "300k must take multiple pages, got {pages}");
        assert_eq!(seen.len(), 300_000);
        assert_eq!(
            seen, all,
            "pages must reassemble the sorted population exactly"
        );
        assert_eq!(
            cache.active_len(),
            0,
            "completed export must drop its capture immediately"
        );
        // Small-population control stays single-page with zero retained capture.
        let (page, more, next) = cache
            .start_page(
                CURSOR_KIND_IDLE,
                all[..3].to_vec(),
                0,
                LEASE_EXPORT_PAGE_BUDGET,
                now_ns,
                |w| w.clone(),
            )
            .expect("small page");
        assert_eq!(page.len(), 3);
        assert!(
            !more && next.is_empty(),
            "small population must be single-page"
        );
        assert_eq!(
            cache.active_len(),
            0,
            "single-page export must not retain a capture"
        );
    }

    /// #16589 acceptance (150k x 4 remotes) + #19442 cursor refusal & max cap.
    #[test]
    fn paged_export_150k_by_4_remotes_and_cursor_refusal_16589() {
        let mut all: Vec<IdleLeaseWire> = (0..150_000).map(|i| numbered_wire(i, 4)).collect();
        all.sort_unstable_by(cmp_idle_lease_wire);
        let mut cache = LeaseExportCaptureCache::<IdleLeaseWire>::default();
        let mut seen = 0usize;
        let mut cursor = String::new();
        let mut pages = 0usize;
        let now_ns = 1_000_000_000u64;
        loop {
            let (page, more, next) = if cursor.is_empty() {
                cache
                    .start_page(
                        CURSOR_KIND_IDLE,
                        all.clone(),
                        0,
                        LEASE_EXPORT_PAGE_BUDGET,
                        now_ns,
                        |w| w.clone(),
                    )
                    .expect("start page")
            } else {
                cache
                    .continue_page(
                        CURSOR_KIND_IDLE,
                        &cursor,
                        0,
                        LEASE_EXPORT_PAGE_BUDGET,
                        now_ns,
                        |w| w.clone(),
                    )
                    .expect("continue page")
            };
            let mut resp = ControlResponse::default();
            resp.idle_leases = page;
            resp.lease_export_more = more;
            resp.lease_export_continuation = next.clone();
            let bytes = serialized_json_len(&resp).expect("serialize page") + 1;
            if pages == 0 || !more {
                assert_eq!(
                    bytes,
                    serde_json::to_vec(&resp).expect("serde_json::to_vec").len() + 1,
                    "JsonByteCounter must match serde_json::to_vec byte-for-byte"
                );
            }
            assert!(
                bytes <= MAX_CONTROL_RESPONSE_BYTES,
                "page {pages} over cap: {bytes}"
            );
            seen += resp.idle_leases.len();
            pages += 1;
            if !more {
                break;
            }
            cursor = next;
            assert!(pages < 1000);
        }
        assert_eq!(seen, 150_000);
        assert!(pages > 1, "150k x 4 remotes must page, got {pages}");
        assert_eq!(cache.active_len(), 0);
        // Bogus / numeric / malformed cursors refuse fail-closed.
        for bad in ["150001", "x", "idle:999:7"] {
            assert!(
                cache
                    .continue_page(
                        CURSOR_KIND_IDLE,
                        bad,
                        0,
                        LEASE_EXPORT_PAGE_BUDGET,
                        now_ns,
                        |w| w.clone(),
                    )
                    .is_err(),
                "cursor {bad:?} must refuse"
            );
        }
        // max is honoured and continuation advances cleanly.
        let (page, more, next) = cache
            .start_page(
                CURSOR_KIND_IDLE,
                all[..20].to_vec(),
                7,
                LEASE_EXPORT_PAGE_BUDGET,
                now_ns,
                |w| w.clone(),
            )
            .expect("max page");
        assert_eq!(page.len(), 7);
        assert!(more && !next.is_empty());
        let (page2, more2, _) = cache
            .continue_page(
                CURSOR_KIND_IDLE,
                &next,
                7,
                LEASE_EXPORT_PAGE_BUDGET,
                now_ns,
                |w| w.clone(),
            )
            .expect("max page 2");
        assert_eq!(page2.len(), 7);
        assert!(more2);
        assert_eq!(page2, all[7..14]);
    }
}

#[cfg(test)]
#[path = "idle_leases_19442_tests.rs"]
mod tests_19442;

/// #8615: the DISPLAY export. One-way by construction — there is no
/// `from_wire` for this type and no import verb that accepts it, because the
/// record carries `active_flows` and design note 1 forbids that on anything a
/// peer can install.
fn to_display_wire(rec: &PoolDisplayLease) -> DisplayLeaseWire {
    let (remote_ip, remote_port) = match rec.lease.remote {
        Some((ip, port)) => (ip.to_string(), port),
        None => (String::new(), 0),
    };
    DisplayLeaseWire {
        pool_name: rec.pool_name.clone(),
        pool_kind: rec.pool.wire_kind(),
        nat64_prefix: rec.pool.nat64_prefix_text(),
        nat64_scope: rec.pool.nat64_scope_text(),
        protocol: rec.lease.protocol,
        src_ip: rec.lease.src_ip.to_string(),
        src_port: rec.lease.src_port,
        routing_scope: Some(rec.lease.routing_scope),
        egress_scope: Some(rec.lease.egress_scope),
        remote_ip,
        remote_port,
        permit_any_remote: rec.lease.permit_any_remote,
        permitted_remotes: rec
            .lease
            .permitted_remotes
            .iter()
            .map(|(ip, port)| PermittedRemoteWire {
                ip: ip.to_string(),
                port: *port,
            })
            .collect(),
        translated_ip: rec.lease.translated_ip.to_string(),
        translated_port: rec.lease.translated_port,
        address_only: rec.lease.address_only,
        deterministic: rec.lease.deterministic,
        deterministic_mode: match rec.lease.deterministic_identity {
            Some(crate::nat::DeterministicPortedIdentity::V4(_)) => 1,
            Some(crate::nat::DeterministicPortedIdentity::V6(_)) => 2,
            None => 0,
        },
        deterministic_block_size: match rec.lease.deterministic_identity {
            Some(crate::nat::DeterministicPortedIdentity::V4(p)) => p.block_size,
            Some(crate::nat::DeterministicPortedIdentity::V6(p)) => p.block_size,
            None => 0,
        },
        deterministic_blocks_per_ip: match rec.lease.deterministic_identity {
            Some(crate::nat::DeterministicPortedIdentity::V4(p)) => p.blocks_per_ip,
            Some(crate::nat::DeterministicPortedIdentity::V6(p)) => p.blocks_per_ip,
            None => 0,
        },
        deterministic_host_prefix_len: match rec.lease.deterministic_identity {
            Some(crate::nat::DeterministicPortedIdentity::V6(p)) => p.host_prefix_len,
            _ => 0,
        },
        deterministic_host_base: match rec.lease.deterministic_identity {
            Some(crate::nat::DeterministicPortedIdentity::V4(p)) => {
                std::net::Ipv4Addr::from(p.host_base).to_string()
            }
            Some(crate::nat::DeterministicPortedIdentity::V6(p)) => {
                std::net::Ipv6Addr::from(p.host_base).to_string()
            }
            None => String::new(),
        },
        deterministic_host_count: match rec.lease.deterministic_identity {
            Some(crate::nat::DeterministicPortedIdentity::V4(p)) => p.host_count,
            Some(crate::nat::DeterministicPortedIdentity::V6(p)) => p.host_count,
            None => 0,
        },
        remaining_ns: rec.lease.remaining_ns,
        timeout_ns: rec.lease.timeout_ns,
        active_flows: rec.lease.active_flows,
    }
}

fn export_display_at(
    guard: &mut ServerState,
    request: Option<&LeaseExportRequest>,
    now_ns: u64,
    response: &mut ControlResponse,
) {
    let result = match request.filter(|r| r.paged) {
        None => {
            guard
                .afxdp
                .lease_export_captures
                .display
                .prune_expired(now_ns);
            let mut all = guard.afxdp.export_display_persistent_leases(now_ns);
            all.sort_unstable_by(cmp_pool_display_lease);
            Ok((
                all.iter().map(to_display_wire).collect(),
                false,
                String::new(),
            ))
        }
        Some(req) if req.cursor.is_empty() => {
            guard
                .afxdp
                .lease_export_captures
                .display
                .prune_expired(now_ns);
            let mut all = guard.afxdp.export_display_persistent_leases(now_ns);
            all.sort_unstable_by(cmp_pool_display_lease);
            guard.afxdp.lease_export_captures.display.start_page(
                CURSOR_KIND_DISPLAY,
                all,
                req.max,
                LEASE_EXPORT_PAGE_BUDGET,
                now_ns,
                to_display_wire,
            )
        }
        Some(req) => guard.afxdp.lease_export_captures.display.continue_page(
            CURSOR_KIND_DISPLAY,
            &req.cursor,
            req.max,
            LEASE_EXPORT_PAGE_BUDGET,
            now_ns,
            to_display_wire,
        ),
    };
    match result {
        Ok((page, more, next)) => {
            response.display_leases = page;
            response.lease_export_more = more;
            response.lease_export_continuation = next;
            response.ok = true;
        }
        Err(e) => {
            response.ok = false;
            response.error = e;
            response.lease_export_more = false;
            response.lease_export_continuation.clear();
        }
    }
}

pub(super) fn export_display(
    guard: &mut ServerState,
    request: Option<&LeaseExportRequest>,
    response: &mut ControlResponse,
) {
    export_display_at(guard, request, crate::afxdp::monotonic_nanos(), response);
}

/// #10784: revoke the authoritative allocator leases. Active flows retain
/// their occupied translation while the lease drains; the SHOW mirror is
/// cleared independently by the Go caller after this ack.
pub(super) fn clear(guard: &mut ServerState, response: &mut ControlResponse) {
    response.persistent_nat_lease_count = guard.afxdp.clear_persistent_nat_leases() as u64;
    response.ok = true;
}
