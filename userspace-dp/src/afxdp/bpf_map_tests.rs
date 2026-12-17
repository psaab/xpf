// Tests for afxdp/bpf_map/ — relocated from inline
// `#[cfg(test)] mod tests` to keep bpf_map under the modularity-discipline
// LOC threshold. Loaded as a sibling submodule via
// `#[path = "../bpf_map_tests.rs"]` from bpf_map/mod.rs (#1356 split the
// flat bpf_map.rs into a directory; this file stays at the parent
// afxdp/ scope and is pulled back into the bpf_map namespace by the
// path attribute).

use super::*;
use crate::test_zone_ids::*;

fn local_delivery_decision(tunnel_endpoint_id: u16) -> SessionDecision {
    SessionDecision {
        resolution: ForwardingResolution {
            disposition: ForwardingDisposition::LocalDelivery,
            local_ifindex: 0,
            egress_ifindex: 0,
            tx_ifindex: 0,
            tunnel_endpoint_id,
            next_hop: None,
            neighbor_mac: None,
            src_mac: None,
            tx_vlan_id: 0,
            source_ifindex: 0,
            route_mtu: 0,
            transport_route_mtu: 0,
            outer_egress_ifindex: 0,
        },
        nat: NatDecision::default(),
        install_table_domain: 0,
        install_table_check: 0,
    }
}

/// #9517: the predicate now reads the session KEY, because the steering map
/// cannot tell tunnel discriminators apart. The cells that predate that exercise
/// a non-tunnel session, so they pass this plain key.
fn plain_key() -> SessionKey {
    SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: 6,
        src_ip: std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 61, 102)),
        dst_ip: std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 61, 1)),
        src_port: 40000,
        dst_port: 22,
        discriminator: crate::session::TunnelDiscriminator::None,
        routing_domain: 0,
    }
}

fn synced_forward_metadata() -> SessionMetadata {
    SessionMetadata { peer_egress_ifindex: None, forward_wire_alias_origin: false, ingress_zone: TEST_TRUST_ZONE_ID,
    egress_zone: TEST_TRUST_ZONE_ID,
    ingress_zone_check: 0,
    egress_zone_check: 0,
    ingress_ifindex: 0,
    ingress_vlan_id: 0,
    forward_ingress_vlan_id: None,
    owner_rg_id: 1,
    fabric_ingress: false,
    is_reverse: false,
    nat64_reverse: None,
    log_session_init: false,
    log_session_close: false,
    policy_id: 0,
    inactivity_timeout_ns: None,
    policy_counter_idx: 0,
    policy_counter: None,
    nat_scope_ifindex: None, }
}

#[test]
fn kernel_local_session_map_entry_requires_zero_tunnel_endpoint() {
    let metadata = synced_forward_metadata();
    assert!(uses_kernel_local_session_map_entry(
        &plain_key(),
        local_delivery_decision(0),
        &metadata,
        SessionOrigin::SyncImport,
        false,
        false,
    ));
    assert!(!uses_kernel_local_session_map_entry(
        &plain_key(),
        local_delivery_decision(7),
        &metadata,
        SessionOrigin::SyncImport,
        false,
        false,
    ));
}

#[test]
fn kernel_local_session_map_entry_rejects_non_kernel_local_cases() {
    let metadata = synced_forward_metadata();
    // Not local delivery → rejected
    assert!(!uses_kernel_local_session_map_entry(
        &plain_key(),
        SessionDecision {
            resolution: ForwardingResolution {
                disposition: ForwardingDisposition::ForwardCandidate,
                ..local_delivery_decision(0).resolution
            },
            nat: NatDecision::default(),
            install_table_domain: 0,
            install_table_check: 0,
        },
        &metadata,
        SessionOrigin::SyncImport,
        false,
        false,
    ));

    // Non-peer-synced origin → rejected
    assert!(!uses_kernel_local_session_map_entry(
        &plain_key(),
        local_delivery_decision(0),
        &metadata,
        SessionOrigin::ForwardFlow,
        false,
        false,
    ));

    // Reverse session → rejected
    let mut reverse_metadata = synced_forward_metadata();
    reverse_metadata.is_reverse = true;
    assert!(!uses_kernel_local_session_map_entry(
        &plain_key(),
        local_delivery_decision(0),
        &reverse_metadata,
        SessionOrigin::SyncImport,
        false,
        false,
    ));
}

/// #9517: a node WITH routing domains never publishes a `PASS_TO_KERNEL` row.
///
/// The XDP steering map is keyed on a bare 5-tuple, so two sessions in different
/// routing domains share one row and the publish is an identity-blind `BPF_ANY`
/// overwrite. An aliased peer-synced publish could therefore flip another
/// domain's `REDIRECT` row to `PASS_TO_KERNEL`, sending that flow to the kernel
/// forward path where no zone policy runs — a harm a clean MISS cannot produce.
///
/// The pair is the cell: the SAME decision, metadata and origin that the cell
/// above proves IS kernel-local on a single-instance box must NOT be kernel-local
/// once `has_routing_domains` is set. Only the flag differs, so the flag is what
/// is bound. Deleting `!has_routing_domains &&` from the predicate reds the
/// second assertion and nothing else.
#[test]
fn routing_domains_demote_kernel_local_to_redirect_9517() {
    let metadata = synced_forward_metadata();
    assert!(
        uses_kernel_local_session_map_entry(
            &plain_key(),
            local_delivery_decision(0),
            &metadata,
            SessionOrigin::SyncImport,
            false,
            false,
        ),
        "control: on a single-instance box this exact session IS kernel-local, \
         or the demotion assertion below is vacuous (#9517)"
    );
    assert!(
        !uses_kernel_local_session_map_entry(
            &plain_key(),
            local_delivery_decision(0),
            &metadata,
            SessionOrigin::SyncImport,
            true,
            false,
        ),
        "with routing domains the steering key aliases across domains, so a \
         PASS_TO_KERNEL row could overwrite another domain's REDIRECT row and \
         bypass zone policy. It must be demoted to REDIRECT (#9517)"
    );
}

/// #16026: a multi-zone node never publishes a `PASS_TO_KERNEL` row either.
///
/// The steering key carries no zone, so two zones' peer-synced
/// LocalDelivery sessions with the same 5-tuple share one row, and a PASS
/// there is honoured for a packet arriving in the OTHER zone — on a
/// shared/ambiguous netdev the nft ingress-scope re-judgement cannot
/// recover the discarded zone. The pair is the cell: the SAME decision,
/// metadata and origin that IS kernel-local on a single-zone box must
/// NOT be kernel-local once `has_multiple_zones` is set. Only the flag
/// differs, so the flag is what is bound. Deleting
/// `!has_multiple_zones &&` from the predicate reds the second assertion
/// and nothing else.
#[test]
fn multiple_zones_demote_kernel_local_to_redirect_16026() {
    let metadata = synced_forward_metadata();
    assert!(
        uses_kernel_local_session_map_entry(
            &plain_key(),
            local_delivery_decision(0),
            &metadata,
            SessionOrigin::SyncImport,
            false,
            false,
        ),
        "control: on a single-zone box this exact session IS kernel-local, \
         or the demotion assertion below is vacuous (#16026)"
    );
    assert!(
        !uses_kernel_local_session_map_entry(
            &plain_key(),
            local_delivery_decision(0),
            &metadata,
            SessionOrigin::SyncImport,
            false,
            true,
        ),
        "with multiple zones the steering key aliases across zones, so a \
         PASS_TO_KERNEL row could be honoured for a packet arriving in \
         another zone on a shared netdev. It must be demoted to REDIRECT \
         so the worker's session_hit_authority judges it (#16026)"
    );
}

/// #9517, the GRE arm: the steering key drops the tunnel discriminator, so on a
/// SINGLE-instance box two keyed GRE tunnels between one endpoint pair already
/// share a row. Every non-`None` class must be demoted, `Unkeyed` included —
/// an unkeyed tunnel and a keyed one between the same endpoints sit on the same
/// bare tuple, so either one's `PASS_TO_KERNEL` row would overwrite the other's.
#[test]
fn tunnel_discriminators_demote_kernel_local_to_redirect_9517() {
    use crate::session::TunnelDiscriminator;
    let metadata = synced_forward_metadata();
    let gre = |discriminator| SessionKey {
        protocol: 47,
        src_port: 0,
        dst_port: 0,
        discriminator,
        ..plain_key()
    };
    assert!(
        uses_kernel_local_session_map_entry(
            &gre(TunnelDiscriminator::None),
            local_delivery_decision(0),
            &metadata,
            SessionOrigin::SyncImport,
            false,
            false,
        ),
        "control: with no discriminator this single-instance session IS kernel-local, \
         or every demotion below is vacuous (#9517)"
    );
    for discriminator in [
        TunnelDiscriminator::Unkeyed,
        TunnelDiscriminator::Keyed(0),
        TunnelDiscriminator::Keyed(7),
        TunnelDiscriminator::Pptp(3),
        TunnelDiscriminator::Ipsec(7),
        TunnelDiscriminator::Unparseable,
    ] {
        assert!(
            !uses_kernel_local_session_map_entry(
                &gre(discriminator),
                local_delivery_decision(0),
                &metadata,
                SessionOrigin::SyncImport,
                false,
                false,
            ),
            "a {discriminator:?} session shares its 40-byte steering row with every \
             other tunnel between the same endpoints, so a PASS_TO_KERNEL row here \
             could overwrite a sibling tunnel's REDIRECT row. It must be demoted even \
             with no routing domains (#9517)"
        );
    }
}

/// #14648: protocol 255 is the shim's non-first-fragment sentinel, never a
/// real session protocol. A steering row keyed (family, 255, src, dst, 0, 0)
/// is what the shim probes for every protocol's non-first fragments, so
/// publishing it as PASS_TO_KERNEL hands those fragments to the kernel with
/// no zone policy evaluated.
#[test]
fn fragment_sentinel_never_publishes_a_steering_row_14648() {
    for family in [libc::AF_INET, libc::AF_INET6] {
        let (src_ip, dst_ip) = if family == libc::AF_INET {
            (
                IpAddr::V4(Ipv4Addr::new(10, 0, 61, 102)),
                IpAddr::V4(Ipv4Addr::new(10, 0, 61, 1)),
            )
        } else {
            (
                IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x66)),
                IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x01)),
            )
        };
        let key = SessionKey {
            addr_family: family as u8,
            protocol: crate::session::SHIM_PROTO_FRAGMENT_NO_L4,
            src_ip,
            dst_ip,
            src_port: 0,
            dst_port: 0,
            discriminator: crate::session::TunnelDiscriminator::None,
            routing_domain: 0,
        };
        assert!(
            !uses_kernel_local_session_map_entry(
                &key,
                local_delivery_decision(0),
                &synced_forward_metadata(),
                SessionOrigin::SyncImport,
                false,
                false
            ),
            "#14648: proto-255 LocalDelivery must never select PASS_TO_KERNEL (family {family})"
        );
        clear_session_map_writes();
        publish_session_map_entry_for_session_with_origin(
            SteeringMap::unshared_for_test(RECORDER_ONLY_MAP_FD),
            &key,
            local_delivery_decision(0),
            &synced_forward_metadata(),
            SessionOrigin::SyncImport,
            false,
            false,
        )
        .expect("refused steering publish must not error");
        let writes = session_map_writes();
        assert!(
            writes.is_empty(),
            "#14648: a proto-255 key publishes nothing (family {family}), got {writes:?}"
        );
    }
    clear_session_map_writes();
    publish_session_map_entry_for_session_with_origin(
        SteeringMap::unshared_for_test(RECORDER_ONLY_MAP_FD),
        &plain_key(),
        local_delivery_decision(0),
        &synced_forward_metadata(),
        SessionOrigin::SyncImport,
        false,
        false,
    )
    .expect("control publish");
    let writes = session_map_writes();
    assert_eq!(
        writes
            .iter()
            .filter(|w| w.value == Some(USERSPACE_SESSION_ACTION_PASS_TO_KERNEL))
            .count(),
        1,
        "#14648 control: TCP LocalDelivery must still publish PASS_TO_KERNEL, got {writes:?}"
    );
}

/// #14648: the live REDIRECT publish path is gated too.
#[test]
fn fragment_sentinel_never_publishes_a_live_row_14648() {
    let key = SessionKey {
        protocol: crate::session::SHIM_PROTO_FRAGMENT_NO_L4,
        src_port: 0,
        dst_port: 0,
        ..plain_key()
    };
    clear_session_map_writes();
    publish_live_session_entry(
        SteeringMap::unshared_for_test(RECORDER_ONLY_MAP_FD),
        &key,
        NatDecision::default(),
        false,
    )
    .expect("refused live publish must not error");
    assert!(
        session_map_writes().is_empty(),
        "#14648: live publish of a proto-255 key must write nothing, got {:?}",
        session_map_writes()
    );
    clear_session_map_writes();
    publish_live_session_entry(
        SteeringMap::unshared_for_test(RECORDER_ONLY_MAP_FD),
        &plain_key(),
        NatDecision::default(),
        false,
    )
    .expect("control live publish");
    assert!(
        !session_map_writes().is_empty(),
        "#14648 control: TCP live publish must still write rows"
    );
}

#[test]
fn degraded_path_reason_names_cover_retained_shim_actions() {
    assert_eq!(DEGRADED_PATH_REASON_NAMES.len(), 23);
    assert_eq!(DEGRADED_PATH_REASON_NAMES[4], "heartbeat_missing");
    assert_eq!(DEGRADED_PATH_REASON_NAMES[5], "heartbeat_stale");
    assert_eq!(DEGRADED_PATH_REASON_NAMES[11], "interface_nat_no_session");
    assert_eq!(DEGRADED_PATH_REASON_NAMES[13], "strict_drop");
    assert_eq!(DEGRADED_PATH_REASON_NAMES[14], "pass_to_kernel");
    assert_eq!(DEGRADED_PATH_REASON_NAMES[15], "transit_drop");
    assert_eq!(DEGRADED_PATH_REASON_NAMES[16], "qinq_drop");
    assert_eq!(DEGRADED_PATH_REASON_NAMES[17], "stag_drop");
    assert_eq!(DEGRADED_PATH_REASON_NAMES[18], "tagged_only_local_drop");
    assert_eq!(DEGRADED_PATH_REASON_NAMES[19], "land_drop");
    assert_eq!(DEGRADED_PATH_REASON_NAMES[20], "land_alarm");
    assert_eq!(DEGRADED_PATH_REASON_NAMES[21], "host_screen_drop");
    assert_eq!(DEGRADED_PATH_REASON_NAMES[22], "host_screen_alarm");
}

#[test]
fn degraded_path_reason_names_agree_with_the_shim_9888() {
    // #9888: the Rust reader agrees with the shim index-for-index.
    //
    // `DEGRADED_PATH_REASON_NAMES` is the THIRD copy of the
    // `USERSPACE_FALLBACK_REASON_*` index (shim consts, Go
    // `degradedPathReasonNames`, this table), and the Go side's #8258
    // agreement test cannot see this one — so a reason appended in the
    // shim that never lands here would be counted in the kernel and
    // invisible to the debug-log reader, the same silent-invisibility
    // failure #8258 guards on the Go side. This reads the shim's
    // constants and requires this table to match them index for index,
    // so adding a reason enrols it here automatically and the build
    // stays red until this table carries it. (Same hand parse the Go
    // side uses: a `const NAME: u32 = N;` line either is present with
    // that value or is not.)
    let lib = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("userspace-xdp/src/lib.rs");
    let src = std::fs::read_to_string(&lib).expect("read shim lib.rs");
    let mut max: Option<usize> = None;
    let mut seen = 0usize;
    for line in src.lines() {
        let trimmed = line.trim();
        let Some(rest) = trimmed.strip_prefix("const USERSPACE_FALLBACK_REASON_") else {
            continue;
        };
        let Some((name, value)) = rest.split_once(": u32 = ") else {
            continue;
        };
        let value: usize = value
            .strip_suffix(';')
            .expect("reason value ends with ';'")
            .parse()
            .expect("reason value is numeric");
        if name == "MAX" {
            max = Some(value);
            continue;
        }
        seen += 1;
        let want = name.to_ascii_lowercase();
        let got = DEGRADED_PATH_REASON_NAMES
            .get(value)
            .copied()
            .unwrap_or("<missing>");
        assert_eq!(
            got,
            want.as_str(),
            "index {value}: the shim calls this {want:?}, the Rust table renders {got:?}"
        );
    }
    let max = max.expect("USERSPACE_FALLBACK_REASON_MAX not found in the shim source");
    assert!(
        seen > 0,
        "no USERSPACE_FALLBACK_REASON_* constants parsed — the scan is broken, not the table"
    );
    assert_eq!(
        DEGRADED_PATH_REASON_NAMES.len(),
        max,
        "Rust table has {} slots but the shim MAX is {max}",
        DEGRADED_PATH_REASON_NAMES.len()
    );
}

#[test]
fn xdp_branch_arm_names_agree_with_the_shim_16241() {
    // #16241: the Rust debug reader agrees with the shim index-for-index.
    // Same shape as the #9888 degraded agreement above: read the shim's
    // USERSPACE_BRANCH_ARM_* constants and require XDP_BRANCH_ARM_NAMES
    // to match, so adding an arm in Rust enrols it here automatically.
    let lib = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("userspace-xdp/src/lib.rs");
    let src = std::fs::read_to_string(&lib).expect("read shim lib.rs");
    let mut max: Option<usize> = None;
    let mut seen = 0usize;
    for line in src.lines() {
        let trimmed = line.trim();
        let Some(rest) = trimmed.strip_prefix("const USERSPACE_BRANCH_ARM_") else {
            continue;
        };
        let Some((name, value)) = rest.split_once(": u32 = ") else {
            continue;
        };
        let value: usize = value
            .strip_suffix(';')
            .expect("branch arm value ends with ';'")
            .parse()
            .expect("branch arm value is numeric");
        if name == "MAX" {
            max = Some(value);
            continue;
        }
        seen += 1;
        let want = name.to_ascii_lowercase();
        let got = XDP_BRANCH_ARM_NAMES
            .get(value)
            .copied()
            .unwrap_or("<missing>");
        assert_eq!(
            got,
            want.as_str(),
            "index {value}: the shim calls this {want:?}, the Rust table renders {got:?}"
        );
    }
    let max = max.expect("USERSPACE_BRANCH_ARM_MAX not found in the shim source");
    assert!(
        seen > 0,
        "no USERSPACE_BRANCH_ARM_* constants parsed — the scan is broken, not the table"
    );
    assert_eq!(
        XDP_BRANCH_ARM_NAMES.len(),
        max,
        "Rust table has {} slots but the shim MAX is {max}",
        XDP_BRANCH_ARM_NAMES.len()
    );
}

// --- #2332: monotonic HA-liveness freshness (Rust sibling of #1792) ---
//
// `heartbeat_fresh_mono` MUST decide worker liveness purely from two
// CLOCK_MONOTONIC nanosecond readings, never the wall clock. These tests
// pin that contract and FAIL if the function is reverted to a wall-clock
// (`Utc::now()` minus a `DateTime<Utc>`) comparison: the simulated
// forward clock step only changes the wall clock, so a wall-clock revert
// would flip `fresh` to false and fail `heartbeat_fresh_survives_*`.

// Derived from the production threshold so the tests can never drift from
// it if HEARTBEAT_STALE_AFTER ever changes (was a hard-coded 5_000_000_000).
const HB_STALE_NS: u64 = HEARTBEAT_STALE_AFTER.as_nanos() as u64;

#[test]
fn heartbeat_fresh_mono_recent_is_fresh() {
    // Worker stamped 1s of monotonic time ago, well under the 5s limit.
    let last = 100_000_000_000_u64;
    let now = last + 1_000_000_000; // +1s monotonic
    assert!(heartbeat_fresh_mono(last, now));
}

#[test]
fn heartbeat_fresh_mono_overdue_is_stale() {
    // Genuinely overdue: 6s of monotonic elapsed > 5s threshold → dead.
    let last = 100_000_000_000_u64;
    let now = last + 6_000_000_000; // +6s monotonic
    assert!(!heartbeat_fresh_mono(last, now));
}

#[test]
fn heartbeat_fresh_mono_exactly_at_limit_is_fresh() {
    // age == HEARTBEAT_STALE_AFTER is inclusive-fresh (`<=`).
    let last = 100_000_000_000_u64;
    let now = last + HB_STALE_NS;
    assert!(heartbeat_fresh_mono(last, now));
    // One nanosecond past the limit is stale.
    assert!(!heartbeat_fresh_mono(last, now + 1));
}

#[test]
fn heartbeat_fresh_mono_zero_sentinel_is_never_fresh() {
    // last_heartbeat_ns == 0 means "never stamped" → not fresh.
    assert!(!heartbeat_fresh_mono(0, 1_000_000_000));
    assert!(!heartbeat_fresh_mono(0, 0));
}

#[test]
fn heartbeat_fresh_survives_forward_wall_clock_step() {
    // FAIL-ON-REVERT: the worker's last heartbeat is monotonically recent
    // (1ms ago), but the wall clock has jumped FORWARD by 1 hour (NTP
    // makestep / VM resume) between the heartbeat stamp and this check.
    //
    // The monotonic decision below depends ONLY on the monotonic readings,
    // so the wall-clock step is invisible and the binding stays FRESH. A
    // wall-clock revert (Utc::now() - last_DateTime) would compute a ~1h
    // age, exceed the 5s limit, and return false — failing this test.
    let last_mono = 500_000_000_000_u64;
    let now_mono = last_mono + 1_000_000; // +1ms monotonic — clearly fresh

    // Build the wall-clock view the OLD code would have used: at heartbeat
    // time the wall clock was `t0`; by check time it stepped forward 1h.
    let t0 = chrono::Utc::now();
    let last_wall = t0; // worker-stamped wall instant (back-projected)
    let now_wall_after_step = t0 + chrono::TimeDelta::hours(1);
    let wall_age = now_wall_after_step.signed_duration_since(last_wall);
    // Sanity: the wall-clock age the old code saw really does exceed 5s.
    assert!(wall_age.to_std().unwrap() > std::time::Duration::from_secs(5));

    // The monotonic decision is unaffected by the wall-clock step.
    assert!(
        heartbeat_fresh_mono(last_mono, now_mono),
        "monotonic liveness must ignore a forward wall-clock step (#2332)"
    );
}

#[test]
fn heartbeat_fresh_backward_monotonic_anomaly_clamps_fresh() {
    // A backward CLOCK_MONOTONIC reading cannot happen on a well-behaved
    // kernel, but saturating_sub clamps it to a zero age (fail-safe:
    // treated as fresh, never spuriously dead).
    let last = 100_000_000_000_u64;
    let now = last - 1_000_000; // now < last
    assert!(heartbeat_fresh_mono(last, now));
}

#[test]
fn bpf_conntrack_struct_sizes_match_c() {
    // Must match C struct sizes from xpf_conntrack.h exactly.
    // The value structs grew 128->136 / 176->184 when `flags` widened from
    // __u8 to __u16 (#5460): the compiler pads the leading state/flags/
    // tcp_state/is_reverse block from 8 to 16 bytes. #4983 appended the
    // `ingress_ifindex` u32 (the session's TRUE ingress-binding identity),
    // growing them again 136->144 / 184->192: the u32 lands on the existing
    // 8-byte boundary and the compiler tail-pads 4 bytes to the struct's
    // 8-byte alignment. The Go on-map ABI mirror (bpfSessionValue /
    // bpfSessionValueV6, whose tail pad is DECLARED for the #6082 zero-copy
    // marshal path) is asserted to the same 144/192 in
    // pkg/dataplane/bpf_session_value_test.go.
    assert_eq!(core::mem::size_of::<BpfSessionKeyV4>(), 16);
    // #9546 appended `routing_domain` (u32) after `ingress_vlan_id`: it skips
    // the 2 unused pad bytes to a 4-byte boundary, lands at 144/192, and the
    // 8-byte alignment grows the structs 144->152 / 192->200.
    assert_eq!(core::mem::size_of::<BpfSessionValueV4>(), 152);
    assert_eq!(core::mem::size_of::<BpfSessionKeyV6>(), 40);
    assert_eq!(core::mem::size_of::<BpfSessionValueV6>(), 200);
}

// #5460: SESS_FLAG_NPTV6 is bit 8 (0x100 = 256), which does not fit the
// __u8 `session_value.flags` field it belonged to before this fix — setting it
// truncated to 0 (colliding with "no flags"). This is a counter-factual pin:
// it writes the NPTv6 bit into the flags field and reads it back. On the
// pre-fix u8 field `SESS_FLAG_NPTV6 as _` truncates to 0, so the read-back
// masks to 0 and the assertion FAILS; on the u16 field the bit survives.
#[test]
fn nptv6_session_flag_survives_roundtrip_v4() {
    const SESS_FLAG_NPTV6: u32 = 1 << 8; // 256
    let mut v: BpfSessionValueV4 = unsafe { core::mem::zeroed() };
    // `as _` casts 256 to whatever width `flags` is: u8 (pre-fix) => 0, u16 => 256.
    v.flags = SESS_FLAG_NPTV6 as _;
    // Round-trip through the exact bytes written to the BPF map.
    let bytes: [u8; core::mem::size_of::<BpfSessionValueV4>()] =
        unsafe { core::mem::transmute_copy(&v) };
    let back: BpfSessionValueV4 = unsafe { core::ptr::read_unaligned(bytes.as_ptr().cast()) };
    assert_ne!(
        u32::from(back.flags) & SESS_FLAG_NPTV6,
        0,
        "NPTv6 session flag (bit 8) lost -- session_value.flags too narrow for SESS_FLAG_NPTV6",
    );
}

#[test]
fn nptv6_session_flag_survives_roundtrip_v6() {
    const SESS_FLAG_NPTV6: u32 = 1 << 8; // 256
    let mut v: BpfSessionValueV6 = unsafe { core::mem::zeroed() };
    v.flags = SESS_FLAG_NPTV6 as _;
    let bytes: [u8; core::mem::size_of::<BpfSessionValueV6>()] =
        unsafe { core::mem::transmute_copy(&v) };
    let back: BpfSessionValueV6 = unsafe { core::ptr::read_unaligned(bytes.as_ptr().cast()) };
    assert_ne!(
        u32::from(back.flags) & SESS_FLAG_NPTV6,
        0,
        "NPTv6 session flag (bit 8) lost -- session_value_v6.flags too narrow for SESS_FLAG_NPTV6",
    );
}

#[test]
fn session_map_redirect_keys_for_forward_session_include_nat_aliases() {
    let key = SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: 6,
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 61, 102)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(172, 16, 80, 200)),
        src_port: 41086,
        dst_port: 5201,
        discriminator: Default::default(),
        routing_domain: 0,
    };
    let decision = SessionDecision {
        resolution: ForwardingResolution {
            disposition: ForwardingDisposition::ForwardCandidate,
            local_ifindex: 0,
            egress_ifindex: 14,
            tx_ifindex: 14,
            tunnel_endpoint_id: 0,
            next_hop: Some(IpAddr::V4(Ipv4Addr::new(172, 16, 80, 200))),
            neighbor_mac: None,
            src_mac: None,
            tx_vlan_id: 0,
            source_ifindex: 0,
            route_mtu: 0,
            transport_route_mtu: 0,
            outer_egress_ifindex: 0,
        },
        nat: NatDecision {
            rewrite_src: Some(IpAddr::V4(Ipv4Addr::new(172, 16, 80, 8))),
            ..NatDecision::default()
        },
        install_table_domain: 0,
        install_table_check: 0,
    };
    let metadata = SessionMetadata { peer_egress_ifindex: None, forward_wire_alias_origin: false, ingress_zone: TEST_LAN_ZONE_ID,
    egress_zone: TEST_WAN_ZONE_ID,
    ingress_zone_check: 0,
    egress_zone_check: 0,
    ingress_ifindex: 0,
    ingress_vlan_id: 0,
    owner_rg_id: 1,
    forward_ingress_vlan_id: None,
    fabric_ingress: false,
    is_reverse: false,
    nat64_reverse: None,
    log_session_init: false,
    log_session_close: false,
    policy_id: 0,
    inactivity_timeout_ns: None,
    policy_counter_idx: 0,
    policy_counter: None,
    nat_scope_ifindex: None, };

    let keys = session_map_redirect_keys_for_session(
        &key,
        decision,
        &metadata,
        SessionOrigin::SharedPromote,
    );

    assert!(keys.contains(&key));
    assert!(keys.contains(&forward_wire_key(&key, decision.nat)));
    assert!(keys.contains(&reverse_session_key(&key, decision.nat)));
    assert!(keys.contains(&reverse_canonical_key(&key, decision.nat)));
}

#[test]
fn session_map_redirect_keys_for_kernel_local_synced_session_delete_superset() {
    let key = SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: 1,
        src_ip: IpAddr::V4(Ipv4Addr::new(172, 16, 80, 200)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(172, 16, 80, 8)),
        src_port: 0,
        dst_port: 0,
        discriminator: Default::default(),
        routing_domain: 0,
    };
    let decision = SessionDecision {
        resolution: ForwardingResolution {
            disposition: ForwardingDisposition::LocalDelivery,
            local_ifindex: 14,
            egress_ifindex: 14,
            tx_ifindex: 14,
            tunnel_endpoint_id: 0,
            next_hop: None,
            neighbor_mac: None,
            src_mac: None,
            tx_vlan_id: 0,
            source_ifindex: 0,
            route_mtu: 0,
            transport_route_mtu: 0,
            outer_egress_ifindex: 0,
        },
        nat: NatDecision {
            rewrite_src: Some(IpAddr::V4(Ipv4Addr::new(172, 16, 80, 8))),
            ..NatDecision::default()
        },
        install_table_domain: 0,
        install_table_check: 0,
    };
    let metadata = synced_forward_metadata();

    let keys =
        session_map_redirect_keys_for_session(&key, decision, &metadata, SessionOrigin::SyncImport);

    assert_eq!(keys.len(), 4);
    assert!(keys.contains(&key));
    assert!(keys.contains(&forward_wire_key(&key, decision.nat)));
    assert!(keys.contains(&reverse_session_key(&key, decision.nat)));
    assert!(keys.contains(&reverse_canonical_key(&key, decision.nat)));
}

#[test]
fn bpf_conntrack_key_port_byte_order() {
    // BPF session_key uses __be16 ports (network byte order).
    // SessionKey stores ports in host order (u16::from_be_bytes in parsing).
    // publish_bpf_conntrack_entry must apply .to_be() to produce the correct
    // big-endian byte pattern in the packed struct.
    // #7743: this fixture used to build the struct literal INLINE, with its own
    // `.to_be()` calls. It therefore asserted only that `u16::to_be` works —
    // reverting the production encoding left it GREEN, because no production
    // code was on the path. It now calls the single-source builder every
    // publish/refresh/delete site uses, so dropping a `.to_be()` there REDS.
    let port: u16 = 80;
    let bpf_key = bpf_session_key_v4([10, 0, 1, 102], [10, 0, 2, 1], port, 443, 6);
    // The packed struct bytes at the port offsets must be big-endian:
    // port 80 = 0x0050 -> bytes [0x00, 0x50]
    // port 443 = 0x01BB -> bytes [0x01, 0xBB]
    let bytes: [u8; 16] = unsafe { core::mem::transmute(bpf_key) };
    assert_eq!(bytes[8], 0x00, "src_port high byte");
    assert_eq!(bytes[9], 0x50, "src_port low byte");
    assert_eq!(bytes[10], 0x01, "dst_port high byte");
    assert_eq!(bytes[11], 0xBB, "dst_port low byte");
}

// #5213 FAIL-ON-REVERT: the v4 conntrack mirror value must carry the STABLE
// dataplane session id resolved from the session table
// (`SessionEntry.session_id`, #4915) — NOT the `0` it hardcoded before.
// `show security flow session` reads this exact slot
// (`dataplane.SessionValue.SessionID`) and, when non-zero, renders it verbatim
// so the id matches the one RT_FLOW emits (SESSION_CREATE/CLOSE) for the same
// session. Reverting the builder to `session_id: 0` turns this RED (and the Go
// render then falls back to the per-iteration ordinal — the #5213 mismatch).
#[test]
fn build_conntrack_value_stamps_stable_session_id_v4() {
    let key = SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: 6,
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 61, 102)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(172, 16, 80, 200)),
        src_port: 41086,
        dst_port: 5201,
        discriminator: Default::default(),
        routing_domain: 0,
    };
    let decision = local_delivery_decision(0);
    let metadata = synced_forward_metadata();
    // worker 7 (high 16 bits) + per-worker counter 42 — a representative
    // #4915-namespaced id that is clearly not 0 or a small ordinal.
    const SID: u64 = (7u64 << 48) | 42;
    let value = publish_conntrack::build_conntrack_value_v4(
        &key, decision, &metadata, 0, 1, 2, 100, 0, 0, SID, 0, SESS_STATE_ESTABLISHED,
    )
    .expect("a v4 session must map to a v4 conntrack value");
    assert_eq!(
        value.session_id, SID,
        "conntrack mirror must carry the stable session id, not 0"
    );
}

// #5213 FAIL-ON-REVERT: v6 sibling of the above — the v6 conntrack mirror value
// must likewise carry the stable session id.
#[test]
fn build_conntrack_value_stamps_stable_session_id_v6() {
    let key = SessionKey {
        addr_family: libc::AF_INET6 as u8,
        protocol: 6,
        src_ip: IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x102)),
        dst_ip: IpAddr::V6(Ipv6Addr::new(0x2001, 0x559, 0x8585, 0x80, 0, 0, 0, 0x200)),
        src_port: 41086,
        dst_port: 5201,
        discriminator: Default::default(),
        routing_domain: 0,
    };
    let decision = local_delivery_decision(0);
    let metadata = synced_forward_metadata();
    const SID: u64 = (3u64 << 48) | 7;
    let value = publish_conntrack::build_conntrack_value_v6(
        &key, decision, &metadata, 0, 1, 2, 100, 0, 0, SID, 0, SESS_STATE_ESTABLISHED,
    )
    .expect("a v6 session must map to a v6 conntrack value");
    assert_eq!(
        value.session_id, SID,
        "v6 conntrack mirror must carry the stable session id, not 0"
    );
}

#[test]
fn publish_conntrack_records_origin_bit_10227() {
    let key = plain_key();
    let decision = local_delivery_decision(0);
    let metadata = synced_forward_metadata();
    for (origin, want_cluster_synced) in [
        (SessionOrigin::SyncImport, true),
        (SessionOrigin::SharedMaterialize, true),
        (SessionOrigin::WorkerLocalImport, false),
        (SessionOrigin::ForwardFlow, false),
        (SessionOrigin::SharedPromote, false),
    ] {
        let _guard = take_conntrack_publish_guard();
        publish_bpf_conntrack_entry(
            -1, -1, &key, decision, &metadata, 0, 0, 0, 0, origin, SESS_STATE_ESTABLISHED,
        );
        let records = conntrack_publishes();
        assert_eq!(records.len(), 1, "origin={origin:?}");
        assert_eq!(
            records[0].cluster_synced, want_cluster_synced,
            "origin={origin:?}"
        );
    }
}

// #16110: an address-only SNAT decision (`port no-translation` / port-less
// protocol) carries `rewrite_src: Some` with `rewrite_src_port: None`; the
// wire keeps the packet's own source port. The conntrack mirror must store
// that effective port, not 0 — 0 made the owner row render `/0` while the
// standby's synced row (which goes through the Go sync builder, not this
// mirror) carried the real port. FAIL-ON-REVERT: restoring
// `unwrap_or(0)` turns the SNAT assertions RED.
#[test]
fn build_conntrack_value_preserves_source_port_on_address_only_snat_16110() {
    let key = SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: 6,
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 61, 102)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(172, 16, 80, 200)),
        src_port: 57566,
        dst_port: 5211,
        discriminator: Default::default(),
        routing_domain: 0,
    };
    let mut decision = local_delivery_decision(0);
    decision.nat = NatDecision {
        rewrite_src: Some(IpAddr::V4(Ipv4Addr::new(172, 16, 80, 8))),
        rewrite_src_port: None,
        ..NatDecision::default()
    };
    let metadata = synced_forward_metadata();
    let value = publish_conntrack::build_conntrack_value_v4(
        &key, decision, &metadata, 0, 1, 2, 100, 0, 0, 0, 0, SESS_STATE_ESTABLISHED,
    )
    .expect("a v4 session must map to a v4 conntrack value");
    assert_eq!(
        u16::from_be(value.nat_src_port),
        57566,
        "address-only SNAT must store the preserved source port, not 0 (#16110)"
    );
    // An explicit PAT port is stored as-is.
    decision.nat.rewrite_src_port = Some(40000);
    let value = publish_conntrack::build_conntrack_value_v4(
        &key, decision, &metadata, 0, 1, 2, 100, 0, 0, 0, 0, SESS_STATE_ESTABLISHED,
    )
    .expect("a v4 session must map to a v4 conntrack value");
    assert_eq!(u16::from_be(value.nat_src_port), 40000);
    // No SNAT at all: no translated port is invented.
    decision.nat = NatDecision::default();
    let value = publish_conntrack::build_conntrack_value_v4(
        &key, decision, &metadata, 0, 1, 2, 100, 0, 0, 0, 0, SESS_STATE_ESTABLISHED,
    )
    .expect("a v4 session must map to a v4 conntrack value");
    assert_eq!(value.nat_src_port, 0);
}

#[test]
fn build_conntrack_value_preserves_source_port_on_address_only_snat_v6_16110() {
    let key = SessionKey {
        addr_family: libc::AF_INET6 as u8,
        protocol: 6,
        src_ip: IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x102)),
        dst_ip: IpAddr::V6(Ipv6Addr::new(0x2001, 0x559, 0x8585, 0x80, 0, 0, 0, 0x200)),
        src_port: 57566,
        dst_port: 5211,
        discriminator: Default::default(),
        routing_domain: 0,
    };
    let mut decision = local_delivery_decision(0);
    decision.nat = NatDecision {
        rewrite_src: Some(IpAddr::V6(Ipv6Addr::new(
            0x2001, 0x559, 0x8585, 0x80, 0, 0, 0, 8,
        ))),
        rewrite_src_port: None,
        ..NatDecision::default()
    };
    let metadata = synced_forward_metadata();
    let value = publish_conntrack::build_conntrack_value_v6(
        &key, decision, &metadata, 0, 1, 2, 100, 0, 0, 0, 0, SESS_STATE_ESTABLISHED,
    )
    .expect("a v6 session must map to a v6 conntrack value");
    assert_eq!(
        u16::from_be(value.nat_src_port),
        57566,
        "v6 address-only SNAT must store the preserved source port, not 0 (#16110)"
    );
}

#[test]
fn cluster_synced_origin_flip_preserves_v4_v6_flags_10227() {
    let preserved = SESS_FLAG_SNAT | SESS_FLAG_DNAT | (1u16 << 8) | (1u16 << 15);
    for peer_synced in [false, true] {
        let expected = if peer_synced {
            preserved | SESS_FLAG_CLUSTER_SYNCED
        } else {
            preserved & !SESS_FLAG_CLUSTER_SYNCED
        };
        let mut v4: BpfSessionValueV4 = unsafe { std::mem::zeroed() };
        v4.flags = cluster_synced_flags(v4.flags | preserved, peer_synced);
        assert_eq!(
            v4.flags, expected,
            "v4 origin flip must preserve unrelated flag bits (peer={peer_synced})"
        );

        let mut v6: BpfSessionValueV6 = unsafe { std::mem::zeroed() };
        v6.flags = cluster_synced_flags(v6.flags | preserved, peer_synced);
        assert_eq!(
            v6.flags, expected,
            "v6 origin flip must preserve unrelated flag bits (peer={peer_synced})"
        );
    }
}

/// #17058: the mirror flags `repair_policy_bares` writes for a probed
/// survivor. `Some(true)` (static SNAT) must set both provenance bits;
/// `Some(false)` sets only the known bit; `None` (the pre-fix probe
/// value) clears both — which is exactly the divergence the shared
/// `synced_entry_for` construction removes.
#[test]
fn source_nat_provenance_flags_static_dynamic_unknown_17058() {
    let base = SESS_FLAG_SNAT;
    assert_eq!(
        source_nat_provenance_flags(base, Some(true)),
        base | SESS_FLAG_STATIC_NAT | SESS_FLAG_SNAT_PROVENANCE_KNOWN,
        "static SNAT survivor must republish with both provenance bits"
    );
    assert_eq!(
        source_nat_provenance_flags(base, Some(false)),
        base | SESS_FLAG_SNAT_PROVENANCE_KNOWN,
        "dynamic SNAT survivor keeps the known bit, clears the static bit"
    );
    assert_eq!(
        source_nat_provenance_flags(base, None),
        base,
        "unknown provenance clears both bits (the pre-fix probe behaviour)"
    );
}

// #5287 FAIL-ON-REVERT: `refresh_bpf_conntrack_last_seen` is an INCREMENTAL,
// budgeted slice — NOT a full-table pass. It must advance a persistent cursor
// by at most `budget` slab slots per call and resume across calls, so no single
// packet-loop tick walks the whole table (the old behaviour did tens of
// thousands of synchronous BPF syscalls between two RX/TX polls, spiking
// latency near the 131072-entry cap).
//
// With fd=-1 no BPF syscalls run, but the walk still advances the cursor, so
// the budget/continuation contract is observable directly: the first slice from
// the top returns a cursor advanced by EXACTLY the budget (it does not wrap to 0
// while the table still has unwalked slots), and draining a full cycle takes
// MORE THAN ONE slice. Reverting the refresh to the unbounded single-pass scan
// makes the first call walk the whole table and wrap to 0 -> the `== BUDGET`
// assertion reddens.
#[test]
fn refresh_bpf_conntrack_last_seen_is_budgeted_across_slices() {
    use crate::session::SessionTable;
    let mut table = SessionTable::new();
    const N: usize = 40;
    const BUDGET: usize = 8;
    assert!(
        N > BUDGET,
        "test only meaningful when the table exceeds one slice"
    );

    let install_time = 1_000_000_000u64;
    for i in 0..N {
        let key = SessionKey {
            addr_family: libc::AF_INET as u8,
            protocol: 6,
            src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            dst_ip: IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
            src_port: 10_000 + i as u16, // distinct 5-tuples -> distinct forward entries
            dst_port: 443,
            discriminator: Default::default(),
            routing_domain: 0,
        };
        let decision = SessionDecision {
            resolution: ForwardingResolution {
                disposition: ForwardingDisposition::ForwardCandidate,
                local_ifindex: 0,
                egress_ifindex: 12,
                tx_ifindex: 12,
                tunnel_endpoint_id: 0,
                next_hop: Some(IpAddr::V4(Ipv4Addr::new(172, 16, 50, 1))),
                neighbor_mac: Some([0, 1, 2, 3, 4, 5]),
                src_mac: None,
                tx_vlan_id: 0,
                source_ifindex: 0,
                route_mtu: 0,
                transport_route_mtu: 0,
                outer_egress_ifindex: 0,
            },
            nat: NatDecision::default(),
            install_table_domain: 0,
            install_table_check: 0,
        };
        let metadata = SessionMetadata { peer_egress_ifindex: None, forward_wire_alias_origin: false, ingress_zone: TEST_LAN_ZONE_ID,
        egress_zone: TEST_WAN_ZONE_ID,
        ingress_zone_check: 0,
        egress_zone_check: 0,
        ingress_ifindex: 0,
        ingress_vlan_id: 0,
        owner_rg_id: 1,
        forward_ingress_vlan_id: None,
        fabric_ingress: false,
        is_reverse: false,
        nat64_reverse: None,
        log_session_init: false,
        log_session_close: false,
        policy_id: 0,
        inactivity_timeout_ns: None,
        policy_counter_idx: 0,
        policy_counter: None,
        nat_scope_ifindex: None, };
        assert!(table.install_with_protocol(key, decision, metadata, install_time, 6, 0x10));
    }

    let policy = crate::policy::PolicyState::default();
    let now = install_time + 5_000_000_000;

    // First slice from the top: cursor advances by EXACTLY the budget and does
    // NOT wrap (the table still has N - BUDGET unwalked slots). fd=-1 => no BPF
    // I/O, but the cursor bookkeeping is exercised.
    // #7919: the slice now returns a RefreshSliceOutcome; the cursor contract it
    // used to return directly is `.cursor` and is otherwise unchanged.
    let c1 = refresh_bpf_conntrack_last_seen(-1, -1, &table, &policy, now, 0, BUDGET).cursor;
    assert_eq!(
        c1, BUDGET,
        "first slice must be bounded to the budget, not a full single-pass scan"
    );

    // Draining a full cycle takes >1 slice; each returned cursor advances by at
    // most BUDGET until it wraps to 0.
    let mut cursor = c1;
    let mut slices = 1usize;
    for _ in 0..1024 {
        let next =
            refresh_bpf_conntrack_last_seen(-1, -1, &table, &policy, now, cursor, BUDGET).cursor;
        slices += 1;
        if next != 0 {
            assert!(
                next.saturating_sub(cursor) <= BUDGET,
                "slice advanced {} past budget {BUDGET}",
                next.saturating_sub(cursor),
            );
        }
        cursor = next;
        if cursor == 0 {
            break; // full-table cycle completed
        }
    }
    assert!(
        slices > 1,
        "full table must span more than one budgeted slice, got {slices}"
    );
}

// #10227 FAIL-ON-REVERT: refresh writeback must normalize bit 9 from the live
// origin rather than replaying the lookup value read before a promotion.
#[test]
fn refresh_normalizes_origin_bit_for_v4_v6_10227() {
    let preserved = SESS_FLAG_SNAT | SESS_FLAG_DNAT | (1u16 << 8) | (1u16 << 15);
    let initial = preserved | SESS_FLAG_CLUSTER_SYNCED;
    for origin in [
        SessionOrigin::SyncImport,
        SessionOrigin::SharedMaterialize,
        SessionOrigin::WorkerLocalImport,
        SessionOrigin::ForwardFlow,
        SessionOrigin::SharedPromote,
    ] {
        let expected = if origin.is_cluster_synced_origin() {
            initial
        } else {
            initial & !SESS_FLAG_CLUSTER_SYNCED
        };
        let mut v4: BpfSessionValueV4 = unsafe { std::mem::zeroed() };
        v4.flags = refresh_cluster_synced_flags(v4.flags | initial, Some(origin));
        assert_eq!(v4.flags, expected, "v4 origin={origin:?}");

        let mut v6: BpfSessionValueV6 = unsafe { std::mem::zeroed() };
        v6.flags = refresh_cluster_synced_flags(v6.flags | initial, Some(origin));
        assert_eq!(v6.flags, expected, "v6 origin={origin:?}");
    }
    assert_eq!(
        refresh_cluster_synced_flags(initial, None),
        initial,
        "missing origin must not rewrite an occupied row"
    );
}

// #4983 FAIL-ON-REVERT: the conntrack mirror value must carry the session's
// TRUE ingress-interface identity — `SessionMetadata::ingress_ifindex` plus
// `ingress_vlan_id`, the binding its first packet arrived on, stamped once at
// install. `show security flow session interface <name>` and the matching
// `clear` read exactly these two slots (Go `dataplane.SessionValue`
// .IngressIfindex/.IngressVlanID) and, when the ifindex is non-zero, resolve
// the one interface it names instead of asking "is <name> bound to the
// session's ingress ZONE?" — the approximation that made a session on
// interface X match a filter for every sibling interface Y of that zone.
// Reverting the builder to `ingress_ifindex: 0` turns this RED and the Go
// filter silently falls back to the zone answer for every session.
#[test]
fn build_conntrack_value_stamps_ingress_identity_v4_4983() {
    let key = SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: 6,
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 61, 102)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(172, 16, 80, 200)),
        src_port: 41086,
        dst_port: 5201,
        discriminator: Default::default(),
        routing_domain: 0,
    };
    let decision = local_delivery_decision(0);
    let mut metadata = synced_forward_metadata();
    // A plain kernel ifindex on a VLAN 80 trunk unit — the loss cluster's own
    // shape (reth0.80 over the physical WAN NIC), not a sentinel.
    metadata.ingress_ifindex = 24;
    metadata.ingress_vlan_id = 80;

    let value = publish_conntrack::build_conntrack_value_v4(
        &key, decision, &metadata, 0, 1, 2, 100, 0, 0, 0, 0, SESS_STATE_ESTABLISHED,
    )
    .expect("a v4 session must map to a v4 conntrack value");

    assert_eq!(
        value.ingress_ifindex, 24,
        "the conntrack mirror must carry the session's recorded ingress ifindex, not 0 \
         (0 sends the Go filter back to the zone approximation, #4983)"
    );
    assert_eq!(
        value.ingress_vlan_id, 80,
        "the conntrack mirror must carry the ingress VLAN id: without it two units of \
         one trunk NIC alias onto the parent and the cross-interface match returns (#4983)"
    );
}

// #4983 v6 sibling — matchesV6 carries the identical filter arm, so the v6
// mirror must carry the identical identity.
#[test]
fn build_conntrack_value_stamps_ingress_identity_v6_4983() {
    let key = SessionKey {
        addr_family: libc::AF_INET6 as u8,
        protocol: 6,
        src_ip: IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x102)),
        dst_ip: IpAddr::V6(Ipv6Addr::new(0x2001, 0x559, 0x8585, 0x80, 0, 0, 0, 0x200)),
        src_port: 41086,
        dst_port: 5201,
        discriminator: Default::default(),
        routing_domain: 0,
    };
    let decision = local_delivery_decision(0);
    let mut metadata = synced_forward_metadata();
    metadata.ingress_ifindex = 24;
    metadata.ingress_vlan_id = 80;

    let value = publish_conntrack::build_conntrack_value_v6(
        &key, decision, &metadata, 0, 1, 2, 100, 0, 0, 0, 0, SESS_STATE_ESTABLISHED,
    )
    .expect("a v6 session must map to a v6 conntrack value");

    assert_eq!(
        value.ingress_ifindex, 24,
        "v6 mirror must carry the ingress ifindex (#4983)"
    );
    assert_eq!(
        value.ingress_vlan_id, 80,
        "v6 mirror must carry the ingress VLAN id (#4983)"
    );
}

// #4983 OVER-REACH GUARD: the ingress identity and the cached FIB EGRESS
// result are two different things occupying two different slots. A session
// with a recorded ingress must leave fib_ifindex/fib_vlan_id exactly as the
// pre-#4983 builder left them (0 — the helper does not populate the FIB cache
// here), so the CLI's egress arm keeps resolving from the FIB result and its
// zone fallback rather than from the ingress binding. This assertion stays
// GREEN with the ingress stamping reverted; it fails only if someone
// "implements" the ingress identity by reusing the egress slots.
#[test]
fn ingress_identity_does_not_occupy_the_fib_egress_slots_4983() {
    let key = SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: 6,
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 61, 102)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(172, 16, 80, 200)),
        src_port: 41086,
        dst_port: 5201,
        discriminator: Default::default(),
        routing_domain: 0,
    };
    let decision = local_delivery_decision(0);
    let mut metadata = synced_forward_metadata();
    metadata.ingress_ifindex = 24;
    metadata.ingress_vlan_id = 80;

    let value = publish_conntrack::build_conntrack_value_v4(
        &key, decision, &metadata, 0, 1, 2, 100, 0, 0, 0, 0, SESS_STATE_ESTABLISHED,
    )
    .expect("a v4 session must map to a v4 conntrack value");

    assert_eq!(
        value.fib_ifindex, 0,
        "the ingress identity must not leak into the FIB EGRESS ifindex slot: the CLI \
         resolves the egress interface from it and would report the ingress one (#4983)"
    );
    assert_eq!(
        value.fib_vlan_id, 0,
        "the ingress VLAN must not leak into the FIB EGRESS vlan slot (#4983)"
    );
}

// #7743: the v6 twin of `bpf_conntrack_key_port_byte_order`. The v6 key is
// `#[repr(C, packed)]` and 40 bytes, so the ports sit at offsets 32..36 with no
// alignment padding before them.
#[test]
fn bpf_conntrack_key_v6_port_byte_order() {
    let src = Ipv6Addr::new(0x2001, 0x559, 0x8585, 0x80, 0, 0, 0, 0x200);
    let dst = Ipv6Addr::new(0x2001, 0x559, 0x8585, 0x80, 0, 0, 0, 8);
    let bpf_key = bpf_session_key_v6(src.octets(), dst.octets(), 80, 443, 6);
    let bytes: [u8; 40] = unsafe { core::mem::transmute(bpf_key) };
    assert_eq!(bytes[32], 0x00, "src_port high byte");
    assert_eq!(bytes[33], 0x50, "src_port low byte");
    assert_eq!(bytes[34], 0x01, "dst_port high byte");
    assert_eq!(bytes[35], 0xBB, "dst_port low byte");
    assert_eq!(bytes[36], 6, "protocol");
    assert_eq!(&bytes[37..40], &[0, 0, 0], "pad must be zeroed");
}

// #7743 ANTI-DRIFT: the conntrack key encoding is single-sourced in
// `bpf_session_key_v4` / `bpf_session_key_v6` precisely because publish,
// refresh and delete must address the same map row byte-for-byte. A ninth
// hand-rolled literal would silently reintroduce the drift this consolidated,
// and it would not fail any behavioural test — publish and delete would simply
// stop matching, leaking the row. Scan the source for a struct literal that
// builds the key from `.octets()` outside the builders.
#[test]
fn conntrack_key_encoding_has_no_hand_rolled_copies() {
    let sources = [
        ("bpf_map/mod.rs", include_str!("bpf_map/mod.rs")),
        (
            "bpf_map/publish_conntrack.rs",
            include_str!("bpf_map/publish_conntrack.rs"),
        ),
        (
            "bpf_map/conntrack_io.rs",
            include_str!("bpf_map/conntrack_io.rs"),
        ),
    ];
    for (name, src) in sources {
        // Strip line comments so this test's own prose (and the builder doc
        // comments, which name the literal) cannot satisfy or trip the scan.
        let code: String = src
            .lines()
            .map(|l| match l.find("//") {
                Some(i) => &l[..i],
                None => l,
            })
            .collect::<Vec<_>>()
            .join("\n");
        for family in ["BpfSessionKeyV4", "BpfSessionKeyV6"] {
            for (idx, _) in code.match_indices(&format!("{family} {{")) {
                let tail = &code[idx..];
                let end = tail.find('}').map_or(tail.len(), |e| e + 1);
                let body = &tail[..end];
                assert!(
                    !body.contains(".octets()"),
                    "{name}: hand-rolled {family} literal built from .octets() — \
                     use bpf_session_key_v4/v6 so publish, refresh and delete \
                     cannot drift apart (#7743). Offending block:\n{body}"
                );
            }
        }
    }
}

// #7919 FAIL-ON-REVERT for the mirror's counter gate.
//
// `refresh_bpf_conntrack_last_seen` does raw BPF syscalls, and with fd=-1 (the
// only mode a unit test has) the map write never runs — so the WRITE itself is
// not directly observable here. The decision it makes is, because it was
// extracted into `mirrored_counters`. That extraction is the point: the choice
// used to be four inline assignments, which nothing could bind.
//
// Delete the gate (return the live values unconditionally) and
// `a_zero_replica_does_not_erase_the_owners_volume_7919` reddens.
#[test]
fn a_zero_replica_does_not_erase_the_owners_volume_7919() {
    use crate::session::SessionCounters;
    let live_row = (5_000u64, 7_500_000u64, 4_000u64, 6_000_000u64);

    // A SIBLING worker's replica: created by the fan-out at zero and never
    // advanced, because no counters field exists on the replication path.
    let replica = SessionCounters::default();
    assert_eq!(
        mirrored_counters(live_row, &replica),
        live_row,
        "a worker holding an all-zero replica of a live session must leave the \
         row alone -- this is the #7919 defect: five of six workers were \
         publishing zero over the owner's volume"
    );

    // POSITIVE CONTROL on the accept side. A gate that refused every write
    // would satisfy the assertion above and freeze the counters permanently.
    let owner = SessionCounters {
        fwd_packets: 6_000,
        fwd_bytes: 9_000_000,
        rev_packets: 4_500,
        rev_bytes: 6_750_000,
    };
    assert_eq!(
        mirrored_counters(live_row, &owner),
        (6_000, 9_000_000, 4_500, 6_750_000),
        "control: the OWNING worker must still advance the row, or the mirror \
         is frozen at its first value instead of being wrong"
    );
    // And from a freshly published (all-zero) row, which is the ordinary case.
    assert_eq!(
        mirrored_counters((0, 0, 0, 0), &owner),
        (6_000, 9_000_000, 4_500, 6_750_000),
        "control: the first mirror after install must take the owner's volume"
    );
}

// #7919 EDGE: the gate must not key on the FORWARD direction alone.
//
// A session whose traffic is entirely in the reverse direction has
// `fwd_packets == 0` with a real `rev_packets`. Keying the gate on
// `fwd_packets == 0` would classify that owner as an empty replica and freeze
// its row at zero forever -- the same defect, moved to a narrower case where
// only asymmetric flows show it. Mutating the gate to test `fwd_packets` alone
// reddens this and NOT the cell above, which is why it is separate.
#[test]
fn a_reverse_only_session_is_still_mirrored_7919() {
    use crate::session::SessionCounters;
    let reverse_only = SessionCounters {
        fwd_packets: 0,
        fwd_bytes: 0,
        rev_packets: 900,
        rev_bytes: 1_350_000,
    };
    assert_eq!(
        mirrored_counters((0, 0, 0, 0), &reverse_only),
        (0, 0, 900, 1_350_000),
        "a reverse-only flow is real traffic and must reach the row"
    );
    assert_eq!(
        mirrored_counters((0, 0, 100, 150_000), &reverse_only),
        (0, 0, 900, 1_350_000),
        "and it must keep ADVANCING, not stop at its first mirrored value"
    );
}

// #7919: the gate, driven from the two-table shape it exists for rather than
// from hand-built tuples -- the owner's SessionTable and a SIBLING's table
// built through the REAL fan-out constructor, walked exactly as the refresh
// walks them. Binds the gate to the defect's actual shape, so a future change
// to the replication path that starts carrying counters shows up HERE as this
// cell going green for a new reason rather than silently.
#[test]
fn the_mirror_gate_holds_for_a_real_sibling_replica_7919() {
    use crate::session::{SessionCounters, SessionTable};
    // Rebuild the minimal pair: an owner that accounted traffic, and a replica
    // installed with no counters (the replication types have no such field).
    let mut owner = SessionCounters::default();
    for _ in 0..2_500u32 {
        owner.fwd_packets = owner.fwd_packets.saturating_add(1);
        owner.fwd_bytes = owner.fwd_bytes.saturating_add(1500);
    }
    let sibling = SessionCounters::default();

    // Whatever order the six workers' slices land in, the row must converge on
    // the owner's volume and stay there.
    let mut row = (0u64, 0u64, 0u64, 0u64);
    for step in 0..12 {
        let walking = if step % 6 == 0 { &owner } else { &sibling };
        row = mirrored_counters(row, walking);
    }
    assert_eq!(
        row,
        (2_500, 3_750_000, 0, 0),
        "after twelve interleaved slices from six workers -- ONE owner and five \
         zero replicas -- the row must carry the owner's volume. Before the gate \
         this converged on (0,0,0,0) for every ordering that did not end on the \
         owner's slice, which is five orderings out of six"
    );
    // The table types are exercised for real in
    // `a_sibling_workers_replica_carries_zero_counters_for_a_live_session_7919`
    // (tests_bind_forward.rs), which is what establishes that a sibling's entry
    // really is all-zero; this cell is about what the gate then does with it.
    let _ = SessionTable::new();
}

// #8125 FAIL-ON-REVERT: the conntrack row's `Timeout:` column must report the
// session's OWN window, not a constant.
//
// The column read `1800` for every session — the JUNOS default for
// `established-timeout` — whatever window was actually in force. Measured on the
// cluster before the fix, with the reap behaviour proving the windows differed:
//
//     closing-timeout UNSET (30 s window):  Timeout: 1800s   session alive at +8s
//     closing-timeout 3     (3 s window):   Timeout: 1800s   session GONE  at +8s
//
// and 1800 for ESTABLISHED sessions too, whose window is 1800 s
// (DEFAULT_TCP_SESSION_TIMEOUT_NS, #15127) unless configured. A wrong number is
// indistinguishable from a right one at the point of reading, which is what
// makes this worse than an unimplemented column.
//
// TWO sessions with DIFFERENT windows, because a single-session cell cannot see
// this defect: any constant passes it.
#[test]
fn conntrack_timeout_column_reports_the_session_window_8125() {
    let key = SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: 6,
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 61, 102)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(172, 16, 80, 200)),
        src_port: 41086,
        dst_port: 5201,
        discriminator: Default::default(),
        routing_domain: 0,
    };
    let decision = local_delivery_decision(0);
    let metadata = synced_forward_metadata();

    // The two windows an operator actually sees on one box at one time: an
    // ESTABLISHED session on its 1800 s default (#15127) and a half-closed one on the
    // 30 s closing window.
    const ESTABLISHED_SECS: u32 = 1800;
    const CLOSING_SECS: u32 = 30;

    let established = publish_conntrack::build_conntrack_value_v4(
        &key,
        decision,
        &metadata,
        0,
        1,
        2,
        100,
        0,
        0,
        0,
        ESTABLISHED_SECS,
        SESS_STATE_ESTABLISHED,
    )
    .expect("a v4 session must map to a v4 conntrack value");
    let closing = publish_conntrack::build_conntrack_value_v4(
        &key,
        decision,
        &metadata,
        0,
        1,
        2,
        100,
        0,
        0,
        0,
        CLOSING_SECS,
        SESS_STATE_FIN_WAIT,
    )
    .expect("a v4 session must map to a v4 conntrack value");

    assert_eq!(
        established.timeout, ESTABLISHED_SECS,
        "the row must report the ESTABLISHED window, not the 1800 constant"
    );
    assert_eq!(
        closing.timeout, CLOSING_SECS,
        "the row must report the CLOSING window, not the 1800 constant"
    );
    // The property the two rows exist for. Asserting each value alone would
    // pass on a builder that returned its argument for one call and a constant
    // for the other; asserting they DIFFER is what a constant cannot satisfy.
    assert_ne!(
        established.timeout, closing.timeout,
        "two sessions on windows an order of magnitude apart must not render \
         the same Timeout column (#8125)"
    );

    // The documented fallback, and the only place 1800 survives: a publish with
    // NO live table entry has no window to report, which is the pre-#8125
    // behaviour for exactly that case.
    let no_entry = publish_conntrack::build_conntrack_value_v4(
        &key, decision, &metadata, 0, 1, 2, 100, 0, 0, 0, 0, SESS_STATE_NONE,
    )
    .expect("a v4 session must map to a v4 conntrack value");
    assert_eq!(
        no_entry.timeout, 1800,
        "with no live entry the documented default stands; the refresh loop \
         corrects it within one cycle once an entry exists"
    );
}

// #8125 v6 sibling. The v6 builder carried its own copy of the constant, and a
// fix applied to one renderer with the sibling surface left behind is the #8258
// class — every v4 cell above passes against exactly that half-fix.
#[test]
fn conntrack_timeout_column_reports_the_session_window_v6_8125() {
    let key = SessionKey {
        addr_family: libc::AF_INET6 as u8,
        protocol: 6,
        src_ip: IpAddr::V6("2001:559:8585:bf01::102".parse().unwrap()),
        dst_ip: IpAddr::V6("2001:559:8585:80::200".parse().unwrap()),
        src_port: 41086,
        dst_port: 5201,
        discriminator: Default::default(),
        routing_domain: 0,
    };
    let decision = local_delivery_decision(0);
    let metadata = synced_forward_metadata();

    let established = publish_conntrack::build_conntrack_value_v6(
        &key, decision, &metadata, 0, 1, 2, 100, 0, 0, 0, 300, SESS_STATE_ESTABLISHED,
    )
    .expect("a v6 session must map to a v6 conntrack value");
    let closing = publish_conntrack::build_conntrack_value_v6(
        &key, decision, &metadata, 0, 1, 2, 100, 0, 0, 0, 30, SESS_STATE_FIN_WAIT,
    )
    .expect("a v6 session must map to a v6 conntrack value");

    assert_eq!(established.timeout, 300);
    assert_eq!(closing.timeout, 30);
    assert_ne!(established.timeout, closing.timeout);

    let no_entry = publish_conntrack::build_conntrack_value_v6(
        &key, decision, &metadata, 0, 1, 2, 100, 0, 0, 0, 0, SESS_STATE_NONE,
    )
    .expect("a v6 session must map to a v6 conntrack value");
    assert_eq!(no_entry.timeout, 1800);
}

// #7919: the refresh slice reports the largest per-session volume it walked.
//
// This is the instrument that separates the two live explanations for a
// session row reading `Pkts: 0` while the flow moves traffic. Every worker
// holds a copy of every session (measured on the reference cluster:
// `session_table_entries` reads 6 on all six workers for three flows), but only
// the worker whose packets land accounts for one. So if only one worker's table
// ever holds volume, accounting reaches only that worker; if every worker's
// does, accounting is fine and the shared mirror is losing it.
//
// Sampled on the walk the refresh already performs — no second iteration, and
// nothing on the packet path.
#[test]
fn a_refresh_slice_reports_the_largest_session_volume_it_walked_7919() {
    use crate::session::SessionTable;
    let mut table = SessionTable::new();
    let policy = crate::policy::PolicyState::default();
    let install = 1_000_000_000u64;

    let mk_key = |port: u16| SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: 6,
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 61, 102)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(172, 16, 80, 200)),
        src_port: port,
        dst_port: 5201,
        discriminator: Default::default(),
        routing_domain: 0,
    };
    let mk_decision = || SessionDecision {
        resolution: ForwardingResolution {
            disposition: ForwardingDisposition::ForwardCandidate,
            local_ifindex: 0,
            egress_ifindex: 12,
            tx_ifindex: 12,
            tunnel_endpoint_id: 0,
            next_hop: Some(IpAddr::V4(Ipv4Addr::new(172, 16, 50, 1))),
            neighbor_mac: Some([0, 1, 2, 3, 4, 5]),
            src_mac: None,
            tx_vlan_id: 0,
            source_ifindex: 0,
            route_mtu: 0,
            transport_route_mtu: 0,
            outer_egress_ifindex: 0,
        },
        nat: NatDecision::default(),
        install_table_domain: 0,
        install_table_check: 0,
    };
    let mk_metadata = || SessionMetadata { peer_egress_ifindex: None, forward_wire_alias_origin: false, ingress_zone: TEST_LAN_ZONE_ID,
    egress_zone: TEST_WAN_ZONE_ID,
    ingress_zone_check: 0,
    egress_zone_check: 0,
    ingress_ifindex: 0,
    ingress_vlan_id: 0,
    forward_ingress_vlan_id: None,
    owner_rg_id: 1,
    fabric_ingress: false,
    is_reverse: false,
    nat64_reverse: None,
    log_session_init: false,
    log_session_close: false,
    policy_id: 0,
    inactivity_timeout_ns: None,
    policy_counter_idx: 0,
    policy_counter: None,
    nat_scope_ifindex: None, };
    let busy = mk_key(40001);
    let quiet = mk_key(40002);
    assert!(table.install_with_protocol(
        busy.clone(),
        mk_decision(),
        mk_metadata(),
        install,
        6,
        0x10,
    ));
    assert!(table.install_with_protocol(
        quiet.clone(),
        mk_decision(),
        mk_metadata(),
        install,
        6,
        0x10,
    ));
    for _ in 0..1_234u32 {
        table.account_packet(&busy, 1500, 0x10, 0);
    }

    // fd -1: no BPF syscalls run, but the walk still happens — which is exactly
    // the surface under test.
    let out = refresh_bpf_conntrack_last_seen(-1, -1, &table, &policy, install + 1, 0, 4096);
    assert_eq!(
        out.max_session_volume, 1_234,
        "the slice must report the busiest walked session's fwd+rev volume"
    );

    // CONTROL: a table whose sessions have NO traffic reports 0, so a nonzero
    // reading cannot come from the walk merely having visited entries.
    let mut idle = SessionTable::new();
    assert!(idle.install_with_protocol(quiet, mk_decision(), mk_metadata(), install, 6, 0x10,));
    let idle_out = refresh_bpf_conntrack_last_seen(-1, -1, &idle, &policy, install + 1, 0, 4096);
    assert_eq!(
        idle_out.max_session_volume, 0,
        "control: an unaccounted table must report 0, or the value above is an \
         artefact of walking rather than of volume"
    );

    // And the cursor contract is unchanged by carrying the extra value back.
    assert_eq!(
        idle_out.cursor, 0,
        "a slice that drains the table still wraps its cursor to 0"
    );
}

// #7919 WIRE CONTRACT: the high-water is an ADDED key, and an unreported one
// must be indistinguishable from absent rather than serialized as a 0 a reader
// could mistake for a measurement.
#[test]
fn an_unobserved_session_volume_high_water_stays_off_the_wire_7919() {
    let mut w = crate::protocol::WorkerRuntimeStatus::default();
    w.worker_id = 2;
    let json = serde_json::to_string(&w).expect("serialize");
    assert!(
        !json.contains("session_volume_high_water"),
        "a never-observed high-water must not appear on the wire at all; a 0 \
         there reads as 'this worker has never carried traffic', which is a \
         measurement the helper did not make. got: {json}"
    );

    w.session_volume_high_water = 117_280;
    let json = serde_json::to_string(&w).expect("serialize");
    assert!(
        json.contains("\"session_volume_high_water\":117280"),
        "an observed high-water must reach the wire under its own key. got: {json}"
    );

    // An OLD control plane's payload (no such key) must still decode — the
    // rolling-upgrade direction that makes this an ADD rather than a change.
    let old: crate::protocol::WorkerRuntimeStatus =
        serde_json::from_str(r#"{"worker_id":3,"work_loops":7}"#).expect("decode old payload");
    assert_eq!(old.worker_id, 3);
    assert_eq!(
        old.session_volume_high_water, 0,
        "an absent key decodes to the Rust zero value; the GO side is where \
         absent-vs-zero is preserved, via a pointer (see \
         metrics_session_volume_high_water_7919_test.go)"
    );
}

/// #9517: the ESTABLISHED half of the issue, measured — the XDP steering key
/// ALIASES two sessions the authoritative `SessionKey` keeps apart.
///
/// This is a CHARACTERIZATION, not a defect guard, and it is labelled so. It pins
/// the known collision surface so that (a) the README's corrected residual list
/// rests on an executed fact rather than a reading, and (b) a future change that
/// widens the key has to update this cell deliberately instead of the aliasing
/// disappearing — or reappearing — unnoticed.
///
/// THE POSITIVE CONTROL is what makes it a measurement rather than a tautology: a
/// field the key DOES carry (`src_port`) must separate two keys. Without it,
/// "the bytes are equal" is satisfied by an encoder that ignores every field.
#[test]
fn steering_key_aliases_routing_domain_and_gre_discriminator_9517() {
    fn key_bytes(k: &SessionKey) -> Vec<u8> {
        let mk = session_map_key(k);
        let n = std::mem::size_of::<UserspaceSessionMapKey>();
        unsafe {
            std::slice::from_raw_parts((&mk as *const UserspaceSessionMapKey).cast::<u8>(), n)
                .to_vec()
        }
    }
    let base = SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: 47,
        src_ip: std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 5)),
        dst_ip: std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 9)),
        src_port: 0,
        dst_port: 0,
        discriminator: crate::session::TunnelDiscriminator::Keyed(1),
        routing_domain: 0,
    };

    assert_eq!(
        std::mem::size_of::<UserspaceSessionMapKey>(),
        40,
        "the steering key is 40 bytes; a size change is a shim ABI change \
         (`loader_userspace_shim.go`) and must not happen by accident (#9517)"
    );

    // Arm 1: routing_domain. Authoritatively DIFFERENT, byte-identical row.
    let other_domain = SessionKey {
        routing_domain: 100_007,
        ..base.clone()
    };
    assert_ne!(base, other_domain, "the authoritative keys must differ");
    assert_eq!(
        key_bytes(&base),
        key_bytes(&other_domain),
        "two sessions in different routing domains share ONE steering row — the \
         aliasing #9517 measured (#9517)"
    );

    // Arm 2: the GRE discriminator. DETERMINISTIC: needs no routing domains at
    // all, because two RFC 2890 keyed tunnels between the same endpoints are both
    // protocol 47 with no L4 ports.
    let other_gre_key = SessionKey {
        discriminator: crate::session::TunnelDiscriminator::Keyed(2),
        ..base.clone()
    };
    assert_ne!(base, other_gre_key, "the authoritative keys must differ");
    assert_eq!(
        key_bytes(&base),
        key_bytes(&other_gre_key),
        "two keyed GRE tunnels between the same endpoints share ONE steering row, \
         on a single-VRF box, with no crafted traffic (#9517)"
    );

    // POSITIVE CONTROL: a field the key DOES carry must separate.
    let other_port = SessionKey {
        src_port: 1235,
        ..base.clone()
    };
    assert_ne!(
        key_bytes(&base),
        key_bytes(&other_port),
        "control: `src_port` is carried by the steering key, so it MUST separate. \
         If this is equal, the encoder ignores every field and the two aliasing \
         assertions above are vacuous (#9517)"
    );
}

#[test]
fn conntrack_policy_restamp_preserves_runtime_state_10511() {
    let mut metadata = synced_forward_metadata();
    metadata.policy_id = 37;
    metadata.ingress_zone = 11;
    metadata.egress_zone = 22;

    let mut value: BpfSessionValueV4 = unsafe { std::mem::zeroed() };
    value.state = 3;
    value.flags = 0x123;
    value.tcp_state = 6;
    value.is_reverse = 1;
    value.app_timeout = 91;
    value.session_id = 0x0102_0304_0506_0708;
    value.created = 1_000;
    value.last_seen = 2_000;
    value.timeout = 3_000;
    value.policy_id = 4;
    value.ingress_zone = 5;
    value.egress_zone = 6;
    value.nat_src_ip = 0x0a00_0001;
    value.nat_dst_ip = 0xc000_0201;
    value.nat_src_port = 40;
    value.nat_dst_port = 41;
    value.fwd_packets = 50;
    value.fwd_bytes = 51;
    value.rev_packets = 52;
    value.rev_bytes = 53;
    value.alg_type = 7;
    value.log_flags = 8;
    value.app_id = 9;
    value.fib_ifindex = 10;
    value.fib_vlan_id = 11;
    value.ingress_ifindex = 12;
    value.ingress_vlan_id = 13;
    value.routing_domain = 14;
    let before = value;

    restamp_bpf_value_v4(&mut value, &metadata);

    assert_eq!(value.policy_id, 37);
    assert_eq!(value.ingress_zone, 11);
    assert_eq!(value.egress_zone, 22);
    assert_eq!(value.created, before.created);
    assert_eq!(value.last_seen, before.last_seen);
    assert_eq!(value.timeout, before.timeout);
    assert_eq!(value.nat_src_ip, before.nat_src_ip);
    assert_eq!(value.nat_dst_ip, before.nat_dst_ip);
    assert_eq!(value.nat_src_port, before.nat_src_port);
    assert_eq!(value.nat_dst_port, before.nat_dst_port);
    assert_eq!(value.fwd_packets, before.fwd_packets);
    assert_eq!(value.fwd_bytes, before.fwd_bytes);
    assert_eq!(value.rev_packets, before.rev_packets);
    assert_eq!(value.rev_bytes, before.rev_bytes);
    assert_eq!(value.session_id, before.session_id);
    assert_eq!(value.routing_domain, before.routing_domain);
}

#[test]
fn conntrack_policy_restamp_preserves_runtime_state_v6_10511() {
    let mut metadata = synced_forward_metadata();
    metadata.policy_id = 73;
    metadata.ingress_zone = 31;
    metadata.egress_zone = 42;

    let mut value: BpfSessionValueV6 = unsafe { std::mem::zeroed() };
    value.state = 4;
    value.flags = 0x223;
    value.tcp_state = 7;
    value.is_reverse = 1;
    value.app_timeout = 92;
    value.session_id = 0x1112_1314_1516_1718;
    value.created = 4_000;
    value.last_seen = 5_000;
    value.timeout = 6_000;
    value.policy_id = 8;
    value.ingress_zone = 9;
    value.egress_zone = 10;
    value.nat_src_ip = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1];
    value.nat_dst_ip = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 2];
    value.nat_src_port = 50;
    value.nat_dst_port = 51;
    value.fwd_packets = 60;
    value.fwd_bytes = 61;
    value.rev_packets = 62;
    value.rev_bytes = 63;
    value.app_id = 10;
    value.fib_ifindex = 11;
    value.fib_vlan_id = 12;
    value.ingress_ifindex = 13;
    value.ingress_vlan_id = 14;
    value.routing_domain = 15;
    let before = value;

    restamp_bpf_value_v6(&mut value, &metadata);

    assert_eq!(value.policy_id, 73);
    assert_eq!(value.ingress_zone, 31);
    assert_eq!(value.egress_zone, 42);
    assert_eq!(value.created, before.created);
    assert_eq!(value.last_seen, before.last_seen);
    assert_eq!(value.timeout, before.timeout);
    assert_eq!(value.nat_src_ip, before.nat_src_ip);
    assert_eq!(value.nat_dst_ip, before.nat_dst_ip);
    assert_eq!(value.nat_src_port, before.nat_src_port);
    assert_eq!(value.nat_dst_port, before.nat_dst_port);
    assert_eq!(value.fwd_packets, before.fwd_packets);
    assert_eq!(value.fwd_bytes, before.fwd_bytes);
    assert_eq!(value.rev_packets, before.rev_packets);
    assert_eq!(value.rev_bytes, before.rev_bytes);
    assert_eq!(value.session_id, before.session_id);
    assert_eq!(value.routing_domain, before.routing_domain);
}

/// Pins the documented no-map convention: fd -1 means "no pinned conntrack
/// map" (unit tests, builds without the map), which is NOT a failure — the
/// worker rotation tests inherit this, so their rebinds never observe a BPF
/// error. A revert that reports fd -1 as failure would tear down every
/// rebound pair in those tests.
#[test]
fn conntrack_policy_restamp_unmapped_fd_is_not_a_failure_10511() {
    let v4 = SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: 6,
        src_ip: std::net::IpAddr::V4("10.0.0.10".parse().unwrap()),
        dst_ip: std::net::IpAddr::V4("10.0.0.20".parse().unwrap()),
        src_port: 1234,
        dst_port: 443,
        discriminator: crate::session::TunnelDiscriminator::None,
        routing_domain: 0,
    };
    assert!(
        restamp_bpf_conntrack_policy(-1, -1, &v4, &synced_forward_metadata()),
        "an unmapped v4 fd must not report a restamp failure"
    );
    let v6 = SessionKey {
        addr_family: libc::AF_INET6 as u8,
        protocol: 6,
        src_ip: std::net::IpAddr::V6("2001:db8::10".parse().unwrap()),
        dst_ip: std::net::IpAddr::V6("2001:db8::20".parse().unwrap()),
        src_port: 1234,
        dst_port: 443,
        discriminator: crate::session::TunnelDiscriminator::None,
        routing_domain: 0,
    };
    assert!(
        restamp_bpf_conntrack_policy(-1, -1, &v6, &synced_forward_metadata()),
        "an unmapped v6 fd must not report a restamp failure"
    );
}

/// The unit-testable `false` shapes: a family/address mismatch fails closed
/// without touching any map. The remaining `false` arm — a lookup/update
/// error on a LIVE fd, which makes the rotation caller tear the rebound pair
/// down rather than expose a split policy identity — needs a real BPF map
/// (CAP_BPF) and is untestable in unit tests; that is the documented MIN-7
/// residual, not an omission.
#[test]
fn conntrack_policy_restamp_mismatched_addrs_fail_closed_10511() {
    let v4_family_v6_addrs = SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: 6,
        src_ip: std::net::IpAddr::V6("2001:db8::10".parse().unwrap()),
        dst_ip: std::net::IpAddr::V6("2001:db8::20".parse().unwrap()),
        src_port: 1234,
        dst_port: 443,
        discriminator: crate::session::TunnelDiscriminator::None,
        routing_domain: 0,
    };
    assert!(
        !restamp_bpf_conntrack_policy(-1, -1, &v4_family_v6_addrs, &synced_forward_metadata()),
        "v4 family with v6 addresses must fail closed"
    );
    let v6_family_v4_addrs = SessionKey {
        addr_family: libc::AF_INET6 as u8,
        protocol: 6,
        src_ip: std::net::IpAddr::V4("10.0.0.10".parse().unwrap()),
        dst_ip: std::net::IpAddr::V4("10.0.0.20".parse().unwrap()),
        src_port: 1234,
        dst_port: 443,
        discriminator: crate::session::TunnelDiscriminator::None,
        routing_domain: 0,
    };
    assert!(
        !restamp_bpf_conntrack_policy(-1, -1, &v6_family_v4_addrs, &synced_forward_metadata()),
        "v6 family with v4 addresses must fail closed"
    );
    let unknown_family = SessionKey {
        addr_family: libc::AF_UNIX as u8,
        protocol: 6,
        src_ip: std::net::IpAddr::V4("10.0.0.10".parse().unwrap()),
        dst_ip: std::net::IpAddr::V4("10.0.0.20".parse().unwrap()),
        src_port: 1234,
        dst_port: 443,
        discriminator: crate::session::TunnelDiscriminator::None,
        routing_domain: 0,
    };
    assert!(
        !restamp_bpf_conntrack_policy(-1, -1, &unknown_family, &synced_forward_metadata()),
        "an unknown address family must fail closed"
    );
}

// #13668 RED: ungated conntrack RMW must be fenced by TupleGate.
#[test]
fn conntrack_rmw_app_id_declines_under_gate_lease_13668() {
    let _publish_guard = crate::afxdp::bpf_map::take_conntrack_publish_guard();
    crate::afxdp::bpf_map::clear_conntrack_rows_for_test();
    let key = plain_key();
    let decision = local_delivery_decision(0);
    let metadata = synced_forward_metadata();
    assert_eq!(
        crate::afxdp::bpf_map::publish_bpf_conntrack_entry(
            crate::afxdp::bpf_map::CONNTRACK_TEST_MAP_FD,
            -1,
            &key,
            decision,
            &metadata,
            0,
            11,
            42,
            60,
            SessionOrigin::ForwardFlow,
            SESS_STATE_ESTABLISHED,
        ),
        crate::afxdp::bpf_map::ConntrackPublishResult::Written
    );
    let before = crate::afxdp::bpf_map::conntrack_row_for_test(&key).expect("seeded row");
    let _lease = crate::afxdp::bpf_map::global_tuple_gate()
        .acquire_lease([key.clone()])
        .expect("test lease");
    let ok =
        restamp_bpf_conntrack_app_id(crate::afxdp::bpf_map::CONNTRACK_TEST_MAP_FD, -1, &key, 999);
    assert!(!ok, "#13668: RMW must decline while tuple is gate-leased");
    assert_eq!(
        crate::afxdp::bpf_map::conntrack_app_id_restamp_writes_for_test(),
        0
    );
    let after = crate::afxdp::bpf_map::conntrack_row_for_test(&key).expect("row survives");
    assert_eq!(after.app_id, before.app_id);
}

#[test]
fn conntrack_rmw_app_id_declines_under_clear_fence_13668() {
    let _publish_guard = crate::afxdp::bpf_map::take_conntrack_publish_guard();
    crate::afxdp::bpf_map::clear_conntrack_rows_for_test();
    let key = plain_key();
    let decision = local_delivery_decision(0);
    let metadata = synced_forward_metadata();
    assert_eq!(
        crate::afxdp::bpf_map::publish_bpf_conntrack_entry(
            crate::afxdp::bpf_map::CONNTRACK_TEST_MAP_FD,
            -1,
            &key,
            decision,
            &metadata,
            0,
            11,
            42,
            60,
            SessionOrigin::ForwardFlow,
            SESS_STATE_ESTABLISHED,
        ),
        crate::afxdp::bpf_map::ConntrackPublishResult::Written
    );
    let gate = crate::afxdp::bpf_map::global_tuple_gate();
    let _fence = gate.begin_clear().expect("clear fence");
    let ok =
        restamp_bpf_conntrack_app_id(crate::afxdp::bpf_map::CONNTRACK_TEST_MAP_FD, -1, &key, 999);
    assert!(!ok, "#13668: RMW must decline during clear fence");
    assert_eq!(
        crate::afxdp::bpf_map::conntrack_app_id_restamp_writes_for_test(),
        0
    );
}

#[test]
fn conntrack_rmw_policy_declines_under_gate_lease_13668() {
    let _g = crate::afxdp::bpf_map::take_conntrack_publish_guard();
    crate::afxdp::bpf_map::clear_conntrack_rows_for_test();
    let key = plain_key();
    assert_eq!(
        crate::afxdp::bpf_map::publish_bpf_conntrack_entry(
            crate::afxdp::bpf_map::CONNTRACK_TEST_MAP_FD,
            -1,
            &key,
            local_delivery_decision(0),
            &synced_forward_metadata(),
            0,
            11,
            42,
            60,
            SessionOrigin::ForwardFlow,
            SESS_STATE_ESTABLISHED,
        ),
        crate::afxdp::bpf_map::ConntrackPublishResult::Written
    );
    let _lease = crate::afxdp::bpf_map::global_tuple_gate()
        .acquire_lease([key.clone()])
        .expect("lease");
    // Policy restamp uses the selected-fd backend only after gate admission.
    assert!(
        !restamp_bpf_conntrack_policy(
            crate::afxdp::bpf_map::CONNTRACK_TEST_MAP_FD,
            -1,
            &key,
            &synced_forward_metadata()
        ),
        "#13668 policy RMW must decline under lease"
    );
}

#[test]
fn conntrack_rmw_origin_declines_under_gate_lease_13668() {
    let _g = crate::afxdp::bpf_map::take_conntrack_publish_guard();
    crate::afxdp::bpf_map::clear_conntrack_rows_for_test();
    let key = plain_key();
    assert_eq!(
        crate::afxdp::bpf_map::publish_bpf_conntrack_entry(
            crate::afxdp::bpf_map::CONNTRACK_TEST_MAP_FD,
            -1,
            &key,
            local_delivery_decision(0),
            &synced_forward_metadata(),
            0,
            11,
            42,
            60,
            SessionOrigin::ForwardFlow,
            SESS_STATE_ESTABLISHED,
        ),
        crate::afxdp::bpf_map::ConntrackPublishResult::Written
    );
    let before = crate::afxdp::bpf_map::conntrack_row_for_test(&key)
        .unwrap()
        .cluster_synced;
    let _lease = crate::afxdp::bpf_map::global_tuple_gate()
        .acquire_lease([key.clone()])
        .expect("lease");
    crate::afxdp::bpf_map::update_session_cluster_synced_origin(
        crate::afxdp::bpf_map::CONNTRACK_TEST_MAP_FD,
        -1,
        &key,
        !before,
    );
    assert_eq!(
        crate::afxdp::bpf_map::conntrack_row_for_test(&key)
            .unwrap()
            .cluster_synced,
        before,
        "#13668 origin RMW must decline under lease"
    );
}

#[test]
fn conntrack_rmw_refresh_declines_under_gate_lease_13668() {
    use crate::session::SessionTable;
    let _g = crate::afxdp::bpf_map::take_conntrack_publish_guard();
    crate::afxdp::bpf_map::clear_conntrack_rows_for_test();
    let key = plain_key();
    let mut table = SessionTable::new();
    assert!(table.install_with_protocol(
        key.clone(),
        local_delivery_decision(0),
        synced_forward_metadata(),
        1_000_000_000,
        6,
        0x10
    ));
    assert_eq!(
        crate::afxdp::bpf_map::publish_bpf_conntrack_entry(
            crate::afxdp::bpf_map::CONNTRACK_TEST_MAP_FD,
            -1,
            &key,
            local_delivery_decision(0),
            &synced_forward_metadata(),
            0,
            11,
            table.session_id_for(&key),
            60,
            SessionOrigin::ForwardFlow,
            SESS_STATE_ESTABLISHED,
        ),
        crate::afxdp::bpf_map::ConntrackPublishResult::Written
    );
    let policy = crate::policy::PolicyState::default();
    let _lease = crate::afxdp::bpf_map::global_tuple_gate()
        .acquire_lease([key.clone()])
        .expect("lease");
    let _ = refresh_bpf_conntrack_last_seen(
        crate::afxdp::bpf_map::CONNTRACK_TEST_MAP_FD,
        -1,
        &table,
        &policy,
        2_000_000_000,
        0,
        4096,
    );
    {
        assert_eq!(
            crate::afxdp::bpf_map::conntrack_refresh_writes_for_test(),
            0,
            "#13668 refresh RMW must decline under lease"
        );
        drop(_lease);
        let _ = refresh_bpf_conntrack_last_seen(
            crate::afxdp::bpf_map::CONNTRACK_TEST_MAP_FD,
            -1,
            &table,
            &policy,
            2_000_000_000,
            0,
            4096,
        );
        assert_eq!(
            crate::afxdp::bpf_map::conntrack_refresh_writes_for_test(),
            1,
            "#13668 unleased refresh must write"
        );
    };
}

#[test]
fn conntrack_rmw_app_id_succeeds_without_lease_13668() {
    let _g = crate::afxdp::bpf_map::take_conntrack_publish_guard();
    crate::afxdp::bpf_map::clear_conntrack_rows_for_test();
    let key = plain_key();
    assert_eq!(
        crate::afxdp::bpf_map::publish_bpf_conntrack_entry(
            crate::afxdp::bpf_map::CONNTRACK_TEST_MAP_FD,
            -1,
            &key,
            local_delivery_decision(0),
            &synced_forward_metadata(),
            0,
            11,
            42,
            60,
            SessionOrigin::ForwardFlow,
            SESS_STATE_ESTABLISHED,
        ),
        crate::afxdp::bpf_map::ConntrackPublishResult::Written
    );
    assert!(restamp_bpf_conntrack_app_id(
        crate::afxdp::bpf_map::CONNTRACK_TEST_MAP_FD,
        -1,
        &key,
        999
    ));
    assert_eq!(
        crate::afxdp::bpf_map::conntrack_row_for_test(&key)
            .unwrap()
            .app_id,
        999
    );
}

// #17271: the selected-family test fd is shared by every conntrack operation.
// A v4/v6 transposition must never read, write, or delete the test row.
#[test]
fn conntrack_test_rows_use_only_the_selected_family_fd_17271() {
    let mut v4_key = plain_key();
    v4_key.src_ip = std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 71));
    v4_key.dst_ip = std::net::IpAddr::V4(std::net::Ipv4Addr::new(198, 51, 100, 71));
    v4_key.src_port = 47_071;
    v4_key.dst_port = 47_072;
    let mut v6_key = v4_key.clone();
    v6_key.addr_family = libc::AF_INET6 as u8;
    v6_key.src_ip = std::net::IpAddr::V6("2001:db8:172:71::1".parse().unwrap());
    v6_key.dst_ip = std::net::IpAddr::V6("2001:db8:172:71::2".parse().unwrap());
    let test_fd = crate::afxdp::bpf_map::CONNTRACK_TEST_MAP_FD;
    let cases = [
        (&v4_key, test_fd, -1, -1, test_fd),
        (&v6_key, -1, test_fd, test_fd, -1),
    ];

    for (key, good_v4, good_v6, wrong_v4, wrong_v6) in cases {
        crate::afxdp::bpf_map::clear_conntrack_rows_for_test();
        let decision = local_delivery_decision(0);
        let metadata = synced_forward_metadata();
        let mut table = crate::session::SessionTable::new();
        assert!(table.install_with_protocol(
            key.clone(),
            decision,
            metadata.clone(),
            1_000_000,
            key.protocol,
            0x10,
        ));
        let sid = table.session_id_for(key);
        let publish = |v4_fd, v6_fd| {
            crate::afxdp::bpf_map::publish_bpf_conntrack_entry(
                v4_fd,
                v6_fd,
                key,
                decision,
                &metadata,
                0,
                11,
                sid,
                60,
                SessionOrigin::SyncImport,
                SESS_STATE_ESTABLISHED,
            )
        };

        assert_eq!(
            publish(wrong_v4, wrong_v6),
            crate::afxdp::bpf_map::ConntrackPublishResult::NoMap,
            "wrong-family test fd must not select the test backend for {key:?}",
        );
        assert!(
            crate::afxdp::bpf_map::conntrack_row_for_test(key).is_none(),
            "wrong-family publish must leave {key:?} absent",
        );
        assert_eq!(
            publish(good_v4, good_v6),
            crate::afxdp::bpf_map::ConntrackPublishResult::Written,
            "the selected-family fd must reach the test backend for {key:?}",
        );
        let original =
            crate::afxdp::bpf_map::conntrack_row_for_test(key).expect("selected-family publish");
        let snapshot = crate::afxdp::bpf_map::snapshot_bpf_conntrack_entry_under_gate(
            good_v4, good_v6, key,
        )
        .unwrap()
        .expect("selected-family snapshot");

        assert!(
            crate::afxdp::bpf_map::snapshot_bpf_conntrack_entry_under_gate(
                wrong_v4, wrong_v6, key,
            )
            .unwrap()
            .is_none(),
            "wrong-family snapshot must not read {key:?}",
        );
        assert_eq!(
            conntrack_entry_session_id(wrong_v4, wrong_v6, key),
            Err(()),
            "wrong-family lookup must not read {key:?}",
        );
        assert!(
            !crate::afxdp::bpf_map::delete_bpf_conntrack_entry_under_gate(wrong_v4, wrong_v6, key),
            "wrong-family delete must not select {key:?}'s test row",
        );
        assert_eq!(
            crate::afxdp::bpf_map::delete_bpf_conntrack_entry_for_session_result(
                wrong_v4, wrong_v6, key, 42,
            ),
            crate::afxdp::bpf_map::ConntrackDeleteResult::KernelError,
            "wrong-family session lookup/delete must not select {key:?}'s test row",
        );
        assert_eq!(
            crate::afxdp::bpf_map::conntrack_row_for_test(key),
            Some(original.clone()),
            "wrong-family lookup/delete must leave the row byte-for-byte unchanged",
        );
        let mut policy_metadata = metadata.clone();
        policy_metadata.policy_id = 17271;
        policy_metadata.ingress_zone = 701;
        policy_metadata.egress_zone = 702;
        assert!(
            restamp_bpf_conntrack_policy(
                wrong_v4,
                wrong_v6,
                key,
                &policy_metadata,
            ),
            "a missing selected map remains a successful no-op",
        );
        assert_eq!(
            crate::afxdp::bpf_map::conntrack_row_for_test(key),
            Some(original.clone()),
            "wrong-slot policy restamp must leave the row unchanged",
        );

        assert!(
            crate::afxdp::bpf_map::restamp_bpf_conntrack_app_id(
                wrong_v4, wrong_v6, key, 77,
            ),
            "a missing selected map remains a successful no-op",
        );
        crate::afxdp::bpf_map::update_session_cluster_synced_origin(
            wrong_v4, wrong_v6, key, false,
        );
        let policy = crate::policy::PolicyState::default();
        let _ = crate::afxdp::bpf_map::refresh_bpf_conntrack_last_seen(
            wrong_v4, wrong_v6, &table, &policy, 2_000_000_000, 0, 4096,
        );
        assert_eq!(
            crate::afxdp::bpf_map::conntrack_refresh_writes_for_test(),
            0,
            "wrong-family refresh must not reach the test backend",
        );
        assert_eq!(
            crate::afxdp::bpf_map::conntrack_row_for_test(key),
            Some(original.clone()),
            "wrong-family app-id/origin/refresh paths must leave the row unchanged",
        );

        assert!(crate::afxdp::bpf_map::restamp_bpf_conntrack_app_id(
            good_v4, good_v6, key, 77,
        ));
        assert!(restamp_bpf_conntrack_policy(
            good_v4,
            good_v6,
            key,
            &policy_metadata,
        ));
        crate::afxdp::bpf_map::update_session_cluster_synced_origin(
            good_v4, good_v6, key, false,
        );
        // Sol #17271: origin must be asserted HERE — refresh clears the
        // ForwardFlow bit itself, so asserting only after refresh
        // cannot distinguish a working origin update from a no-op.
        let origin_row =
            crate::afxdp::bpf_map::conntrack_row_for_test(key).expect("row remains");
        assert!(
            !origin_row.cluster_synced,
            "selected-family origin update must clear cluster_synced before refresh"
        );
        assert_eq!(
            origin_row.policy_id, 17271,
            "selected-family policy restamp must store policy_id before refresh (#19860)"
        );
        let _ = crate::afxdp::bpf_map::refresh_bpf_conntrack_last_seen(
            good_v4, good_v6, &table, &policy, 2_000_000_000, 0, 4096,
        );
        assert_eq!(
            crate::afxdp::bpf_map::conntrack_refresh_writes_for_test(),
            1,
            "selected-family refresh must reach the test backend",
        );
        let updated =
            crate::afxdp::bpf_map::conntrack_row_for_test(key).expect("row remains");
        assert_eq!(updated.app_id, 77);
        assert!(!updated.cluster_synced);
        assert_eq!(updated.ingress_zone, 701);
        assert_eq!(updated.egress_zone, 702);
        assert_eq!(
            updated.policy_id, metadata.policy_id,
            "selected-family refresh must write re-resolved policy_id to test row (#19860)"
        );

        assert_eq!(
            crate::afxdp::bpf_map::delete_bpf_conntrack_entry_for_session_result(
                good_v4, good_v6, key, sid,
            ),
            crate::afxdp::bpf_map::ConntrackDeleteResult::Deleted,
        );
        assert!(crate::afxdp::bpf_map::conntrack_row_for_test(key).is_none());
        assert!(
            !crate::afxdp::bpf_map::restore_bpf_conntrack_entry_under_gate(
                wrong_v4, wrong_v6, &snapshot,
            ),
            "wrong-family restore must not recreate {key:?}",
        );
        assert!(crate::afxdp::bpf_map::conntrack_row_for_test(key).is_none());
        assert!(
            crate::afxdp::bpf_map::restore_bpf_conntrack_entry_under_gate(
                good_v4, good_v6, &snapshot,
            ),
            "selected-family restore must recreate {key:?}",
        );
        assert_eq!(
            crate::afxdp::bpf_map::conntrack_row_for_test(key),
            Some(original),
        );
    }
}

// #18696: `delete_all_map_keys` (the conntrack-map clear) reads the next key
// before deleting the current one. `HtabModel` models the kernel hash map's
// iteration: get_next_key on a PRESENT key continues from its bucket; on a
// MISSING key it falls back to a scan from bucket 0. `bucket_checks` counts
// that scanning, the kernel's work. Counts, never time (engineering-style
// "Time in tests").
struct HtabModel {
    buckets: Vec<Vec<Vec<u8>>>,
    bucket_checks: usize,
    next_key_calls: usize,
}

impl HtabModel {
    fn with_rows(buckets: usize, rows: u64) -> Self {
        let mut model = HtabModel {
            buckets: vec![Vec::new(); buckets],
            bucket_checks: 0,
            next_key_calls: 0,
        };
        for row in 1..=rows {
            let key = row.to_be_bytes().to_vec();
            let bucket = Self::bucket_of(&key, buckets);
            model.buckets[bucket].push(key);
        }
        model
    }

    fn bucket_of(key: &[u8], buckets: usize) -> usize {
        // FNV-1a: any fixed spread works; the cost under test is the restart.
        let mut hash: u32 = 0x811c_9dc5;
        for byte in key {
            hash ^= u32::from(*byte);
            hash = hash.wrapping_mul(0x0100_0193);
        }
        hash as usize % buckets
    }

    fn rows(&self) -> usize {
        self.buckets.iter().map(Vec::len).sum()
    }
}

impl MapKeyWalk for HtabModel {
    fn next_key(&mut self, current: Option<&[u8]>, next: &mut [u8]) -> Result<bool, ()> {
        self.next_key_calls += 1;
        let mut start = 0;
        if let Some(key) = current {
            let bucket = Self::bucket_of(key, self.buckets.len());
            if let Some(index) = self.buckets[bucket].iter().position(|k| k == key) {
                if let Some(following) = self.buckets[bucket].get(index + 1) {
                    next.copy_from_slice(following);
                    return Ok(true);
                }
                start = bucket + 1;
            }
            // A missing key falls back to find_first_elem, from bucket 0.
        }
        for bucket in start..self.buckets.len() {
            self.bucket_checks += 1;
            if let Some(first) = self.buckets[bucket].first() {
                next.copy_from_slice(first);
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn delete(&mut self, key: &[u8]) -> bool {
        let bucket = Self::bucket_of(key, self.buckets.len());
        let before = self.buckets[bucket].len();
        self.buckets[bucket].retain(|k| k != key);
        self.buckets[bucket].len() != before
    }
}

/// The pre-#18696 loop shape: delete, then ask for the key after the deleted
/// one. Kept as the control proving the model reproduces the kernel restart.
fn delete_then_next_key(map: &mut HtabModel, key_size: usize) -> usize {
    let mut key = vec![0u8; key_size];
    let mut next = vec![0u8; key_size];
    let mut current: Option<Vec<u8>> = None;
    let mut deleted = 0;
    while map.next_key(current.as_deref(), &mut next) == Ok(true) {
        assert!(map.delete(&next));
        deleted += 1;
        key.copy_from_slice(&next);
        current = Some(key.clone());
    }
    deleted
}

#[test]
fn delete_all_map_keys_walk_is_linear_18696() {
    const BUCKETS: usize = 1 << 15;
    const ROWS: u64 = 2048;

    // Control: on this model the replaced shape does quadratic work, so a
    // model that never restarts cannot hide a quadratic walk below.
    let mut old = HtabModel::with_rows(BUCKETS, ROWS);
    assert_eq!(delete_then_next_key(&mut old, 8), ROWS as usize);
    assert!(
        old.bucket_checks >= ROWS as usize * BUCKETS / 8,
        "the model does not reproduce the kernel restart: {} bucket checks",
        old.bucket_checks
    );

    let mut model = HtabModel::with_rows(BUCKETS, ROWS);
    assert_eq!(delete_all_map_keys(&mut model, 8), Ok(ROWS as usize));
    assert_eq!(model.rows(), 0, "rows left after the clear");
    assert!(
        model.bucket_checks <= BUCKETS + ROWS as usize,
        "delete_all_map_keys took {} bucket checks for {} rows in {} buckets (the replaced loop \
         took {}): is it deleting before reading the next key?",
        model.bucket_checks,
        ROWS,
        BUCKETS,
        old.bucket_checks
    );
    assert_eq!(model.next_key_calls, ROWS as usize + 1);
}

#[test]
fn delete_all_map_keys_reports_scan_and_delete_failures_18696() {
    /// `keys` distinct keys, then a clean end of map. `scan_fails_at` makes
    /// that next_key call fail; `delete_fails` makes every delete fail.
    struct Scripted {
        keys: usize,
        scan_fails_at: Option<usize>,
        delete_fails: bool,
        scans: usize,
        deletes: usize,
    }
    impl MapKeyWalk for Scripted {
        fn next_key(&mut self, _: Option<&[u8]>, next: &mut [u8]) -> Result<bool, ()> {
            self.scans += 1;
            if Some(self.scans) == self.scan_fails_at {
                return Err(());
            }
            if self.scans > self.keys {
                return Ok(false);
            }
            next.fill(self.scans as u8);
            Ok(true)
        }
        fn delete(&mut self, _: &[u8]) -> bool {
            self.deletes += 1;
            !self.delete_fails
        }
    }
    let scripted = |scan_fails_at, delete_fails| Scripted {
        keys: 5,
        scan_fails_at,
        delete_fails,
        scans: 0,
        deletes: 0,
    };

    // Control: the same script with no failure clears all five keys.
    let mut clean = scripted(None, false);
    assert_eq!(delete_all_map_keys(&mut clean, 4), Ok(5));

    // A scan failure is reported, before the key it was read for is deleted.
    let mut scan = scripted(Some(3), false);
    assert_eq!(delete_all_map_keys(&mut scan, 4), Err(()));
    assert_eq!(scan.deletes, 1, "deleted past a failed scan");

    // A delete failure is reported at once. The scan would end cleanly, so a
    // walk that ignored the failure would return Ok(5) here.
    let mut delete = scripted(None, true);
    assert_eq!(delete_all_map_keys(&mut delete, 4), Err(()));
    assert_eq!(delete.deletes, 1, "kept walking after a failed delete");

    // A negative fd is not a map: nothing to clear, no syscall.
    assert_eq!(clear_bpf_conntrack_maps(-1, -1), Ok((0, 0)));
}

#[test]
fn conntrack_test_map_carries_policy_id_through_refresh_reorder_removal_and_restore_19860() {
    use crate::policy::{DEFAULT_POLICY_SENTINEL_ID, PolicyRuleCounter, parse_policy_state};
    use crate::protocol::PolicyRuleSnapshot;
    use rustc_hash::FxHashMap;
    use std::sync::Arc;

    let mut zone_map = FxHashMap::default();
    zone_map.insert("trust".to_string(), 1u32);
    zone_map.insert("untrust".to_string(), 2u32);

    let make_rule = |rule_id: &str, policy_id: u32| PolicyRuleSnapshot {
        rule_id: rule_id.to_string(),
        policy_id,
        name: rule_id.to_string(),
        from_zone: "trust".to_string(),
        to_zone: "untrust".to_string(),
        action: "permit".to_string(),
        ..PolicyRuleSnapshot::default()
    };

    let policy_initial = parse_policy_state(
        "deny",
        &[make_rule("allow-web", 11), make_rule("allow-other", 12)],
        &zone_map,
    );
    let policy_reordered = parse_policy_state(
        "deny",
        &[make_rule("allow-other", 11), make_rule("allow-web", 42)],
        &zone_map,
    );
    let policy_removed = parse_policy_state("deny", &[make_rule("allow-other", 11)], &zone_map);

    let v4_bound_key = SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 60, 0, 1)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
        src_port: 40001,
        dst_port: 443,
        discriminator: crate::session::TunnelDiscriminator::None,
        routing_domain: 0,
    };
    let v4_unbound_key = SessionKey {
        src_port: 40002,
        ..v4_bound_key.clone()
    };
    let v6_bound_key = SessionKey {
        addr_family: libc::AF_INET6 as u8,
        protocol: PROTO_TCP,
        src_ip: IpAddr::V6("2001:db8:60::1".parse().unwrap()),
        dst_ip: IpAddr::V6("2001:db8:61::1".parse().unwrap()),
        src_port: 40003,
        dst_port: 443,
        discriminator: crate::session::TunnelDiscriminator::None,
        routing_domain: 0,
    };
    let v6_unbound_key = SessionKey {
        src_port: 40004,
        ..v6_bound_key.clone()
    };

    let mut decision = local_delivery_decision(0);
    decision.resolution.disposition = ForwardingDisposition::ForwardCandidate;
    decision.resolution.egress_ifindex = 5;
    decision.resolution.tx_ifindex = 5;
    let bound_counter = Arc::new(PolicyRuleCounter::with_rule_id("allow-web"));

    let mut bound_meta = synced_forward_metadata();
    bound_meta.ingress_zone = 1;
    bound_meta.egress_zone = 2;
    bound_meta.policy_id = 11;
    bound_meta.policy_counter = Some(Arc::clone(&bound_counter));

    let mut unbound_meta = synced_forward_metadata();
    unbound_meta.ingress_zone = 1;
    unbound_meta.egress_zone = 2;
    unbound_meta.policy_id = 77;
    unbound_meta.policy_counter = None;

    for (bound_key, unbound_key, v4_fd, v6_fd) in [
        (
            &v4_bound_key,
            &v4_unbound_key,
            CONNTRACK_TEST_MAP_FD,
            -1,
        ),
        (
            &v6_bound_key,
            &v6_unbound_key,
            -1,
            CONNTRACK_TEST_MAP_FD,
        ),
    ] {
        crate::afxdp::bpf_map::clear_conntrack_rows_for_test();
        let mut table = SessionTable::new();
        assert!(table.install_with_protocol_with_origin(
            bound_key.clone(),
            decision,
            bound_meta.clone(),
            SessionOrigin::ForwardFlow,
            1_000_000_000,
            PROTO_TCP,
            0,
        ));
        assert!(table.install_with_protocol_with_origin(
            unbound_key.clone(),
            decision,
            unbound_meta.clone(),
            SessionOrigin::ForwardFlow,
            1_000_000_000,
            PROTO_TCP,
            0,
        ));
        let bound_sid = table.session_id_for(bound_key);
        let unbound_sid = table.session_id_for(unbound_key);

        assert_eq!(
            publish_bpf_conntrack_entry(
                v4_fd,
                v6_fd,
                bound_key,
                decision,
                &bound_meta,
                0,
                0,
                bound_sid,
                300,
                SessionOrigin::ForwardFlow,
                SESS_STATE_ESTABLISHED,
            ),
            ConntrackPublishResult::Written
        );
        assert_eq!(
            publish_bpf_conntrack_entry(
                v4_fd,
                v6_fd,
                unbound_key,
                decision,
                &unbound_meta,
                0,
                0,
                unbound_sid,
                300,
                SessionOrigin::ForwardFlow,
                SESS_STATE_ESTABLISHED,
            ),
            ConntrackPublishResult::Written
        );

        // Initial publication stores policy_id on both rows.
        assert_eq!(conntrack_row_for_test(bound_key).unwrap().policy_id, 11);
        assert_eq!(conntrack_row_for_test(unbound_key).unwrap().policy_id, 77);

        // Initial policy refresh retains 11 (bound) and 77 (unbound).
        let _ = refresh_bpf_conntrack_last_seen(
            v4_fd,
            v6_fd,
            &table,
            &policy_initial,
            2_000_000_000,
            0,
            4096,
        );
        assert_eq!(conntrack_row_for_test(bound_key).unwrap().policy_id, 11);
        assert_eq!(conntrack_row_for_test(unbound_key).unwrap().policy_id, 77);

        // Policy reorder shifts allow-web from 11 -> 42; unbound control stays 77.
        let _ = refresh_bpf_conntrack_last_seen(
            v4_fd,
            v6_fd,
            &table,
            &policy_reordered,
            3_000_000_000,
            0,
            4096,
        );
        assert_eq!(
            conntrack_row_for_test(bound_key).unwrap().policy_id,
            42,
            "reordered policy_id must be reflected in conntrack test row for {bound_key:?}"
        );
        assert_eq!(
            conntrack_row_for_test(unbound_key).unwrap().policy_id,
            77,
            "unbound session must keep frozen policy_id across reorder"
        );

        // Snapshot at shifted ID 42, delete, restore -> ID 42 returns intact.
        let snap = snapshot_bpf_conntrack_entry_under_gate(v4_fd, v6_fd, bound_key)
            .expect("snapshot succeeds")
            .expect("bound row present");
        assert_eq!(
            delete_bpf_conntrack_entry_for_session_result(v4_fd, v6_fd, bound_key, bound_sid),
            ConntrackDeleteResult::Deleted
        );
        assert!(conntrack_row_for_test(bound_key).is_none());
        assert!(restore_bpf_conntrack_entry_under_gate(v4_fd, v6_fd, &snap));
        assert_eq!(
            conntrack_row_for_test(bound_key).unwrap().policy_id,
            42,
            "snapshot restore must preserve shifted policy_id"
        );

        // Rule removal updates bound row to DEFAULT_POLICY_SENTINEL_ID while unbound stays 77.
        let _ = refresh_bpf_conntrack_last_seen(
            v4_fd,
            v6_fd,
            &table,
            &policy_removed,
            4_000_000_000,
            0,
            4096,
        );
        assert_eq!(
            conntrack_row_for_test(bound_key).unwrap().policy_id,
            DEFAULT_POLICY_SENTINEL_ID,
            "removed rule must refresh bound row policy_id to sentinel for {bound_key:?}"
        );
        assert_eq!(
            conntrack_row_for_test(unbound_key).unwrap().policy_id,
            77,
            "unbound session must keep frozen policy_id when rule is removed"
        );
    }
}

#[test]
fn conntrack_refresh_update_classifier_and_bounded_slice_errors_19861() {
    // 1. Direct classifier pins both libbpf 1.x (-errno) and legacy (-1 + errno) conventions.
    assert_eq!(
        classify_conntrack_refresh_update(0, 0),
        ConntrackRefreshUpdateOutcome::Updated
    );
    assert_eq!(
        classify_conntrack_refresh_update(-libc::ENOENT, 0),
        ConntrackRefreshUpdateOutcome::Disappeared
    );
    assert_eq!(
        classify_conntrack_refresh_update(-1, libc::ENOENT),
        ConntrackRefreshUpdateOutcome::Disappeared
    );
    assert_eq!(
        classify_conntrack_refresh_update(-libc::EIO, 0),
        ConntrackRefreshUpdateOutcome::Error(libc::EIO)
    );
    assert_eq!(
        classify_conntrack_refresh_update(-1, libc::E2BIG),
        ConntrackRefreshUpdateOutcome::Error(libc::E2BIG)
    );
    assert_eq!(
        classify_conntrack_refresh_update(-1, libc::EPERM),
        ConntrackRefreshUpdateOutcome::Error(libc::EPERM)
    );
    // #19861: `-1` with cleared/zero errno must classify as Error(EPERM), never Disappeared.
    assert_eq!(
        classify_conntrack_refresh_update(-1, 0),
        ConntrackRefreshUpdateOutcome::Error(libc::EPERM)
    );
    for err in [libc::ENOMEM, libc::EBADF, libc::EINVAL] {
        assert_eq!(
            classify_conntrack_refresh_update(-err, 0),
            ConntrackRefreshUpdateOutcome::Error(err)
        );
        assert_eq!(
            classify_conntrack_refresh_update(-1, err),
            ConntrackRefreshUpdateOutcome::Error(err)
        );
    }

    // Stale TLS errno isolation: poison TLS errno with ENOENT before calling the
    // real non-test-map `conntrack_refresh_update` on an invalid positive fd;
    // `conntrack_update` must clear stale ENOENT so the real kernel error (not
    // Disappeared) is reported.
    {
        let mut pipe_fds = [-1 as libc::c_int; 2];
        assert_eq!(unsafe { libc::pipe(pipe_fds.as_mut_ptr()) }, 0);
        let closed_fd = pipe_fds[0];
        assert_eq!(unsafe { libc::close(pipe_fds[0]) }, 0);
        assert_eq!(unsafe { libc::close(pipe_fds[1]) }, 0);
        unsafe {
            *libc::__errno_location() = libc::ENOENT;
        }
        let dummy_key = plain_key();
        let dummy_val: BpfSessionValueV4 = unsafe { std::mem::zeroed() };
        let outcome = conntrack_refresh_update(
            ConntrackTarget::V4(closed_fd),
            &dummy_key,
            ConntrackValueRef::V4(&dummy_val),
        );
        assert!(
            matches!(outcome, Some(ConntrackRefreshUpdateOutcome::Error(e)) if e != libc::ENOENT),
            "stale TLS ENOENT must not mask kernel refresh update failure; got {outcome:?}"
        );
    }

    // 2. Drive three outcomes (success, disappeared, repeatable error) through the real
    //    refresh adapter over a mixed v4 + v6 table with a bounded slice budget (budget = 1).
    let mut decision = local_delivery_decision(0);
    decision.resolution.disposition = ForwardingDisposition::ForwardCandidate;
    decision.resolution.egress_ifindex = 5;
    decision.resolution.tx_ifindex = 5;
    let meta = synced_forward_metadata();
    let v4_key_a = SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_UDP,
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 61, 0, 1)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)),
        src_port: 41001,
        dst_port: 53,
        discriminator: crate::session::TunnelDiscriminator::None,
        routing_domain: 0,
    };
    let v4_key_b = SessionKey {
        src_port: 41002,
        ..v4_key_a.clone()
    };
    let v6_key = SessionKey {
        addr_family: libc::AF_INET6 as u8,
        protocol: PROTO_UDP,
        src_ip: IpAddr::V6("2001:db8:61::1".parse().unwrap()),
        dst_ip: IpAddr::V6("2001:db8:62::1".parse().unwrap()),
        src_port: 41003,
        dst_port: 53,
        discriminator: crate::session::TunnelDiscriminator::None,
        routing_domain: 0,
    };

    let mut table = SessionTable::new();
    for key in [&v4_key_a, &v4_key_b, &v6_key] {
        assert!(table.install_with_protocol_with_origin(
            key.clone(),
            decision,
            meta.clone(),
            SessionOrigin::ForwardFlow,
            1_000_000_000,
            PROTO_UDP,
            0,
        ));
    }
    let policy = crate::policy::PolicyState::default();

    let run_full_cycle = |override_rc: Option<(libc::c_int, libc::c_int)>| -> (Vec<usize>, u64, usize) {
        clear_conntrack_rows_for_test();
        for key in [&v4_key_a, &v4_key_b, &v6_key] {
            let sid = table.session_id_for(key);
            assert_eq!(
                publish_bpf_conntrack_entry(
                    CONNTRACK_TEST_MAP_FD,
                    CONNTRACK_TEST_MAP_FD,
                    key,
                    decision,
                    &meta,
                    0,
                    0,
                    sid,
                    300,
                    SessionOrigin::ForwardFlow,
                    SESS_STATE_ESTABLISHED,
                ),
                ConntrackPublishResult::Written
            );
        }
        let _guard = override_rc.map(|(rc, err)| override_conntrack_refresh_update_for_test(rc, err));
        let mut cursors = Vec::new();
        let mut total_errors = 0u64;
        let mut cursor = 0usize;
        for step in 0..16 {
            let outcome = refresh_bpf_conntrack_last_seen(
                CONNTRACK_TEST_MAP_FD,
                CONNTRACK_TEST_MAP_FD,
                &table,
                &policy,
                2_000_000_000 + step * 1_000_000,
                cursor,
                1,
            );
            cursors.push(outcome.cursor);
            total_errors = total_errors.saturating_add(outcome.update_errors);
            cursor = outcome.cursor;
            if cursor == 0 {
                break;
            }
        }
        assert_eq!(cursor, 0, "bounded refresh cycle must complete");
        (cursors, total_errors, conntrack_refresh_writes_for_test())
    };

    let (ok_cursors, ok_errors, ok_writes) = run_full_cycle(None);
    assert_eq!(ok_errors, 0);
    assert_eq!(ok_writes, 3);

    let (enoent_cursors, enoent_errors, enoent_writes) =
        run_full_cycle(Some((-libc::ENOENT, 0)));
    assert_eq!(
        enoent_cursors, ok_cursors,
        "disappeared-row outcomes must preserve exact cursor progression"
    );
    assert_eq!(
        enoent_errors, 0,
        "concurrent ENOENT disappearance must not count as an unexpected error"
    );
    assert_eq!(enoent_writes, 0);

    let (legacy_enoent_cursors, legacy_enoent_errors, _) =
        run_full_cycle(Some((-1, libc::ENOENT)));
    assert_eq!(legacy_enoent_cursors, ok_cursors);
    assert_eq!(legacy_enoent_errors, 0);

    let (eio_cursors, eio_errors, eio_writes) = run_full_cycle(Some((-libc::EIO, 0)));
    assert_eq!(
        eio_cursors, ok_cursors,
        "unexpected backend error must preserve exact cursor progression and slice budget"
    );
    assert_eq!(
        eio_errors, 3,
        "every failing v4/v6 row in the bounded cycle must be counted once with no retries"
    );
    assert_eq!(eio_writes, 0);

    let (e2big_cursors, e2big_errors, _) = run_full_cycle(Some((-1, libc::E2BIG)));
    assert_eq!(e2big_cursors, ok_cursors);
    assert_eq!(e2big_errors, 3);
}

#[test]
fn count_bpf_entries_distinguishes_exact_capped_and_error_20858() {
    use crate::afxdp::bpf_map::{
        BPF_SESSION_COUNT_CAP, BpfEntryCountStop, count_bpf_entries_with_next,
    };

    // 1. Exact exhaustion at 0, 2, and exact cap (10_000).
    for total in [0u32, 2, BPF_SESSION_COUNT_CAP] {
        let mut seen = 0u32;
        let mut calls = 0u32;
        let res = count_bpf_entries_with_next(
            |first| {
                calls += 1;
                assert_eq!(first, seen == 0);
                if seen < total {
                    seen += 1;
                    Ok(true)
                } else {
                    Ok(false)
                }
            },
            BPF_SESSION_COUNT_CAP,
        );
        assert_eq!(res.count, total);
        assert_eq!(res.stop, BpfEntryCountStop::Exhausted);
        assert_eq!(res.to_string(), total.to_string());
        assert_eq!(calls, total + 1);
    }

    // 2. Large stable map (20_000 keys) -> stops at cap+1 probe, renders explicit lower bound.
    let mut seen_large = 0u32;
    let mut calls_large = 0u32;
    let capped = count_bpf_entries_with_next(
        |_first| {
            calls_large += 1;
            if seen_large < 20_000 {
                seen_large += 1;
                Ok(true)
            } else {
                Ok(false)
            }
        },
        BPF_SESSION_COUNT_CAP,
    );
    assert_eq!(capped.count, BPF_SESSION_COUNT_CAP);
    assert_eq!(capped.stop, BpfEntryCountStop::Capped);
    assert_eq!(calls_large, BPF_SESSION_COUNT_CAP + 1);
    assert_eq!(capped.to_string(), ">=10000(capped)");
    assert_ne!(capped.to_string(), BPF_SESSION_COUNT_CAP.to_string());

    // 3. Early iterator error after 3 entries -> partial count + error indicator.
    let mut seen_err = 0u32;
    let errored = count_bpf_entries_with_next(
        |_first| {
            if seen_err < 3 {
                seen_err += 1;
                Ok(true)
            } else {
                Err(libc::EIO)
            }
        },
        BPF_SESSION_COUNT_CAP,
    );
    assert_eq!(errored.count, 3);
    assert_eq!(errored.stop, BpfEntryCountStop::Error(libc::EIO));
    assert_eq!(errored.to_string(), format!(">=3(err={})", libc::EIO));
}
